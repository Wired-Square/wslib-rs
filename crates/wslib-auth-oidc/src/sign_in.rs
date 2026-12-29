use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Url;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use wslib_secret::{Encoding, Secret, TokenHash};

use crate::fetch::{self, Cause, Failure};
use crate::{ClientAuth, Discovered, Error, Verifier};

/// Signs people in with one issuer, by the authorisation-code flow with PKCE.
/// Share one per issuer: it holds the [`Verifier`]'s key cache, and nothing of
/// the sign-ins begun, so any `Provider` with the same settings finishes them.
pub struct Provider {
    http: reqwest::Client,
    issuer: Discovered,
    client_id: String,
    client_secret: Option<Secret>,
    redirect_uri: String,
    scopes: String,
    authorise_params: Vec<(String, String)>,
    pending_for: Duration,
    timeout: Duration,
    verifier: Verifier,
}

/// A sign-in to send the browser off on.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Begun {
    /// Where to redirect the browser.
    pub url: String,
    /// The value of a cookie for the same browser, which
    /// [`Provider::finish`] needs back.
    pub pending: Secret,
}

/// The query the issuer sends the browser back to `redirect_uri` with.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Callback {
    pub state: Option<String>,
    pub code: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

impl Provider {
    /// A public client, proving itself by PKCE alone unless
    /// [`Self::with_client_secret`] adds a secret. The issuer must have
    /// `redirect_uri` registered exactly as given.
    pub fn new(
        http: reqwest::Client,
        issuer: &Discovered,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let client_id = client_id.into();
        Self {
            verifier: Verifier::discovered(http.clone(), issuer, &client_id),
            http,
            issuer: issuer.clone(),
            client_id,
            client_secret: None,
            redirect_uri: redirect_uri.into(),
            scopes: "openid email profile".into(),
            authorise_params: Vec::new(),
            pending_for: Duration::from_secs(10 * 60),
            timeout: Duration::from_secs(5),
        }
    }

    pub fn with_client_secret(mut self, client_secret: Secret) -> Self {
        self.client_secret = Some(client_secret);
        self
    }

    /// The scopes to ask for, separated by spaces; `openid` must be one.
    /// `openid email profile` by default.
    pub fn with_scopes(mut self, scopes: impl Into<String>) -> Self {
        self.scopes = scopes.into();
        self
    }

    /// Adds a parameter to the authorisation URL, such as `prompt`,
    /// `login_hint` or `domain_hint`.
    pub fn with_authorise_param(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.authorise_params.push((name.into(), value.into()));
        self
    }

    /// How long a sign-in may take from [`Self::begin`]. 10 min by default.
    pub fn with_pending_for(mut self, pending_for: Duration) -> Self {
        self.pending_for = pending_for;
        self
    }

    /// How long the token exchange may take. 5 s by default.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Adjusts the [`Verifier`] the ID token is checked by.
    pub fn with_verifier(mut self, adjust: impl FnOnce(Verifier) -> Verifier) -> Self {
        self.verifier = adjust(self.verifier);
        self
    }

    pub fn verifier(&self) -> &Verifier {
        &self.verifier
    }

    /// Starts a sign-in: redirect the browser to its `url`, and set its
    /// `pending` as a cookie.
    pub fn begin(&self) -> Result<Begun, SignInError> {
        let seed = random()?;
        let derived = Derived::from(seed.expose());
        let mut url = Url::parse(&self.issuer.authorisation_endpoint).map_err(|e| {
            unavailable(&self.issuer.authorisation_endpoint)(Failure::caused("it is not a URL", e))
        })?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &self.scopes)
            .append_pair("state", derived.state.as_str())
            .append_pair("nonce", derived.nonce.as_str())
            .append_pair(
                "code_challenge",
                TokenHash::of(derived.code_verifier.as_str()).as_str(),
            )
            .append_pair("code_challenge_method", "S256")
            .extend_pairs(&self.authorise_params);
        let expiry = unix_now().saturating_add(self.pending_for.as_secs());
        Ok(Begun {
            url: url.into(),
            pending: Secret::new(format!("{}.{expiry}", seed.expose())),
        })
    }

    /// The ID token's claims, once the callback is this browser's, the issuer
    /// has exchanged its code and the token checks out. `pending` is the
    /// cookie [`Self::begin`] gave; clear it whatever the outcome.
    pub async fn finish<C: DeserializeOwned>(
        &self,
        callback: &Callback,
        pending: Option<&Secret>,
    ) -> Result<C, SignInError> {
        let derived = checked(callback, pending).map_err(|why| SignInError::NotPending { why })?;
        if let Some(error) = &callback.error {
            return Err(SignInError::Refused {
                at: RefusedAt::Authorisation,
                error: error.clone(),
                description: callback.error_description.clone(),
            });
        }
        let code = callback
            .code
            .as_deref()
            .ok_or_else(|| rejected("the callback has neither a code nor an error"))?;
        let answer = self.exchange(code, &derived.code_verifier).await?;
        let id_token = answer["id_token"]
            .as_str()
            .ok_or_else(|| rejected("the token response has no ID token"))?;
        let claims = self.verifier.claims_from_issuer(id_token).await?;
        if claims.get("nonce").and_then(Value::as_str) != Some(derived.nonce.as_str()) {
            return Err(rejected("the ID token's nonce is not this sign-in's"));
        }
        Ok(crate::fitted(claims)?)
    }

    /// Whether the issuer accepts this client id and secret, tried with a
    /// made-up code before anyone signs in. It relies on the issuer checking
    /// the client before the code.
    pub async fn check_client(&self) -> Result<(), SignInError> {
        let made_up = random()?;
        match self.exchange(made_up.expose(), &made_up.hash()).await {
            Err(SignInError::Refused { error, .. }) if error == "invalid_grant" => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(rejected("the issuer accepted a made-up code")),
        }
    }

    /// The token endpoint's answer to `code`, once it is a success.
    async fn exchange(&self, code: &str, code_verifier: &TokenHash) -> Result<Value, SignInError> {
        let url = &self.issuer.token_endpoint;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.redirect_uri),
            ("client_id", &self.client_id),
            ("code_verifier", code_verifier.as_str()),
        ];
        let mut request = self.http.post(url);
        if let Some(secret) = &self.client_secret {
            match self.issuer.client_auth {
                ClientAuth::Post => form.push(("client_secret", secret.expose())),
                ClientAuth::Basic => {
                    request = request.basic_auth(
                        form_encoded(&self.client_id),
                        Some(form_encoded(secret.expose())),
                    );
                }
            }
        }
        let unavailable = unavailable(url);
        let answer = fetch::send(request.form(&form), self.timeout)
            .await
            .map_err(&unavailable)?;
        let status = answer.status();
        if status.is_server_error() {
            return Err(unavailable(Failure::status(status)));
        }
        let body = fetch::body(answer).await.map_err(&unavailable)?;
        let answer: Value = serde_json::from_slice(&body)
            .map_err(|e| unavailable(Failure::caused("it is not JSON", e)))?;
        let member = |name: &str| answer[name].as_str().map(String::from);
        if let Some(error) = member("error") {
            return Err(SignInError::Refused {
                at: RefusedAt::Token,
                error,
                description: member("error_description"),
            });
        }
        if !status.is_success() {
            return Err(unavailable(Failure::status(status)));
        }
        Ok(answer)
    }
}

fn random() -> Result<Secret, SignInError> {
    Secret::random::<32>(Encoding::Base64Url).map_err(|e| SignInError::NoRandomness {
        source: Arc::new(e),
    })
}

/// What a sign-in's seed stands for. Each is a separate hash of it, so the
/// `state` and `nonce` the issuer sees give away neither the seed nor the verifier.
struct Derived {
    state: TokenHash,
    nonce: TokenHash,
    code_verifier: TokenHash,
}

impl From<&str> for Derived {
    fn from(seed: &str) -> Self {
        let derive = |purpose| TokenHash::of(&format!("{purpose}:{seed}"));
        Self {
            state: derive("state"),
            nonce: derive("nonce"),
            code_verifier: derive("pkce"),
        }
    }
}

fn checked(callback: &Callback, pending: Option<&Secret>) -> Result<Derived, NotPending> {
    let (seed, expiry) = pending
        .ok_or(NotPending::Missing)?
        .expose()
        .split_once('.')
        .ok_or(NotPending::Unreadable)?;
    let expiry: u64 = expiry.parse().map_err(|_| NotPending::Unreadable)?;
    let derived = Derived::from(seed);
    if callback.state.as_deref().map(TokenHash::from_stored) != Some(derived.state.clone()) {
        return Err(NotPending::StateMismatch);
    }
    if unix_now() >= expiry {
        return Err(NotPending::Expired);
    }
    Ok(derived)
}

/// RFC 6749 §2.3.1 form-encodes the id and secret before Basic joins them.
fn form_encoded(text: &str) -> String {
    let mut url = Url::parse("form:").expect("a constant URL");
    url.query_pairs_mut().append_key_only(text);
    url.query().unwrap_or_default().into()
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn rejected(why: &str) -> SignInError {
    SignInError::Rejected {
        why: why.into(),
        source: None,
    }
}

fn unavailable(url: &str) -> impl Fn(Failure) -> SignInError {
    move |Failure { why, source, .. }| SignInError::Unavailable {
        url: url.into(),
        why,
        source,
    }
}

/// Why a sign-in didn't finish, for the log; show users a fixed message.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SignInError {
    /// The callback isn't for a sign-in this browser has under way; offer to
    /// start again.
    NotPending { why: NotPending },
    /// The issuer said no, with an OAuth `error` code: `access_denied` when
    /// the user declines, `invalid_client` when the secret is wrong.
    Refused {
        at: RefusedAt,
        error: String,
        description: Option<String>,
    },
    /// The issuer's endpoint at `url` gave no usable answer.
    Unavailable {
        url: String,
        why: String,
        source: Option<Cause>,
    },
    /// What the issuer sent back doesn't check out.
    Rejected { why: String, source: Option<Cause> },
    /// The OS gave no random bytes to begin with.
    NoRandomness { source: Cause },
}

/// Why a callback matches no sign-in under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotPending {
    /// The browser sent no pending cookie.
    Missing,
    /// The cookie isn't one [`Provider::begin`] wrote.
    Unreadable,
    /// The sign-in took longer than [`Provider::with_pending_for`] allows.
    Expired,
    /// The callback's `state` is absent or another sign-in's.
    StateMismatch,
}

/// Which of the issuer's endpoints refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusedAt {
    Authorisation,
    Token,
}

impl From<Error> for SignInError {
    fn from(error: Error) -> Self {
        match error {
            Error::Rejected { why, source } => Self::Rejected { why, source },
            Error::Unavailable { url, why, source } => Self::Unavailable { url, why, source },
        }
    }
}

impl fmt::Display for SignInError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPending { why } => write!(f, "no such sign-in is pending: {why}"),
            Self::Refused {
                at,
                error,
                description,
            } => {
                write!(f, "the issuer's {at} endpoint refused: {error:?}")?;
                description
                    .iter()
                    .try_for_each(|description| write!(f, " ({description:?})"))
            }
            Self::Unavailable { url, why, .. } => {
                write!(f, "the issuer at {url} is unavailable: {why}")
            }
            Self::Rejected { why, .. } => write!(f, "sign-in rejected: {why}"),
            Self::NoRandomness { .. } => f.write_str("the OS gave no random bytes"),
        }
    }
}

impl fmt::Display for NotPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "the browser sent no pending cookie",
            Self::Unreadable => "the pending cookie is unreadable",
            Self::Expired => "it has expired",
            Self::StateMismatch => "the callback's state is not this browser's",
        })
    }
}

impl fmt::Display for RefusedAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authorisation => "authorisation",
            Self::Token => "token",
        })
    }
}

impl StdError for SignInError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Unavailable { source, .. } | Self::Rejected { source, .. } => {
                fetch::source(source)
            }
            Self::NoRandomness { source } => Some(source.as_ref()),
            Self::NotPending { .. } | Self::Refused { .. } => None,
        }
    }
}
