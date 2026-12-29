//! A fake issuer for tests, serving discovery, authorise, token and JWKS
//! endpoints over HTTP on loopback.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::Url;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use wslib_secret::{Secret, TokenHash};

use crate::sign_in::unix_now;
use crate::{Callback, ClientAuth, Discovered};

const DISCOVERY: &str = "/.well-known/openid-configuration";
const CLIENT_ID: &str = "the-client";
const CLIENT_SECRET: &str = "a+secret/with %:signs";
/// `CLIENT_ID` and `CLIENT_SECRET`, form-encoded, joined and in base64.
const BASIC: &str = "Basic dGhlLWNsaWVudDphJTJCc2VjcmV0JTJGd2l0aCslMjUlM0FzaWducw==";
const PUBLIC_CLIENT_ID: &str = "the-public-client";

struct Key {
    kid: &'static str,
    private: &'static [u8],
    jwk: &'static str,
}

const KEYS: [Key; 2] = [
    Key {
        kid: "a",
        private: include_bytes!("testing/keys/a.der"),
        jwk: include_str!("testing/keys/a.jwk.json"),
    },
    Key {
        kid: "b",
        private: include_bytes!("testing/keys/b.der"),
        jwk: include_str!("testing/keys/b.jwk.json"),
    },
];

/// An OIDC issuer on a loopback port, with one confidential and one public
/// client, until it is dropped. Its signing keys are published with this
/// crate, so nothing real may trust it. Signing needs the app's jsonwebtoken
/// `CryptoProvider`, as verifying does.
pub struct FakeIssuer {
    endpoints: Discovered,
    state: Arc<Mutex<State>>,
    serving: JoinHandle<()>,
}

struct State {
    endpoints: Discovered,
    discovery: Option<String>,
    key: usize,
    claims: Map<String, Value>,
    refusing: Option<String>,
    down: bool,
    codes_issued: usize,
    grants: HashMap<String, Grant>,
}

struct Grant {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    nonce: Option<String>,
}

impl FakeIssuer {
    /// Listens on a free port and signs everyone in as `sub` `user-1`; needs a
    /// tokio runtime.
    pub async fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let issuer = format!("http://{}", listener.local_addr()?);
        let endpoints = Discovered::new(
            &issuer,
            format!("{issuer}/authorise"),
            format!("{issuer}/token"),
            format!("{issuer}/keys"),
            ClientAuth::Post,
        );
        let state = Arc::new(Mutex::new(State {
            endpoints: endpoints.clone(),
            discovery: None,
            key: 0,
            claims: Map::new(),
            refusing: None,
            down: false,
            codes_issued: 0,
            grants: HashMap::new(),
        }));
        let shared = state.clone();
        let serving = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, shared.clone()));
            }
        });
        Ok(Self {
            endpoints,
            state,
            serving,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.endpoints.issuer
    }

    /// The client that must send [`Self::client_secret`], by post or basic.
    pub fn client_id(&self) -> &str {
        CLIENT_ID
    }

    pub fn client_secret(&self) -> Secret {
        CLIENT_SECRET.into()
    }

    /// The client that has no secret.
    pub fn public_client_id(&self) -> &str {
        PUBLIC_CLIENT_ID
    }

    /// What [`discover`](crate::discover) finds here, without the request.
    pub fn discovered(&self) -> Discovered {
        self.endpoints.clone()
    }

    /// Puts `claims`, a JSON object, in each ID token from now on. They
    /// replace the issuer's own of the same name, so `{"nonce": "wrong"}` or
    /// `{"aud": "another"}` makes a token to refuse.
    ///
    /// # Panics
    ///
    /// If `claims` is not an object.
    pub fn sign_in_as(&self, claims: Value) {
        let Value::Object(claims) = claims else {
            panic!("the claims must be a JSON object, not {claims}");
        };
        self.state().claims = claims;
    }

    /// Answers the next authorise request with `error`, such as `access_denied`.
    pub fn refuse_next(&self, error: impl Into<String>) {
        self.state().refusing = Some(error.into());
    }

    /// Answers `body` in place of its discovery document from now on, so
    /// `<html>` or `{}` is not OIDC.
    pub fn discovery_answers(&self, body: impl Into<String>) {
        self.state().discovery = Some(body.into());
    }

    /// Signs with the other of its two keys, and serves only that one. A
    /// sign-in follows at once; [`Verifier::verify`](crate::Verifier::verify)
    /// waits out its `with_refetch_after`.
    pub fn rotate_key(&self) {
        self.state().key ^= 1;
    }

    /// Hangs up on every request until [`Self::come_up`].
    pub fn go_down(&self) {
        self.state().down = true;
    }

    pub fn come_up(&self) {
        self.state().down = false;
    }

    /// Plays the browser: opens an authorisation URL and gives the callback
    /// the issuer redirects to.
    ///
    /// # Panics
    ///
    /// If the issuer doesn't redirect: it is down, or the request is wrong,
    /// and the message has its answer.
    pub async fn visit(&self, url: &str) -> Callback {
        let target = url
            .strip_prefix(self.issuer())
            .unwrap_or_else(|| panic!("{url} is not at this issuer"));
        let answer = self.get(target).await.expect("the fake issuer answers");
        let location = answer
            .lines()
            .find_map(|line| line.strip_prefix("location: "))
            .unwrap_or_else(|| panic!("the fake issuer did not redirect: {answer}"));
        let location = Url::parse(location).expect("the redirect is a URL");
        let mut query = pairs(&location);
        Callback {
            state: query.remove("state"),
            code: query.remove("code"),
            error: query.remove("error"),
            error_description: query.remove("error_description"),
        }
    }

    async fn get(&self, target: &str) -> io::Result<String> {
        let mut stream = TcpStream::connect(self.issuer().trim_start_matches("http://")).await?;
        stream
            .write_all(format!("GET {target} HTTP/1.1\r\n\r\n").as_bytes())
            .await?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await?;
        Ok(answer)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }
}

impl Drop for FakeIssuer {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn pairs(url: &Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

struct Request {
    path: String,
    /// The form's fields, or without a body the query's.
    params: HashMap<String, String>,
    authorisation: Option<String>,
}

impl Request {
    async fn read(stream: &mut TcpStream) -> io::Result<Self> {
        let mut stream = BufReader::new(stream);
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).await?;
            if line.trim_end().is_empty() {
                break;
            }
            head.push(line);
        }
        let header = |wanted: &str| {
            head.iter().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case(wanted).then(|| value.trim())
            })
        };
        let length = header("content-length").and_then(|length| length.parse().ok());
        let mut body = vec![0; length.unwrap_or(0)];
        stream.read_exact(&mut body).await?;

        let target = head.first().and_then(|line| line.split(' ').nth(1));
        let mut url = Url::parse("http://fake")
            .and_then(|base| base.join(target.unwrap_or_default()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if !body.is_empty() {
            url.set_query(Some(&String::from_utf8_lossy(&body)));
        }
        Ok(Self {
            path: url.path().into(),
            params: pairs(&url),
            authorisation: header("authorization").map(String::from),
        })
    }

    fn param(&self, name: &str) -> &str {
        self.params.get(name).map_or("", String::as_str)
    }
}

struct Answer {
    status: u16,
    location: Option<Url>,
    body: String,
}

impl Answer {
    fn text(status: u16, body: String) -> Self {
        Self {
            status,
            location: None,
            body,
        }
    }

    fn json(status: u16, body: Value) -> Self {
        Self::text(status, body.to_string())
    }
}

async fn serve(mut stream: TcpStream, state: Arc<Mutex<State>>) {
    if lock(&state).down {
        return;
    }
    let Ok(request) = Request::read(&mut stream).await else {
        return;
    };
    let Answer {
        status,
        location,
        body,
    } = lock(&state).answer(&request);
    let location = location.map_or_else(String::new, |url| format!("location: {url}\r\n"));
    let reply = format!(
        "HTTP/1.1 {status} X\r\n{location}content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    drop(stream.write_all(reply.as_bytes()).await);
}

impl State {
    fn answer(&mut self, request: &Request) -> Answer {
        match request.path.as_str() {
            DISCOVERY if let Some(body) = &self.discovery => Answer::text(200, body.clone()),
            DISCOVERY => Answer::json(
                200,
                json!({
                    "issuer": self.endpoints.issuer,
                    "authorization_endpoint": self.endpoints.authorisation_endpoint,
                    "token_endpoint": self.endpoints.token_endpoint,
                    "jwks_uri": self.endpoints.jwks_uri,
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "token_endpoint_auth_methods_supported":
                        ["client_secret_post", "client_secret_basic"],
                }),
            ),
            "/authorise" => self.authorise(request),
            "/token" => self.token(request),
            "/keys" => {
                let jwk: Value = serde_json::from_str(KEYS[self.key].jwk).expect("a JWK");
                Answer::json(200, json!({ "keys": [jwk] }))
            }
            path => Answer::json(404, json!({ "error": format!("nothing is at {path}") })),
        }
    }

    fn authorise(&mut self, request: &Request) -> Answer {
        let wrong = |what| Answer::json(400, json!({ "error": format!("wrong {what}") }));
        if ![CLIENT_ID, PUBLIC_CLIENT_ID].contains(&request.param("client_id")) {
            return wrong("client_id");
        }
        let Ok(mut location) = Url::parse(request.param("redirect_uri")) else {
            return wrong("redirect_uri");
        };
        if request.param("response_type") != "code" {
            return wrong("response_type");
        }
        if request.param("code_challenge_method") != "S256" {
            return wrong("code_challenge_method");
        }
        if !request.param("scope").split(' ').any(|s| s == "openid") {
            return wrong("scope");
        }
        location
            .query_pairs_mut()
            .append_pair("state", request.param("state"));
        if let Some(error) = self.refusing.take() {
            location
                .query_pairs_mut()
                .append_pair("error", &error)
                .append_pair("error_description", "the fake issuer was told to refuse");
        } else {
            self.codes_issued += 1;
            let code = format!("code-{}", self.codes_issued);
            location.query_pairs_mut().append_pair("code", &code);
            self.grants.insert(
                code,
                Grant {
                    client_id: request.param("client_id").into(),
                    redirect_uri: request.param("redirect_uri").into(),
                    code_challenge: request.param("code_challenge").into(),
                    nonce: request.params.get("nonce").cloned(),
                },
            );
        }
        Answer {
            status: 302,
            location: Some(location),
            body: String::new(),
        }
    }

    fn token(&mut self, request: &Request) -> Answer {
        let known = match request.param("client_id") {
            CLIENT_ID => {
                request.param("client_secret") == CLIENT_SECRET
                    || request.authorisation.as_deref() == Some(BASIC)
            }
            id => id == PUBLIC_CLIENT_ID,
        };
        if !known {
            return Answer::json(401, json!({ "error": "invalid_client" }));
        }
        let grant = self.grants.remove(request.param("code")).filter(|grant| {
            request.param("grant_type") == "authorization_code"
                && request.param("client_id") == grant.client_id
                && request.param("redirect_uri") == grant.redirect_uri
                && TokenHash::of(request.param("code_verifier")).as_str() == grant.code_challenge
        });
        match grant {
            Some(grant) => Answer::json(
                200,
                json!({
                    "access_token": "a-fake-access-token",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "id_token": self.id_token(&grant),
                }),
            ),
            None => Answer::json(400, json!({ "error": "invalid_grant" })),
        }
    }

    fn id_token(&self, grant: &Grant) -> String {
        let now = unix_now();
        let mut claims = json!({
            "iss": self.endpoints.issuer,
            "aud": grant.client_id,
            "sub": "user-1",
            "iat": now,
            "exp": now + 600,
            "nonce": grant.nonce,
        });
        for (name, value) in &self.claims {
            claims[name] = value.clone();
        }
        let key = &KEYS[self.key];
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(key.kid.into());
        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_rsa_der(key.private))
            .expect("the fake issuer signs")
    }
}
