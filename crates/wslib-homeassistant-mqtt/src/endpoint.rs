use std::convert::Infallible;
use std::error::Error;

use wslib_secret::Secret;

/// A broker to connect to.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<Secret>,
    /// TLS, through the session's `wslib_tls::Outbound`.
    pub tls: bool,
}

impl Endpoint {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            username: None,
            password: None,
            tls: false,
        }
    }

    pub fn credentials(mut self, username: impl Into<String>, password: Secret) -> Self {
        self.username = Some(username.into());
        self.password = Some(password);
        self
    }

    pub fn tls(mut self, tls: bool) -> Self {
        self.tls = tls;
        self
    }
}

/// Where the broker is, asked again before every connect.
///
/// An [`Endpoint`] is always itself; a closure returning a future of one is asked each time.
pub trait Resolve: Send + 'static {
    type Error: Error + Send + Sync + 'static;

    fn resolve(&mut self) -> impl Future<Output = Result<Endpoint, Self::Error>> + Send + 'static;
}

impl Resolve for Endpoint {
    type Error = Infallible;

    fn resolve(&mut self) -> impl Future<Output = Result<Endpoint, Infallible>> + Send + 'static {
        std::future::ready(Ok(self.clone()))
    }
}

impl<F, Fut, E> Resolve for F
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<Endpoint, E>> + Send + 'static,
    E: Error + Send + Sync + 'static,
{
    type Error = E;

    fn resolve(&mut self) -> impl Future<Output = Result<Endpoint, E>> + Send + 'static {
        self()
    }
}
