use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use axum_server::accept::DefaultAcceptor;
use axum_server::{AddrListener, Address, Handle, Server};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tower::util::MapRequestLayer;
use wslib_host::PeerCredentials;

use crate::bounded::{
    AcceptError, Bounds, OnAcceptError, Permitted, backed_off, made_bound, permit,
};
use crate::deciding::Deciding;
use crate::{ServeError, Served, app, head_within, until_stopped};

/// A bound Unix socket held to its [`Bounds`]. One [`bind`](Self::bind) made is
/// unlinked when it is dropped, as serving does when it ends, while the path
/// still holds that socket.
pub struct LocalSocket {
    listener: UnixListener,
    path: PathBuf,
    bound: Option<(u64, u64)>,
    replaced_stale: bool,
    permits: Arc<Semaphore>,
    on_accept_error: OnAcceptError,
    pub(crate) bounds: Bounds,
}

impl LocalSocket {
    /// Bind `path` with permissions `mode`, first removing a socket there that
    /// nobody answers on. Anything else at `path`, or a live server, is refused.
    /// The socket is never at `path` with any other permissions. Binding needs a
    /// Tokio runtime; refusing a path does not.
    ///
    /// `mode` sets the socket file's permissions only; whether a uid or group
    /// can connect also depends on the socket's group and its directory, which
    /// are the caller's to arrange.
    pub fn bind(path: impl AsRef<Path>, mode: u32, bounds: Bounds) -> io::Result<Self> {
        let path = path.as_ref();
        if path.as_os_str().as_bytes().first().is_none_or(|&b| b == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a local socket is bound at a non-empty path, not in the abstract namespace",
            ));
        }
        fits_sun_path(path)?;
        let replaced_stale = clear_stale_socket(path)?;

        // Bound in a private directory and linked into place, so the socket is
        // never reachable with the umask's permissions, and the link fails
        // rather than replace whatever got to `path` first.
        let staging = Staging::beside(path)?;
        let staged = staging.0.join("s");
        fits_sun_path(&staged)?;
        let listener = UnixListener::bind(&staged)?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))?;
        std::fs::hard_link(&staged, path)?;
        let mut socket = Self::holding(listener, path.to_path_buf(), identity(path), bounds);
        socket.replaced_stale = replaced_stale;
        Ok(socket)
    }

    /// Hold a socket the caller bound at a path. It is never unlinked, even
    /// when serving ends.
    pub fn from_listener(listener: UnixListener, bounds: Bounds) -> io::Result<Self> {
        let path = listener
            .local_addr()?
            .as_pathname()
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the socket is bound at no path",
                )
            })?;
        Ok(Self::holding(listener, path, None, bounds))
    }

    fn holding(
        listener: UnixListener,
        path: PathBuf,
        bound: Option<(u64, u64)>,
        bounds: Bounds,
    ) -> Self {
        Self {
            listener,
            path,
            bound,
            replaced_stale: false,
            permits: Arc::new(Semaphore::new(bounds.connections)),
            on_accept_error: Box::new(drop),
            bounds,
        }
    }

    /// As [`Listener::on_accept_error`](crate::Listener::on_accept_error).
    pub fn on_accept_error(mut self, on: impl Fn(AcceptError) + Send + Sync + 'static) -> Self {
        self.on_accept_error = Box::new(on);
        self
    }

    /// Whether [`bind`](Self::bind) removed a socket nobody answered on, such
    /// as a killed server leaves behind.
    pub fn replaced_stale(&self) -> bool {
        self.replaced_stale
    }

    /// The path bound.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for LocalSocket {
    fn drop(&mut self) {
        if self.bound.is_some() && identity(&self.path) == self.bound {
            std::fs::remove_file(&self.path).ok();
        }
    }
}

fn fits_sun_path(path: &Path) -> io::Result<()> {
    const SUN_PATH: usize =
        size_of::<libc::sockaddr_un>() - std::mem::offset_of!(libc::sockaddr_un, sun_path);
    let length = path.as_os_str().len();
    if length < SUN_PATH {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "{} is {length} bytes; sun_path holds at most {}",
            path.display(),
            SUN_PATH - 1
        ),
    ))
}

fn identity(path: &Path) -> Option<(u64, u64)> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

// Only a refused connection means nobody is home: binding over a live socket
// would steal it from the server answering there. True if there was one to
// remove.
fn clear_stale_socket(path: &Path) -> io::Result<bool> {
    let found = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        found => found?,
    };
    if !found.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "something that is not a socket is at the path",
        ));
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "a server is answering on the socket",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path).map(|()| true)
        }
        Err(e) => Err(e),
    }
}

/// A `0700` directory beside a socket's path, removed with what is in it.
struct Staging(PathBuf);

impl Staging {
    fn beside(path: &Path) -> io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let mut taken = io::Error::from(io::ErrorKind::AlreadyExists);
        for _ in 0..64 {
            let next = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = path.with_file_name(format!(".{}.{next}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                // One a killed process of the same pid left behind.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => taken = e,
                Err(e) => return Err(e),
            }
        }
        Err(taken)
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// A local peer: who connected, as the kernel recorded it.
#[derive(Clone)]
pub struct Credentialled(PeerCredentials);

impl Address for Credentialled {
    type Stream = Permitted<UnixStream>;
    type Listener = LocalSocket;
}

impl axum::extract::connect_info::Connected<Credentialled> for PeerCredentials {
    fn connect_info(peer: Credentialled) -> Self {
        peer.0
    }
}

impl AddrListener<Permitted<UnixStream>, Credentialled> for LocalSocket {
    async fn bind_to(_: Credentialled) -> io::Result<Self> {
        Err(made_bound())
    }

    async fn accept_stream(&self) -> io::Result<(Permitted<UnixStream>, Credentialled)> {
        let permit = permit(&self.permits).await;
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => match wslib_host::peer_credentials(&stream) {
                    Ok(peer) => return Ok((Permitted { stream, permit }, Credentialled(peer))),
                    Err(e) => (self.on_accept_error)(AcceptError::Credentials(e)),
                },
                Err(e) => backed_off(e, &self.on_accept_error).await,
            }
        }
    }

    fn get_local_addr(&self) -> io::Result<Credentialled> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a local socket is named by its path",
        ))
    }
}

/// Serve `router` over http/1.1 on `socket` until `stop` completes and it has
/// drained. Handlers get the peer's credentials as `ConnectInfo<PeerCredentials>`
/// and as `Extension<PeerCredentials>`, which a router also served over TCP can
/// take as `Option<Extension<PeerCredentials>>`.
pub async fn serve_local(
    socket: LocalSocket,
    router: Router,
    stop: impl Future<Output = ()>,
) -> Result<Served, ServeError> {
    let bounds = socket.bounds;
    let handle = Handle::<Credentialled>::new();
    let mut server = Server::from_listener(socket)
        .acceptor(Deciding::http1_within(DefaultAcceptor::new(), bounds.head))
        .handle(handle.clone());
    head_within(server.http_builder(), bounds.head);
    let router = router.layer(MapRequestLayer::new(with_credentials));
    let serving = server.serve(app::<PeerCredentials>(router));
    until_stopped(serving, handle, stop, bounds.grace).await
}

fn with_credentials(mut request: Request<Body>) -> Request<Body> {
    if let Some(&ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<PeerCredentials>>() {
        request.extensions_mut().insert(peer);
    }
    request
}
