use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Explicit, since `--all-features` enables both jsonwebtoken backends.
pub fn install_providers() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = jsonwebtoken::crypto::rust_crypto::DEFAULT_PROVIDER.install_default();
}

/// Answers every request for `path` alike, and any other with 404; gives the
/// server's base URL, which `body` is given too.
pub async fn serving(path: &str, status: u16, body: impl FnOnce(&str) -> String) -> String {
    counting(path, status, Duration::ZERO, body).await.0
}

/// [`serving`], each answer after `delay`, with the count of requests so far.
pub async fn counting(
    path: &str,
    status: u16,
    delay: Duration,
    body: impl FnOnce(&str) -> String,
) -> (String, Arc<AtomicUsize>) {
    install_providers();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let body = body(&base);
    let wanted = format!(" {path} ");
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let read = stream.read(&mut request).await.unwrap();
            counted.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(delay).await;
            let status = match String::from_utf8_lossy(&request[..read]).contains(&wanted) {
                true => status,
                false => 404,
            };
            let reply = format!(
                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.shutdown().await;
            // Closing with a request body unread would reset the connection under the reply.
            let _ = stream.read_to_end(&mut Vec::new()).await;
        }
    });
    (base, hits)
}
