//! An SMTP server on an ephemeral loopback port that says what its script
//! says and records what it was sent.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Clone)]
pub struct Script {
    pub greet: bool,
    pub extensions: Vec<&'static str>,
    pub rcpt: &'static str,
    /// `None` never answers the message's end.
    pub end_of_data: Option<&'static str>,
    pub starttls: Option<Arc<rustls::ServerConfig>>,
    pub implicit_tls: Option<Arc<rustls::ServerConfig>>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            greet: true,
            extensions: vec!["8BITMIME", "AUTH PLAIN"],
            rcpt: "250 2.1.5 ok",
            end_of_data: Some("250 2.0.0 Ok: queued as 4F2A"),
            starttls: None,
            implicit_tls: None,
        }
    }
}

/// A command as received, and whether it came over TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub line: String,
    pub encrypted: bool,
}

#[derive(Default)]
struct Record {
    commands: Vec<Command>,
    data: String,
}

pub struct Server {
    pub port: u16,
    record: Arc<Mutex<Record>>,
}

impl Server {
    pub async fn start(script: Script) -> Self {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("binds");
        let port = listener.local_addr().expect("an address").port();
        let record = Arc::new(Mutex::new(Record::default()));
        let served = record.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(serve(socket, script.clone(), served.clone()));
            }
        });
        Self { port, record }
    }

    pub fn commands(&self) -> Vec<Command> {
        self.record.lock().unwrap().commands.clone()
    }

    pub fn verbs(&self) -> Vec<String> {
        self.commands()
            .into_iter()
            .map(|command| command.line.split(' ').next().unwrap().to_ascii_uppercase())
            .collect()
    }

    pub fn data(&self) -> String {
        self.record.lock().unwrap().data.clone()
    }
}

async fn serve(socket: TcpStream, script: Script, record: Arc<Mutex<Record>>) {
    let mut stream: Box<dyn Io> = Box::new(socket);
    let mut encrypted = false;
    if let Some(config) = &script.implicit_tls {
        let Ok(tls) = tokio_rustls::TlsAcceptor::from(config.clone())
            .accept(stream)
            .await
        else {
            return;
        };
        stream = Box::new(tls);
        encrypted = true;
    }
    if !script.greet {
        std::future::pending::<()>().await;
    }
    let mut reader = BufReader::new(stream);
    if reply(&mut reader, "220 test.example.com ESMTP")
        .await
        .is_err()
    {
        return;
    }
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let command = line.trim_end().to_owned();
        let verb = command.split(' ').next().unwrap_or("").to_ascii_uppercase();
        record.lock().unwrap().commands.push(Command {
            line: command,
            encrypted,
        });
        let answer = match verb.as_str() {
            "EHLO" => {
                let mut lines = vec!["test.example.com"];
                lines.extend(&script.extensions);
                if script.starttls.is_some() && !encrypted {
                    lines.push("STARTTLS");
                }
                let last = lines.len() - 1;
                let answer = lines
                    .iter()
                    .enumerate()
                    .map(|(i, text)| format!("250{}{text}", if i == last { ' ' } else { '-' }))
                    .collect::<Vec<_>>()
                    .join("\r\n");
                reply(&mut reader, &answer).await
            }
            "STARTTLS" => {
                let Some(config) = &script.starttls else {
                    let _ = reply(&mut reader, "502 5.5.1 not offered").await;
                    continue;
                };
                if reply(&mut reader, "220 2.0.0 ready").await.is_err() {
                    return;
                }
                let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
                let Ok(tls) = acceptor.accept(reader.into_inner()).await else {
                    return;
                };
                reader = BufReader::new(Box::new(tls));
                encrypted = true;
                Ok(())
            }
            "AUTH" => reply(&mut reader, "235 2.7.0 Authentication successful").await,
            "MAIL" => reply(&mut reader, "250 2.1.0 ok").await,
            "RCPT" => reply(&mut reader, script.rcpt).await,
            "DATA" => {
                if reply(&mut reader, "354 end with <CRLF>.<CRLF>")
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) if line == ".\r\n" => break,
                        Ok(_) => record.lock().unwrap().data.push_str(&line),
                    }
                }
                match script.end_of_data {
                    Some(answer) => reply(&mut reader, answer).await,
                    None => std::future::pending().await,
                }
            }
            "QUIT" => {
                let _ = reply(&mut reader, "221 2.0.0 bye").await;
                return;
            }
            _ => reply(&mut reader, "502 5.5.2 unknown").await,
        };
        if answer.is_err() {
            return;
        }
    }
}

async fn reply(reader: &mut BufReader<Box<dyn Io>>, text: &str) -> std::io::Result<()> {
    let stream = reader.get_mut();
    stream.write_all(format!("{text}\r\n").as_bytes()).await?;
    stream.flush().await
}
