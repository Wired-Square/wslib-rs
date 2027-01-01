mod server;

use std::error::Error;
use std::time::Duration;

use wslib_secret::Secret;

use self::server::{Script, Server};
use crate::{
    ConfigErrorKind, Failure, Mailbox, Mailer, Message, MessageBuilder, MessageErrorKind, Mode,
    SendError, Sent,
};

const BOUND: Duration = Duration::from_secs(5);

fn mailer(url: &str) -> Mailer {
    Mailer::from_url(&Secret::new(url))
        .expect("a mailer")
        .connect_timeout(Duration::from_secs(2))
        .exchange_timeout(Duration::from_secs(2))
}

fn refusal(url: &str) -> ConfigErrorKind {
    Mailer::from_url(&Secret::new(url))
        .expect_err("refused")
        .kind()
}

async fn send(mailer: &Mailer, message: &Message) -> Result<Sent, SendError> {
    tokio::time::timeout(BOUND, mailer.send(message))
        .await
        .expect("an answer within the bound")
}

fn message() -> MessageBuilder {
    Message::builder()
        .from("Pump House <noreply@example.com>")
        .to("alex@example.org")
        .subject("Your sign-in link")
        .text("Follow the link to sign in.")
}

fn formatted(message: &Message) -> String {
    String::from_utf8(message.inner.formatted()).expect("ASCII")
}

fn unaddressed() -> MessageBuilder {
    Message::builder()
        .from("noreply@example.com")
        .text("Follow the link to sign in.")
}

/// A header's value from a message's text, its folded lines joined.
fn header(data: &str, name: &str) -> String {
    let headers = data.split("\r\n\r\n").next().unwrap().replace("\r\n ", " ");
    let prefix = format!("{name}: ");
    let line = headers.split("\r\n").find(|line| line.starts_with(&prefix));
    line.expect(name)[prefix.len()..].to_owned()
}

/// The text of each `=?utf-8?b?...?=` word, joined, as a reader shows it.
fn decode_words(value: &str) -> String {
    use base64::Engine as _;
    value
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("=?utf-8?b?")?.strip_suffix("?="))
        .map(|encoded| {
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap()
        })
        .map(|bytes| String::from_utf8(bytes).unwrap())
        .collect()
}

/// A mailbox header's name and address as a reader shows them, encoded words decoded.
fn read_mailbox(value: &str) -> (String, String) {
    if value.starts_with("=?") {
        let (words, address) = value.rsplit_once(" <").expect("a named mailbox");
        (
            decode_words(words),
            address.trim_end_matches('>').to_owned(),
        )
    } else {
        let read: lettre::message::Mailbox = value.parse().expect("a mailbox");
        (read.name.unwrap_or_default(), read.email.to_string())
    }
}

#[tokio::test]
async fn a_display_name_with_address_syntax_is_carried_as_a_name() {
    // The first is quoted and escaped, the second RFC 2047-encoded.
    for name in [r#"Night "Ops" \ Team"#, "Ops, Night <shift> @ desk: A"] {
        let server = Server::start(Script::default()).await;
        let message = unaddressed()
            .from(Mailbox::named(name, "noreply@example.com"))
            .to(Mailbox::named(name, "alex@example.org"))
            .build()
            .unwrap();
        send(
            &mailer(&format!("smtp://127.0.0.1:{}", server.port)),
            &message,
        )
        .await
        .expect("sent");
        let rcpts: Vec<String> = server
            .commands()
            .into_iter()
            .map(|command| command.line)
            .filter(|line| line.starts_with("RCPT"))
            .collect();
        assert_eq!(rcpts, ["RCPT TO:<alex@example.org>"], "{name}");
        for (field, address) in [("From", "noreply@example.com"), ("To", "alex@example.org")] {
            let read = read_mailbox(&header(&server.data(), field));
            assert_eq!(read, (name.to_owned(), address.to_owned()), "{field}");
        }
    }
}

#[tokio::test]
async fn a_non_ascii_name_is_rfc_2047_encoded_and_reads_back() {
    let server = Server::start(Script::default()).await;
    let message = unaddressed()
        .to(Mailbox::named("Zoë Ångström, Ūnion", "alex@example.org"))
        .build()
        .unwrap();
    send(
        &mailer(&format!("smtp://127.0.0.1:{}", server.port)),
        &message,
    )
    .await
    .expect("sent");
    let to = header(&server.data(), "To");
    assert!(
        to.starts_with("=?utf-8?b?") && to.ends_with(" <alex@example.org>"),
        "{to}"
    );
    assert_eq!(decode_words(&to), "Zoë Ångström, Ūnion");
}

#[test]
fn an_empty_or_whitespace_name_is_the_bare_address() {
    for to in [
        Mailbox::named("", "alex@example.org"),
        Mailbox::named(" \t ", "alex@example.org"),
        Mailbox::new("alex@example.org"),
        Mailbox::from(r#""" <alex@example.org>"#),
    ] {
        let message = unaddressed().to(to.clone()).build().unwrap();
        assert_eq!(
            header(&formatted(&message), "To"),
            "alex@example.org",
            "{to:?}"
        );
    }
}

#[test]
fn a_line_break_in_a_display_name_is_refused() {
    for name in ["Ops\r\nBcc: x@example.org", "Ops\n", "Ops\r"] {
        let error = unaddressed()
            .to(Mailbox::named(name, "alex@example.org"))
            .build()
            .unwrap_err();
        assert_eq!(
            (error.kind(), error.field()),
            (MessageErrorKind::LineBreak, "To")
        );
    }
}

#[test]
fn the_address_of_a_named_mailbox_is_validated_as_a_bare_one() {
    for address in [
        "not an address",
        "Ops <alex@example.org>",
        "alex@example.org\r\n",
    ] {
        let named = unaddressed()
            .to(Mailbox::named("Ops", address))
            .build()
            .unwrap_err();
        let bare = unaddressed().to(Mailbox::new(address)).build().unwrap_err();
        assert_eq!(named.kind(), bare.kind(), "{address}");
        assert!(matches!(
            named.kind(),
            MessageErrorKind::Address | MessageErrorKind::LineBreak
        ));
    }
}

#[test]
fn each_mode_has_its_default_port() {
    assert_eq!(mailer("smtp://127.0.0.1").port, 25);
    assert_eq!(mailer("smtp://127.0.0.1").mode(), Mode::Plain);
    assert_eq!(mailer("smtp://127.0.0.1:2525").port, 2525);
}

#[test]
fn opportunistic_tls_is_refused() {
    assert_eq!(
        refusal("smtp://mail.example.com?tls=opportunistic"),
        ConfigErrorKind::Opportunistic
    );
}

#[test]
fn credentials_over_plain_go_only_to_a_loopback_address() {
    for url in [
        "smtp://user:pw@mail.example.com",
        "smtp://user:pw@localhost",
        "smtp://user:pw@192.0.2.1",
    ] {
        assert_eq!(refusal(url), ConfigErrorKind::CredentialsInClear, "{url}");
    }
    for url in ["smtp://user:pw@127.0.0.1", "smtp://user:pw@[::1]:2525"] {
        assert!(mailer(url).credentials.is_some(), "{url}");
    }
}

#[test]
fn an_ipv6_host_is_dialled_without_its_brackets() {
    assert_eq!(mailer("smtp://[::1]").host, "::1");
}

#[test]
fn a_url_that_is_not_one_of_the_three_forms_is_refused() {
    for (url, kind) in [
        ("not a url", ConfigErrorKind::Unparsable),
        ("http://mail.example.com", ConfigErrorKind::Scheme),
        (
            "smtp://mail.example.com?tls=yes",
            ConfigErrorKind::Parameter,
        ),
        (
            "smtp://mail.example.com?port=25",
            ConfigErrorKind::Parameter,
        ),
        (
            "smtps://mail.example.com?tls=required",
            ConfigErrorKind::Parameter,
        ),
        (
            "smtp://mail.example.com?tls=required&tls=required",
            ConfigErrorKind::Parameter,
        ),
        ("smtp://mail.example.com#x", ConfigErrorKind::Parameter),
        ("smtp://", ConfigErrorKind::NoHost),
        ("smtp://user@127.0.0.1", ConfigErrorKind::Credentials),
        ("smtp://:pw@127.0.0.1", ConfigErrorKind::Credentials),
        ("smtp://user:%FF@127.0.0.1", ConfigErrorKind::Credentials),
    ] {
        assert_eq!(refusal(url), kind, "{url}");
    }
}

#[test]
fn credentials_are_percent_decoded() {
    let mailer = mailer("smtp://me%40example.com:p%23ss@127.0.0.1");
    let (user, password) = mailer.credentials.expect("credentials");
    assert_eq!(user, "me@example.com");
    assert_eq!(password.expose(), "p#ss");
}

#[test]
fn neither_a_refusal_nor_the_mailer_shows_the_password() {
    let error = Mailer::from_url(&Secret::new("smtp://user:hunter2@mail.example.com")).unwrap_err();
    assert!(!format!("{error} {error:?}").contains("hunter2"));
    let mailer = mailer("smtp://user:hunter2@127.0.0.1");
    assert!(!format!("{mailer:?}").contains("hunter2"));
}

#[cfg(not(feature = "tls"))]
#[test]
fn a_tls_url_without_the_tls_feature_is_refused_when_built() {
    for url in [
        "smtps://mail.example.com",
        "smtp://mail.example.com?tls=required",
    ] {
        assert_eq!(refusal(url), ConfigErrorKind::TlsNotBuilt, "{url}");
    }
}

#[tokio::test]
async fn plain_mode_sends_no_starttls_even_when_the_server_offers_it() {
    let server = Server::start(Script {
        starttls: Some(tls::server_config(&tls::authority())),
        ..Script::default()
    })
    .await;
    let sent = send(
        &mailer(&format!("smtp://127.0.0.1:{}", server.port)),
        &message().build().unwrap(),
    )
    .await
    .expect("sent");
    assert_eq!(sent.reply.code, 250);
    assert!(!server.verbs().contains(&"STARTTLS".to_owned()));
    assert!(server.commands().iter().all(|command| !command.encrypted));
}

#[tokio::test]
async fn send_returns_the_servers_reply_and_the_message_id() {
    let server = Server::start(Script::default()).await;
    let message = message().build().unwrap();
    let sent = send(
        &mailer(&format!("smtp://127.0.0.1:{}", server.port)),
        &message,
    )
    .await
    .expect("sent");
    assert_eq!(sent.reply.code, 250);
    assert_eq!(sent.reply.text, "2.0.0 Ok: queued as 4F2A");
    assert_eq!(sent.message_id, message.message_id());
    assert!(
        server
            .data()
            .contains(&format!("Message-ID: {}", message.message_id()))
    );
    assert_eq!(server.verbs(), ["EHLO", "MAIL", "RCPT", "DATA", "QUIT"]);
}

#[tokio::test]
async fn credentials_over_plain_to_loopback_are_sent() {
    let server = Server::start(Script::default()).await;
    let url = format!("smtp://user:pw@127.0.0.1:{}", server.port);
    send(&mailer(&url), &message().build().unwrap())
        .await
        .expect("sent");
    assert_eq!(
        server.verbs(),
        ["EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"]
    );
}

#[tokio::test]
async fn the_url_path_names_the_ehlo_host() {
    let server = Server::start(Script::default()).await;
    let url = format!("smtp://127.0.0.1:{}/app.example.com", server.port);
    send(&mailer(&url), &message().build().unwrap())
        .await
        .expect("sent");
    assert_eq!(server.commands()[0].line, "EHLO app.example.com");
}

#[tokio::test]
async fn a_5xx_is_refused_with_the_servers_reply_and_lettres_error_as_source() {
    let server = Server::start(Script {
        rcpt: "550 5.1.1 no such user",
        ..Script::default()
    })
    .await;
    let error = send(
        &mailer(&format!("smtp://127.0.0.1:{}", server.port)),
        &message().build().unwrap(),
    )
    .await
    .expect_err("refused");
    assert_eq!(error.failure(), Failure::Refused);
    let reply = error.reply().expect("a reply");
    assert_eq!(
        (reply.code, reply.text.as_str()),
        (550, "5.1.1 no such user")
    );
    assert!(!error.to_string().contains("no such user"));
    let source = error.source().expect("a source");
    assert!(source.is::<lettre::transport::smtp::Error>());
    assert!(!server.verbs().contains(&"DATA".to_owned()));
}

#[tokio::test]
async fn a_4xx_is_deferred_with_the_servers_reply() {
    let server = Server::start(Script {
        end_of_data: Some("451 4.3.0 try again later"),
        ..Script::default()
    })
    .await;
    let error = send(
        &mailer(&format!("smtp://127.0.0.1:{}", server.port)),
        &message().build().unwrap(),
    )
    .await
    .expect_err("deferred");
    assert_eq!(error.failure(), Failure::Deferred);
    assert_eq!(error.reply().map(|reply| reply.code), Some(451));
}

#[tokio::test]
async fn a_refused_connection_is_a_transport_failure() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let error = send(
        &mailer(&format!("smtp://127.0.0.1:{port}")),
        &message().build().unwrap(),
    )
    .await
    .expect_err("no server");
    assert_eq!(error.failure(), Failure::Transport);
    assert!(error.reply().is_none() && !error.is_timeout());
}

#[tokio::test]
async fn a_server_that_never_greets_times_out_at_connect() {
    let server = Server::start(Script {
        greet: false,
        ..Script::default()
    })
    .await;
    let mailer = mailer(&format!("smtp://127.0.0.1:{}", server.port))
        .connect_timeout(Duration::from_millis(200));
    let error = send(&mailer, &message().build().unwrap())
        .await
        .expect_err("timed out");
    assert!(error.is_timeout());
    assert_eq!(error.failure(), Failure::Transport);
    assert!(error.source().unwrap().is::<tokio::time::error::Elapsed>());
}

#[tokio::test]
async fn a_server_that_never_answers_the_message_times_out_in_the_exchange() {
    let server = Server::start(Script {
        end_of_data: None,
        ..Script::default()
    })
    .await;
    let mailer = mailer(&format!("smtp://127.0.0.1:{}", server.port))
        .exchange_timeout(Duration::from_millis(200));
    let error = send(&mailer, &message().build().unwrap())
        .await
        .expect_err("timed out");
    assert!(error.is_timeout());
    assert!(error.to_string().contains("did not take the mail"));
}

#[tokio::test]
async fn the_envelope_sender_is_mail_from_and_bcc_is_in_the_envelope_alone() {
    let server = Server::start(Script::default()).await;
    let message = message()
        .cc("Ops <ops@example.org>")
        .bcc("audit@example.org")
        .envelope_sender("bounces+42@example.com")
        .build()
        .unwrap();
    send(
        &mailer(&format!("smtp://127.0.0.1:{}", server.port)),
        &message,
    )
    .await
    .expect("sent");
    let lines: Vec<String> = server
        .commands()
        .into_iter()
        .map(|command| command.line)
        .collect();
    assert!(lines.contains(&"MAIL FROM:<bounces+42@example.com>".to_owned()));
    for rcpt in ["alex@example.org", "ops@example.org", "audit@example.org"] {
        assert!(lines.contains(&format!("RCPT TO:<{rcpt}>")), "{rcpt}");
    }
    let data = server.data();
    assert!(data.contains("From: \"Pump House\" <noreply@example.com>"));
    assert!(!data.contains("audit@example.org"));
    assert!(!data.to_ascii_lowercase().contains("bcc:"));
}

#[test]
fn a_line_break_in_any_address_header_subject_or_attachment_name_is_refused() {
    type Inject = fn(MessageBuilder) -> MessageBuilder;
    let cases: [(&str, Inject); 9] = [
        ("From", |m| m.from("a@example.com\r\nBcc: x@example.org")),
        ("To", |m| m.to("b@example.org\nBcc: x@example.org")),
        ("Cc", |m| m.cc("c@example.org\r")),
        ("Bcc", |m| m.bcc("d@example.org\n")),
        ("Reply-To", |m| m.reply_to("e@example.org\r\n")),
        ("envelope sender", |m| {
            m.envelope_sender("f@example.org\r\n")
        }),
        ("Subject", |m| m.subject("Hi\r\nBcc: x@example.org")),
        ("List-Id", |m| {
            m.header("List-Id", "<a.example.com>\r\nBcc: x@example.org")
        }),
        ("attachment name", |m| {
            m.attachment("a.txt\r\nX: y", "text/plain", "body")
        }),
    ];
    for (field, inject) in cases {
        let error = inject(message()).build().expect_err(field);
        assert_eq!(
            (error.kind(), error.field()),
            (MessageErrorKind::LineBreak, field)
        );
    }
}

#[test]
fn arbitrary_headers_are_written_and_a_given_message_id_is_kept() {
    let message = message()
        .header("List-Unsubscribe", "<https://example.com/unsubscribe/42>")
        .header("List-Id", "Sign-in <signin.example.com>")
        .header("Message-ID", "<42@example.com>")
        .header("In-Reply-To", "<41@example.com>")
        .header("References", "<40@example.com> <41@example.com>")
        .build()
        .unwrap();
    let formatted = formatted(&message);
    for line in [
        "List-Unsubscribe: <https://example.com/unsubscribe/42>",
        "List-Id: Sign-in <signin.example.com>",
        "Message-ID: <42@example.com>",
        "In-Reply-To: <41@example.com>",
        "References: <40@example.com> <41@example.com>",
    ] {
        assert!(formatted.contains(line), "{line}");
    }
    assert_eq!(message.message_id(), "<42@example.com>");
}

#[test]
fn a_generated_message_id_names_the_from_domain() {
    let first = message().build().unwrap();
    let id = first.message_id();
    assert!(id.starts_with('<') && id.ends_with("@example.com>"), "{id}");
    assert_ne!(id, message().build().unwrap().message_id());
}

#[test]
fn a_header_the_builder_writes_or_one_named_twice_is_refused() {
    for name in ["from", "Bcc", "SUBJECT", "Content-Type", "MIME-Version"] {
        let error = message().header(name, "x").build().unwrap_err();
        assert_eq!(error.kind(), MessageErrorKind::BuiltHeader, "{name}");
    }
    let error = message()
        .header("X-A", "1")
        .header("x-a", "2")
        .build()
        .unwrap_err();
    assert_eq!(error.kind(), MessageErrorKind::RepeatedHeader);
    let error = message().header("Not A Name", "1").build().unwrap_err();
    assert_eq!(error.kind(), MessageErrorKind::HeaderName);
}

#[test]
fn a_message_needs_a_from_a_recipient_and_a_text_body() {
    let bare = || Message::builder().text("t");
    assert_eq!(
        bare().to("a@example.org").build().unwrap_err().kind(),
        MessageErrorKind::NoFrom
    );
    assert_eq!(
        bare().from("a@example.com").build().unwrap_err().kind(),
        MessageErrorKind::NoRecipient
    );
    assert_eq!(
        Message::builder()
            .from("a@example.com")
            .to("b@example.org")
            .build()
            .unwrap_err()
            .kind(),
        MessageErrorKind::NoText
    );
    assert_eq!(
        bare()
            .from("not an address")
            .to("b@example.org")
            .build()
            .unwrap_err()
            .kind(),
        MessageErrorKind::Address
    );
}

#[test]
fn html_and_attachments_make_a_mixed_message_around_the_alternative() {
    let message = message()
        .html("<p>Follow the link to sign in.</p>")
        .attachment("report.csv", "text/csv", "a,b\n1,2\n")
        .build()
        .unwrap();
    let formatted = formatted(&message);
    let mixed = formatted.find("multipart/mixed").expect("mixed");
    let alternative = formatted
        .find("multipart/alternative")
        .expect("alternative");
    assert!(mixed < alternative);
    assert!(formatted.contains("text/html"));
    assert!(formatted.contains("filename=\"report.csv\""));
}

#[test]
fn an_attachment_whose_type_does_not_parse_is_refused_by_name() {
    let error = message()
        .attachment("a.bin", "not a type", vec![0u8; 4])
        .build()
        .unwrap_err();
    assert_eq!(
        (error.kind(), error.field()),
        (MessageErrorKind::ContentType, "a.bin")
    );
}

/// The certificates and TLS servers here are the test's own, on loopback.
mod tls {
    use std::sync::Arc;

    use rustls::crypto::CryptoProvider;
    use wslib_tls::testing::Authority;

    pub fn provider() -> Arc<CryptoProvider> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let _ = provider.clone().install_default();
        Arc::new(provider)
    }

    pub fn authority() -> Authority {
        Authority::new(provider(), "Test Root")
    }

    pub fn server_config(authority: &Authority) -> Arc<rustls::ServerConfig> {
        let pair = authority.sign(&["127.0.0.1"]);
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(pair.chain, pair.key)
            .unwrap();
        Arc::new(config)
    }
}

#[cfg(feature = "tls")]
mod with_tls {
    use super::*;
    use crate::mailer::{Security, tls_parameters};

    fn trusting(mut mailer: Mailer, anchor: &[u8]) -> Mailer {
        let parameters = tls_parameters(&mailer.host, &[anchor]).expect("parameters");
        mailer.security = match mailer.security {
            Security::StartTls(_) => Security::StartTls(parameters),
            Security::Implicit(_) => Security::Implicit(parameters),
            Security::Plain => panic!("a TLS mailer"),
        };
        mailer
    }

    #[test]
    fn each_tls_mode_has_its_default_port() {
        tls::provider();
        let starttls = mailer("smtp://user:pw@mail.example.com?tls=required");
        assert_eq!((starttls.mode(), starttls.port), (Mode::StartTls, 587));
        let implicit = mailer("smtps://user:pw@mail.example.com");
        assert_eq!((implicit.mode(), implicit.port), (Mode::ImplicitTls, 465));
    }

    #[tokio::test]
    async fn starttls_required_upgrades_before_credentials_and_mail() {
        let authority = tls::authority();
        let server = Server::start(Script {
            starttls: Some(tls::server_config(&authority)),
            ..Script::default()
        })
        .await;
        let url = format!("smtp://user:pw@127.0.0.1:{}?tls=required", server.port);
        send(
            &trusting(mailer(&url), &authority.certificate),
            &message().build().unwrap(),
        )
        .await
        .expect("sent");
        assert_eq!(
            server.verbs(),
            [
                "EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"
            ]
        );
        assert!(
            server.commands()[2..]
                .iter()
                .all(|command| command.encrypted)
        );
    }

    #[tokio::test]
    async fn starttls_required_sends_nothing_to_a_server_that_does_not_offer_it() {
        let authority = tls::authority();
        let server = Server::start(Script::default()).await;
        let url = format!("smtp://user:pw@127.0.0.1:{}?tls=required", server.port);
        let error = send(
            &trusting(mailer(&url), &authority.certificate),
            &message().build().unwrap(),
        )
        .await
        .expect_err("refused");
        assert_eq!(error.failure(), Failure::Transport);
        assert_eq!(server.verbs(), ["EHLO"]);
    }

    #[tokio::test]
    async fn implicit_tls_carries_credentials_and_mail() {
        let authority = tls::authority();
        let server = Server::start(Script {
            implicit_tls: Some(tls::server_config(&authority)),
            ..Script::default()
        })
        .await;
        let url = format!("smtps://user:pw@127.0.0.1:{}", server.port);
        send(
            &trusting(mailer(&url), &authority.certificate),
            &message().build().unwrap(),
        )
        .await
        .expect("sent");
        assert_eq!(
            server.verbs(),
            ["EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"]
        );
        assert!(server.commands().iter().all(|command| command.encrypted));
    }

    #[tokio::test]
    async fn an_untrusted_certificate_is_refused_before_credentials() {
        let server = Server::start(Script {
            starttls: Some(tls::server_config(&tls::authority())),
            ..Script::default()
        })
        .await;
        let url = format!("smtp://user:pw@127.0.0.1:{}?tls=required", server.port);
        let error = send(&mailer(&url), &message().build().unwrap())
            .await
            .expect_err("untrusted");
        assert_eq!(error.failure(), Failure::Transport);
        assert_eq!(
            rustls_cause(&error),
            Some(&rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        );
        assert_eq!(server.verbs(), ["EHLO", "STARTTLS"]);
    }

    /// lettre carries a handshake's refusal inside an `io::Error`, whose `source` skips it.
    fn rustls_cause(error: &SendError) -> Option<&rustls::Error> {
        let mut cause = error.source();
        while let Some(error) = cause {
            let io = error.downcast_ref::<std::io::Error>();
            if let Some(found) = io.and_then(|io| io.get_ref()?.downcast_ref()) {
                return Some(found);
            }
            cause = error.source();
        }
        None
    }
}
