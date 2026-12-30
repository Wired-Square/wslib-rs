mod fixture;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::model::{CacheScope, CallToolRequestParams, CallToolResult, Extensions, JsonObject};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ErrorData, ServerHandler, ServiceExt, tool, tool_router};
use serde_json::json;
use wslib_mcp::CancellationToken;
use wslib_mcp::http::{
    self, BearerAuth, BearerVerifier, Caller, ClientPolicy, ConnectionObserver, HostPolicy,
    HttpConfig, HttpError, Refusal,
};
use wslib_mcp::result::ok_text;
use wslib_mcp::server::ToolServer;

const TOKEN: &str = "s3cret";
const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}"#;

#[derive(Default)]
struct Recording(Mutex<Vec<(&'static str, String)>>);

impl ConnectionObserver for Recording {
    fn connected(&self, id: &str) {
        self.0.lock().unwrap().push(("connected", id.to_string()));
    }
    fn disconnected(&self, id: &str) {
        self.0
            .lock()
            .unwrap()
            .push(("disconnected", id.to_string()));
    }
    fn refused(&self, peer: SocketAddr, reason: Refusal) {
        assert!(peer.ip().is_loopback(), "{peer}");
        self.0
            .lock()
            .unwrap()
            .push(("refused", format!("{reason:?}")));
    }
}

fn refused(reason: Refusal) -> (&'static str, String) {
    ("refused", format!("{reason:?}"))
}

struct Running {
    url: String,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<Result<(), HttpError>>,
    observer: Arc<Recording>,
}

impl Running {
    async fn start(config: HttpConfig) -> Self {
        Self::start_serving(config, || fixture::server(Some(fixture::CACHE))).await
    }

    async fn start_serving<S: ServerHandler + Send + 'static>(
        config: HttpConfig,
        factory: impl Fn() -> S + Send + Sync + 'static,
    ) -> Self {
        let listener =
            http::bind_with_retry("127.0.0.1:0".parse().unwrap(), Duration::ZERO).unwrap();
        let url = format!(
            "http://127.0.0.1:{}/mcp",
            listener.local_addr().unwrap().port()
        );
        let observer = Arc::new(Recording::default());
        let config = HttpConfig {
            observer: Some(observer.clone()),
            ..config
        };
        let cancel = CancellationToken::new();
        let task = tokio::spawn(http::serve(listener, factory, config, cancel.clone()));
        Self {
            url,
            cancel,
            task,
            observer,
        }
    }

    async fn stop(self) -> Vec<(&'static str, String)> {
        self.cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), self.task)
            .await
            .expect("serve returns promptly after cancel")
            .unwrap()
            .unwrap();
        self.observer.0.lock().unwrap().clone()
    }

    fn raw(&self) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .post(&self.url)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .body(INITIALIZE)
    }
}

fn with_token() -> HttpConfig {
    HttpConfig {
        auth: BearerAuth::Token(TOKEN.into()),
        ..Default::default()
    }
}

fn args(value: serde_json::Value) -> JsonObject {
    value.as_object().unwrap().clone()
}

#[tokio::test]
async fn rmcp_client_round_trip_with_cache_hints_and_annotations() {
    let running = Running::start(with_token()).await;
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(running.url.clone()).auth_header(TOKEN),
    );
    let client = ().serve(transport).await.expect("initialise");

    let info = client.peer_info().expect("peer info");
    let implementation = info.server_info.as_ref().unwrap();
    assert_eq!(implementation.name, "fixture");
    assert_eq!(implementation.title.as_deref(), Some("Fixture"));
    assert_eq!(info.instructions.as_deref(), Some("Testing only."));

    let list = client.list_tools(None).await.unwrap();
    let names: Vec<&str> = list.tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, ["dyn_echo", "echo", "ping_tool"]);
    assert_eq!(list.ttl_ms, Some(300_000));
    assert_eq!(list.cache_scope, Some(CacheScope::Private));
    let annotations = |name: &str| {
        list.tools
            .iter()
            .find(|t| t.name == name)
            .unwrap()
            .annotations
            .clone()
            .unwrap()
    };
    assert_eq!(annotations("ping_tool").read_only_hint, Some(true));
    assert_eq!(annotations("echo").destructive_hint, Some(true));

    let echoed = client
        .call_tool(CallToolRequestParams::new("echo").with_arguments(args(json!({ "text": "hi" }))))
        .await
        .unwrap();
    assert_eq!(echoed.structured_content, Some(json!({ "text": "hi" })));

    let dynamic = client
        .call_tool(CallToolRequestParams::new("dyn_echo").with_arguments(args(json!({ "k": 1 }))))
        .await
        .unwrap();
    assert_eq!(dynamic.content[0].as_text().unwrap().text, r#"{"k":1}"#);

    let bad = client
        .call_tool(CallToolRequestParams::new("echo").with_arguments(args(json!({ "nope": 1 }))))
        .await
        .unwrap();
    assert_eq!(bad.is_error, Some(true));

    client.cancel().await.unwrap();
    let events = running.stop().await;
    let (connected, disconnected) = (&events[0], events.last().unwrap());
    assert_eq!(connected.0, "connected");
    assert!(!connected.1.is_empty(), "legacy session should carry an id");
    assert_eq!(disconnected, &("disconnected", connected.1.clone()));
}

#[tokio::test]
async fn stateless_tools_list_carries_the_required_cache_hints_when_uncached() {
    let running = Running::start_serving(HttpConfig::default(), || fixture::server(None)).await;
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        "params": { "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
        } }
    });
    let response = running
        .raw()
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", "tools/list")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let json: serde_json::Value = response.json().await.unwrap();
    assert_eq!(json["result"]["tools"].as_array().unwrap().len(), 3);
    assert_eq!(json["result"]["ttlMs"], 0);
    assert_eq!(json["result"]["cacheScope"], "private");

    let events = running.stop().await;
    assert_eq!(
        events,
        [
            ("connected", String::new()),
            ("disconnected", String::new())
        ]
    );
}

#[tokio::test]
async fn bearer_token_is_required_when_set() {
    let running = Running::start(with_token()).await;
    assert_eq!(running.raw().send().await.unwrap().status(), 401);
    assert_eq!(
        running
            .raw()
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        running
            .raw()
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let without_accept = reqwest::Client::new()
        .post(&running.url)
        .header("Content-Type", "application/json")
        .bearer_auth(TOKEN)
        .body(INITIALIZE)
        .send()
        .await
        .unwrap();
    assert_eq!(without_accept.status(), 406);
    running.stop().await;
}

#[tokio::test]
async fn the_observer_is_told_why_a_token_was_refused_and_not_of_one_admitted() {
    let verifier = |token: &str| (token == TOKEN).then(|| Caller::new("alpha"));
    for auth in [
        BearerAuth::Token(TOKEN.into()),
        BearerAuth::Verifier(Arc::new(verifier)),
    ] {
        let running = Running::start(HttpConfig {
            auth,
            ..Default::default()
        })
        .await;
        running.raw().send().await.unwrap();
        let basic = running.raw().header("Authorization", "Basic d3Jvbmc=");
        basic.send().await.unwrap();
        running.raw().bearer_auth("wrong").send().await.unwrap();
        running.raw().bearer_auth(TOKEN).send().await.unwrap();

        let events = running.stop().await;
        assert_eq!(
            events[..3],
            [
                refused(Refusal::NoToken),
                refused(Refusal::NoToken),
                refused(Refusal::BadToken)
            ]
        );
        assert_eq!(events[3].0, "connected");
        assert!(events[4..].iter().all(|(event, _)| *event != "refused"));
    }
}

#[tokio::test]
async fn host_policy_gates_the_host_header() {
    let loopback = Running::start(HttpConfig::default()).await;
    let refused = loopback
        .raw()
        .header("Host", "hass.example:8100")
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);
    assert_eq!(loopback.raw().send().await.unwrap().status(), 200);
    loopback.stop().await;

    let any = Running::start(HttpConfig {
        allowed_hosts: HostPolicy::Any,
        ..Default::default()
    })
    .await;
    assert_eq!(
        any.raw()
            .header("Host", "hass.example:8100")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    any.stop().await;
}

#[tokio::test]
async fn client_policy_gates_the_peer_address() {
    let elsewhere = ClientPolicy::Subnets(vec!["10.0.0.0/8".parse().unwrap()]);
    let running = Running::start(HttpConfig {
        allowed_clients: elsewhere,
        ..Default::default()
    })
    .await;
    assert_eq!(running.raw().send().await.unwrap().status(), 403);
    assert_eq!(
        running.stop().await,
        [refused(Refusal::Address)],
        "a refused client is never reported connected"
    );

    let allowed = Running::start(HttpConfig {
        allowed_clients: ClientPolicy::Loopback,
        ..Default::default()
    })
    .await;
    assert_eq!(allowed.raw().send().await.unwrap().status(), 200);
    allowed.stop().await;
}

#[tokio::test]
async fn bind_with_retry_survives_a_stop_start_race() {
    let first = http::bind_with_retry("127.0.0.1:0".parse().unwrap(), Duration::ZERO).unwrap();
    let addr = first.local_addr().unwrap();
    let release = tokio::task::spawn_blocking(move || {
        std::thread::sleep(Duration::from_millis(150));
        drop(first);
    });
    let rebound =
        tokio::task::spawn_blocking(move || http::bind_with_retry(addr, Duration::from_secs(2)))
            .await
            .unwrap();
    release.await.unwrap();
    assert_eq!(rebound.unwrap().local_addr().unwrap(), addr);
}

#[tokio::test(flavor = "current_thread")]
async fn a_rebind_lets_the_task_releasing_the_port_run() {
    let first = http::bind_with_retry("127.0.0.1:0".parse().unwrap(), Duration::ZERO).unwrap();
    let addr = first.local_addr().unwrap();
    tokio::spawn(async move { drop(first) });
    let rebound = http::bind_with_retry_async(addr, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(rebound.local_addr().unwrap(), addr);
    assert_eq!(
        rebound.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn bind_with_retry_async_reports_a_real_conflict() {
    let first = http::bind_with_retry("127.0.0.1:0".parse().unwrap(), Duration::ZERO).unwrap();
    let addr = first.local_addr().unwrap();
    let err = http::bind_with_retry_async(addr, Duration::from_millis(100))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, HttpError::Bind { addr: a, source }
            if *a == addr && source.kind() == std::io::ErrorKind::AddrInUse),
        "{err:?}"
    );
}

#[derive(Clone)]
struct WhoAmI;

#[tool_router]
impl WhoAmI {
    #[tool(description = "Names the caller the bearer gate admitted.")]
    async fn whoami(&self, extensions: Extensions) -> Result<CallToolResult, ErrorData> {
        Ok(ok_text(
            http::caller(&extensions).map_or("", |c| c.id.as_str()),
        ))
    }
}

#[derive(Default)]
struct Tokens {
    callers: Mutex<HashMap<String, Caller>>,
    asked: AtomicUsize,
}

impl Tokens {
    fn with(pairs: &[(&str, &str)]) -> Arc<Self> {
        let tokens = Self::default();
        for (token, id) in pairs {
            tokens.issue(token, id);
        }
        Arc::new(tokens)
    }

    fn issue(&self, token: &str, id: &str) {
        self.callers
            .lock()
            .unwrap()
            .insert(token.to_string(), Caller::new(id));
    }

    fn revoke(&self, token: &str) {
        self.callers.lock().unwrap().remove(token);
    }
}

impl BearerVerifier for Tokens {
    fn verify(&self, token: &str) -> Option<Caller> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.callers.lock().unwrap().get(token).cloned()
    }
}

impl Running {
    async fn whoami(auth: BearerAuth) -> Self {
        let router = Arc::new(WhoAmI::tool_router());
        let config = HttpConfig {
            auth,
            ..Default::default()
        };
        Self::start_serving(config, move || {
            ToolServer::new(WhoAmI, router.clone(), fixture::identity())
        })
        .await
    }

    fn stateless_whoami(&self) -> reqwest::RequestBuilder {
        let body = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "whoami", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            } }
        });
        self.raw()
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", "whoami")
            .body(body.to_string())
    }

    async fn stateless_caller(&self, token: &str) -> String {
        let response = self
            .stateless_whoami()
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{token}");
        called(&response.json().await.unwrap())
    }

    async fn session_caller(&self, session: &str, token: &str) -> String {
        let body = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "whoami", "arguments": {} }
        });
        let response = self
            .raw()
            .header("Mcp-Session-Id", session)
            .bearer_auth(token)
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{token}");
        let stream = tokio::time::timeout(Duration::from_secs(5), response.text())
            .await
            .expect("the request's stream closes after its answer")
            .unwrap();
        let answer = stream
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .filter_map(|data| serde_json::from_str::<serde_json::Value>(data.trim()).ok())
            .find(|message| message["id"] == 2)
            .expect("an answer on the stream");
        called(&answer)
    }
}

fn called(answer: &serde_json::Value) -> String {
    answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no text in {answer}"))
        .to_string()
}

async fn client_caller(url: &str, token: &str) -> String {
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url).auth_header(token),
    );
    let client = ().serve(transport).await.expect("initialise");
    let answer = client
        .call_tool(CallToolRequestParams::new("whoami"))
        .await
        .unwrap();
    client.cancel().await.unwrap();
    answer.content[0].as_text().unwrap().text.clone()
}

#[tokio::test]
async fn a_verifier_admits_each_of_its_tokens_as_its_own_caller() {
    let tokens = Tokens::with(&[("alpha-token", "alpha"), ("beta-token", "beta")]);
    let running = Running::whoami(BearerAuth::Verifier(tokens)).await;

    assert_eq!(client_caller(&running.url, "alpha-token").await, "alpha");
    assert_eq!(client_caller(&running.url, "beta-token").await, "beta");
    assert_eq!(running.stateless_caller("alpha-token").await, "alpha");
    assert_eq!(running.stateless_caller("beta-token").await, "beta");
    let stranger = running.stateless_whoami().bearer_auth("gamma-token");
    assert_eq!(stranger.send().await.unwrap().status(), 401);
    running.stop().await;
}

#[tokio::test]
async fn a_revoked_token_is_refused_on_the_next_request() {
    let tokens = Tokens::with(&[("alpha-token", "alpha")]);
    let running = Running::whoami(BearerAuth::Verifier(tokens.clone())).await;

    assert_eq!(running.stateless_caller("alpha-token").await, "alpha");
    tokens.revoke("alpha-token");
    let revoked = running.stateless_whoami().bearer_auth("alpha-token");
    assert_eq!(revoked.send().await.unwrap().status(), 401);
    tokens.issue("beta-token", "beta");
    assert_eq!(running.stateless_caller("beta-token").await, "beta");
    running.stop().await;
}

#[tokio::test]
async fn a_verifier_is_not_asked_without_a_bearer_credential() {
    let tokens = Tokens::with(&[("alpha-token", "alpha")]);
    let running = Running::whoami(BearerAuth::Verifier(tokens.clone())).await;

    let missing = running.stateless_whoami();
    assert_eq!(missing.send().await.unwrap().status(), 401);
    let basic = running
        .stateless_whoami()
        .header("Authorization", "Basic YWxwaGEtdG9rZW4=");
    assert_eq!(basic.send().await.unwrap().status(), 401);
    assert_eq!(tokens.asked.load(Ordering::SeqCst), 0);
    running.stop().await;
}

#[tokio::test]
async fn each_request_on_a_session_carries_its_own_caller() {
    let tokens = Tokens::with(&[("alpha-token", "alpha"), ("beta-token", "beta")]);
    let running = Running::whoami(BearerAuth::Verifier(tokens)).await;

    let opened = running
        .raw()
        .bearer_auth("alpha-token")
        .send()
        .await
        .unwrap();
    assert_eq!(opened.status(), 200);
    let session = opened.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_string();
    let initialised = running
        .raw()
        .header("Mcp-Session-Id", &session)
        .bearer_auth("alpha-token")
        .body(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(initialised.status(), 202);

    assert_eq!(running.session_caller(&session, "beta-token").await, "beta");
    assert_eq!(
        running.session_caller(&session, "alpha-token").await,
        "alpha"
    );
    running.stop().await;
}

#[tokio::test]
async fn a_closure_is_a_verifier() {
    let verifier = |token: &str| (token == "alpha-token").then(|| Caller::new("alpha"));
    let running = Running::whoami(BearerAuth::Verifier(Arc::new(verifier))).await;
    assert_eq!(running.stateless_caller("alpha-token").await, "alpha");
    running.stop().await;
}

#[tokio::test]
async fn a_fixed_token_or_no_auth_names_no_caller() {
    let fixed = Running::whoami(BearerAuth::Token(TOKEN.into())).await;
    assert_eq!(fixed.stateless_caller(TOKEN).await, "");
    assert_eq!(client_caller(&fixed.url, TOKEN).await, "");
    fixed.stop().await;

    let off = Running::whoami(BearerAuth::Off).await;
    assert_eq!(off.stateless_caller("anything").await, "");
    off.stop().await;
}
