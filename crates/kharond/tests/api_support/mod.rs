//! Shared fixtures for the `req_api_*` integration tests (issue #14).
//!
//! The vault is the recorded Vaultwarden fixture
//! (`crates/kharon-bwcrypto/tests/fixtures/vaultwarden/`) unlocked
//! once per test binary — no network — plus clones of its two ciphers
//! with other URI match types, so the origin filter and the ItemMeta
//! URI mapping see every case. The fixture's plaintext passwords are
//! the canaries: no API response may contain them.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use argon2::Argon2;
use kharon_bwcrypto::Kdf;
use kharond::api::fill::{ContextFuture, FillFuture, ObserveFuture, OpenFuture, OpenedTab};
use kharond::api::grant::{Channel, GrantAction, GrantScope, GrantTerms};
use kharond::api::token::{ParamFloor, TokenStore, generate_with};
use kharond::api::{AuditSink, Broker, FillBackend, VaultView};
use kharond::audit::Entry;
use kharond::cdp::fill::{FieldKind, FillOutcome, FillPlan};
use kharond::config::GrantKind;
use kharond::lock::{AuditError, Clock, LockController, LockPolicy, ManualClock, StaticHardening};
use kharond::origin::OriginConfig;
use kharond::sync::wire::SyncResponse;
use kharond::sync::{Scope, SecretField, Session, SyncError, Vault};
use serde_json::{Value, json};
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub const FIXTURE_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kharon-bwcrypto/tests/fixtures/vaultwarden"
);

/// Ids of the match-type clones added to the fixture sync.
pub const REGEX_CLONE: &str = "aaaaaaaa-0000-4000-8000-0000000000a4";
pub const HOST_CLONE: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
pub const EXACT_CLONE: &str = "aaaaaaaa-0000-4000-8000-0000000000a3";
pub const NEVER_CLONE: &str = "aaaaaaaa-0000-4000-8000-0000000000a5";

fn load(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{FIXTURE_DIR}/{name}")).unwrap())
        .unwrap()
}

/// Fixture manifest (`fixture.json`).
pub fn manifest() -> &'static Value {
    static M: OnceLock<Value> = OnceLock::new();
    M.get_or_init(|| load("fixture.json"))
}

/// Every plaintext secret in the fixture: item passwords and the
/// account master password. Must never appear in any API output.
pub fn canaries() -> Vec<String> {
    let m = manifest();
    let mut c: Vec<String> = m["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["password"].as_str().unwrap().to_owned())
        .collect();
    c.push(m["account"]["password"].as_str().unwrap().to_owned());
    // Full usernames are masked, so they must not appear either.
    c.extend(
        m["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["username"].as_str().unwrap().to_owned()),
    );
    c
}

/// Assert no canary occurs in `text`.
pub fn assert_no_canary(text: &str) {
    for c in canaries() {
        assert!(!text.contains(&c), "canary leaked into API output: {text}");
    }
}

/// The fixture vault, unlocked once (PBKDF2 600k) per test binary.
pub fn fixture_vault() -> Arc<Vault> {
    fixture().1.clone()
}

/// The fixture's collection id (the scope every fixture item is in).
pub fn fixture_collection_id() -> String {
    static C: OnceLock<String> = OnceLock::new();
    C.get_or_init(|| {
        let s = load("sync_fixture.json");
        s["collections"][0]["id"].as_str().unwrap().to_owned()
    })
    .clone()
}

/// Fixture item A (`https://login.example.com/`, has a password).
pub const ITEM_A: &str = "5d38619a-0591-4d2d-ab79-3d34e7a88f66";
/// Fixture item B (`https://app.example.com/login`).
pub const ITEM_B: &str = "e9f2522d-66e6-4c93-a440-8cfca46746fa";

/// The fixture session (its org key decrypts item secrets per fill)
/// and vault.
pub fn fixture() -> &'static (Arc<Session>, Arc<Vault>) {
    static V: OnceLock<(Arc<Session>, Arc<Vault>)> = OnceLock::new();
    V.get_or_init(|| {
        let mut s = load("sync_fixture.json");
        let base = s["ciphers"].as_array().unwrap().clone();
        let mut clone = |from: usize, id: &str, m: u8| {
            let mut c = base[from].clone();
            c["id"] = json!(id);
            c["login"]["uris"][0]["match"] = json!(m);
            s["ciphers"].as_array_mut().unwrap().push(c);
        };
        clone(0, HOST_CLONE, 1);
        clone(1, EXACT_CLONE, 3);
        clone(0, REGEX_CLONE, 4);
        clone(1, NEVER_CLONE, 5);
        let sync: SyncResponse = serde_json::from_value(s).unwrap();
        let org = sync.profile.organizations.as_ref().unwrap()[0].id.clone();
        let coll = sync.collections.as_ref().unwrap()[0].id.clone();
        let m = manifest();
        let email = m["account"]["email"].as_str().unwrap();
        let password = Zeroizing::new(m["account"]["password"].as_str().unwrap().to_owned());
        let kdf = Kdf::from_prelogin(0, 600_000, None, None).unwrap();
        let mut session = Session::unlock(
            &password,
            email,
            &kdf,
            &sync,
            Scope::new(&org, [&coll]).unwrap(),
        )
        .unwrap();
        let vault = session.apply_sync(&sync).unwrap();
        assert_eq!(vault.len(), 6, "fixture items + clones in scope");
        (Arc::new(session), Arc::new(vault))
    })
}

/// The lock controller's session in tests: the shared fixture vault
/// and the fixture `Session` (for per-fill decrypts). The real one is
/// `LiveSync`.
pub struct TestSession(pub Arc<Vault>, pub Arc<Session>);

impl TestSession {
    pub fn fixture() -> Self {
        let (s, v) = fixture();
        Self(v.clone(), s.clone())
    }
}

impl ZeroizeOnDrop for TestSession {}

impl VaultView for TestSession {
    fn vault(&self) -> &Vault {
        &self.0
    }

    fn decrypt_secret(
        &self,
        item_id: &str,
        field: SecretField,
    ) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        self.1.decrypt_secret(&self.0, item_id, field)
    }
}

/// Records API audit entries; can be told to fail (every append, or
/// only appends of one event).
#[derive(Clone, Default)]
pub struct RecordingAudit {
    pub entries: Arc<Mutex<Vec<Entry>>>,
    pub fail: Arc<Mutex<bool>>,
    /// Refuse only entries whose serialized `event` is this.
    pub fail_event: Arc<Mutex<Option<&'static str>>>,
    /// Called with every accepted entry, at append time (so a test can
    /// observe what had happened when the entry was written).
    pub on_append: Arc<Mutex<Option<OnAppend>>>,
}

/// [`RecordingAudit::on_append`] hook.
pub type OnAppend = Box<dyn Fn(&Entry) + Send>;

impl AuditSink for RecordingAudit {
    fn append(&mut self, entry: Entry) -> Result<(), AuditError> {
        if *self.fail.lock().unwrap() {
            return Err(AuditError);
        }
        if let Some(ev) = *self.fail_event.lock().unwrap()
            && serde_json::to_value(&entry.event).unwrap() == ev
        {
            return Err(AuditError);
        }
        if let Some(hook) = &*self.on_append.lock().unwrap() {
            hook(&entry);
        }
        self.entries.lock().unwrap().push(entry);
        Ok(())
    }

    /// Newest first, numbered as the real log would (seq = position).
    fn tail(&self, n: usize) -> Vec<Entry> {
        let entries = self.entries.lock().unwrap();
        entries
            .iter()
            .enumerate()
            .rev()
            .take(n)
            .map(|(i, e)| {
                let mut e = e.clone();
                e.seq = i as u64 + 1;
                e
            })
            .collect()
    }
}

impl RecordingAudit {
    /// `(event, agent_id, origin, result)` of every entry, as JSON
    /// (stable across transports; `seq`/`ts` are the log's job).
    pub fn summary(&self) -> Vec<Value> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| {
                let v = serde_json::to_value(e).unwrap();
                json!([v["event"], v["agent_id"], v["origin"], v["result"]])
            })
            .collect()
    }

    /// `[event, live_origin]` per entry (#67).
    pub fn live_origins(&self) -> Vec<Value> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| {
                let v = serde_json::to_value(e).unwrap();
                json!([v["event"], v["live_origin"]])
            })
            .collect()
    }
}

/// The floor [`cheap_argon`] hashes clear. Production stores use
/// `ParamFloor::PRODUCTION`, which refuses these hashes.
pub const CHEAP_FLOOR: ParamFloor = ParamFloor {
    m_cost: 8,
    t_cost: 1,
    p_cost: 1,
};

/// Cheap Argon2id for test tokens (production: `Argon2::default()`).
pub fn cheap_argon() -> Argon2<'static> {
    Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(8, 1, 1, None).unwrap(),
    )
}

pub type TestBroker = Broker<TestSession, Arc<ManualClock>>;

/// A broker with agents `alpha` and `beta`, unlocked unless `locked`.
pub struct Harness {
    pub broker: Arc<TestBroker>,
    pub clock: Arc<ManualClock>,
    pub audit: RecordingAudit,
    pub alpha: String,
    pub beta: String,
}

impl Harness {
    pub fn new(locked: bool) -> Self {
        Self::with(locked, |b| b)
    }

    /// As [`Harness::new`], with `configure` applied to the broker
    /// (fill backend, policies, hooks).
    pub fn with(locked: bool, configure: impl FnOnce(TestBroker) -> TestBroker) -> Self {
        let (alpha, ha) = generate_with(&cheap_argon(), "alpha");
        let (beta, hb) = generate_with(&cheap_argon(), "beta");
        let tokens = TokenStore::with_floor(
            [("alpha", ha.as_str()), ("beta", hb.as_str())],
            &CHEAP_FLOOR,
        )
        .unwrap();
        Self::assemble(
            locked,
            tokens,
            alpha.expose_secret().clone(),
            beta.expose_secret().clone(),
            configure,
        )
    }

    /// As [`Harness::new`], with `alpha` restricted to the given tool
    /// allow-list (#200; `beta` stays unrestricted, `None` leaves
    /// alpha unrestricted too).
    pub fn with_alpha_tools(locked: bool, alpha_tools: Option<Vec<String>>) -> Self {
        let (alpha, ha) = generate_with(&cheap_argon(), "alpha");
        let (beta, hb) = generate_with(&cheap_argon(), "beta");
        let tokens = TokenStore::with_floor(
            [("alpha", ha.as_str()), ("beta", hb.as_str())],
            &CHEAP_FLOOR,
        )
        .unwrap()
        .with_allow_lists(
            [("alpha", alpha_tools.as_deref())],
            &kharond::api::mcp::TOOL_NAMES,
        )
        .unwrap();
        Self::assemble(
            locked,
            tokens,
            alpha.expose_secret().clone(),
            beta.expose_secret().clone(),
            |b| b,
        )
    }

    fn assemble(
        locked: bool,
        tokens: TokenStore,
        alpha: String,
        beta: String,
        configure: impl FnOnce(TestBroker) -> TestBroker,
    ) -> Self {
        let clock = Arc::new(ManualClock::new());
        let mut lock = LockController::new(
            LockPolicy::default(),
            clock.clone(),
            Box::new(StaticHardening::all_ok()),
        );
        if !locked {
            lock.unlock(|| Ok::<_, ()>(TestSession::fixture())).unwrap();
        }
        let audit = RecordingAudit::default();
        let broker = configure(Broker::new(
            tokens,
            lock,
            Box::new(audit.clone()),
            OriginConfig::default(),
        ));
        Self {
            broker: Arc::new(broker),
            clock,
            audit,
            alpha,
            beta,
        }
    }

    /// Advance past the idle timer (30 min default).
    pub fn idle_out(&self) {
        self.clock.advance(Duration::from_secs(31 * 60));
    }

    /// Issue `alpha` and `beta` collection-wide grants over the
    /// fixture items' registrable domain (`example.com`), both
    /// actions, 24 h — the precondition a pre-#20 fill test stated
    /// implicitly. Since issue #20 a fill without a matching live
    /// grant is `pending_approval`, so fill tests seed explicitly.
    /// The broker's grant clock is the system clock in this harness,
    /// so the TTL runs from now, not from the manual lock clock.
    pub fn grant_fixture_items(&self) {
        let mut store = self.broker.grant_store().lock().unwrap();
        let now = kharond::lock::SystemClock.now();
        for agent in ["alpha", "beta"] {
            for action in [GrantAction::Fill, GrantAction::Totp] {
                store
                    .issue(
                        agent,
                        ITEM_A,
                        action,
                        "example.com",
                        &GrantTerms {
                            scope: GrantScope::Collection(fixture_collection_id()),
                            kind: GrantKind::PerOrigin,
                            ttl: Some(Duration::from_secs(24 * 60 * 60)),
                            max_uses: None,
                        },
                        Channel::Cli,
                        None,
                        now,
                    )
                    .unwrap();
            }
        }
    }
}

/// A served HTTP transport for `broker` on an ephemeral loopback port.
pub async fn serve_http(broker: Arc<TestBroker>) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(kharond::api::http::serve(listener, broker));
    addr
}

/// The owner listener's ntfy redeem routes for `broker`, on an
/// ephemeral loopback port (REQ-DEP-006, #136). The agent transport
/// ([`serve_http`]) does not serve these paths.
pub async fn serve_owner(broker: Arc<TestBroker>) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(kharond::api::http::serve_owner(listener, broker));
    addr
}

/// A parsed HTTP/1.1 response.
#[derive(Debug)]
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
}

/// Send raw request bytes (head through `\r\n\r\n`) and read the whole
/// response (`Connection: close`). Raw so tests can send anything.
pub async fn raw_request(addr: std::net::SocketAddr, head: &[u8]) -> RawResponse {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(head).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    parse_response(&String::from_utf8(buf).unwrap())
}

/// Parse a whole `Connection: close` HTTP/1.1 response.
pub fn parse_response(text: &str) -> RawResponse {
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    RawResponse {
        status,
        headers,
        body: body.to_owned(),
    }
}

/// `GET <target>` with an optional bearer token.
pub async fn get(addr: std::net::SocketAddr, target: &str, token: Option<&str>) -> RawResponse {
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let head =
        format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n");
    raw_request(addr, head.as_bytes()).await
}

/// MCP protocol version the helpers speak.
pub const MCP_VERSION: &str = "2026-07-28";

/// `POST /mcp` with `body`, an optional bearer token and extra headers
/// (no defaults beyond Host, Content-Length and Connection).
pub async fn post_mcp_raw(
    addr: std::net::SocketAddr,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: &str,
) -> RawResponse {
    raw_request(addr, &post_mcp_raw_bytes("localhost", token, headers, body)).await
}

/// The bytes [`post_mcp_raw`] sends, with `Host: host`.
pub fn post_mcp_raw_bytes(
    host: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: &str,
) -> Vec<u8> {
    let mut head = format!("POST /mcp HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(t) = token {
        head.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    head.into_bytes()
}

/// A 2026-07-28 MCP request: JSON-RPC envelope, `_meta` protocol
/// version, and the `MCP-Protocol-Version` / `Mcp-Method` (/ `Mcp-Name`)
/// headers. `params` is raw JSON text for an object without `_meta`
/// (raw so tests can send duplicate keys).
pub async fn mcp_request(
    addr: std::net::SocketAddr,
    token: Option<&str>,
    method: &str,
    params: &str,
) -> RawResponse {
    raw_request(addr, &mcp_request_bytes("localhost", token, method, params)).await
}

/// The bytes [`mcp_request`] sends, with `Host: host`.
pub fn mcp_request_bytes(host: &str, token: Option<&str>, method: &str, params: &str) -> Vec<u8> {
    let meta = format!(r#""_meta":{{"io.modelcontextprotocol/protocolVersion":"{MCP_VERSION}"}}"#);
    let inner = params
        .trim()
        .strip_prefix('{')
        .and_then(|p| p.strip_suffix('}'))
        .expect("params is a JSON object")
        .trim();
    let params = if inner.is_empty() {
        format!("{{{meta}}}")
    } else {
        format!("{{{inner},{meta}}}")
    };
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let name = (method == "tools/call").then(|| {
        serde_json::from_str::<Value>(&params).unwrap()["name"]
            .as_str()
            .unwrap()
            .to_owned()
    });
    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        ("MCP-Protocol-Version", MCP_VERSION),
        ("Mcp-Method", method),
    ];
    if let Some(n) = name.as_deref() {
        headers.push(("Mcp-Name", n));
    }
    post_mcp_raw_bytes(host, token, &headers, &body)
}

/// `tools/call` of `tool` with raw JSON `arguments`.
pub async fn mcp_call(
    addr: std::net::SocketAddr,
    token: Option<&str>,
    tool: &str,
    arguments: &str,
) -> RawResponse {
    raw_request(addr, &mcp_call_bytes("localhost", token, tool, arguments)).await
}

/// The bytes of one `tools/call` POST to `/mcp` with `Host: host`.
pub fn mcp_call_bytes(
    host: &str,
    token: Option<&str>,
    tool: &str,
    arguments_json: &str,
) -> Vec<u8> {
    let params = format!(r#"{{"name":"{tool}","arguments":{arguments_json}}}"#);
    mcp_request_bytes(host, token, "tools/call", &params)
}

/// Raw JSON object text with `pairs` in order (duplicates kept).
pub fn json_object(pairs: &[(&str, &str)]) -> String {
    let fields: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{}:{}", json!(k), json!(v)))
        .collect();
    format!("{{{}}}", fields.join(","))
}

/// One plan a [`FakeFill`] received (values copied for assertions;
/// tests only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenPlan {
    pub agent: String,
    pub target_id: String,
    pub fields: Vec<(&'static str, Option<String>, String)>,
    pub submit: bool,
    pub expected_origin: Option<String>,
    pub matchers: usize,
}

/// What a [`FakeFill`] answers.
#[derive(Clone, Copy, Debug)]
pub enum FakeAnswer {
    /// `filled` with the plan's kinds.
    Filled,
    /// `origin_mismatch` decided broker-side in fill step 1, before any
    /// field value is sent to the browser (REQ-APR-008: the grant use
    /// comes back).
    OriginMismatch,
    /// `origin_mismatch` from the in-page check, after the fill call
    /// carrying the values was sent (REQ-APR-008: the use stays spent).
    OriginMismatchInPage,
    /// REQ-ORG-004's iframe-allowlist refusal (#180), decided in step 1
    /// like `OriginMismatch`, before any value is sent.
    IframeNotAllowlisted,
    /// Never completes (the broker's deadline must cut it off).
    Stall,
    /// The engine's answer when the page-side budget aborts the fill
    /// (#118): `FillOutcome::Timeout` from a `kharon:deadline`
    /// exception, returned before the broker's own deadline.
    PageDeadline,
    /// The fill call was sent and the connection dropped before its
    /// answer (#430): `unknown` / `connection_lost`.
    ConnectionLost,
}

/// A [`FillBackend`] without a browser: agents `alpha` and `beta`
/// have a context; it records every plan and answers `answer`.
#[derive(Clone)]
pub struct FakeFill {
    pub seen: Arc<Mutex<Vec<SeenPlan>>>,
    pub answer: FakeAnswer,
    /// The page URL to report as observed (into the plan's
    /// `live_origin` slot, as the engine does after the ownership
    /// check) before answering. `None` observes nothing.
    pub live_url: Option<&'static str>,
    /// Agents whose context was requested (`kharon_context`, #65), in
    /// call order; a `Stall` answer stalls these calls too.
    pub context_calls: Arc<Mutex<Vec<String>>>,
    /// How many times [`FillBackend::on_lock`] ran (REQ-REV-002).
    pub locks: Arc<Mutex<u32>>,
    /// Answers to give, one per fill, before falling back to `answer`
    /// (REQ-APR-008 tests refuse a fill, then fill on the same grant).
    pub script: Arc<Mutex<VecDeque<FakeAnswer>>>,
    /// URLs `kharon_open` handed this backend. The tool result must not
    /// echo them (REQ-API-012).
    pub opened: Arc<Mutex<Vec<String>>>,
}

impl FakeFill {
    pub fn new(answer: FakeAnswer) -> Self {
        Self {
            seen: Arc::default(),
            answer,
            live_url: None,
            context_calls: Arc::default(),
            locks: Arc::default(),
            script: Arc::default(),
            opened: Arc::default(),
        }
    }

    /// Answer the next fills with `answers`, in order, then `answer`.
    pub fn script(&self, answers: impl IntoIterator<Item = FakeAnswer>) {
        self.script.lock().unwrap().extend(answers);
    }

    /// Observe `url` as the target's live page on every fill.
    pub fn with_live_url(mut self, url: &'static str) -> Self {
        self.live_url = Some(url);
        self
    }

    pub fn seen(&self) -> Vec<SeenPlan> {
        self.seen.lock().unwrap().clone()
    }

    /// Lock-hook invocations (CDP close path).
    pub fn lock_count(&self) -> u32 {
        *self.locks.lock().unwrap()
    }
}

impl FillBackend for FakeFill {
    fn has_agent(&self, agent_id: &str) -> bool {
        matches!(agent_id, "alpha" | "beta")
    }

    fn fill<'a>(
        &'a self,
        agent_id: &'a str,
        plan: &'a FillPlan,
        _allow_default: bool,
    ) -> FillFuture<'a> {
        self.seen.lock().unwrap().push(SeenPlan {
            agent: agent_id.to_owned(),
            target_id: plan.target_id.clone(),
            fields: plan
                .fields
                .iter()
                .map(|f| (f.kind.as_str(), f.selector.clone(), (*f.value).clone()))
                .collect(),
            submit: plan.submit,
            expected_origin: plan.expected_origin.clone(),
            matchers: plan.item_matchers.len(),
        });
        if let Some(url) = self.live_url {
            plan.live_origin.record_href(url);
        }
        let answer = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(self.answer);
        // As the engine does: every answer but a step-1 refusal means
        // the in-page fill call carrying the values was sent
        // (REQ-APR-008).
        if !matches!(
            answer,
            FakeAnswer::OriginMismatch | FakeAnswer::IframeNotAllowlisted
        ) {
            plan.values_sent.mark();
        }
        let kinds: Vec<FieldKind> = plan.fields.iter().map(|f| f.kind).collect();
        Box::pin(async move {
            match answer {
                FakeAnswer::Filled => FillOutcome::Filled { kinds },
                FakeAnswer::OriginMismatch | FakeAnswer::OriginMismatchInPage => {
                    FillOutcome::OriginMismatch
                }
                FakeAnswer::IframeNotAllowlisted => FillOutcome::IframeNotAllowlisted,
                FakeAnswer::Stall => std::future::pending().await,
                FakeAnswer::PageDeadline => FillOutcome::Timeout,
                FakeAnswer::ConnectionLost => {
                    FillOutcome::Unknown(kharond::cdp::fill::UNKNOWN_CONNECTION_LOST)
                }
            }
        })
    }

    /// The `live_url`'s serialized origin, as the engine would
    /// observe it (#20); `None` when no live URL is set.
    fn observe_origin<'a>(
        &'a self,
        _agent_id: &'a str,
        _target_id: &'a str,
        _allow_default: bool,
    ) -> ObserveFuture<'a> {
        let observed = self
            .live_url
            .and_then(|u| url::Url::parse(u).ok())
            .map(|u| u.origin().ascii_serialization());
        Box::pin(async move { observed })
    }

    /// `ctx-<agent>`, cached once handed out (no generations here).
    fn context_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        _generation: u64,
    ) -> ContextFuture<'a> {
        self.context_calls.lock().unwrap().push(agent_id.to_owned());
        let answer = self.answer;
        Box::pin(async move {
            if matches!(answer, FakeAnswer::Stall) {
                std::future::pending::<()>().await;
            }
            Ok(format!("ctx-{agent_id}"))
        })
    }

    fn cached_context_id(&self, agent_id: &str) -> Option<String> {
        let calls = self.context_calls.lock().unwrap();
        (!matches!(self.answer, FakeAnswer::Stall) && calls.iter().any(|a| a == agent_id))
            .then(|| format!("ctx-{agent_id}"))
    }

    fn on_lock(&self) {
        *self.locks.lock().unwrap() += 1;
    }

    fn open_in_generation<'a>(
        &'a self,
        _agent_id: &'a str,
        url: &'a str,
        _allow_default: bool,
        _generation: u64,
    ) -> OpenFuture<'a> {
        self.opened.lock().unwrap().push(url.to_owned());
        let origin = url::Url::parse(url)
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_else(|_| "null".to_owned());
        Box::pin(async move {
            Ok(OpenedTab {
                target_id: "tab-open".to_owned(),
                origin,
            })
        })
    }
}

/// `POST <path>` with a JSON `body` and an optional bearer token.
pub async fn post_json(
    addr: std::net::SocketAddr,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> RawResponse {
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    raw_request(addr, head.as_bytes()).await
}
