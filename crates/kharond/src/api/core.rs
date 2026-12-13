//! Transport-independent request handling (REQ-API-002).
//!
//! SPEC §4 requires the MCP and HTTP transports to have identical
//! semantics. Both are thin adapters over this module: a transport
//! extracts the bearer token and the request parameters, calls
//! [`Broker::authenticate`] and [`Broker::dispatch`], and renders the
//! [`Outcome`] or [`ApiError`]. Parameter validation
//! ([`parse_request`], over [`parse_status_query`] and
//! [`parse_items_query`]) lives here too, so a transport cannot
//! accept a request another one refuses. The transports are HTTP
//! (`super::http`, `/v1/*`) and MCP (`super::mcp`, `POST /mcp`); the
//! contract harness in `tests/req_api_002_contract.rs` runs every case
//! against the core directly and against both transports.
//!
//! Ordering per request (SPEC §7, REQ-AUD-003): authenticate, then the
//! lock gate ([`LockController::require_unlocked`], which enforces
//! the idle/absolute timers), then build the response, then append
//! the audit entry, then reply. An audit failure turns the reply into
//! [`ApiError::AUDIT_FAILED`]; nothing is returned that was not
//! logged. Status needs no unlock and is not audited (it is not a §7
//! event).
//!
//! Fills (`fill`, `fill_totp`) take the async [`Broker::fill`] instead
//! of [`Broker::dispatch`] (the browser round trip is async; the read
//! operations stay sync): authenticate, then the lock gate, then the
//! SPEC §8 fill-time re-sync of a stale vault ([`FillSync`]), then
//! resolve the item and — before any secret is decrypted — the grant
//! check (SPEC §5, REQ-APR-001/002; [`super::grant`]): a matching live
//! grant is consumed and the fill proceeds; an explicitly named grant
//! that fails its terms is `denied`; no grant at all makes a
//! [`GrantRequest`](super::grant::GrantRequest) from the live origin
//! the backend observes (REQ-APR-007) and reports `pending_approval`
//! (or `origin_mismatch`, when the tab is not where the agent
//! claimed). An admitted fill decrypts the values into a
//! [`FillPlan`], then the [`FillBackend`], all under one
//! wall-clock fill deadline (REQ-API-009); then zeroize the plan, then
//! append exactly one outcome entry (`fill`, `fill_totp` or
//! `fill_timeout`), then reply. A fill that reaches the browser is two
//! audited transitions (REQ-AUD-003†): a `fill_dispatch` entry is
//! appended *before* the [`FillBackend`] is called (append failure →
//! [`ApiError::AUDIT_FAILED`], no CDP write), and the outcome entry
//! after it. If the handler future is dropped in between (client
//! disconnect), a drop guard wipes the plan and appends a best-effort
//! `fill_aborted`; `kharon audit verify` flags a `fill_dispatch` that
//! has neither.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use kharon_bwcrypto::Secret;
use schemars::JsonSchema;
use serde::Serialize;
use tokio::time::Instant;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::approval::{ApprovalAction, ApprovalTokenStore, TokenGone};
use super::error::{ApiError, Detail};
use super::fill::{
    FillBackend, FillOperation, FillPolicy, FillRequest, FillResult, FillStatus, OpenError,
};
use super::fill_ledger::{Begin, FillLedger, FillLookup};
use super::grant::{
    Channel, Grant, GrantAction, GrantError, GrantPolicy, GrantRequest, GrantRequestArgs,
    GrantRequestBody, GrantScope, GrantStore, GrantTerms, GrantView, RequestState,
};
use super::meta::{ItemMeta, matches_origin, matches_query};
use super::notify::ApprovalNotifier;
use super::open::{OpenResult, verifiable_login_url};
use super::oplog::{OpEvent, OpSink};
use super::rate::{FillBacking, RateDenied, RateLimiter, RatePolicy};
use super::rollback::RollbackGuard;
use super::token::TokenStore;
use super::transport::TransportLimits;
use crate::audit::{AuditLog, Entry, Event};
use crate::cdp::{
    FieldFill, FieldKind, FillOutcome, FillPlan, LiveOrigin, MethodEnd, MethodSource, MethodUse,
    ValuesSent,
};
use crate::lock::{AuditError, Clock, LockController, LockEvent, LockReason, SystemClock};
use crate::origin::{OriginConfig, OriginMatcher};
use crate::sync::wire::SyncResponse;
use crate::sync::{LiveSync, SecretField, SyncError, SyncOutcome, Vault};
use crate::teach::{
    EditRefusal, Entry as TeachEntry, ImportFlags, ImportRefusal, TeachRegistry, WithHook, site_key,
};
use crate::totp::skew::Observation;
use crate::totp::{ClockSample, ClockSkewGate, SkewPolicy, totp_code};
use kharon_recording::LoginMethod;

/// Longest accepted `origin` (bytes).
pub const MAX_ORIGIN_LEN: usize = 2048;
/// Longest accepted `q` (bytes).
pub const MAX_QUERY_LEN: usize = 256;

/// What the lock controller holds while unlocked, as the API sees it:
/// something with a synced vault and the key to its secrets. The
/// daemon's is [`LiveSync`] (or the export loader's session).
pub trait VaultView: ZeroizeOnDrop + Send {
    /// The in-scope items.
    fn vault(&self) -> &Vault;

    /// Decrypt one secret field of one item, per fill only, into a
    /// zeroizing buffer (REQ-CRY-006).
    fn decrypt_secret(
        &self,
        item_id: &str,
        field: SecretField,
    ) -> Result<Zeroizing<Vec<u8>>, SyncError>;

    /// SPEC §8: whether a fill must re-sync first (the vault is older
    /// than [`crate::sync::MAX_SYNC_INTERVAL`] at `now`). A session
    /// that never re-syncs (an export snapshot) is never stale.
    fn is_stale(&self, _now: Instant) -> bool {
        false
    }

    /// Apply a `/api/sync` payload fetched by the broker's
    /// [`FillSync`] (fill-time re-sync, SPEC §8). Only called when
    /// [`Self::is_stale`] said so; the default never is.
    fn apply_sync(&mut self, _sync: &SyncResponse) -> Result<SyncOutcome, SyncError> {
        Ok(SyncOutcome::Synced)
    }
}

/// A boxed fill-time `/api/sync` fetch.
pub type SyncFetch<'a> = Pin<Box<dyn Future<Output = Result<SyncResponse, SyncError>> + Send + 'a>>;

/// Where the fill path fetches a fresh `/api/sync` when the vault is
/// stale (SPEC §8, issue #100). The fetch runs outside the lock
/// controller's mutex; only the CPU-only [`VaultView::apply_sync`]
/// runs under it, as for the background sync.
pub trait FillSync: Send + Sync {
    /// Fetch one full `/api/sync` payload.
    fn fetch(&self) -> SyncFetch<'_>;
}

impl VaultView for LiveSync {
    fn vault(&self) -> &Vault {
        LiveSync::vault(self)
    }

    fn decrypt_secret(
        &self,
        item_id: &str,
        field: SecretField,
    ) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        self.session()
            .decrypt_secret(LiveSync::vault(self), item_id, field)
    }

    fn is_stale(&self, now: Instant) -> bool {
        LiveSync::is_stale(self, now)
    }

    fn apply_sync(&mut self, sync: &SyncResponse) -> Result<SyncOutcome, SyncError> {
        self.apply(sync)
    }
}

/// Where API audit entries go. The daemon's is the [`AuditLog`].
pub trait AuditSink: Send {
    /// Append `entry`, or fail (the request then fails closed).
    fn append(&mut self, entry: Entry) -> Result<(), AuditError>;
    /// REQ-AUD-002 timer leg (#127): anchor the tail if the checkpoint
    /// period has elapsed. Only the real log implements this; test
    /// sinks have nothing to anchor.
    fn checkpoint_if_due(&mut self) -> bool {
        false
    }
    /// REQ-AUD-002 shutdown anchor (#127): checkpoint the head now if
    /// it is not already anchored.
    fn checkpoint_now(&mut self) -> bool {
        false
    }
    /// The last `n` durable entries, newest first (#131 slice 4).
    /// Default: none (test sinks keep no history).
    fn tail(&self, n: usize) -> Vec<Entry> {
        let _ = n;
        Vec::new()
    }
}

impl AuditSink for AuditLog {
    fn append(&mut self, entry: Entry) -> Result<(), AuditError> {
        AuditLog::append(self, entry).map_err(|_| AuditError)
    }
    fn checkpoint_if_due(&mut self) -> bool {
        AuditLog::checkpoint_if_due(self)
    }
    fn checkpoint_now(&mut self) -> bool {
        AuditLog::checkpoint_now(self)
    }
    fn tail(&self, n: usize) -> Vec<Entry> {
        AuditLog::tail(self, n)
    }
}

/// An authenticated agent. Only [`Broker::authenticate`] and
/// [`Broker::authenticate_on_mcp`] make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentId {
    id: String,
    /// The OAuth scope set this identity's token carries
    /// (REQ-OAU-006; #232, design I3). `None` for a config agent:
    /// no scope set, so #200's per-agent allow-list alone decides
    /// what its token may call. `Some` only for a Connect identity
    /// authenticated by an OAuth access token, carrying that
    /// token's granted scopes.
    scopes: Option<Vec<String>>,
}

impl AgentId {
    /// A config-agent identity: no scope set.
    fn config(id: String) -> Self {
        Self { id, scopes: None }
    }

    /// A Connect identity carrying its token's granted scopes.
    fn connect(id: String, scopes: Vec<String>) -> Self {
        Self {
            id,
            scopes: Some(scopes),
        }
    }

    /// The agent id.
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// The granted OAuth scopes, for a Connect identity; `None`
    /// for a config agent.
    pub fn scopes(&self) -> Option<&[String]> {
        self.scopes.as_deref()
    }

    /// Whether this identity is an OAuth Connect (`c-…`): it came
    /// from an access token, so it carries a scope set. Phase 1
    /// Connects have no browser (REQ-OAU-007).
    pub fn is_connect(&self) -> bool {
        self.scopes.is_some()
    }

    /// Whether this identity's token may call `tool`, by scope
    /// alone: config agents always pass (their allow-list is the
    /// only gate); a Connect passes only when one of its granted
    /// scopes' bundles contains the tool (REQ-OAU-006).
    fn scope_allows(&self, tool: &str) -> bool {
        match &self.scopes {
            None => true,
            Some(scopes) => super::oauth::scopes_allow(scopes, tool),
        }
    }
}

/// A validated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `kharon_status` / `GET /v1/status`.
    Status,
    /// `kharon_status` / `GET /v1/status` with `fill_request_id`
    /// (#430, REQ-API-014): the status plus what that fill came to.
    StatusFill {
        /// A caller-supplied fill `request_id` (validated).
        fill_request_id: String,
    },
    /// `kharon_list` / `GET /v1/items?origin=`.
    List {
        /// Origin filter (REQ-API-004).
        origin: Option<String>,
    },
    /// `kharon_search` / `GET /v1/items?q=&origin=`.
    Search {
        /// Search text (non-empty).
        q: String,
        /// Origin filter (REQ-API-004).
        origin: Option<String>,
    },
}

/// `GET /v1/status` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StatusBody {
    /// Whether the broker is locked.
    pub locked: bool,
    /// The calling agent.
    pub agent_id: String,
    /// The agent's active grants.
    pub grants: Vec<GrantView>,
    /// The agent's cached browser context (REQ-ARCH-005, #65), from the
    /// cache only: reading status never connects. `null` before the
    /// first `kharon_context` / fill, after a lock, and once the
    /// connection that owned it has ended.
    pub browser_context_id: Option<String>,
    /// What the fill under the asked `fill_request_id` came to (#430,
    /// REQ-API-014), the calling agent's fills only. Present only when
    /// `fill_request_id` was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fill: Option<FillLookup>,
}

/// `POST /v1/context` / `kharon_context` body (REQ-ARCH-005, #65).
/// `browser_context_id` is present only on `ok`; `detail` is a fixed
/// code on `error` (`cdp_error`, `fill_unavailable`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ContextResult {
    /// `ok`, `timeout` or `error`.
    pub status: &'static str,
    /// The agent's `browserContextId`: open pages for the agent in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_context_id: Option<String>,
    /// A fixed code on `error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
}

/// A successful response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Status.
    Status(StatusBody),
    /// List or search result.
    Items(Vec<ItemMeta>),
    /// `fill` / `fill_totp` result (any status, including refusals).
    Fill(FillResult),
    /// `kharon_context` result (any status).
    Context(ContextResult),
    /// `kharon_request_grant` result (any state, including refusals).
    GrantRequest(GrantRequestBody),
    /// `kharon_open` result: target id and live origin only.
    Open(OpenResult),
}

impl Outcome {
    /// The JSON body.
    pub fn body(&self) -> serde_json::Value {
        let v = match self {
            Self::Status(s) => serde_json::to_value(s),
            Self::Items(items) => serde_json::to_value(items),
            Self::Fill(r) => serde_json::to_value(r),
            Self::Context(r) => serde_json::to_value(r),
            Self::GrantRequest(r) => serde_json::to_value(r),
            Self::Open(r) => serde_json::to_value(r),
        };
        v.expect("invariant: API bodies serialize")
    }
}

/// The read operations, before their parameters are validated: what
/// a transport recognizes from its route (HTTP path) or tool name
/// (MCP), handed to [`parse_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// `kharon_status` / `GET /v1/status`.
    Status,
    /// `GET /v1/items`: `q` present → search, else list.
    Items,
    /// `kharon_list`: the items parameters without `q` (a `q` is an
    /// unknown parameter here, not a silent switch to search).
    List,
    /// `kharon_search`: the items parameters with `q` required.
    Search,
}

/// The single entry point for parameter validation: every transport
/// decodes its parameters into `(name, value)` pairs and calls this.
pub fn parse_request<'a>(
    op: Operation,
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<Request, ApiError> {
    match op {
        Operation::Status => parse_status_query(pairs),
        Operation::Items => parse_items_query(pairs),
        Operation::List => {
            let pairs: Vec<_> = pairs.into_iter().collect();
            if pairs.iter().any(|(k, _)| *k == "q") {
                return Err(ApiError::bad_request(Detail::UnknownParameter));
            }
            parse_items_query(pairs)
        }
        Operation::Search => match parse_items_query(pairs)? {
            r @ Request::Search { .. } => Ok(r),
            _ => Err(ApiError::bad_request(Detail::MissingParameter)),
        },
    }
}

/// Validate a context request (`POST /v1/context` body, `kharon_context`
/// arguments; #65): there are no parameters, so the body is empty or
/// `{}`. Anything else is refused rather than ignored.
pub fn parse_context_body(bytes: &[u8]) -> Result<(), ApiError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Err(_) => Err(ApiError::bad_request(Detail::InvalidJsonBody)),
        Ok(serde_json::Value::Object(m)) if m.is_empty() => Ok(()),
        Ok(serde_json::Value::Object(_)) => Err(ApiError::bad_request(Detail::UnknownParameter)),
        Ok(_) => Err(ApiError::bad_request(Detail::InvalidArguments)),
    }
}

/// Validate status parameters: `fill_request_id` alone (#430,
/// REQ-API-014). Any other parameter, or a repeat, is refused rather
/// than ignored.
pub fn parse_status_query<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<Request, ApiError> {
    let mut fill_request_id = None;
    for (k, v) in pairs {
        if k != "fill_request_id" {
            return Err(ApiError::bad_request(Detail::UnknownParameter));
        }
        if fill_request_id.replace(v).is_some() {
            return Err(ApiError::bad_request(Detail::DuplicateParameter));
        }
    }
    match fill_request_id {
        None => Ok(Request::Status),
        Some(id) if super::fill_ledger::valid_request_id(id) => Ok(Request::StatusFill {
            fill_request_id: id.to_owned(),
        }),
        Some(_) => Err(ApiError::bad_request(Detail::InvalidRequestId)),
    }
}

/// Validate `/v1/items` parameters (shared by every transport).
/// `q` present → search, else list. Unknown or repeated parameters
/// are refused rather than ignored.
pub fn parse_items_query<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<Request, ApiError> {
    let mut q = None;
    let mut origin = None;
    for (k, v) in pairs {
        let slot = match k {
            "q" => &mut q,
            "origin" => &mut origin,
            _ => return Err(ApiError::bad_request(Detail::UnknownParameter)),
        };
        if slot.replace(v).is_some() {
            return Err(ApiError::bad_request(Detail::DuplicateParameter));
        }
    }
    let origin = origin.map(validate_origin).transpose()?;
    match q {
        None => Ok(Request::List { origin }),
        Some(q) if q.len() > MAX_QUERY_LEN => Err(ApiError::bad_request(Detail::ParameterTooLong)),
        Some(q) if q.trim().is_empty() => Err(ApiError::bad_request(Detail::EmptyQuery)),
        Some(q) => Ok(Request::Search {
            q: q.to_owned(),
            origin,
        }),
    }
}

pub(crate) fn validate_origin(origin: &str) -> Result<String, ApiError> {
    if origin.len() > MAX_ORIGIN_LEN {
        return Err(ApiError::bad_request(Detail::ParameterTooLong));
    }
    match Url::parse(origin) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {
            Ok(origin.to_owned())
        }
        _ => Err(ApiError::bad_request(Detail::InvalidOrigin)),
    }
}

/// The agent-facing half of the daemon: tokens, the lock controller
/// (and through it the session), origin policy, audit.
pub struct Broker<S: VaultView, C: Clock = SystemClock> {
    tokens: TokenStore,
    lock: Mutex<LockController<S, C>>,
    audit: Arc<Mutex<Box<dyn AuditSink>>>,
    /// Operator log lines for fill outcomes and grant decisions
    /// (#435): the value-free trace beside the audit record, printed
    /// to stderr unless a test sink replaces it.
    op_log: OpSink,
    origin_cfg: OriginConfig,
    clock_skew: ClockSkewGate,
    fill_backend: Option<Arc<dyn FillBackend>>,
    fill_policy: FillPolicy,
    plan_wiped: Option<PlanWipedHook>,
    fill_sync: Option<Arc<dyn FillSync>>,
    /// The grant model (SPEC §5, #20): grants and requests, guarded
    /// separately from the session so owner operations never hold
    /// the lock controller.
    grants: Mutex<GrantStore>,
    /// Time source for grant TTLs and the request timeout: the
    /// broker's injected clock in tests, [`SystemClock`] in the
    /// daemon (whose lock controller runs on the same clock).
    grant_clock: Arc<dyn Clock>,
    /// One-time ntfy approval tokens (REQ-APR-004, #21): a pair is
    /// minted for every pending grant request when it is created.
    approval_tokens: Mutex<ApprovalTokenStore>,
    /// Publishes new grant requests to the owner's approval channel
    /// (REQ-APR-004 send half, #128). `None` = no channel configured;
    /// requests then wait on the CLI / web UI alone.
    approval_notifier: Option<Arc<dyn ApprovalNotifier>>,
    /// The taught login methods (#382). `None` = none installed: no
    /// fill consults a method and no prompt names a rung.
    teach_registry: Option<Arc<TeachRegistry>>,
    /// Rate limits, suspension, and agent revocation (REQ-RL-*,
    /// REQ-REV-001). Separate from the lock controller so owner
    /// revoke/panic never needs the session.
    rates: Mutex<RateLimiter>,
    /// Transport-level `/mcp` budgets (#200): per client IP before
    /// auth, per agent after. On the broker because both `/mcp`
    /// listeners (tailnet `[api]`, `[public_ingress]`) share it, so
    /// an agent's budget is one budget across both.
    transport: TransportLimits,
    /// Sync rollback high-water marks since unlock (REQ-REV-004).
    rollback: Mutex<RollbackGuard>,
    /// OAuth discovery (REQ-OAU-001; #228), when `[oauth]` is
    /// configured: the `/mcp` transports read the 401 challenge from
    /// it and `[public_ingress]` serves its protected-resource
    /// document. `None` keeps every pre-N3 response shape.
    oauth: Option<super::oauth::Discovery>,
    /// The OAuth token store (REQ-OAU-004/-005; #231), when
    /// `[oauth]` is configured: `kh_at_` tokens authenticate
    /// against it on `/mcp` (never on `/v1/*`), and a panic ends
    /// every Connect it holds.
    oauth_store: Option<Arc<super::oauth_store::OauthStore>>,
    /// Live connector sessions (REQ-OAU-007; #235 slice 6), when
    /// `[connector]` is configured: the connector hub. A Connect
    /// with a live, unexpired session has a browser; without this
    /// every Connect answers `no_browser`, as in phase 1.
    connector_sessions: Option<Arc<dyn crate::connector::ConnectorSessions>>,
    /// Panic hooks (#252): run on every [`Self::panic_lock`],
    /// whatever its outcome. Registered after construction (the
    /// owner UI is built from the broker, so it cannot be a builder
    /// argument): the daemon registers the owner UI's sealed-token
    /// invalidation here, so no panic caller has to remember it.
    panic_hooks: Mutex<Vec<PanicHook>>,
    /// What each caller-supplied fill `request_id` came to, per agent
    /// (#430, REQ-API-014): answers `kharon_status`'s
    /// `fill_request_id` and stops a reused id from filling twice.
    fill_ledger: Mutex<FillLedger>,
}

/// Called with every resolved [`FillPlan`] after its values were
/// zeroized (tests prove the wipe; REQ-API-009).
pub type PlanWipedHook = Arc<dyn Fn(&FillPlan) + Send + Sync>;

/// Runs on every broker panic, whatever the panic's outcome
/// (#252). `Fn()`, not a result: a hook cannot fail a panic.
pub type PanicHook = Arc<dyn Fn() + Send + Sync>;

/// A fresh broker-side request id: 128 random bits, hex. Ties a
/// `fill_dispatch` to its outcome entry (REQ-AUD-003†).
fn new_request_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// Stamp an audit entry with the client address of the call that
/// produced it, when the call arrived over a network transport
/// (#200). Direct (in-process) calls pass `None` and stay unstamped.
fn stamp(entry: Entry, client_ip: &Option<std::net::IpAddr>) -> Entry {
    match client_ip {
        Some(ip) => entry.client_ip(ip.to_string()),
        None => entry,
    }
}

/// The grant action of a fill operation (SPEC §5's `actions`).
fn grant_action(op: FillOperation) -> GrantAction {
    match op {
        FillOperation::Fill => GrantAction::Fill,
        FillOperation::FillTotp => GrantAction::Totp,
    }
}

/// The item an audit entry names for a grant: the item of an
/// item-scoped grant. A collection grant names no single item.
fn grant_item_id(grant: &Grant) -> Option<String> {
    match &grant.scope {
        GrantScope::Item(id) => Some(id.clone()),
        GrantScope::Collection(_) => None,
    }
}

/// The terminal `grant_request` denial for a pending request that a
/// panic or agent revoke drops (#196, REQ-AUD-003). It is shaped like
/// the timeout and owner denials, so the start-up scan (#130) counts
/// the request as resolved and has nothing to mark `abandoned`.
fn dropped_request_entry(req: &GrantRequest, detail: &'static str) -> Entry {
    Entry::new(Event::GrantRequest)
        .agent_id(req.agent_id.clone())
        .item_id(req.item_id.clone())
        .origin(req.observed_origin.clone())
        .request_id(req.id.clone())
        .result("denied")
        .detail_code(detail)
}

/// Owns a resolved [`FillPlan`] for the rest of [`Broker::fill`]. On
/// drop, on every path (normal return, `?`, or the handler future being
/// dropped mid-fill), the plan's values are zeroized and the wipe hook
/// runs; if `abort_entry` is still set (dispatched, no outcome yet) it
/// is appended best effort: the request is already gone, so there is
/// nobody to fail, and a lost append leaves the orphan `fill_dispatch`
/// for the verifier.
struct DispatchGuard<'b, S: VaultView, C: Clock> {
    plan: FillPlan,
    plan_wiped: Option<&'b PlanWipedHook>,
    audit: &'b Arc<Mutex<Box<dyn AuditSink>>>,
    /// Operator log lines (#435): an aborted fill's line is emitted
    /// here, beside its best-effort `fill_aborted` append.
    op_log: &'b OpSink,
    abort_entry: Option<Entry>,
    /// The grant store and the grant whose use this fill spent at
    /// admission (REQ-APR-008).
    grants: &'b Mutex<GrantStore>,
    /// Restores the idle deferral when the use comes back (#215).
    /// Taken only after the store guard drops.
    lock: &'b Mutex<LockController<S, C>>,
    grant_clock: &'b dyn Clock,
    grant_id: String,
}

impl<S: VaultView, C: Clock> Drop for DispatchGuard<'_, S, C> {
    fn drop(&mut self) {
        // REQ-APR-008 (#151): every way a fill ends passes through
        // here (outcome, deadline before dispatch, dropped handler).
        // If no field value ever left the broker, the use comes back,
        // and the grant defers the idle lock again (#215). The store
        // guard is dropped before the controller is taken: fill
        // admission holds them in the other order.
        if !self.plan.values_sent.get() {
            let restored = {
                let mut store = self.grants.lock().unwrap_or_else(|p| p.into_inner());
                if store.refund(&self.grant_id) {
                    let now = self.grant_clock.now();
                    store
                        .grant(&self.grant_id)
                        .filter(|g| g.is_live(now))
                        .map(|g| g.expires_at)
                } else {
                    None
                }
            };
            if let Some(expires_at) = restored {
                self.lock
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .hold_idle_for_grant(&self.grant_id, expires_at);
            }
        }
        for f in &mut self.plan.fields {
            f.value.zeroize();
        }
        if let Some(hook) = self.plan_wiped {
            hook(&self.plan);
        }
        if let Some(mut entry) = self.abort_entry.take() {
            entry.live_origin = self.plan.live_origin.get();
            let _ = self
                .audit
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .append(entry.clone());
            // #435: the aborted fill's one operator line, from the
            // same fields its `fill_aborted` entry carries.
            (self.op_log)(&OpEvent::fill(
                entry.request_id.clone(),
                entry.grant_id.clone(),
                entry.item_id.clone(),
                entry.live_origin.as_deref().and_then(super::oplog::site_of),
                None,
                "aborted",
                entry.detail_code.as_deref(),
            ));
        }
    }
}

/// Holds a caller-supplied fill `request_id` open in the ledger (#430,
/// REQ-API-014) while the fill runs. Settled by [`Broker::fill_from`]
/// with the result; on any other way out (an API error, the handler
/// dropped) the drop records it: `unknown` if the values had left the
/// broker, otherwise forgotten, since nothing reached the page.
struct LedgerHold<'b> {
    ledger: &'b Mutex<FillLedger>,
    clock: &'b dyn Clock,
    agent: String,
    id: String,
    sent: Option<ValuesSent>,
    open: bool,
}

/// [`LedgerHold`]'s detail for a fill that ended without a reply.
const REPLY_LOST: &str = "reply_lost";

impl LedgerHold<'_> {
    fn settle(&mut self, result: &FillResult) {
        let dispatched = self.sent.as_ref().is_some_and(ValuesSent::get);
        self.ledger
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .finish(
                &self.agent,
                &self.id,
                result,
                dispatched,
                self.clock.now().as_secs(),
            );
        self.open = false;
    }
}

impl Drop for LedgerHold<'_> {
    fn drop(&mut self) {
        if self.open {
            let sent = self.sent.as_ref().is_some_and(ValuesSent::get);
            self.ledger
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .abandon(
                    &self.agent,
                    &self.id,
                    sent,
                    REPLY_LOST,
                    self.clock.now().as_secs(),
                );
        }
    }
}

/// Appends a context request's `aborted` outcome if the handler is
/// dropped between `context_open` and its outcome (best effort, like
/// `fill_aborted`).
struct ContextGuard<'b> {
    audit: &'b Mutex<Box<dyn AuditSink>>,
    abort_entry: Option<Entry>,
}

impl Drop for ContextGuard<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.abort_entry.take() {
            let _ = self
                .audit
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .append(entry);
        }
    }
}

/// Why a fill stopped before the browser.
enum Unresolved {
    /// The lock gate refused: `423 locked`, like list/search.
    Locked,
    /// A `FillResult` refusal.
    Refused(FillStatus),
    /// REQ-APR-001: the item exists and a browser is wired, but no
    /// live grant matches. The async half of [`Broker::fill`] makes
    /// the grant request (it needs the backend's live-origin
    /// observation, which is a browser round trip).
    NeedsApproval,
}

/// Move decrypted bytes into a zeroizing `String`; non-UTF-8 is wiped
/// and refused.
fn into_text(mut bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, FillStatus> {
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            e.into_bytes().zeroize();
            Err(FillStatus::DecryptFailed)
        }
    }
}

impl<S: VaultView, C: Clock> Broker<S, C> {
    /// Assemble a broker.
    pub fn new(
        tokens: TokenStore,
        lock: LockController<S, C>,
        audit: Box<dyn AuditSink>,
        origin_cfg: OriginConfig,
    ) -> Self {
        Self {
            tokens,
            lock: Mutex::new(lock),
            audit: Arc::new(Mutex::new(audit)),
            op_log: super::oplog::stderr_sink(),
            origin_cfg,
            clock_skew: ClockSkewGate::default(),
            fill_backend: None,
            fill_policy: FillPolicy::default(),
            plan_wiped: None,
            fill_sync: None,
            grants: Mutex::new(GrantStore::new(false)),
            grant_clock: Arc::new(SystemClock),
            approval_tokens: Mutex::new(ApprovalTokenStore::new()),
            approval_notifier: None,
            teach_registry: None,
            rates: Mutex::new(RateLimiter::new(RatePolicy::default())),
            transport: TransportLimits::new(),
            rollback: Mutex::new(RollbackGuard::new()),
            oauth: None,
            oauth_store: None,
            connector_sessions: None,
            panic_hooks: Mutex::new(Vec::new()),
            fill_ledger: Mutex::new(FillLedger::new()),
        }
    }

    /// Register a hook that runs on every [`Self::panic_lock`]
    /// (#252), whatever the panic's outcome — including when the
    /// panic unwinds, and, for the owner socket's blocking call,
    /// when the awaiting future is dropped (that task is detached,
    /// so the panic still runs to its end). The daemon registers
    /// `OwnerUi::invalidate_sealed` here when the owner UI is
    /// configured, replacing the per-caller calls the web route and
    /// the owner socket used to make. Hooks run in registration
    /// order, after the panic itself, with no broker lock held.
    pub fn add_panic_hook(&self, hook: PanicHook) {
        self.panic_hooks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(hook);
    }

    /// Run the registered panic hooks. The hook list is cloned out
    /// first, so a hook may call back into the broker.
    fn run_panic_hooks(&self) {
        let hooks = self
            .panic_hooks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        for hook in hooks {
            hook();
        }
    }

    /// Serve OAuth discovery (REQ-OAU-001; #228): `[public_ingress]`
    /// answers the RFC 9728 document and the `/mcp` 401 carries the
    /// discovery challenge. The daemon builds the [`super::oauth::Discovery`]
    /// from the validated config at startup.
    pub fn with_oauth(mut self, discovery: super::oauth::Discovery) -> Self {
        self.oauth = Some(discovery);
        self
    }

    /// The OAuth discovery this broker serves, when `[oauth]` is
    /// configured.
    pub fn oauth_discovery(&self) -> Option<&super::oauth::Discovery> {
        self.oauth.as_ref()
    }

    /// Carry the OAuth token store (REQ-OAU-004/-005; #231): the
    /// daemon loads it from `data_dir/oauth/state.json` before any
    /// listener opens, and shares the one store with the owner UI's
    /// token endpoints.
    pub fn with_oauth_store(mut self, store: Arc<super::oauth_store::OauthStore>) -> Self {
        self.oauth_store = Some(store);
        self
    }

    /// The OAuth token store, when `[oauth]` is configured.
    pub fn oauth_store(&self) -> Option<&Arc<super::oauth_store::OauthStore>> {
        self.oauth_store.as_ref()
    }

    /// Carry the connector hub's live sessions (REQ-OAU-007;
    /// #235 slice 6): the daemon shares the one hub with the fill
    /// backend, so the session `require_browser` admits is the
    /// session a fill then rides.
    pub fn with_connector_sessions(
        mut self,
        sessions: Arc<dyn crate::connector::ConnectorSessions>,
    ) -> Self {
        self.connector_sessions = Some(sessions);
        self
    }

    /// When `agent_id`'s live, unexpired connector session attached
    /// (Unix seconds), or `None` when it has none — no hub wired,
    /// no session, or a session whose token record has ended. The
    /// Connections page's "browser attached" half (#235 slice 6).
    pub fn connector_session_since(&self, agent_id: &str) -> Option<u64> {
        self.connector_sessions
            .as_ref()
            .and_then(|sessions| sessions.session_since(agent_id))
    }

    /// The wire version `agent_id`'s live, unexpired connector
    /// session negotiated (#436), or `None` on the same terms as
    /// [`Self::connector_session_since`].
    pub fn connector_session_wire_version(&self, agent_id: &str) -> Option<u8> {
        self.connector_sessions
            .as_ref()
            .and_then(|sessions| sessions.session_wire_version(agent_id))
    }

    /// Use `clock` for grant TTLs and the request timeout instead of
    /// the system clock (tests drive both lock and grant timers with
    /// one `ManualClock`).
    pub fn with_grant_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.grant_clock = clock;
        self
    }

    /// Publish new grant requests (and panic locks) to the owner's
    /// approval channel (REQ-APR-004 send half, #128). Without one,
    /// requests are visible only on the CLI / web UI channels.
    pub fn with_approval_notifier(mut self, notifier: Arc<dyn ApprovalNotifier>) -> Self {
        self.approval_notifier = Some(notifier);
        self
    }

    /// Fill by the site's taught login method when the registry holds
    /// one (#382), and name its rung on replies, audit entries and
    /// approval prompts.
    pub fn with_teach_registry(mut self, registry: Arc<TeachRegistry>) -> Self {
        self.teach_registry = Some(registry);
        self
    }

    /// The installed teach registry, if any.
    pub fn teach_registry(&self) -> Option<&Arc<TeachRegistry>> {
        self.teach_registry.as_ref()
    }

    /// The installed registry, or `teach_unavailable`.
    fn teach_registry_for_edit(&self) -> Result<&Arc<TeachRegistry>, TeachOpError> {
        self.teach_registry
            .as_ref()
            .ok_or(TeachOpError::Unavailable)
    }

    /// The audit entry of an owner edit: the domain as origin, the method's
    /// provenance digest (or `hand_written`), channel `cli`. No selector, no
    /// value, no page text.
    fn teach_audit_entry(event: Event, entry: &TeachEntry) -> Entry {
        let audit = Entry::new(event)
            .origin(entry.method.site.domain.clone())
            .channel("cli")
            .result("ok");
        match entry.method.digest() {
            Some(digest) => audit.file_sha256(digest),
            None => audit.detail_code("hand_written"),
        }
    }

    /// Run one registry edit with its audit entry appended inside the registry's
    /// commit, under its lock: the entry is written after every check passed and
    /// before the change is put in place, so a refusal appends nothing and a failed
    /// append (`audit_failed`) changes nothing. If the file then cannot be put in
    /// place, one more entry for the op with result `store_failed` is appended
    /// (best effort) so the log does not claim a change that did not happen.
    fn teach_edit<R>(
        &self,
        event: Event,
        step: Option<u32>,
        run: impl FnOnce(
            &TeachRegistry,
            &mut dyn FnMut(&TeachEntry) -> Result<(), ()>,
        ) -> Result<TeachEntry, WithHook<R, ()>>,
    ) -> Result<TeachEntry, TeachOpError>
    where
        TeachOpError: From<R>,
    {
        let registry = self.teach_registry_for_edit()?;
        let appended: std::cell::Cell<Option<TeachEntry>> = std::cell::Cell::new(None);
        let audit_for = |e: &TeachEntry| {
            let audit = Self::teach_audit_entry(event.clone(), e);
            match step {
                Some(s) => audit.step_index(u64::from(s)),
                None => audit,
            }
        };
        let mut hook = |e: &TeachEntry| {
            self.append(audit_for(e)).map_err(|_| ())?;
            appended.set(Some(e.clone()));
            Ok(())
        };
        match run(registry, &mut hook) {
            Ok(entry) => Ok(entry),
            Err(WithHook::Hook(())) => Err(TeachOpError::AuditFailed),
            Err(WithHook::Refused(r)) => {
                let err = TeachOpError::from(r);
                if err == TeachOpError::StoreFailed
                    && let Some(entry) = appended.take()
                {
                    let _ = self.append(audit_for(&entry).result("store_failed"));
                }
                Err(err)
            }
        }
    }

    /// Owner op: add a login method (#382). `replace` overwrites an existing
    /// entry; `accept_main_world` admits a recording made in the page's own
    /// world. One audit entry on success, none on a refusal.
    pub fn teach_import(
        &self,
        method: LoginMethod,
        flags: ImportFlags,
    ) -> Result<TeachEntry, TeachOpError> {
        self.teach_registry_for_edit()?;
        let now = now_rfc3339().ok_or(TeachOpError::StoreFailed)?;
        self.teach_edit(Event::TeachImport, None, |reg, hook| {
            reg.import_with(method, flags, &now, hook)
        })
    }

    /// Owner op: every entry, sorted by domain. Not audited.
    pub fn teach_list(&self) -> Result<Vec<TeachEntry>, TeachOpError> {
        let registry = self.teach_registry_for_edit()?;
        Ok(registry.list().into_iter().map(|(_, e)| e).collect())
    }

    /// Owner op: one entry, by host or site key. Not audited.
    pub fn teach_show(&self, domain: &str) -> Result<TeachEntry, TeachOpError> {
        let registry = self.teach_registry_for_edit()?;
        registry
            .get(&site_key(domain))
            .ok_or(TeachOpError::NotFound)
    }

    /// Owner op: put `selector` first for flat step `step`. The audit entry
    /// names the step, never the selector.
    pub fn teach_override(
        &self,
        domain: &str,
        step: u32,
        selector: &str,
    ) -> Result<TeachEntry, TeachOpError> {
        let domain = site_key(domain);
        self.teach_edit(Event::TeachOverride, Some(step), |reg, hook| {
            reg.set_override_with(&domain, step, selector, hook)
        })
    }

    /// Owner op: clear the stale mark.
    pub fn teach_clear_stale(&self, domain: &str) -> Result<TeachEntry, TeachOpError> {
        let domain = site_key(domain);
        self.teach_edit(Event::TeachClearStale, None, |reg, hook| {
            reg.clear_stale_with(&domain, hook)
        })
    }

    /// Owner op: remove the entry; the removed entry is returned.
    pub fn teach_remove(&self, domain: &str) -> Result<TeachEntry, TeachOpError> {
        let domain = site_key(domain);
        self.teach_edit(Event::TeachRemove, None, |reg, hook| {
            reg.remove_with(&domain, hook)
        })
    }

    /// Apply `[policy]` to the grant store (standing grants on/off).
    pub fn with_grant_policy(mut self, policy: GrantPolicy) -> Self {
        self.grants
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .set_allow_standing(policy.allow_standing);
        self
    }

    /// Apply `[policy]` rate-limit / suspension thresholds (REQ-RL-*).
    pub fn with_rate_policy(mut self, policy: RatePolicy) -> Self {
        self.rates
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .set_policy(policy);
        self
    }

    /// Apply durable revoke / suspension state rebuilt from the
    /// audit log at startup (#132; see
    /// [`crate::api::revocation::DurableState`]). Builder step: the
    /// daemon folds the verified log before constructing the broker
    /// and applies the state here, before anything is served.
    pub fn with_durable_state(mut self, state: crate::api::revocation::DurableState) -> Self {
        let rates = self.rates.get_mut().unwrap_or_else(|p| p.into_inner());
        state.apply(rates, &self.tokens);
        self
    }

    /// The rate / suspension gate (tests seed and inspect).
    pub fn rate_limiter(&self) -> &Mutex<RateLimiter> {
        &self.rates
    }

    /// The grant store (owner operations below; tests seed and
    /// inspect through it).
    pub fn grant_store(&self) -> &Mutex<GrantStore> {
        &self.grants
    }

    /// The grant clock's current reading.
    pub(crate) fn grant_now(&self) -> std::time::Duration {
        self.grant_clock.now()
    }

    /// Re-sync a stale vault through `source` before a fill resolves
    /// its item (SPEC §8). Without one, a fill against a stale session
    /// is refused `error`/`sync_failed`.
    pub fn with_fill_sync(mut self, source: Arc<dyn FillSync>) -> Self {
        self.fill_sync = Some(source);
        self
    }

    /// Fill through `backend` (without one every fill is
    /// `error`/`fill_unavailable`).
    ///
    /// Also installs the lock controller's lock hook (replacing any
    /// earlier one): every lock, whatever its path, calls
    /// [`FillBackend::on_lock`], which closes the backend's CDP sessions
    /// (SPEC §8; issue #66).
    pub fn with_fill_backend(mut self, backend: Box<dyn FillBackend>) -> Self {
        let backend: Arc<dyn FillBackend> = Arc::from(backend);
        let hook = Arc::clone(&backend);
        self.lock
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .set_lock_hook(Box::new(move |_| hook.on_lock()));
        self.fill_backend = Some(backend);
        self
    }

    /// Use `[policy] fill_deadline`, `allow_default_context` and
    /// `allow_cross_origin_iframe_hosts` (default: 10 s, false, none).
    pub fn with_fill_policy(mut self, policy: FillPolicy) -> Self {
        self.fill_policy = policy;
        self
    }

    /// Observe every fill plan after its values were wiped (tests).
    pub fn with_plan_wiped_hook(mut self, hook: PlanWipedHook) -> Self {
        self.plan_wiped = Some(hook);
        self
    }

    /// Send operator log lines (#435) to `sink` instead of stderr
    /// (tests capture the lines and scan them for canaries).
    pub fn with_op_log_sink(mut self, sink: OpSink) -> Self {
        self.op_log = sink;
        self
    }

    /// Emit one operator log line (#435). Called only after the
    /// outcome's / decision's audit append has succeeded, from that
    /// append's call site, so the line count mirrors REQ-AUD-003's
    /// exactly-one-entry rule: one line per fill outcome and per
    /// grant decision, and none for sub-steps (a `fill_dispatch`, a
    /// scrub, a deduped request retry) or for an append that failed.
    fn log_op(&self, event: &OpEvent) {
        (self.op_log)(event);
    }

    /// The operator line for a `request_grant` refusal that created
    /// no request (#435): no request or grant id exists, and the
    /// validated claim names the site.
    fn log_grant_refusal(&self, args: &GrantRequestArgs, status: &str, detail: Option<&str>) {
        self.log_op(&OpEvent::grant(
            None,
            None,
            Some(args.item_id.clone()),
            super::oplog::site_of(&args.expected_origin),
            status,
            detail,
        ));
    }

    /// The operator line for a grant decision recorded on `req`
    /// (creation, denial, timeout, drop): the request's own ids and
    /// observed origin, as its audit entry carries.
    fn log_grant_on(&self, req: &GrantRequest, status: &str, detail: Option<&str>) {
        self.log_op(&OpEvent::grant(
            Some(req.id.clone()),
            req.grant_id.clone(),
            Some(req.item_id.clone()),
            super::oplog::site_of(&req.observed_origin),
            status,
            detail,
        ));
    }

    /// The fill policy in force.
    pub fn fill_policy(&self) -> &FillPolicy {
        &self.fill_policy
    }

    /// Use `[policy] clock_skew_warn` / `clock_skew_refuse` instead of
    /// the 30 s / 90 s defaults (REQ-API-007).
    pub fn with_clock_skew_policy(mut self, policy: SkewPolicy) -> Self {
        self.clock_skew = ClockSkewGate::new(policy);
        self
    }

    /// The REQ-API-007 clock gate `fill_totp` consults.
    pub fn clock_skew(&self) -> &ClockSkewGate {
        &self.clock_skew
    }

    /// Record a server clock sample (REQ-API-007): update the gate and
    /// append the `clock_skew` audit entry if the sample warrants one.
    /// The gate is updated even if the append fails (a refusal must not
    /// depend on the log being writable); the append result is returned
    /// alongside so the caller can report it.
    pub fn observe_clock(&self, sample: ClockSample) -> (Observation, Result<(), ApiError>) {
        let obs = self.clock_skew.observe(sample);
        let appended = match obs.audit.clone() {
            Some(entry) => self
                .audit
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .append(entry)
                .map_err(|_| ApiError::AUDIT_FAILED),
            None => Ok(()),
        };
        (obs, appended)
    }

    /// The lock controller (owner unlock, sync, tests). A
    /// `std::sync::Mutex`: never hold the guard across an `.await`.
    pub fn lock_controller(&self) -> &Mutex<LockController<S, C>> {
        &self.lock
    }

    /// Append an entry to the broker's audit log (owner actions:
    /// the `export_loaded` entry of an export-mode unlock,
    /// REQ-EXP-004). Fails as [`ApiError::AUDIT_FAILED`], like every
    /// audited path (REQ-AUD-003).
    pub fn append_audit(&self, entry: Entry) -> Result<(), ApiError> {
        self.append(entry)
    }

    /// The last `n` audit entries, newest first, for the owner web
    /// UI's audit tail (#131 slice 4). Waits behind an in-flight
    /// append (the sink's lock), so call it on a blocking thread.
    pub fn recent_audit(&self, n: usize) -> Vec<Entry> {
        self.audit.lock().unwrap_or_else(|p| p.into_inner()).tail(n)
    }

    /// REQ-AUD-002 timer leg (#127): ask the audit log to anchor its
    /// tail if the checkpoint period has elapsed. Called by the
    /// daemon's timer task on a blocking thread (a checkpoint push is
    /// network I/O). Returns whether a checkpoint was delivered.
    pub fn checkpoint_audit_if_due(&self) -> bool {
        self.audit
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .checkpoint_if_due()
    }

    /// REQ-AUD-002 shutdown anchor (#127): checkpoint the audit head
    /// now if it is not already anchored. Same blocking-thread rule as
    /// [`Self::checkpoint_audit_if_due`].
    pub fn checkpoint_audit_now(&self) -> bool {
        self.audit
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .checkpoint_now()
    }

    /// Route the lock controller's transitions into the audit log
    /// (REQ-AUD-003): `Unlocked` → `unlock`, locks → `lock` /
    /// `key_rotated` / `scope_widened` / `panic` /
    /// `rollback_detected` (via [`LockEvent::audit_entry`]). The
    /// daemon calls this at startup; until it is called, transitions
    /// are unaudited (the state machine's unit tests wire their own
    /// sink instead). Panic and rollback have no separate broker
    /// append — this sink is their only entry, so a second append
    /// would double-write (REQ-AUD-003). Because the controller
    /// enforces REQ-AUD-003 fail-closed on the `Unlocked` entry, an
    /// audit failure rolls the unlock back — exactly as if the sink
    /// had been wired by hand.
    pub fn wire_lock_audit(&self) {
        let audit = Arc::clone(&self.audit);
        let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        lock.set_event_sink(Box::new(move |event: LockEvent| {
            let Some(entry) = event.audit_entry() else {
                return Ok(());
            };
            audit
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .append(entry)
                .map_err(|_| AuditError)
        }));
    }

    /// Verify a bearer token (REQ-API-003). One Argon2id evaluation:
    /// async transports call this from a blocking thread.
    pub fn authenticate(&self, token: &str) -> Result<AgentId, ApiError> {
        let id = self
            .tokens
            .authenticate(token)
            .map_err(|_| ApiError::INVALID_TOKEN)?;
        if self
            .rates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_revoked(&id)
        {
            return Err(ApiError::INVALID_TOKEN);
        }
        Ok(AgentId::config(id))
    }

    /// Authenticate a bearer token presented on `POST /mcp`
    /// (REQ-OAU-004; #231): the one surface that dispatches on
    /// prefix. `kh_at_` goes to the OAuth token store — a SHA-256
    /// lookup, never an Argon2id evaluation (REQ-OAU-008) — and
    /// everything else takes the config-agent path above. A
    /// connector-audience access token is [`ApiError::INVALID_TOKEN`]
    /// here, before the scope gate (N3 phase 2, D4): the client is
    /// not invited to step up, and the call never becomes a tool
    /// result. The `/v1/*` handlers keep calling
    /// [`Self::authenticate`], so a `kh_at_` token there is refused
    /// like any unknown token.
    pub fn authenticate_on_mcp(&self, token: &str) -> Result<AgentId, ApiError> {
        if token.starts_with("kh_at_") {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let conn = self
                .oauth_store
                .as_ref()
                .and_then(|store| store.authenticate_access(token, now))
                .ok_or(ApiError::INVALID_TOKEN)?;
            // Before scopes. A connector audience is not a missing
            // scope: 401 invalid_token, the same shape as any other
            // auth failure, never 403 insufficient_scope.
            if conn.audience != super::oauth_store::TokenAudience::Mcp {
                return Err(ApiError::INVALID_TOKEN);
            }
            if self
                .rates
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_revoked(&conn.agent_id)
            {
                return Err(ApiError::INVALID_TOKEN);
            }
            return Ok(AgentId::connect(conn.agent_id, conn.scopes));
        }
        self.authenticate(token)
    }

    /// Transport budget for one `/mcp` request from client `ip`,
    /// checked *before* [`Self::authenticate`] so a bad-token flood
    /// is refused before it costs an Argon2id evaluation (#200).
    /// `ip` is the effective client address (see
    /// [`super::public::effective_client_ip`]): a throttle key only.
    pub fn transport_ip_admit(&self, ip: std::net::IpAddr, now: Instant) -> bool {
        self.transport.check_ip(ip, now)
    }

    /// Transport budget for one authenticated `/mcp` request (#200).
    pub fn transport_agent_admit(&self, agent: &AgentId, now: Instant) -> bool {
        self.transport.check_agent(&agent.id, now)
    }

    /// Whether `agent`'s token may call `tool`: #200's allow-list
    /// (bound to the token's identity in [`TokenStore`]) *and*, for
    /// a Connect identity, its OAuth scope bundles (REQ-OAU-006;
    /// #232). Both transports enforce it — the broker methods below
    /// refuse before any state is read, and `tools/list` filters by
    /// it — so a restricted token is restricted everywhere, not
    /// just on /mcp. Config agents carry no scope set, so for them
    /// this is exactly #200's check.
    pub fn tool_allowed(&self, agent: &AgentId, tool: &str) -> bool {
        self.tokens.allows(&agent.id, tool) && agent.scope_allows(tool)
    }

    fn require_tool(&self, agent: &AgentId, tool: &str) -> Result<(), ApiError> {
        // Scope first for a Connect (REQ-OAU-001): a call outside
        // its scopes is `insufficient_scope`, a distinct refusal
        // from #200's allow-list refusal. A `c-…` id has no config
        // allow-list entry (the store's default is unrestricted),
        // so this is the only check that can refuse it on scope
        // grounds — and for a config agent it always passes.
        if !agent.scope_allows(tool) {
            return Err(ApiError::INSUFFICIENT_SCOPE);
        }
        if self.tool_allowed(agent, tool) {
            Ok(())
        } else {
            Err(ApiError::TOOL_NOT_ALLOWED)
        }
    }

    /// REQ-OAU-007 (#232, #235 slice 6): a Connect identity has a
    /// browser only while its connector session is live — the
    /// session its connector-audience token attached (REQ-OAU-009),
    /// live only while that token's record is. Without one, context
    /// and fill calls refuse `no_browser` here — after the scope
    /// gate, before the lock gate, any rate bucket, any grant work
    /// and above all before the fill backend is consulted, so a
    /// Connect can never fall back to a configured endpoint. Config
    /// agents pass: their CDP lookup never consults a Connect
    /// session, and a Connect session never satisfies theirs.
    fn require_browser(&self, agent: &AgentId) -> Result<(), ApiError> {
        if agent.is_connect() && self.connector_session_since(agent.as_str()).is_none() {
            Err(ApiError::NO_BROWSER)
        } else {
            Ok(())
        }
    }

    /// Run `req` for `agent`.
    pub fn dispatch(&self, agent: &AgentId, req: Request) -> Result<Outcome, ApiError> {
        self.dispatch_from(agent, req, None)
    }

    /// [`dispatch`](Self::dispatch) admitted by a network transport:
    /// `client_ip` (the effective client address, #200) stamps the
    /// call's audit entries.
    pub fn dispatch_from(
        &self,
        agent: &AgentId,
        req: Request,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<Outcome, ApiError> {
        let tool = match &req {
            Request::Status | Request::StatusFill { .. } => "kharon_status",
            Request::List { .. } => "kharon_list",
            Request::Search { .. } => "kharon_search",
        };
        self.require_tool(agent, tool)?;
        match req {
            Request::Status => Ok(Outcome::Status(self.status(agent))),
            Request::StatusFill { fill_request_id } => {
                let mut body = self.status(agent);
                body.fill = Some(
                    self.fill_ledger
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .lookup(agent.as_str(), &fill_request_id),
                );
                Ok(Outcome::Status(body))
            }
            Request::List { origin } => self.items(agent, Event::List, None, origin, &client_ip),
            Request::Search { q, origin } => {
                self.items(agent, Event::Search, Some(q), origin, &client_ip)
            }
        }
    }

    fn status(&self, agent: &AgentId) -> StatusBody {
        let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        // Run the expiry check so an expired session reports locked.
        lock.poll();
        let now = self.grant_now();
        StatusBody {
            locked: lock.is_locked(),
            agent_id: agent.id.clone(),
            // The agent's live grants (SPEC §4). Status is unaudited
            // and never transitions anything: grants past their TTL
            // simply stop being live, and timed-out requests deny on
            // the next expiry pass, not here.
            grants: self
                .grants
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .grants_for(agent.as_str(), now)
                .iter()
                .map(|g| g.view(now))
                .collect(),
            browser_context_id: self
                .fill_backend
                .as_ref()
                .and_then(|b| b.cached_context_id(agent.as_str())),
            fill: None,
        }
    }

    fn items(
        &self,
        agent: &AgentId,
        event: Event,
        q: Option<String>,
        origin: Option<String>,
        client_ip: &Option<std::net::IpAddr>,
    ) -> Result<Outcome, ApiError> {
        // REQ-RL-001 list/search bucket (and suspension).
        let now = self.grant_now();
        if let Err(denied) = self
            .rates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .admit_list(agent.as_str(), now)
        {
            let detail = match denied {
                RateDenied::Suspended => "agent_suspended",
                RateDenied::Limited => "list_rate_limited",
            };
            self.append(stamp(
                Entry::new(Event::RateLimit)
                    .agent_id(agent.id.clone())
                    .result("rate_limited")
                    .detail_code(detail),
                client_ip,
            ))?;
            return Err(ApiError::RATE_LIMITED);
        }
        let result = {
            let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            // The gate (`require_unlocked` is the only way to get
            // `&S`, #54): it enforces the timers. Listing is not
            // idle activity (REQ-MEM-004, #215), so it does not
            // touch the timer.
            lock.require_unlocked().map(|session| {
                session
                    .vault()
                    .items()
                    .filter(|i| q.as_deref().is_none_or(|q| matches_query(i, q)))
                    .filter(|i| {
                        origin
                            .as_deref()
                            .is_none_or(|o| matches_origin(i, o, &self.origin_cfg))
                    })
                    .map(ItemMeta::from_item)
                    .collect::<Vec<_>>()
            })
        };
        // Same entry whichever transport carried the request (the
        // contract test compares them). `q` is not logged.
        let mut entry = stamp(Entry::new(event).agent_id(agent.id.clone()), client_ip);
        if let Some(o) = &origin {
            entry = entry.origin(o.clone());
        }
        entry = match &result {
            Ok(_) => entry.result("ok"),
            Err(_) => entry.result("locked"),
        };
        self.audit
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .append(entry)
            .map_err(|_| ApiError::AUDIT_FAILED)?;
        result.map(Outcome::Items).map_err(|_| ApiError::LOCKED)
    }
    fn append(&self, entry: Entry) -> Result<(), ApiError> {
        self.audit
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .append(entry)
            .map_err(|_| ApiError::AUDIT_FAILED)
    }

    /// Run a `fill` / `fill_totp` for `agent` (SPEC §4, REQ-API-008).
    ///
    /// `received` is when the transport received the request: the
    /// REQ-API-009 deadline (`[policy] fill_deadline`, default 10 s)
    /// runs from there over resolve and fill.
    ///
    /// Audit (REQ-AUD-003†): a resolved plan is announced by a
    /// `fill_dispatch` entry (request id, item, claimed origin, field
    /// count; no value) before the backend sees it. If that append
    /// fails the plan is wiped and the call is
    /// [`ApiError::AUDIT_FAILED`] with no CDP write. After the backend,
    /// exactly one outcome entry (`fill` / `fill_totp` / `fill_timeout`,
    /// same `request_id`, plus the `live_origin` the engine read if the
    /// fill got that far, #67) is appended; its failure is also
    /// [`ApiError::AUDIT_FAILED`]. A refusal before the browser (locked,
    /// unknown item, ...) writes only the outcome entry.
    ///
    /// On expiry the backend future is dropped (no further broker-side
    /// CDP writes), the plan is zeroized, a `fill_timeout` entry is
    /// appended, and the result is `timeout`. A `Runtime.callFunctionOn`
    /// already dispatched is not recalled: the in-page function may
    /// still complete a step already running after the timeout reply
    /// (#46). Since #118 the dispatched call also carries a page-side
    /// relative budget (`deadline` on the plan), so an honest-but-slow
    /// page aborts itself at the next step boundary — fields cleared,
    /// submit never dispatched — and its `kharon:deadline` reply maps
    /// to this same `timeout` / `fill_timeout` outcome.
    ///
    /// If this future is dropped after `fill_dispatch` (the client went
    /// away), the plan is still wiped and a `fill_aborted` entry is
    /// appended best effort. A locked broker is [`ApiError::LOCKED`], as
    /// for list/search.
    pub async fn fill(
        &self,
        agent: &AgentId,
        req: FillRequest,
        received: Instant,
    ) -> Result<Outcome, ApiError> {
        self.fill_from(agent, req, received, None).await
    }

    /// [`fill`](Self::fill) admitted by a network transport:
    /// `client_ip` stamps the call's audit entries (#200).
    pub async fn fill_from(
        &self,
        agent: &AgentId,
        req: FillRequest,
        received: Instant,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<Outcome, ApiError> {
        self.require_tool(agent, req.operation.tool_name())?;
        self.require_browser(agent)?;
        let deadline = received + self.fill_policy.deadline;
        let request_id = new_request_id();
        let event = match req.operation {
            FillOperation::Fill => Event::Fill,
            FillOperation::FillTotp => Event::FillTotp,
        };
        // #430 (REQ-API-014): a caller-supplied id. A reused id whose
        // values reached the page answers with what it came to and
        // fills nothing; one still running is refused.
        let mut hold = match &req.request_id {
            None => None,
            Some(id) => {
                let begun = self
                    .fill_ledger
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .begin(
                        agent.as_str(),
                        id,
                        req.operation,
                        self.grant_now().as_secs(),
                    );
                let refusal = match begun {
                    Begin::Run => None,
                    Begin::Replay(r) => Some((r, "request_id_replayed")),
                    Begin::InUse => Some((
                        FillResult::refused("error", "request_id_in_use"),
                        "request_id_in_use",
                    )),
                };
                if let Some((mut result, code)) = refusal {
                    self.append(stamp(
                        Entry::new(event)
                            .agent_id(agent.id.clone())
                            .item_id(req.item_id.clone())
                            .request_id(request_id.clone())
                            .fill_request_id(id.clone())
                            .result(result.status)
                            .detail_code(code),
                        &client_ip,
                    ))?;
                    // #435: this refusal is the fill's outcome entry;
                    // it gets the fill's one operator line.
                    self.log_op(&OpEvent::fill(
                        Some(request_id.clone()),
                        req.grant_id
                            .as_deref()
                            .filter(|g| super::grant::is_grant_id_shaped(g))
                            .map(str::to_owned),
                        Some(req.item_id.clone()),
                        super::oplog::site_of(&req.expected_origin),
                        None,
                        result.status,
                        Some(code),
                    ));
                    result.request_id = Some(id.clone());
                    return Ok(Outcome::Fill(result));
                }
                Some(LedgerHold {
                    ledger: &self.fill_ledger,
                    clock: self.grant_clock.as_ref(),
                    agent: agent.as_str().to_owned(),
                    id: id.clone(),
                    sent: None,
                    open: true,
                })
            }
        };
        // #240: every fill entry names the grant the call presented,
        // refusals included, so a denial traces from the log alone.
        // Only a minted-id shape is recorded (REQ-AUD-004). An admitted
        // grant overrides it on the outcome, and it is the same grant
        // whenever one was presented.
        let presented = req
            .grant_id
            .as_deref()
            .filter(|g| super::grant::is_grant_id_shaped(g));
        let base = |e: Event| {
            let entry = Entry::new(e)
                .agent_id(agent.id.clone())
                .item_id(req.item_id.clone())
                .request_id(request_id.clone());
            let entry = match &req.request_id {
                Some(id) => entry.fill_request_id(id.clone()),
                None => entry,
            };
            let entry = match presented {
                Some(g) => entry.grant_id(g.to_owned()),
                None => entry,
            };
            stamp(entry, &client_ip)
        };
        // The live origin the engine read, if the fill got that far
        // (REQ-AUD-003†, #67); copied into the outcome entry.
        let mut live_origin = None;
        // The post-submit scrub, when one was attempted (#355). Empty
        // when it was off, skipped for lack of deadline, or the fill
        // was dropped. Not an outcome: the fill's own entry is still
        // exactly one.
        let mut scrub_note = None;
        // How the fill used a taught login method, when it consulted
        // one (#382). Holds a domain, a rung and a step number.
        let mut method_used: Option<MethodUse> = None;
        // The grant request a `pending_approval` outcome created
        // (#20), and the grant an admitted fill spent.
        let mut grant_request_id: Option<String> = None;
        let mut admitted_grant: Option<String> = None;
        // REQ-APR-003: requests past their timeout deny themselves
        // before this fill's own grant check runs.
        self.expire_grant_requests()
            .map_err(|_| ApiError::AUDIT_FAILED)?;
        // REQ-MEM-007: lock dominates every other fill refusal,
        // including rate limits — check it before spending a bucket.
        {
            let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            lock.poll();
            if lock.is_locked() {
                self.append(base(event).result("locked"))?;
                // #435: the locked outcome's operator line.
                self.log_op(&OpEvent::fill(
                    Some(request_id.clone()),
                    presented.map(str::to_owned),
                    Some(req.item_id.clone()),
                    super::oplog::site_of(&req.expected_origin),
                    None,
                    "locked",
                    None,
                ));
                return Err(ApiError::LOCKED);
            }
        }
        // REQ-RL-001/002: fill bucket + per-item window + suspension.
        // Spent up front so a refused fill still counts (anti-hammer).
        // A fill a live `once` grant would admit passes a full
        // per-agent bucket (REQ-RL-004, #152).
        {
            let now = self.grant_now();
            let backing = self.fill_backing(agent, &req, now);
            let admit = self
                .rates
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .admit_fill_backed(agent.as_str(), &req.item_id, now, backing);
            if let Err(denied) = admit {
                let detail = match denied {
                    RateDenied::Suspended => "agent_suspended",
                    RateDenied::Limited => "fill_rate_limited",
                };
                self.append(base(event).result("rate_limited").detail_code(detail))?;
                // #435: the rate-limited outcome's operator line
                // (the `rate_limit` entry below is not an outcome
                // and emits none).
                self.log_op(&OpEvent::fill(
                    Some(request_id.clone()),
                    presented.map(str::to_owned),
                    Some(req.item_id.clone()),
                    super::oplog::site_of(&req.expected_origin),
                    None,
                    "rate_limited",
                    Some(detail),
                ));
                self.append(stamp(
                    Entry::new(Event::RateLimit)
                        .agent_id(agent.id.clone())
                        .item_id(req.item_id.clone())
                        .result("rate_limited")
                        .detail_code(detail),
                    &client_ip,
                ))?;
                // #430: record the refusal under the caller's id (nothing
                // was dispatched, so the id may run again) and echo it,
                // as every other fill outcome does.
                let mut result = FillStatus::RateLimited.result();
                if let Some(h) = hold.as_mut() {
                    h.settle(&result);
                    result.request_id = Some(h.id.clone());
                }
                return Ok(Outcome::Fill(result));
            }
        }
        let resolved = match self.resync_if_stale(deadline).await {
            Ok(()) => self.resolve_fill(agent, &req),
            Err(u) => Err(u),
        };
        let status = match resolved {
            Err(Unresolved::Locked) => {
                self.append(base(event).result("locked"))?;
                // #435: the locked outcome's operator line.
                self.log_op(&OpEvent::fill(
                    Some(request_id.clone()),
                    presented.map(str::to_owned),
                    Some(req.item_id.clone()),
                    super::oplog::site_of(&req.expected_origin),
                    None,
                    "locked",
                    None,
                ));
                return Err(ApiError::LOCKED);
            }
            Err(Unresolved::Refused(status)) => status,
            Err(Unresolved::NeedsApproval) => {
                // #393: a fill a stale method will refuse is refused
                // here, before a grant request exists, so the owner is
                // never asked to approve it. The scheme rule (#180
                // item 3) is checked first, as in `pending_for_fill`.
                let stale = if self.claim_pre_refused(&req.expected_origin) {
                    None
                } else {
                    self.stale_method_refusal(&req)
                };
                match stale {
                    Some(used) => {
                        method_used = Some(used);
                        FillStatus::Engine(FillOutcome::MethodStale)
                    }
                    None => {
                        let (status, id, observed) = self
                            .pending_for_fill(agent, &req, deadline, &client_ip)
                            .await?;
                        grant_request_id = id;
                        // #67: the observed origin is the outcome entry's
                        // live_origin, as when the engine reads it.
                        live_origin = observed;
                        status
                    }
                }
            }
            Ok((plan, generation, grant_id)) => {
                admitted_grant = Some(grant_id.clone());
                let field_count = plan.fields.len() as u64;
                // Owns the plan from here: every way out of this arm,
                // including this future being dropped, wipes it.
                let mut guard = DispatchGuard {
                    plan,
                    plan_wiped: self.plan_wiped.as_ref(),
                    audit: &self.audit,
                    op_log: &self.op_log,
                    abort_entry: None,
                    grants: &self.grants,
                    lock: &self.lock,
                    grant_clock: self.grant_clock.as_ref(),
                    grant_id: grant_id.clone(),
                };
                if let Some(h) = hold.as_mut() {
                    h.sent = Some(guard.plan.values_sent.clone());
                }
                // #118: the engine converts what remains of this
                // deadline into the page-side relative budget at
                // dispatch (see `FillPlan::deadline`). The plan
                // carries a std-clock instant: the remaining duration
                // is mapped onto it here, so a paused tokio clock in
                // tests still yields the full remaining budget.
                guard.plan.deadline = Some(
                    std::time::Instant::now() + deadline.saturating_duration_since(Instant::now()),
                );
                if Instant::now() >= deadline {
                    // Expired before dispatch: no CDP write, no
                    // dispatch entry, just the `fill_timeout` outcome.
                    drop(guard);
                    FillStatus::Engine(FillOutcome::Timeout)
                } else {
                    self.append(
                        base(Event::FillDispatch)
                            .origin(req.expected_origin.clone())
                            .grant_id(grant_id.clone())
                            .field_count(field_count)
                            .result("dispatched"),
                    )?;
                    guard.abort_entry = Some(
                        base(Event::FillAborted)
                            .grant_id(grant_id.clone())
                            .result("aborted")
                            .detail_code("handler_dropped"),
                    );
                    let status = self
                        .run_fill(agent, &guard.plan, generation, deadline)
                        .await;
                    guard.abort_entry = None;
                    live_origin = guard.plan.live_origin.get();
                    scrub_note = guard.plan.scrub.get();
                    method_used = guard.plan.method.get().cloned();
                    drop(guard);
                    status
                }
            }
        };
        // #382: what the fill learned about its method goes into the
        // registry, and the owner hears once when it first went stale.
        let method_detail = method_used.as_ref().and_then(|used| {
            self.record_method_fill(used);
            (matches!(status, FillStatus::Engine(FillOutcome::Filled { .. }))
                && used.selectors_ignored)
                .then_some("method_selectors")
        });
        let method_rung = method_used.as_ref().map(|u| rung_name(u.rung));
        let entry = if status == FillStatus::Engine(FillOutcome::Timeout) {
            base(Event::FillTimeout)
                .result("timeout")
                .detail_code("deadline_expired")
        } else {
            let mut e = base(event).result(status.status());
            if let Some(d) = method_detail.or(status.detail()) {
                e = e.detail_code(d);
            }
            e
        };
        // The reply and the audit trail agree on the method's rung,
        // whichever outcome entry the fill ends in.
        let entry = match method_rung {
            Some(r) => entry.rung(r),
            None => entry,
        };
        let entry = match &method_used {
            Some(MethodUse {
                end: MethodEnd::Drift { step },
                ..
            }) => entry.step_index(u64::from(*step)),
            _ => entry,
        };
        let entry = match &live_origin {
            Some(o) => entry.live_origin(o.clone()),
            None => entry,
        };
        let entry = match &admitted_grant {
            Some(g) => entry.grant_id(g.clone()),
            None => entry,
        };
        self.append(entry)?;
        // #435: the fill's one operator line, mirroring the outcome
        // entry just appended (same request id, grant, rung, status
        // and detail). The site is the live origin when the fill
        // observed one, else the validated claim's origin. The scrub
        // entry below is not an outcome and emits no line.
        {
            let (log_status, log_detail) = if status == FillStatus::Engine(FillOutcome::Timeout) {
                ("timeout", Some("deadline_expired"))
            } else {
                (status.status(), method_detail.or(status.detail()))
            };
            self.log_op(&OpEvent::fill(
                Some(request_id.clone()),
                admitted_grant
                    .clone()
                    .or_else(|| presented.map(str::to_owned)),
                Some(req.item_id.clone()),
                live_origin
                    .as_deref()
                    .and_then(super::oplog::site_of)
                    .or_else(|| super::oplog::site_of(&req.expected_origin)),
                method_rung,
                log_status,
                log_detail,
            ));
        }
        // #355: the scrub's own entry, after the fill outcome. Best
        // effort — a failed append does not turn a filled reply into
        // `audit_failed`, and the entry carries no value. A timeout
        // never has one: the engine only records a note for a fill
        // that returned `filled`, and a drop records nothing.
        if matches!(&status, FillStatus::Engine(FillOutcome::Filled { .. }))
            && let Some(obs) = scrub_note
        {
            let mut scrub_entry = base(Event::FillScrub).result(obs.as_str());
            if let Some(o) = &live_origin {
                scrub_entry = scrub_entry.live_origin(o.clone());
            }
            if let Some(g) = &admitted_grant {
                scrub_entry = scrub_entry.grant_id(g.clone());
            }
            if let Some(n) = obs.cleared() {
                scrub_entry = scrub_entry.field_count(n);
            }
            let _ = self.append(scrub_entry);
        }
        // REQ-RL-002: consecutive origin_mismatch → suspend.
        match &status {
            // An iframe refused by the allowlist (#180) counts too: it is
            // the same refusal with a more specific detail code.
            FillStatus::Engine(FillOutcome::OriginMismatch | FillOutcome::IframeNotAllowlisted) => {
                let newly = self
                    .rates
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .note_origin_mismatch(agent.as_str());
                if newly {
                    let _ = self.append(stamp(
                        Entry::new(Event::RateLimit)
                            .agent_id(agent.id.clone())
                            .result("suspended")
                            .detail_code("origin_mismatch_streak"),
                        &client_ip,
                    ));
                }
            }
            // An insecure-context refusal (#180 item 3) never counted
            // toward the streak, and it must not reset one either: a
            // grantless `http` claim is free to send, so resetting
            // here would let an agent evade REQ-RL-002 between
            // mismatch probes. Leave the streak untouched.
            FillStatus::Engine(FillOutcome::NonSecureContext) => {}
            _ => {
                self.rates
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .note_non_mismatch(agent.as_str());
            }
        }
        let mut result = status.result();
        result.grant_request_id = grant_request_id;
        result.rung = method_rung;
        if method_detail.is_some() {
            result.detail = method_detail;
        }
        if let Some(h) = hold.as_mut() {
            h.settle(&result);
            result.request_id = Some(h.id.clone());
        }
        Ok(Outcome::Fill(result))
    }

    /// Note a method fill's outcome in the registry and tell the owner
    /// when it newly marked the method stale (#382). A write that did
    /// not happen for an outcome that should have been written is
    /// reported on stderr; the fill's reply is unchanged.
    fn record_method_fill(&self, used: &MethodUse) {
        let Some(registry) = &self.teach_registry else {
            return;
        };
        let Some(now) = now_rfc3339() else {
            return;
        };
        let recorded = registry.record_fill(used, &now);
        let should_write = matches!(
            used.end,
            MethodEnd::Drift { .. } | MethodEnd::NotReady { .. } | MethodEnd::Filled(_)
        );
        if should_write && !recorded.wrote {
            eprintln!(
                "kharond: warning: could not record a login-method fill for {}",
                used.domain
            );
        }
        if recorded.newly_stale
            && let MethodEnd::Drift { step } = used.end
            && let Some(notifier) = &self.approval_notifier
        {
            notifier.notify_method_drift(&used.domain, step);
        }
    }

    /// Whether a grantless fill is refused with `method_stale` before a
    /// grant request is created (#393, following #180 item 3). The
    /// claim alone decides, with no live peek: a fill admitted later
    /// must have a live page on the claimed origin, and the engine
    /// refuses every username or password fill on a stale method's
    /// site, so a stale entry for the claim's site means the fill
    /// cannot succeed. A fill that asks for neither role never consults
    /// the method and is not refused. Re-checking a stale method is the
    /// owner's to start (`kharon teach clear-stale` or a re-import),
    /// never a grant approval. The returned use records nothing in the
    /// registry; it carries the rung for the reply and the audit entry.
    fn stale_method_refusal(&self, req: &FillRequest) -> Option<MethodUse> {
        if !req
            .fields
            .iter()
            .any(|(k, _)| matches!(k, FieldKind::Username | FieldKind::Password))
        {
            return None;
        }
        let (domain, rung) = self
            .teach_registry
            .as_ref()?
            .stale_for_origin(&req.expected_origin)?;
        Some(MethodUse {
            domain,
            rung,
            end: MethodEnd::Stale,
            selectors_ignored: req.fields.iter().any(|(_, sel)| sel.is_some()),
            browser_product: None,
        })
    }

    /// The approval prompt for `request`, naming the rung of the login
    /// method taught for the origin it observed (#382). Every owner
    /// listing and the ntfy publish go through here;
    /// [`GrantRequest::prompt`] alone knows no registry. A stale method
    /// names no rung (#393): fills on its site are all refused.
    pub fn approval_prompt(&self, request: &GrantRequest) -> Option<super::grant::ApprovalPrompt> {
        let mut prompt = request.prompt()?;
        prompt.rung = self
            .teach_registry
            .as_ref()
            .and_then(|r| r.rung_for_origin(&prompt.origin))
            .map(rung_name);
        Some(prompt)
    }

    /// The `grant_request` audit entry for a request's creation:
    /// result `pending`, or `origin_mismatch` for a request born
    /// refused (REQ-APR-007). The entry's `origin` is the observed
    /// live origin — the evidence, as on fill outcome entries (#67) —
    /// and its `request_id` is the grant request's id.
    fn grant_creation_entry(req: &GrantRequest) -> Entry {
        let entry = Entry::new(Event::GrantRequest)
            .agent_id(req.agent_id.clone())
            .item_id(req.item_id.clone())
            .origin(req.observed_origin.clone())
            .request_id(req.id.clone());
        match req.state {
            RequestState::OriginMismatch => entry.result("origin_mismatch"),
            _ => entry.result("pending"),
        }
    }

    /// Whether the claimed origin is refused before a grant request
    /// exists (#180 item 3, owner decision 2026-11-07): a claim that
    /// already fails SPEC §6's scheme rule can never be filled, so
    /// the owner is not prompted to approve a fill that cannot
    /// succeed. The claim alone decides this — no live peek, so
    /// nothing about the page leaks to an unapproved agent: `https`
    /// passes; `http` passes only when `allow_http` is set (the
    /// live check still narrows that to localhost/IP pages whose
    /// item URI is literally `http`); any other scheme is refused.
    /// An unparsable claim is left to the observed-origin
    /// comparison, which refuses it as a mismatch. Whether an
    /// iframe target is allowlisted cannot be known from the claim,
    /// so that refusal stays at the live check.
    fn claim_pre_refused(&self, claimed_origin: &str) -> bool {
        match Url::parse(claimed_origin) {
            Ok(u) => match u.scheme() {
                "https" => false,
                "http" => !self.origin_cfg.allow_http,
                _ => true,
            },
            Err(_) => false,
        }
    }

    /// A grantless fill's second half (REQ-APR-001/007): observe the
    /// target's live origin through the backend (bounded by the fill
    /// deadline), make the grant request, audit its creation, and
    /// report `pending_approval` — or `origin_mismatch` when the tab
    /// is not where the agent claimed, or `target_not_owned` when
    /// there is nothing to observe. Nothing has been decrypted.
    /// Also returns the observed origin (when one was read) so the
    /// caller's outcome entry carries it as `live_origin` (#67).
    async fn pending_for_fill(
        &self,
        agent: &AgentId,
        req: &FillRequest,
        deadline: Instant,
        client_ip: &Option<std::net::IpAddr>,
    ) -> Result<(FillStatus, Option<String>, Option<String>), ApiError> {
        // #180 item 3: a claim that fails the scheme rule is
        // refused here, before any observation or request — the
        // same `origin_mismatch` / `insecure_context` the live
        // check would report after an approval.
        if self.claim_pre_refused(&req.expected_origin) {
            return Ok((
                FillStatus::Engine(FillOutcome::NonSecureContext),
                None,
                None,
            ));
        }
        let observed = match &self.fill_backend {
            Some(b) => {
                match tokio::time::timeout_at(
                    deadline,
                    b.observe_origin(
                        agent.as_str(),
                        &req.target_id,
                        self.fill_policy.allow_default_context,
                    ),
                )
                .await
                {
                    Ok(o) => o,
                    Err(_) => {
                        return Ok((FillStatus::Engine(FillOutcome::Timeout), None, None));
                    }
                }
            }
            None => None,
        };
        let Some(observed) = observed else {
            return Ok((FillStatus::Engine(FillOutcome::TargetNotOwned), None, None));
        };
        // REQ-RL-003: ≤ max pending per agent; a 4th distinct request
        // is rate_limited with no notification (no grant_request
        // entry, no prompt). Deduped retries of an existing pending
        // triple still succeed.
        {
            let store = self.grants.lock().unwrap_or_else(|p| p.into_inner());
            let max = self
                .rates
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .max_pending_grants() as usize;
            let claim_ok = crate::api::grant::serialized_origin(&req.expected_origin)
                == crate::api::grant::serialized_origin(&observed);
            let deduped = claim_ok
                && store.pending_requests().iter().any(|r| {
                    r.agent_id == agent.as_str()
                        && r.item_id == req.item_id
                        && r.action == grant_action(req.operation)
                });
            if claim_ok && !deduped && store.pending_count(agent.as_str()) >= max {
                drop(store);
                let _ = self.append(stamp(
                    Entry::new(Event::RateLimit)
                        .agent_id(agent.id.clone())
                        .item_id(req.item_id.clone())
                        .result("rate_limited")
                        .detail_code("pending_grant_cap"),
                    client_ip,
                ));
                return Ok((FillStatus::RateLimited, None, Some(observed)));
            }
        }
        let (greq, created) = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .create_request(
                agent.as_str(),
                &req.item_id,
                grant_action(req.operation),
                &req.expected_origin,
                &observed,
                self.grant_now(),
            );
        if created {
            self.append(stamp(Self::grant_creation_entry(&greq), client_ip))?;
            // #435: the created request's operator line (`pending`,
            // or `origin_mismatch` for a request born refused). A
            // deduped retry created nothing and emits none.
            self.log_grant_on(&greq, greq.state.as_str(), None);
            if greq.state == RequestState::Pending {
                self.mint_approval_tokens(&greq.id);
                self.notify_grant_request(&greq);
            }
        }
        let status = match greq.state {
            RequestState::OriginMismatch => FillStatus::Engine(FillOutcome::OriginMismatch),
            _ => FillStatus::PendingApproval,
        };
        Ok((status, Some(greq.id), Some(observed)))
    }

    /// Run a `kharon_request_grant` / `POST /v1/grants` for `agent`
    /// (SPEC §4, #20): the explicit form of the request a grantless
    /// fill makes implicitly. Lock-gated like a fill (`423` while
    /// locked, audited as a `grant_request` entry with result
    /// `locked`); an unknown item is `not_found` and a target the
    /// broker cannot observe is `target_not_owned` — both as
    /// [`GrantRequestBody`] states with no request created, mirroring
    /// how fills report refusals in-band. After the live origin is
    /// observed, a matching live grant for the same agent, item,
    /// origin and action, with uses left and a revision pin the item
    /// admits (REQ-REV-004), is returned as `granted` with its
    /// `grant_id`: no request is created and no notification is sent,
    /// audited as `grant_request` with result `existing_grant` (#418).
    /// The search is the one a fill admits with, so an older pin does
    /// not hide a later grant. A created request is audited before
    /// the reply (REQ-AUD-003). Bounded by the fill deadline from
    /// `received`, like fills and context calls.
    pub async fn request_grant(
        &self,
        agent: &AgentId,
        args: GrantRequestArgs,
        received: Instant,
    ) -> Result<Outcome, ApiError> {
        self.request_grant_from(agent, args, received, None).await
    }

    /// [`request_grant`](Self::request_grant) admitted by a network
    /// transport: `client_ip` stamps the call's audit entries (#200).
    pub async fn request_grant_from(
        &self,
        agent: &AgentId,
        args: GrantRequestArgs,
        received: Instant,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<Outcome, ApiError> {
        self.require_tool(agent, "kharon_request_grant")?;
        let deadline = received + self.fill_policy.deadline;
        self.expire_grant_requests()
            .map_err(|_| ApiError::AUDIT_FAILED)?;
        let base = |result: &'static str| {
            stamp(
                Entry::new(Event::GrantRequest)
                    .agent_id(agent.id.clone())
                    .item_id(args.item_id.clone())
                    .result(result),
                &client_ip,
            )
        };
        let known = {
            let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            match lock.require_unlocked() {
                Ok(session) => session.vault().get(&args.item_id).is_ok(),
                Err(_) => {
                    drop(lock);
                    self.append(base("locked"))?;
                    self.log_grant_refusal(&args, "locked", None);
                    return Err(ApiError::LOCKED);
                }
            }
        };
        if !known {
            self.append(base("not_found"))?;
            self.log_grant_refusal(&args, "not_found", None);
            return Ok(Outcome::GrantRequest(GrantRequestBody::refused(
                "not_found",
            )));
        }
        // #180 item 3, as in `pending_for_fill`: a claim that fails
        // the scheme rule creates no request and prompts no one.
        // The audit records the same `insecure_context` detail the
        // body returns, matching the fill path (#195, REQ-AUD-003).
        if self.claim_pre_refused(&args.expected_origin) {
            self.append(base("origin_mismatch").detail_code("insecure_context"))?;
            self.log_grant_refusal(&args, "origin_mismatch", Some("insecure_context"));
            return Ok(Outcome::GrantRequest(
                GrantRequestBody::refused_with_detail("origin_mismatch", "insecure_context"),
            ));
        }
        let observed = match &self.fill_backend {
            Some(b) => {
                match tokio::time::timeout_at(
                    deadline,
                    b.observe_origin(
                        agent.as_str(),
                        &args.target_id,
                        self.fill_policy.allow_default_context,
                    ),
                )
                .await
                {
                    Ok(o) => o,
                    Err(_) => {
                        self.append(base("timeout"))?;
                        self.log_grant_refusal(&args, "timeout", None);
                        return Ok(Outcome::GrantRequest(GrantRequestBody::refused("timeout")));
                    }
                }
            }
            None => None,
        };
        let Some(observed) = observed else {
            self.append(base("target_not_owned"))?;
            self.log_grant_refusal(&args, "target_not_owned", None);
            return Ok(Outcome::GrantRequest(GrantRequestBody::refused(
                "target_not_owned",
            )));
        };
        // #418: a live grant that already covers this (agent, item,
        // observed origin, action) with uses left, and whose revision
        // pin admits the item, is returned as-is. The search applies
        // both predicates together, the same way `resolve_fill` does:
        // a stale pin earlier in the store must not hide a later grant
        // that pins the current revision, and the lookup spends no use.
        // Claim mismatches still go through create_request so
        // REQ-APR-007's origin_mismatch refusal is unchanged.
        let claim_ok = super::grant::serialized_origin(&args.expected_origin)
            == super::grant::serialized_origin(&observed);
        if claim_ok {
            let now = self.grant_now();
            let existing = {
                let (collections, revision) = {
                    let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
                    match lock.require_unlocked() {
                        Ok(session) => match session.vault().get(&args.item_id) {
                            Ok(item) => (
                                item.collection_ids().to_vec(),
                                item.revision().map(str::to_owned),
                            ),
                            Err(_) => {
                                drop(lock);
                                self.append(base("not_found"))?;
                                self.log_grant_refusal(&args, "not_found", None);
                                return Ok(Outcome::GrantRequest(GrantRequestBody::refused(
                                    "not_found",
                                )));
                            }
                        },
                        Err(_) => {
                            drop(lock);
                            self.append(base("locked"))?;
                            self.log_grant_refusal(&args, "locked", None);
                            return Err(ApiError::LOCKED);
                        }
                    }
                };
                self.grants
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .admitting_grant(
                        agent.as_str(),
                        &args.item_id,
                        &collections,
                        &observed,
                        args.action,
                        now,
                        revision.as_deref(),
                    )
                    .cloned()
            };
            if let Some(grant) = existing {
                self.append(
                    base("existing_grant")
                        .origin(observed)
                        .grant_id(grant.id.clone()),
                )?;
                // #435: the reuse is a grant decision with no new
                // request: the line names the grant it returned.
                self.log_op(&OpEvent::grant(
                    None,
                    Some(grant.id.clone()),
                    Some(args.item_id.clone()),
                    super::oplog::site_of(&grant.origin),
                    "existing_grant",
                    None,
                ));
                return Ok(Outcome::GrantRequest(GrantRequestBody::existing(&grant)));
            }
        }
        let (greq, created) = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .create_request(
                agent.as_str(),
                &args.item_id,
                args.action,
                &args.expected_origin,
                &observed,
                self.grant_now(),
            );
        if created {
            self.append(stamp(Self::grant_creation_entry(&greq), &client_ip))?;
            // #435: the created request's operator line, as in
            // `pending_for_fill`.
            self.log_grant_on(&greq, greq.state.as_str(), None);
            if greq.state == RequestState::Pending {
                self.mint_approval_tokens(&greq.id);
                self.notify_grant_request(&greq);
            }
        }
        Ok(Outcome::GrantRequest(GrantRequestBody::of(&greq)))
    }

    /// REQ-APR-003: deny every grant request that has been pending
    /// for at least [`REQUEST_TIMEOUT`](super::grant::REQUEST_TIMEOUT),
    /// auditing each denial (`grant_request`, result `denied`, detail
    /// `request_timeout`). Each denial transitions under the store
    /// lock *before* its audit append: an owner approval that lands
    /// after the expiry snapshot wins, and no timeout denial is ever
    /// audited for a request that was in fact approved (PR #109
    /// review). If the append fails the transition is rolled back —
    /// the request is pending again (REQ-AUD-003 fail-closed, as for
    /// owner denials). Runs at the head of every fill and grant
    /// request; the daemon may also call it on its own cadence.
    /// Returns how many requests transitioned.
    pub fn expire_grant_requests(&self) -> Result<usize, GrantError> {
        let now = self.grant_now();
        let expired = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expired_pending(now);
        let mut count = 0;
        for req in expired {
            let Some(req) = self
                .grants
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .deny_expired(&req.id)
            else {
                // Approved (or otherwise resolved) since the
                // snapshot: not a timeout denial, nothing to audit.
                continue;
            };
            let entry = Entry::new(Event::GrantRequest)
                .agent_id(req.agent_id.clone())
                .item_id(req.item_id.clone())
                .origin(req.observed_origin.clone())
                .request_id(req.id.clone())
                .result("denied")
                .detail_code("request_timeout");
            if self.append(entry).is_err() {
                self.grants
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .restore_pending(&req.id);
                return Err(GrantError::AuditFailed);
            }
            // #435: the timeout denial's operator line.
            self.log_grant_on(&req, "denied", Some("request_timeout"));
            count += 1;
        }
        Ok(count)
    }

    /// Approve a pending grant request on `channel`, issuing its
    /// grant under `terms` (the owner surface for #16/#17 to call).
    /// The `grant_issue` entry is appended before the approval is
    /// reported; if the append fails the approval is rolled back —
    /// the request is pending again and no grant exists
    /// (REQ-AUD-003 fail-closed, as for unlock).
    ///
    /// The approval is idle activity (REQ-MEM-004, #215): on success
    /// it resets the idle timer, and the issued grant defers the
    /// idle lock until it is consumed or its own TTL elapses. An
    /// already-expired session is locked by the poll below and is
    /// not revived (review #50); the grant is still issued, and the
    /// deferral applies to the next unlock. The hold is recorded
    /// before the append returns, while this call still holds the
    /// controller, so a poll cannot idle-lock in the gap between
    /// the grant existing and the reset.
    ///
    /// #193: the grant must not be *usable* before that entry is
    /// durable, not merely unreported. The grant-store lock is
    /// therefore held across the append: every consuming path
    /// (fill admission in `resolve_fill`, the REQ-RL-004 backing
    /// check in `fill_backing`, status) takes the same lock, so a
    /// concurrent fill cannot match or consume the grant while the
    /// append is in flight — it waits, and then sees the grant
    /// only if the append succeeded (on failure the rollback also
    /// runs under the lock, so it never sees a grant at all). The
    /// append itself only takes the audit lock. The controller is
    /// held across the same append, taken *before* the store: that
    /// is the fill path's order (controller, then store, then
    /// audit), so the two locks cannot deadlock. The REQ-REV-004
    /// revision is read under that controller hold, before the
    /// store lock.
    pub fn approve_grant_request(
        &self,
        request_id: &str,
        terms: &GrantTerms,
        channel: Channel,
    ) -> Result<GrantView, GrantError> {
        // REQ-APR-003 (#130): a request past its timeout is denied
        // first, so a quiet agent cannot leave it approvable. If that
        // denial cannot be audited the request stays pending, and the
        // approval fails closed with it.
        self.expire_grant_requests()?;
        let now = self.grant_now();
        // Held across the store and the append (see the doc comment).
        // Poll first: an idle or absolute timeout that has already
        // elapsed locks here, and the approval below does not revive
        // it (#50). A live grant from an earlier approval still
        // defers that idle check.
        let mut ctrl = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        ctrl.poll();
        let session_open = !ctrl.is_locked();
        // REQ-REV-004: pin the item revision at issuance. The terms'
        // item scope is the grant's scope once issued, and an
        // item-scoped grant for a different item than the request's
        // is refused by the store, so this is the revision the
        // issued grant would have pinned.
        let pinned_revision = match &terms.scope {
            GrantScope::Item(item_id) if session_open => ctrl
                .require_unlocked()
                .ok()
                .and_then(|s| s.vault().get(item_id).ok())
                .and_then(|i| i.revision().map(str::to_owned)),
            _ => None,
        };
        let mut store = self.grants.lock().unwrap_or_else(|p| p.into_inner());
        let grant = store.approve(request_id, terms, channel, now)?;
        if let GrantScope::Item(_) = grant.scope {
            store.pin_revision(&grant.id, pinned_revision);
        }
        let grant = store.grant(&grant.id).cloned().unwrap_or(grant);
        // Before the store lock can drop, and before the append
        // returns: a poll on another thread cannot observe the grant
        // without this hold, because it needs the controller we hold.
        ctrl.hold_idle_for_grant(&grant.id, grant.expires_at);
        let entry = Entry::new(Event::GrantIssue)
            .agent_id(grant.agent_id.clone())
            .grant_id(grant.id.clone())
            .channel(channel.as_str())
            .request_id(request_id)
            .result("issued");
        let entry = match grant_item_id(&grant) {
            Some(id) => entry.item_id(id),
            None => entry,
        };
        // Still holding the store lock (see the doc comment): the
        // grant becomes visible to consumers only when this guard
        // drops, which is after the entry is durable — or, on
        // failure, after the rollback has removed it again.
        if self.append(entry).is_err() {
            store.rollback_approval(request_id, &grant.id);
            ctrl.release_idle_hold(&grant.id);
            return Err(GrantError::AuditFailed);
        }
        // #435: the issued grant's operator line, once its
        // `grant_issue` entry is durable (REQ-AUD-003, #193).
        self.log_op(&OpEvent::grant(
            Some(request_id.to_owned()),
            Some(grant.id.clone()),
            store
                .request(request_id)
                .map(|r| r.item_id.clone())
                .or_else(|| grant_item_id(&grant)),
            super::oplog::site_of(&grant.origin),
            "issued",
            None,
        ));
        // The grant exists. Reset the idle timer from this approval.
        // Skipped when the opening poll locked an already-expired
        // session: touch on a locked controller is a no-op, and the
        // hold above waits for the next unlock.
        if !ctrl.is_locked() {
            ctrl.touch_activity();
        }
        Ok(grant.view(now))
    }

    /// Deny a pending grant request (owner action) on `channel`.
    /// Audited (`grant_request`, result `denied`, detail
    /// `owner_denied`, the deciding channel); an audit failure
    /// restores the request to pending.
    pub fn deny_grant_request(
        &self,
        request_id: &str,
        channel: Channel,
    ) -> Result<GrantRequest, GrantError> {
        // REQ-APR-003 (#130): an aged request is a timeout denial, not
        // an owner one.
        self.expire_grant_requests()?;
        let req = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .deny(request_id)?;
        let entry = Entry::new(Event::GrantRequest)
            .agent_id(req.agent_id.clone())
            .item_id(req.item_id.clone())
            .origin(req.observed_origin.clone())
            .request_id(req.id.clone())
            .channel(channel.as_str())
            .result("denied")
            .detail_code("owner_denied");
        if self.append(entry).is_err() {
            self.grants
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .restore_pending(request_id);
            return Err(GrantError::AuditFailed);
        }
        // #435: the owner denial's operator line.
        self.log_grant_on(&req, "denied", Some("owner_denied"));
        Ok(req)
    }

    /// Mint the one-time approve/deny token pair for a freshly
    /// created pending request (REQ-APR-004). The plaintext pair is
    /// retrievable exactly while the tokens are live, via
    /// [`Self::approval_token_paths`], for the owner surfaces that
    /// render or send the ntfy action URLs.
    fn mint_approval_tokens(&self, request_id: &str) {
        let now = self.grant_now();
        let mut store = self
            .approval_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        store.mint(request_id, ApprovalAction::Approve, now);
        store.mint(request_id, ApprovalAction::Deny, now);
    }

    /// Tell the owner's approval channel about a freshly created
    /// pending request (REQ-APR-004 send half, #128): the prompt and
    /// its live token paths go to the configured notifier, if any.
    /// Best-effort by construction — a request whose creation entry
    /// is already audited is pending regardless of whether the
    /// publish lands.
    fn notify_grant_request(&self, greq: &GrantRequest) {
        let Some(notifier) = &self.approval_notifier else {
            return;
        };
        let Some(prompt) = self.approval_prompt(greq) else {
            return;
        };
        let Some((approve, deny)) = self.approval_token_paths(&greq.id) else {
            return;
        };
        notifier.notify_grant_request(&prompt, &approve, &deny);
    }

    /// The live ntfy action paths for `request_id`
    /// (`/owner/approve/<token>`, `/owner/deny/<token>`), or `None`
    /// when no live pair exists (REQ-APR-004, #21). Owner surfaces
    /// only: the paths carry bearer-grade tokens.
    ///
    /// The ntfy publisher (#128, [`super::notify`]) joins these paths
    /// to the owner listener's address (`[owner_ui] listen`,
    /// loopback) — that listener is where redeem is served
    /// (REQ-DEP-006, #136).
    pub fn approval_token_paths(&self, request_id: &str) -> Option<(String, String)> {
        self.approval_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .paths_for(request_id, self.grant_now())
    }

    /// The approval prompt a token's GET confirm page renders
    /// (REQ-APR-004): peeking never consumes the token and never
    /// mutates grant state. The action the token carries is checked
    /// against the endpoint it was presented on by the caller.
    pub fn approval_token_prompt(
        &self,
        token: &str,
    ) -> Result<(super::grant::ApprovalPrompt, ApprovalAction), TokenGone> {
        let (request_id, action) = self
            .approval_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .peek(token, self.grant_now())?;
        let req = self.grant_request(&request_id).ok_or(TokenGone::Unknown)?;
        let prompt = self.approval_prompt(&req).ok_or(TokenGone::Used)?;
        Ok((prompt, action))
    }

    /// Redeem a one-time approval token (REQ-APR-004): approve
    /// issues a `once` grant on the ntfy channel (SPEC §5: ntfy
    /// `http` actions approve `once` grants only; wider terms need
    /// the CLI or the WebAuthn web UI), deny denies the request.
    /// A token for a request that is no longer pending is `Used`
    /// (410): it can never take effect.
    pub fn redeem_approval_token(&self, token: &str) -> Result<ApprovalAction, TokenGone> {
        // Peek first so a decided-elsewhere request does not burn
        // the distinction between replay and expiry in the store;
        // the redeem below is the single consumption point.
        let (request_id, action) = self
            .approval_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .peek(token, self.grant_now())?;
        let req = self.grant_request(&request_id).ok_or(TokenGone::Unknown)?;
        if req.state != RequestState::Pending {
            return Err(TokenGone::Used);
        }
        self.approval_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .redeem(token, self.grant_now())?;
        let decided = match action {
            ApprovalAction::Approve => self
                .approve_grant_request(
                    &request_id,
                    &GrantTerms::once_item(req.item_id.clone()),
                    Channel::Ntfy,
                )
                .map(|_| ()),
            ApprovalAction::Deny => self
                .deny_grant_request(&request_id, Channel::Ntfy)
                .map(|_| ()),
        };
        decided.map_err(|_| TokenGone::Used)?;
        Ok(action)
    }

    /// Revoke a grant (REQ-REV-001's broker primitive; effective for
    /// the next fill). Audited (`grant_revoke`, with the owner
    /// `channel` that asked); an audit failure restores the grant.
    /// `false` when no such grant exists.
    pub fn revoke_grant(&self, grant_id: &str, channel: Channel) -> Result<bool, GrantError> {
        // Controller before the store: the fill path's order. The
        // idle hold drops in the same hold as the revoke, so a poll
        // cannot keep deferring for a grant that is already gone.
        let mut ctrl = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let Some(grant) = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .grant(grant_id)
            .cloned()
        else {
            return Ok(false);
        };
        self.grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .revoke(grant_id);
        ctrl.release_idle_hold(grant_id);
        let entry = Entry::new(Event::GrantRevoke)
            .agent_id(grant.agent_id.clone())
            .grant_id(grant.id.clone())
            .channel(channel.as_str())
            .result("revoked");
        let entry = match grant_item_id(&grant) {
            Some(id) => entry.item_id(id),
            None => entry,
        };
        if self.append(entry).is_err() {
            self.grants
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .restore_grant(grant.clone());
            ctrl.hold_idle_for_grant(&grant.id, grant.expires_at);
            return Err(GrantError::AuditFailed);
        }
        Ok(true)
    }

    /// Revoke an agent: drop its grants/requests and refuse its
    /// token (REQ-REV-001). The revocation is durable (#132): the
    /// `token_revoke` entry below carries the fingerprint of the
    /// agent's configured `token_hash`, and the startup rebuild
    /// revokes the agent again on every restart for as long as that
    /// hash is configured. [`Self::unsuspend_agent`] does not clear
    /// it and there is no un-revoke op; recovery is rotating the
    /// token (mint a new one, replace `token_hash`, restart).
    /// Audited as `token_revoke`, then a `grant_revoke` per grant,
    /// then a `grant_request` denial (detail `agent_revoked`) per
    /// dropped pending request (#196). `token_revoke` is first so
    /// the durable record exists even when a later append fails.
    pub fn revoke_agent(&self, agent_id: &str) -> Result<usize, GrantError> {
        // A Connect identity ends through its own store instead
        // (REQ-OAU-005, #233): the socket's `revoke_agent` accepts
        // `c-…` ids and means Disconnect — identity, tokens and
        // live grants at once, audited `oauth_disconnect` on the
        // `cli` channel (D9). There is no `token_revoke`: that
        // entry binds a configured token, which a Connect does not
        // have. The count is the Connect's live grants at the call,
        // the number the socket answers with either way.
        if let Some(store) = &self.oauth_store
            && store.is_connect(agent_id)
        {
            let grants = self
                .live_grants()
                .iter()
                .filter(|g| g.agent_id == agent_id)
                .count();
            return match store.disconnect(
                agent_id,
                super::oauth_store::DisconnectDetail::Owner,
                Channel::Cli.as_str(),
                self.grant_now().as_secs(),
            ) {
                Ok(_) => Ok(grants),
                Err(_) => Err(GrantError::AuditFailed),
            };
        }
        let mut ctrl = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let removed = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .revoke_agent(agent_id);
        for grant in &removed.grants {
            ctrl.release_idle_hold(&grant.id);
        }
        self.rates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .revoke_agent(agent_id);
        // `token_revoke` goes first (#242, from the #261 review): it
        // is the entry the startup rebuild revokes the agent from,
        // so it must be in the log before any entry below can fail
        // and return. Written last, a failed `grant_revoke` or
        // request denial left the agent revoked in memory only, and
        // a restart let the token back in. If this append fails
        // itself, nothing is put back: the agent stays refused and
        // its grants stay gone until the owner retries.
        let entry = Entry::new(Event::TokenRevoke)
            .agent_id(agent_id.to_owned())
            .result("revoked");
        // #132: bind the revocation to the token this daemon has
        // configured for the agent, so the startup rebuild can tell
        // "same token, still revoked" from "rotated, let it in". An
        // agent the store does not configure writes no fingerprint
        // (agent-bound, as before fingerprints existed).
        let entry = match self.tokens.token_fingerprint(agent_id) {
            Some(fp) => entry.token_fingerprint(fp),
            None => entry,
        };
        self.append(entry).map_err(|_| GrantError::AuditFailed)?;
        for grant in &removed.grants {
            let entry = Entry::new(Event::GrantRevoke)
                .agent_id(grant.agent_id.clone())
                .grant_id(grant.id.clone())
                .result("revoked")
                .detail_code("agent_revoked");
            let entry = match grant_item_id(grant) {
                Some(id) => entry.item_id(id),
                None => entry,
            };
            if self.append(entry).is_err() {
                // Best-effort restore of this one grant; the agent
                // stays revoked (fail closed on the token). The idle
                // hold comes back with it (#215).
                self.grants
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .restore_grant(grant.clone());
                ctrl.hold_idle_for_grant(&grant.id, grant.expires_at);
                return Err(GrantError::AuditFailed);
            }
        }
        for req in &removed.pending {
            // Not put back on failure: a pending request for a revoked
            // token could only be approved into a grant nobody can
            // use. Unended, it is audited `abandoned` at the next
            // start (#130).
            self.append(dropped_request_entry(req, "agent_revoked"))
                .map_err(|_| GrantError::AuditFailed)?;
            // #435: the dropped request's denial line.
            self.log_grant_on(req, "denied", Some("agent_revoked"));
        }
        Ok(removed.grants.len())
    }

    /// Drop a Connect identity's live grants and pending requests
    /// (REQ-OAU-005, REQ-REV-001): the grant half of ending a
    /// Connect, called by the OAuth store's lifecycle hook when a
    /// Connect ends (revoke, reuse, re-redemption). Unlike
    /// [`Self::revoke_agent`] there is no `token_revoke`: a Connect
    /// has no configured token to bind a durable revocation to —
    /// its own store has already ended the identity, and a future
    /// Connect mints a fresh `c-…` id. Per-grant `grant_revoke`
    /// entries match `revoke_agent`'s. Best effort throughout: the
    /// Connect is already ended, and a failed append must not
    /// resurrect it.
    pub fn revoke_connect_grants(&self, agent_id: &str) {
        let mut ctrl = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let removed = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .revoke_agent(agent_id);
        for grant in &removed.grants {
            ctrl.release_idle_hold(&grant.id);
        }
        drop(ctrl);
        for grant in &removed.grants {
            let entry = Entry::new(Event::GrantRevoke)
                .agent_id(grant.agent_id.clone())
                .grant_id(grant.id.clone())
                .result("revoked")
                .detail_code("agent_revoked");
            let entry = match grant_item_id(grant) {
                Some(id) => entry.item_id(id),
                None => entry,
            };
            let _ = self.append(entry);
        }
        for req in &removed.pending {
            let _ = self.append(dropped_request_entry(req, "agent_revoked"));
            // #435: the dropped request's denial line (best effort,
            // like its append).
            self.log_grant_on(req, "denied", Some("agent_revoked"));
        }
    }

    /// Clear an agent's suspension (REQ-RL-002 owner reset). Does
    /// not restore a revoked token; a revocation lasts until the
    /// token is rotated (mint, new `token_hash`, restart; #132).
    /// The entry carries the caller's `channel` (#233 review): the
    /// owner page (`web_ui`) and the owner socket (`cli`) both reset
    /// suspensions, and the log must say which surface did it.
    pub fn unsuspend_agent(&self, agent_id: &str, channel: Channel) -> Result<(), GrantError> {
        self.rates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unsuspend(agent_id);
        self.append(
            Entry::new(Event::RateLimit)
                .agent_id(agent_id.to_owned())
                .channel(channel.as_str())
                .result("unsuspended")
                .detail_code("owner_reset"),
        )
        .map_err(|_| GrantError::AuditFailed)
    }

    /// The live Connect identities, in creation order, for the
    /// owner UI's Connections page (D3, #233). Empty without
    /// `[oauth]`. Read-only and unaudited, like the grants list.
    pub fn connect_identities(&self) -> Vec<super::oauth_store::Identity> {
        let Some(store) = &self.oauth_store else {
            return Vec::new();
        };
        store
            .identities()
            .into_iter()
            .filter(|i| !i.revoked)
            .collect()
    }

    /// Whether `agent_id` is currently suspended (REQ-RL-002), for
    /// the Connections page's Unsuspend button (#233).
    pub fn agent_suspended(&self, agent_id: &str) -> bool {
        self.rates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_suspended(agent_id)
    }

    /// End a Connect from the owner UI's Disconnect button
    /// (REQ-OAU-005, #233): the identity, its tokens and its live
    /// grants, audited `oauth_disconnect` on the `web_ui` channel.
    /// `Ok(false)` when no live Connect has that id.
    pub fn disconnect_connect(&self, agent_id: &str) -> Result<bool, GrantError> {
        let Some(store) = &self.oauth_store else {
            return Ok(false);
        };
        store
            .disconnect(
                agent_id,
                super::oauth_store::DisconnectDetail::Owner,
                Channel::WebUi.as_str(),
                self.grant_now().as_secs(),
            )
            .map_err(|_| GrantError::AuditFailed)
    }

    /// The `client_name` a Connect identity is displayed under on
    /// the owner surfaces (D9, #233). `None` for config agents and
    /// unknown ids.
    pub fn connect_client_name(&self, agent_id: &str) -> Option<String> {
        self.oauth_store
            .as_ref()
            .and_then(|store| store.client_name(agent_id))
    }

    /// `kharon panic` (REQ-REV-002): revoke every grant and end every
    /// pending request with a `grant_request` denial (detail `panic`,
    /// #196), then lock (zeroize + CDP close via the lock hook). Those
    /// appends are best effort: panic must not fail. The single `panic`
    /// audit entry is that lock ([`LockReason::Panic`] through
    /// [`Self::wire_lock_audit`]); appending it here as well would
    /// record the transition twice (REQ-AUD-003). The approval
    /// channel is notified best-effort when one is configured
    /// (#128); the audited `panic` checkpoint also reaches the
    /// off-host sink on its own cadence (REQ-AUD-002).
    ///
    /// Every registered panic hook runs before this returns,
    /// whatever the outcome (#252 — see [`Self::add_panic_hook`]):
    /// the guard runs them on the normal path and on an unwind, so
    /// no caller — web route, owner socket, a future ntfy action, a
    /// direct call — does any panic cleanup of its own.
    pub fn panic_lock(&self) -> Result<(), GrantError> {
        /// Runs the broker's panic hooks when dropped, so they fire
        /// on every exit from `panic_lock`, success, error or unwind.
        struct PanicHooks<'a, S: VaultView, C: Clock> {
            broker: &'a Broker<S, C>,
        }
        impl<S: VaultView, C: Clock> Drop for PanicHooks<'_, S, C> {
            fn drop(&mut self) {
                self.broker.run_panic_hooks();
            }
        }
        let _hooks = PanicHooks { broker: self };
        self.panic_lock_inner()
    }

    /// The panic itself, without the hook run (that is
    /// [`Self::panic_lock`]'s guard).
    fn panic_lock_inner(&self) -> Result<(), GrantError> {
        let removed = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .revoke_all();
        for grant in &removed.grants {
            let entry = Entry::new(Event::GrantRevoke)
                .agent_id(grant.agent_id.clone())
                .grant_id(grant.id.clone())
                .result("revoked")
                .detail_code("panic");
            let entry = match grant_item_id(grant) {
                Some(id) => entry.item_id(id),
                None => entry,
            };
            let _ = self.append(entry);
        }
        for req in &removed.pending {
            let _ = self.append(dropped_request_entry(req, "panic"));
            // #435: the dropped request's denial line (best effort,
            // like its append).
            self.log_grant_on(req, "denied", Some("panic"));
        }
        // A panic ends every Connect as well (REQ-OAU-005,
        // REQ-REV-002): the OAuth store revokes the identities and
        // their tokens (durable in its state file), and each ending
        // is audited here. No channel: a panic arrives on several,
        // and the `panic` entry itself carries that context.
        if let Some(store) = &self.oauth_store {
            for identity in store.revoke_all() {
                let entry = Entry::new(Event::OauthDisconnect)
                    .agent_id(identity.id.clone())
                    .result("revoked")
                    .detail_code("panic");
                let entry = match identity.audit_origin() {
                    Some(host) => entry.origin(host),
                    None => entry,
                };
                let _ = self.append(entry);
            }
        }
        self.rollback
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reset();
        self.lock_audited(LockReason::Panic);
        if let Some(notifier) = &self.approval_notifier {
            notifier.notify_panic();
        }
        Ok(())
    }

    /// Lock for `reason`. [`LockReason::Panic`] and
    /// [`LockReason::RollbackDetected`] have no other audit entry:
    /// the lock sink writes [`LockReason::audit_entry`] when this
    /// call actually transitions to locked. If the broker is already
    /// locked the sink does not run, so that same entry is appended
    /// here — exactly one of the two paths, never both (REQ-AUD-003).
    fn lock_audited(&self, reason: LockReason) {
        let transitioned = {
            let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            let transitioned = lock.lock(reason);
            // Panic revokes every grant before this lock. Drop the
            // idle holds with the session, or the next unlock would
            // defer for grants that no longer exist (#215).
            if matches!(reason, LockReason::Panic) {
                lock.clear_idle_holds();
            }
            transitioned
        };
        if !transitioned && matches!(reason, LockReason::Panic | LockReason::RollbackDetected) {
            let _ = self.append(reason.audit_entry());
        }
    }

    /// Observe a freshly applied vault for rollback (REQ-REV-004).
    /// On `Err`, the caller must lock with [`LockReason::RollbackDetected`]
    /// (and may already hold the controller — this method never takes
    /// the lock). That lock is the single `rollback_detected` audit
    /// entry; this method does not append one, or a wired lock sink
    /// would record a second (REQ-AUD-003). Resets the high-water
    /// marks after a detected rollback so the next unlock starts clean.
    pub fn detect_rollback(
        &self,
        vault: &Vault,
    ) -> Result<(), crate::api::rollback::RollbackReason> {
        let result = self
            .rollback
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .observe(vault);
        if result.is_err() {
            self.rollback
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .reset();
        }
        result
    }

    /// Invalidate per-item grants whose item is gone or whose pinned
    /// revision no longer matches (REQ-REV-003). Audited per grant.
    pub fn invalidate_grants_for_vault(&self, vault: &Vault) -> Result<usize, GrantError> {
        let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        self.invalidate_grants_with(&mut lock, vault)
    }

    /// [`Self::invalidate_grants_for_vault`] for a caller that already
    /// holds the controller (the live-sync task). Taking it again
    /// would deadlock. Removed grants drop their idle holds on `lock`.
    pub(crate) fn invalidate_grants_with(
        &self,
        lock: &mut crate::lock::LockController<S, C>,
        vault: &Vault,
    ) -> Result<usize, GrantError> {
        let removed = self
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .invalidate_for_vault(vault);
        for grant in &removed {
            lock.release_idle_hold(&grant.id);
            let entry = Entry::new(Event::GrantRevoke)
                .agent_id(grant.agent_id.clone())
                .grant_id(grant.id.clone())
                .result("revoked")
                .detail_code("item_revised_or_removed");
            let entry = match grant_item_id(grant) {
                Some(id) => entry.item_id(id),
                None => entry,
            };
            self.append(entry).map_err(|_| GrantError::AuditFailed)?;
        }
        Ok(removed.len())
    }

    /// Convenience for callers that do not already hold the lock
    /// controller: detect rollback (locking if needed) then invalidate
    /// grants. Returns whether a rollback forced a lock. The single
    /// `rollback_detected` entry is that lock's, not a second append.
    pub fn observe_vault_after_sync(&self, vault: &Vault) -> Result<bool, GrantError> {
        if self.detect_rollback(vault).is_err() {
            self.lock_audited(LockReason::RollbackDetected);
            return Ok(true);
        }
        self.invalidate_grants_for_vault(vault)?;
        Ok(false)
    }

    /// Reset rollback marks on unlock (fresh high-water).
    pub fn reset_rollback_guard(&self) {
        self.rollback
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reset();
    }

    /// A grant request by id (owner surfaces, tests).
    pub fn grant_request(&self, request_id: &str) -> Option<GrantRequest> {
        self.grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .request(request_id)
            .cloned()
    }

    /// Every live grant, across agents, oldest first, as the status
    /// view renders one (the owner web UI's grants list, #131 slice
    /// 2). Unaudited and read-only, like `kharon_status`.
    pub fn live_grants(&self) -> Vec<GrantView> {
        let now = self.grant_now();
        self.grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .live_grants(now)
            .iter()
            .map(|g| g.view(now))
            .collect()
    }

    /// Every pending grant request (the approval channels' queue).
    /// Requests past their timeout are denied first (REQ-APR-003,
    /// #130); if that denial cannot be audited they stay listed.
    pub fn pending_grant_requests(&self) -> Vec<GrantRequest> {
        let _ = self.expire_grant_requests();
        self.grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pending_requests()
    }

    /// Hand `agent` its browser context id (REQ-ARCH-005, #65): connect
    /// if needed, create or return the agent's cached context.
    /// Idempotent while the connection lives; a reconnect (browser
    /// restart, lock then unlock) gives a new id.
    ///
    /// Same machinery as [`Self::fill`]: lock-gated (`423` while
    /// locked, a `context` entry with result `locked`), bounded by the
    /// fill deadline from `received`, and audited as two transitions:
    /// `context_open` (request id) is appended before any CDP I/O (a
    /// failed append is [`ApiError::AUDIT_FAILED`] with no connect), and
    /// exactly one `context` outcome entry (same request id; result
    /// `ok`, `timeout`/`deadline_expired` or `error`/`cdp_error`) before
    /// the reply. A dropped handler appends `aborted`/`handler_dropped`
    /// best effort. A refusal before the browser (no backend for the
    /// agent, expired before dispatch) writes only the outcome entry.
    /// Not idle activity (REQ-MEM-004, #215): does not reset the
    /// timer. Tab navigation never reaches the broker, so it cannot
    /// reset the timer either.
    pub async fn context(&self, agent: &AgentId, received: Instant) -> Result<Outcome, ApiError> {
        self.context_from(agent, received, None).await
    }

    /// [`context`](Self::context) admitted by a network transport:
    /// `client_ip` stamps the call's audit entries (#200).
    pub async fn context_from(
        &self,
        agent: &AgentId,
        received: Instant,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<Outcome, ApiError> {
        self.require_tool(agent, "kharon_context")?;
        self.require_browser(agent)?;
        let deadline = received + self.fill_policy.deadline;
        let request_id = new_request_id();
        let base = |e: Event| {
            stamp(
                Entry::new(e)
                    .agent_id(agent.id.clone())
                    .request_id(request_id.clone()),
                &client_ip,
            )
        };
        let generation = {
            let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            if lock.require_unlocked().is_err() {
                drop(lock);
                self.append(base(Event::Context).result("locked"))?;
                return Err(ApiError::LOCKED);
            }
            // Read under the gate's mutex, as for a fill (#66).
            match &self.fill_backend {
                Some(b) if b.has_agent(agent.as_str()) => Some((Arc::clone(b), b.generation())),
                _ => None,
            }
        };
        let result: Result<String, FillStatus> = match generation {
            None => Err(FillStatus::Unavailable),
            Some(_) if Instant::now() >= deadline => Err(FillStatus::Engine(FillOutcome::Timeout)),
            Some((backend, generation)) => {
                self.append(base(Event::ContextOpen).result("dispatched"))?;
                let mut guard = ContextGuard {
                    audit: &self.audit,
                    abort_entry: Some(
                        base(Event::Context)
                            .result("aborted")
                            .detail_code("handler_dropped"),
                    ),
                };
                let open = backend.context_in_generation(agent.as_str(), generation);
                let r = match tokio::time::timeout_at(deadline, open).await {
                    Ok(Ok(id)) => Ok(id),
                    Ok(Err(outcome)) => Err(FillStatus::Engine(outcome)),
                    Err(_) => Err(FillStatus::Engine(FillOutcome::Timeout)),
                };
                guard.abort_entry = None;
                r
            }
        };
        let (entry, body) = match result {
            Ok(id) => (
                base(Event::Context).result("ok"),
                ContextResult {
                    status: "ok",
                    browser_context_id: Some(id),
                    detail: None,
                },
            ),
            Err(FillStatus::Engine(FillOutcome::Timeout)) => (
                base(Event::Context)
                    .result("timeout")
                    .detail_code("deadline_expired"),
                ContextResult {
                    status: "timeout",
                    browser_context_id: None,
                    detail: None,
                },
            ),
            Err(status) => {
                // `cdp_error` or `fill_unavailable`.
                let detail = status.detail().unwrap_or("cdp_error");
                (
                    base(Event::Context).result("error").detail_code(detail),
                    ContextResult {
                        status: "error",
                        browser_context_id: None,
                        detail: Some(detail),
                    },
                )
            }
        };
        self.append(entry)?;
        Ok(Outcome::Context(body))
    }

    /// Open the item's saved login URL in a new tab in `agent`'s
    /// browser context (REQ-API-012). Returns the target id and the
    /// tab's live origin. Does not approve a fill, and does not reset
    /// the idle timer.
    ///
    /// Refusals before any browser command (`no_login_url`, unknown
    /// item, locked, `no_browser`) write one `open` outcome and do not
    /// navigate. A call that reaches the browser is two transitions:
    /// `open_dispatch` before the CDP write, then one `open` outcome
    /// whose `live_origin` is the origin only.
    pub async fn open(
        &self,
        agent: &AgentId,
        item_id: String,
        received: Instant,
    ) -> Result<Outcome, ApiError> {
        self.open_from(agent, item_id, received, None).await
    }

    /// [`open`](Self::open) admitted by a network transport.
    pub async fn open_from(
        &self,
        agent: &AgentId,
        item_id: String,
        received: Instant,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<Outcome, ApiError> {
        self.require_tool(agent, "kharon_open")?;
        self.require_browser(agent)?;
        let deadline = received + self.fill_policy.deadline;
        let request_id = new_request_id();
        let base = |e: Event| {
            stamp(
                Entry::new(e)
                    .agent_id(agent.id.clone())
                    .item_id(item_id.clone())
                    .request_id(request_id.clone()),
                &client_ip,
            )
        };
        let url = {
            let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            let session = match lock.require_unlocked() {
                Ok(session) => session,
                Err(_) => {
                    drop(lock);
                    self.append(base(Event::Open).result("locked"))?;
                    return Err(ApiError::LOCKED);
                }
            };
            let item = match session.vault().get(&item_id) {
                Ok(item) => item,
                Err(_) => {
                    drop(lock);
                    self.append(base(Event::Open).result("not_found"))?;
                    return Err(ApiError::UNKNOWN_ITEM);
                }
            };
            match verifiable_login_url(item) {
                Some(url) => url,
                None => {
                    drop(lock);
                    self.append(base(Event::Open).result("no_login_url"))?;
                    return Err(ApiError::NO_LOGIN_URL);
                }
            }
        };
        let generation = {
            // Read under the gate's mutex, as for a fill (#66).
            let _lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            match &self.fill_backend {
                Some(b) if b.has_agent(agent.as_str()) => Some((Arc::clone(b), b.generation())),
                _ => None,
            }
        };
        // The URL is held only to hand to the browser. It is not an
        // audit field and not a log line (REQ-API-012).
        let opened = match generation {
            None => Err(OpenError::Unavailable),
            Some(_) if Instant::now() >= deadline => Err(OpenError::Cdp),
            Some((backend, generation)) => {
                self.append(base(Event::OpenDispatch).result("dispatched"))?;
                let mut guard = ContextGuard {
                    audit: &self.audit,
                    abort_entry: Some(
                        base(Event::Open)
                            .result("aborted")
                            .detail_code("handler_dropped"),
                    ),
                };
                let allow_default = self.fill_policy.allow_default_context;
                let open =
                    backend.open_in_generation(agent.as_str(), &url, allow_default, generation);
                let r = match tokio::time::timeout_at(deadline, open).await {
                    Ok(r) => r,
                    Err(_) => Err(OpenError::Cdp),
                };
                guard.abort_entry = None;
                // A timeout is distinguished from a browser failure by
                // the clock, not by the URL.
                if Instant::now() >= deadline && r.is_err() {
                    Err(OpenError::Unavailable)
                } else {
                    r
                }
            }
        };
        // Drop the URL before the outcome is built so a later format
        // of this frame cannot print it. `opened` does not borrow it.
        drop(url);
        match opened {
            Ok(tab) => {
                self.append(
                    base(Event::Open)
                        .result("ok")
                        .live_origin(tab.origin.clone()),
                )?;
                Ok(Outcome::Open(OpenResult {
                    target_id: tab.target_id,
                    origin: tab.origin,
                }))
            }
            Err(OpenError::TargetNotOwned) => {
                self.append(base(Event::Open).result("target_not_owned"))?;
                Err(ApiError::TARGET_NOT_OWNED)
            }
            Err(OpenError::Unavailable) if Instant::now() >= deadline => {
                self.append(
                    base(Event::Open)
                        .result("timeout")
                        .detail_code("deadline_expired"),
                )?;
                Err(ApiError::DEADLINE)
            }
            Err(OpenError::Unavailable) => {
                self.append(base(Event::Open).result("error").detail_code("cdp_error"))?;
                Err(ApiError::BROWSER_FAILED)
            }
            Err(OpenError::Cdp) if Instant::now() >= deadline => {
                self.append(
                    base(Event::Open)
                        .result("timeout")
                        .detail_code("deadline_expired"),
                )?;
                Err(ApiError::DEADLINE)
            }
            Err(OpenError::Cdp) => {
                self.append(base(Event::Open).result("error").detail_code("cdp_error"))?;
                Err(ApiError::BROWSER_FAILED)
            }
        }
    }

    /// SPEC §8 (REQ-CRY-009, issue #100): if the unlocked vault is
    /// older than [`crate::sync::MAX_SYNC_INTERVAL`], fetch a fresh
    /// `/api/sync` (outside the mutex, within the fill deadline) and
    /// apply it before the item is resolved. `Ok(())` means "go on to
    /// [`Self::resolve_fill`]", which runs the lock gate again (so a
    /// lock meanwhile is still reported `locked`). Fails closed: a
    /// stale vault is never filled from when the re-sync fails
    /// (`error`/`sync_failed`) or runs past the deadline (`timeout`);
    /// a payload that widens the scope or rotates the org key locks,
    /// exactly as the background sync does (`scope_widened` /
    /// `key_rotated`), and the fill is `locked`.
    async fn resync_if_stale(&self, deadline: Instant) -> Result<(), Unresolved> {
        let generation = {
            let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            match lock.require_unlocked() {
                Ok(session) if session.is_stale(Instant::now()) => lock.unlocked_at(),
                // Fresh, or locked (the gate in `resolve_fill` says so).
                _ => return Ok(()),
            }
        };
        let refuse = |s| Err(Unresolved::Refused(s));
        let Some(source) = &self.fill_sync else {
            return refuse(FillStatus::SyncFailed);
        };
        let sync = match tokio::time::timeout_at(deadline, source.fetch()).await {
            Ok(Ok(sync)) => sync,
            Ok(Err(_)) => return refuse(FillStatus::SyncFailed),
            Err(_) => return refuse(FillStatus::Engine(FillOutcome::Timeout)),
        };
        let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        if lock.unlocked_at() != generation {
            // Locked, or re-unlocked (a fresh sync), while fetching.
            return Ok(());
        }
        match lock.with_session_mut(|session| session.apply_sync(&sync)) {
            Ok(Ok(SyncOutcome::Synced)) | Err(_) => Ok(()),
            Ok(Ok(SyncOutcome::Lock(reason))) => {
                lock.on_sync_lock(&reason);
                Err(Unresolved::Locked)
            }
            Ok(Err(_)) => refuse(FillStatus::SyncFailed),
        }
    }

    async fn run_fill(
        &self,
        agent: &AgentId,
        plan: &FillPlan,
        generation: u64,
        deadline: Instant,
    ) -> FillStatus {
        let Some(backend) = &self.fill_backend else {
            return FillStatus::Unavailable;
        };
        let fill = backend.fill_in_generation(
            agent.as_str(),
            plan,
            self.fill_policy.allow_default_context,
            generation,
        );
        match tokio::time::timeout_at(deadline, fill).await {
            Ok(outcome) => FillStatus::Engine(outcome),
            Err(_) => FillStatus::Engine(FillOutcome::Timeout),
        }
    }

    /// REQ-RL-004 (#152): whether the grant the grant gate would pick
    /// for this fill is a live single-use (`once`) grant. The same match
    /// as `resolve_fill` (a named grant, else the first live match;
    /// agent, item or collection, origin, action, TTL, uses, revision),
    /// but nothing is consumed: the gate still decides and spends.
    fn fill_backing(
        &self,
        agent: &AgentId,
        req: &FillRequest,
        now: std::time::Duration,
    ) -> FillBacking {
        let (collections, revision) = {
            let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            let Ok(session) = lock.require_unlocked() else {
                return FillBacking::Unbacked;
            };
            let Ok(item) = session.vault().get(&req.item_id) else {
                return FillBacking::Unbacked;
            };
            (
                item.collection_ids().to_vec(),
                item.revision().map(str::to_owned),
            )
        };
        let action = match req.operation {
            FillOperation::Fill => GrantAction::Fill,
            FillOperation::FillTotp => GrantAction::Totp,
        };
        let admits = |g: &Grant| {
            g.admits(
                agent.as_str(),
                &req.item_id,
                &collections,
                &req.expected_origin,
                action,
                now,
                revision.as_deref(),
            )
        };
        let store = self.grants.lock().unwrap_or_else(|p| p.into_inner());
        let chosen = match &req.grant_id {
            Some(gid) => store.grant(gid).filter(|g| admits(g)).cloned(),
            None => store
                .admitting_grant(
                    agent.as_str(),
                    &req.item_id,
                    &collections,
                    &req.expected_origin,
                    action,
                    now,
                    revision.as_deref(),
                )
                .cloned(),
        };
        match chosen {
            Some(g) if g.kind == crate::config::GrantKind::Once => FillBacking::OnceGrant,
            _ => FillBacking::Unbacked,
        }
    }

    /// The sync half: lock gate, grant seam, item, values. Holds the
    /// lock mutex for the duration (no `.await` here). Also returns the
    /// backend's unlock generation, read under the same mutex as the
    /// gate: a lock after this point advances it (the lock hook runs
    /// under this mutex), so the backend can refuse to cache or write for
    /// this fill (issue #66).
    fn resolve_fill(
        &self,
        agent: &AgentId,
        req: &FillRequest,
    ) -> Result<(FillPlan, u64, String), Unresolved> {
        let mut lock = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        // The fill gate first (REQ-MEM-007), then a fill resets the
        // idle timer (REQ-MEM-004, #215; a no-op that locks if the
        // session is already expired).
        if lock.require_unlocked().is_err() {
            return Err(Unresolved::Locked);
        }
        lock.touch_activity();
        let session = lock.require_unlocked().map_err(|_| Unresolved::Locked)?;
        let refuse = |s| Err(Unresolved::Refused(s));

        let Ok(item) = session.vault().get(&req.item_id) else {
            return refuse(FillStatus::UnknownItem);
        };

        let generation = match &self.fill_backend {
            Some(b) if b.has_agent(agent.as_str()) => b.generation(),
            _ => return refuse(FillStatus::Unavailable),
        };

        // Every requested kind must exist before anything is decrypted.
        for (kind, _) in &req.fields {
            let present = match kind {
                FieldKind::Username => item.username().is_some(),
                FieldKind::Password => item.has_password(),
                FieldKind::Totp => item.has_totp(),
            };
            if !present {
                return refuse(FillStatus::ItemFieldMissing);
            }
        }
        // REQ-API-007: the clock gate before the TOTP seed is decrypted.
        if req.fields.iter().any(|(k, _)| *k == FieldKind::Totp)
            && self.clock_skew.check_totp().is_err()
        {
            return refuse(FillStatus::Engine(FillOutcome::ClockSkew));
        }

        // REQ-APR-001/002 (SPEC §5, #20): the grant gate — after the
        // item, the browser and every other pre-decrypt refusal, and
        // before anything is decrypted. A matching live grant is
        // consumed (one use, spent at admission, so concurrent fills
        // cannot share it), and given back if the fill ends before any
        // field value is sent to the browser (REQ-APR-008: here on a
        // refusal below, else in `DispatchGuard`'s drop). An explicitly named
        // grant that fails any dimension (agent, item/collection,
        // origin, action, TTL, uses) is `denied`: naming a grant and
        // missing its terms is a refusal, not a fresh request. No
        // grant at all is `NeedsApproval`: [`Broker::fill`] makes the
        // request from the observed live origin, still decrypting
        // nothing.
        let action = match req.operation {
            FillOperation::Fill => GrantAction::Fill,
            FillOperation::FillTotp => GrantAction::Totp,
        };
        let now = self.grant_now();
        // `(grant id, spent)`. `spent` means this admission used the
        // grant's last use, so its idle hold has to drop. The drop
        // happens after `item` (borrowed from the session inside
        // `lock`) is no longer in use: releasing it here would borrow
        // `lock` mutably while that session borrow is still live.
        let (admitted, spent) = {
            let mut store = self.grants.lock().unwrap_or_else(|p| p.into_inner());
            match &req.grant_id {
                Some(gid) => {
                    let rev = item.revision();
                    let ok = store.grant(gid).is_some_and(|g| {
                        g.admits(
                            agent.as_str(),
                            &req.item_id,
                            item.collection_ids(),
                            &req.expected_origin,
                            action,
                            now,
                            rev,
                        )
                    }) && store.consume(gid, now);
                    if !ok {
                        return refuse(FillStatus::GrantDenied);
                    }
                    let spent = !store.grant(gid).is_some_and(|g| g.is_live(now));
                    (gid.clone(), spent)
                }
                None => {
                    let rev = item.revision();
                    let found = store
                        .admitting_grant(
                            agent.as_str(),
                            &req.item_id,
                            item.collection_ids(),
                            &req.expected_origin,
                            action,
                            now,
                            rev,
                        )
                        .map(|g| g.id.clone());
                    match found {
                        Some(gid) => {
                            let consumed = store.consume(&gid, now);
                            debug_assert!(consumed);
                            let spent = !store.grant(&gid).is_some_and(|g| g.is_live(now));
                            (gid, spent)
                        }
                        None => {
                            // A live grant that fails only on revision
                            // is denied (re-approval), not a fresh
                            // request (REQ-REV-004). `admitting_grant`
                            // already found nothing, so the first
                            // dimension match, if any, fails the pin.
                            let revision_miss = store
                                .matching_grant(
                                    agent.as_str(),
                                    &req.item_id,
                                    item.collection_ids(),
                                    &req.expected_origin,
                                    action,
                                    now,
                                )
                                .is_some_and(|g| !g.revision_matches(rev));
                            if revision_miss {
                                return refuse(FillStatus::GrantDenied);
                            }
                            return Err(Unresolved::NeedsApproval);
                        }
                    }
                }
            }
        };

        let decrypted = {
            let decrypt_all = || -> Result<Vec<FieldFill>, Unresolved> {
                let decrypt_failed = Unresolved::Refused(FillStatus::DecryptFailed);
                let mut fields = Vec::with_capacity(req.fields.len());
                for (kind, selector) in &req.fields {
                    let value = match kind {
                        FieldKind::Username => {
                            Zeroizing::new(item.username().unwrap_or_default().to_owned())
                        }
                        FieldKind::Password => {
                            match session.decrypt_secret(&req.item_id, SecretField::Password) {
                                Ok(b) => into_text(b).map_err(Unresolved::Refused)?,
                                Err(_) => return Err(decrypt_failed),
                            }
                        }
                        FieldKind::Totp => {
                            let mut seed =
                                match session.decrypt_secret(&req.item_id, SecretField::Totp) {
                                    Ok(b) => into_text(b).map_err(Unresolved::Refused)?,
                                    Err(_) => return Err(decrypt_failed),
                                };
                            let seed = Secret::new(std::mem::take(&mut *seed));
                            totp_code(&self.clock_skew, seed, SystemTime::now())
                                .map_err(|o| Unresolved::Refused(FillStatus::Engine(o)))?
                        }
                    };
                    fields.push(FieldFill {
                        kind: *kind,
                        selector: selector.clone(),
                        value,
                    });
                }
                Ok(fields)
            };
            decrypt_all()
        };
        let fields = match decrypted {
            Ok(fields) => fields,
            Err(refused) => {
                // REQ-APR-008 (#151): refused after admission, before
                // any value could leave the broker, so the use spent
                // at admission comes back. Values decrypted so far are
                // `Zeroizing` and were wiped with the partial list.
                // A use that comes back is unconsumed again, so the
                // idle deferral comes back with it (#215).
                let restored = {
                    let mut store = self.grants.lock().unwrap_or_else(|p| p.into_inner());
                    if store.refund(&admitted) {
                        let now = self.grant_now();
                        store
                            .grant(&admitted)
                            .filter(|g| g.is_live(now))
                            .map(|g| g.expires_at)
                    } else {
                        None
                    }
                };
                if let Some(expires_at) = restored {
                    lock.hold_idle_for_grant(&admitted, expires_at);
                } else if spent {
                    lock.release_idle_hold(&admitted);
                }
                return Err(refused);
            }
        };

        let plan = FillPlan {
            target_id: req.target_id.clone(),
            fields,
            item_matchers: item
                .uris()
                .iter()
                .filter_map(|u| OriginMatcher::new(&u.uri, u.match_type).ok())
                .collect(),
            origin_cfg: self.origin_cfg.clone(),
            cross_origin_iframe_hosts: self.fill_policy.cross_origin_iframe_hosts.clone(),
            submit: req.submit,
            expected_origin: Some(req.expected_origin.clone()),
            live_origin: LiveOrigin::new(),
            // Set by `Broker::fill` once the plan is admitted (it owns
            // the deadline); `resolve_fill` runs without one in scope.
            deadline: None,
            values_sent: ValuesSent::new(),
            // A per-fill flag wins. Either way the scrub only runs for
            // a submitted fill (the engine checks `submit` too).
            post_submit_scrub: req.submit
                && req
                    .post_submit_scrub
                    .unwrap_or(self.fill_policy.post_submit_scrub),
            post_submit_scrub_delay: self.fill_policy.post_submit_scrub_delay,
            scrub: crate::cdp::fill::ScrubNote::new(),
            // #382: a login fill consults the taught methods; a TOTP
            // fill never does.
            method_source: self
                .teach_registry
                .as_ref()
                .filter(|_| {
                    req.operation == FillOperation::Fill
                        && req
                            .fields
                            .iter()
                            .any(|(k, _)| matches!(k, FieldKind::Username | FieldKind::Password))
                })
                .map(|r| Arc::clone(r) as Arc<dyn MethodSource>),
            method: crate::cdp::MethodNote::new(),
        };
        // `item` was the last borrow of the session. A spent grant
        // no longer defers the idle lock; an unlimited grant stays
        // live and keeps the hold recorded at approval (#215).
        if spent {
            lock.release_idle_hold(&admitted);
        }
        Ok((plan, generation, admitted))
    }
}

/// Why an owner's registry operation failed. Fixed variants only; the owner
/// socket maps each to a fixed code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeachOpError {
    /// No registry is installed on this broker.
    Unavailable,
    /// The method does not validate.
    Invalid,
    /// The method's origin is not on its domain.
    OffDomain,
    /// A recording made in the page's own world, without the flag.
    MainWorld,
    /// The method's rung is above what its recording reached.
    RungAboveCeiling,
    /// An entry for the site exists and `replace` was not set.
    Exists,
    /// No entry for the site.
    NotFound,
    /// The step is not one an override can name.
    BadStep,
    /// The selector is empty or too long.
    BadSelector,
    /// The registry file could not be written.
    StoreFailed,
    /// The audit entry could not be written; the change was undone.
    AuditFailed,
}

impl From<ImportRefusal> for TeachOpError {
    fn from(e: ImportRefusal) -> Self {
        match e {
            ImportRefusal::Invalid => Self::Invalid,
            ImportRefusal::OffDomain => Self::OffDomain,
            ImportRefusal::MainWorld => Self::MainWorld,
            ImportRefusal::RungAboveCeiling => Self::RungAboveCeiling,
            ImportRefusal::Exists => Self::Exists,
            ImportRefusal::Store => Self::StoreFailed,
        }
    }
}

impl From<EditRefusal> for TeachOpError {
    fn from(e: EditRefusal) -> Self {
        match e {
            EditRefusal::NotFound => Self::NotFound,
            EditRefusal::BadStep => Self::BadStep,
            EditRefusal::BadSelector => Self::BadSelector,
            EditRefusal::Store => Self::StoreFailed,
        }
    }
}

/// The current time as RFC 3339 UTC to the second.
fn now_rfc3339() -> Option<String> {
    let now = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    now.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// The wire name of a method's rung, as on the reply, the audit entry
/// and the approval prompt (#382).
fn rung_name(rung: kharon_recording::Rung) -> &'static str {
    match rung {
        kharon_recording::Rung::Milliseconds => "milliseconds",
        kharon_recording::Rung::AgentContinues => "agent_continues",
    }
}
