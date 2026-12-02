//! `fill` / `fill_totp` (SPEC §4; issues #18, #19).
//!
//! The request side is shared by both transports, as the read
//! operations' parameters are ([`super::core::parse_request`]): HTTP
//! (`POST /v1/fill`, `POST /v1/fill_totp`) and MCP (`kharon_fill`,
//! `kharon_fill_totp`) hand the JSON body / tool arguments to
//! [`parse_fill`], and the broker runs the validated [`FillRequest`]
//! ([`super::Broker::fill`]). There is no separate `fill_and_submit`
//! route: `submit: true` is `fill_and_submit` (SPEC §4).
//!
//! The response is [`FillResult`]: a status, the kinds filled and a
//! fixed detail code, all `&'static str`. No response type can carry a
//! value (REQ-GOAL-001): secrets travel only broker → [`FillBackend`] in
//! a [`FillPlan`] whose buffers are zeroized when the call returns.
//!
//! The browser side is a [`FillBackend`] over the [`FillEngine`] (one
//! CDP browser context per agent, REQ-ARCH-005): the daemon runs
//! [`ConnectingCdpBackend`] (configured endpoints, connected on first
//! fill); [`CdpFillBackend`] takes pre-built engines; tests substitute
//! a stub.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::error::{ApiError, Detail};
use crate::cdp::fill::{DEFAULT_FILL_DEADLINE, DEFAULT_POST_SUBMIT_SCRUB_DELAY};
use crate::cdp::{
    AgentContext, Browser, CdpClient, CdpDial, CdpEndpoint, FieldKind, FillEngine, FillOutcome,
    FillPlan, Tunnel,
};
use crate::config::{AgentConfig, PolicyConfig};

/// Longest accepted `cdp_target_id` / `frame_id` (bytes). Chrome's are
/// 32 hex digits.
pub const MAX_TARGET_ID_LEN: usize = 128;
/// Longest accepted `selector` (bytes).
pub const MAX_SELECTOR_LEN: usize = 1024;
/// Longest accepted `grant_id` (bytes).
pub const MAX_GRANT_ID_LEN: usize = 128;
/// Longest accepted `expected_origin` (bytes); same cap as `origin`.
pub const MAX_EXPECTED_ORIGIN_LEN: usize = super::core::MAX_ORIGIN_LEN;
/// Length of a canonical UUID `item_id`.
pub const ITEM_ID_LEN: usize = 36;

/// Which fill operation a route / tool names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillOperation {
    /// `POST /v1/fill` / `kharon_fill`.
    Fill,
    /// `POST /v1/fill_totp` / `kharon_fill_totp`.
    FillTotp,
}

impl FillOperation {
    /// The MCP tool that runs this operation (allow-lists, #200).
    pub const fn tool_name(self) -> &'static str {
        match self {
            Self::Fill => "kharon_fill",
            Self::FillTotp => "kharon_fill_totp",
        }
    }
}

// ------------------------------------------------------------ wire types

/// SPEC §4 `FillRequest`: the `POST /v1/fill` body and the
/// `kharon_fill` arguments.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FillArgs {
    /// The item to fill from (an `id` from `kharon_list` /
    /// `kharon_search`).
    #[schemars(length(min = 36, max = 36), extend("format" = "uuid"))]
    pub item_id: String,
    /// The tab (or out-of-process frame) to fill.
    pub target: TargetArgs,
    /// The fields to fill, at most one per kind. `selector` overrides
    /// the broker's heuristic for that field.
    #[schemars(length(min = 1, max = 3))]
    pub fields: Vec<FieldArgs>,
    /// Submit the form after every field filled (`fill_and_submit`).
    /// Never dispatched on any failure or timeout.
    #[serde(default)]
    pub submit: bool,
    /// Override the deploy's post-submit scrub for this fill (#355,
    /// REQ-API-013). Omitted: the deploy setting. `true` scrubs even
    /// when the deploy is off; `false` does not, even when the deploy
    /// is on. Ignored unless `submit` is true. The reply stays `filled`.
    #[serde(default)]
    pub post_submit_scrub: Option<bool>,
    /// An approved grant to fill under (REQ-APR-*; issue #20).
    #[serde(default)]
    #[schemars(length(max = MAX_GRANT_ID_LEN))]
    pub grant_id: Option<String>,
    /// Your id for this fill (#430, REQ-API-014): 1-64 of
    /// `[A-Za-z0-9_-]`. If the reply is lost, ask `kharon_status` with
    /// `fill_request_id` what it came to. Reusing an id whose values
    /// reached the page returns the recorded result (`replayed: true`)
    /// and fills nothing.
    #[serde(default)]
    #[schemars(length(min = 1, max = 64), regex(pattern = r"^[A-Za-z0-9_-]+$"))]
    pub request_id: Option<String>,
}

/// SPEC §4 `FillTotpRequest`: `FillRequest` with `fields =
/// [{kind: "totp", selector?}]` (the default when omitted).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FillTotpArgs {
    /// The item whose TOTP code to fill.
    #[schemars(length(min = 36, max = 36), extend("format" = "uuid"))]
    pub item_id: String,
    /// The tab (or out-of-process frame) to fill.
    pub target: TargetArgs,
    /// Exactly one `totp` field. Omitted: `[{"kind": "totp"}]`.
    #[serde(default)]
    #[schemars(length(min = 1, max = 1))]
    pub fields: Option<Vec<TotpFieldArgs>>,
    /// Submit the form after the code filled.
    #[serde(default)]
    pub submit: bool,
    /// Override the deploy's post-submit scrub for this fill (#355,
    /// REQ-API-013). Omitted: the deploy setting. Same as `fill`.
    /// Ignored unless `submit` is true. The reply stays `filled`.
    #[serde(default)]
    pub post_submit_scrub: Option<bool>,
    /// An approved grant to fill under (issue #20).
    #[serde(default)]
    #[schemars(length(max = MAX_GRANT_ID_LEN))]
    pub grant_id: Option<String>,
    /// Your id for this fill (#430, REQ-API-014): 1-64 of
    /// `[A-Za-z0-9_-]`. If the reply is lost, ask `kharon_status` with
    /// `fill_request_id` what it came to. Reusing an id whose values
    /// reached the page returns the recorded result (`replayed: true`)
    /// and fills nothing.
    #[serde(default)]
    #[schemars(length(min = 1, max = 64), regex(pattern = r"^[A-Za-z0-9_-]+$"))]
    pub request_id: Option<String>,
}

/// SPEC §4 `target`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetArgs {
    /// CDP target id of a tab in the agent's own browser context.
    #[schemars(length(min = 1, max = MAX_TARGET_ID_LEN))]
    pub cdp_target_id: String,
    /// Not supported: must be omitted or null. Address an
    /// out-of-process frame by its own `cdp_target_id`.
    #[serde(default)]
    #[schemars(length(max = MAX_TARGET_ID_LEN))]
    pub frame_id: Option<String>,
    /// The origin the agent believes the tab is on. Never trusted: the
    /// live origin decides, and a mismatch is `origin_mismatch`
    /// (REQ-ORG-002, REQ-APR-007).
    #[schemars(length(max = MAX_EXPECTED_ORIGIN_LEN), extend("format" = "uri"))]
    pub expected_origin: String,
}

/// One `fields[]` entry of `fill`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FieldArgs {
    /// Which item field.
    pub kind: FieldKindArg,
    /// CSS selector of the input; omitted: the broker finds it.
    #[serde(default)]
    #[schemars(length(min = 1, max = MAX_SELECTOR_LEN))]
    pub selector: Option<String>,
}

/// One `fields[]` entry of `fill_totp`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TotpFieldArgs {
    /// Always `totp`.
    pub kind: TotpKindArg,
    /// CSS selector of the input; omitted: the broker finds it.
    #[serde(default)]
    #[schemars(length(min = 1, max = MAX_SELECTOR_LEN))]
    pub selector: Option<String>,
}

/// SPEC §4 field kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FieldKindArg {
    Username,
    Password,
    Totp,
}

/// The one kind `fill_totp` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TotpKindArg {
    Totp,
}

impl From<FieldKindArg> for FieldKind {
    fn from(k: FieldKindArg) -> Self {
        match k {
            FieldKindArg::Username => Self::Username,
            FieldKindArg::Password => Self::Password,
            FieldKindArg::Totp => Self::Totp,
        }
    }
}

// ------------------------------------------------------- validated request

/// A validated fill request (no secrets: values are looked up by the
/// broker after the lock gate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillRequest {
    /// Which operation (audit event, and later grant action, #20).
    pub operation: FillOperation,
    /// Canonical (lowercase) UUID.
    pub item_id: String,
    /// CDP target id.
    pub target_id: String,
    /// The agent's claimed origin, as given (validated absolute
    /// http(s) URL).
    pub expected_origin: String,
    /// `(kind, selector)` per field, distinct kinds, request order.
    pub fields: Vec<(FieldKind, Option<String>)>,
    /// `fill_and_submit`.
    pub submit: bool,
    /// Per-fill override of `[policy] post_submit_scrub` (#355).
    /// `None` uses the deploy setting. Ignored unless `submit` is set.
    pub post_submit_scrub: Option<bool>,
    /// An approved grant to fill under (issue #20): enforced by the
    /// broker's grant gate before anything is decrypted.
    pub grant_id: Option<String>,
    /// The caller's id for this fill (#430, REQ-API-014), validated.
    pub request_id: Option<String>,
}

/// Validate a `fill` / `fill_totp` JSON body (HTTP) or tool arguments
/// (MCP). The single entry point for both transports.
pub fn parse_fill(op: FillOperation, json: &[u8]) -> Result<FillRequest, ApiError> {
    let (item_id, target, fields, submit, post_submit_scrub, grant_id, request_id) = match op {
        FillOperation::Fill => {
            let a: FillArgs = from_json(json)?;
            let fields: Vec<_> = a
                .fields
                .into_iter()
                .map(|f| (FieldKind::from(f.kind), f.selector))
                .collect();
            (
                a.item_id,
                a.target,
                fields,
                a.submit,
                a.post_submit_scrub,
                a.grant_id,
                a.request_id,
            )
        }
        FillOperation::FillTotp => {
            let a: FillTotpArgs = from_json(json)?;
            let fields = match a.fields {
                None => vec![(FieldKind::Totp, None)],
                Some(f) if f.len() == 1 => f
                    .into_iter()
                    .map(|f| (FieldKind::Totp, f.selector))
                    .collect(),
                Some(f) if f.is_empty() => {
                    return Err(ApiError::bad_request(Detail::NoFillFields));
                }
                Some(_) => return Err(ApiError::bad_request(Detail::DuplicateFillField)),
            };
            (
                a.item_id,
                a.target,
                fields,
                a.submit,
                a.post_submit_scrub,
                a.grant_id,
                a.request_id,
            )
        }
    };

    let item_id = canonical_uuid(&item_id)?;
    if target.cdp_target_id.is_empty() {
        return Err(ApiError::bad_request(Detail::InvalidFillRequest));
    }
    if target.cdp_target_id.len() > MAX_TARGET_ID_LEN {
        return Err(ApiError::bad_request(Detail::FieldTooLong));
    }
    if target.frame_id.is_some() {
        return Err(ApiError::bad_request(Detail::FrameIdUnsupported));
    }
    let expected_origin = validate_expected_origin(&target.expected_origin)?;
    if fields.is_empty() {
        return Err(ApiError::bad_request(Detail::NoFillFields));
    }
    for (i, (kind, selector)) in fields.iter().enumerate() {
        if fields[..i].iter().any(|(k, _)| k == kind) {
            return Err(ApiError::bad_request(Detail::DuplicateFillField));
        }
        match selector {
            Some(s) if s.len() > MAX_SELECTOR_LEN => {
                return Err(ApiError::bad_request(Detail::FieldTooLong));
            }
            Some(s) if s.trim().is_empty() => {
                return Err(ApiError::bad_request(Detail::InvalidFillRequest));
            }
            _ => {}
        }
    }
    if grant_id
        .as_ref()
        .is_some_and(|g| g.len() > MAX_GRANT_ID_LEN)
    {
        return Err(ApiError::bad_request(Detail::FieldTooLong));
    }
    if request_id
        .as_deref()
        .is_some_and(|id| !super::fill_ledger::valid_request_id(id))
    {
        return Err(ApiError::bad_request(Detail::InvalidRequestId));
    }
    Ok(FillRequest {
        operation: op,
        item_id,
        target_id: target.cdp_target_id,
        expected_origin,
        fields,
        submit,
        post_submit_scrub,
        grant_id,
        request_id,
    })
}

fn from_json<T: for<'de> Deserialize<'de>>(json: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(json).map_err(|e| match e.classify() {
        serde_json::error::Category::Data => ApiError::bad_request(Detail::InvalidFillRequest),
        _ => ApiError::bad_request(Detail::InvalidJsonBody),
    })
}

/// `8-4-4-4-12` hex digits; returned lowercase (vault ids are).
pub(crate) fn canonical_uuid(id: &str) -> Result<String, ApiError> {
    let ok = id.len() == ITEM_ID_LEN
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    if ok {
        Ok(id.to_ascii_lowercase())
    } else {
        Err(ApiError::bad_request(Detail::InvalidItemId))
    }
}

fn validate_expected_origin(origin: &str) -> Result<String, ApiError> {
    if origin.len() > MAX_EXPECTED_ORIGIN_LEN {
        return Err(ApiError::bad_request(Detail::FieldTooLong));
    }
    match Url::parse(origin) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {
            Ok(origin.to_owned())
        }
        _ => Err(ApiError::bad_request(Detail::InvalidOrigin)),
    }
}

// ---------------------------------------------------------------- result

/// SPEC §4 `FillResult`. Every field is a fixed string: nothing from the
/// vault or the page can reach a response (REQ-GOAL-001, REQ-API-006).
/// `audit_seq` is not reported (see the PR's spec questions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FillResult {
    /// `filled`, `pending_approval`, `denied`, `origin_mismatch`,
    /// `target_not_owned`, `navigated`, `field_not_found`, `timeout`,
    /// `not_found`, `error`, or `unknown`: the values were sent to the
    /// page and the connection dropped before its answer, so the fill
    /// may have happened (#430). Check the page before retrying.
    pub status: &'static str,
    /// Kinds filled (only on `filled`).
    pub fields_filled: Vec<&'static str>,
    /// The grant request a `pending_approval` (or a born
    /// `origin_mismatch`) fill created, for the agent to poll in
    /// `kharon_status` / re-fill after approval (REQ-APR-001, #20).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_request_id: Option<String>,
    /// A fixed code, e.g. `unknown_item`, `clock_skew`, `cdp_error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
    /// The rung of the taught login method this fill consulted:
    /// `milliseconds` or `agent_continues` (#382). Absent when no
    /// method was used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rung: Option<&'static str>,
    /// The caller's `request_id`, echoed (#430, REQ-API-014).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// `true` when this is the recorded result of an earlier fill under
    /// the same `request_id`: nothing was filled this time.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub replayed: bool,
}

impl FillResult {
    /// A refusal with a fixed status and detail and nothing filled.
    pub fn refused(status: &'static str, detail: &'static str) -> Self {
        Self {
            status,
            fields_filled: Vec::new(),
            grant_request_id: None,
            detail: Some(detail),
            rung: None,
            request_id: None,
            replayed: false,
        }
    }

    /// The values left the broker and the answer was lost (#430).
    pub fn unknown(detail: &'static str) -> Self {
        Self::refused("unknown", detail)
    }
}

/// What a fill came to, before it is a [`FillResult`]: the engine's
/// outcome, or a refusal the broker made before reaching the browser.
#[derive(Debug, PartialEq, Eq)]
pub enum FillStatus {
    /// The engine ran (or the deadline/clock gate stopped it).
    Engine(FillOutcome),
    /// `item_id` is not in the vault.
    UnknownItem,
    /// The item has no value for a requested kind.
    ItemFieldMissing,
    /// The item's secret did not decrypt (or is not UTF-8).
    DecryptFailed,
    /// No browser is wired for this agent.
    Unavailable,
    /// SPEC §8: the vault was stale and the fill-time re-sync failed,
    /// so the fill was refused rather than served from it (issue #100).
    SyncFailed,
    /// REQ-APR-001: no live grant matches this fill and a grant
    /// request is now pending the owner's decision. Nothing was
    /// decrypted. The broker attaches the request id to the
    /// [`FillResult`] (it is not part of the status).
    PendingApproval,
    /// REQ-APR-002: the fill named a `grant_id` that is unknown,
    /// another agent's, expired, exhausted, or does not match this
    /// fill's item / origin / action. Naming a grant and failing its
    /// terms is a refusal, not a new request.
    GrantDenied,
    /// REQ-RL-001/002/003: a rate limit or suspension refused the
    /// fill before any decrypt or CDP write.
    RateLimited,
}

impl FillStatus {
    /// `FillResult.status`.
    pub fn status(&self) -> &'static str {
        match self {
            Self::Engine(o) => o.status(),
            Self::UnknownItem => "not_found",
            Self::PendingApproval => "pending_approval",
            Self::GrantDenied => "denied",
            Self::RateLimited => "rate_limited",
            Self::ItemFieldMissing | Self::DecryptFailed | Self::Unavailable | Self::SyncFailed => {
                "error"
            }
        }
    }

    /// `FillResult.detail`, and the audit `detail_code`.
    pub fn detail(&self) -> Option<&'static str> {
        match self {
            Self::Engine(o) => o.detail(),
            Self::UnknownItem => Some("unknown_item"),
            Self::ItemFieldMissing => Some("item_field_missing"),
            Self::DecryptFailed => Some("decrypt_failed"),
            Self::Unavailable => Some("fill_unavailable"),
            Self::SyncFailed => Some("sync_failed"),
            Self::PendingApproval => None,
            Self::GrantDenied => Some("grant_denied"),
            Self::RateLimited => Some("rate_limited"),
        }
    }

    /// The response.
    pub fn result(&self) -> FillResult {
        FillResult {
            status: self.status(),
            fields_filled: match self {
                Self::Engine(o) => o.fields_filled(),
                _ => Vec::new(),
            },
            grant_request_id: None,
            detail: self.detail(),
            rung: None,
            request_id: None,
            replayed: false,
        }
    }
}

// --------------------------------------------------------------- backend

/// A boxed fill future.
pub type FillFuture<'a> = Pin<Box<dyn Future<Output = FillOutcome> + Send + 'a>>;

/// A boxed context future (#65): the agent's `browserContextId`, or why
/// there is none (`Error` → `cdp_error`).
pub type ContextFuture<'a> = Pin<Box<dyn Future<Output = Result<String, FillOutcome>> + Send + 'a>>;

/// A boxed origin-observation future (#20): the target's live
/// serialized origin, or `None` when it cannot be observed (no such
/// target in the agent's context, connection trouble, a backend that
/// cannot observe).
pub type ObserveFuture<'a> = Pin<Box<dyn Future<Output = Option<String>> + Send + 'a>>;

/// A tab `kharon_open` created (REQ-API-012). `origin` is the live
/// origin only: scheme, host and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedTab {
    /// CDP target id of the new tab.
    pub target_id: String,
    /// Live origin (`https://host[:port]`).
    pub origin: String,
}

/// Why opening a tab failed, with no URL in the value (REQ-API-012).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// The new tab is not in the agent's context.
    TargetNotOwned,
    /// This backend has no browser for the agent.
    Unavailable,
    /// A browser command failed. The browser's message is dropped.
    Cdp,
}

/// A boxed open future (REQ-API-012).
pub type OpenFuture<'a> = Pin<Box<dyn Future<Output = Result<OpenedTab, OpenError>> + Send + 'a>>;

/// Why a backend without browser contexts refuses a context request.
const NO_CONTEXTS: &str = "backend has no browser contexts";

/// Where fills go: per agent, a browser context to fill in.
pub trait FillBackend: Send + Sync {
    /// Whether `agent_id` has a browser context (checked before any
    /// secret is decrypted).
    fn has_agent(&self, agent_id: &str) -> bool;

    /// Run `plan` in `agent_id`'s context. The broker bounds this with
    /// the fill deadline and drops the future on expiry, so an
    /// implementation must make no CDP write once dropped.
    fn fill<'a>(
        &'a self,
        agent_id: &'a str,
        plan: &'a FillPlan,
        allow_default: bool,
    ) -> FillFuture<'a>;

    /// The backend's unlock generation: a counter that
    /// [`Self::on_lock`] advances (issue #66). The broker reads it under
    /// the lock controller, in the same critical section as the fill
    /// gate, and hands it to [`Self::fill_in_generation`], so a backend
    /// can tell a fill that was admitted before a lock from one admitted
    /// after it. Backends that cache nothing keep the default.
    fn generation(&self) -> u64 {
        0
    }

    /// [`Self::fill`] for a fill admitted in unlock generation
    /// `generation` (see [`Self::generation`]). A backend that caches
    /// browser state must not cache anything for, or write to the page
    /// on behalf of, a generation that has since been locked.
    fn fill_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        plan: &'a FillPlan,
        allow_default: bool,
        generation: u64,
    ) -> FillFuture<'a> {
        let _ = generation;
        self.fill(agent_id, plan, allow_default)
    }

    /// The broker locked (SPEC §8: "Lock zeroizes keys and closes CDP
    /// sessions"; issue #66). Called from the lock controller's hook on
    /// every lock path, with the controller borrowed: it must not block
    /// and cannot fail. Teardown that needs the browser runs in the
    /// background, best effort.
    fn on_lock(&self) {}

    /// The agent's browser context id for a request admitted in unlock
    /// generation `generation` (REQ-ARCH-005, #65): connect and create
    /// the context if needed, else return the cached one. Bounded and
    /// dropped by the broker like a fill, so it must make no CDP write
    /// once dropped, and cache nothing for a locked generation.
    fn context_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        generation: u64,
    ) -> ContextFuture<'a> {
        let _ = (agent_id, generation);
        Box::pin(async { Err(FillOutcome::Error(NO_CONTEXTS.into())) })
    }

    /// The agent's current browser context id from the cache only: no
    /// connect, no CDP I/O, no waiting (`kharon_status`, #65). `None`
    /// before the first context, after a lock, and once the connection
    /// that owned it has ended.
    fn cached_context_id(&self, agent_id: &str) -> Option<String> {
        let _ = agent_id;
        None
    }

    /// Observe the live serialized origin of `target_id` in the
    /// agent's own context (REQ-APR-007, #20): a `Target.getTargetInfo`
    /// read behind the same ownership check a fill runs, never agent
    /// input (REQ-ORG-002). Used to build grant requests and their
    /// prompts before any fill is attempted. `None` when the target
    /// is not the agent's, is unknown, or cannot be read. The default
    /// backend cannot observe; the broker then refuses to create a
    /// promptable request (fail closed).
    fn observe_origin<'a>(
        &'a self,
        agent_id: &'a str,
        target_id: &'a str,
        allow_default: bool,
    ) -> ObserveFuture<'a> {
        let _ = (agent_id, target_id, allow_default);
        Box::pin(async { None })
    }

    /// Open `url` in a new tab in the agent's context (REQ-API-012).
    /// The returned origin is the tab's live origin. `url` must not be
    /// logged. The default backend cannot open a tab.
    fn open_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        url: &'a str,
        allow_default: bool,
        generation: u64,
    ) -> OpenFuture<'a> {
        let _ = (agent_id, url, allow_default, generation);
        Box::pin(async { Err(OpenError::Unavailable) })
    }
}

/// The production backend: the CDP [`FillEngine`], one [`AgentContext`]
/// per agent.
#[derive(Clone, Default)]
pub struct CdpFillBackend {
    agents: HashMap<String, (FillEngine, AgentContext)>,
}

impl CdpFillBackend {
    /// An empty backend (every agent is `fill_unavailable`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Fill for `agent_id` through `engine` in `ctx`.
    pub fn register(&mut self, agent_id: &str, engine: FillEngine, ctx: AgentContext) {
        self.agents.insert(agent_id.to_owned(), (engine, ctx));
    }
}

impl FillBackend for CdpFillBackend {
    fn has_agent(&self, agent_id: &str) -> bool {
        self.agents.contains_key(agent_id)
    }

    fn fill<'a>(
        &'a self,
        agent_id: &'a str,
        plan: &'a FillPlan,
        allow_default: bool,
    ) -> FillFuture<'a> {
        Box::pin(async move {
            match self.agents.get(agent_id) {
                Some((engine, ctx)) => engine.fill(plan, ctx, allow_default).await,
                None => FillOutcome::TargetNotOwned,
            }
        })
    }

    fn context_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        generation: u64,
    ) -> ContextFuture<'a> {
        let _ = generation;
        let id = self.cached_context_id(agent_id);
        Box::pin(async move { id.ok_or_else(|| FillOutcome::Error(NO_CONTEXTS.into())) })
    }

    fn cached_context_id(&self, agent_id: &str) -> Option<String> {
        self.agents
            .get(agent_id)
            .map(|(_, ctx)| ctx.browser_context_id().to_owned())
    }

    fn observe_origin<'a>(
        &'a self,
        agent_id: &'a str,
        target_id: &'a str,
        allow_default: bool,
    ) -> ObserveFuture<'a> {
        Box::pin(async move {
            let (engine, ctx) = self.agents.get(agent_id)?;
            engine
                .observe_origin(target_id, ctx, allow_default)
                .await
                .ok()
        })
    }

    fn open_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        url: &'a str,
        allow_default: bool,
        generation: u64,
    ) -> OpenFuture<'a> {
        let _ = generation;
        Box::pin(async move {
            let Some((engine, ctx)) = self.agents.get(agent_id) else {
                return Err(OpenError::TargetNotOwned);
            };
            match engine.open_login(url, ctx, allow_default).await {
                Ok((target_id, origin)) => Ok(OpenedTab { target_id, origin }),
                Err(crate::cdp::OwnershipError::TargetNotOwned)
                | Err(crate::cdp::OwnershipError::DefaultContextRefused) => {
                    Err(OpenError::TargetNotOwned)
                }
                Err(_) => Err(OpenError::Cdp),
            }
        })
    }
}

/// The daemon's backend: one configured CDP endpoint per agent
/// (`[agents.<id>] cdp`, REQ-ARCH-002), connected on demand.
///
/// Startup never touches the browser: the first fill or context call for
/// an agent (after its `fill_dispatch`/`context_open` entry, inside the
/// fill deadline) connects, creates
/// the agent's own browser context (REQ-ARCH-005) and keeps both. A
/// connection that has ended (browser restart, tunnel drop) is replaced
/// by the next fill, with a fresh context; the fill that saw it end
/// reports `cdp_error`.
///
/// The connect step (TCP/TLS/WebSocket plus `Target.createBrowserContext`)
/// runs as its own task, bounded by [`DEFAULT_CONNECT_TIMEOUT`], and is
/// not cancelled by the fill deadline (issue #68). A fill whose deadline
/// fires mid-connect returns `timeout` at once, but the connect finishes
/// in the background: if the context arrives it is adopted (cached) for
/// the next fill instead of being leaked, and no CDP command is sent on
/// the dead fill's behalf (REQ-API-009). If the connect fails or runs out
/// of budget after the socket opened, the connection is closed, which
/// makes the browser dispose any context it created for it.
///
/// Lock closes CDP sessions (SPEC §8, issue #66). [`FillBackend::on_lock`]
/// advances the unlock generation and, in the background, takes every
/// cached connection, sends `Target.disposeBrowserContext` for its
/// context (bounded by [`DEFAULT_TEARDOWN_TIMEOUT`]) and closes the
/// connection. Nothing in the lock waits for the browser. Every cached
/// entry is tagged with the generation it was connected in, and a fill
/// carries the generation the broker admitted it in, so:
///
/// - a connect that finishes after a lock disposes and closes what it
///   opened instead of caching it, and its fill makes no page write;
/// - a cached entry from an earlier generation is never reused, even if
///   its background teardown has not run yet;
/// - a fill admitted before the lock that reaches the backend after it
///   is refused (`cdp_error`) before any CDP I/O.
///
/// The first fill after unlock therefore reconnects and creates a fresh
/// context.
///
/// Fills for one agent are serialised on the connect step only; the
/// fill itself runs on a clone of the engine.
pub struct ConnectingCdpBackend {
    agents: HashMap<String, AgentBrowser>,
    /// The connector hub, when [`Self::with_connector`] attached
    /// one: path B for the configured agents, and the only browser
    /// path a Connect identity has (#235 slice 6).
    hub: Option<Arc<crate::connector::Hub>>,
    /// Browsers of Connect identities, one per `c-…` id, built on
    /// first use against [`CONNECT_ENDPOINT`]. A Connect id is
    /// minted at runtime, so unlike the configured agents it cannot
    /// be in the map at startup. Entries hold only the cached CDP
    /// connection; the session they ride is the hub's, and an entry
    /// is served only while that session is live.
    dynamic: std::sync::Mutex<HashMap<String, Arc<AgentBrowser>>>,
    connect_timeout: Duration,
    teardown_timeout: Duration,
    generation: Arc<AtomicU64>,
}

/// The CDP address a Connect session's browser is reached at: the
/// address on the agent host, as for a configured
/// `via = agent_connector` agent. The connector proxies every mux
/// stream to its own configured loopback CDP socket, so this is the
/// request target the browser answers, never a socket the broker
/// dials (REQ-ARCH-002).
const CONNECT_ENDPOINT: &str = "ws://127.0.0.1:9222";

/// Budget for one background connect (socket, handshake and
/// `createBrowserContext`); matches the per-request CDP hang-guard.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Budget for `Target.disposeBrowserContext` when a lock tears an
/// agent's session down (issue #66). The connection is closed after it
/// either way, and closing makes the browser dispose the context too.
pub const DEFAULT_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// One agent's live connection and context, and the unlock generation
/// it was opened in.
#[derive(Clone)]
struct Cached {
    browser: Browser,
    engine: FillEngine,
    ctx: AgentContext,
    generation: u64,
}

type Live = Option<Cached>;

struct AgentBrowser {
    endpoint: CdpEndpoint,
    hub: Option<Arc<crate::connector::Hub>>,
    live: Arc<tokio::sync::Mutex<Live>>,
    /// A copy of `*live`, updated whenever it changes, for readers that
    /// must not wait on a connect in flight (`kharon_status`, #65). A
    /// `std` mutex, never held across an `.await`.
    published: Arc<std::sync::Mutex<Live>>,
}

/// Store `value` in the agent's cache and its published copy.
fn set_live(live: &mut Live, published: &std::sync::Mutex<Live>, value: Live) {
    *published.lock().unwrap_or_else(|p| p.into_inner()) = value.clone();
    *live = value;
}

/// Why the backend refused a fill admitted before a lock.
const LOCKED_DURING_FILL: &str = "broker locked during fill";

impl ConnectingCdpBackend {
    /// One lazily-connected browser per `(agent id, endpoint)`.
    pub fn new<I, S>(agents: I) -> Self
    where
        I: IntoIterator<Item = (S, CdpEndpoint)>,
        S: Into<String>,
    {
        Self {
            agents: agents
                .into_iter()
                .map(|(id, endpoint)| {
                    (
                        id.into(),
                        AgentBrowser {
                            endpoint,
                            hub: None,
                            live: Arc::new(tokio::sync::Mutex::new(None)),
                            published: Arc::new(std::sync::Mutex::new(None)),
                        },
                    )
                })
                .collect(),
            hub: None,
            dynamic: std::sync::Mutex::new(HashMap::new()),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            teardown_timeout: DEFAULT_TEARDOWN_TIMEOUT,
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Override the background connect budget (tests).
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Override the lock-time `disposeBrowserContext` budget (tests).
    pub fn with_teardown_timeout(mut self, timeout: Duration) -> Self {
        self.teardown_timeout = timeout;
        self
    }

    /// Every `[agents.<id>]` with its validated `cdp` endpoint.
    pub fn from_agents(agents: &BTreeMap<String, AgentConfig>) -> Self {
        Self::new(agents.iter().map(|(id, a)| (id.clone(), a.cdp.clone())))
    }

    /// Path B: CDP for `via = agent_connector` opens streams on `hub`.
    /// The hub is also the browser path of every Connect identity
    /// (#235 slice 6): an id with a live session on it is served
    /// through a per-id browser built on first use.
    pub fn with_connector(mut self, hub: Arc<crate::connector::Hub>) -> Self {
        for agent in self.agents.values_mut() {
            agent.hub = Some(Arc::clone(&hub));
        }
        self.hub = Some(hub);
        self
    }

    /// The browser for `agent_id`: a configured agent's own, or —
    /// for an id the config does not name — a Connect identity's,
    /// when the hub holds a live session for it. The two never
    /// substitute (REQ-OAU-007): a configured id is answered from
    /// the config map alone, and a Connect session is looked up
    /// under its own `c-…` id only.
    fn agent_for(&self, agent_id: &str) -> Option<AgentRef<'_>> {
        if let Some(agent) = self.agents.get(agent_id) {
            return Some(AgentRef::Configured(agent));
        }
        let hub = self.hub.as_ref()?;
        if !hub.is_connected(agent_id) {
            return None;
        }
        let mut dynamic = self.dynamic.lock().unwrap_or_else(|p| p.into_inner());
        let agent = dynamic.entry(agent_id.to_owned()).or_insert_with(|| {
            Arc::new(AgentBrowser {
                endpoint: CdpEndpoint::validate(CONNECT_ENDPOINT, Tunnel::AgentConnector, None)
                    .expect("the constant Connect endpoint validates"),
                hub: Some(Arc::clone(hub)),
                live: Arc::new(tokio::sync::Mutex::new(None)),
                published: Arc::new(std::sync::Mutex::new(None)),
            })
        });
        Some(AgentRef::Dynamic(Arc::clone(agent)))
    }

    /// Whether `agent_id` could be served at all: configured, or a
    /// Connect identity with a live session on the hub. A query
    /// only — unlike [`Self::agent_for`] it builds nothing.
    fn serves(&self, agent_id: &str) -> bool {
        self.agents.contains_key(agent_id)
            || self
                .hub
                .as_ref()
                .is_some_and(|hub| hub.is_connected(agent_id))
    }
}

/// One agent's browser, configured or built for a Connect identity
/// on first use. Derefs to [`AgentBrowser`] either way.
enum AgentRef<'a> {
    Configured(&'a AgentBrowser),
    Dynamic(Arc<AgentBrowser>),
}

impl std::ops::Deref for AgentRef<'_> {
    type Target = AgentBrowser;

    fn deref(&self) -> &AgentBrowser {
        match self {
            Self::Configured(agent) => agent,
            Self::Dynamic(agent) => agent,
        }
    }
}

impl AgentBrowser {
    /// The live engine and context for a fill admitted in `generation`,
    /// connecting first if there is none, the last connection ended, or
    /// the cached one belongs to an earlier (locked) generation.
    ///
    /// The connect runs in a spawned task that holds the lock and stores
    /// its result itself, so dropping this future (the fill deadline)
    /// neither cancels a `createBrowserContext` already on the wire nor
    /// loses its reply: the context is adopted by the next fill — unless
    /// the broker locked meanwhile, in which case the task disposes it
    /// and closes the connection (issue #66).
    async fn engine(
        &self,
        agent_id: &str,
        budget: Duration,
        teardown_budget: Duration,
        generation: u64,
        current: &Arc<AtomicU64>,
    ) -> Result<Cached, FillOutcome> {
        let mut live = Arc::clone(&self.live).lock_owned().await;
        if current.load(Ordering::Acquire) != generation {
            return Err(FillOutcome::Error(LOCKED_DURING_FILL.into()));
        }
        if let Some(c) = &*live
            && c.generation == generation
            && !c.engine.is_closed()
        {
            return Ok(c.clone());
        }
        let stale = live.take();
        set_live(&mut live, &self.published, None);
        if let Some(stale) = stale
            && !stale.engine.is_closed()
        {
            // Normally the lock's own teardown got here first; this only
            // covers a lock that ran without a runtime to spawn it on.
            let agent = agent_id.to_owned();
            tokio::spawn(async move { teardown(stale, &agent, teardown_budget).await });
        }
        let endpoint = self.endpoint.clone();
        let dial = match endpoint.tunnel {
            Tunnel::AgentConnector => {
                let Some(hub) = self.hub.clone() else {
                    return Err(FillOutcome::Error(
                        "agent connector is not configured".into(),
                    ));
                };
                CdpDial::Connector {
                    hub,
                    agent_id: agent_id.to_owned(),
                }
            }
            _ => CdpDial::Tcp,
        };
        let agent_id = agent_id.to_owned();
        let current = Arc::clone(current);
        let published = Arc::clone(&self.published);
        let connect = tokio::spawn(async move {
            let opened = open_agent_browser(&endpoint, &agent_id, budget, generation, dial).await?;
            // Checked while holding the agent's lock: a lock that bumps
            // the generation after this point queues its teardown behind
            // us and finds the entry we store.
            if current.load(Ordering::Acquire) != generation {
                teardown(opened, &agent_id, teardown_budget).await;
                return Err(LOCKED_DURING_FILL.to_owned());
            }
            set_live(&mut live, &published, Some(opened.clone()));
            Ok::<_, String>(opened)
        });
        match connect.await {
            Ok(Ok(opened)) => Ok(opened),
            Ok(Err(e)) => Err(FillOutcome::Error(e)),
            Err(e) => Err(FillOutcome::Error(format!("cdp connect task: {e}"))),
        }
    }
}

/// Take `agent_id`'s cached session if it was opened before the lock that
/// moved the generation to `lock_generation`, and tear it down (issue
/// #66). Waits for an in-flight connect for this agent to finish first
/// (that connect sees the new generation and tears down its own). A
/// session opened after the lock (an unlock and a fill can overtake this
/// task) is left alone.
async fn close_cached(
    live: Arc<tokio::sync::Mutex<Live>>,
    published: Arc<std::sync::Mutex<Live>>,
    agent_id: String,
    lock_generation: u64,
    budget: Duration,
) {
    let taken = {
        let mut live = live.lock().await;
        match &*live {
            Some(c) if c.generation < lock_generation => {
                let taken = live.take();
                set_live(&mut live, &published, None);
                taken
            }
            _ => None,
        }
    };
    if let Some(c) = taken {
        teardown(c, &agent_id, budget).await;
    }
}

/// Dispose `c`'s browser context (best effort, within `budget`) and close
/// its connection. Failures are reported as `kharond: warning:` lines,
/// never returned: a lock must not depend on the browser (issue #66).
async fn teardown(c: Cached, agent_id: &str, budget: Duration) {
    if !c.engine.is_closed() {
        match tokio::time::timeout(budget, c.browser.close_agent_context(&c.ctx)).await {
            Ok(Ok(())) => {}
            // The error's code, not its text: the text is the browser's
            // (REQ-GOAL-001: nothing page-controlled reaches broker logs).
            Ok(Err(e)) => eprintln!(
                "kharond: warning: lock: disposing agent {agent_id}'s browser context failed \
                 ({}); closing the connection",
                e.code()
            ),
            Err(_) => eprintln!(
                "kharond: warning: lock: disposing agent {agent_id}'s browser context timed out \
                 after {} ms; closing the connection",
                budget.as_millis()
            ),
        }
    }
    c.browser.client().close().await;
}

/// Connect to `endpoint` and create `agent_id`'s browser context within
/// `budget`. On any failure after the socket opened the connection is
/// closed, so a context whose reply was lost or late is disposed by the
/// browser rather than left behind.
async fn open_agent_browser(
    endpoint: &CdpEndpoint,
    agent_id: &str,
    budget: Duration,
    generation: u64,
    dial: CdpDial,
) -> Result<Cached, String> {
    let until = tokio::time::Instant::now() + budget;
    let client = match tokio::time::timeout_at(until, CdpClient::connect_via(endpoint, &dial)).await
    {
        Ok(Ok(client)) => client,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("cdp connect timed out".into()),
    };
    // A new `Browser` per connection. The default-context id (#342)
    // lives on it, so the next ownership check resolves it for this
    // socket and a reconnect cannot reuse the previous browser's id.
    let browser = Browser::new(client.clone());
    let error = match tokio::time::timeout_at(until, browser.create_agent_context(agent_id)).await {
        Ok(Ok(ctx)) => {
            return Ok(Cached {
                engine: FillEngine::new(browser.clone()),
                browser,
                ctx,
                generation,
            });
        }
        Ok(Err(e)) => e.to_string(),
        Err(_) => "cdp createBrowserContext timed out".to_owned(),
    };
    client.close().await;
    Err(error)
}

impl FillBackend for ConnectingCdpBackend {
    fn has_agent(&self, agent_id: &str) -> bool {
        self.serves(agent_id)
    }

    fn fill<'a>(
        &'a self,
        agent_id: &'a str,
        plan: &'a FillPlan,
        allow_default: bool,
    ) -> FillFuture<'a> {
        self.fill_in_generation(agent_id, plan, allow_default, self.generation())
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn fill_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        plan: &'a FillPlan,
        allow_default: bool,
        generation: u64,
    ) -> FillFuture<'a> {
        Box::pin(async move {
            let Some(agent) = self.agent_for(agent_id) else {
                return FillOutcome::TargetNotOwned;
            };
            let c = match agent
                .engine(
                    agent_id,
                    self.connect_timeout,
                    self.teardown_timeout,
                    generation,
                    &self.generation,
                )
                .await
            {
                Ok(c) => c,
                Err(outcome) => return outcome,
            };
            // Last check before the first page-level CDP command: a lock
            // after this point disposes the context under the fill, whose
            // next command then fails (`cdp_error`).
            if self.generation() != generation {
                return FillOutcome::Error(LOCKED_DURING_FILL.into());
            }
            c.engine.fill(plan, &c.ctx, allow_default).await
        })
    }

    /// Connect if needed, then the cached context's id (#65). Same
    /// connect step as a fill: lazy, generation-checked, adopted on
    /// expiry (#68). Sends no CDP command beyond the connect's own
    /// `createBrowserContext`.
    fn context_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        generation: u64,
    ) -> ContextFuture<'a> {
        Box::pin(async move {
            let Some(agent) = self.agent_for(agent_id) else {
                return Err(FillOutcome::Error(NO_CONTEXTS.into()));
            };
            let c = agent
                .engine(
                    agent_id,
                    self.connect_timeout,
                    self.teardown_timeout,
                    generation,
                    &self.generation,
                )
                .await?;
            if self.generation() != generation {
                return Err(FillOutcome::Error(LOCKED_DURING_FILL.into()));
            }
            Ok(c.ctx.browser_context_id().to_owned())
        })
    }

    /// Observe a target's live origin (#20): the same lazy connect as
    /// a fill or context call, in the current unlock generation, then
    /// one `Target.getTargetInfo` behind the ownership check. A lock
    /// that lands first (or during) makes the observation `None`.
    fn observe_origin<'a>(
        &'a self,
        agent_id: &'a str,
        target_id: &'a str,
        allow_default: bool,
    ) -> ObserveFuture<'a> {
        Box::pin(async move {
            let agent = self.agent_for(agent_id)?;
            let generation = self.generation();
            let c = agent
                .engine(
                    agent_id,
                    self.connect_timeout,
                    self.teardown_timeout,
                    generation,
                    &self.generation,
                )
                .await
                .ok()?;
            if self.generation() != generation {
                return None;
            }
            c.engine
                .observe_origin(target_id, &c.ctx, allow_default)
                .await
                .ok()
        })
    }

    /// Same lazy connect as a fill, then one new tab (REQ-API-012).
    fn open_in_generation<'a>(
        &'a self,
        agent_id: &'a str,
        url: &'a str,
        allow_default: bool,
        generation: u64,
    ) -> OpenFuture<'a> {
        Box::pin(async move {
            let Some(agent) = self.agent_for(agent_id) else {
                return Err(OpenError::TargetNotOwned);
            };
            let c = match agent
                .engine(
                    agent_id,
                    self.connect_timeout,
                    self.teardown_timeout,
                    generation,
                    &self.generation,
                )
                .await
            {
                Ok(c) => c,
                Err(_) => return Err(OpenError::Cdp),
            };
            if self.generation() != generation {
                return Err(OpenError::Cdp);
            }
            match c.engine.open_login(url, &c.ctx, allow_default).await {
                Ok((target_id, origin)) => Ok(OpenedTab { target_id, origin }),
                Err(crate::cdp::OwnershipError::TargetNotOwned)
                | Err(crate::cdp::OwnershipError::DefaultContextRefused) => {
                    Err(OpenError::TargetNotOwned)
                }
                Err(_) => Err(OpenError::Cdp),
            }
        })
    }

    /// The published copy only: never waits on a connect in flight. A
    /// context from a locked generation or on a connection that ended
    /// is reported as none, even before its teardown has run.
    fn cached_context_id(&self, agent_id: &str) -> Option<String> {
        let agent = self.agent_for(agent_id)?;
        let published = agent.published.lock().unwrap_or_else(|p| p.into_inner());
        match &*published {
            Some(c) if c.generation == self.generation() && !c.engine.is_closed() => {
                Some(c.ctx.browser_context_id().to_owned())
            }
            _ => None,
        }
    }

    /// Advance the generation (so nothing opened before this lock is
    /// reused or cached) and tear every cached session down in the
    /// background. Without a tokio runtime (sync callers) only the
    /// generation moves; stale entries are then torn down by the next
    /// fill that meets them.
    fn on_lock(&self) {
        let lock_generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        for (agent_id, agent) in &self.agents {
            rt.spawn(close_cached(
                Arc::clone(&agent.live),
                Arc::clone(&agent.published),
                agent_id.clone(),
                lock_generation,
                self.teardown_timeout,
            ));
        }
        // Connect identities too: the lock closes their CDP
        // connections and contexts like any agent's (SPEC §8). The
        // connector session itself is the hub's and stays up
        // (REQ-OAU-007, A9) — the next fill reconnects over it.
        let dynamic: Vec<(String, Arc<AgentBrowser>)> = self
            .dynamic
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(id, agent)| (id.clone(), Arc::clone(agent)))
            .collect();
        for (agent_id, agent) in dynamic {
            rt.spawn(close_cached(
                Arc::clone(&agent.live),
                Arc::clone(&agent.published),
                agent_id,
                lock_generation,
                self.teardown_timeout,
            ));
        }
    }
}

// ---------------------------------------------------------------- policy

/// The `[policy]` settings a fill uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillPolicy {
    /// REQ-API-009 end-to-end bound (resolve + fill). Default 10 s.
    pub deadline: Duration,
    /// REQ-ARCH-005 single-agent escape hatch.
    pub allow_default_context: bool,
    /// REQ-ORG-001 cross-origin iframe allow-list.
    pub cross_origin_iframe_hosts: Vec<String>,
    /// #355: deploy default for the post-submit scrub. A fill's own
    /// flag overrides it. Default false.
    pub post_submit_scrub: bool,
    /// #355: the one delay before the re-read. Default 500ms.
    pub post_submit_scrub_delay: Duration,
}

impl Default for FillPolicy {
    fn default() -> Self {
        Self {
            deadline: DEFAULT_FILL_DEADLINE,
            allow_default_context: false,
            cross_origin_iframe_hosts: Vec::new(),
            post_submit_scrub: false,
            post_submit_scrub_delay: DEFAULT_POST_SUBMIT_SCRUB_DELAY,
        }
    }
}

impl From<&PolicyConfig> for FillPolicy {
    fn from(p: &PolicyConfig) -> Self {
        Self {
            deadline: p.fill_deadline,
            allow_default_context: p.allow_default_context,
            cross_origin_iframe_hosts: p.allow_cross_origin_iframe_hosts.clone(),
            post_submit_scrub: p.post_submit_scrub,
            post_submit_scrub_delay: p.post_submit_scrub_delay,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "5d38619a-0591-4d2d-ab79-3d34e7a88f66";

    fn body(v: serde_json::Value) -> Vec<u8> {
        v.to_string().into_bytes()
    }

    fn fill(v: serde_json::Value) -> Result<FillRequest, ApiError> {
        parse_fill(FillOperation::Fill, &body(v))
    }

    fn detail(r: Result<FillRequest, ApiError>) -> Detail {
        r.unwrap_err().detail
    }

    fn base() -> serde_json::Value {
        serde_json::json!({
            "item_id": ID,
            "target": { "cdp_target_id": "t1", "expected_origin": "https://login.example.com" },
            "fields": [{ "kind": "username" }, { "kind": "password", "selector": "#pw" }],
        })
    }

    #[test]
    fn parses_a_full_request() {
        let r = fill(base()).unwrap();
        assert_eq!(r.item_id, ID);
        assert_eq!(r.target_id, "t1");
        assert_eq!(
            r.fields,
            vec![
                (FieldKind::Username, None),
                (FieldKind::Password, Some("#pw".to_string()))
            ]
        );
        assert!(!r.submit);
        assert_eq!(r.post_submit_scrub, None);
        assert_eq!(r.grant_id, None);
        let mut v = base();
        v["submit"] = true.into();
        v["item_id"] = ID.to_ascii_uppercase().into();
        let r = fill(v).unwrap();
        assert!(r.submit);
        assert_eq!(r.item_id, ID, "canonicalized");
        // #355: omitted follows the deploy; true and false are overrides;
        // null is the same as omitted. fill_totp carries the same flag.
        let mut v = base();
        v["post_submit_scrub"] = true.into();
        assert_eq!(fill(v).unwrap().post_submit_scrub, Some(true));
        let mut v = base();
        v["post_submit_scrub"] = false.into();
        assert_eq!(fill(v).unwrap().post_submit_scrub, Some(false));
        let mut v = base();
        v["post_submit_scrub"] = serde_json::Value::Null;
        assert_eq!(fill(v).unwrap().post_submit_scrub, None);
        let mut v = base();
        v.as_object_mut().unwrap().remove("fields");
        v["post_submit_scrub"] = true.into();
        assert_eq!(
            parse_fill(FillOperation::FillTotp, &body(v))
                .unwrap()
                .post_submit_scrub,
            Some(true)
        );
    }

    #[test]
    fn refuses_malformed_requests_with_fixed_details() {
        assert_eq!(
            detail(parse_fill(FillOperation::Fill, b"{not json")),
            Detail::InvalidJsonBody
        );
        let mut v = base();
        v["extra"] = 1.into();
        assert_eq!(detail(fill(v)), Detail::InvalidFillRequest);
        let mut v = base();
        v["target"]["frame_id"] = "f1".into();
        assert_eq!(detail(fill(v)), Detail::FrameIdUnsupported);
        let mut v = base();
        v["target"]["frame_id"] = serde_json::Value::Null;
        assert!(fill(v).is_ok(), "null frame_id is omitted");
        let mut v = base();
        v["item_id"] = "not-a-uuid".into();
        assert_eq!(detail(fill(v)), Detail::InvalidItemId);
        let mut v = base();
        v["fields"] = serde_json::json!([]);
        assert_eq!(detail(fill(v)), Detail::NoFillFields);
        let mut v = base();
        v["fields"] = serde_json::json!([{ "kind": "password" }, { "kind": "password" }]);
        assert_eq!(detail(fill(v)), Detail::DuplicateFillField);
        let mut v = base();
        v["fields"] = serde_json::json!([{ "kind": "secret" }]);
        assert_eq!(detail(fill(v)), Detail::InvalidFillRequest);
        let mut v = base();
        v["target"]["expected_origin"] = "javascript:alert(1)".into();
        assert_eq!(detail(fill(v)), Detail::InvalidOrigin);
        let mut v = base();
        v["target"]["cdp_target_id"] = "x".repeat(MAX_TARGET_ID_LEN + 1).into();
        assert_eq!(detail(fill(v)), Detail::FieldTooLong);
        let mut v = base();
        v["grant_id"] = "g".repeat(MAX_GRANT_ID_LEN + 1).into();
        assert_eq!(detail(fill(v)), Detail::FieldTooLong);
    }

    #[test]
    fn fill_totp_defaults_to_one_totp_field() {
        let mut v = base();
        v.as_object_mut().unwrap().remove("fields");
        let r = parse_fill(FillOperation::FillTotp, &body(v)).unwrap();
        assert_eq!(r.fields, vec![(FieldKind::Totp, None)]);
        assert_eq!(r.operation, FillOperation::FillTotp);
        let mut v = base();
        v["fields"] = serde_json::json!([{ "kind": "totp", "selector": "#otp" }]);
        let r = parse_fill(FillOperation::FillTotp, &body(v)).unwrap();
        assert_eq!(r.fields, vec![(FieldKind::Totp, Some("#otp".to_string()))]);
        // A password is not a TOTP field.
        let v = base();
        assert_eq!(
            detail(parse_fill(FillOperation::FillTotp, &body(v))),
            Detail::InvalidFillRequest
        );
    }

    #[test]
    fn statuses_are_spec_values() {
        assert_eq!(FillStatus::UnknownItem.result().status, "not_found");
        assert_eq!(
            FillStatus::Unavailable.result().detail,
            Some("fill_unavailable")
        );
        let sync_failed = FillStatus::SyncFailed.result();
        assert_eq!(
            (sync_failed.status, sync_failed.detail),
            ("error", Some("sync_failed"))
        );
        let filled = FillStatus::Engine(FillOutcome::Filled {
            kinds: vec![FieldKind::Password],
        })
        .result();
        assert_eq!(
            serde_json::to_value(filled).unwrap(),
            serde_json::json!({ "status": "filled", "fields_filled": ["password"] })
        );
    }
}
