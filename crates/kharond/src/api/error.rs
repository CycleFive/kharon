//! API errors (REQ-API-006).
//!
//! Every error a transport can return is an [`ApiError`]: an
//! [`ErrorCode`] and a [`Detail`], both closed enums whose wire
//! strings are `&'static str` literals. Nothing here takes a value at
//! construction time — no field, no request data, no `Secret` can
//! reach an error body, because there is no constructor that accepts
//! one. The REQ-API-006 source lint (`tests/req_api_006_errors.rs`)
//! keeps it that way: this file may not contain `format!`, `Secret`,
//! or a `String`-carrying variant.

use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

/// Machine-readable error class (`error` in the body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// Missing or invalid agent token (HTTP 401).
    Unauthorized,
    /// The request came from a browser context (an `Origin` header on
    /// the MCP endpoint; HTTP 403).
    Forbidden,
    /// The broker is locked (HTTP 423). The `locked` of SPEC §4.
    Locked,
    /// The request is malformed (HTTP 400).
    BadRequest,
    /// No such route (HTTP 404).
    NotFound,
    /// Route exists, method does not (HTTP 405).
    MethodNotAllowed,
    /// The request body exceeds a size or nesting limit (HTTP 413;
    /// #200).
    PayloadTooLarge,
    /// The audit write failed; the request was refused (REQ-AUD-003,
    /// HTTP 500).
    AuditFailed,
    /// Per-agent rate limit or suspension (REQ-RL-*; HTTP 429).
    RateLimited,
    /// The OAuth token's scopes do not cover the called tool
    /// (REQ-OAU-001/-006; HTTP 403). The OAuth error name, not the
    /// generic `forbidden`: a dashboard client must be able to tell
    /// "reconnect with more scope" from "never allowed".
    InsufficientScope,
}

impl ErrorCode {
    /// Wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::Locked => "locked",
            Self::BadRequest => "bad_request",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::PayloadTooLarge => "payload_too_large",
            Self::AuditFailed => "audit_failed",
            Self::RateLimited => "rate_limited",
            Self::InsufficientScope => "insufficient_scope",
        }
    }

    /// HTTP status (the HTTP transport's mapping).
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::Locked => 423,
            Self::BadRequest => 400,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::PayloadTooLarge => 413,
            Self::AuditFailed => 500,
            Self::RateLimited => 429,
            Self::InsufficientScope => 403,
        }
    }

    /// Every code (for the REQ-API-006 tests and the OpenAPI enum).
    pub const ALL: [Self; 10] = [
        Self::Unauthorized,
        Self::Forbidden,
        Self::Locked,
        Self::BadRequest,
        Self::NotFound,
        Self::MethodNotAllowed,
        Self::PayloadTooLarge,
        Self::AuditFailed,
        Self::RateLimited,
        Self::InsufficientScope,
    ];
}

/// Human-readable detail (`detail` in the body). Fixed text only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// No `Authorization: Bearer` header.
    MissingToken,
    /// The token did not verify (wrong, unknown agent, malformed — not
    /// distinguished).
    InvalidToken,
    /// The tool is not in the agent's allow-list (#200).
    ToolNotAllowed,
    /// Locked; the owner must unlock.
    Locked,
    /// A query parameter the route does not take.
    UnknownParameter,
    /// A query parameter given twice.
    DuplicateParameter,
    /// `origin` is not an absolute `http(s)` URL.
    InvalidOrigin,
    /// `origin` or `q` exceeds its length cap.
    ParameterTooLong,
    /// The query string is not valid UTF-8 form encoding.
    InvalidQueryEncoding,
    /// `q` is empty (use list).
    EmptyQuery,
    /// No such route.
    NoSuchRoute,
    /// Method not allowed on this route.
    MethodNotAllowed,
    /// The audit entry could not be written.
    AuditWriteFailed,
    /// A required parameter is absent (`q` on `kharon_search`).
    MissingParameter,
    /// A tool argument is neither a string nor `null` (MCP).
    InvalidParameterType,
    /// Tool `arguments` is not a JSON object (MCP).
    InvalidArguments,
    /// The MCP endpoint refuses requests carrying `Origin`.
    BrowserOriginRefused,
    /// The request body (MCP, `fill`) is not `application/json`.
    UnsupportedContentType,
    /// The request body (MCP, `fill`) exceeds its cap.
    BodyTooLarge,
    /// The request JSON is nested deeper than the cap (#200).
    JsonTooDeep,
    /// The request body is not valid JSON (`fill`, `fill_totp`).
    InvalidJsonBody,
    /// The fill request does not match `FillRequest` / `FillTotpRequest`
    /// (unknown, missing, duplicate or mistyped field).
    InvalidFillRequest,
    /// `item_id` is not a UUID.
    InvalidItemId,
    /// A fill request string exceeds its length cap.
    FieldTooLong,
    /// `fields` is empty.
    NoFillFields,
    /// `fields` names the same kind twice.
    DuplicateFillField,
    /// `target.frame_id` is set; address a frame by its own CDP target id.
    FrameIdUnsupported,
    /// The grant request does not match `GrantRequest` (unknown,
    /// missing, duplicate or mistyped field; issue #20).
    InvalidGrantRequest,
    /// Rate limited or agent suspended (REQ-RL-*).
    RateLimited,
    /// The OAuth token lacks the scope bundle the called tool is in
    /// (REQ-OAU-006; #232). The tool's bundle is fixed, so the fixed
    /// text loses nothing.
    InsufficientScope,
    /// A Connect identity (`c-…`) has no browser attached yet, so
    /// context/fill cannot run (REQ-OAU-007 phase 1; #232). The
    /// typed error's name is `no_browser`; this is its plain message.
    NoBrowser,
    /// The item has no saved URI that is a full `https` URL the
    /// origin matcher would allow (REQ-API-012). The typed error's
    /// name is `no_login_url`.
    NoLoginUrl,
    /// The tab is not in the calling agent's browser context
    /// (REQ-ARCH-005). The typed error's name is `target_not_owned`.
    TargetNotOwned,
    /// `item_id` is not an in-scope vault item.
    UnknownItem,
    /// `kharon_open` did not finish inside the fill deadline.
    Deadline,
    /// A browser command failed. The text is fixed: a CDP message can
    /// echo the URL the broker just sent (REQ-API-012).
    BrowserFailed,
    /// `kharon_open` arguments do not match the schema.
    InvalidOpenRequest,
    /// A fill's `request_id` (or status's `fill_request_id`) is not
    /// 1-64 of `[A-Za-z0-9_-]` (#430, REQ-API-014).
    InvalidRequestId,
}

impl Detail {
    /// Wire string. Literals only (REQ-API-006).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingToken => "missing bearer token",
            Self::InvalidToken => "invalid agent token",
            Self::ToolNotAllowed => "tool not in the agent's allow-list",
            Self::Locked => "broker is locked; owner unlock required",
            Self::UnknownParameter => "unknown query parameter",
            Self::DuplicateParameter => "duplicate query parameter",
            Self::InvalidOrigin => "origin must be an absolute http or https URL",
            Self::ParameterTooLong => "query parameter too long",
            Self::InvalidQueryEncoding => "query string is not valid form encoding",
            Self::EmptyQuery => "search query is empty",
            Self::NoSuchRoute => "no such route",
            Self::MethodNotAllowed => "method not allowed",
            Self::AuditWriteFailed => "audit write failed; request refused",
            Self::MissingParameter => "required parameter missing",
            Self::InvalidParameterType => "parameter value must be a string",
            Self::InvalidArguments => "tool arguments must be a JSON object",
            Self::BrowserOriginRefused => "browser origins are not accepted",
            Self::UnsupportedContentType => "content type must be application/json",
            Self::BodyTooLarge => "request body too large",
            Self::JsonTooDeep => "request JSON nested too deeply",
            Self::InvalidJsonBody => "request body is not valid JSON",
            Self::InvalidFillRequest => "fill request does not match the schema",
            Self::InvalidItemId => "item_id must be a UUID",
            Self::FieldTooLong => "request field too long",
            Self::NoFillFields => "fields must name at least one field",
            Self::DuplicateFillField => "fields names a kind twice",
            Self::FrameIdUnsupported => "frame_id is not supported; use the frame's cdp_target_id",
            Self::InvalidGrantRequest => "grant request does not match the schema",
            Self::RateLimited => "rate limited; retry later or ask the owner to unsuspend",
            Self::InsufficientScope => "token does not have the scope this tool needs",
            Self::NoBrowser => "this connection has no browser attached yet",
            Self::NoLoginUrl => "this item has no verifiable https login URL",
            Self::TargetNotOwned => "target is not in this agent's browser context",
            Self::UnknownItem => "no such item",
            Self::Deadline => "the deadline expired",
            Self::BrowserFailed => "the browser command failed",
            Self::InvalidOpenRequest => "open request does not match the schema",
            Self::InvalidRequestId => "request_id must be 1-64 of A-Z a-z 0-9 _ -",
        }
    }

    /// Every detail (for the REQ-API-006 tests).
    pub const ALL: [Self; 38] = [
        Self::MissingToken,
        Self::InvalidToken,
        Self::ToolNotAllowed,
        Self::Locked,
        Self::UnknownParameter,
        Self::DuplicateParameter,
        Self::InvalidOrigin,
        Self::ParameterTooLong,
        Self::InvalidQueryEncoding,
        Self::EmptyQuery,
        Self::NoSuchRoute,
        Self::MethodNotAllowed,
        Self::AuditWriteFailed,
        Self::MissingParameter,
        Self::InvalidParameterType,
        Self::InvalidArguments,
        Self::BrowserOriginRefused,
        Self::UnsupportedContentType,
        Self::BodyTooLarge,
        Self::JsonTooDeep,
        Self::InvalidJsonBody,
        Self::InvalidFillRequest,
        Self::InvalidItemId,
        Self::FieldTooLong,
        Self::NoFillFields,
        Self::DuplicateFillField,
        Self::FrameIdUnsupported,
        Self::InvalidGrantRequest,
        Self::RateLimited,
        Self::InsufficientScope,
        Self::NoBrowser,
        Self::NoLoginUrl,
        Self::TargetNotOwned,
        Self::UnknownItem,
        Self::Deadline,
        Self::BrowserFailed,
        Self::InvalidOpenRequest,
        Self::InvalidRequestId,
    ];
}

/// An API error: code plus fixed detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{}: {}", self.code.as_str(), self.detail.as_str())]
pub struct ApiError {
    /// Error class.
    pub code: ErrorCode,
    /// Fixed detail text.
    pub detail: Detail,
}

impl ApiError {
    /// Pair a code with a detail.
    pub const fn new(code: ErrorCode, detail: Detail) -> Self {
        Self { code, detail }
    }

    /// 401, no/garbled `Authorization` header.
    pub const MISSING_TOKEN: Self = Self::new(ErrorCode::Unauthorized, Detail::MissingToken);
    /// 401, token did not verify.
    pub const INVALID_TOKEN: Self = Self::new(ErrorCode::Unauthorized, Detail::InvalidToken);
    /// 403, the tool is outside the agent's allow-list (#200).
    pub const TOOL_NOT_ALLOWED: Self = Self::new(ErrorCode::Forbidden, Detail::ToolNotAllowed);
    /// 403 `insufficient_scope`, the tool is outside the OAuth
    /// token's granted scope bundles (REQ-OAU-006; #232).
    pub const INSUFFICIENT_SCOPE: Self =
        Self::new(ErrorCode::InsufficientScope, Detail::InsufficientScope);
    /// 403, a Connect identity has no browser attached yet
    /// (REQ-OAU-007 phase 1; #232). The detail variant is the typed
    /// error `no_browser`. MCP tool results report that name
    /// ([`Self::tool_error`]); [`Self::body`] keeps the `forbidden`
    /// class, which this error shares with other 403s.
    pub const NO_BROWSER: Self = Self::new(ErrorCode::Forbidden, Detail::NoBrowser);
    /// 403, the item has no verifiable https login URL (REQ-API-012).
    /// MCP tool results report `no_login_url`.
    pub const NO_LOGIN_URL: Self = Self::new(ErrorCode::Forbidden, Detail::NoLoginUrl);
    /// 403, the tab is not in this agent's browser context.
    /// MCP tool results report `target_not_owned`.
    pub const TARGET_NOT_OWNED: Self = Self::new(ErrorCode::Forbidden, Detail::TargetNotOwned);
    /// 404, `item_id` is not an in-scope item.
    pub const UNKNOWN_ITEM: Self = Self::new(ErrorCode::NotFound, Detail::UnknownItem);
    /// 400, `kharon_open` passed the fill deadline. MCP reports `timeout`.
    pub const DEADLINE: Self = Self::new(ErrorCode::BadRequest, Detail::Deadline);
    /// 400, a browser command failed. The detail does not carry the
    /// browser's message (REQ-API-012). MCP reports `cdp_error`.
    pub const BROWSER_FAILED: Self = Self::new(ErrorCode::BadRequest, Detail::BrowserFailed);
    /// 423.
    pub const LOCKED: Self = Self::new(ErrorCode::Locked, Detail::Locked);
    /// 500, REQ-AUD-003 fail-closed.
    pub const RATE_LIMITED: Self = Self::new(ErrorCode::RateLimited, Detail::RateLimited);

    /// Audit write failed.
    pub const AUDIT_FAILED: Self = Self::new(ErrorCode::AuditFailed, Detail::AuditWriteFailed);
    /// 413, request body over its byte cap (#200: excess is 413, not 400).
    pub const BODY_TOO_LARGE: Self = Self::new(ErrorCode::PayloadTooLarge, Detail::BodyTooLarge);
    /// 413, request JSON nested past the depth cap (#200).
    pub const JSON_TOO_DEEP: Self = Self::new(ErrorCode::PayloadTooLarge, Detail::JsonTooDeep);

    /// 400 with `detail`.
    pub const fn bad_request(detail: Detail) -> Self {
        Self::new(ErrorCode::BadRequest, detail)
    }

    /// The JSON body: `{"error": code, "detail": detail}`.
    pub fn body(&self) -> Value {
        serde_json::to_value(ErrorBody {
            error: self.code.as_str(),
            detail: self.detail.as_str(),
        })
        .expect("invariant: error bodies serialize")
    }

    /// The `error` name an MCP tool result reports (#323).
    ///
    /// [`ErrorCode::as_str`] is the class, and it is what [`Self::body`]
    /// sends. `NoBrowser` shares [`ErrorCode::Forbidden`] with other
    /// 403s, so that class name folds the typed refusal into
    /// `forbidden`. A dashboard matches `no_browser` (REQ-OAU-007).
    /// Every other error keeps its class name.
    pub const fn tool_error(self) -> &'static str {
        match (self.code, self.detail) {
            (ErrorCode::Forbidden, Detail::NoBrowser) => "no_browser",
            (ErrorCode::Forbidden, Detail::NoLoginUrl) => "no_login_url",
            (ErrorCode::Forbidden, Detail::TargetNotOwned) => "target_not_owned",
            (ErrorCode::BadRequest, Detail::Deadline) => "timeout",
            (ErrorCode::BadRequest, Detail::BrowserFailed) => "cdp_error",
            _ => self.code.as_str(),
        }
    }

    /// The MCP tool-result body: [`Self::body`] with [`Self::tool_error`]
    /// as `error`. The detail text is unchanged.
    pub fn tool_body(&self) -> Value {
        serde_json::to_value(ErrorBody {
            error: self.tool_error(),
            detail: self.detail.as_str(),
        })
        .expect("invariant: error bodies serialize")
    }
}

/// The error body every transport sends: two fixed literals. Its schema
/// is part of the REQ-GOAL-001 response surface ([`super::surface`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ErrorBody {
    /// [`ErrorCode`] wire string.
    pub error: &'static str,
    /// [`Detail`] wire string.
    pub detail: &'static str,
}
