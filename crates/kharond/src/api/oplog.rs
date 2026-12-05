//! Operator log lines for fill outcomes and grant decisions (#435).
//!
//! During the #422 live run a successful fill left no trace in
//! kharond's operator log (`docker compose logs`): only the audit log
//! showed it. This module is the operator-facing trace beside that
//! record — one value-free line per fill outcome and one per grant
//! decision, printed to stderr as `kharond: {event}` by the default
//! sink, in the style of [`crate::connector::ConnectorEvent`].
//!
//! The audit log stays the record (REQ-AUD-003†: exactly one outcome
//! entry per fill, exactly one entry per grant transition). The broker
//! emits a line only after the matching audit append has succeeded,
//! from the same call site, with the same identifiers the entry
//! carries (the broker fill `request_id`, the grant / grant-request
//! ids, the item id), so a line cross-references its audit entry and
//! there is exactly one line per entry — never one per retry or
//! internal sub-step (`fill_dispatch` and `fill_scrub` are not
//! outcomes and emit nothing).
//!
//! Value-freedom (REQ-AUD-004, REQ-GOAL-001): no variant can carry a
//! field value, a username, or a selector. The only strings a line is
//! built from are broker-minted ids, the item id, fixed status /
//! detail codes, a taught method's rung name, and the site — and the
//! site passes through [`site_of`], which reduces a URL or claim to
//! its serialized origin (scheme, host, port; never a path, query or
//! fragment that could carry data) or a bare host, and drops anything
//! else. Callers pass the origin the grant / fill already validated
//! or observed, never a raw page URL.

use std::fmt;
use std::sync::Arc;

use url::Url;

/// One operator-log event (#435). `Display` renders the line without
/// the `kharond: ` prefix; absent optional fields render as `-`, so
/// both line shapes keep one fixed, greppable field order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpEvent {
    /// A fill's outcome: the same status and detail code its audit
    /// outcome entry carries, plus the method rung when a taught
    /// method governed the fill (#382).
    Fill {
        /// The broker's fill request id (the audit entry's
        /// `request_id`, tying dispatch to outcome).
        request_id: Option<String>,
        /// The grant the fill spent, or the shaped grant id it
        /// presented when refused before admission.
        grant_id: Option<String>,
        /// The item filled (or refused).
        item_id: Option<String>,
        /// Serialized origin: the live origin when the fill observed
        /// one, else the validated claim's origin.
        site: Option<String>,
        /// `milliseconds` / `agent_continues` when a taught method
        /// governed the fill; `-` otherwise.
        rung: Option<String>,
        /// The `FillResult` status (`filled`, `denied`, `timeout`,
        /// `locked`, ...).
        status: String,
        /// The fixed refusal / detail code, when the outcome has one.
        detail: Option<String>,
    },
    /// A grant decision: a request created (`pending` /
    /// `origin_mismatch`), an approval (`issued`), a denial
    /// (`denied`, with its detail code), a `request_grant` refusal
    /// that created no request (`locked`, `not_found`,
    /// `target_not_owned`, `timeout`), or a reuse (`existing_grant`).
    /// A grant decision consults no method, so `rung` always renders
    /// `-`; the field is kept so both lines share one shape.
    Grant {
        /// The grant request's `gr_…` id; `-` when the decision
        /// created no request.
        request_id: Option<String>,
        /// The grant issued or reused; `-` when none was.
        grant_id: Option<String>,
        /// The item the decision is about.
        item_id: Option<String>,
        /// Serialized origin: the request's observed origin, the
        /// grant's origin, or the validated claim's origin for a
        /// refusal decided before any observation.
        site: Option<String>,
        /// The decision's status: the audit entry's `result`.
        status: String,
        /// The fixed detail code, when the decision has one
        /// (`owner_denied`, `request_timeout`, `insecure_context`,
        /// `agent_revoked`, `panic`, ...).
        detail: Option<String>,
    },
}

impl OpEvent {
    /// A fill-outcome line. See the variant for what each field is.
    #[allow(clippy::too_many_arguments)]
    pub fn fill(
        request_id: Option<String>,
        grant_id: Option<String>,
        item_id: Option<String>,
        site: Option<String>,
        rung: Option<&str>,
        status: &str,
        detail: Option<&str>,
    ) -> Self {
        Self::Fill {
            request_id,
            grant_id,
            item_id,
            site,
            rung: rung.map(str::to_owned),
            status: status.to_owned(),
            detail: detail.map(str::to_owned),
        }
    }

    /// A grant-decision line. See the variant for what each field is.
    pub fn grant(
        request_id: Option<String>,
        grant_id: Option<String>,
        item_id: Option<String>,
        site: Option<String>,
        status: &str,
        detail: Option<&str>,
    ) -> Self {
        Self::Grant {
            request_id,
            grant_id,
            item_id,
            site,
            status: status.to_owned(),
            detail: detail.map(str::to_owned),
        }
    }
}

/// Render an optional field: its value, or `-` when absent.
fn or_dash(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or("-")
}

impl fmt::Display for OpEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fill {
                request_id,
                grant_id,
                item_id,
                site,
                rung,
                status,
                detail,
            } => {
                write!(
                    f,
                    "fill: request_id={} grant_id={} item_id={} site={} rung={} status={}",
                    or_dash(request_id),
                    or_dash(grant_id),
                    or_dash(item_id),
                    or_dash(site),
                    or_dash(rung),
                    status,
                )?;
                if let Some(detail) = detail {
                    write!(f, " detail={detail}")?;
                }
                Ok(())
            }
            Self::Grant {
                request_id,
                grant_id,
                item_id,
                site,
                status,
                detail,
            } => {
                write!(
                    f,
                    "grant: request_id={} grant_id={} item_id={} site={} rung=- status={}",
                    or_dash(request_id),
                    or_dash(grant_id),
                    or_dash(item_id),
                    or_dash(site),
                    status,
                )?;
                if let Some(detail) = detail {
                    write!(f, " detail={detail}")?;
                }
                Ok(())
            }
        }
    }
}

/// Reduce a URL, a claimed / observed origin, or a grant origin to
/// the site a log line may name: the serialized origin
/// (`scheme://host[:port]`, never path, query or fragment) of an
/// absolute http(s) URL, or a bare `host[:port]` as-is (grant origins
/// may be a host or registrable domain). Anything else — an
/// unparsable string, a string carrying path / query / userinfo —
/// names no site (`None`, rendered `-`), so text that could carry
/// data never reaches the line even if a caller passes it.
pub fn site_of(raw: &str) -> Option<String> {
    if raw.contains("://") {
        // An absolute URL: only http(s) with a host names a site,
        // and only its origin survives. (`login.example.com:8443`
        // has no `://` and must not parse as a scheme named
        // `login.example.com`, so the bare-host branch is first
        // for everything without one.)
        return match Url::parse(raw) {
            Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {
                Some(u.origin().ascii_serialization())
            }
            _ => None,
        };
    }
    let bare_host = !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']'));
    bare_host.then(|| raw.to_ascii_lowercase())
}

/// Where operator events go. The default prints them to stderr.
pub type OpSink = Arc<dyn Fn(&OpEvent) + Send + Sync>;

/// The production sink: `kharond: {event}` on stderr, as the
/// connector's session lines are printed.
pub fn stderr_sink() -> OpSink {
    Arc::new(|event| eprintln!("kharond: {event}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ITEM: &str = "5d38619a-0591-4d2d-ab79-3d34e7a88f66";

    #[test]
    fn fill_line_format_filled_and_refused() {
        let filled = OpEvent::fill(
            Some("ab".repeat(16)),
            Some(format!("g_{}", "cd".repeat(16))),
            Some(ITEM.into()),
            site_of("https://login.example.com/signin"),
            Some("milliseconds"),
            "filled",
            None,
        );
        assert_eq!(
            filled.to_string(),
            format!(
                "fill: request_id={} grant_id=g_{} item_id={ITEM} \
                 site=https://login.example.com rung=milliseconds status=filled",
                "ab".repeat(16),
                "cd".repeat(16),
            )
        );
        let refused = OpEvent::fill(
            Some("ab".repeat(16)),
            None,
            Some(ITEM.into()),
            site_of("https://login.example.com"),
            None,
            "denied",
            Some("grant_denied"),
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "fill: request_id={} grant_id=- item_id={ITEM} \
                 site=https://login.example.com rung=- status=denied detail=grant_denied",
                "ab".repeat(16),
            )
        );
    }

    #[test]
    fn grant_line_format_pending_issued_denied() {
        let pending = OpEvent::grant(
            Some(format!("gr_{}", "ab".repeat(16))),
            None,
            Some(ITEM.into()),
            site_of("https://login.example.com"),
            "pending",
            None,
        );
        assert_eq!(
            pending.to_string(),
            format!(
                "grant: request_id=gr_{} grant_id=- item_id={ITEM} \
                 site=https://login.example.com rung=- status=pending",
                "ab".repeat(16),
            )
        );
        let issued = OpEvent::grant(
            Some(format!("gr_{}", "ab".repeat(16))),
            Some(format!("g_{}", "cd".repeat(16))),
            Some(ITEM.into()),
            site_of("example.com"),
            "issued",
            None,
        );
        assert!(
            issued
                .to_string()
                .ends_with("site=example.com rung=- status=issued"),
            "{issued}"
        );
        let denied = OpEvent::grant(
            Some(format!("gr_{}", "ab".repeat(16))),
            None,
            Some(ITEM.into()),
            None,
            "denied",
            Some("owner_denied"),
        );
        assert!(
            denied
                .to_string()
                .ends_with("site=- rung=- status=denied detail=owner_denied"),
            "{denied}"
        );
    }

    #[test]
    fn site_of_strips_everything_past_the_origin() {
        assert_eq!(
            site_of("https://login.example.com/signin?next=/home#top"),
            Some("https://login.example.com".into())
        );
        assert_eq!(
            site_of("https://login.example.com:8443/a/b?x=1"),
            Some("https://login.example.com:8443".into())
        );
        assert_eq!(
            site_of("http://127.0.0.1:8080/x"),
            Some("http://127.0.0.1:8080".into())
        );
        // A bare host / registrable domain (a grant origin) passes.
        assert_eq!(site_of("Example.COM"), Some("example.com".into()));
        assert_eq!(
            site_of("login.example.com:8443"),
            Some("login.example.com:8443".into())
        );
        // Userinfo is not part of an origin: it is dropped with the
        // path. An opaque origin serializes to `null`, which names
        // no host and carries no data.
        assert_eq!(
            site_of("https://user:pw@login.example.com/"),
            Some("https://login.example.com".into())
        );
        assert_eq!(site_of("null"), Some("null".into()));
        // Anything else that could carry data past the origin names
        // no site.
        for raw in [
            "not a url",
            "example.com/path?x=1",
            "ftp://example.com/x",
            "",
        ] {
            assert_eq!(site_of(raw), None, "{raw:?}");
        }
    }

    /// The format has no field a value could travel in: a line built
    /// for a fill whose secret is a distinctive sentinel contains
    /// neither the sentinel nor any 8-byte window of it, and neither
    /// does a refused fill's line. (The end-to-end version, driving
    /// real fills through the broker, is in
    /// `tests/req_aud_435_oplog.rs`.)
    #[test]
    fn lines_carry_no_sentinel_value() {
        const SENTINEL: &str = "sentinel-secret-value-9f27c1";
        for line in [
            OpEvent::fill(
                Some("ab".repeat(16)),
                Some(format!("g_{}", "cd".repeat(16))),
                Some(ITEM.into()),
                site_of("https://login.example.com/signin"),
                None,
                "filled",
                None,
            )
            .to_string(),
            OpEvent::fill(
                Some("ab".repeat(16)),
                None,
                Some(ITEM.into()),
                site_of("https://login.example.com"),
                None,
                "denied",
                Some("grant_denied"),
            )
            .to_string(),
        ] {
            assert!(!line.contains(SENTINEL), "{line}");
            for window in SENTINEL.as_bytes().windows(8) {
                let window = std::str::from_utf8(window).unwrap();
                assert!(!line.contains(window), "{window:?} in {line}");
            }
        }
    }
}
