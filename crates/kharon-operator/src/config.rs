//! Operator config. The admin token is not a key here. A key whose
//! name contains `admin_token` is `admin_token_in_config`, and the
//! value is not part of the error.

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

use crate::OpError;

/// What one operator run needs, aside from the token file.
#[derive(Debug, Clone)]
pub struct OperatorConfig {
    /// Vault base URL, no `/admin` suffix required.
    pub server: String,
    /// Domain of `k-…@<domain>`.
    pub tenant_domain: String,
    /// Ledger path. The file holds no secrets.
    pub ledger_path: PathBuf,
    /// How old an unregistered invite must be before expiry may delete it.
    pub invite_bound: Duration,
    /// Reconcile calls an invite stale one of these past the bound.
    pub timer_period: Duration,
    /// Backup retention R, as written. The tool does not take backups.
    pub backup_retention: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: String,
    tenant_domain: String,
    ledger: PathBuf,
    #[serde(default = "default_bound")]
    invite_bound: String,
    #[serde(default = "default_period")]
    timer_period: String,
    #[serde(default = "default_retention")]
    backup_retention: String,
}

fn default_bound() -> String {
    "24h".to_owned()
}
fn default_period() -> String {
    "1h".to_owned()
}
fn default_retention() -> String {
    "90d".to_owned()
}

impl OperatorConfig {
    /// Parse operator config text. Defaults: invite bound 24h, timer
    /// period 1h, backup retention 90d. All three are keys in the file.
    pub fn parse(text: &str) -> Result<Self, OpError> {
        if config_names_admin_token(text)? {
            return Err(OpError::AdminTokenInConfig);
        }
        let raw: RawConfig = toml::from_str(text).map_err(|_| OpError::Config)?;
        let server = normalize_server(&raw.server)?;
        Ok(Self {
            server,
            tenant_domain: crate::address::normalize_domain(&raw.tenant_domain)?,
            ledger_path: raw.ledger,
            invite_bound: parse_duration(&raw.invite_bound).ok_or(OpError::Config)?,
            timer_period: parse_duration(&raw.timer_period).ok_or(OpError::Config)?,
            backup_retention: raw.backup_retention,
        })
    }
}

fn config_names_admin_token(text: &str) -> Result<bool, OpError> {
    let value: toml::Value = toml::from_str(text).map_err(|_| OpError::Config)?;
    Ok(names_admin_token(&value))
}

fn names_admin_token(value: &toml::Value) -> bool {
    match value {
        toml::Value::Table(table) => table
            .iter()
            .any(|(k, v)| k.to_ascii_lowercase().contains("admin_token") || names_admin_token(v)),
        toml::Value::Array(items) => items.iter().any(names_admin_token),
        _ => false,
    }
}

/// `https` anywhere, or `http` only when the host is loopback
/// (`localhost`, `127.0.0.0/8`, `::1`). Cleartext to any other host
/// is refused: the admin token and the customer's auth hash must not
/// cross the network in the clear (#188).
pub(crate) fn normalize_server(server: &str) -> Result<String, OpError> {
    let server = server.trim().trim_end_matches('/').to_owned();
    let url = url::Url::parse(&server).map_err(|_| OpError::Config)?;
    match url.scheme() {
        "https" => Ok(server),
        "http" if host_is_loopback(&url) => Ok(server),
        "http" => Err(OpError::CleartextServer),
        _ => Err(OpError::Config),
    }
}

fn host_is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

pub(crate) fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.trim();
    let split = text.find(|c: char| c.is_ascii_alphabetic())?;
    let (n, unit) = text.split_at(split);
    let n: u64 = n.parse().ok()?;
    let secs = match unit {
        "s" => n,
        "m" => n.checked_mul(60)?,
        "h" => n.checked_mul(60 * 60)?,
        "d" => n.checked_mul(24 * 60 * 60)?,
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}
