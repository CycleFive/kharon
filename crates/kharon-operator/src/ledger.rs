//! Operator ledger: tenant id, user id, address, invited_at, status.
//! No secret field exists on [`Tenant`].

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::OpError;

/// Whether the invite is still open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantStatus {
    /// Invited, not registered.
    Invited,
    /// Registration observed (`_status` 0).
    Registered,
    /// Expiry job deleted the unregistered invite, or it was already gone.
    Expired,
    /// Tenant deletion finished.
    Deleted,
}

impl TenantStatus {
    /// Closed entries are not "open tenants" for reconcile.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Invited | Self::Registered)
    }
}

/// One ledger row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    /// Id this tool minted. Not the Vaultwarden user id.
    pub tenant_id: String,
    /// Vaultwarden user id.
    pub user_id: String,
    /// `k-…@domain`.
    pub address: String,
    /// RFC3339.
    pub invited_at: String,
    /// Lifecycle.
    pub status: TenantStatus,
    /// Set once reconcile sees the single confirmed org.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// When the row was closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<String>,
}

/// The file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ledger {
    /// Schema version.
    pub version: u32,
    /// Rows.
    pub tenants: Vec<Tenant>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self {
            version: 1,
            tenants: Vec::new(),
        }
    }
}

impl Ledger {
    /// Load, or an empty ledger if the file is not there yet.
    pub fn load(path: &Path) -> Result<Self, OpError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path).map_err(|_| OpError::Ledger)?;
        serde_json::from_str(&text).map_err(|_| OpError::Ledger)
    }

    /// Write atomically, mode 0600.
    pub fn save(&self, path: &Path) -> Result<(), OpError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|_| OpError::Ledger)?;
        }
        let tmp = path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(self).map_err(|_| OpError::Ledger)?;
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|_| OpError::Ledger)?;
            file.write_all(text.as_bytes())
                .map_err(|_| OpError::Ledger)?;
            file.sync_all().map_err(|_| OpError::Ledger)?;
        }
        fs::rename(&tmp, path).map_err(|_| OpError::Ledger)?;
        Ok(())
    }

    pub(crate) fn open_by_address(&self, address: &str) -> Option<&Tenant> {
        self.tenants
            .iter()
            .find(|t| t.status.is_open() && t.address == address)
    }

    pub(crate) fn open_by_user(&self, user_id: &str) -> Option<&Tenant> {
        self.tenants
            .iter()
            .find(|t| t.status.is_open() && t.user_id == user_id)
    }
}

pub(crate) fn stamp(now: OffsetDateTime) -> Result<String, OpError> {
    now.format(&Rfc3339).map_err(|_| OpError::Ledger)
}

pub(crate) fn parse_stamp(text: &str) -> Result<OffsetDateTime, OpError> {
    OffsetDateTime::parse(text, &Rfc3339).map_err(|_| OpError::Ledger)
}

pub(crate) fn after(
    start: OffsetDateTime,
    dur: std::time::Duration,
) -> Result<OffsetDateTime, OpError> {
    let secs = i64::try_from(dur.as_secs()).map_err(|_| OpError::Ledger)?;
    start
        .checked_add(Duration::seconds(secs))
        .ok_or(OpError::Ledger)
}
