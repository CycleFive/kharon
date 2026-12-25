//! Operator provisioning for a service-hosted Vaultwarden.
//!
//! This crate is the operator binary. kharond does not depend on it,
//! and the broker image does not build it (REQ-PRV-001). It holds the
//! admin token only long enough to trade it for a `VW_ADMIN` cookie.
//! The ledger it writes has no secrets.
//!
//! Vaultwarden behavior is from tag 1.37.5, checked against that source.
//! Assumptions that are still Lothrop's (SMTP off, customer-run steps
//! 2–6, `ORG_CREATION_USERS` empty, backup retention, no dedicated
//! instance in code) are the defaults below and in the runbook.

#![forbid(unsafe_code)]

mod address;
mod config;
mod http;
mod ledger;
mod lifecycle;
mod model;
mod preflight;

pub use address::{ADDRESS_RANDOM_BYTES, mint_address};
pub use config::OperatorConfig;
pub use http::HttpAdmin;
pub use ledger::Ledger;
pub use lifecycle::{
    DeleteOutcome, ExpiryEvent, delete_tenant, expire_invites, invite_tenant, reconcile,
};
pub use model::{
    AdminApi, AdminUser, Finding, FindingCode, STATUS_ENABLED, STATUS_INVITED, SupportConfig,
};
pub use preflight::{Refusal, login_token_shape, preflight};

#[cfg(test)]
mod tests;

/// Failures of the operator tool. Display text is a code or a status.
/// It never includes the admin token.
#[derive(Debug, thiserror::Error)]
pub enum OpError {
    /// One named preflight or token-shape refusal.
    #[error("{}", .0.code())]
    Refused(Refusal),
    /// Several preflight refusals. Display is the codes, space-separated.
    #[error("{}", join_codes(.0))]
    RefusedMany(Vec<Refusal>),
    /// The minted address already has a user.
    #[error("tenant_address_taken")]
    TenantAddressTaken,
    /// Admin login did not return a session cookie.
    #[error("admin_login_failed")]
    AdminLoginFailed,
    /// The admin token file is missing, unreadable, or empty.
    #[error("admin_token_file")]
    AdminTokenFile,
    /// The admin token file is group- or world-accessible.
    #[error("admin_token_file_perms")]
    AdminTokenFilePerms,
    /// Operator config names an admin token. The token is a separate file.
    #[error("admin_token_in_config")]
    AdminTokenInConfig,
    /// Operator config did not parse, or a duration was not `Nh`/`Nd`/`Nm`.
    #[error("config")]
    Config,
    /// Diagnostics JSON was not the support object.
    #[error("diagnostics_unreadable")]
    DiagnosticsUnreadable,
    /// Ledger file could not be read or written.
    #[error("ledger")]
    Ledger,
    /// A tenant domain is not a hostname.
    #[error("tenant_domain")]
    TenantDomain,
    /// OS randomness failed.
    #[error("rng")]
    Rng,
    /// An admin call failed. The status is the number; the body is not kept.
    #[error("admin_http_{0}")]
    AdminHttp(u16),
    /// An admin response was not the JSON this tool understands.
    #[error("admin_body")]
    AdminBody,
    /// User delete did not end in a 404.
    #[error("delete_incomplete")]
    DeleteIncomplete,
    /// The user has a confirmed org that is not this row's org, or the
    /// recorded org id is also on another ledger row. Nothing was deleted.
    #[error("tenant_foreign_org")]
    ForeignOrg,
    /// This address has no ledger row. Nothing was deleted.
    #[error("unknown_user")]
    UnknownUser,
    /// The ledger row has no organization id and the user still has a
    /// confirmed organization, so deletion will not guess one. Nothing
    /// was deleted. A user with no confirmed organization may be deleted.
    #[error("org_unrecorded")]
    OrgUnrecorded,
    /// By-mail returned a different user id than the ledger row.
    /// Nothing was deleted and the row was not rewritten.
    #[error("user_id_mismatch")]
    UserIdMismatch,
    /// `server` is `http://` to a host that is not loopback.
    #[error("cleartext_server")]
    CleartextServer,
    /// HTTP client setup or transport failed.
    #[error("transport")]
    Transport,
}

fn join_codes(refusals: &[Refusal]) -> String {
    refusals
        .iter()
        .map(|r| r.code())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Read the admin login secret. Not argv. Group- and world-accessible
/// files are refused. The returned buffer zeroizes on drop.
pub fn read_admin_token(path: &std::path::Path) -> Result<zeroize::Zeroizing<String>, OpError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|_| OpError::AdminTokenFile)?;
    if !meta.is_file() {
        return Err(OpError::AdminTokenFile);
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(OpError::AdminTokenFilePerms);
    }
    let text = std::fs::read_to_string(path).map_err(|_| OpError::AdminTokenFile)?;
    let token = text.trim().to_owned();
    if token.is_empty() {
        return Err(OpError::AdminTokenFile);
    }
    Ok(zeroize::Zeroizing::new(token))
}
