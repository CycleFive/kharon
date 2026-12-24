//! Admin API types, from Vaultwarden 1.37.5 `User::to_json` plus the
//! `userEnabled` field the by-mail and list routes add.
//!
//! `_status` is 0 when `password_hash` is non-empty and 1 when it is
//! empty (`UserStatus::Invited`). That is the field that shows an
//! account never finished registration. `userEnabled` is the separate
//! `enabled` flag; disabling a user does not change `_status`.

use serde::{Deserialize, Serialize};

use crate::OpError;

/// `_status` for a user that has a password hash (1.37.5 `UserStatus::Enabled`).
pub const STATUS_ENABLED: i32 = 0;
/// `_status` for an invite that has not registered (empty password hash).
pub const STATUS_INVITED: i32 = 1;
/// `MembershipType::Owner` in Vaultwarden 1.37.5. Admin user JSON
/// `organizations[].type` uses this number.
pub const MEMBERSHIP_OWNER: i32 = 0;

/// One user as the admin JSON routes return it. Extra fields are ignored.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct AdminUser {
    /// Vaultwarden user id.
    pub id: String,
    /// Lowercased email.
    pub email: String,
    /// 0 registered, 1 invited. See the module docs.
    #[serde(rename = "_status")]
    pub status: i32,
    /// `enabled` flag. Absent on the invite response; the list and
    /// by-mail routes set it.
    #[serde(rename = "userEnabled", default)]
    pub user_enabled: bool,
    /// Confirmed memberships. `id` is the organization id
    /// (`Membership::to_json` stores `org_uuid` there).
    /// Required: a missing `organizations` must not default to empty,
    /// or `delete-tenant` would treat a truncated response as a
    /// no-org account and delete the user.
    pub organizations: Vec<AdminOrg>,
}

/// One confirmed organization on an admin user.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct AdminOrg {
    /// Organization id.
    pub id: String,
    /// Membership type. `0` is Owner (1.37.5 `MembershipType`).
    /// Required: a missing `type` must not default to Owner (`0`).
    #[serde(rename = "type")]
    pub membership_type: i32,
}

/// `GET /admin/diagnostics/config`, the support JSON. Booleans are
/// unmasked (1.37.5 `@supportstr` returns them as JSON bools).
/// `mail_enabled()` is not a field: it is `_enable_smtp && (smtp_host
/// is set || use_sendmail)`. `smtp_host` and
/// `signups_domains_whitelist` are privacy-masked strings; empty stays
/// empty, so a non-empty whitelist is still non-empty after masking.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SupportConfig {
    /// `SIGNUPS_ALLOWED`.
    pub signups_allowed: bool,
    /// `SIGNUPS_DOMAINS_WHITELIST`, possibly masked.
    pub signups_domains_whitelist: String,
    /// `INVITATIONS_ALLOWED`.
    pub invitations_allowed: bool,
    /// `DISABLE_ADMIN_TOKEN`.
    pub disable_admin_token: bool,
    /// `EMERGENCY_ACCESS_ALLOWED`.
    pub emergency_access_allowed: bool,
    /// `PASSWORD_HINTS_ALLOWED`.
    pub password_hints_allowed: bool,
    /// `_enable_smtp`.
    #[serde(rename = "_enable_smtp", default)]
    pub enable_smtp: bool,
    /// `use_sendmail`.
    #[serde(default)]
    pub use_sendmail: bool,
    /// `smtp_host`. `None` or `""` means unset. A masked host is non-empty.
    #[serde(default)]
    pub smtp_host: Option<String>,
    /// Pass field. 1.37.5 forces this to `"***"` when set, or null when
    /// unset. The login page, not this field, shows the real shape.
    #[serde(default)]
    pub admin_token: Option<String>,
}

impl SupportConfig {
    /// Same predicate as `Config::mail_enabled` in 1.37.5.
    pub fn mail_enabled(&self) -> bool {
        let host_set = self.smtp_host.as_ref().is_some_and(|s| !s.is_empty());
        self.enable_smtp && (host_set || self.use_sendmail)
    }
}

/// What reconcile pages. Nothing here deletes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCode {
    /// A user on the instance is not an open ledger tenant.
    UnknownUser,
    /// A ledger tenant who has registered has other than one confirmed org.
    TenantForeignOrg,
    /// An invite the expiry job should have removed, one timer period past the bound.
    InviteStale,
    /// A registered ledger tenant with `userEnabled` false.
    TenantDisabled,
}

/// One reconcile page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Which mismatch.
    pub code: FindingCode,
    /// Vaultwarden user id, when the instance has one.
    pub user_id: String,
    /// Address, from the instance or the ledger.
    pub address: String,
}

/// The admin routes the operator tool calls, after login.
pub trait AdminApi {
    /// `GET /admin/users/by-mail/<email>`. `Ok(None)` is a 404.
    fn user_by_mail(&mut self, email: &str) -> Result<Option<AdminUser>, OpError>;
    /// `GET /admin/users`.
    fn users(&mut self) -> Result<Vec<AdminUser>, OpError>;
    /// `POST /admin/invite`.
    fn invite(&mut self, email: &str) -> Result<AdminUser, OpError>;
    /// `POST /admin/users/<id>/disable`.
    fn disable_user(&mut self, id: &str) -> Result<(), OpError>;
    /// `POST /admin/users/<id>/delete`. Also deletes the invitation row.
    fn delete_user(&mut self, id: &str) -> Result<(), OpError>;
    /// `POST /admin/organizations/<id>/delete`.
    fn delete_org(&mut self, id: &str) -> Result<(), OpError>;
}
