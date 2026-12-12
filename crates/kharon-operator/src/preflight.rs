//! Preflight refusals (REQ-PRV-002) and the admin-token shape check.
//!
//! 1.37.5 `get_support_json` masks every `Pass` field as `"***"`, so
//! diagnostics cannot show whether `ADMIN_TOKEN` is an Argon2id PHC.
//! A successful `POST /admin` renders the settings page, and that
//! page's `input name="admin_token"` carries the raw value
//! (`settings.hbs`). [`login_token_shape`] reads that attribute, checks
//! the `$argon2id` prefix, and drops the value. It does not return it.

use zeroize::Zeroizing;

use crate::OpError;
use crate::model::SupportConfig;

/// One named refusal. [`Refusal::code`] is what the CLI prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `signups_allowed` is not false.
    SignupsAllowed,
    /// The domain whitelist is not empty.
    SignupsDomainsWhitelist,
    /// `invitations_allowed` is not false.
    InvitationsAllowed,
    /// `disable_admin_token` is not false.
    DisableAdminToken,
    /// `emergency_access_allowed` is not false.
    EmergencyAccessAllowed,
    /// `password_hints_allowed` is not false.
    PasswordHintsAllowed,
    /// Mail is enabled. SMTP-off is the chosen mode.
    MailEnabled,
    /// The login page's admin token does not start with `$argon2id`.
    AdminTokenPlaintext,
    /// The login page's admin token input is empty.
    AdminTokenUnset,
    /// The login page did not contain the admin token input.
    AdminTokenShapeUnreadable,
}

impl Refusal {
    /// Stable name, also the process's stderr text for that refusal.
    pub fn code(self) -> &'static str {
        match self {
            Self::SignupsAllowed => "signups_allowed",
            Self::SignupsDomainsWhitelist => "signups_domains_whitelist",
            Self::InvitationsAllowed => "invitations_allowed",
            Self::DisableAdminToken => "disable_admin_token",
            Self::EmergencyAccessAllowed => "emergency_access_allowed",
            Self::PasswordHintsAllowed => "password_hints_allowed",
            Self::MailEnabled => "mail_enabled",
            Self::AdminTokenPlaintext => "admin_token_plaintext",
            Self::AdminTokenUnset => "admin_token_unset",
            Self::AdminTokenShapeUnreadable => "admin_token_shape_unreadable",
        }
    }
}

/// Refuse unless the effective config matches the shared-instance table.
/// Returns every failing check, so one bad field is one named error.
pub fn preflight(cfg: &SupportConfig) -> Result<(), Vec<Refusal>> {
    let mut bad = Vec::new();
    if cfg.signups_allowed {
        bad.push(Refusal::SignupsAllowed);
    }
    if !cfg.signups_domains_whitelist.is_empty() {
        bad.push(Refusal::SignupsDomainsWhitelist);
    }
    if cfg.invitations_allowed {
        bad.push(Refusal::InvitationsAllowed);
    }
    if cfg.disable_admin_token {
        bad.push(Refusal::DisableAdminToken);
    }
    if cfg.emergency_access_allowed {
        bad.push(Refusal::EmergencyAccessAllowed);
    }
    if cfg.password_hints_allowed {
        bad.push(Refusal::PasswordHintsAllowed);
    }
    if cfg.mail_enabled() {
        bad.push(Refusal::MailEnabled);
    }
    // Diagnostics masks Pass as `***`. A value that is neither the mask
    // nor an Argon2id PHC is a plaintext token leaking into the support
    // JSON; refuse that too. `***` and null are decided by the login page.
    if let Some(token) = &cfg.admin_token
        && token != "***"
        && !token.starts_with("$argon2id")
    {
        bad.push(Refusal::AdminTokenPlaintext);
    }
    if bad.is_empty() { Ok(()) } else { Err(bad) }
}

/// Check the settings-page input. The extracted value is dropped here.
pub fn login_token_shape(html: &str) -> Result<(), OpError> {
    let Some(value) = input_value(html, "admin_token") else {
        return Err(OpError::Refused(Refusal::AdminTokenShapeUnreadable));
    };
    let value = Zeroizing::new(value);
    let ok = if value.is_empty() {
        Err(OpError::Refused(Refusal::AdminTokenUnset))
    } else if value.starts_with("$argon2id") {
        Ok(())
    } else {
        Err(OpError::Refused(Refusal::AdminTokenPlaintext))
    };
    drop(value);
    ok
}

/// `value="..."` of the input whose `name` is `name`, HTML-unescaped.
fn input_value(html: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\"");
    let idx = html.find(&needle)?;
    let tag_start = html[..idx].rfind('<').unwrap_or(0);
    let tag_end = html[idx..].find('>').map(|i| idx + i).unwrap_or(html.len());
    let tag = &html[tag_start..tag_end];
    let marker = "value=\"";
    let vpos = tag.find(marker)?;
    let rest = &tag[vpos + marker.len()..];
    let end = rest.find('"')?;
    Some(html_unescape(&rest[..end]))
}

fn html_unescape(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}
