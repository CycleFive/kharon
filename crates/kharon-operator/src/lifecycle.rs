//! Invite, reconcile, invite expiry, and tenant deletion.
//!
//! Expiry is the only automatic delete (REQ-PRV-003). Reconcile only
//! pages (REQ-PRV-006). Deletion is disable, then org delete, then user
//! delete, then a 404 check, and a second run is a no-op (REQ-PRV-007).

use time::OffsetDateTime;

use crate::OpError;
use crate::address::mint_address;
use crate::ledger::{self, Ledger, Tenant, TenantStatus};
use crate::model::{AdminApi, Finding, FindingCode, STATUS_ENABLED, STATUS_INVITED};

/// A new ledger row.
#[derive(Debug)]
pub struct Invited {
    /// This tool's id.
    pub tenant_id: String,
    /// Vaultwarden user id.
    pub user_id: String,
    /// The address to hand to the customer.
    pub address: String,
}

/// `invite_expired` after a real delete.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ExpiryEvent {
    /// Always `invite_expired` for a delete this job performed.
    pub code: &'static str,
    /// Vaultwarden user id.
    pub user_id: String,
    /// Address.
    pub address: String,
}

/// Second run of deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// Disable, org delete, user delete, then by-mail 404.
    Deleted,
    /// By-mail was already 404. No disable or delete was sent.
    AlreadyAbsent,
}

/// Mint an address, require by-mail 404, invite, append the ledger row.
pub fn invite_tenant(
    admin: &mut dyn AdminApi,
    ledger: &mut Ledger,
    domain: &str,
    now: OffsetDateTime,
) -> Result<Invited, OpError> {
    let address = mint_address(domain)?;
    invite_address(admin, ledger, &address, now)
}

pub(crate) fn invite_address(
    admin: &mut dyn AdminApi,
    ledger: &mut Ledger,
    address: &str,
    now: OffsetDateTime,
) -> Result<Invited, OpError> {
    if admin.user_by_mail(address)?.is_some() {
        return Err(OpError::TenantAddressTaken);
    }
    let user = admin.invite(address)?;
    let row = Tenant {
        tenant_id: new_id()?,
        user_id: user.id.clone(),
        address: address.to_owned(),
        invited_at: ledger::stamp(now)?,
        status: TenantStatus::Invited,
        org_id: None,
        closed_at: None,
    };
    let invited = Invited {
        tenant_id: row.tenant_id.clone(),
        user_id: row.user_id.clone(),
        address: address.to_owned(),
    };
    ledger.tenants.push(row);
    Ok(invited)
}

/// Page mismatches. Does not delete. Updates a ledger row to
/// `registered` when the instance shows `_status` 0, the user enabled,
/// and exactly one confirmed org.
pub fn reconcile(
    admin: &mut dyn AdminApi,
    ledger: &mut Ledger,
    now: OffsetDateTime,
    invite_bound: std::time::Duration,
    timer_period: std::time::Duration,
) -> Result<Vec<Finding>, OpError> {
    let users = admin.users()?;
    let mut findings = Vec::new();
    for user in &users {
        // Identity is the user id. An address reused by a new id is
        // unknown, not this tenant.
        let known = ledger.open_by_user(&user.id).is_some();
        if !known {
            findings.push(Finding {
                code: FindingCode::UnknownUser,
                user_id: user.id.clone(),
                address: user.email.clone(),
            });
        }
    }
    for index in 0..ledger.tenants.len() {
        if !ledger.tenants[index].status.is_open() {
            continue;
        }
        let user_id = ledger.tenants[index].user_id.clone();
        let address = ledger.tenants[index].address.clone();
        let status = ledger.tenants[index].status;
        let Some(user) = users.iter().find(|u| u.id == user_id) else {
            continue;
        };
        if user.status == STATUS_INVITED && status == TenantStatus::Invited {
            let invited_at = ledger::parse_stamp(&ledger.tenants[index].invited_at)?;
            let stale_at = ledger::after(invited_at, invite_bound + timer_period)?;
            if now >= stale_at {
                findings.push(Finding {
                    code: FindingCode::InviteStale,
                    user_id: user.id.clone(),
                    address: address.clone(),
                });
            }
        }
        if user.status == STATUS_ENABLED {
            if !user.user_enabled {
                findings.push(Finding {
                    code: FindingCode::TenantDisabled,
                    user_id: user.id.clone(),
                    address: address.clone(),
                });
            }
            match own_org(&user.organizations, ledger, &user_id, &users) {
                Some(org_id) if user.user_enabled => {
                    ledger.tenants[index].status = TenantStatus::Registered;
                    ledger.tenants[index].org_id = Some(org_id);
                }
                Some(_) => {}
                None => findings.push(Finding {
                    code: FindingCode::TenantForeignOrg,
                    user_id: user.id.clone(),
                    address,
                }),
            }
        }
    }
    Ok(findings)
}

/// The one confirmed org this user owns, when no other ledger row
/// already records that org id and no other instance user is a
/// confirmed member of it. Anything else is not this tenant's org.
/// The instance-user check closes the reconcile ordering race: the
/// first row processed must not claim an org another user already
/// belongs to, even when no ledger row has recorded it yet.
/// Once this row already records `only.id`, the instance-user check
/// is skipped so a later member of that org does not page the owner.
fn own_org(
    orgs: &[crate::model::AdminOrg],
    ledger: &Ledger,
    user_id: &str,
    users: &[crate::model::AdminUser],
) -> Option<String> {
    let [only] = orgs else {
        return None;
    };
    if only.membership_type != crate::model::MEMBERSHIP_OWNER {
        return None;
    }
    let held_by_other_row = ledger.tenants.iter().any(|tenant| {
        tenant.user_id != user_id && tenant.org_id.as_deref() == Some(only.id.as_str())
    });
    let already_recorded = ledger.tenants.iter().any(|tenant| {
        tenant.user_id == user_id && tenant.org_id.as_deref() == Some(only.id.as_str())
    });
    let held_by_other_user = !already_recorded
        && users.iter().any(|user| {
            user.id != user_id && user.organizations.iter().any(|org| org.id == only.id)
        });
    if held_by_other_row || held_by_other_user {
        None
    } else {
        Some(only.id.clone())
    }
}

/// Delete a ledger invite only when that same user id is still invited,
/// older than the bound, and the instance `_status` is 1. A different
/// user at the address is left alone: no delete, and the row is not
/// rewritten as registered. A registered user with the ledger's id is
/// marked registered and kept. A user who is not in the ledger is not
/// looked up for deletion. A 404 is not a delete; the row is closed as
/// expired only once the bound has passed.
pub fn expire_invites(
    admin: &mut dyn AdminApi,
    ledger: &mut Ledger,
    now: OffsetDateTime,
    invite_bound: std::time::Duration,
) -> Result<Vec<ExpiryEvent>, OpError> {
    let users = admin.users()?;
    let mut events = Vec::new();
    for index in 0..ledger.tenants.len() {
        if ledger.tenants[index].status != TenantStatus::Invited {
            continue;
        }
        let invited_at = ledger::parse_stamp(&ledger.tenants[index].invited_at)?;
        let due = ledger::after(invited_at, invite_bound)?;
        if now < due {
            continue;
        }
        let address = ledger.tenants[index].address.clone();
        let user_id = ledger.tenants[index].user_id.clone();
        match admin.user_by_mail(&address)? {
            None => {
                ledger.tenants[index].status = TenantStatus::Expired;
                ledger.tenants[index].closed_at = Some(ledger::stamp(now)?);
            }
            // The address was reused. This row records a different user.
            // Reconcile pages the new one; expiry does not touch either.
            Some(user) if user.id != user_id => {}
            Some(user) if user.status == STATUS_INVITED => {
                admin.delete_user(&user_id)?;
                ledger.tenants[index].status = TenantStatus::Expired;
                ledger.tenants[index].closed_at = Some(ledger::stamp(now)?);
                events.push(ExpiryEvent {
                    code: "invite_expired",
                    user_id,
                    address,
                });
            }
            Some(user) => {
                // Same user, registered or any other non-invited status.
                // Do not record an org another row already holds, or a
                // membership that is not Owner.
                if user.status == STATUS_ENABLED {
                    let org_id = own_org(&user.organizations, ledger, &user_id, &users);
                    ledger.tenants[index].status = TenantStatus::Registered;
                    if let Some(org_id) = org_id {
                        ledger.tenants[index].org_id = Some(org_id);
                    }
                }
            }
        }
    }
    Ok(events)
}

/// Disable, delete this row's recorded org, delete the user, require 404.
/// No ledger row is `unknown_user`. No recorded org is `org_unrecorded`,
/// unless the user has no confirmed organization at all: a failed
/// provision after registration, or an invite that never registered
/// (`_status` 1, no orgs). In those cases the user may be deleted.
/// An org also recorded on another row, or any other confirmed org, is
/// `tenant_foreign_org`. None of those refusals delete anything.
/// A by-mail 404 for a known row does none of those calls.
pub fn delete_tenant(
    admin: &mut dyn AdminApi,
    ledger: &mut Ledger,
    address: &str,
    now: OffsetDateTime,
) -> Result<DeleteOutcome, OpError> {
    let Some(recorded) = ledger
        .tenants
        .iter()
        .rev()
        .find(|tenant| tenant.address == address)
        .map(|tenant| (tenant.user_id.clone(), tenant.org_id.clone()))
    else {
        return Err(OpError::UnknownUser);
    };
    let (recorded_user, recorded_org) = recorded;
    let Some(user) = admin.user_by_mail(address)? else {
        close_deleted(ledger, address, now)?;
        return Ok(DeleteOutcome::AlreadyAbsent);
    };
    if user.id != recorded_user {
        return Err(OpError::UserIdMismatch);
    }
    let Some(org_id) = recorded_org else {
        if user.organizations.is_empty() {
            return delete_user_only(admin, ledger, address, &user.id, now);
        }
        return Err(OpError::OrgUnrecorded);
    };
    let shared = ledger.tenants.iter().any(|tenant| {
        tenant.user_id != recorded_user && tenant.org_id.as_deref() == Some(org_id.as_str())
    });
    if shared || holds_foreign_org(&user.organizations, org_id.as_str()) {
        return Err(OpError::ForeignOrg);
    }
    admin.disable_user(&user.id)?;
    if user.organizations.iter().any(|org| org.id == org_id) {
        admin.delete_org(&org_id)?;
    }
    admin.delete_user(&user.id)?;
    if admin.user_by_mail(address)?.is_some() {
        return Err(OpError::DeleteIncomplete);
    }
    close_deleted(ledger, address, now)?;
    Ok(DeleteOutcome::Deleted)
}

/// No-org delete: the ledger row has no org and the user has none
/// confirmed. That covers a failed provision after registration and
/// an invite that never registered (`_status` 1, no orgs). Disable,
/// delete the user, require 404. No org delete.
fn delete_user_only(
    admin: &mut dyn AdminApi,
    ledger: &mut Ledger,
    address: &str,
    user_id: &str,
    now: OffsetDateTime,
) -> Result<DeleteOutcome, OpError> {
    admin.disable_user(user_id)?;
    admin.delete_user(user_id)?;
    if admin.user_by_mail(address)?.is_some() {
        return Err(OpError::DeleteIncomplete);
    }
    close_deleted(ledger, address, now)?;
    Ok(DeleteOutcome::Deleted)
}

/// True when the user has a confirmed org other than the one this row records.
fn holds_foreign_org(orgs: &[crate::model::AdminOrg], recorded: &str) -> bool {
    orgs.iter().any(|org| org.id != recorded)
}

fn close_deleted(ledger: &mut Ledger, address: &str, now: OffsetDateTime) -> Result<(), OpError> {
    if let Some(tenant) = ledger
        .tenants
        .iter_mut()
        .find(|t| t.address == address && t.status.is_open())
    {
        tenant.status = TenantStatus::Deleted;
        tenant.closed_at = Some(ledger::stamp(now)?);
    }
    Ok(())
}

fn new_id() -> Result<String, OpError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| OpError::Rng)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// Test hook: build a user the mock and the tests share.
#[cfg(test)]
pub fn user(
    id: &str,
    email: &str,
    status: i32,
    enabled: bool,
    orgs: &[&str],
) -> crate::model::AdminUser {
    crate::model::AdminUser {
        id: id.to_owned(),
        email: email.to_owned(),
        status,
        user_enabled: enabled,
        organizations: orgs
            .iter()
            .map(|id| crate::model::AdminOrg {
                id: (*id).to_owned(),
                membership_type: crate::model::MEMBERSHIP_OWNER,
            })
            .collect(),
    }
}
