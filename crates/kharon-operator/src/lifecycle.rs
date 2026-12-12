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
        let known = ledger.open_by_user(&user.id).is_some()
            || ledger.open_by_address(&user.email).is_some();
        if !known {
            findings.push(Finding {
                code: FindingCode::UnknownUser,
                user_id: user.id.clone(),
                address: user.email.clone(),
            });
        }
    }
    for tenant in &mut ledger.tenants {
        if !tenant.status.is_open() {
            continue;
        }
        let Some(user) = users
            .iter()
            .find(|u| u.id == tenant.user_id || u.email == tenant.address)
        else {
            continue;
        };
        if user.status == STATUS_INVITED && tenant.status == TenantStatus::Invited {
            let invited_at = ledger::parse_stamp(&tenant.invited_at)?;
            let stale_at = ledger::after(invited_at, invite_bound + timer_period)?;
            if now >= stale_at {
                findings.push(Finding {
                    code: FindingCode::InviteStale,
                    user_id: user.id.clone(),
                    address: tenant.address.clone(),
                });
            }
        }
        if user.status == STATUS_ENABLED {
            if !user.user_enabled {
                findings.push(Finding {
                    code: FindingCode::TenantDisabled,
                    user_id: user.id.clone(),
                    address: tenant.address.clone(),
                });
            }
            if user.organizations.len() != 1 {
                findings.push(Finding {
                    code: FindingCode::TenantForeignOrg,
                    user_id: user.id.clone(),
                    address: tenant.address.clone(),
                });
            } else if user.user_enabled {
                tenant.status = TenantStatus::Registered;
                tenant.org_id = Some(user.organizations[0].id.clone());
            }
        }
    }
    Ok(findings)
}

/// Delete a ledger invite only when it is still invited, older than the
/// bound, and the instance `_status` is 1. A registered user is marked
/// registered and kept. A user who is not in the ledger is not looked
/// up for deletion. A 404 is not a delete; the row is closed as expired
/// only once the bound has passed.
pub fn expire_invites(
    admin: &mut dyn AdminApi,
    ledger: &mut Ledger,
    now: OffsetDateTime,
    invite_bound: std::time::Duration,
) -> Result<Vec<ExpiryEvent>, OpError> {
    let mut events = Vec::new();
    for tenant in &mut ledger.tenants {
        if tenant.status != TenantStatus::Invited {
            continue;
        }
        let invited_at = ledger::parse_stamp(&tenant.invited_at)?;
        let due = ledger::after(invited_at, invite_bound)?;
        if now < due {
            continue;
        }
        match admin.user_by_mail(&tenant.address)? {
            None => {
                tenant.status = TenantStatus::Expired;
                tenant.closed_at = Some(ledger::stamp(now)?);
            }
            Some(user) if user.status == STATUS_INVITED => {
                admin.delete_user(&user.id)?;
                tenant.status = TenantStatus::Expired;
                tenant.closed_at = Some(ledger::stamp(now)?);
                events.push(ExpiryEvent {
                    code: "invite_expired",
                    user_id: user.id,
                    address: tenant.address.clone(),
                });
            }
            Some(user) => {
                // Registered, or any other non-invited status. Not a delete.
                if user.status == STATUS_ENABLED {
                    tenant.status = TenantStatus::Registered;
                    if user.organizations.len() == 1 {
                        tenant.org_id = Some(user.organizations[0].id.clone());
                    }
                }
            }
        }
    }
    Ok(events)
}

/// Disable, delete each confirmed org, delete the user, require 404.
/// A by-mail 404 at the start does none of those calls.
pub fn delete_tenant(
    admin: &mut dyn AdminApi,
    ledger: &mut Ledger,
    address: &str,
    now: OffsetDateTime,
) -> Result<DeleteOutcome, OpError> {
    let Some(user) = admin.user_by_mail(address)? else {
        close_deleted(ledger, address, now)?;
        return Ok(DeleteOutcome::AlreadyAbsent);
    };
    admin.disable_user(&user.id)?;
    for org in &user.organizations {
        admin.delete_org(&org.id)?;
    }
    admin.delete_user(&user.id)?;
    if admin.user_by_mail(address)?.is_some() {
        return Err(OpError::DeleteIncomplete);
    }
    close_deleted(ledger, address, now)?;
    Ok(DeleteOutcome::Deleted)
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
            })
            .collect(),
    }
}
