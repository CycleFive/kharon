//! Offline REQ-PRV tests. No Vaultwarden process and no admin token
//! leaves the function that checked it.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::thread;
use std::time::Duration;

use time::OffsetDateTime;

use crate::address::{base32_lower, mint_address};
use crate::config::OperatorConfig;
use crate::http::HttpAdmin;
use crate::ledger::{Ledger, Tenant, TenantStatus};
use crate::lifecycle::{
    self, DeleteOutcome, delete_tenant, expire_invites, invite_address, reconcile,
};
use crate::model::{
    AdminApi, AdminOrg, AdminUser, FindingCode, STATUS_ENABLED, STATUS_INVITED, SupportConfig,
};
use crate::preflight::{login_token_shape, preflight};
use crate::{OpError, read_admin_token};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
}

fn good_config() -> SupportConfig {
    SupportConfig {
        signups_allowed: false,
        signups_domains_whitelist: String::new(),
        invitations_allowed: false,
        disable_admin_token: false,
        emergency_access_allowed: false,
        password_hints_allowed: false,
        enable_smtp: false,
        use_sendmail: false,
        smtp_host: None,
        admin_token: Some("***".to_owned()),
    }
}

struct Mock {
    users: Vec<AdminUser>,
    calls: Vec<String>,
}

impl AdminApi for Mock {
    fn user_by_mail(&mut self, email: &str) -> Result<Option<AdminUser>, OpError> {
        Ok(self.users.iter().find(|u| u.email == email).cloned())
    }
    fn users(&mut self) -> Result<Vec<AdminUser>, OpError> {
        Ok(self.users.clone())
    }
    fn invite(&mut self, email: &str) -> Result<AdminUser, OpError> {
        self.calls.push(format!("invite:{email}"));
        if self.users.iter().any(|u| u.email == email) {
            return Err(OpError::TenantAddressTaken);
        }
        let user = lifecycle::user(
            &format!("u{}", self.users.len()),
            email,
            STATUS_INVITED,
            true,
            &[],
        );
        self.users.push(user.clone());
        Ok(user)
    }
    fn disable_user(&mut self, id: &str) -> Result<(), OpError> {
        self.calls.push(format!("disable:{id}"));
        self.users
            .iter_mut()
            .find(|u| u.id == id)
            .ok_or(OpError::AdminHttp(404))?
            .user_enabled = false;
        Ok(())
    }
    fn delete_user(&mut self, id: &str) -> Result<(), OpError> {
        let orgs = self
            .users
            .iter()
            .find(|u| u.id == id)
            .map(|u| u.organizations.len())
            .ok_or(OpError::AdminHttp(404))?;
        if orgs != 0 {
            return Err(OpError::AdminHttp(400));
        }
        self.calls.push(format!("delete_user:{id}"));
        self.users.retain(|u| u.id != id);
        Ok(())
    }
    fn delete_org(&mut self, id: &str) -> Result<(), OpError> {
        self.calls.push(format!("delete_org:{id}"));
        for user in &mut self.users {
            user.organizations.retain(|o| o.id != id);
        }
        Ok(())
    }
}

#[test]
fn req_prv_003_address_has_128_bits_and_round_trips_zeros() {
    let encoded = base32_lower(&[0u8; 16]);
    assert_eq!(encoded.len(), 26);
    assert_eq!(encoded, "a".repeat(26));
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..32 {
        let address = mint_address("tenants.example").unwrap();
        let local = address.split('@').next().unwrap();
        assert!(local.starts_with("k-"));
        assert_eq!(local.len(), 2 + 26);
        assert!(
            local[2..]
                .chars()
                .all(|c| "abcdefghijklmnopqrstuvwxyz234567".contains(c))
        );
        assert!(seen.insert(address));
    }
}

#[test]
fn req_prv_002_each_bad_config_is_a_named_refusal() {
    type Set = fn(&mut SupportConfig);
    let cases: &[(&str, Set)] = &[
        ("signups_allowed", |c| c.signups_allowed = true),
        ("signups_domains_whitelist", |c| {
            c.signups_domains_whitelist = "***".to_owned();
        }),
        ("invitations_allowed", |c| c.invitations_allowed = true),
        ("disable_admin_token", |c| c.disable_admin_token = true),
        ("emergency_access_allowed", |c| {
            c.emergency_access_allowed = true
        }),
        ("password_hints_allowed", |c| {
            c.password_hints_allowed = true
        }),
        ("mail_enabled", |c| {
            c.enable_smtp = true;
            c.smtp_host = Some("***".to_owned());
        }),
        ("admin_token_plaintext", |c| {
            c.admin_token = Some("not-a-phc".to_owned());
        }),
    ];
    assert!(preflight(&good_config()).is_ok());
    for (code, set) in cases {
        let mut cfg = good_config();
        set(&mut cfg);
        let err = preflight(&cfg).unwrap_err();
        assert_eq!(err.len(), 1, "{code}");
        assert_eq!(err[0].code(), *code);
    }
}

#[test]
fn req_prv_001_plaintext_token_refusal_does_not_echo_the_canary() {
    let canary = "canary-admin-token-value";
    let html = format!(
        r#"<input id="input_admin_token" type="password" name="admin_token" value="{canary}">"#
    );
    let err = login_token_shape(&html).unwrap_err();
    assert_eq!(err.to_string(), "admin_token_plaintext");
    assert!(!err.to_string().contains(canary));
    let phc = r#"<input name="admin_token" value="$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aaaa">"#;
    login_token_shape(phc).unwrap();
}

#[test]
fn req_prv_001_config_refuses_an_admin_token_key_without_echoing_it() {
    let canary = "canary-admin-token-value";
    let text = format!(
        "server = \"https://vault.example\"\ntenant_domain = \"tenants.example\"\nledger = \"ledger.json\"\nadmin_token = \"{canary}\"\n"
    );
    let err = OperatorConfig::parse(&text).unwrap_err();
    assert_eq!(err.to_string(), "admin_token_in_config");
    assert!(!err.to_string().contains(canary));
    let ok = OperatorConfig::parse(
        "server = \"https://vault.example\"\ntenant_domain = \"tenants.example\"\nledger = \"ledger.json\"\n",
    )
    .unwrap();
    assert_eq!(ok.backup_retention, "90d");
    assert_eq!(ok.invite_bound, Duration::from_secs(24 * 60 * 60));
    let clear = OperatorConfig::parse(
        "server = \"http://vault.example\"\ntenant_domain = \"tenants.example\"\nledger = \"ledger.json\"\n",
    )
    .unwrap_err();
    assert_eq!(clear.to_string(), "cleartext_server");
    let loopback = OperatorConfig::parse(
        "server = \"http://127.0.0.1:8080\"\ntenant_domain = \"tenants.example\"\nledger = \"ledger.json\"\n",
    )
    .unwrap();
    assert_eq!(loopback.server, "http://127.0.0.1:8080");
    let v6 = OperatorConfig::parse(
        "server = \"http://[::1]:8080\"\ntenant_domain = \"tenants.example\"\nledger = \"ledger.json\"\n",
    )
    .unwrap();
    assert_eq!(v6.server, "http://[::1]:8080");
}

#[test]
fn req_prv_003_invite_records_no_secret_and_stops_when_the_address_exists() {
    let dir = tempfile_dir();
    let mut mock = Mock {
        users: vec![lifecycle::user(
            "taken",
            "k-taken@tenants.example",
            STATUS_INVITED,
            true,
            &[],
        )],
        calls: Vec::new(),
    };
    let mut ledger = Ledger::default();
    let err = invite_address(&mut mock, &mut ledger, "k-taken@tenants.example", now()).unwrap_err();
    assert_eq!(err.to_string(), "tenant_address_taken");
    assert!(mock.calls.is_empty(), "no invite POST after a hit");
    assert!(ledger.tenants.is_empty());

    let mut mock = Mock {
        users: Vec::new(),
        calls: Vec::new(),
    };
    let invited = invite_address(&mut mock, &mut ledger, "k-new@tenants.example", now()).unwrap();
    assert_eq!(mock.calls, vec!["invite:k-new@tenants.example".to_owned()]);
    let path = dir.join("ledger.json");
    ledger.save(&path).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains(&invited.address));
    assert!(!text.contains("admin_token"));
    assert!(!text.contains("password"));
    assert!(!text.contains("canary-admin-token-value"));
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn req_prv_003_expiry_deletes_only_a_stale_unregistered_ledger_invite() {
    let old = (now() - time::Duration::hours(25))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let fresh = now()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![
            row(
                "t-old",
                "old",
                "k-old@tenants.example",
                &old,
                TenantStatus::Invited,
            ),
            row(
                "t-reg",
                "reg",
                "k-reg@tenants.example",
                &old,
                TenantStatus::Invited,
            ),
            row(
                "t-new",
                "new",
                "k-new@tenants.example",
                &fresh,
                TenantStatus::Invited,
            ),
        ],
    };
    let mut mock = Mock {
        users: vec![
            lifecycle::user("old", "k-old@tenants.example", STATUS_INVITED, true, &[]),
            lifecycle::user(
                "reg",
                "k-reg@tenants.example",
                STATUS_ENABLED,
                true,
                &["org-reg"],
            ),
            lifecycle::user("new", "k-new@tenants.example", STATUS_INVITED, true, &[]),
            lifecycle::user(
                "stranger",
                "other@tenants.example",
                STATUS_INVITED,
                true,
                &[],
            ),
        ],
        calls: Vec::new(),
    };
    let events = expire_invites(
        &mut mock,
        &mut ledger,
        now(),
        Duration::from_secs(24 * 60 * 60),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].code, "invite_expired");
    assert_eq!(events[0].user_id, "old");
    assert_eq!(mock.calls, vec!["delete_user:old".to_owned()]);
    assert!(mock.users.iter().any(|u| u.id == "stranger"));
    assert!(mock.users.iter().any(|u| u.id == "reg"));
    assert!(mock.users.iter().all(|u| u.id != "old"));
    assert_eq!(ledger.tenants[0].status, TenantStatus::Expired);
    assert_eq!(ledger.tenants[1].status, TenantStatus::Registered);
    assert_eq!(ledger.tenants[2].status, TenantStatus::Invited);
}

#[test]
fn req_prv_003_expiry_does_not_delete_a_different_user_at_the_address() {
    let old = (now() - time::Duration::hours(25))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![row(
            "t-old",
            "old-user",
            "k-old@tenants.example",
            &old,
            TenantStatus::Invited,
        )],
    };
    let mut mock = Mock {
        users: vec![lifecycle::user(
            "new-user",
            "k-old@tenants.example",
            STATUS_INVITED,
            true,
            &[],
        )],
        calls: Vec::new(),
    };
    let events = expire_invites(
        &mut mock,
        &mut ledger,
        now(),
        Duration::from_secs(24 * 60 * 60),
    )
    .unwrap();
    assert!(events.is_empty());
    assert!(mock.calls.is_empty());
    assert!(mock.users.iter().any(|u| u.id == "new-user"));
    assert_eq!(ledger.tenants[0].status, TenantStatus::Invited);
    assert_eq!(ledger.tenants[0].user_id, "old-user");
}

#[test]
fn req_prv_006_reconcile_pages_and_does_not_delete() {
    let stale = (now() - time::Duration::hours(26))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![
            row(
                "t-ok",
                "ok",
                "k-ok@tenants.example",
                &stale,
                TenantStatus::Invited,
            ),
            row(
                "t-two",
                "two",
                "k-two@tenants.example",
                &stale,
                TenantStatus::Registered,
            ),
            row(
                "t-stale",
                "stale",
                "k-stale@tenants.example",
                &stale,
                TenantStatus::Invited,
            ),
        ],
    };
    let mut mock = Mock {
        users: vec![
            lifecycle::user(
                "ok",
                "k-ok@tenants.example",
                STATUS_ENABLED,
                true,
                &["org-ok"],
            ),
            lifecycle::user(
                "two",
                "k-two@tenants.example",
                STATUS_ENABLED,
                true,
                &["a", "b"],
            ),
            lifecycle::user(
                "stale",
                "k-stale@tenants.example",
                STATUS_INVITED,
                true,
                &[],
            ),
            lifecycle::user(
                "ghost",
                "ghost@tenants.example",
                STATUS_ENABLED,
                true,
                &["org-g"],
            ),
        ],
        calls: Vec::new(),
    };
    let before = mock.users.len();
    let findings = reconcile(
        &mut mock,
        &mut ledger,
        now(),
        Duration::from_secs(24 * 60 * 60),
        Duration::from_secs(60 * 60),
    )
    .unwrap();
    assert_eq!(mock.users.len(), before);
    assert!(mock.calls.is_empty());
    let codes: Vec<_> = findings.iter().map(|f| f.code.clone()).collect();
    assert!(codes.contains(&FindingCode::UnknownUser));
    assert!(codes.contains(&FindingCode::TenantForeignOrg));
    assert!(codes.contains(&FindingCode::InviteStale));
    assert_eq!(ledger.tenants[0].status, TenantStatus::Registered);
    assert_eq!(ledger.tenants[0].org_id.as_deref(), Some("org-ok"));
}

#[test]
fn req_prv_007_delete_is_ordered_and_idempotent() {
    let mut tenant = row(
        "t",
        "u",
        "k-u@tenants.example",
        &now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
        TenantStatus::Registered,
    );
    tenant.org_id = Some("org".to_owned());
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![tenant],
    };
    let mut mock = Mock {
        users: vec![lifecycle::user(
            "u",
            "k-u@tenants.example",
            STATUS_ENABLED,
            true,
            &["org"],
        )],
        calls: Vec::new(),
    };
    let outcome = delete_tenant(&mut mock, &mut ledger, "k-u@tenants.example", now()).unwrap();
    assert_eq!(outcome, DeleteOutcome::Deleted);
    assert_eq!(
        mock.calls,
        vec![
            "disable:u".to_owned(),
            "delete_org:org".to_owned(),
            "delete_user:u".to_owned(),
        ]
    );
    assert!(mock.users.is_empty());
    assert_eq!(ledger.tenants[0].status, TenantStatus::Deleted);
    let calls = mock.calls.len();
    let again = delete_tenant(&mut mock, &mut ledger, "k-u@tenants.example", now()).unwrap();
    assert_eq!(again, DeleteOutcome::AlreadyAbsent);
    assert_eq!(mock.calls.len(), calls);
}

#[test]
fn req_prv_007_delete_refuses_a_foreign_org_and_deletes_nothing() {
    let mut tenant = row(
        "t",
        "u",
        "k-u@tenants.example",
        &now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
        TenantStatus::Registered,
    );
    tenant.org_id = Some("ours".to_owned());
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![tenant],
    };
    let mut mock = Mock {
        users: vec![lifecycle::user(
            "u",
            "k-u@tenants.example",
            STATUS_ENABLED,
            true,
            &["ours", "theirs"],
        )],
        calls: Vec::new(),
    };
    let err = delete_tenant(&mut mock, &mut ledger, "k-u@tenants.example", now()).unwrap_err();
    assert_eq!(err.to_string(), "tenant_foreign_org");
    assert!(mock.calls.is_empty());
    assert_eq!(mock.users[0].organizations.len(), 2);
    assert_eq!(ledger.tenants[0].status, TenantStatus::Registered);
}

#[test]
fn req_prv_007_reconcile_does_not_adopt_another_tenants_org_and_delete_does_not_remove_it() {
    let stamp = now()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let mut owner = row(
        "t-a",
        "user-a",
        "k-a@tenants.example",
        &stamp,
        TenantStatus::Registered,
    );
    owner.org_id = Some("org-a".to_owned());
    let guest = row(
        "t-b",
        "user-b",
        "k-b@tenants.example",
        &stamp,
        TenantStatus::Invited,
    );
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![owner, guest],
    };
    let mut guest_user = lifecycle::user(
        "user-b",
        "k-b@tenants.example",
        STATUS_ENABLED,
        true,
        &["org-a"],
    );
    guest_user.organizations[0].membership_type = crate::model::MEMBERSHIP_OWNER;
    let mut mock = Mock {
        users: vec![
            lifecycle::user(
                "user-a",
                "k-a@tenants.example",
                STATUS_ENABLED,
                true,
                &["org-a"],
            ),
            guest_user,
        ],
        calls: Vec::new(),
    };
    let findings = reconcile(
        &mut mock,
        &mut ledger,
        now(),
        Duration::from_secs(24 * 60 * 60),
        Duration::from_secs(60 * 60),
    )
    .unwrap();
    assert!(findings.iter().any(|finding| {
        finding.code == FindingCode::TenantForeignOrg && finding.user_id == "user-b"
    }));
    assert!(
        findings.iter().all(|finding| finding.user_id != "user-a"),
        "already-registered tenant A must not be paged when B joins org-a: {findings:?}"
    );
    assert_eq!(ledger.tenants[1].org_id, None);
    assert_eq!(ledger.tenants[0].org_id.as_deref(), Some("org-a"));
    let err = delete_tenant(&mut mock, &mut ledger, "k-b@tenants.example", now()).unwrap_err();
    assert_eq!(err.to_string(), "org_unrecorded");
    assert!(
        mock.calls
            .iter()
            .all(|call| !call.starts_with("delete_org"))
    );
}

#[test]
fn req_prv_006_admin_org_without_type_does_not_default_to_owner() {
    let err = serde_json::from_str::<AdminOrg>(r#"{"id":"org-a"}"#).unwrap_err();
    assert!(
        err.to_string().contains("type"),
        "missing type must fail to parse, got {err}"
    );
    let owner: AdminOrg = serde_json::from_str(r#"{"id":"org-a","type":0}"#).unwrap();
    assert_eq!(owner.membership_type, crate::model::MEMBERSHIP_OWNER);
}

#[test]
fn req_prv_006_admin_user_without_organizations_does_not_default_to_empty() {
    let err = serde_json::from_str::<AdminUser>(
        r#"{"id":"u","email":"k@tenants.example","_status":0,"userEnabled":true}"#,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("organizations"),
        "missing organizations must fail to parse, got {err}"
    );
    let user: AdminUser = serde_json::from_str(
        r#"{"id":"u","email":"k@tenants.example","_status":0,"userEnabled":true,"organizations":[]}"#,
    )
    .unwrap();
    assert!(user.organizations.is_empty());
}

#[test]
fn req_prv_007_reconcile_does_not_adopt_a_user_membership() {
    let stamp = now()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let guest = row(
        "t-b",
        "user-b",
        "k-b@tenants.example",
        &stamp,
        TenantStatus::Invited,
    );
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![guest],
    };
    let mut guest_user = lifecycle::user(
        "user-b",
        "k-b@tenants.example",
        STATUS_ENABLED,
        true,
        &["org-a"],
    );
    // Vaultwarden 1.37.5 `MembershipType::User`.
    guest_user.organizations[0].membership_type = 2;
    let mut mock = Mock {
        users: vec![guest_user],
        calls: Vec::new(),
    };
    let findings = reconcile(
        &mut mock,
        &mut ledger,
        now(),
        Duration::from_secs(24 * 60 * 60),
        Duration::from_secs(60 * 60),
    )
    .unwrap();
    assert!(findings.iter().any(|finding| {
        finding.code == FindingCode::TenantForeignOrg && finding.user_id == "user-b"
    }));
    assert_eq!(ledger.tenants[0].org_id, None);
    assert_eq!(ledger.tenants[0].status, TenantStatus::Invited);
}

#[test]
fn req_prv_007_reconcile_does_not_adopt_an_org_another_user_already_belongs_to() {
    let stamp = now()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    // B is listed first so a ledger-only check would let B claim org-a
    // before A is recorded. Neither row has an org id yet.
    let guest = row(
        "t-b",
        "user-b",
        "k-b@tenants.example",
        &stamp,
        TenantStatus::Invited,
    );
    let owner = row(
        "t-a",
        "user-a",
        "k-a@tenants.example",
        &stamp,
        TenantStatus::Invited,
    );
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![guest, owner],
    };
    let mut mock = Mock {
        users: vec![
            lifecycle::user(
                "user-a",
                "k-a@tenants.example",
                STATUS_ENABLED,
                true,
                &["org-a"],
            ),
            lifecycle::user(
                "user-b",
                "k-b@tenants.example",
                STATUS_ENABLED,
                true,
                &["org-a"],
            ),
        ],
        calls: Vec::new(),
    };
    let findings = reconcile(
        &mut mock,
        &mut ledger,
        now(),
        Duration::from_secs(24 * 60 * 60),
        Duration::from_secs(60 * 60),
    )
    .unwrap();
    assert!(findings.iter().any(|finding| {
        finding.code == FindingCode::TenantForeignOrg && finding.user_id == "user-b"
    }));
    assert!(findings.iter().any(|finding| {
        finding.code == FindingCode::TenantForeignOrg && finding.user_id == "user-a"
    }));
    assert_eq!(ledger.tenants[0].org_id, None);
    assert_eq!(ledger.tenants[1].org_id, None);
}

#[test]
fn req_prv_007_delete_removes_a_failed_provision_user_with_no_org() {
    let tenant = row(
        "t",
        "u",
        "k-u@tenants.example",
        &now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
        TenantStatus::Invited,
    );
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![tenant],
    };
    let mut mock = Mock {
        users: vec![lifecycle::user(
            "u",
            "k-u@tenants.example",
            STATUS_ENABLED,
            true,
            &[],
        )],
        calls: Vec::new(),
    };
    let outcome = delete_tenant(&mut mock, &mut ledger, "k-u@tenants.example", now()).unwrap();
    assert_eq!(outcome, DeleteOutcome::Deleted);
    assert_eq!(
        mock.calls,
        vec!["disable:u".to_owned(), "delete_user:u".to_owned()]
    );
    assert!(mock.users.is_empty());
    assert_eq!(ledger.tenants[0].status, TenantStatus::Deleted);
}

#[test]
fn req_prv_007_delete_refuses_org_unrecorded_when_the_user_has_an_org() {
    let tenant = row(
        "t",
        "u",
        "k-u@tenants.example",
        &now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
        TenantStatus::Invited,
    );
    let mut ledger = Ledger {
        version: 1,
        tenants: vec![tenant],
    };
    let mut mock = Mock {
        users: vec![lifecycle::user(
            "u",
            "k-u@tenants.example",
            STATUS_ENABLED,
            true,
            &["org-u"],
        )],
        calls: Vec::new(),
    };
    let err = delete_tenant(&mut mock, &mut ledger, "k-u@tenants.example", now()).unwrap_err();
    assert_eq!(err.to_string(), "org_unrecorded");
    assert!(mock.calls.is_empty());
    assert_eq!(mock.users.len(), 1);
    assert_eq!(ledger.tenants[0].status, TenantStatus::Invited);
}

#[test]
fn req_prv_006_delete_refuses_a_user_the_ledger_never_recorded() {
    let mut ledger = Ledger::default();
    let mut mock = Mock {
        users: vec![lifecycle::user(
            "stranger",
            "other@tenants.example",
            STATUS_ENABLED,
            true,
            &["org"],
        )],
        calls: Vec::new(),
    };
    let err = delete_tenant(&mut mock, &mut ledger, "other@tenants.example", now()).unwrap_err();
    assert_eq!(err.to_string(), "unknown_user");
    assert!(mock.calls.is_empty());
    assert_eq!(mock.users.len(), 1);
}

#[test]
fn req_prv_001_token_file_perms_and_broker_tree_excludes_the_operator() {
    let dir = tempfile_dir();
    let loose = dir.join("loose");
    fs::write(&loose, "canary-admin-token-value\n").unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        read_admin_token(&loose),
        Err(OpError::AdminTokenFilePerms)
    ));
    let tight = dir.join("tight");
    fs::write(&tight, "canary-admin-token-value\n").unwrap();
    fs::set_permissions(&tight, fs::Permissions::from_mode(0o600)).unwrap();
    let token = read_admin_token(&tight).unwrap();
    assert_eq!(token.as_str(), "canary-admin-token-value");

    // Comments may name the operator crate to say it stays out. The
    // instructions that build and copy the image must not.
    let dockerfile = include_str!("../../../Dockerfile");
    let instructions: String = dockerfile
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(instructions.contains("-p kharond -p kharon-cli"));
    assert!(!instructions.contains("kharon-operator"));
    assert!(!instructions.contains("kharon-vwkeygen"));
    let kharond = include_str!("../../kharond/Cargo.toml");
    assert!(!kharond.contains("kharon-operator"));
    assert!(!kharond.contains("kharon-vwkeygen"));
    assert!(!kharond.contains("kharon-vaulturl"));
    let cli = include_str!("../../kharon-cli/Cargo.toml");
    assert!(!cli.contains("kharon-operator"));
}

#[test]
fn req_prv_001_login_does_not_return_the_canary() {
    let canary = "canary-admin-token-value";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf);
        let html = format!("<input name=\"admin_token\" value=\"{canary}\">");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = sock.write_all(resp.as_bytes());
    });
    let err = HttpAdmin::connect(
        &format!("http://127.0.0.1:{port}"),
        zeroize::Zeroizing::new(canary.to_owned()),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "admin_token_plaintext");
    assert!(!err.to_string().contains(canary));
}

fn row(tenant: &str, user: &str, address: &str, invited_at: &str, status: TenantStatus) -> Tenant {
    Tenant {
        tenant_id: tenant.to_owned(),
        user_id: user.to_owned(),
        address: address.to_owned(),
        invited_at: invited_at.to_owned(),
        status,
        org_id: None,
        closed_at: None,
    }
}

fn tempfile_dir() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "kharon-operator-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&path).unwrap();
    path
}
