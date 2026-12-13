//! Daemon assembly (#14): config → hardened process → locked broker →
//! bound agent API and/or public ingress listeners.
//!
//! [`start`] does everything that can fail before the first request,
//! in an order chosen so that a listening socket implies a fully
//! assembled, locked broker:
//!
//! 1. An agent listener must be configured: `[api] listen` (the daemon
//!    never picks an address; REQ-DEP-006 refused wildcards at config
//!    load) or `[public_ingress]` (#210: with no `[api]` the daemon
//!    runs with the agent API off and agents reach `POST /mcp` there).
//! 2. The audit checkpoint sink must be resolvable: local-only, or
//!    the off-host ntfy sink on `[audit].checkpoint_ntfy` when set,
//!    else on `[approval].ntfy` (REQ-AUD-002, #127, #302; the loader
//!    already refuses off-host mode with no ntfy channel, and
//!    [`start`] fails closed if the sink cannot be built, e.g. an
//!    unreadable ntfy token file).
//! 3. Process hardening: `harden_process()` (REQ-MEM-001), then
//!    `lock_memory()` when `require_mlock` is set (REQ-MEM-002; the
//!    lock module asks for this at startup so the master password is
//!    locked from the moment it is typed). Either failing refuses
//!    startup.
//! 4. Agent token store (REQ-API-003; production parameter floor).
//! 5. Audit log under `<data_dir>/audit` (REQ-AUD-001), exclusive.
//! 6. Lock controller, **locked** (REQ-MEM-005), with its
//!    transitions wired to the audit log (REQ-AUD-003). In export
//!    mode the startup [`ExportFile`] is loaded here, once, and
//!    kept for every unlock (REQ-EXP-004 load-once: re-reading the
//!    file at unlock would let a replaced file take effect without
//!    a restart).
//! 7. REQ-CRY-008 dedicated-org preflight, sync mode only
//!    ([`startup_scope_check`]), before any listener is bound. A
//!    reachable account that can see another org or an item outside
//!    `organization_id` refuses startup with
//!    [`StartupError::ScopeTooBroad`] and nothing listens. An
//!    unreachable server logs a warning and startup continues; the
//!    same check still runs inside unlock and every sync before
//!    those succeed.
//! 8. Fill backend: each agent's `cdp` endpoint (REQ-API-008). No
//!    browser I/O here: an agent's connection and browser context
//!    (REQ-ARCH-005) are made by its first fill, so startup does not
//!    depend on the browser being reachable.
//! 9. Owner socket (issue #11): the unix-socket unlock channel
//!    ([`crate::owner`]) is bound under `data_dir`. When `[owner_ui]`
//!    is set, that loopback listener also serves ntfy redeem
//!    (`/owner/approve/<token>`, `/owner/deny/<token>`; REQ-DEP-006,
//!    #136). The agent API listener (when `[api]` is set) is bound last
//!    and leaves those paths unrouted; with no `[api]` the public
//!    ingress is last.
//! 10. Public ingress (#198), when `[public_ingress]` is set: a
//!     separate listener for a public edge (cloudflared) that serves
//!     `POST /mcp` only ([`crate::api::public`]). It is bound just
//!     before the agent API, and is the last listener bound when there
//!     is no `[api]`.
//!
//! [`Daemon::run`] serves until the shutdown future resolves; dropping
//! the broker drops the lock controller, which zeroizes any session.
//! In `mode = "sync"` every unlock also starts the REQ-CRY-009 live
//! sync ([`live_sync`]: poll ≤ 5 min plus notifications-hub push,
//! applied in place, ending with the session). The REQ-API-007 clock
//! probe ([`clock_probe`]) runs in the background and does not block
//! startup. The scope preflight does contact the server, but only a
//! measured too-broad scope refuses startup; an unreachable server
//! does not.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::{TcpListener, UnixListener};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::api::core::{Broker, FillSync, SyncFetch, VaultView};
use crate::api::fill::{ConnectingCdpBackend, FillPolicy};
use crate::api::http;
use crate::api::token::{TokenStore, TokenStoreError};
use crate::api::{Channel, GrantError, GrantScope, GrantTerms};
use crate::audit::{
    AuditConfig as LogConfig, AuditLog, CheckpointSink, Entry, Event, FileCheckpointSink,
    NtfyCheckpointSink, OpenError,
};
use crate::config::{BitwardenConfig, Config, Source};
use crate::export::{ExportError, ExportFile, ExportSession};
use crate::lock::{
    HardeningError, LockController, LockPolicy, LockReason, MemoryHardening, SystemClock,
    UnlockError,
};
use crate::owner::{ApproveArgs, OwnerFailure, OwnerOps};
use crate::sync::wire::SyncResponse;
use crate::sync::{
    HubStatus, LiveSync, SecretField, SyncClient, SyncError, SyncOutcome, Vault, run_push,
};
use crate::totp::{SkewPolicy, SkewVerdict};

/// `sysexits.h` `EX_CONFIG`: a configuration refusal.
pub const EX_CONFIG: u8 = 78;
/// `sysexits.h` `EX_OSERR`: the OS refused hardening.
pub const EX_OSERR: u8 = 71;
/// `sysexits.h` `EX_CANTCREAT`: state under `data_dir` unusable.
pub const EX_CANTCREAT: u8 = 73;
/// `sysexits.h` `EX_UNAVAILABLE`: the listen address cannot be bound.
pub const EX_UNAVAILABLE: u8 = 69;

/// The daemon's broker type: daemon session, wall clock.
pub type DaemonBroker = Broker<DaemonSession, SystemClock>;

/// The session a daemon unlock produces, by source mode. Behind
/// the API's [`VaultView`] seam both modes look identical; dropping
/// either variant wipes its key material (REQ-MEM-003).
pub enum DaemonSession {
    /// `mode = "sync"`: a live-synced Vaultwarden session. Boxed:
    /// `LiveSync` is over a kilobyte and the export variant is not.
    Sync(Box<LiveSync>),
    /// `mode = "export"`: the startup export file's snapshot.
    Export(ExportSession),
}

impl ZeroizeOnDrop for DaemonSession {}

impl VaultView for DaemonSession {
    fn vault(&self) -> &Vault {
        match self {
            Self::Sync(s) => s.vault(),
            Self::Export(s) => s.vault(),
        }
    }

    fn decrypt_secret(
        &self,
        item_id: &str,
        field: SecretField,
    ) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        match self {
            Self::Sync(s) => VaultView::decrypt_secret(&**s, item_id, field),
            Self::Export(s) => VaultView::decrypt_secret(s, item_id, field),
        }
    }

    fn is_stale(&self, now: tokio::time::Instant) -> bool {
        match self {
            Self::Sync(s) => s.is_stale(now),
            Self::Export(_) => false,
        }
    }

    fn apply_sync(&mut self, sync: &SyncResponse) -> Result<SyncOutcome, SyncError> {
        match self {
            Self::Sync(s) => s.apply(sync),
            // Never stale, so never asked.
            Self::Export(_) => Ok(SyncOutcome::Synced),
        }
    }
}

/// SPEC §8 fill-time re-sync source (issue #100), sync mode only: a
/// fresh client per fetch, built as an unlock builds one, and
/// dropped with its access token once the payload is in. Only used
/// when the vault is already past the 5-minute bound, i.e. the
/// background poll has been failing, so the extra login is rare.
struct DaemonFillSync(Box<BitwardenConfig>);

impl FillSync for DaemonFillSync {
    fn fetch(&self) -> SyncFetch<'_> {
        Box::pin(async move {
            let result = match self.0.sync_client() {
                Ok(mut client) => client.sync().await,
                Err(_) => Err(SyncError::ApiKey("fill-time sync client")),
            };
            if let Err(e) = &result {
                // Fixed-text errors only (no secrets in `SyncError`).
                eprintln!("kharond: warning: fill-time re-sync failed ({e}); fill refused");
            }
            result
        })
    }
}

/// Where an unlock gets its session (the daemon's half of the
/// source config, with everything unlock needs kept from startup).
enum UnlockSource {
    /// Sync mode: build a fresh client per unlock. Boxed for the
    /// same size reason as [`DaemonSession::Sync`].
    Sync(Box<BitwardenConfig>),
    /// Export mode: the startup [`ExportFile`], loaded **once** in
    /// [`start`] and used for every unlock (REQ-EXP-004 load-once).
    Export(Arc<ExportFile>),
}

/// The daemon's [`OwnerOps`]: unlock / lock / status against the
/// broker's lock controller, following the lock module's ordering
/// (network before the controller, derivation inside its closure,
/// on a blocking thread — never holding the controller's
/// `std::sync::Mutex` across an `.await`). Lock and status run
/// through `spawn_blocking` too (PR #81 review carry-over): they
/// take the same controller mutex an unlock's KDF holds, so on a
/// runtime worker a `kharon status` during an Argon2id unlock
/// would park that worker for the whole derivation.
struct DaemonOwner {
    broker: Arc<DaemonBroker>,
    source: UnlockSource,
    /// The current unlock's background sync task (REQ-CRY-009), if
    /// any. Replaced on every sync-mode unlock; it also ends by
    /// itself once its session is gone.
    sync_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Owner web UI, when `[owner_ui]` is configured (REQ-APR-005).
    /// `passkey_enroll` mints into this; absent → `unknown_op`.
    owner_ui: Option<Arc<crate::owner_ui::OwnerUi>>,
    /// Configured agent ids, for the `status` reply's attachment
    /// report (#406): an agent is attached when the broker holds a
    /// live connector session for it.
    agent_ids: Vec<String>,
}

impl DaemonOwner {
    /// REQ-CRY-009: start the live sync for the session just
    /// installed. The session is identified by its unlock instant
    /// (the controller's `unlocked_at`), so the task stops when that
    /// session is locked even if a later unlock installs another.
    /// A client that cannot be built (config was validated at
    /// startup, so this is not expected) leaves the session without
    /// live sync, and says so.
    fn start_live_sync(&self, bw: &BitwardenConfig) {
        let generation = {
            let lock = self
                .broker
                .lock_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            lock.unlocked_at()
        };
        let Some(generation) = generation else {
            return;
        };
        let client = match bw.sync_client() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("kharond: warning: live sync disabled for this unlock: {e}");
                return;
            }
        };
        let task = tokio::spawn(live_sync(
            Arc::clone(&self.broker),
            client,
            generation,
            bw.sync_policy().interval,
        ));
        let mut slot = self.sync_task.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(old) = slot.replace(task) {
            old.abort();
        }
    }

    /// Stop the background sync (daemon shutdown).
    fn stop_live_sync(&self) {
        let mut slot = self.sync_task.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(task) = slot.take() {
            task.abort();
        }
    }

    fn map_unlock_error<E>(e: UnlockError<E>) -> OwnerFailure {
        match e {
            UnlockError::AlreadyUnlocked => OwnerFailure::AlreadyUnlocked,
            UnlockError::MlockUnavailable => OwnerFailure::MlockUnavailable,
            UnlockError::Dumpable => OwnerFailure::ProcessDumpable,
            UnlockError::Audit(_) => OwnerFailure::AuditFailed,
            UnlockError::DeriveFailed(_) => OwnerFailure::UnlockFailed,
        }
    }

    /// The owner code for a failure of [`LiveSync::prepare`], the
    /// password-free network half of unlock (#243). Its REQ-CRY-008
    /// scope check runs before the password is used, so naming that
    /// refusal to the owner says nothing about the password. Every
    /// other failure stays the indistinguishable `unlock_failed`
    /// (REQ-API-006).
    fn prepare_failure(e: &crate::sync::SyncError) -> OwnerFailure {
        match e {
            crate::sync::SyncError::ScopeTooBroad { .. } => OwnerFailure::ScopeTooBroad,
            _ => OwnerFailure::UnlockFailed,
        }
    }
}

/// Why an export-mode derivation closure failed: the export
/// itself, or the `export_loaded` audit append that is part of the
/// load (kept distinct so the append maps to `audit_failed`, not
/// to the indistinguishable `unlock_failed`). Unit variants: the
/// underlying error is deliberately not carried, per REQ-API-006.
enum ExportUnlockError {
    Export,
    Audit,
}

impl OwnerOps for DaemonOwner {
    async fn unlock(&self, password: Zeroizing<String>) -> Result<(), OwnerFailure> {
        match &self.source {
            UnlockSource::Export(file) => {
                let file = Arc::clone(file);
                let broker = Arc::clone(&self.broker);
                let sha256 = file.sha256_hex().to_owned();
                tokio::task::spawn_blocking(move || {
                    let mut lock = broker
                        .lock_controller()
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    // REQ-EXP-004 / REQ-AUD-003 (PR #81 review,
                    // item 6): the `export_loaded` entry is
                    // appended INSIDE the derivation closure —
                    // after `file.unlock` succeeds, before the
                    // session is returned and installed. The
                    // controller mutex is held throughout and the
                    // lock→audit mutex order is the existing one,
                    // so there is no window where the agent API
                    // can serve a load with no audit record, and
                    // no re-acquire that could lock a *different*
                    // (concurrent) session on failure. A failed
                    // append is a derivation failure: no session
                    // is ever installed.
                    let audit_broker = Arc::clone(&broker);
                    lock.unlock(|| {
                        let session = file
                            .unlock(&password)
                            .map_err(|_| ExportUnlockError::Export)?;
                        let entry = Entry::new(Event::ExportLoaded).file_sha256(sha256.clone());
                        audit_broker
                            .append_audit(entry)
                            .map_err(|_| ExportUnlockError::Audit)?;
                        Ok(DaemonSession::Export(session))
                    })
                    .map_err(|e| match e {
                        UnlockError::AlreadyUnlocked => OwnerFailure::AlreadyUnlocked,
                        UnlockError::MlockUnavailable => OwnerFailure::MlockUnavailable,
                        UnlockError::Dumpable => OwnerFailure::ProcessDumpable,
                        UnlockError::Audit(_) => OwnerFailure::AuditFailed,
                        UnlockError::DeriveFailed(ExportUnlockError::Audit) => {
                            OwnerFailure::AuditFailed
                        }
                        UnlockError::DeriveFailed(ExportUnlockError::Export) => {
                            OwnerFailure::UnlockFailed
                        }
                    })
                })
                .await
                .map_err(|_| OwnerFailure::UnlockFailed)?
            }
            UnlockSource::Sync(bw) => {
                // Network first, with no password involved:
                // prelogin + sync + the REQ-CRY-008 scope check.
                let client = bw.sync_client().map_err(|_| OwnerFailure::UnlockFailed)?;
                let prepared = LiveSync::prepare(client, bw.scope(), bw.sync_policy())
                    .await
                    .map_err(|e| Self::prepare_failure(&e))?;
                let broker = Arc::clone(&self.broker);
                tokio::task::spawn_blocking(move || {
                    let mut lock = broker
                        .lock_controller()
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    lock.unlock(|| {
                        prepared
                            .derive(&password)
                            .map(|s| DaemonSession::Sync(Box::new(s)))
                    })
                    .map_err(Self::map_unlock_error)
                })
                .await
                .map_err(|_| OwnerFailure::UnlockFailed)??;
                self.broker.reset_rollback_guard();
                self.start_live_sync(bw);
                Ok(())
            }
        }
    }

    async fn lock(&self) -> bool {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || {
            let mut lock = broker
                .lock_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            lock.lock(LockReason::Manual)
        })
        .await
        .unwrap_or(false)
    }

    fn owner_ui_without_edge_address(&self) -> Option<u64> {
        self.owner_ui
            .as_ref()
            .filter(|ui| ui.is_public())
            .map(|ui| ui.requests_without_edge_address())
    }

    fn attached_agents(&self) -> Vec<crate::owner::AgentAttachment> {
        self.agent_ids
            .iter()
            .map(|id| crate::owner::AgentAttachment {
                id: id.clone(),
                since: self.broker.connector_session_since(id),
                wire: self.broker.connector_session_wire_version(id),
            })
            .collect()
    }

    async fn is_locked(&self) -> bool {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || {
            let mut lock = broker
                .lock_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            // Run the expiry check so an expired session reports locked.
            lock.poll();
            lock.is_locked()
        })
        .await
        // A panicked blocking task must not read as "unlocked".
        .unwrap_or(true)
    }

    async fn auth_failed(&self, detail: &'static str) {
        // `owner_auth_fail` (SPEC §7's event list, REQ-AUD-003):
        // fixed detail codes only (`peer_uid`, `unlock_failed`),
        // best effort — the refusal it records stands either way.
        let entry = Entry::new(Event::OwnerAuthFail)
            .channel("owner")
            .detail_code(detail);
        let _ = self.broker.append_audit(entry);
    }

    async fn approve(&self, args: ApproveArgs) -> Result<String, OwnerFailure> {
        // Broker grant ops are sync and append audit (file IO):
        // spawn_blocking, like lock/status (PR #81 carry-over).
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || {
            let Some(req) = broker.grant_request(&args.request_id) else {
                return Err(OwnerFailure::NotFound);
            };
            let scope = match &args.scope_collection {
                Some(c) => GrantScope::Collection(c.clone()),
                None => GrantScope::Item(req.item_id.clone()),
            };
            let terms = GrantTerms {
                scope,
                kind: args.kind.unwrap_or(crate::config::GrantKind::Once),
                ttl: args.ttl_s.map(std::time::Duration::from_secs),
                max_uses: args.max_uses,
            };
            broker
                .approve_grant_request(&args.request_id, &terms, Channel::Cli)
                .map(|view| view.id)
                .map_err(map_grant_error)
        })
        .await
        // A panicked blocking task is an internal failure; the
        // audit-failed code is the closest fixed code (the grant
        // state is unknown, so approval must not be reported).
        .map_err(|_| OwnerFailure::AuditFailed)?
    }

    async fn deny(&self, request_id: String) -> Result<(), OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || {
            broker
                .deny_grant_request(&request_id, Channel::Cli)
                .map(|_| ())
                .map_err(map_grant_error)
        })
        .await
        .map_err(|_| OwnerFailure::AuditFailed)?
    }

    async fn pending_grants(&self) -> Vec<crate::api::ApprovalPrompt> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || {
            broker
                .pending_grant_requests()
                .iter()
                .filter_map(|r| broker.approval_prompt(r))
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    async fn passkey_enroll(&self) -> Result<Zeroizing<String>, OwnerFailure> {
        // The append is file I/O, and it happens before the code
        // exists (#249): a failed append returns `audit_failed` and
        // mints nothing. A panicked blocking task is the same refusal
        // — the code must not be reported if the entry's fate is unknown.
        let Some(ui) = self.owner_ui.clone() else {
            return Err(OwnerFailure::Unsupported);
        };
        tokio::task::spawn_blocking(move || ui.mint_enroll_token())
            .await
            .map_err(|_| OwnerFailure::AuditFailed)?
            .map_err(|_| OwnerFailure::AuditFailed)
    }

    async fn passkey_list(&self) -> Result<Vec<crate::owner::PasskeyRow>, OwnerFailure> {
        let Some(ui) = self.owner_ui.clone() else {
            return Err(OwnerFailure::Unsupported);
        };
        tokio::task::spawn_blocking(move || ui.list_passkeys(crate::owner_ui::PasskeyChannel::Cli))
            .await
            .map_err(|_| OwnerFailure::AuditFailed)?
            .map_err(map_passkey_error)
    }

    async fn passkey_remove(&self, id: String) -> Result<(), OwnerFailure> {
        let Some(ui) = self.owner_ui.clone() else {
            return Err(OwnerFailure::Unsupported);
        };
        tokio::task::spawn_blocking(move || {
            ui.remove_passkey(crate::owner_ui::PasskeyChannel::Cli, &id)
        })
        .await
        .map_err(|_| OwnerFailure::AuditFailed)?
        .map_err(map_passkey_error)
    }

    async fn revoke_grant(&self, grant_id: String) -> Result<bool, OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || {
            broker
                .revoke_grant(&grant_id, crate::api::grant::Channel::Cli)
                .map_err(map_grant_error)
        })
        .await
        .map_err(|_| OwnerFailure::AuditFailed)?
    }

    async fn revoke_agent(&self, agent_id: String) -> Result<usize, OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || broker.revoke_agent(&agent_id).map_err(map_grant_error))
            .await
            .map_err(|_| OwnerFailure::AuditFailed)?
    }

    async fn unsuspend(&self, agent_id: String) -> Result<(), OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || {
            broker
                .unsuspend_agent(&agent_id, crate::api::grant::Channel::Cli)
                .map_err(map_grant_error)
        })
        .await
        .map_err(|_| OwnerFailure::AuditFailed)?
    }

    async fn panic_lock(&self) -> Result<(), OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        // No sealed-token invalidation here (#252): the broker's
        // panic hook does it (registered in `bind_owner_ui`). The
        // hook still runs if this future is dropped mid-await —
        // dropping the join handle detaches the blocking task, so
        // the panic (and its hooks) runs to the end regardless.
        tokio::task::spawn_blocking(move || broker.panic_lock().map_err(map_grant_error))
            .await
            .unwrap_or(Err(OwnerFailure::AuditFailed))
    }
    async fn teach_import(
        &self,
        method: kharon_recording::LoginMethod,
        flags: crate::teach::ImportFlags,
    ) -> Result<crate::teach::Entry, OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || broker.teach_import(method, flags))
            .await
            .map_err(|_| OwnerFailure::AuditFailed)?
            .map_err(OwnerFailure::from)
    }

    async fn teach_list(&self) -> Result<Vec<crate::teach::Entry>, OwnerFailure> {
        self.broker.teach_list().map_err(OwnerFailure::from)
    }

    async fn teach_show(&self, domain: String) -> Result<crate::teach::Entry, OwnerFailure> {
        self.broker.teach_show(&domain).map_err(OwnerFailure::from)
    }

    async fn teach_override(
        &self,
        domain: String,
        step: u32,
        selector: String,
    ) -> Result<crate::teach::Entry, OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || broker.teach_override(&domain, step, &selector))
            .await
            .map_err(|_| OwnerFailure::AuditFailed)?
            .map_err(OwnerFailure::from)
    }

    async fn teach_clear_stale(&self, domain: String) -> Result<crate::teach::Entry, OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || broker.teach_clear_stale(&domain))
            .await
            .map_err(|_| OwnerFailure::AuditFailed)?
            .map_err(OwnerFailure::from)
    }

    async fn teach_remove(&self, domain: String) -> Result<crate::teach::Entry, OwnerFailure> {
        let broker = Arc::clone(&self.broker);
        tokio::task::spawn_blocking(move || broker.teach_remove(&domain))
            .await
            .map_err(|_| OwnerFailure::AuditFailed)?
            .map_err(OwnerFailure::from)
    }
}

/// Map a broker grant refusal onto the owner channel's fixed codes.
fn map_grant_error(e: GrantError) -> OwnerFailure {
    match e {
        GrantError::NotFound => OwnerFailure::NotFound,
        GrantError::NotPending => OwnerFailure::NotPending,
        GrantError::StandingDisabled => OwnerFailure::StandingDisabled,
        GrantError::InvalidTerms(_) => OwnerFailure::InvalidTerms,
        GrantError::AuditFailed => OwnerFailure::AuditFailed,
    }
}

/// Map a passkey list/remove refusal onto the owner socket's codes.
fn map_passkey_error(e: crate::owner_ui::PasskeyOpError) -> OwnerFailure {
    use crate::owner_ui::PasskeyOpError;
    match e {
        PasskeyOpError::Audit => OwnerFailure::AuditFailed,
        PasskeyOpError::NotFound => OwnerFailure::NotFound,
        PasskeyOpError::Ambiguous => OwnerFailure::Ambiguous,
        PasskeyOpError::BadId => OwnerFailure::BadId,
        PasskeyOpError::Store => OwnerFailure::StoreFailed,
        // The socket allows removing the last passkey. This is the
        // web UI's refusal, mapped so it can never be reported as success.
        PasskeyOpError::LastPasskey => OwnerFailure::LastPasskey,
    }
}

/// Why the daemon refused to start after the config was accepted.
/// Like `ConfigError`, every variant has a stable [`code`](Self::code)
/// and no message echoes secret material.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// Neither `[api]` nor `[public_ingress]`: agents would have no way in.
    #[error(
        "no agent listener configured; set `[api] listen` (a VPN address) or `[public_ingress] listen` (the edge's loopback)"
    )]
    NoAgentListener,
    /// `audit.checkpoint_local_only = false` but neither
    /// `[audit].checkpoint_ntfy` nor `[approval].ntfy` is configured.
    /// The config loader refuses this first (`audit_no_off_host_sink`);
    /// this is defence in depth so the daemon never silently
    /// downgrades to local-only checkpoints.
    #[error(
        "audit checkpoints need an off-host sink ([approval].ntfy or \
         audit.checkpoint_ntfy) or audit.checkpoint_local_only = true"
    )]
    OffHostCheckpointNotConfigured,
    /// The off-host checkpoint sink could not be built at startup
    /// (e.g. the ntfy token file is unreadable). Fail closed rather
    /// than run with checkpoints going nowhere (REQ-AUD-002, #127).
    #[error("cannot set up off-host audit checkpoint sink: {kind}")]
    CheckpointSinkSetup {
        /// `std::io::ErrorKind` rendering. No file contents.
        kind: String,
    },
    /// The approval-prompt ntfy publisher could not be built at
    /// startup (e.g. the ntfy token file is unreadable, when
    /// `[approval].ntfy` and `[owner_ui]` are both configured). Fail
    /// closed rather than run with prompts going nowhere
    /// (REQ-APR-004, #128) — the same posture as the checkpoint sink.
    #[error("cannot set up approval ntfy publisher: {kind}")]
    ApprovalNotifierSetup {
        /// `std::io::ErrorKind` rendering. No file contents.
        kind: String,
    },
    /// `harden_process()` failed (REQ-MEM-001).
    #[error("process hardening failed: {0}")]
    Harden(HardeningError),
    /// `require_mlock = true` and `mlockall` failed (REQ-MEM-002).
    #[error("require_mlock = true but mlockall failed: {0}")]
    Mlock(HardeningError),
    /// The token store refused a hash (the config loader should have).
    #[error(transparent)]
    Tokens(#[from] TokenStoreError),
    /// `<data_dir>/audit` could not be created.
    #[error("cannot create {path}: {kind}")]
    DataDir {
        /// Directory that failed.
        path: PathBuf,
        /// `std::io::ErrorKind` rendering.
        kind: String,
    },
    /// The audit log could not be opened.
    #[error("cannot open audit log: {0}")]
    Audit(#[from] OpenError),
    /// The export file could not be loaded at startup (export
    /// mode): classification refusals keep their REQ-EXP-002 codes.
    #[error("cannot load export file: {0}")]
    Export(#[from] ExportError),
    /// The owner socket could not be bound.
    #[error("cannot bind owner socket at {path}: {kind}")]
    OwnerBind {
        /// Socket path that failed.
        path: PathBuf,
        /// `std::io::ErrorKind` rendering.
        kind: String,
    },
    /// The listen address could not be bound.
    #[error("cannot bind agent API on {addr}: {kind}")]
    Bind {
        /// Configured address.
        addr: SocketAddr,
        /// `std::io::ErrorKind` rendering.
        kind: String,
    },
    /// The owner UI listen address could not be bound.
    #[error("cannot bind owner UI on {addr}: {kind}")]
    OwnerUiBind {
        /// Configured address.
        addr: SocketAddr,
        /// `std::io::ErrorKind` rendering.
        kind: String,
    },
    /// The login-method registry under `data_dir/teach` could not be read
    /// (unreadable, group- or world-accessible, or holding an unusable
    /// method). Refused rather than started without the owner's methods.
    #[error("cannot load the login-method registry: {kind}")]
    TeachRegistry {
        /// `std::io::ErrorKind` rendering. No file contents.
        kind: String,
    },
    /// The passkey store under `data_dir/owner` could not be opened.
    #[error("cannot open owner passkey store: {kind}")]
    OwnerUiStore {
        /// `std::io::ErrorKind` rendering. No file contents.
        kind: String,
    },
    /// The owner UI's Access check could not be set up.
    #[error("cannot set up the owner UI Access check: {kind}")]
    OwnerUiAccess {
        /// `std::io::ErrorKind` rendering. No key material.
        kind: String,
    },
    /// The OAuth state file (`data_dir/oauth/state.json`) could not
    /// be loaded. With `[oauth]` set an unparseable file refuses
    /// startup (REQ-OAU-004, I2): a bad Connect state fails closed
    /// rather than forgetting every Connect.
    #[error("cannot load oauth state: {kind}")]
    OauthState {
        /// `std::io::ErrorKind` rendering. No file contents.
        kind: String,
    },
    /// A configured TLS certificate or key could not be loaded.
    #[error("tls material: {reason}")]
    TlsMaterial {
        /// Fixed-text reason.
        reason: &'static str,
    },
    /// The connector listen address could not be bound.
    #[error("cannot bind agent connector on {addr}: {kind}")]
    ConnectorBind {
        /// Configured address.
        addr: SocketAddr,
        /// `std::io::ErrorKind` rendering.
        kind: String,
    },
    /// The public-ingress listen address could not be bound (#198).
    #[error("cannot bind public ingress on {addr}: {kind}")]
    PublicIngressBind {
        /// Configured address.
        addr: SocketAddr,
        /// `std::io::ErrorKind` rendering.
        kind: String,
    },
    /// REQ-CRY-008: the kharon account can see another organization
    /// or an item outside `organization_id`. Counts only: no ids,
    /// names, or secrets. A deployment misconfiguration, so compose
    /// crash-loops on [`EX_CONFIG`] with this as the last log line.
    #[error(
        "ScopeTooBroad: account sees {other_orgs} other organization(s) and {outside_items} item(s) outside organization_id"
    )]
    ScopeTooBroad {
        /// Organizations in the profile other than `organization_id`.
        other_orgs: usize,
        /// Ciphers that are personal or belong to another organization.
        outside_items: usize,
    },
}

/// Path B accept task plus the hub the CDP backend dials through.
struct ConnectorRuntime {
    /// The raw listener's accept loop, when `[connector] listen` is set.
    task: Option<tokio::task::JoinHandle<()>>,
    addr: Option<SocketAddr>,
    hub: Arc<crate::connector::Hub>,
    /// The `/connector` WebSocket entry, when `websocket = true` (#199).
    ws: Option<Arc<crate::connector::WsEntry>>,
}

/// The startup line for the public-ingress listener. `tls` says how it
/// listens; `ws` adds `GET /connector` when the WebSocket connector is on.
pub fn public_ingress_line(addr: SocketAddr, tls: bool, ws: bool) -> String {
    let tls = if tls { "TLS" } else { "plain HTTP, loopback" };
    let routes = if ws {
        "POST /mcp and GET /connector"
    } else {
        "POST /mcp only"
    };
    format!("kharond: public ingress listening on {addr} ({tls}; {routes})")
}

#[cfg(test)]
mod public_ingress_line_tests {
    use super::public_ingress_line;

    #[test]
    fn names_get_connector_only_when_it_is_served() {
        let addr = "127.0.0.1:8790".parse().unwrap();
        assert_eq!(
            public_ingress_line(addr, false, false),
            "kharond: public ingress listening on 127.0.0.1:8790 (plain HTTP, loopback; POST /mcp only)"
        );
        assert_eq!(
            public_ingress_line(addr, false, true),
            "kharond: public ingress listening on 127.0.0.1:8790 (plain HTTP, loopback; POST /mcp and GET /connector)"
        );
        assert!(
            public_ingress_line(addr, true, true).contains("(TLS; POST /mcp and GET /connector)")
        );
    }
}

impl StartupError {
    /// Stable machine-readable code, printed by the daemon on refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoAgentListener => "no_agent_listener",
            Self::OffHostCheckpointNotConfigured => "audit_off_host_not_configured",
            Self::CheckpointSinkSetup { .. } => "audit_checkpoint_sink_setup",
            Self::ApprovalNotifierSetup { .. } => "approval_notifier_setup",
            Self::Harden(_) => "harden_failed",
            Self::Mlock(_) => "mlock_failed",
            Self::Tokens(_) => "token_store",
            Self::DataDir { .. } => "data_dir",
            Self::Audit(_) => "audit_open",
            Self::Export(e) => e.code(),
            Self::OwnerBind { .. } => "owner_bind",
            Self::Bind { .. } => "bind",
            Self::OwnerUiBind { .. } => "owner_ui_bind",
            Self::OwnerUiStore { .. } => "owner_ui_store",
            Self::TeachRegistry { .. } => "teach_registry",
            Self::OwnerUiAccess { .. } => "owner_ui_access",
            Self::OauthState { .. } => "oauth_state",
            Self::TlsMaterial { .. } => "tls_material",
            Self::ConnectorBind { .. } => "connector_bind",
            Self::PublicIngressBind { .. } => "public_ingress_bind",
            Self::ScopeTooBroad { .. } => "scope_too_broad",
        }
    }

    /// Process exit status (`sysexits.h`).
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::NoAgentListener
            | Self::OffHostCheckpointNotConfigured
            | Self::CheckpointSinkSetup { .. }
            | Self::ApprovalNotifierSetup { .. }
            | Self::Tokens(_) => EX_CONFIG,
            Self::Harden(_) | Self::Mlock(_) => EX_OSERR,
            Self::Export(_) => EX_CONFIG,
            Self::DataDir { .. }
            | Self::Audit(_)
            | Self::OwnerBind { .. }
            | Self::OwnerUiStore { .. }
            | Self::TeachRegistry { .. } => EX_CANTCREAT,
            Self::Bind { .. }
            | Self::OwnerUiBind { .. }
            | Self::ConnectorBind { .. }
            | Self::PublicIngressBind { .. } => EX_UNAVAILABLE,
            Self::TlsMaterial { .. }
            | Self::OwnerUiAccess { .. }
            | Self::ScopeTooBroad { .. }
            | Self::OauthState { .. } => EX_CONFIG,
        }
    }
}

/// The config checks [`start`] adds on top of the loader, without
/// side effects: what `kharond --check` runs after `load_for_startup`.
///
/// Returns the configured `[api]` address, or `None` when the agent API
/// is off and agents arrive only through `[public_ingress]` (#210).
pub fn check(cfg: &Config) -> Result<Option<SocketAddr>, StartupError> {
    if cfg.api.is_none() && cfg.public_ingress.is_none() {
        return Err(StartupError::NoAgentListener);
    }
    // REQ-AUD-002 (#127): off-host checkpoints are served by the ntfy
    // sink; the loader already guarantees the channel exists in this
    // mode, and `--check` must not read the token file or touch the
    // network, so presence is all that is verified here. Sink
    // construction (fail-closed) happens in `start`.
    if !cfg.audit.checkpoint_local_only && cfg.checkpoint_ntfy().is_none() {
        return Err(StartupError::OffHostCheckpointNotConfigured);
    }
    Ok(cfg.api.as_ref().map(|a| a.listen))
}

/// REQ-CRY-008 (#245): API-key scope check, before any listener is
/// bound. `ScopeTooBroad` refuses startup. An unreachable server (or
/// any result that is not a measured too-broad scope) logs a warning
/// and lets startup continue — a Vaultwarden outage must not
/// crash-loop the broker. Unlock (`LiveSync::prepare`) and every
/// sync still run the check before they succeed: a too-broad scope
/// refuses that unlock (`scope_too_broad` / audit `owner_auth_fail`),
/// and a widening after unlock locks with audit `scope_widened`.
///
/// `--check` does not call this. It must not touch the network.
async fn startup_scope_check(bw: &BitwardenConfig) -> Result<(), StartupError> {
    let mut client = match bw.sync_client() {
        Ok(client) => client,
        Err(e) => {
            warn_scope_check_skipped(&format!("cannot build the sync client ({e})"));
            return Ok(());
        }
    };
    match crate::sync::preflight(&mut client, &bw.organization_id, bw.allow_extra_orgs).await {
        Ok(()) => Ok(()),
        Err(SyncError::ScopeTooBroad {
            other_orgs,
            outside_items,
        }) => Err(StartupError::ScopeTooBroad {
            other_orgs,
            outside_items,
        }),
        Err(e) if scope_check_unreachable(&e) => {
            warn_scope_check_skipped(&format!("the Bitwarden server is unreachable ({e})"));
            Ok(())
        }
        Err(e) => {
            // The server answered, but not with a measured too-broad
            // scope (auth, missing org, malformed payload). Do not
            // invent a ScopeTooBroad; unlock still refuses one.
            warn_scope_check_skipped(&format!("the scope check did not complete ({e})"));
            Ok(())
        }
    }
}

/// Transport, TLS, and 5xx: the scope was not measured. A proxy in
/// front of a down Vaultwarden answers 502/503, which must not block
/// startup any more than a refused connection does.
fn scope_check_unreachable(err: &SyncError) -> bool {
    match err {
        SyncError::Transport(_) | SyncError::Tls(_) => true,
        SyncError::Status { status, .. } if *status >= 500 => true,
        _ => false,
    }
}

fn warn_scope_check_skipped(why: &str) {
    eprintln!(
        "kharond: warning: REQ-CRY-008 startup scope check skipped ({why}). \
         Starting anyway; the check runs before the first unlock or sync succeeds. \
         A too-broad scope still refuses unlock, and a widening locks with scope_widened."
    );
}

/// An assembled daemon: locked broker plus bound listeners.
pub struct Daemon {
    /// The agent API listener and its resolved address; `None` when
    /// there is no `[api]` (#210).
    listener: Option<(TcpListener, SocketAddr)>,
    /// Set when the agent API speaks TLS (path B, and path A if configured).
    api_tls: Option<Arc<rustls::ServerConfig>>,
    /// Path B accept loop, if any agent uses `via = agent_connector`.
    connector: Option<ConnectorRuntime>,
    broker: Arc<DaemonBroker>,
    clock: Option<SyncClient>,
    owner_listener: UnixListener,
    owner_ops: Arc<DaemonOwner>,
    owner_path: PathBuf,
    /// Bound owner UI, when `[owner_ui]` is set (REQ-APR-005).
    owner_ui: Option<(TcpListener, Arc<crate::owner_ui::OwnerUi>)>,
    owner_ui_addr: Option<SocketAddr>,
    owner_ui_origin: Option<String>,
    owner_ui_public: bool,
    /// Bound public-ingress listener, when `[public_ingress]` is set
    /// (#198), with its TLS config when it speaks TLS.
    public_ingress: Option<PublicIngressRuntime>,
}

/// `[public_ingress]` bound at startup (#198).
struct PublicIngressRuntime {
    /// `[public_ingress] public_host`: the one `Host` served (#208).
    public_host: Option<Arc<str>>,
    /// Peers besides loopback that may set `CF-Connecting-IP`.
    trusted_proxies: Arc<[std::net::IpAddr]>,
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    addr: SocketAddr,
}

/// Assemble the daemon (see the module docs for the order). Must run
/// inside a tokio runtime (it binds a tokio listener).
pub async fn start(
    cfg: &Config,
    hardening: Box<dyn MemoryHardening>,
) -> Result<Daemon, StartupError> {
    let listen = check(cfg)?;

    hardening.harden_process().map_err(StartupError::Harden)?;
    if cfg.memory.require_mlock {
        hardening.lock_memory().map_err(StartupError::Mlock)?;
    }

    let tokens = TokenStore::from_agents(&cfg.agents, &crate::api::mcp::TOOL_NAMES)?;

    let audit_dir = cfg.data_dir.join("audit");
    create_private_dir(&audit_dir).map_err(|e| StartupError::DataDir {
        path: audit_dir.clone(),
        kind: e.kind().to_string(),
    })?;
    // REQ-AUD-002 (#127): local-only runs keep the file checkpoint
    // stream; SPEC-default runs publish checkpoints to the configured
    // ntfy topic (the off-host stream): `[audit].checkpoint_ntfy`
    // when set, so its keeper never sees approval prompts (#302),
    // else `[approval].ntfy`. Building the ntfy sink reads its token
    // file eagerly — an unreadable token refuses startup here instead
    // of silently downgrading.
    let sink: Box<dyn CheckpointSink> = if cfg.audit.checkpoint_local_only {
        Box::new(
            FileCheckpointSink::create(&audit_dir.join("checkpoints.jsonl"))
                .map_err(OpenError::Io)?,
        )
    } else {
        let ntfy = cfg
            .checkpoint_ntfy()
            .ok_or(StartupError::OffHostCheckpointNotConfigured)?;
        Box::new(
            NtfyCheckpointSink::new(&ntfy.url, &ntfy.topic, ntfy.token_file.as_deref()).map_err(
                |e| StartupError::CheckpointSinkSetup {
                    kind: e.kind().to_string(),
                },
            )?,
        )
    };
    let mut audit = AuditLog::open(
        &audit_dir,
        LogConfig {
            plaintext_item_names: cfg.audit.item_names,
            ..LogConfig::default()
        },
        sink,
    )?;
    // SPEC §8 (#130): grant requests live in memory, so the last run's
    // pending ones died with it. Record each as `abandoned` now, before
    // anything is served, from the log just verified.
    for request in crate::audit::unresolved_grant_requests(&audit_dir.join("audit.jsonl"))
        .map_err(OpenError::Io)?
    {
        audit
            .append(request.abandoned_entry())
            .map_err(OpenError::Recovery)?;
    }

    // The unlock source, assembled at startup: sync mode keeps the
    // source config (a client is built per unlock); export mode
    // loads the export file ONCE, here — every unlock uses this
    // instance, never a re-read (REQ-EXP-004 load-once).
    let source = match &cfg.source {
        Source::Sync(bw) => UnlockSource::Sync(Box::new(bw.clone())),
        Source::Export(exp) => UnlockSource::Export(Arc::new(ExportFile::load(&exp.file)?)),
    };

    let lock = LockController::new(
        LockPolicy::from((&cfg.policy, &cfg.memory)),
        SystemClock,
        hardening,
    );
    // REQ-CRY-008 (#245): judge the account before any listener
    // exists, so a too-broad scope never accepts an agent. Export
    // mode has no server to ask. An unreachable server does not
    // refuse startup; unlock and live sync still run the check.
    if let Source::Sync(bw) = &cfg.source {
        startup_scope_check(bw).await?;
    }
    let connector = bind_connector(cfg).await?;
    let api_tls = match cfg.api.as_ref().and_then(|api| api.tls.as_ref()) {
        Some(material) => Some(load_tls_material(material)?),
        None => None,
    };
    let mut cdp_backend = ConnectingCdpBackend::from_agents(&cfg.agents);
    if let Some(rt) = &connector {
        cdp_backend = cdp_backend.with_connector(Arc::clone(&rt.hub));
    }
    let broker = Broker::new(tokens, lock, Box::new(audit), cfg.policy.origin_config())
        .with_clock_skew_policy(SkewPolicy::from(&cfg.policy))
        // SPEC §5 (#20): standing grants only when `[policy]
        // allow_standing` says so.
        .with_grant_policy(crate::api::GrantPolicy::from(&cfg.policy))
        .with_rate_policy(crate::api::rate::RatePolicy::from(&cfg.policy))
        // REQ-REV-001 durability (#132): revocation and suspension
        // live in the audit log, not in memory. Fold the log just
        // verified and rebuild both into the rate limiter before
        // anything is served: a revoked token stays refused (until
        // it is rotated in config), a suspension stands until the
        // owner resets it.
        .with_durable_state(
            crate::api::revocation::DurableState::from_log(&audit_dir.join("audit.jsonl"))
                .map_err(OpenError::Io)?,
        )
        // REQ-API-009 `fill_deadline` and the fill origin policy.
        .with_fill_policy(FillPolicy::from(&cfg.policy))
        // REQ-API-008: each agent's configured CDP endpoint,
        // connected (and its browser context created, REQ-ARCH-005)
        // on its first fill or `kharon_context` call, after that
        // call's `fill_dispatch`/`context_open` entry and inside the
        // deadline. Startup does not need the browser. Path B attaches
        // the connector hub below, once the listener exists.
        .with_fill_backend(Box::new(cdp_backend));
    // REQ-OAU-001 (#228): with `[oauth]` set, the broker carries the
    // discovery `[public_ingress]` serves and the `/mcp` 401 names.
    let broker = match crate::api::oauth::Discovery::from_config(cfg) {
        Some(discovery) => broker.with_oauth(discovery),
        None => broker,
    };
    // REQ-OAU-004 (#231): with `[oauth]` set, the broker also
    // carries the OAuth token store. It is loaded here — before any
    // listener opens — and an unparseable state file refuses
    // startup (I2). The one store is shared with the owner UI's
    // token endpoints (see `bind_owner_ui`).
    let broker = match &cfg.oauth {
        Some(_) => {
            let store = crate::api::oauth_store::OauthStore::load(&cfg.data_dir).map_err(|e| {
                StartupError::OauthState {
                    kind: e.kind().to_string(),
                }
            })?;
            broker.with_oauth_store(Arc::new(store))
        }
        None => broker,
    };
    // REQ-OAU-007 (#235 slice 6): with `[connector]` set, the
    // broker reads live Connect sessions off the same hub the fill
    // backend rides: `require_browser` admits a Connect whose
    // browser is attached, and the Connections page shows it.
    let broker = match &connector {
        Some(rt) => {
            let sessions: Arc<dyn crate::connector::ConnectorSessions> = rt.hub.clone();
            broker.with_connector_sessions(sessions)
        }
        None => broker,
    };
    // REQ-APR-004 send half (#128): publish approval prompts to the
    // configured ntfy topic, with action URLs on the owner listener.
    // Needs both halves: no `[approval].ntfy` → no channel; no
    // `[owner_ui]` → the redeem routes are served nowhere, so the
    // action URLs would be dead. A configured owner port of 0 is an
    // ephemeral test address — no stable redeem base exists to
    // publish, so prompts stay unpublished in that shape. Building
    // the notifier reads its token file eagerly — an unreadable
    // token refuses startup here instead of silently never prompting.
    let redeem_base = cfg.owner_ui.as_ref().and_then(approval_redeem_base);
    let broker = match (&cfg.approval.ntfy, redeem_base) {
        (Some(ntfy), Some(redeem_base)) => {
            let notifier = crate::api::NtfyApprovalNotifier::new(
                &ntfy.url,
                &ntfy.topic,
                ntfy.token_file.as_deref(),
                redeem_base,
            )
            .map_err(|e| StartupError::ApprovalNotifierSetup {
                kind: e.kind().to_string(),
            })?;
            broker.with_approval_notifier(Arc::new(notifier))
        }
        _ => broker,
    };
    // #382: the owner's taught login methods. Loaded before any listener
    // opens; an unreadable or too-open file refuses startup.
    let teach_registry = crate::teach::TeachRegistry::load(&cfg.data_dir).map_err(|e| {
        StartupError::TeachRegistry {
            kind: e.kind().to_string(),
        }
    })?;
    let broker = broker.with_teach_registry(Arc::new(teach_registry));
    // SPEC §8: a fill against a vault older than 5 min re-syncs first.
    let broker = Arc::new(match &cfg.source {
        Source::Sync(bw) => broker.with_fill_sync(Arc::new(DaemonFillSync(Box::new(bw.clone())))),
        Source::Export(_) => broker,
    });
    // Lock/unlock transitions belong in the audit log (REQ-AUD-003).
    broker.wire_lock_audit();
    // REQ-OAU-004/-005 (#231): the OAuth store's audit appends and
    // grant cleanup run through this broker (its lifecycle shim
    // sits with the CIMD one below).
    if let Some(store) = broker.oauth_store() {
        store.set_lifecycle(Arc::new(DaemonOauthLifecycle {
            broker: Arc::clone(&broker),
            // Reuse of either refresh family ends the live connector
            // session (A3). No hub when `[connector]` is unset.
            hub: connector.as_ref().map(|rt| Arc::clone(&rt.hub)),
        }));
    }
    // #199: the connector's two audit events go through the broker's
    // synchronous append (best effort; the hub logs a failure).
    if let Some(rt) = &connector {
        let audit_broker = Arc::clone(&broker);
        rt.hub.set_audit(Arc::new(move |entry| {
            audit_broker.append_audit(entry).map_err(|_| ())
        }));
        // #235 slice 5: with `[oauth]` set, a Connect access token in the
        // hello is checked against the OAuth store (hash lookup, no
        // Argon2id permit). Without it every `kh_at_` hello is refused.
        if let Some(store) = broker.oauth_store() {
            rt.hub
                .set_connect_tokens(Arc::clone(store) as Arc<dyn crate::connector::ConnectTokens>);
        }
    }
    // REQ-API-007: the server whose `Date` the clock is checked
    // against. Building the client does no I/O; config validation has
    // already read both files, so a failure here only skips the probe.
    let clock = match &cfg.source {
        Source::Sync(bw) => bw.sync_client().ok(),
        _ => None,
    };

    let owner_path = crate::owner::socket_path(&cfg.data_dir);
    let owner_listener = crate::owner::bind(&owner_path).map_err(|e| StartupError::OwnerBind {
        path: owner_path.clone(),
        kind: e.kind().to_string(),
    })?;
    let (owner_ui, owner_ui_addr, owner_ui_origin) = bind_owner_ui(cfg, &broker).await?;
    let owner_ops = Arc::new(DaemonOwner {
        broker: Arc::clone(&broker),
        source,
        sync_task: std::sync::Mutex::new(None),
        owner_ui: owner_ui.as_ref().map(|(_, ui)| Arc::clone(ui)),
        agent_ids: cfg.agents.keys().cloned().collect(),
    });
    if let Some((_, ui)) = &owner_ui {
        // Web unlock (#131 slice 5b): the UI reaches the owner
        // socket's own unlock. `Weak`, because the owner ops already
        // hold the UI.
        ui.set_unlocker(Arc::new(DaemonUiUnlock {
            owner: Arc::downgrade(&owner_ops),
            runtime: tokio::runtime::Handle::current(),
        }));
    }

    let public_ingress = bind_public_ingress(cfg).await?;
    let listener = match listen {
        Some(listen) => {
            let bind_err = |e: io::Error| StartupError::Bind {
                addr: listen,
                kind: e.kind().to_string(),
            };
            let tcp = TcpListener::bind(listen).await.map_err(bind_err)?;
            let addr = tcp.local_addr().map_err(bind_err)?;
            Some((tcp, addr))
        }
        None => None,
    };
    Ok(Daemon {
        listener,
        api_tls,
        connector,
        broker,
        clock,
        owner_listener,
        owner_ops,
        owner_path,
        owner_ui,
        owner_ui_addr,
        owner_ui_origin,
        owner_ui_public: cfg.owner_ui.as_ref().is_some_and(|ui| ui.public),
        public_ingress,
    })
}

/// Bind `[public_ingress]` when it is configured (#198).
async fn bind_public_ingress(cfg: &Config) -> Result<Option<PublicIngressRuntime>, StartupError> {
    let Some(public) = &cfg.public_ingress else {
        return Ok(None);
    };
    let tls = match &public.tls {
        Some(material) => Some(load_tls_material(material)?),
        None => None,
    };
    let bind_err = |e: io::Error| StartupError::PublicIngressBind {
        addr: public.listen,
        kind: e.kind().to_string(),
    };
    let listener = TcpListener::bind(public.listen).await.map_err(bind_err)?;
    let addr = listener.local_addr().map_err(bind_err)?;
    Ok(Some(PublicIngressRuntime {
        public_host: public.public_host.as_deref().map(Arc::from),
        trusted_proxies: Arc::from(public.trusted_proxies.as_slice()),
        listener,
        tls,
        addr,
    }))
}

fn load_tls_material(
    material: &crate::config::TlsMaterial,
) -> Result<Arc<rustls::ServerConfig>, StartupError> {
    load_tls_material_with(material, kharon_connector::TlsVersions::Default)
}

fn load_tls_material_with(
    material: &crate::config::TlsMaterial,
    versions: kharon_connector::TlsVersions,
) -> Result<Arc<rustls::ServerConfig>, StartupError> {
    crate::config::load_tls_with(material, versions).map_err(|e| StartupError::TlsMaterial {
        reason: match e {
            crate::config::ConfigError::TlsMaterial { reason } => reason,
            _ => "unreadable certificate",
        },
    })
}

async fn bind_connector(cfg: &Config) -> Result<Option<ConnectorRuntime>, StartupError> {
    let Some(connector) = &cfg.connector else {
        return Ok(None);
    };
    let tokens = TokenStore::from_connector_agents(&cfg.agents)?;
    let hub = Arc::new(crate::connector::Hub::new(tokens));
    let (task, addr) = match connector.listen {
        Some(listen) => {
            let tls = load_tls_material(&connector.tls)?;
            let bind_err = |e: io::Error| StartupError::ConnectorBind {
                addr: listen,
                kind: e.kind().to_string(),
            };
            let listener = TcpListener::bind(listen).await.map_err(bind_err)?;
            let addr = listener.local_addr().map_err(bind_err)?;
            let accept_hub = Arc::clone(&hub);
            let task = tokio::spawn(async move {
                crate::connector::accept(listener, tls, accept_hub).await;
            });
            (Some(task), Some(addr))
        }
        None => (None, None),
    };
    let ws = if connector.websocket {
        let tls = load_tls_material_with(&connector.tls, kharon_connector::TlsVersions::Tls13Only)?;
        Some(crate::connector::WsEntry::new(Arc::clone(&hub), tls))
    } else {
        None
    };
    Ok(Some(ConnectorRuntime {
        task,
        addr,
        hub,
        ws,
    }))
}

/// Bind `[owner_ui]` when it is configured. The origin uses the
/// port the kernel actually assigned (load-bearing when the file
/// says port 0).
async fn bind_owner_ui(
    cfg: &Config,
    broker: &Arc<DaemonBroker>,
) -> Result<
    (
        Option<(TcpListener, Arc<crate::owner_ui::OwnerUi>)>,
        Option<SocketAddr>,
        Option<String>,
    ),
    StartupError,
> {
    let Some(ui_cfg) = &cfg.owner_ui else {
        return Ok((None, None, None));
    };
    let listener =
        TcpListener::bind(ui_cfg.listen)
            .await
            .map_err(|e| StartupError::OwnerUiBind {
                addr: ui_cfg.listen,
                kind: e.kind().to_string(),
            })?;
    let addr = listener
        .local_addr()
        .map_err(|e| StartupError::OwnerUiBind {
            addr: ui_cfg.listen,
            kind: e.kind().to_string(),
        })?;
    let origin = ui_cfg.origin_for_bound_port(addr.port());
    let access = ui_cfg
        .access
        .as_ref()
        .map(crate::owner_ui::access::AccessVerifier::new)
        .transpose()
        .map_err(|e| StartupError::OwnerUiAccess {
            kind: e.kind().to_string(),
        })?;
    // Fill the key cache before the first visitor (public mode only).
    if let Some(verifier) = access.as_ref().filter(|_| ui_cfg.public) {
        verifier.warm();
    }
    // REQ-OAU-001 (#228): with `[oauth]` set, this hostname is the
    // authorization server and serves its metadata. The issuer is
    // the origin the UI actually serves (after the bound-port
    // substitution above), so the metadata can never name another.
    let oauth = match (
        cfg.oauth.as_ref(),
        cfg.public_ingress
            .as_ref()
            .and_then(|p| p.public_host.as_deref()),
    ) {
        (Some(_), Some(host)) => Some(crate::owner_ui::OauthAs {
            discovery: Arc::new(crate::api::oauth::Discovery::new(origin.clone(), host)),
            // `[connector]` carries the certificate spawn requires
            // (D3). Absent, the extension grant is `invalid_target`.
            connector_configured: cfg.connector.is_some(),
        }),
        _ => None,
    };
    // REQ-OAU-002 (#229): with `[oauth]` set, the authorize endpoint
    // admits clients through this — the allow-list gate, the CIMD
    // fetch and the per-process cache. Its refusals audit through
    // the broker (DaemonCimdAudit).
    let admission = cfg.oauth.as_ref().map(|oauth| {
        Arc::new(crate::api::cimd::ClientAdmission::new(
            &oauth.clients,
            Arc::new(DaemonCimdAudit {
                broker: Arc::clone(broker),
            }),
        ))
    });
    // REQ-OAU-004 (#231): the token endpoints serve the store the
    // broker carries (loaded at startup, before this listener).
    // The side is built `unwired`: `OwnerUi::open_with` binds the
    // real code redeemer over the authorize side's own `CodeStore`
    // (#230) as it builds the UI — the store does not exist before
    // that moment (see `owner_ui::oauth_token::CodeRedeemer`).
    // Refresh and revoke never depended on the redeemer.
    let oauth_tokens = broker
        .oauth_store()
        .map(|store| crate::owner_ui::oauth_token::TokenSide::unwired(Arc::clone(store)));
    let ui = crate::owner_ui::OwnerUi::open_with(
        &cfg.data_dir,
        crate::owner_ui::OwnerUiOptions {
            rp_id: ui_cfg.rp_id.clone(),
            origin: origin.clone(),
            public: ui_cfg.public,
            access,
            oauth,
            admission,
            oauth_tokens,
        },
        Arc::new(DaemonShell {
            broker: Arc::clone(broker),
        }),
        Arc::new(DaemonUiAudit {
            broker: Arc::clone(broker),
        }),
        Arc::clone(broker) as Arc<dyn crate::owner_ui::OwnerApprovals>,
    )
    .map_err(|e| StartupError::OwnerUiStore {
        kind: e.kind().to_string(),
    })?;
    // #252: a panic ends every sealed owner-UI token in flight —
    // registered once, on the broker's panic hook, so every panic
    // path (web route, owner socket, any future one) gets it and no
    // caller does it separately. `Weak`: the UI already holds the
    // broker (its approvals backend); a strong arc back would cycle.
    {
        let weak = Arc::downgrade(&ui);
        broker.add_panic_hook(Arc::new(move || {
            if let Some(ui) = weak.upgrade() {
                ui.invalidate_sealed();
            }
        }));
    }
    Ok((Some((listener, ui)), Some(addr), Some(origin)))
}

/// The base the ntfy approve/deny action URLs are joined onto, or
/// `None` when the owner UI has no stable one. Behind the edge it is the
/// public origin, whatever the configured listen port (#208); locally it
/// is the loopback listener, which is stable only when its port is fixed.
pub fn approval_redeem_base(ui: &crate::config::OwnerUiConfig) -> Option<String> {
    if ui.public {
        Some(ui.origin.clone())
    } else if ui.listen.port() != 0 {
        Some(format!("http://{}", ui.listen))
    } else {
        None
    }
}

/// Shell facts from the live broker. Called on the UI's blocking
/// thread: it takes the lock-controller mutex.
struct DaemonShell {
    broker: Arc<DaemonBroker>,
}

impl crate::owner_ui::OwnerShell for DaemonShell {
    fn view(&self) -> crate::owner_ui::ShellView {
        let locked = {
            let mut lock = self
                .broker
                .lock_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            lock.poll();
            lock.is_locked()
        };
        let pending = self.broker.pending_grant_requests().len();
        crate::owner_ui::ShellView { locked, pending }
    }
}

struct DaemonUiAudit {
    broker: Arc<DaemonBroker>,
}

impl crate::owner_ui::OwnerAudit for DaemonUiAudit {
    fn auth_failed(&self, failure: crate::owner_ui::AuthFailure) {
        let mut entry = Entry::new(Event::OwnerAuthFail)
            .channel("web_ui")
            .result("denied")
            .detail_code(failure.detail);
        if let Some(ip) = failure.client_ip {
            entry = entry.client_ip(ip.to_string());
        }
        if let Some(n) = failure.suppressed {
            entry = entry.suppressed(n);
        }
        if self.broker.append_audit(entry).is_err() {
            eprintln!("kharond: owner_ui audit append failed");
        }
    }

    fn suppressed_only(&self, count: u64) {
        let entry = Entry::new(Event::OwnerAuthFail)
            .channel("web_ui")
            .result("suppressed_only")
            .suppressed(count);
        if self.broker.append_audit(entry).is_err() {
            eprintln!("kharond: owner_ui audit append failed");
        }
    }

    fn passkey_enroll_code(&self) -> Result<(), crate::owner_ui::OwnerAuditError> {
        let entry = Entry::new(Event::PasskeyEnrollCode)
            .channel(Channel::Cli.as_str())
            .result("minted");
        self.broker
            .append_audit(entry)
            .map_err(|_| crate::owner_ui::OwnerAuditError)
    }

    fn passkey_enrolled(
        &self,
        enrolled: crate::owner_ui::PasskeyEnrolled,
    ) -> Result<(), crate::owner_ui::OwnerAuditError> {
        let entry = Entry::new(Event::PasskeyEnrolled)
            .channel(Channel::WebUi.as_str())
            .result("enrolled")
            .credential_fingerprint(enrolled.credential_fingerprint)
            .passkey_count(enrolled.passkey_count);
        self.broker
            .append_audit(entry)
            .map_err(|_| crate::owner_ui::OwnerAuditError)
    }

    fn passkey_listed(
        &self,
        listed: crate::owner_ui::PasskeyListed,
    ) -> Result<(), crate::owner_ui::OwnerAuditError> {
        let mut entry = Entry::new(Event::PasskeyListed)
            .channel(listed.channel)
            .result("listed")
            .passkey_count(listed.passkey_count);
        if !listed.credential_fingerprints.is_empty() {
            entry = entry.credential_fingerprints(listed.credential_fingerprints);
        }
        self.broker
            .append_audit(entry)
            .map_err(|_| crate::owner_ui::OwnerAuditError)
    }

    fn passkey_removed(
        &self,
        removed: crate::owner_ui::PasskeyRemoved,
    ) -> Result<(), crate::owner_ui::OwnerAuditError> {
        let entry = Entry::new(Event::PasskeyRemoved)
            .channel(removed.channel)
            .result("removed")
            .credential_fingerprint(removed.credential_fingerprint)
            .passkey_count(removed.passkey_count);
        self.broker
            .append_audit(entry)
            .map_err(|_| crate::owner_ui::OwnerAuditError)
    }
}

/// Where CIMD admission's `oauth_client_refused` entries go
/// (REQ-OAU-002, #229): through the broker's log, like the owner
/// UI's. Best effort, as [`crate::api::cimd::RefusalAudit`]
/// contracts: a failed append never turns a refusal into an
/// admission.
struct DaemonCimdAudit {
    broker: Arc<DaemonBroker>,
}

impl crate::api::cimd::RefusalAudit for DaemonCimdAudit {
    fn client_refused(&self, entry: Entry) {
        if self.broker.append_audit(entry).is_err() {
            eprintln!("kharond: oauth client refusal audit append failed");
        }
    }
}

/// The OAuth token store's lifecycle (REQ-OAU-004/-005, #231):
/// audit appends go through the broker's log (an `oauth_connect`
/// append error fails the redemption closed, per I5), and a
/// Connect that ends drops its live grants on the broker.
struct DaemonOauthLifecycle {
    broker: Arc<DaemonBroker>,
    /// The connector hub, when `[connector]` is configured. Ending a
    /// Connect drops that identity's live session (A3).
    hub: Option<Arc<crate::connector::Hub>>,
}

impl crate::api::oauth_store::ConnectLifecycle for DaemonOauthLifecycle {
    fn append(&self, entry: Entry) -> bool {
        self.broker.append_audit(entry).is_ok()
    }

    fn connect_ended(&self, agent_id: &str) {
        if let Some(hub) = &self.hub {
            hub.disconnect(agent_id);
        }
        self.broker.revoke_connect_grants(agent_id);
    }
}

/// Web unlock backend (#131 slice 5b): the owner socket's own
/// [`OwnerOps::unlock`], so the derivation, the mlock and dumpable
/// checks, the `unlocked` / `export_loaded` audit entries and the
/// live sync start are exactly the CLI's. Runs on the UI's blocking
/// thread, where blocking on the runtime is allowed.
struct DaemonUiUnlock {
    owner: std::sync::Weak<DaemonOwner>,
    runtime: tokio::runtime::Handle,
}

impl crate::owner_ui::OwnerUnlock for DaemonUiUnlock {
    fn unlock(&self, password: Zeroizing<String>) -> Result<(), OwnerFailure> {
        let Some(owner) = self.owner.upgrade() else {
            return Err(OwnerFailure::Unsupported);
        };
        self.runtime.block_on(OwnerOps::unlock(&*owner, password))
    }
}

impl Daemon {
    /// The bound address (resolves a configured port 0).
    /// `None` when there is no `[api]` (#210).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.listener.as_ref().map(|(_, addr)| *addr)
    }

    /// Whether the agent API listener speaks TLS.
    pub fn agent_api_tls(&self) -> bool {
        self.api_tls.is_some()
    }

    /// The connector listen address, when path B is configured.
    pub fn connector_addr(&self) -> Option<SocketAddr> {
        self.connector.as_ref().and_then(|rt| rt.addr)
    }

    /// Whether the `/connector` WebSocket entry is on (`websocket = true`).
    pub fn connector_websocket(&self) -> bool {
        self.connector.as_ref().is_some_and(|rt| rt.ws.is_some())
    }

    /// The owner socket path (`kharon unlock` / `lock` connect here).
    pub fn owner_socket(&self) -> &std::path::Path {
        &self.owner_path
    }

    /// The owner UI's bound address, when `[owner_ui]` is set.
    pub fn owner_ui_addr(&self) -> Option<SocketAddr> {
        self.owner_ui_addr
    }

    /// True when the owner UI is behind the edge (`public_origin`, #208).
    pub fn owner_ui_public(&self) -> bool {
        self.owner_ui_public
    }

    /// The WebAuthn origin the owner UI expects (`clientDataJSON`).
    pub fn owner_ui_origin(&self) -> Option<&str> {
        self.owner_ui_origin.as_deref()
    }

    /// The public-ingress listener's bound address, when
    /// `[public_ingress]` is set (#198).
    pub fn public_ingress_addr(&self) -> Option<SocketAddr> {
        self.public_ingress.as_ref().map(|rt| rt.addr)
    }

    /// Whether the public-ingress listener speaks TLS.
    pub fn public_ingress_tls(&self) -> bool {
        self.public_ingress
            .as_ref()
            .is_some_and(|rt| rt.tls.is_some())
    }

    /// Serve the agent API (when `[api]` is set) and the public ingress
    /// until `shutdown` resolves.
    pub async fn run<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let probe = self
            .clock
            .map(|client| tokio::spawn(clock_probe(client, Arc::clone(&self.broker))));
        // REQ-AUD-002 10-minute leg (#127): appends piggy-back the
        // checkpoint cadence, but a quiet broker appends nothing — this
        // timer asks the log to anchor its tail once the configured
        // period (10 min by default) has elapsed. The push itself is
        // network I/O on a blocking thread.
        let timer_broker = Arc::clone(&self.broker);
        let checkpoint_timer = tokio::spawn(async move {
            loop {
                tokio::time::sleep(CHECKPOINT_TIMER_TICK).await;
                let broker = Arc::clone(&timer_broker);
                let _ = tokio::task::spawn_blocking(move || broker.checkpoint_audit_if_due()).await;
            }
        });
        // REQ-APR-003 (#130): deny requests past their 120 s timeout on
        // a cadence too, so the denial is audited close to the timeout
        // even when no agent or owner call comes along to trigger it.
        let expiry_broker = Arc::clone(&self.broker);
        let request_expiry = tokio::spawn(async move {
            loop {
                tokio::time::sleep(REQUEST_EXPIRY_TICK).await;
                let broker = Arc::clone(&expiry_broker);
                let _ = tokio::task::spawn_blocking(move || broker.expire_grant_requests()).await;
            }
        });
        let owner_ops = Arc::clone(&self.owner_ops);
        let owner = tokio::spawn(crate::owner::serve(self.owner_listener, self.owner_ops));
        // Public mode only: the audit ceiling's count needs flushing.
        let public_ui = self
            .owner_ui
            .as_ref()
            .map(|(_, ui)| Arc::clone(ui))
            .filter(|ui| ui.is_public());
        // #255: graceful shutdown, same shape as the public ingress.
        // The serve future itself applies OWNER_UI_DRAIN and drops
        // whatever is still open, so awaiting it finishes before the
        // audit drain below.
        let (owner_ui_stop, owner_ui_stopped) = tokio::sync::oneshot::channel::<()>();
        let owner_ui = self.owner_ui.map(|(listener, ui)| {
            let broker = Arc::clone(&self.broker);
            let redeem: Arc<dyn crate::api::http::ApprovalRedeemer> = broker;
            tokio::spawn(async move {
                let _ = crate::owner_ui::serve_with_shutdown(
                    listener,
                    ui,
                    redeem,
                    async move {
                        let _ = owner_ui_stopped.await;
                    },
                    OWNER_UI_DRAIN,
                )
                .await;
            })
        });
        // #198: the public-ingress listener stops with the agent API,
        // after at most PUBLIC_INGRESS_DRAIN of graceful drain.
        let (public_stop, public_stopped) = tokio::sync::oneshot::channel::<()>();
        let ws = self.connector.as_ref().and_then(|rt| rt.ws.clone());
        let public_ingress = self.public_ingress.map(|rt| {
            let broker = Arc::clone(&self.broker);
            let ws = ws.clone();
            let stopped = async move {
                let _ = public_stopped.await;
            };
            tokio::spawn(async move {
                let trusted = rt.trusted_proxies;
                let _ = match rt.tls {
                    Some(tls) => {
                        crate::api::public::serve_tls_with_shutdown(
                            rt.listener,
                            tls,
                            broker,
                            ws,
                            rt.public_host,
                            trusted,
                            stopped,
                        )
                        .await
                    }
                    None => {
                        crate::api::public::serve_with_shutdown(
                            rt.listener,
                            broker,
                            ws,
                            rt.public_host,
                            trusted,
                            stopped,
                        )
                        .await
                    }
                };
            })
        });
        let shutdown_broker = Arc::clone(&self.broker);
        let connector_task = self
            .connector
            .as_ref()
            .and_then(|rt| rt.task.as_ref())
            .map(|task| task.abort_handle());
        // Connector housekeeping: see `connector_housekeeping`.
        let (housekeeping_stop, housekeeping_rx) = tokio::sync::watch::channel(false);
        let housekeeping = self.connector.as_ref().map(|rt| {
            tokio::spawn(connector_housekeeping(
                Arc::clone(&rt.hub),
                ws.clone(),
                housekeeping_rx,
            ))
        });
        let ui_housekeeping = public_ui.as_ref().map(|ui| {
            tokio::spawn(owner_ui_housekeeping(
                Arc::clone(ui),
                housekeeping_stop.subscribe(),
            ))
        });
        let served = match (self.listener, self.api_tls) {
            (Some((listener, _)), Some(tls)) => {
                http::serve_tls_with_shutdown(listener, tls, self.broker, shutdown).await
            }
            (Some((listener, _)), None) => {
                http::serve_with_shutdown(listener, self.broker, shutdown).await
            }
            // No `[api]` (#210): nothing else awaits the shutdown
            // future, so it drives shutdown directly.
            (None, _) => {
                shutdown.await;
                Ok(())
            }
        };
        if let Some(task) = connector_task {
            task.abort();
        }
        // Graceful drain, bounded: an open public connection must not
        // hold shutdown (#198 review; #199 puts a WebSocket here).
        // A held-open connector session is not a request the listener's
        // graceful drain waits out: end every one, then wait for them
        // inside the same bound.
        if let Some(ws) = &ws {
            ws.begin_shutdown();
        }
        let _ = public_stop.send(());
        if let Some(mut task) = public_ingress {
            let drained = tokio::time::timeout(PUBLIC_INGRESS_DRAIN, async {
                let _ = (&mut task).await;
                if let Some(ws) = &ws {
                    ws.wait_idle().await;
                }
            })
            .await;
            if drained.is_err() {
                task.abort();
            }
        }
        // Signal, don't abort: a flush already on the blocking pool
        // finishes before the task returns, so none is still running once
        // the final one below starts (an abort would leave it behind).
        let _ = housekeeping_stop.send(true);
        if let Some(task) = housekeeping {
            let _ = task.await;
        }
        if let Some(task) = ui_housekeeping {
            let _ = task.await;
        }
        // The last refusal count leaves before the exit checkpoint
        // anchors the tail (#219).
        if let Some(line) = ws.as_ref().and_then(|ws| ws.take_refusal_line()) {
            eprintln!("kharond: {line}");
        }
        let shutdown_hub = self.connector.as_ref().map(|rt| Arc::clone(&rt.hub));
        checkpoint_timer.abort();
        request_expiry.abort();
        owner.abort();
        owner_ops.stop_live_sync();
        if let Some(p) = probe {
            p.abort();
        }
        // Owner UI connections that were already accepted: finish the
        // request they are serving, or drop them at OWNER_UI_DRAIN.
        // Aborting the serve task would only stop the accept loop, and
        // a failure on a connection cloudflared kept open could then
        // be dispatched after the drain (#255). Housekeeping has
        // already stopped, so this is the last owner-UI audit write
        // before `drain_audit`.
        let _ = owner_ui_stop.send(());
        if let Some(task) = owner_ui {
            let _ = task.await;
        }
        // Anchor the tail before exiting (#127): whatever was appended
        // since the last checkpoint (the final lock, say) leaves the
        // host with the daemon, not at the next start. Best effort —
        // a dead sink must not hang or fail the shutdown; the cadence
        // counters were not reset, so the next run retries.
        // The audit counts the rate limiter swallowed go first (#219), in
        // the same blocking task, so the checkpoint covers them. The
        // owner UI's pending suppressed count is in that same task
        // (#255). A failing sink only prints a line; it cannot hang this.
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(ui) = public_ui {
                ui.drain_audit();
            }
            if let Some(hub) = shutdown_hub {
                hub.flush_audit_all();
            }
            shutdown_broker.checkpoint_audit_now()
        })
        .await;
        served
    }
}

/// The connector's periodic work: flush closed audit-limiter windows every
/// [`CONNECTOR_AUDIT_FLUSH_PERIOD`] (#219), and log the count of refused
/// WebSocket upgrades every [`WS_REFUSAL_LOG_PERIOD`] (#199). Each flush
/// runs on the blocking pool: the sink fsyncs. Returns once `stop` is
/// true. The signal is checked only between iterations, so a flush that
/// has started finishes first. That is why shutdown signals and awaits
/// this task instead of aborting it: an abort would drop the await and
/// leave a running flush behind the daemon's final one.
pub async fn connector_housekeeping(
    hub: Arc<crate::connector::Hub>,
    ws: Option<Arc<crate::connector::WsEntry>>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut flush = tokio::time::interval(CONNECTOR_AUDIT_FLUSH_PERIOD);
    let mut refusals = tokio::time::interval(WS_REFUSAL_LOG_PERIOD);
    flush.tick().await;
    refusals.tick().await;
    loop {
        tokio::select! {
            _ = flush.tick() => {
                let hub = Arc::clone(&hub);
                let now = tokio::time::Instant::now();
                let _ = tokio::task::spawn_blocking(move || hub.flush_audit(now)).await;
            }
            _ = refusals.tick() => {
                if let Some(line) = ws.as_ref().and_then(|ws| ws.take_refusal_line()) {
                    eprintln!("kharond: {line}");
                }
            }
            changed = stop.changed() => {
                // A dropped sender also ends the task.
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
        }
    }
}

/// Owner-UI housekeeping, public mode only: every
/// [`OWNER_UI_AUDIT_FLUSH_PERIOD`] write the count of a closed audit
/// window (#208 D6), so a flood's suppressed count reaches the log within
/// 75 s. Each flush runs on the blocking pool: the sink fsyncs. Returns
/// once `stop` is true; shutdown signals and awaits this task, like
/// [`connector_housekeeping`], so no flush runs behind the final one.
pub async fn owner_ui_housekeeping(
    ui: Arc<crate::owner_ui::OwnerUi>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut flush = tokio::time::interval(OWNER_UI_AUDIT_FLUSH_PERIOD);
    flush.tick().await;
    loop {
        tokio::select! {
            _ = flush.tick() => {
                let ui = Arc::clone(&ui);
                let _ = tokio::task::spawn_blocking(move || {
                    ui.flush_audit(std::time::Instant::now());
                })
                .await;
            }
            changed = stop.changed() => {
                // A dropped sender also ends the task.
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
        }
    }
}

/// How often a closed owner-UI audit window is flushed (#208 D6): one
/// 60 s window plus one period is the 75 s bound.
pub const OWNER_UI_AUDIT_FLUSH_PERIOD: std::time::Duration = std::time::Duration::from_secs(15);

/// How often the refused-WebSocket-upgrade count is logged (#199).
pub const WS_REFUSAL_LOG_PERIOD: std::time::Duration = std::time::Duration::from_secs(60);

/// How often closed connector audit windows are flushed (#219). A burst's
/// suppressed count reaches the log within 75 s of the burst's last
/// written entry: one 60 s window plus one period.
pub const CONNECTOR_AUDIT_FLUSH_PERIOD: std::time::Duration = std::time::Duration::from_secs(15);

/// How long the public-ingress listener (#198) may drain open
/// connections at shutdown before it is aborted. A public client that
/// never finishes a request, or a WebSocket on `/connector` (#199) that
/// never closes, cannot hold daemon shutdown open past this.
pub const PUBLIC_INGRESS_DRAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// How long the owner UI (#255) may finish requests already accepted
/// when shutdown is signaled. An idle keep-alive closes without
/// consuming this. A connection still open when it elapses is dropped,
/// and the final `drain_audit` runs only after that, so a suppressed
/// failure cannot be counted past the exit checkpoint.
pub const OWNER_UI_DRAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// How often the daemon's checkpoint timer wakes to ask the audit log
/// whether its 10-minute checkpoint is due (REQ-AUD-002, #127). The
/// due decision itself lives in the log (`AuditConfig::checkpoint_period`),
/// so this only bounds how late a due checkpoint can be.
pub const CHECKPOINT_TIMER_TICK: std::time::Duration = std::time::Duration::from_secs(30);

/// How often the daemon denies grant requests past their timeout
/// (REQ-APR-003, #130). Agent and owner calls also expire first; this
/// bounds how late a quiet broker audits a timeout denial.
pub const REQUEST_EXPIRY_TICK: std::time::Duration = std::time::Duration::from_secs(5);

/// How often the live sync re-checks that its session still exists
/// (and enforces the idle/absolute timers, REQ-MEM-004) between
/// syncs, so a lock tears down the hub connection and the sync
/// client's access token promptly instead of at the next poll.
pub const LIVE_SYNC_LOCK_CHECK: std::time::Duration = std::time::Duration::from_secs(5);

/// What one step of [`live_sync`] decided.
enum LiveStep {
    /// Keep going.
    Continue,
    /// The session this task serves is gone: stop.
    Stop,
    /// The fetched payload could not be applied; the vault is kept.
    Failed(SyncError),
}

/// Run `f` on the controller if the session this task serves (by
/// unlock instant) is still the one held; [`LiveStep::Stop`] if not.
async fn with_generation(
    broker: &Arc<DaemonBroker>,
    generation: std::time::Duration,
    f: impl FnOnce(&mut crate::lock::LockController<DaemonSession, SystemClock>) -> LiveStep
    + Send
    + 'static,
) -> LiveStep {
    let broker = Arc::clone(broker);
    tokio::task::spawn_blocking(move || {
        let mut lock = broker
            .lock_controller()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // Enforce the timers first (not activity), so an expired
        // session is locked with its reason and this task stops.
        lock.poll();
        if lock.unlocked_at() != Some(generation) {
            return LiveStep::Stop;
        }
        f(&mut lock)
    })
    .await
    .unwrap_or(LiveStep::Stop)
}

/// REQ-CRY-009 live sync for one sync-mode unlock: a full
/// `/api/sync` every `interval` (≤ [`crate::sync::MAX_SYNC_INTERVAL`])
/// and on every notifications-hub push, applied to the unlocked
/// session in place, so agent `list` reflects web-vault changes
/// without a restart. The network round trip runs on this task's
/// own client, never under the controller's mutex; only the
/// CPU-only apply does (on a blocking thread). A payload that
/// widens the account's scope (REQ-CRY-008) or rotates the org key
/// (REQ-MEM-006) locks via `on_sync_lock`, whose audit entry the
/// lock wiring writes (`scope_widened` / `key_rotated`). Transport
/// and apply errors keep the last good vault and retry on the next
/// tick or push. Ends when the session it serves is locked; the
/// client (and with it the hub connection and its access token) is
/// dropped then.
async fn live_sync(
    broker: Arc<DaemonBroker>,
    mut client: SyncClient,
    generation: std::time::Duration,
    interval: std::time::Duration,
) {
    let (nudge_tx, mut nudge) = tokio::sync::mpsc::channel(1);
    let mut hub_state: Option<&'static str> = None;
    let push = tokio::spawn(run_push(
        client.notifications_hub(),
        nudge_tx,
        move |status| {
            // Operator signal on transitions only (no secrets in
            // `HubStatus`; tokens are never Debug-printed).
            let now = match status {
                HubStatus::Connected => Some("connected"),
                HubStatus::Unsupported { .. } => Some("unsupported"),
                HubStatus::Disconnected(_) => Some("disconnected"),
                _ => None,
            };
            if let Some(now) = now
                && hub_state != Some(now)
            {
                match now {
                    "connected" => eprintln!("kharond: notifications hub connected"),
                    "unsupported" => eprintln!(
                        "kharond: notifications hub not supported by the server; polling only"
                    ),
                    _ => eprintln!("kharond: notifications hub disconnected; reconnecting"),
                }
                hub_state = Some(now);
            }
        },
    ));
    let start = tokio::time::Instant::now();
    let mut tick = tokio::time::interval_at(start + interval, interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut check = tokio::time::interval_at(start + LIVE_SYNC_LOCK_CHECK, LIVE_SYNC_LOCK_CHECK);
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut push_open = true;
    let mut last_error: Option<String> = None;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            n = nudge.recv(), if push_open => {
                if n.is_none() {
                    push_open = false;
                    continue;
                }
            }
            _ = check.tick() => {
                match with_generation(&broker, generation, |_| LiveStep::Continue).await {
                    LiveStep::Stop => break,
                    _ => continue,
                }
            }
        }
        let step = match client.sync().await {
            Ok(sync) => {
                let broker_sync = Arc::clone(&broker);
                tokio::task::spawn_blocking(move || {
                    let mut lock = broker_sync
                        .lock_controller()
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    lock.poll();
                    if lock.unlocked_at() != Some(generation) {
                        return LiveStep::Stop;
                    }
                    let outcome = lock.with_session_mut(|session| match session {
                        DaemonSession::Sync(live) => live.apply(&sync),
                        DaemonSession::Export(_) => Ok(SyncOutcome::Synced),
                    });
                    match outcome {
                        Err(_locked) => LiveStep::Stop,
                        Ok(Ok(SyncOutcome::Synced)) => {
                            // REQ-REV-003/004 under the same lock hold.
                            let vault = match lock.require_unlocked() {
                                Ok(s) => s.vault().clone(),
                                Err(_) => return LiveStep::Stop,
                            };
                            if broker_sync.detect_rollback(&vault).is_err() {
                                // The session is unlocked here, so this
                                // lock transitions and the sink
                                // (`wire_lock_audit`) writes the one
                                // `rollback_detected` entry.
                                // `detect_rollback` does not append one.
                                lock.lock(crate::lock::LockReason::RollbackDetected);
                                return LiveStep::Stop;
                            }
                            if let Err(e) = broker_sync.invalidate_grants_with(&mut lock, &vault) {
                                // Revoke-first (SPEC §7, #135): the grants
                                // are already gone from memory and stay
                                // gone; only their `grant_revoke` entries
                                // are missing. Say so, rather than leave
                                // an unexplained gap in the log.
                                eprintln!(
                                    "kharond: error: a sync revoked grants, but their grant_revoke audit entries could not all be written ({e}); the grants stay revoked"
                                );
                            }
                            LiveStep::Continue
                        }
                        Ok(Ok(SyncOutcome::Lock(reason))) => {
                            lock.on_sync_lock(&reason);
                            LiveStep::Stop
                        }
                        Ok(Err(e)) => LiveStep::Failed(e),
                    }
                })
                .await
                .unwrap_or(LiveStep::Stop)
            }
            Err(e) => {
                // The session may have gone while the request ran.
                match with_generation(&broker, generation, |_| LiveStep::Continue).await {
                    LiveStep::Stop => LiveStep::Stop,
                    _ => LiveStep::Failed(e),
                }
            }
        };
        match step {
            LiveStep::Stop => break,
            LiveStep::Continue => {
                tick.reset();
                if last_error.take().is_some() {
                    eprintln!("kharond: live sync recovered");
                }
            }
            LiveStep::Failed(e) => {
                // Once per distinct error; the last good vault stays.
                let msg = e.to_string();
                if last_error.as_deref() != Some(msg.as_str()) {
                    eprintln!(
                        "kharond: warning: live sync failed ({msg}); keeping the last synced vault"
                    );
                    last_error = Some(msg);
                }
            }
        }
    }
    // Dropping the client drops its token source, which ends the
    // push task; abort covers a task parked in a connect.
    drop(client);
    push.abort();
}

/// How often the clock probe retries while the server is unreachable
/// or the skew is above `clock_skew_refuse` ("until resolved").
pub const CLOCK_PROBE_RETRY: std::time::Duration = std::time::Duration::from_secs(60);

/// REQ-API-007 startup clock check: compare the system clock with the
/// Vaultwarden `Date` header and feed the broker's gate. One sample at
/// startup; repeated every [`CLOCK_PROBE_RETRY`] while the server is
/// unreachable or the verdict is `refuse`, so fixing the clock reopens
/// `fill_totp` without a restart. Warnings go to stderr in the same
/// `kharond: warning:` form as config warnings, once per change.
pub async fn clock_probe(client: SyncClient, broker: Arc<DaemonBroker>) {
    let mut reported_unreachable = false;
    let mut last_warning: Option<SkewVerdict> = None;
    loop {
        match client.clock_sample().await {
            Ok(sample) => {
                let (obs, appended) = broker.observe_clock(sample);
                if appended.is_err() {
                    eprintln!("kharond: warning: clock_skew audit entry could not be written");
                }
                if let Some(w) = &obs.warning
                    && last_warning != Some(obs.verdict)
                {
                    eprintln!("kharond: warning: {w}");
                }
                if obs.verdict == SkewVerdict::Ok && last_warning.is_some() {
                    eprintln!("kharond: clock skew resolved ({:+} s)", obs.skew_secs);
                }
                last_warning = (obs.verdict != SkewVerdict::Ok).then_some(obs.verdict);
                if obs.verdict != SkewVerdict::Refuse {
                    return;
                }
            }
            Err(e) => {
                if !reported_unreachable {
                    eprintln!(
                        "kharond: warning: clock skew check against the server failed ({e}); \
                         retrying every {} s",
                        CLOCK_PROBE_RETRY.as_secs()
                    );
                    reported_unreachable = true;
                }
            }
        }
        tokio::time::sleep(CLOCK_PROBE_RETRY).await;
    }
}

/// `mkdir -p` with mode 0700 on the leaf (audit keys live below it).
fn create_private_dir(path: &std::path::Path) -> io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::core::{AuditSink, Request};
    use crate::lock::{AuditError, StaticHardening};
    use std::sync::Mutex;

    /// #243: only the REQ-CRY-008 scope refusal from the password-free
    /// network half of unlock gets its own owner code. Every other
    /// failure stays the one indistinguishable `unlock_failed`.
    #[test]
    fn prepare_failure_names_only_the_scope_refusal() {
        use crate::sync::SyncError;
        assert_eq!(
            DaemonOwner::prepare_failure(&SyncError::ScopeTooBroad {
                other_orgs: 0,
                outside_items: 1,
            }),
            OwnerFailure::ScopeTooBroad
        );
        for other in [
            SyncError::Transport("connect"),
            SyncError::Status {
                endpoint: "/api/sync",
                status: 500,
            },
            SyncError::ApiKey("invalid_client"),
            SyncError::AccountMismatch,
            SyncError::OrgNotVisible,
        ] {
            assert_eq!(
                DaemonOwner::prepare_failure(&other),
                OwnerFailure::UnlockFailed,
                "{other:?}"
            );
        }
    }

    /// An audit sink that records event names and can be told to
    /// refuse `export_loaded` appends (PR #81 review, item 6's
    /// failing-sink test), or any one named event.
    struct TestSink {
        events: Arc<Mutex<Vec<String>>>,
        fail_export_loaded: bool,
        fail_name: Option<&'static str>,
    }

    impl AuditSink for TestSink {
        fn append(&mut self, entry: Entry) -> Result<(), AuditError> {
            let name = serde_json::to_value(&entry.event)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned();
            if self.fail_export_loaded && name == "export_loaded" {
                return Err(AuditError);
            }
            if self.fail_name == Some(name.as_str()) {
                return Err(AuditError);
            }
            self.events.lock().unwrap().push(name);
            Ok(())
        }
    }

    fn export_owner(
        fail_export_loaded: bool,
    ) -> (
        DaemonOwner,
        Arc<Mutex<Vec<String>>>,
        Arc<DaemonBroker>,
        String,
    ) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = TestSink {
            events: Arc::clone(&events),
            fail_export_loaded,
            fail_name: None,
        };
        // One real agent, so tests can drive the broker's agent
        // surface (nit 6's explicit 423 assertion).
        let (token, hash) = crate::api::token::generate("alpha");
        let token = token.expose_secret().clone();
        let tokens = TokenStore::new([("alpha", hash.as_str())]).unwrap();
        let lock = LockController::new(
            LockPolicy {
                require_mlock: false,
                ..LockPolicy::default()
            },
            SystemClock,
            Box::new(StaticHardening::all_ok()),
        );
        let broker = Arc::new(Broker::new(
            tokens,
            lock,
            Box::new(sink),
            crate::origin::OriginConfig { allow_http: false },
        ));
        broker.wire_lock_audit();
        let file = ExportFile::from_bytes(
            include_bytes!("../tests/fixtures/export/password_protected.json").as_slice(),
        )
        .unwrap();
        (
            DaemonOwner {
                broker: Arc::clone(&broker),
                source: UnlockSource::Export(Arc::new(file)),
                sync_task: std::sync::Mutex::new(None),
                owner_ui: None,
                agent_ids: Vec::new(),
            },
            events,
            broker,
            token,
        )
    }

    const EXPORT_PASSWORD: &str = "kharon export fixture password 9";

    #[tokio::test]
    async fn export_loaded_append_failure_means_no_session_is_installed() {
        let (owner, events, broker, token) = export_owner(true);
        let err = owner
            .unlock(Zeroizing::new(EXPORT_PASSWORD.to_owned()))
            .await
            .unwrap_err();
        assert_eq!(err, OwnerFailure::AuditFailed);
        assert!(owner.is_locked().await, "status stays locked");
        // Nit 6: `list` is refused 423 while no session is
        // installed, not just `is_locked()` in substance.
        let agent = broker.authenticate(&token).unwrap();
        let err = broker
            .dispatch(&agent, Request::List { origin: None })
            .unwrap_err();
        assert_eq!(err, crate::api::ApiError::LOCKED);
        assert_eq!(err.code.http_status(), 423);
        assert!(
            !events.lock().unwrap().iter().any(|e| e == "unlock"),
            "no unlock entry may stand for an uninstalled session: {:?}",
            events.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn failed_unlock_appends_owner_auth_fail_and_no_unlock() {
        let (owner, events, _broker, _token) = export_owner(false);
        let err = owner
            .unlock(Zeroizing::new(
                "kharon export fixture password 8".to_owned(),
            ))
            .await
            .unwrap_err();
        assert_eq!(err, OwnerFailure::UnlockFailed);
        // The transport records `owner_auth_fail` for this failure
        // class (owner::dispatch); drive that hook the way it does.
        owner.auth_failed("unlock_failed").await;
        let events = events.lock().unwrap();
        assert!(
            events.iter().any(|e| e == "owner_auth_fail"),
            "owner_auth_fail recorded: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == "unlock"),
            "no unlock entry for a failed unlock: {events:?}"
        );
    }

    #[tokio::test]
    async fn export_loaded_is_recorded_before_the_unlock_entry() {
        let (owner, events, _broker, _token) = export_owner(false);
        owner
            .unlock(Zeroizing::new(EXPORT_PASSWORD.to_owned()))
            .await
            .unwrap();
        assert!(!owner.is_locked().await);
        let events = events.lock().unwrap();
        let loaded = events.iter().position(|e| e == "export_loaded").unwrap();
        let unlock = events.iter().position(|e| e == "unlock").unwrap();
        assert!(loaded < unlock, "export_loaded precedes unlock: {events:?}");
    }

    /// #249: a failed `passkey_enroll_code` append is `audit_failed`
    /// and leaves no enrollment code. The socket maps that error
    /// through [`OwnerFailure::code`].
    #[tokio::test]
    async fn passkey_enroll_append_failure_mints_no_code() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = TestSink {
            events: Arc::clone(&events),
            fail_export_loaded: false,
            fail_name: Some("passkey_enroll_code"),
        };
        let tokens = TokenStore::new([(
            "alpha",
            "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$CANARYhashCANARYhash",
        )])
        .unwrap();
        let lock = LockController::new(
            LockPolicy {
                require_mlock: false,
                ..LockPolicy::default()
            },
            SystemClock,
            Box::new(StaticHardening::all_ok()),
        );
        let broker = Arc::new(Broker::new(
            tokens,
            lock,
            Box::new(sink),
            crate::origin::OriginConfig { allow_http: false },
        ));
        let dir = tempfile::tempdir().unwrap();
        let ui = crate::owner_ui::OwnerUi::open(
            dir.path(),
            "localhost",
            "http://localhost:1",
            Arc::new(crate::owner_ui::StaticShell(crate::owner_ui::ShellView {
                locked: true,
                pending: 0,
            })),
            Arc::new(DaemonUiAudit {
                broker: Arc::clone(&broker),
            }),
            Arc::new(crate::owner_ui::NoApprovals),
        )
        .unwrap();
        let owner = DaemonOwner {
            broker,
            source: UnlockSource::Export(Arc::new(
                ExportFile::from_bytes(
                    include_bytes!("../tests/fixtures/export/password_protected.json").as_slice(),
                )
                .unwrap(),
            )),
            sync_task: std::sync::Mutex::new(None),
            owner_ui: Some(ui),
            agent_ids: Vec::new(),
        };
        let err = owner.passkey_enroll().await.unwrap_err();
        assert_eq!(err, OwnerFailure::AuditFailed);
        assert_eq!(err.code(), "audit_failed");
        assert_eq!(
            owner.owner_ui.as_ref().unwrap().outstanding_enroll_codes(),
            0,
            "a refused append must not leave a code"
        );
        assert!(
            !events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e == "passkey_enroll_code"),
            "the refused entry is not in the log: {:?}",
            events.lock().unwrap()
        );
    }
}
