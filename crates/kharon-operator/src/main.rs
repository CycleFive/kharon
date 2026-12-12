//! `kharon-operator` — invite, reconcile, expire, and delete tenants.
//!
//! The admin token is `--admin-token-file` only. It is not a config
//! key, not an argument, and not printed.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use kharon_operator::{
    DeleteOutcome, HttpAdmin, Ledger, OperatorConfig, delete_tenant, expire_invites, invite_tenant,
    preflight, read_admin_token, reconcile,
};
use serde::Serialize;
use time::OffsetDateTime;

#[derive(Parser)]
#[command(
    name = "kharon-operator",
    about = "Provision tenants on a service-hosted Vaultwarden. The admin token is a file, not an argument."
)]
struct Cli {
    /// Operator config. Must not contain the admin token.
    #[arg(long)]
    config: PathBuf,
    /// File mode 0600 holding the admin login secret. Read into memory, dropped after login.
    #[arg(long)]
    admin_token_file: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Refuse a misconfigured instance. Prints backup retention. Does not change the instance.
    Preflight,
    /// Mint a tenant address, invite it, append the ledger row.
    Invite,
    /// Page unknown users, foreign orgs, stale invites, and disabled tenants. Does not delete.
    Reconcile,
    /// Delete unregistered invites older than the bound. The only automatic delete.
    ExpireInvites,
    /// Expiry, then reconcile.
    Timer,
    /// Disable, delete the org, delete the user, require 404. A second run is a no-op.
    DeleteTenant {
        /// The tenant address.
        #[arg(long)]
        address: String,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kharon-operator: {e}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), kharon_operator::OpError> {
    let cli = Cli::parse();
    let text =
        std::fs::read_to_string(&cli.config).map_err(|_| kharon_operator::OpError::Config)?;
    let cfg = OperatorConfig::parse(&text)?;
    let token = read_admin_token(&cli.admin_token_file)?;
    let mut session = HttpAdmin::connect(&cfg.server, token)?;
    let now = OffsetDateTime::now_utc();
    match cli.command {
        Command::Preflight => {
            let diag = session.diagnostics()?;
            match preflight(&diag) {
                Ok(()) => {
                    println!(
                        "{}",
                        serde_json::to_string(&PreflightOk {
                            ok: true,
                            backup_retention: &cfg.backup_retention,
                            smtp: "off",
                        })
                        .map_err(|_| kharon_operator::OpError::Config)?
                    );
                    Ok(())
                }
                Err(bad) => Err(kharon_operator::OpError::RefusedMany(bad)),
            }
        }
        Command::Invite => {
            let diag = session.diagnostics()?;
            preflight(&diag).map_err(kharon_operator::OpError::RefusedMany)?;
            let mut ledger = Ledger::load(&cfg.ledger_path)?;
            let invited = invite_tenant(&mut session, &mut ledger, &cfg.tenant_domain, now)?;
            ledger.save(&cfg.ledger_path)?;
            println!(
                "{}",
                serde_json::to_string(&InviteLine {
                    address: &invited.address,
                    tenant_id: &invited.tenant_id,
                    user_id: &invited.user_id,
                })
                .map_err(|_| kharon_operator::OpError::Config)?
            );
            Ok(())
        }
        Command::Reconcile => {
            let mut ledger = Ledger::load(&cfg.ledger_path)?;
            let findings = reconcile(
                &mut session,
                &mut ledger,
                now,
                cfg.invite_bound,
                cfg.timer_period,
            )?;
            ledger.save(&cfg.ledger_path)?;
            for finding in &findings {
                println!(
                    "{}",
                    serde_json::to_string(finding).map_err(|_| kharon_operator::OpError::Config)?
                );
            }
            Ok(())
        }
        Command::ExpireInvites => {
            let mut ledger = Ledger::load(&cfg.ledger_path)?;
            let events = expire_invites(&mut session, &mut ledger, now, cfg.invite_bound)?;
            ledger.save(&cfg.ledger_path)?;
            for event in &events {
                println!(
                    "{}",
                    serde_json::to_string(event).map_err(|_| kharon_operator::OpError::Config)?
                );
            }
            Ok(())
        }
        Command::Timer => {
            let mut ledger = Ledger::load(&cfg.ledger_path)?;
            let events = expire_invites(&mut session, &mut ledger, now, cfg.invite_bound)?;
            let findings = reconcile(
                &mut session,
                &mut ledger,
                now,
                cfg.invite_bound,
                cfg.timer_period,
            )?;
            ledger.save(&cfg.ledger_path)?;
            for event in &events {
                println!(
                    "{}",
                    serde_json::to_string(event).map_err(|_| kharon_operator::OpError::Config)?
                );
            }
            for finding in &findings {
                println!(
                    "{}",
                    serde_json::to_string(finding).map_err(|_| kharon_operator::OpError::Config)?
                );
            }
            Ok(())
        }
        Command::DeleteTenant { address } => {
            let mut ledger = Ledger::load(&cfg.ledger_path)?;
            let outcome = delete_tenant(&mut session, &mut ledger, &address, now)?;
            ledger.save(&cfg.ledger_path)?;
            let code = match outcome {
                DeleteOutcome::Deleted => "deleted",
                DeleteOutcome::AlreadyAbsent => "already_absent",
            };
            println!(
                "{}",
                serde_json::to_string(&DeleteLine {
                    code,
                    address: &address
                })
                .map_err(|_| kharon_operator::OpError::Config)?
            );
            Ok(())
        }
    }
}

#[derive(Serialize)]
struct PreflightOk<'a> {
    ok: bool,
    backup_retention: &'a str,
    smtp: &'a str,
}

#[derive(Serialize)]
struct InviteLine<'a> {
    address: &'a str,
    tenant_id: &'a str,
    user_id: &'a str,
}

#[derive(Serialize)]
struct DeleteLine<'a> {
    code: &'a str,
    address: &'a str,
}
