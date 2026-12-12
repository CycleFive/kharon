//! `kharon provision`: customer-side registration (design steps 2–6).
//!
//! Runs where `kharon init` runs. The master password is generated here
//! and printed once to the terminal. It is an argument of key derivation
//! and of nothing else. The process then registers, creates the org with
//! the key wrapped to the public key from that same derivation, mints the
//! personal API key, and writes it at mode 0600.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Args;
use kharon_vwkeygen::{
    ProvisionError, VaultHttp, VaultRequest, VaultResponse, derive_account, register,
};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Args)]
pub struct ProvisionArgs {
    /// Vault base URL (`https://vault.example`).
    #[arg(long)]
    pub server: String,
    /// Tenant address the operator handed over.
    #[arg(long)]
    pub email: String,
    /// Personal API key JSON, created mode 0600.
    #[arg(long)]
    pub api_key_out: PathBuf,
    /// Organization name. Stored in plaintext on the server.
    #[arg(long, default_value = "kharon")]
    pub org_name: String,
    /// First collection. The name is encrypted under the org key.
    #[arg(long, default_value = "kharon")]
    pub collection: String,
}

pub fn command(args: &ProvisionArgs) -> ExitCode {
    if let Err(e) = normalize_server(&args.server) {
        eprintln!("kharon: {e} ({})", e.code());
        return ExitCode::from(2);
    }
    let mut tty = match OpenOptions::new().write(true).open("/dev/tty") {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "kharon: provision prints the master password only to a terminal, and /dev/tty \
                 is unavailable ({e}); run it in an interactive shell"
            );
            return ExitCode::from(2);
        }
    };
    let password = match crate::generate_master_password() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kharon: {e}");
            return ExitCode::from(2);
        }
    };
    let material = match derive_account(
        &password,
        &args.email,
        &args.org_name,
        &args.collection,
        &[],
    ) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("kharon: {} ({})", e, e.code());
            return ExitCode::from(2);
        }
    };
    if let Err(e) = print_password(&mut tty, &password) {
        eprintln!("kharon: cannot write to the terminal: {e}");
        return ExitCode::from(2);
    }
    let mut http = match VaultClient::new(&args.server) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("kharon: {e} ({})", e.code());
            return ExitCode::from(2);
        }
    };
    let done = match register(&material, &mut http) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("kharon: {} ({})", e, e.code());
            match e.code() {
                "tenant_address_taken" | "registration_failed" => eprintln!(
                    "kharon: this run did not register the address; discard the password just \
                     printed. If an earlier run already registered it, that earlier password is \
                     the account's."
                ),
                "keygen" | "cleartext_server" => {}
                _ => eprintln!(
                    "kharon: keep the password printed above if registration had already \
                     succeeded; see the operator runbook for that recovery."
                ),
            }
            return ExitCode::from(2);
        }
    };
    if let Err(e) = write_api_key(&args.api_key_out, &done.client_id, &done.api_key) {
        eprintln!("kharon: {e}");
        return ExitCode::from(2);
    }
    println!("wrote {}", args.api_key_out.display());
    println!("email {}", material.email());
    println!("organization {}", done.org_id);
    ExitCode::SUCCESS
}

fn print_password(tty: &mut dyn Write, password: &str) -> std::io::Result<()> {
    let mut text = Zeroizing::new(String::new());
    text.push_str("\nMaster password for the kharon Bitwarden account (160 bits):\n\n    ");
    text.push_str(password);
    text.push_str(
        "\n\n\
         This is the only time it is shown. It was not sent to the server.\n\
         Store it in your own vault, outside the kharon organization.\n\
         kharon does not keep it (REQ-DEP-007, REQ-PRV-004).\n\n",
    );
    tty.write_all(text.as_bytes())?;
    tty.flush()
}

pub(crate) fn write_api_key(
    path: &std::path::Path,
    client_id: &str,
    secret: &str,
) -> Result<(), String> {
    #[derive(Serialize)]
    struct File<'a> {
        client_id: &'a str,
        client_secret: &'a str,
    }
    let bytes = serde_json::to_vec_pretty(&File {
        client_id,
        client_secret: secret,
    })
    .map_err(|_| "could not encode the API key file".to_owned())?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(&bytes)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot set permissions on {}: {e}", path.display()))?;
    Ok(())
}

/// `https` anywhere, or `http` only for a loopback host. Cleartext to
/// any other host is refused (#188): the auth hash and the API key
/// travel on this connection.
pub(crate) fn normalize_server(server: &str) -> Result<String, ProvisionError> {
    let server = server.trim().trim_end_matches('/').to_owned();
    let url = url::Url::parse(&server).map_err(|_| ProvisionError::Transport)?;
    match url.scheme() {
        "https" => Ok(server),
        "http" if host_is_loopback(&url) => Ok(server),
        "http" => Err(ProvisionError::CleartextServer),
        _ => Err(ProvisionError::Transport),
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

struct VaultClient {
    http: reqwest::blocking::Client,
    server: String,
}

impl VaultClient {
    fn new(server: &str) -> Result<Self, ProvisionError> {
        let server = normalize_server(server)?;
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ProvisionError::Transport)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let http = reqwest::blocking::Client::builder()
            .use_preconfigured_tls(tls)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ProvisionError::Transport)?;
        Ok(Self { http, server })
    }
}

impl VaultHttp for VaultClient {
    fn exchange(&mut self, request: &VaultRequest<'_>) -> Result<VaultResponse, ProvisionError> {
        let url = format!("{}{}", self.server, request.path);
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| ProvisionError::Transport)?;
        let mut builder = self.http.request(method, url);
        if let Some(content_type) = request.content_type {
            builder = builder.header("content-type", content_type);
        }
        if let Some(accept) = request.accept {
            builder = builder.header("accept", accept);
        }
        if let Some(bearer) = request.bearer {
            builder = builder.header("authorization", format!("Bearer {bearer}"));
        }
        builder = builder.header("Device-Type", "25");
        builder = builder.header("Bitwarden-Client-Name", "cli");
        builder = builder.header("Bitwarden-Client-Version", "2026.1.0");
        if let Some(body) = request.body {
            builder = builder.body(body.to_vec());
        }
        let response = builder.send().map_err(|_| ProvisionError::Transport)?;
        let status = response.status().as_u16();
        let body = response
            .bytes()
            .map_err(|_| ProvisionError::Transport)?
            .to_vec();
        Ok(VaultResponse { status, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_prv_004_api_key_file_is_0600_and_has_no_master_password() {
        let dir = std::env::temp_dir().join(format!("kharon-provision-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api-key.json");
        let password = "master-password-canary";
        write_api_key(
            &path,
            "user.11111111-2222-3333-4444-555555555555",
            "api-secret",
        )
        .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("user.11111111-2222-3333-4444-555555555555"));
        assert!(text.contains("api-secret"));
        assert!(!text.contains(password));
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let err = write_api_key(&path, "user.x", "y").unwrap_err();
        assert!(err.contains("cannot create"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn req_prv_004_cleartext_server_is_refused_except_loopback() {
        let err = normalize_server("http://vault.example").unwrap_err();
        assert_eq!(err.code(), "cleartext_server");
        assert_eq!(
            normalize_server("https://vault.example").unwrap(),
            "https://vault.example"
        );
        assert_eq!(
            normalize_server("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_server("http://localhost").unwrap(),
            "http://localhost"
        );
        assert_eq!(normalize_server("http://[::1]").unwrap(), "http://[::1]");
    }
}
