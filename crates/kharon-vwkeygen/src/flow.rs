//! Registration sequence (design steps 3–6). A failed register returns
//! before any login request (REQ-PRV-005). The organization key is the
//! one wrapped in [`crate::derive`] to the public key from that same
//! call; this module has no request that reads a public key back.

use std::fmt;
use std::fmt::Write as _;

use base64ct::{Base64UrlUnpadded, Encoding};
use kharon_bwcrypto::{EncString, decrypt_item_field};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ProvisionError;
use crate::derive::{
    ARGON2_ITERATIONS, ARGON2_MEMORY_MIB, ARGON2_PARALLELISM, AccountMaterial, kdf_type,
};

/// One vault HTTP exchange. The CLI implements this with reqwest.
/// Tests implement it with a script.
pub struct VaultRequest<'a> {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// Path beginning with `/`, no host.
    pub path: &'a str,
    /// `Content-Type` when there is a body.
    pub content_type: Option<&'static str>,
    /// `Accept`, when the route cares (the verification token).
    pub accept: Option<&'static str>,
    /// Bearer access token. Never the master password.
    pub bearer: Option<&'a str>,
    /// Raw body. Form or JSON built by this module.
    pub body: Option<&'a [u8]>,
}

/// Status and body. The body is untrusted server data.
pub struct VaultResponse {
    /// HTTP status.
    pub status: u16,
    /// Response bytes, capped by the caller.
    pub body: Vec<u8>,
}

/// The seam tests mock. One method, so a script can record every call.
pub trait VaultHttp {
    /// Perform one request. Transport failure is [`ProvisionError::Transport`].
    fn exchange(&mut self, request: &VaultRequest<'_>) -> Result<VaultResponse, ProvisionError>;
}

/// What the CLI writes to the API-key file and then discards.
pub struct Provisioned {
    /// Vaultwarden user id, from the access token's `sub`.
    pub user_id: String,
    /// Organization id from `POST /api/organizations`.
    pub org_id: String,
    /// First collection id, from the sync that confirmed the name.
    pub collection_id: String,
    /// Personal API key (`apiKey`). Zeroized on drop.
    pub api_key: Zeroizing<String>,
    /// `user.<uuid>`, the `client_id` setup expects.
    pub client_id: String,
}

impl fmt::Debug for Provisioned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provisioned")
            .field("user_id", &self.user_id)
            .field("org_id", &self.org_id)
            .field("collection_id", &self.collection_id)
            .field("client_id", &self.client_id)
            .field("api_key", &"<redacted>")
            .finish()
    }
}

/// Bitwarden `DeviceType.LinuxCLI`, the same number kharond sends.
const DEVICE_TYPE: &str = "25";
const DEVICE_NAME: &str = "kharon";
const CLIENT_ID: &str = "cli";
const SCOPE: &str = "api offline_access";

/// Register, log in, create the org and collection, mint the personal
/// API key, then check sync. The master password is not an argument.
pub fn register(
    material: &AccountMaterial,
    http: &mut dyn VaultHttp,
) -> Result<Provisioned, ProvisionError> {
    let token = verification_token(material, http)?;
    finish_register(material, &token, http)?;
    let access = password_login(material, http)?;
    let user_id = jwt_sub(&access).ok_or(ProvisionError::NoUserId)?;
    let org_id = create_org(material, &access, http)?;
    for (_, enc) in &material.extra_collections {
        create_collection(&access, &org_id, enc, http)?;
    }
    let api_key = mint_api_key(material, &access, http)?;
    let collection_id = check_sync(material, &access, http)?;
    let client_id = format!("user.{user_id}");
    Ok(Provisioned {
        user_id,
        org_id,
        collection_id,
        api_key,
        client_id,
    })
}

fn verification_token(
    material: &AccountMaterial,
    http: &mut dyn VaultHttp,
) -> Result<String, ProvisionError> {
    #[derive(Serialize)]
    struct Body<'a> {
        email: &'a str,
    }
    let body = serde_json::to_vec(&Body {
        email: &material.email,
    })
    .map_err(|_| ProvisionError::RegistrationFailed)?;
    let response = http.exchange(&VaultRequest {
        method: "POST",
        path: "/identity/accounts/register/send-verification-email",
        content_type: Some("application/json"),
        accept: Some("application/json"),
        bearer: None,
        body: Some(&body),
    })?;
    if !(200..300).contains(&response.status) {
        return Err(classify_register(&response.body));
    }
    // Rocket's `Json<String>` is a JSON string. SMTP-off returns it in
    // the body (1.37.5 identity.rs, `RegisterVerificationResponse::Token`).
    serde_json::from_slice::<String>(&response.body).map_err(|_| ProvisionError::RegistrationFailed)
}

fn finish_register(
    material: &AccountMaterial,
    token: &str,
    http: &mut dyn VaultHttp,
) -> Result<(), ProvisionError> {
    #[derive(Serialize, Clone, Copy)]
    #[serde(rename_all = "camelCase")]
    struct KdfBody {
        kdf: i32,
        kdf_iterations: i32,
        kdf_memory: i32,
        kdf_parallelism: i32,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Authentication<'a> {
        kdf: KdfBody,
        salt: &'a str,
        master_password_authentication_hash: &'a str,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Unlock<'a> {
        kdf: KdfBody,
        salt: &'a str,
        master_key_wrapped_user_key: &'a str,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Asym<'a> {
        public_key: &'a str,
        encrypted_private_key: &'a str,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Finish<'a> {
        email: &'a str,
        email_verification_token: &'a str,
        master_password_authentication: Authentication<'a>,
        master_password_unlock: Unlock<'a>,
        user_asymmetric_keys: Asym<'a>,
    }
    let kdf = KdfBody {
        kdf: kdf_type(),
        kdf_iterations: ARGON2_ITERATIONS as i32,
        kdf_memory: ARGON2_MEMORY_MIB as i32,
        kdf_parallelism: ARGON2_PARALLELISM as i32,
    };
    let body = serde_json::to_vec(&Finish {
        email: &material.email,
        email_verification_token: token,
        master_password_authentication: Authentication {
            kdf: KdfBody { ..kdf },
            salt: &material.email,
            master_password_authentication_hash: &material.auth_hash_b64,
        },
        master_password_unlock: Unlock {
            kdf,
            salt: &material.email,
            master_key_wrapped_user_key: &material.wrapped_user_key,
        },
        user_asymmetric_keys: Asym {
            public_key: &material.public_key_b64,
            encrypted_private_key: &material.encrypted_private_key,
        },
    })
    .map_err(|_| ProvisionError::RegistrationFailed)?;
    let response = http.exchange(&VaultRequest {
        method: "POST",
        path: "/identity/accounts/register/finish",
        content_type: Some("application/json"),
        accept: Some("application/json"),
        bearer: None,
        body: Some(&body),
    })?;
    if (200..300).contains(&response.status) {
        Ok(())
    } else {
        Err(classify_register(&response.body))
    }
}

fn classify_register(body: &[u8]) -> ProvisionError {
    let text = String::from_utf8_lossy(body);
    if text.contains("already exists") || text.contains("Registration not allowed") {
        ProvisionError::TenantAddressTaken
    } else {
        ProvisionError::RegistrationFailed
    }
}

fn password_login(
    material: &AccountMaterial,
    http: &mut dyn VaultHttp,
) -> Result<Zeroizing<String>, ProvisionError> {
    let device = device_id()?;
    let mut form = String::new();
    push_form(&mut form, "grant_type", "password");
    push_form(&mut form, "username", &material.email);
    push_form(&mut form, "password", &material.auth_hash_b64);
    push_form(&mut form, "scope", SCOPE);
    push_form(&mut form, "client_id", CLIENT_ID);
    push_form(&mut form, "device_identifier", &device);
    push_form(&mut form, "device_name", DEVICE_NAME);
    push_form(&mut form, "device_type", DEVICE_TYPE);
    let response = http.exchange(&VaultRequest {
        method: "POST",
        path: "/identity/connect/token",
        content_type: Some("application/x-www-form-urlencoded"),
        accept: Some("application/json"),
        bearer: None,
        body: Some(form.as_bytes()),
    })?;
    if !(200..300).contains(&response.status) {
        return Err(ProvisionError::LoginFailed);
    }
    #[derive(Deserialize)]
    struct Token {
        access_token: String,
    }
    let token: Token =
        serde_json::from_slice(&response.body).map_err(|_| ProvisionError::LoginFailed)?;
    Ok(Zeroizing::new(token.access_token))
}

fn create_org(
    material: &AccountMaterial,
    access: &str,
    http: &mut dyn VaultHttp,
) -> Result<String, ProvisionError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Keys<'a> {
        public_key: &'a str,
        encrypted_private_key: &'a str,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Org<'a> {
        name: &'a str,
        billing_email: &'a str,
        collection_name: &'a str,
        key: &'a str,
        keys: Keys<'a>,
        plan_type: i32,
    }
    let body = serde_json::to_vec(&Org {
        name: &material.org_name,
        billing_email: &material.email,
        collection_name: &material.collection_name_enc,
        key: &material.org_wrapped_key,
        keys: Keys {
            public_key: &material.org_public_b64,
            encrypted_private_key: &material.org_encrypted_private,
        },
        plan_type: 0,
    })
    .map_err(|_| ProvisionError::OrgFailed)?;
    let response = http.exchange(&VaultRequest {
        method: "POST",
        path: "/api/organizations",
        content_type: Some("application/json"),
        accept: Some("application/json"),
        bearer: Some(access),
        body: Some(&body),
    })?;
    if !(200..300).contains(&response.status) {
        return Err(ProvisionError::OrgFailed);
    }
    #[derive(Deserialize)]
    struct Created {
        id: String,
    }
    let created: Created =
        serde_json::from_slice(&response.body).map_err(|_| ProvisionError::OrgFailed)?;
    Ok(created.id)
}

fn create_collection(
    access: &str,
    org_id: &str,
    name_enc: &str,
    http: &mut dyn VaultHttp,
) -> Result<(), ProvisionError> {
    #[derive(Serialize)]
    struct Group;
    #[derive(Serialize)]
    struct Body<'a> {
        name: &'a str,
        groups: [Group; 0],
        users: [Group; 0],
    }
    let body = serde_json::to_vec(&Body {
        name: name_enc,
        groups: [],
        users: [],
    })
    .map_err(|_| ProvisionError::CollectionFailed)?;
    let path = format!("/api/organizations/{org_id}/collections");
    let response = http.exchange(&VaultRequest {
        method: "POST",
        path: &path,
        content_type: Some("application/json"),
        accept: Some("application/json"),
        bearer: Some(access),
        body: Some(&body),
    })?;
    if (200..300).contains(&response.status) {
        Ok(())
    } else {
        Err(ProvisionError::CollectionFailed)
    }
}

fn mint_api_key(
    material: &AccountMaterial,
    access: &str,
    http: &mut dyn VaultHttp,
) -> Result<Zeroizing<String>, ProvisionError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Body<'a> {
        master_password_hash: &'a str,
    }
    let body = serde_json::to_vec(&Body {
        master_password_hash: &material.auth_hash_b64,
    })
    .map_err(|_| ProvisionError::ApiKeyFailed)?;
    let response = http.exchange(&VaultRequest {
        method: "POST",
        path: "/api/accounts/api-key",
        content_type: Some("application/json"),
        accept: Some("application/json"),
        bearer: Some(access),
        body: Some(&body),
    })?;
    if !(200..300).contains(&response.status) {
        return Err(ProvisionError::ApiKeyFailed);
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ApiKey {
        api_key: String,
    }
    let parsed: ApiKey =
        serde_json::from_slice(&response.body).map_err(|_| ProvisionError::ApiKeyFailed)?;
    Ok(Zeroizing::new(parsed.api_key))
}

fn check_sync(
    material: &AccountMaterial,
    access: &str,
    http: &mut dyn VaultHttp,
) -> Result<String, ProvisionError> {
    let response = http.exchange(&VaultRequest {
        method: "GET",
        path: "/api/sync",
        content_type: None,
        accept: Some("application/json"),
        bearer: Some(access),
        body: None,
    })?;
    if !(200..300).contains(&response.status) {
        return Err(ProvisionError::SyncCheck("sync_failed"));
    }
    let value: serde_json::Value = serde_json::from_slice(&response.body)
        .map_err(|_| ProvisionError::SyncCheck("sync_failed"))?;
    let value = normalize_keys(value);
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SyncView {
        profile: Profile,
        #[serde(default)]
        collections: Vec<Collection>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Profile {
        #[serde(default)]
        organizations: Vec<Org>,
    }
    #[derive(Deserialize)]
    struct Org {
        key: Option<String>,
    }
    #[derive(Deserialize)]
    struct Collection {
        id: Option<String>,
        name: Option<String>,
    }
    let sync: SyncView =
        serde_json::from_value(value).map_err(|_| ProvisionError::SyncCheck("sync_failed"))?;
    if sync.profile.organizations.len() != 1 {
        return Err(ProvisionError::SyncCheck("not_one_org"));
    }
    let wrapped = sync.profile.organizations[0]
        .key
        .as_deref()
        .ok_or(ProvisionError::SyncCheck("org_key_unwrap"))?;
    let enc = EncString::parse(wrapped).map_err(|_| ProvisionError::SyncCheck("org_key_unwrap"))?;
    let org_key_bytes = enc
        .decrypt_rsa(&material.private_key)
        .map_err(|_| ProvisionError::SyncCheck("org_key_unwrap"))?;
    let org_key = kharon_bwcrypto::SymmetricKey::from_slice(&org_key_bytes)
        .map_err(|_| ProvisionError::SyncCheck("org_key_unwrap"))?;
    let want = material.collection_name.as_bytes();
    sync.collections
        .iter()
        .find_map(|c| {
            let name = c.name.as_deref()?;
            let parsed = EncString::parse(name).ok()?;
            let matches = decrypt_item_field(&parsed, &org_key, None)
                .map(|pt| pt.as_slice() == want)
                .unwrap_or(false);
            if matches {
                c.id.clone().filter(|id| !id.is_empty())
            } else {
                None
            }
        })
        .ok_or(ProvisionError::SyncCheck("collection_name"))
}

/// Lowercase the first character of every object key so PascalCase and
/// camelCase vault responses share one struct. Third-party JSON.
fn normalize_keys(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let mut chars = k.chars();
                let key = match chars.next() {
                    Some(c) => c.to_lowercase().chain(chars).collect(),
                    None => k,
                };
                out.insert(key, normalize_keys(v));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(normalize_keys).collect())
        }
        other => other,
    }
}

fn jwt_sub(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = Base64UrlUnpadded::decode_vec(payload.trim_end_matches('=')).ok()?;
    #[derive(Deserialize)]
    struct Claims {
        sub: String,
    }
    serde_json::from_slice::<Claims>(&bytes).ok().map(|c| c.sub)
}

fn device_id() -> Result<String, ProvisionError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| ProvisionError::Keygen)?;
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

fn push_form(out: &mut String, key: &str, value: &str) {
    if !out.is_empty() {
        out.push('&');
    }
    let _ = write!(out, "{}={}", form_escape(key), form_escape(value));
}

fn form_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Decrypt a type-4 org-key wrap with the account private key from the
/// same derive. Tests use this to prove the wrap was not made to some
/// other public key.
#[cfg(test)]
pub(crate) fn unwrap_org_key(
    material: &AccountMaterial,
    wrapped: &str,
) -> Result<Vec<u8>, ProvisionError> {
    let enc = EncString::parse(wrapped).map_err(|_| ProvisionError::Keygen)?;
    enc.decrypt_rsa(&material.private_key)
        .map(|z| z.to_vec())
        .map_err(|_| ProvisionError::Keygen)
}
