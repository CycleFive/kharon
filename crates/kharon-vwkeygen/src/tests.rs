//! Offline REQ-PRV-004 and REQ-PRV-005. No Vaultwarden process.

use argon2::{Algorithm, Argon2, Params, Version};
use base64ct::{Base64, Encoding};
use kharon_bwcrypto::{EncString, SymmetricKey, decrypt_item_field};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::derive::{self, fixture};
use crate::flow::{VaultHttp, VaultRequest, VaultResponse, register, unwrap_org_key};
use crate::{AccountMaterial, ProvisionError};

struct Script {
    calls: Vec<Call>,
    mode: Mode,
    material: Option<SyncParts>,
}

struct Call {
    method: String,
    path: String,
    body: Vec<u8>,
}

struct SyncParts {
    org_wrapped: String,
    collection_enc: String,
}

enum Mode {
    Happy,
    Taken,
}

impl Script {
    fn happy(material: &AccountMaterial) -> Self {
        Self {
            calls: Vec::new(),
            mode: Mode::Happy,
            material: Some(SyncParts {
                org_wrapped: material.org_wrapped_key.clone(),
                collection_enc: material.collection_name_enc.clone(),
            }),
        }
    }

    fn taken() -> Self {
        Self {
            calls: Vec::new(),
            mode: Mode::Taken,
            material: None,
        }
    }
}

impl VaultHttp for Script {
    fn exchange(&mut self, request: &VaultRequest<'_>) -> Result<VaultResponse, ProvisionError> {
        self.calls.push(Call {
            method: request.method.to_owned(),
            path: request.path.to_owned(),
            body: request.body.unwrap_or_default().to_vec(),
        });
        let path = request.path;
        if path.contains("public-key") {
            return Ok(VaultResponse {
                status: 200,
                body: br#"{"publicKey":"should-not-be-fetched"}"#.to_vec(),
            });
        }
        match self.mode {
            Mode::Taken if path.ends_with("/register/finish") => Ok(VaultResponse {
                status: 400,
                body: br#"{"message":"Registration not allowed or user already exists"}"#.to_vec(),
            }),
            Mode::Taken => Ok(VaultResponse {
                status: 200,
                body: br#""verify-token""#.to_vec(),
            }),
            Mode::Happy if path.ends_with("send-verification-email") => Ok(VaultResponse {
                status: 200,
                body: br#""verify-token""#.to_vec(),
            }),
            Mode::Happy if path.ends_with("/register/finish") => Ok(VaultResponse {
                status: 200,
                body: br#"{"object":"registerFinish"}"#.to_vec(),
            }),
            Mode::Happy if path.ends_with("/connect/token") => Ok(VaultResponse {
                status: 200,
                body: format!(
                    r#"{{"access_token":"{}"}}"#,
                    fake_jwt("11111111-2222-3333-4444-555555555555")
                )
                .into_bytes(),
            }),
            Mode::Happy if path == "/api/organizations" => Ok(VaultResponse {
                status: 200,
                body: br#"{"id":"org-1"}"#.to_vec(),
            }),
            Mode::Happy if path.ends_with("/api-key") => Ok(VaultResponse {
                status: 200,
                body: br#"{"apiKey":"api-key-fixture","object":"apiKey"}"#.to_vec(),
            }),
            Mode::Happy if path == "/api/sync" => {
                let parts = self.material.as_ref().expect("sync parts");
                let body = format!(
                    r#"{{"Profile":{{"Id":"11111111-2222-3333-4444-555555555555","Email":"k@tenants.example","Organizations":[{{"Id":"org-1","Key":"{}"}}]}},"Collections":[{{"Id":"col-1","OrganizationId":"org-1","Name":"{}"}}]}}"#,
                    parts.org_wrapped, parts.collection_enc
                );
                Ok(VaultResponse {
                    status: 200,
                    body: body.into_bytes(),
                })
            }
            Mode::Happy => Ok(VaultResponse {
                status: 500,
                body: b"unexpected".to_vec(),
            }),
        }
    }
}

fn fake_jwt(sub: &str) -> String {
    let payload =
        base64ct::Base64UrlUnpadded::encode_string(format!(r#"{{"sub":"{sub}"}}"#).as_bytes());
    format!("e30.{payload}.sig")
}

fn bodies(script: &Script) -> Vec<u8> {
    let mut all = Vec::new();
    for call in &script.calls {
        all.extend_from_slice(&call.body);
        all.extend_from_slice(call.path.as_bytes());
    }
    all
}

#[test]
fn req_prv_005_failed_registration_makes_no_login_request() {
    let material = fixture();
    let mut script = Script::taken();
    let err = register(&material, &mut script).unwrap_err();
    assert_eq!(err.code(), "tenant_address_taken");
    assert!(
        script
            .calls
            .iter()
            .all(|c| !c.path.contains("/connect/token")),
        "login must not run: {:?}",
        script.calls.iter().map(|c| &c.path).collect::<Vec<_>>()
    );
    assert_eq!(script.calls.len(), 2, "verification and finish only");
}

#[test]
fn req_prv_004_never_fetches_a_public_key_and_wraps_to_the_local_one() {
    let material = fixture();
    let mut script = Script::happy(&material);
    let done = register(&material, &mut script).unwrap();
    assert!(
        script.calls.iter().all(|c| !c.path.contains("public-key")),
        "step 5 must not GET a public key"
    );
    assert!(
        script
            .calls
            .iter()
            .all(|c| c.method == "POST" || c.method == "GET")
    );
    assert_eq!(done.client_id, "user.11111111-2222-3333-4444-555555555555");
    assert_eq!(done.org_id, "org-1");
    assert_eq!(done.collection_id, "col-1");
    let org = script
        .calls
        .iter()
        .find(|c| c.path == "/api/organizations")
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&org.body).unwrap();
    assert_eq!(v["key"].as_str(), Some(material.org_wrapped_key.as_str()));
    let finish = script
        .calls
        .iter()
        .find(|c| c.path.ends_with("/register/finish"))
        .unwrap();
    let reg: serde_json::Value = serde_json::from_slice(&finish.body).unwrap();
    assert_eq!(
        reg["userAsymmetricKeys"]["publicKey"].as_str(),
        Some(material.public_key_b64.as_str())
    );
    let unwrapped = unwrap_org_key(&material, &material.org_wrapped_key).unwrap();
    assert_eq!(unwrapped.len(), 64);
    let org_key = SymmetricKey::from_slice(&unwrapped).unwrap();
    let name = EncString::parse(&material.collection_name_enc).unwrap();
    let pt = decrypt_item_field(&name, &org_key, None).unwrap();
    assert_eq!(&pt[..], b"kharon");
    let known = EncString::encrypt_symmetric(b"known-item-password", &org_key);
    let back = decrypt_item_field(&known, &org_key, None).unwrap();
    assert_eq!(&back[..], b"known-item-password");
}

#[test]
fn req_prv_004_capture_holds_the_auth_hash_not_the_password_or_master_key() {
    let password = Zeroizing::new("kharon provision capture password".to_owned());
    let email = "K-Capture@Tenants.Example";
    let material = derive::derive_account(&password, email, "kharon", "kharon", &[]).unwrap();
    assert_eq!(material.email, "k-capture@tenants.example");
    let mut script = Script::happy(&material);
    register(&material, &mut script).unwrap();
    let blob = bodies(&script);
    let blob_text = String::from_utf8_lossy(&blob);
    assert!(
        blob_text.contains(material.auth_hash_b64.as_str()),
        "auth hash must be on the wire"
    );
    assert!(
        !blob_text.contains(password.as_str()),
        "master password must not be sent"
    );
    let raw = raw_master_key(password.as_str(), email);
    let b64 = Base64::encode_string(&raw);
    assert!(
        !blob_text.contains(&b64),
        "master key base64 must not be sent"
    );
    assert!(
        !blob.windows(raw.len()).any(|w| w == raw.as_slice()),
        "master key bytes must not be sent"
    );
    assert_ne!(b64, material.auth_hash_b64.as_str());
}

/// Independent Argon2id of the master key, same construction as
/// `kharon-bwcrypto` (salt = SHA-256 of the lowercased email). Used
/// only to prove those bytes are absent from the capture. `MasterKey`
/// does not expose them.
fn raw_master_key(password: &str, email: &str) -> Zeroizing<Vec<u8>> {
    let salt = Sha256::digest(email.trim().to_lowercase().as_bytes());
    let params = Params::new(
        derive::ARGON2_MEMORY_MIB * 1024,
        derive::ARGON2_ITERATIONS,
        derive::ARGON2_PARALLELISM,
        Some(32),
    )
    .unwrap();
    let mut out = Zeroizing::new(vec![0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .unwrap();
    out
}

#[test]
fn req_prv_004_debug_omits_key_material() {
    let material = fixture();
    let rendered = format!("{material:?}");
    assert!(!rendered.contains("AUTH-HASH-FIXTURE"));
    assert!(!rendered.contains(&material.public_key_b64));
    assert!(!rendered.contains(&material.org_wrapped_key));
}
