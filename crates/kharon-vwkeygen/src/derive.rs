//! In-memory account material. The master key is dropped before
//! [`derive_account`] returns. Nothing here is sent to the server by itself;
//! [`crate::register`] copies only the wire fields.

use std::fmt;

use base64ct::{Base64, Encoding};
use kharon_bwcrypto::{EncString, Kdf, SymmetricKey, derive_master_key};
use rand::rngs::OsRng;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::ProvisionError;

/// Argon2id memory, kharon's default (SPEC §3.1): 64 MiB.
pub const ARGON2_MEMORY_MIB: u32 = 64;
/// Argon2id time cost, kharon's default.
pub const ARGON2_ITERATIONS: u32 = 3;
/// Argon2id lanes, kharon's default.
pub const ARGON2_PARALLELISM: u32 = 4;

/// KDF type number Vaultwarden stores for Argon2id (`UserKdfType::Argon2id`).
const KDF_TYPE_ARGON2ID: i32 = 1;

/// Keys and wrapped fields for one registration. The master password
/// and master key are not fields. `Debug` prints no key material.
pub struct AccountMaterial {
    pub(crate) email: String,
    pub(crate) auth_hash_b64: Zeroizing<String>,
    pub(crate) wrapped_user_key: String,
    pub(crate) public_key_b64: String,
    pub(crate) encrypted_private_key: String,
    pub(crate) private_key: RsaPrivateKey,
    pub(crate) org_name: String,
    pub(crate) collection_name: String,
    pub(crate) collection_name_enc: String,
    pub(crate) org_wrapped_key: String,
    pub(crate) org_public_b64: String,
    pub(crate) org_encrypted_private: String,
    /// Extra collection names (plaintext) and their EncStrings, in order.
    pub(crate) extra_collections: Vec<(String, String)>,
    /// Org key, retained so it zeroizes with this value. Never serialized.
    #[allow(dead_code)]
    pub(crate) org_key: SymmetricKey,
}

impl AccountMaterial {
    /// The lowercased tenant address this material registers.
    pub fn email(&self) -> &str {
        &self.email
    }
}

impl fmt::Debug for AccountMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountMaterial")
            .field("email", &self.email)
            .field("org_name", &self.org_name)
            .field("collection_name", &self.collection_name)
            .finish_non_exhaustive()
    }
}

/// Derive the account and organization keys at kharon's Argon2id
/// defaults. `email` is trimmed and lowercased; that string is the
/// KDF salt and the address sent to Vaultwarden (the register token's
/// `sub` is compared case-sensitively, 1.37.5 `accounts.rs`).
pub fn derive_account(
    password: &Zeroizing<String>,
    email: &str,
    org_name: &str,
    collection_name: &str,
    extra_collections: &[String],
) -> Result<AccountMaterial, ProvisionError> {
    let email = email.trim().to_lowercase();
    let kdf = Kdf::Argon2id {
        iterations: ARGON2_ITERATIONS,
        memory_mib: ARGON2_MEMORY_MIB,
        parallelism: ARGON2_PARALLELISM,
    };
    let master = derive_master_key(password, &email, &kdf).map_err(|_| ProvisionError::Keygen)?;
    let stretched = master.stretch();
    let auth_hash = master.password_hash(password);
    // `master` drops here, at the end of this statement's uses... it
    // is still in scope until the function returns. Drop it now so the
    // rest of keygen cannot send it.
    drop(master);

    let auth_hash_b64 = Zeroizing::new(Base64::encode_string(auth_hash.as_slice()));
    drop(auth_hash);

    let user_key_bytes = random_64()?;
    let user_key =
        SymmetricKey::from_slice(user_key_bytes.as_slice()).map_err(|_| ProvisionError::Keygen)?;
    let wrapped_user_key =
        EncString::encrypt_symmetric(user_key_bytes.as_slice(), &stretched).to_wire_string();
    drop(user_key_bytes);

    let user_private = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|_| ProvisionError::Keygen)?;
    let user_public = RsaPublicKey::from(&user_private);
    let public_key_b64 = spki_b64(&user_public)?;
    let pkcs8 = user_private
        .to_pkcs8_der()
        .map_err(|_| ProvisionError::Keygen)?;
    let encrypted_private_key =
        EncString::encrypt_symmetric(pkcs8.as_bytes(), &user_key).to_wire_string();
    drop(pkcs8);
    drop(user_key);

    let org_key_bytes = random_64()?;
    let org_key =
        SymmetricKey::from_slice(org_key_bytes.as_slice()).map_err(|_| ProvisionError::Keygen)?;
    let org_wrapped_key = oaep_type4(&user_public, org_key_bytes.as_slice())?;
    drop(org_key_bytes);

    let org_private = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|_| ProvisionError::Keygen)?;
    let org_public = RsaPublicKey::from(&org_private);
    let org_public_b64 = spki_b64(&org_public)?;
    let org_pkcs8 = org_private
        .to_pkcs8_der()
        .map_err(|_| ProvisionError::Keygen)?;
    let org_encrypted_private =
        EncString::encrypt_symmetric(org_pkcs8.as_bytes(), &org_key).to_wire_string();
    drop(org_pkcs8);

    let collection_name_enc =
        EncString::encrypt_symmetric(collection_name.as_bytes(), &org_key).to_wire_string();
    let mut extra = Vec::with_capacity(extra_collections.len());
    for name in extra_collections {
        let enc = EncString::encrypt_symmetric(name.as_bytes(), &org_key).to_wire_string();
        extra.push((name.clone(), enc));
    }

    Ok(AccountMaterial {
        email,
        auth_hash_b64,
        wrapped_user_key,
        public_key_b64,
        encrypted_private_key,
        private_key: user_private,
        org_name: org_name.to_owned(),
        collection_name: collection_name.to_owned(),
        collection_name_enc,
        org_wrapped_key,
        org_public_b64,
        org_encrypted_private,
        extra_collections: extra,
        org_key,
    })
}

fn random_64() -> Result<Zeroizing<[u8; 64]>, ProvisionError> {
    let mut bytes = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(bytes.as_mut_slice()).map_err(|_| ProvisionError::Keygen)?;
    Ok(bytes)
}

fn spki_b64(key: &RsaPublicKey) -> Result<String, ProvisionError> {
    let der = key
        .to_public_key_der()
        .map_err(|_| ProvisionError::Keygen)?;
    Ok(Base64::encode_string(der.as_bytes()))
}

/// RSA-2048 OAEP-SHA1, EncString type 4. Public-key encrypt only.
fn oaep_type4(public: &RsaPublicKey, plaintext: &[u8]) -> Result<String, ProvisionError> {
    let ct = public
        .encrypt(&mut OsRng, Oaep::new::<Sha1>(), plaintext)
        .map_err(|_| ProvisionError::Keygen)?;
    Ok(format!("4.{}", Base64::encode_string(&ct)))
}

pub(crate) fn kdf_type() -> i32 {
    KDF_TYPE_ARGON2ID
}

/// HTTP-sequence tests need a real RSA wrap and no Argon2id. The auth
/// hash is a marker, not a password.
#[cfg(test)]
pub(crate) fn fixture() -> AccountMaterial {
    let user_private = RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa");
    let user_public = RsaPublicKey::from(&user_private);
    let public_key_b64 = spki_b64(&user_public).expect("spki");
    let user_key_bytes = random_64().expect("rng");
    let user_key = SymmetricKey::from_slice(user_key_bytes.as_slice()).expect("key");
    let pkcs8 = user_private.to_pkcs8_der().expect("pkcs8");
    let encrypted_private_key =
        EncString::encrypt_symmetric(pkcs8.as_bytes(), &user_key).to_wire_string();
    let wrapped_user_key =
        EncString::encrypt_symmetric(user_key_bytes.as_slice(), &user_key).to_wire_string();

    let org_key_bytes = random_64().expect("rng");
    let org_key = SymmetricKey::from_slice(org_key_bytes.as_slice()).expect("key");
    let org_wrapped_key = oaep_type4(&user_public, org_key_bytes.as_slice()).expect("oaep");
    let org_private = RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa");
    let org_public = RsaPublicKey::from(&org_private);
    let org_public_b64 = spki_b64(&org_public).expect("spki");
    let org_pkcs8 = org_private.to_pkcs8_der().expect("pkcs8");
    let org_encrypted_private =
        EncString::encrypt_symmetric(org_pkcs8.as_bytes(), &org_key).to_wire_string();
    let collection_name = "kharon";
    let collection_name_enc =
        EncString::encrypt_symmetric(collection_name.as_bytes(), &org_key).to_wire_string();

    AccountMaterial {
        email: "k-aaaaaaaaaaaaaaaaaaaaaaaaaa@tenants.example".to_owned(),
        auth_hash_b64: Zeroizing::new("AUTH-HASH-FIXTURE".to_owned()),
        wrapped_user_key,
        public_key_b64,
        encrypted_private_key,
        private_key: user_private,
        org_name: "kharon".to_owned(),
        collection_name: collection_name.to_owned(),
        collection_name_enc,
        org_wrapped_key,
        org_public_b64,
        org_encrypted_private,
        extra_collections: Vec::new(),
        org_key,
    }
}
