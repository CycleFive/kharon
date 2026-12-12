//! Customer-side keys and registration for a service-hosted Vaultwarden.
//!
//! Used only by the `kharon` CLI (`kharon provision`). kharond does not
//! depend on this crate (REQ-PRV-009): RSA-2048 keygen and RSA-OAEP
//! encrypt live here, not in `kharon-bwcrypto`, which stays a decryptor.
//!
//! The master password and the master key never leave this process.
//! Callers pass the password as `&Zeroizing<String>`. [`derive_account`] drops
//! the master key before returning. [`register`] sends the PBKDF2 auth
//! hash, wrapped keys, and the public key generated in the same
//! [`derive_account`] call. It never fetches a public key from the server.
//!
//! Vaultwarden facts this speaks are from tag 1.37.5. See the crate's
//! callers and the operator runbook.

#![forbid(unsafe_code)]

mod derive;
mod flow;

pub use derive::{
    ARGON2_ITERATIONS, ARGON2_MEMORY_MIB, ARGON2_PARALLELISM, AccountMaterial, derive_account,
};
pub use flow::{Provisioned, VaultHttp, VaultRequest, VaultResponse, register};

#[cfg(test)]
mod tests;

/// Why provisioning stopped. [`ProvisionError::code`] is the stable name.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    /// The address is already registered, or registration was refused.
    /// No login was attempted (REQ-PRV-005).
    #[error("tenant address is already registered")]
    TenantAddressTaken,
    /// Verification or register/finish failed before any login.
    #[error("registration failed before login")]
    RegistrationFailed,
    /// Password grant did not return an access token.
    #[error("login failed")]
    LoginFailed,
    /// `POST /api/organizations` failed.
    #[error("organization creation failed")]
    OrgFailed,
    /// A further collection could not be created.
    #[error("collection creation failed")]
    CollectionFailed,
    /// `POST /api/accounts/api-key` failed.
    #[error("api key request failed")]
    ApiKeyFailed,
    /// Sync did not show one org, an unwrapping org key, and the collection.
    #[error("sync check failed ({0})")]
    SyncCheck(&'static str),
    /// Local key generation failed.
    #[error("key generation failed")]
    Keygen,
    /// The vault HTTP exchange failed.
    #[error("vault request failed")]
    Transport,
    /// The access token did not carry a user id.
    #[error("login token had no user id")]
    NoUserId,
    /// The server URL is cleartext to a host that is not loopback.
    #[error("server URL is not https")]
    CleartextServer,
}

impl ProvisionError {
    /// Stable machine-readable name.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TenantAddressTaken => "tenant_address_taken",
            Self::RegistrationFailed => "registration_failed",
            Self::LoginFailed => "login_failed",
            Self::OrgFailed => "org_failed",
            Self::CollectionFailed => "collection_failed",
            Self::ApiKeyFailed => "api_key_failed",
            Self::SyncCheck(code) => code,
            Self::Keygen => "keygen",
            Self::Transport => "transport",
            Self::NoUserId => "no_user_id",
            Self::CleartextServer => "cleartext_server",
        }
    }
}
