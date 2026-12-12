//! Tenant addresses: `k-` plus 26 lowercase base32 characters (16 bytes,
//! 128 bits) at the operator's tenant domain (REQ-PRV-003).

use crate::OpError;

/// Random bytes in a tenant address. 16 bytes is 128 bits; base32
/// encodes them as 26 characters with no padding.
pub const ADDRESS_RANDOM_BYTES: usize = 16;

/// Mint a tenant address. The local part is not derived from anything
/// the customer chose.
pub fn mint_address(domain: &str) -> Result<String, OpError> {
    let domain = normalize_domain(domain)?;
    let mut raw = [0u8; ADDRESS_RANDOM_BYTES];
    getrandom::getrandom(&mut raw).map_err(|_| OpError::Rng)?;
    Ok(format!("k-{}@{domain}", base32_lower(&raw)))
}

pub(crate) fn normalize_domain(domain: &str) -> Result<String, OpError> {
    let domain = domain.trim().trim_end_matches('.').to_lowercase();
    if domain.is_empty() || domain.len() > 253 || domain.contains('@') || domain.contains(' ') {
        return Err(OpError::TenantDomain);
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.iter().any(|l| {
        l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(OpError::TenantDomain);
    }
    Ok(domain)
}

/// RFC 4648 base32, lowercase, no padding. 16 bytes → 26 characters.
pub(crate) fn base32_lower(data: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut buf: u64 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buf = (buf << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            out.push(A[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        out.push(A[idx] as char);
    }
    out
}
