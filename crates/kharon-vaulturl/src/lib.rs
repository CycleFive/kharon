//! Vault server URL rule shared by `kharon provision` and
//! `kharon-operator` (#188, #455).
//!
//! `https` is accepted for any host. `http` is accepted only when the
//! host is loopback (`localhost`, a loopback IPv4 address, or `::1`).
//! Cleartext to any other host is refused: the auth hash, the personal
//! API key, and the admin token must not cross the network in the clear.

#![forbid(unsafe_code)]

/// Why a server URL was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerUrlError {
    /// The string is not an `http` or `https` URL.
    Invalid,
    /// `http://` to a host that is not loopback.
    Cleartext,
}

/// Trim space and a trailing slash, then apply the #188 rule.
///
/// Returns the trimmed URL on success.
pub fn normalize_server(server: &str) -> Result<String, ServerUrlError> {
    let server = server.trim().trim_end_matches('/').to_owned();
    let url = url::Url::parse(&server).map_err(|_| ServerUrlError::Invalid)?;
    match url.scheme() {
        "https" => Ok(server),
        "http" if host_is_loopback(&url) => Ok(server),
        "http" => Err(ServerUrlError::Cleartext),
        _ => Err(ServerUrlError::Invalid),
    }
}

/// True when `url`'s host is loopback. Matches on [`url::Host`] so
/// `http://[::1]` is loopback (`host_str` would keep the brackets).
pub fn host_is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_prv_004_cleartext_server_is_refused_except_loopback() {
        assert_eq!(
            normalize_server("http://vault.example").unwrap_err(),
            ServerUrlError::Cleartext
        );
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
        assert_eq!(
            normalize_server("  https://vault.example/  ").unwrap(),
            "https://vault.example"
        );
        assert_eq!(
            normalize_server("not a url").unwrap_err(),
            ServerUrlError::Invalid
        );
    }
}
