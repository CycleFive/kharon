//! Cookie session against `/admin`. The login secret is dropped once
//! the settings page has been checked and the `VW_ADMIN` cookie taken.
//! Response bodies are parsed into typed values and not logged.

use std::fmt;
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, COOKIE, HeaderMap, SET_COOKIE};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::OpError;
use crate::model::{AdminApi, AdminUser, SupportConfig};
use crate::preflight::login_token_shape;

/// A logged-in admin session. Holds the cookie, not the token.
pub struct HttpAdmin {
    http: reqwest::blocking::Client,
    /// Vault base, no trailing slash.
    server: String,
    cookie: Zeroizing<String>,
}

impl fmt::Debug for HttpAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAdmin")
            .field("server", &self.server)
            .field("cookie", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl HttpAdmin {
    /// `POST /admin`, check the token shape, keep only the cookie.
    pub fn connect(server: &str, token: Zeroizing<String>) -> Result<Self, OpError> {
        let server = crate::config::normalize_server(server)?;
        let http = client()?;
        let (headers, html) = post_login(&http, &server, &token)?;
        drop(token);
        let shape = login_token_shape(&html);
        drop(html);
        shape?;
        let cookie = vw_cookie(&headers).ok_or(OpError::AdminLoginFailed)?;
        Ok(Self {
            http,
            server,
            cookie: Zeroizing::new(cookie),
        })
    }

    /// `GET /admin/diagnostics/config`.
    pub fn diagnostics(&self) -> Result<SupportConfig, OpError> {
        let (status, body) = self.send("GET", "diagnostics/config", None)?;
        if !(200..300).contains(&status) {
            return Err(OpError::AdminHttp(status));
        }
        serde_json::from_slice(&body).map_err(|_| OpError::DiagnosticsUnreadable)
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), OpError> {
        let url = format!("{}/admin/{path}", self.server);
        let method =
            reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| OpError::Transport)?;
        let mut req = self
            .http
            .request(method, url)
            .header(COOKIE, format!("VW_ADMIN={}", self.cookie.as_str()))
            .header("accept", "application/json");
        if let Some(body) = body {
            req = req.header(CONTENT_TYPE, "application/json").body(body);
        }
        let resp = req.send().map_err(|_| OpError::Transport)?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().map_err(|_| OpError::Transport)?.to_vec();
        Ok((status, bytes))
    }
}

impl AdminApi for HttpAdmin {
    fn user_by_mail(&mut self, email: &str) -> Result<Option<AdminUser>, OpError> {
        let (status, body) = self.send(
            "GET",
            &format!("users/by-mail/{}", path_segment(email)),
            None,
        )?;
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(OpError::AdminHttp(status));
        }
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|_| OpError::AdminBody)
    }

    fn users(&mut self) -> Result<Vec<AdminUser>, OpError> {
        let (status, body) = self.send("GET", "users", None)?;
        if !(200..300).contains(&status) {
            return Err(OpError::AdminHttp(status));
        }
        serde_json::from_slice(&body).map_err(|_| OpError::AdminBody)
    }

    fn invite(&mut self, email: &str) -> Result<AdminUser, OpError> {
        #[derive(Serialize)]
        struct Body<'a> {
            email: &'a str,
        }
        let bytes = serde_json::to_vec(&Body { email }).map_err(|_| OpError::AdminBody)?;
        let (status, body) = self.send("POST", "invite", Some(bytes))?;
        if status == 409 {
            return Err(OpError::TenantAddressTaken);
        }
        if !(200..300).contains(&status) {
            return Err(OpError::AdminHttp(status));
        }
        serde_json::from_slice(&body).map_err(|_| OpError::AdminBody)
    }

    fn disable_user(&mut self, id: &str) -> Result<(), OpError> {
        self.empty_post(&format!("users/{}/disable", path_segment(id)))
    }

    fn delete_user(&mut self, id: &str) -> Result<(), OpError> {
        self.empty_post(&format!("users/{}/delete", path_segment(id)))
    }

    fn delete_org(&mut self, id: &str) -> Result<(), OpError> {
        self.empty_post(&format!("organizations/{}/delete", path_segment(id)))
    }
}

impl HttpAdmin {
    fn empty_post(&self, path: &str) -> Result<(), OpError> {
        // 1.37.5 routes declared `format = "application/json"` need the
        // content type even with no fields. `{}` is an empty object.
        let (status, _) = self.send("POST", path, Some(b"{}".to_vec()))?;
        if status == 404 || (200..300).contains(&status) {
            Ok(())
        } else {
            Err(OpError::AdminHttp(status))
        }
    }
}

fn post_login(
    http: &reqwest::blocking::Client,
    server: &str,
    token: &str,
) -> Result<(HeaderMap, Zeroizing<String>), OpError> {
    let mut form = Zeroizing::new(String::from("token="));
    form.push_str(&form_escape(token));
    let resp = http
        .post(format!("{server}/admin"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form.as_bytes().to_vec())
        .send()
        .map_err(|_| OpError::Transport)?;
    drop(form);
    let headers = resp.headers().clone();
    let status = resp.status().as_u16();
    let html = Zeroizing::new(resp.text().map_err(|_| OpError::Transport)?);
    if status == 401 || status == 429 {
        drop(html);
        return Err(OpError::AdminLoginFailed);
    }
    if !(200..300).contains(&status) && status != 302 {
        drop(html);
        return Err(OpError::AdminLoginFailed);
    }
    Ok((headers, html))
}

fn vw_cookie(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(SET_COOKIE) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for part in text.split(';') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix("VW_ADMIN=")
                && !v.is_empty()
            {
                return Some(v.to_owned());
            }
        }
    }
    None
}

fn path_segment(value: &str) -> String {
    form_escape(value)
}

fn form_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn client() -> Result<reqwest::blocking::Client, OpError> {
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| OpError::Transport)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::blocking::Client::builder()
        .use_preconfigured_tls(tls)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| OpError::Transport)
}
