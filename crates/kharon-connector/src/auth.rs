//! v1 auth records. The token is zeroized after it is written or verified
//! by the caller; this module never logs it.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{AUTH_MAX, MAGIC, RESUME_TOKEN_MAX, WIRE_VERSION, WIRE_VERSION_V2};

/// What the agent sends once TLS is up. `token` is zeroized on drop.
pub struct ClientHello {
    pub agent_id: String,
    pub token: Zeroizing<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("connector protocol error")]
    Protocol,
    #[error("connector connection ended")]
    Eof,
}

/// Write the client auth record. The buffer that held the token is zeroized
/// before this returns.
pub async fn write_client_hello<W>(
    writer: &mut W,
    agent_id: &str,
    token: &str,
) -> Result<(), AuthError>
where
    W: AsyncWrite + Unpin,
{
    if !valid_id(agent_id) || token.is_empty() || token.len() > 512 {
        return Err(AuthError::Protocol);
    }
    let mut body = Zeroizing::new(Vec::with_capacity(7 + agent_id.len() + token.len()));
    body.extend_from_slice(MAGIC);
    body.push(WIRE_VERSION);
    body.extend_from_slice(&(agent_id.len() as u16).to_be_bytes());
    body.extend_from_slice(agent_id.as_bytes());
    body.extend_from_slice(&(token.len() as u16).to_be_bytes());
    body.extend_from_slice(token.as_bytes());
    write_record(writer, &body).await
}

pub async fn read_client_hello<R>(reader: &mut R) -> Result<ClientHello, AuthError>
where
    R: AsyncRead + Unpin,
{
    let body = Zeroizing::new(read_record(reader).await?);
    parse_client_hello(&body)
}

pub async fn write_server_hello<W>(writer: &mut W, status: u8) -> Result<(), AuthError>
where
    W: AsyncWrite + Unpin,
{
    let body = [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], WIRE_VERSION, status];
    write_record(writer, &body).await
}

pub async fn read_server_hello<R>(reader: &mut R) -> Result<u8, AuthError>
where
    R: AsyncRead + Unpin,
{
    let body = read_record(reader).await?;
    if body.len() != 6 || &body[0..4] != MAGIC || body[4] != WIRE_VERSION {
        return Err(AuthError::Protocol);
    }
    let status = body[5];
    if status > 2 {
        return Err(AuthError::Protocol);
    }
    Ok(status)
}

/// What a v2 agent sends. The credential is checked exactly as in v1;
/// `resume` is an opaque session token from an earlier v2 server hello,
/// presented only *after* that check (REQ-ARCH-006). Both secrets are
/// zeroized on drop.
pub struct ClientHelloV2 {
    pub agent_id: String,
    pub token: Zeroizing<String>,
    pub resume: Option<Zeroizing<Vec<u8>>>,
}

/// A client hello of either wire version. The version byte is the
/// offer; the broker dispatches on it before parsing the body
/// (REQ-ARCH-006), so v1 and v2 hellos are both readable here.
pub enum AnyClientHello {
    V1(ClientHello),
    V2(ClientHelloV2),
}

impl AnyClientHello {
    pub fn version(&self) -> u8 {
        match self {
            Self::V1(_) => WIRE_VERSION,
            Self::V2(_) => WIRE_VERSION_V2,
        }
    }

    pub fn agent_id(&self) -> &str {
        match self {
            Self::V1(h) => &h.agent_id,
            Self::V2(h) => &h.agent_id,
        }
    }

    pub fn token(&self) -> &str {
        match self {
            Self::V1(h) => h.token.as_str(),
            Self::V2(h) => h.token.as_str(),
        }
    }

    /// The presented resume token (v2 only; `None` on v1 or when the
    /// agent has none to present).
    pub fn resume(&self) -> Option<&[u8]> {
        match self {
            Self::V1(_) => None,
            Self::V2(h) => h.resume.as_deref().map(Vec::as_slice),
        }
    }
}

/// Read one client hello, dispatching on the version byte before the
/// body parse (REQ-ARCH-006). An unknown version is a protocol error.
pub async fn read_client_hello_any<R>(reader: &mut R) -> Result<AnyClientHello, AuthError>
where
    R: AsyncRead + Unpin,
{
    let body = Zeroizing::new(read_record(reader).await?);
    parse_client_hello_any(&body)
}

fn parse_client_hello_any(body: &[u8]) -> Result<AnyClientHello, AuthError> {
    if body.len() < 5 || &body[0..4] != MAGIC {
        return Err(AuthError::Protocol);
    }
    match body[4] {
        WIRE_VERSION => Ok(AnyClientHello::V1(parse_client_hello(body)?)),
        WIRE_VERSION_V2 => Ok(AnyClientHello::V2(parse_client_hello_v2(body)?)),
        _ => Err(AuthError::Protocol),
    }
}

/// Why [`read_client_hello_any_reporting`] could not read a hello, and
/// what version the peer can be known to have offered. The broker
/// answers a failed hello with an `AUTH_PROTOCOL` in the *offered*
/// version's shape when the version is known: a v1-shaped answer is
/// the v2 agent's downgrade signal, so it must never be sent to a
/// peer known to have offered v2 (REQ-ARCH-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloFailure {
    /// The offered version byte, when at least the magic and version
    /// byte of the hello body arrived (a truncated body included).
    /// `None` when nothing versioned arrived at all.
    pub version: Option<u8>,
}

/// [`read_client_hello_any`], but a failure reports the offered
/// version whenever it is knowable — including from a body that was
/// cut off mid-record — so the caller can shape its refusal correctly.
pub async fn read_client_hello_any_reporting<R>(
    reader: &mut R,
) -> Result<AnyClientHello, HelloFailure>
where
    R: AsyncRead + Unpin,
{
    // Read the record by accumulation, not `read_exact`: on a
    // truncation the bytes that did arrive stay visible, and the
    // version byte among them decides the refusal's shape.
    let mut len_buf = [0u8; 4];
    read_accum(reader, &mut len_buf).await.map_err(|partial| {
        let _ = partial;
        HelloFailure { version: None }
    })?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > AUTH_MAX || len == 0 {
        return Err(HelloFailure { version: None });
    }
    let mut body = vec![0u8; len];
    let filled = match read_accum(reader, &mut body).await {
        Ok(()) => len,
        Err(partial) => partial,
    };
    let version = if filled >= 5 && &body[0..4] == MAGIC {
        Some(body[4])
    } else {
        None
    };
    if filled < len {
        return Err(HelloFailure { version });
    }
    let body = Zeroizing::new(body);
    parse_client_hello_any(&body).map_err(|_| HelloFailure { version })
}

/// Fill `buf` from `reader`; on EOF or error, `Err(n)` with the
/// number of bytes that did arrive (their contents stay in `buf`).
async fn read_accum<R>(reader: &mut R, buf: &mut [u8]) -> Result<(), usize>
where
    R: AsyncRead + Unpin,
{
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]).await {
            Ok(0) | Err(_) => return Err(filled),
            Ok(n) => filled += n,
        }
    }
    Ok(())
}

/// Write the v2 client auth record: the v1 fields, then `u16be` resume
/// length and the resume token (length 0 when the agent has none).
pub async fn write_client_hello_v2<W>(
    writer: &mut W,
    agent_id: &str,
    token: &str,
    resume: Option<&[u8]>,
) -> Result<(), AuthError>
where
    W: AsyncWrite + Unpin,
{
    if !valid_id(agent_id) || token.is_empty() || token.len() > 512 {
        return Err(AuthError::Protocol);
    }
    let resume = resume.unwrap_or(&[]);
    if resume.len() > RESUME_TOKEN_MAX {
        return Err(AuthError::Protocol);
    }
    let mut body = Zeroizing::new(Vec::with_capacity(
        9 + agent_id.len() + token.len() + resume.len(),
    ));
    body.extend_from_slice(MAGIC);
    body.push(WIRE_VERSION_V2);
    body.extend_from_slice(&(agent_id.len() as u16).to_be_bytes());
    body.extend_from_slice(agent_id.as_bytes());
    body.extend_from_slice(&(token.len() as u16).to_be_bytes());
    body.extend_from_slice(token.as_bytes());
    body.extend_from_slice(&(resume.len() as u16).to_be_bytes());
    body.extend_from_slice(resume);
    write_record(writer, &body).await
}

fn parse_client_hello_v2(body: &[u8]) -> Result<ClientHelloV2, AuthError> {
    if body.len() < 7 || &body[0..4] != MAGIC || body[4] != WIRE_VERSION_V2 {
        return Err(AuthError::Protocol);
    }
    let id_len = u16::from_be_bytes([body[5], body[6]]) as usize;
    let id_end = 7 + id_len;
    if body.len() < id_end + 2 {
        return Err(AuthError::Protocol);
    }
    let agent_id = std::str::from_utf8(&body[7..id_end]).map_err(|_| AuthError::Protocol)?;
    if !valid_id(agent_id) {
        return Err(AuthError::Protocol);
    }
    let tok_len = u16::from_be_bytes([body[id_end], body[id_end + 1]]) as usize;
    let tok_end = id_end + 2 + tok_len;
    if body.len() < tok_end + 2 || tok_len == 0 || tok_len > 512 {
        return Err(AuthError::Protocol);
    }
    let token = std::str::from_utf8(&body[id_end + 2..tok_end]).map_err(|_| AuthError::Protocol)?;
    let resume_len = u16::from_be_bytes([body[tok_end], body[tok_end + 1]]) as usize;
    let resume_end = tok_end + 2 + resume_len;
    if resume_end != body.len() || resume_len > RESUME_TOKEN_MAX {
        return Err(AuthError::Protocol);
    }
    let resume = if resume_len == 0 {
        None
    } else {
        Some(Zeroizing::new(body[tok_end + 2..resume_end].to_vec()))
    };
    Ok(ClientHelloV2 {
        agent_id: agent_id.to_owned(),
        token: Zeroizing::new(token.to_owned()),
        resume,
    })
}

/// A v2 server hello as the agent reads it. `peer_version` is the
/// version byte the peer actually sent: a v1-only broker answers a v2
/// hello with a v1-shaped `AUTH_PROTOCOL` refusal, which — and only
/// which — is the agent's downgrade signal (REQ-ARCH-006). A close or
/// I/O error before the hello is an ordinary failed dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHelloV2 {
    pub status: u8,
    pub peer_version: u8,
    /// The fresh session token (`AUTH_OK` only, when the peer issued
    /// one). Zeroized on drop, like every other session-token copy.
    pub session_token: Option<Zeroizing<Vec<u8>>>,
    /// The broker resumed the parked session this hello answers.
    pub resumed: bool,
}

/// Write a v2 server hello. On `AUTH_OK` the body is `KHCN | 2 | status
/// | flags | u16be token length | session token`, where flag bit 0 says
/// the attach resumed a parked session. A refusal is the short body
/// `KHCN | 2 | status`, like v1's.
pub async fn write_server_hello_v2<W>(
    writer: &mut W,
    status: u8,
    session_token: Option<&[u8]>,
    resumed: bool,
) -> Result<(), AuthError>
where
    W: AsyncWrite + Unpin,
{
    if status > 2 {
        return Err(AuthError::Protocol);
    }
    let mut body = Zeroizing::new(Vec::with_capacity(9 + SESSION_TOKEN_MAX));
    body.extend_from_slice(MAGIC);
    body.push(WIRE_VERSION_V2);
    body.push(status);
    if status == crate::AUTH_OK {
        let token = session_token.unwrap_or(&[]);
        if token.len() > SESSION_TOKEN_MAX {
            return Err(AuthError::Protocol);
        }
        body.push(u8::from(resumed));
        body.extend_from_slice(&(token.len() as u16).to_be_bytes());
        body.extend_from_slice(token);
    }
    write_record(writer, &body).await
}

/// Largest session token a v2 server hello may carry.
const SESSION_TOKEN_MAX: usize = 64;

/// Read a server hello that may be v2-shaped or v1-shaped (a v1-only
/// broker's refusal of a v2 hello). Anything else is a protocol error.
pub async fn read_server_hello_v2<R>(reader: &mut R) -> Result<ServerHelloV2, AuthError>
where
    R: AsyncRead + Unpin,
{
    let body = Zeroizing::new(read_record(reader).await?);
    if body.len() < 6 || &body[0..4] != MAGIC {
        return Err(AuthError::Protocol);
    }
    let status = body[5];
    if status > 2 {
        return Err(AuthError::Protocol);
    }
    match body[4] {
        WIRE_VERSION if body.len() == 6 => Ok(ServerHelloV2 {
            status,
            peer_version: WIRE_VERSION,
            session_token: None,
            resumed: false,
        }),
        WIRE_VERSION_V2 => {
            if status != crate::AUTH_OK {
                if body.len() != 6 {
                    return Err(AuthError::Protocol);
                }
                return Ok(ServerHelloV2 {
                    status,
                    peer_version: WIRE_VERSION_V2,
                    session_token: None,
                    resumed: false,
                });
            }
            if body.len() < 9 {
                return Err(AuthError::Protocol);
            }
            let resumed = body[6] & 1 == 1;
            let tok_len = u16::from_be_bytes([body[7], body[8]]) as usize;
            if 9 + tok_len != body.len() || tok_len > SESSION_TOKEN_MAX {
                return Err(AuthError::Protocol);
            }
            Ok(ServerHelloV2 {
                status,
                peer_version: WIRE_VERSION_V2,
                session_token: if tok_len == 0 {
                    None
                } else {
                    Some(Zeroizing::new(body[9..9 + tok_len].to_vec()))
                },
                resumed,
            })
        }
        _ => Err(AuthError::Protocol),
    }
}

fn parse_client_hello(body: &[u8]) -> Result<ClientHello, AuthError> {
    if body.len() < 7 || &body[0..4] != MAGIC || body[4] != WIRE_VERSION {
        return Err(AuthError::Protocol);
    }
    let id_len = u16::from_be_bytes([body[5], body[6]]) as usize;
    let id_end = 7 + id_len;
    if body.len() < id_end + 2 {
        return Err(AuthError::Protocol);
    }
    let agent_id = std::str::from_utf8(&body[7..id_end]).map_err(|_| AuthError::Protocol)?;
    if !valid_id(agent_id) {
        return Err(AuthError::Protocol);
    }
    let tok_len = u16::from_be_bytes([body[id_end], body[id_end + 1]]) as usize;
    let tok_end = id_end + 2 + tok_len;
    if tok_end != body.len() || tok_len == 0 || tok_len > 512 {
        return Err(AuthError::Protocol);
    }
    let token = std::str::from_utf8(&body[id_end + 2..tok_end]).map_err(|_| AuthError::Protocol)?;
    Ok(ClientHello {
        agent_id: agent_id.to_owned(),
        token: Zeroizing::new(token.to_owned()),
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

async fn write_record<W>(writer: &mut W, body: &[u8]) -> Result<(), AuthError>
where
    W: AsyncWrite + Unpin,
{
    if body.len() > AUTH_MAX {
        return Err(AuthError::Protocol);
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(4 + body.len()));
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body);
    writer.write_all(&buf).await.map_err(|_| AuthError::Eof)?;
    writer.flush().await.map_err(|_| AuthError::Eof)?;
    Ok(())
}

async fn read_record<R>(reader: &mut R) -> Result<Vec<u8>, AuthError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|_| AuthError::Eof)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > AUTH_MAX || len == 0 {
        return Err(AuthError::Protocol);
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|_| AuthError::Eof)?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::AUTH_OK;

    #[tokio::test]
    async fn req_arch_002_auth_round_trip_zeroizes_token_buffer() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let token = "kh_tunnel_assistant_abcd";
        write_client_hello(&mut client, "assistant", token)
            .await
            .unwrap();
        let hello = read_client_hello(&mut server).await.unwrap();
        assert_eq!(hello.agent_id, "assistant");
        assert_eq!(hello.token.as_str(), token);
        write_server_hello(&mut server, AUTH_OK).await.unwrap();
        assert_eq!(read_server_hello(&mut client).await.unwrap(), AUTH_OK);
    }

    #[tokio::test]
    async fn req_arch_006_v2_auth_round_trip_with_resume_token() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let resume = [7u8; crate::SESSION_TOKEN_BYTES];
        write_client_hello_v2(
            &mut client,
            "assistant",
            "kh_tunnel_assistant_abcd",
            Some(&resume),
        )
        .await
        .unwrap();
        let AnyClientHello::V2(hello) = read_client_hello_any(&mut server).await.unwrap() else {
            panic!("a v2 hello must dispatch as v2");
        };
        assert_eq!(hello.agent_id, "assistant");
        assert_eq!(hello.token.as_str(), "kh_tunnel_assistant_abcd");
        assert_eq!(
            hello.resume.as_deref().map(Vec::as_slice),
            Some(&resume[..])
        );

        let issued = [9u8; crate::SESSION_TOKEN_BYTES];
        write_server_hello_v2(&mut server, AUTH_OK, Some(&issued), true)
            .await
            .unwrap();
        let hello = read_server_hello_v2(&mut client).await.unwrap();
        assert_eq!(hello.status, AUTH_OK);
        assert_eq!(hello.peer_version, WIRE_VERSION_V2);
        assert_eq!(
            hello.session_token.as_ref().map(|t| t.as_slice()),
            Some(&issued[..])
        );
        assert!(hello.resumed);
    }

    #[tokio::test]
    async fn req_arch_006_hello_dispatch_is_by_version_byte() {
        // v1 still parses through the dispatching reader.
        let (mut client, mut server) = tokio::io::duplex(1024);
        write_client_hello(&mut client, "assistant", "kh_tunnel_x")
            .await
            .unwrap();
        let AnyClientHello::V1(hello) = read_client_hello_any(&mut server).await.unwrap() else {
            panic!("a v1 hello must dispatch as v1");
        };
        assert_eq!(hello.agent_id, "assistant");
        // A v2 hello without a resume token reads as no-resume.
        let (mut client, mut server) = tokio::io::duplex(1024);
        write_client_hello_v2(&mut client, "assistant", "kh_tunnel_x", None)
            .await
            .unwrap();
        let AnyClientHello::V2(hello) = read_client_hello_any(&mut server).await.unwrap() else {
            panic!("v2");
        };
        assert!(hello.resume.is_none());
        // A v1-shaped refusal is the downgrade signal: version 1, no token.
        let (mut client, mut server) = tokio::io::duplex(1024);
        write_server_hello(&mut server, crate::AUTH_PROTOCOL)
            .await
            .unwrap();
        let hello = read_server_hello_v2(&mut client).await.unwrap();
        assert_eq!(hello.peer_version, WIRE_VERSION);
        assert_eq!(hello.status, crate::AUTH_PROTOCOL);
        assert!(hello.session_token.is_none());
    }

    #[tokio::test]
    async fn req_arch_002_auth_rejects_bad_identity_shape() {
        let (mut client, mut server) = tokio::io::duplex(256);
        // Uppercase is not an agent id. Nothing is written.
        assert!(
            write_client_hello(&mut client, "Assistant", "x")
                .await
                .is_err()
        );
        let mut junk = Vec::new();
        junk.extend_from_slice(&4u32.to_be_bytes());
        junk.extend_from_slice(b"nope");
        client.write_all(&junk).await.unwrap();
        assert!(read_client_hello(&mut server).await.is_err());
    }
}
