//! v1 frames. See the crate docs for the layout.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    CLOSE_DIAL_FAILED, CLOSE_GONE, CLOSE_NORMAL, CLOSE_REPLAY_OVERFLOW, CLOSE_RESET, FRAME_ACK,
    FRAME_CLOSE, FRAME_DATA, FRAME_OPEN, FRAME_PING, FRAME_PONG, IDLE_TIMEOUT, MAX_PAYLOAD,
};

/// Header size of a v2 DATA frame: the v1 9 bytes plus the `u64be`
/// cumulative byte offset of the payload within its stream/direction.
pub(crate) const DATA_HEADER_V2: usize = 17;

/// One decoded frame. Payloads are owned so the read buffer can be reused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Broker → agent: dial the configured loopback CDP. Payload empty.
    /// Agent → broker: dial succeeded. Payload empty.
    Open {
        id: u32,
    },
    Data {
        id: u32,
        payload: Vec<u8>,
    },
    /// v2 DATA (REQ-ARCH-006): `offset` is the cumulative byte offset of
    /// `payload` within this stream and direction. Only readable and
    /// writable through the v2 codec.
    Data2 {
        id: u32,
        offset: u64,
        payload: Vec<u8>,
    },
    /// v2 ACK (REQ-ARCH-006): the sender of this frame has received the
    /// stream's bytes contiguously up to `upto` (exclusive).
    Ack {
        id: u32,
        upto: u64,
    },
    Close {
        id: u32,
        reason: u8,
    },
    Ping,
    Pong,
}

impl Frame {
    pub fn id(&self) -> u32 {
        match self {
            Self::Open { id }
            | Self::Data { id, .. }
            | Self::Data2 { id, .. }
            | Self::Ack { id, .. }
            | Self::Close { id, .. } => *id,
            Self::Ping | Self::Pong => 0,
        }
    }
}

/// Encode one frame. Returns [`None`] when the payload exceeds [`MAX_PAYLOAD`].
pub fn encode_frame(frame: &Frame) -> Option<Vec<u8>> {
    let (typ, id, payload): (u8, u32, &[u8]) = match frame {
        Frame::Open { id } => (FRAME_OPEN, *id, &[]),
        Frame::Data { id, payload } => (FRAME_DATA, *id, payload),
        Frame::Close { id, reason } => (FRAME_CLOSE, *id, std::slice::from_ref(reason)),
        Frame::Ping => (FRAME_PING, 0, &[]),
        Frame::Pong => (FRAME_PONG, 0, &[]),
        // v2 frames are not v1-encodable.
        Frame::Data2 { .. } | Frame::Ack { .. } => return None,
    };
    if payload.len() > MAX_PAYLOAD {
        return None;
    }
    let mut out = Vec::with_capacity(9 + payload.len());
    out.push(typ);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// Encode one frame as wire v2 (REQ-ARCH-006). DATA frames carry the
/// `u64be` cumulative offset between the length and the payload (header
/// 17 bytes); ACK frames carry the `u64be` watermark as their payload.
/// A v1 [`Frame::Data`] has no offset and is refused here.
pub fn encode_frame_v2(frame: &Frame) -> Option<Vec<u8>> {
    match frame {
        Frame::Data2 {
            id,
            offset,
            payload,
        } => {
            if payload.len() > MAX_PAYLOAD {
                return None;
            }
            let mut out = Vec::with_capacity(DATA_HEADER_V2 + payload.len());
            out.push(FRAME_DATA);
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(payload);
            Some(out)
        }
        Frame::Ack { id, upto } => {
            let mut out = Vec::with_capacity(9 + 8);
            out.push(FRAME_ACK);
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&8u32.to_be_bytes());
            out.extend_from_slice(&upto.to_be_bytes());
            Some(out)
        }
        Frame::Data { .. } => None,
        other => encode_frame(other),
    }
}

pub(crate) fn parse_frame(typ: u8, id: u32, payload: Vec<u8>) -> Result<Frame, FrameError> {
    match typ {
        FRAME_OPEN => {
            if payload.is_empty() && id != 0 {
                Ok(Frame::Open { id })
            } else {
                // Non-empty OPEN is the pivot refusal: the dial target is
                // not on the wire in v1. Id 0 is reserved.
                Err(FrameError::Protocol)
            }
        }
        FRAME_DATA if id != 0 && payload.len() <= MAX_PAYLOAD => Ok(Frame::Data { id, payload }),
        FRAME_CLOSE if id != 0 && payload.len() == 1 && is_reason(payload[0]) => Ok(Frame::Close {
            id,
            reason: payload[0],
        }),
        FRAME_PING if id == 0 && payload.is_empty() => Ok(Frame::Ping),
        FRAME_PONG if id == 0 && payload.is_empty() => Ok(Frame::Pong),
        _ => Err(FrameError::Protocol),
    }
}

fn is_reason(r: u8) -> bool {
    matches!(r, CLOSE_NORMAL | CLOSE_DIAL_FAILED | CLOSE_RESET)
}

fn is_reason_v2(r: u8) -> bool {
    is_reason(r) || r == CLOSE_REPLAY_OVERFLOW || r == CLOSE_GONE
}

/// Parse one v2 frame. `offset` is the extra header field, present only
/// for DATA. v1 DATA on a v2 connection is a protocol error: it carries
/// no offset, so replay alignment would be an inference.
pub(crate) fn parse_frame_v2(
    typ: u8,
    id: u32,
    offset: Option<u64>,
    payload: Vec<u8>,
) -> Result<Frame, FrameError> {
    match typ {
        FRAME_DATA if id != 0 && payload.len() <= MAX_PAYLOAD => {
            let offset = offset.ok_or(FrameError::Protocol)?;
            Ok(Frame::Data2 {
                id,
                offset,
                payload,
            })
        }
        FRAME_ACK if id != 0 && payload.len() == 8 => Ok(Frame::Ack {
            id,
            upto: u64::from_be_bytes(payload[..8].try_into().expect("8 bytes")),
        }),
        FRAME_CLOSE if id != 0 && payload.len() == 1 && is_reason_v2(payload[0]) => {
            Ok(Frame::Close {
                id,
                reason: payload[0],
            })
        }
        FRAME_OPEN | FRAME_PING | FRAME_PONG => parse_frame(typ, id, payload),
        _ => Err(FrameError::Protocol),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FrameError {
    #[error("connector protocol error")]
    Protocol,
    /// The peer (or the edge in front of it) closed the connection: an
    /// end of stream, no error.
    #[error("connector connection ended")]
    Eof,
    /// Reading the connection failed (reset, TLS or WebSocket error).
    #[error("connector read failed")]
    Io,
    /// Writing the connection failed.
    #[error("connector write failed")]
    Write,
    #[error("connector idle timeout")]
    Idle,
}

pub(crate) async fn read_frame<R>(reader: &mut R) -> Result<Frame, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut hdr = [0u8; 9];
    read_exact_idle(reader, &mut hdr).await?;
    let typ = hdr[0];
    let id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(FrameError::Protocol);
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_idle(reader, &mut payload).await?;
    }
    parse_frame(typ, id, payload)
}

pub(crate) async fn read_frame_v2<R>(reader: &mut R) -> Result<Frame, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut hdr = [0u8; 9];
    read_exact_idle(reader, &mut hdr).await?;
    let typ = hdr[0];
    let id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(FrameError::Protocol);
    }
    let offset = if typ == FRAME_DATA {
        let mut off = [0u8; 8];
        read_exact_idle(reader, &mut off).await?;
        Some(u64::from_be_bytes(off))
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_idle(reader, &mut payload).await?;
    }
    parse_frame_v2(typ, id, offset, payload)
}

pub(crate) async fn write_frame_v2<W>(writer: &mut W, frame: &Frame) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    let bytes = encode_frame_v2(frame).ok_or(FrameError::Protocol)?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|_| FrameError::Write)?;
    writer.flush().await.map_err(|_| FrameError::Write)?;
    Ok(())
}

async fn read_exact_idle<R>(reader: &mut R, buf: &mut [u8]) -> Result<(), FrameError>
where
    R: AsyncRead + Unpin,
{
    match tokio::time::timeout(IDLE_TIMEOUT, reader.read_exact(buf)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(FrameError::Eof),
        Ok(Err(_)) => Err(FrameError::Io),
        Err(_) => Err(FrameError::Idle),
    }
}

pub(crate) async fn write_frame<W>(writer: &mut W, frame: &Frame) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    let bytes = encode_frame(frame).ok_or(FrameError::Protocol)?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|_| FrameError::Write)?;
    writer.flush().await.map_err(|_| FrameError::Write)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_arch_002_frame_round_trip_and_limits() {
        let samples = [
            Frame::Open { id: 1 },
            Frame::Data {
                id: 7,
                payload: b"cdp".to_vec(),
            },
            Frame::Close {
                id: 7,
                reason: CLOSE_DIAL_FAILED,
            },
            Frame::Ping,
            Frame::Pong,
        ];
        for frame in samples {
            let bytes = encode_frame(&frame).unwrap();
            let typ = bytes[0];
            let id = u32::from_be_bytes(bytes[1..5].try_into().unwrap());
            let len = u32::from_be_bytes(bytes[5..9].try_into().unwrap()) as usize;
            let payload = bytes[9..].to_vec();
            assert_eq!(payload.len(), len);
            assert_eq!(parse_frame(typ, id, payload).unwrap(), frame);
        }
        assert!(
            encode_frame(&Frame::Data {
                id: 1,
                payload: vec![0; MAX_PAYLOAD + 1],
            })
            .is_none()
        );
        // A non-empty OPEN is refused: v1 has no broker-supplied dial target.
        assert_eq!(
            parse_frame(FRAME_OPEN, 1, b"127.0.0.1:9222".to_vec()),
            Err(FrameError::Protocol)
        );
        assert_eq!(
            parse_frame(FRAME_OPEN, 0, Vec::new()),
            Err(FrameError::Protocol)
        );
    }

    #[test]
    fn req_arch_006_v2_frame_round_trip() {
        // DATA: 17-byte header, offset between length and payload.
        let frame = Frame::Data2 {
            id: 7,
            offset: 0x0102_0304_0506_0708,
            payload: b"cdp".to_vec(),
        };
        let bytes = encode_frame_v2(&frame).unwrap();
        assert_eq!(bytes.len(), DATA_HEADER_V2 + 3);
        assert_eq!(bytes[0], FRAME_DATA);
        assert_eq!(
            u64::from_be_bytes(bytes[9..17].try_into().unwrap()),
            0x0102_0304_0506_0708
        );
        assert_eq!(
            parse_frame_v2(bytes[0], 7, Some(0x0102_0304_0506_0708), b"cdp".to_vec()).unwrap(),
            frame
        );
        // The v1 codec refuses v2 frames, and v2 refuses v1 DATA.
        assert!(encode_frame(&frame).is_none());
        assert!(
            parse_frame_v2(FRAME_DATA, 7, None, b"cdp".to_vec()).is_err(),
            "v1 DATA (no offset) is not a v2 frame"
        );
        // ACK: 9-byte header, u64 payload.
        let ack = Frame::Ack {
            id: 3,
            upto: 99_999,
        };
        let bytes = encode_frame_v2(&ack).unwrap();
        assert_eq!(bytes.len(), 17);
        assert_eq!(
            parse_frame_v2(FRAME_ACK, 3, None, bytes[9..].to_vec()).unwrap(),
            ack
        );
        // The overflow close reason parses only as v2.
        assert!(parse_frame(FRAME_CLOSE, 1, vec![CLOSE_REPLAY_OVERFLOW]).is_err());
        assert_eq!(
            parse_frame_v2(FRAME_CLOSE, 1, None, vec![CLOSE_REPLAY_OVERFLOW]).unwrap(),
            Frame::Close {
                id: 1,
                reason: CLOSE_REPLAY_OVERFLOW
            }
        );
        // CLOSE_GONE (R7) likewise: v2 only, never a v1 reason.
        assert!(parse_frame(FRAME_CLOSE, 1, vec![CLOSE_GONE]).is_err());
        assert_eq!(
            parse_frame_v2(FRAME_CLOSE, 1, None, vec![CLOSE_GONE]).unwrap(),
            Frame::Close {
                id: 1,
                reason: CLOSE_GONE
            }
        );
    }

    #[test]
    fn req_arch_006_v2_max_frame_fits_ws_write_budget() {
        // A max-payload v2 DATA frame is 16 401 bytes, which spans two
        // TLS 1.3 records (16 384 bytes of plaintext each): each record
        // adds a 5-byte header, the 1-byte inner content type and the
        // 16-byte AEAD tag — 22 bytes per record, ~44 bytes in all.
        // Frame plus that overhead must stay inside one outbound
        // WebSocket message.
        let frame = Frame::Data2 {
            id: 1,
            offset: 0,
            payload: vec![0; MAX_PAYLOAD],
        };
        let bytes = encode_frame_v2(&frame).unwrap();
        assert_eq!(bytes.len(), DATA_HEADER_V2 + MAX_PAYLOAD);
        assert!(
            bytes.len() + 44 <= crate::MAX_WS_WRITE,
            "v2 max frame {} + TLS overhead exceeds MAX_WS_WRITE {}",
            bytes.len(),
            crate::MAX_WS_WRITE
        );
    }
}
