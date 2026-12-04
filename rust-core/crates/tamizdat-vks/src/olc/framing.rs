//! 4-byte big-endian length-prefixed framing for OLC handshake and control streams.

use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Error)]
pub enum FramingError {
    #[error("frame exceeds max size ({got} > {max})")]
    FrameTooLarge { got: usize, max: usize },
    #[error("empty frame")]
    EmptyFrame,
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub async fn write_bytes<W: AsyncWrite + Unpin>(
    w: &mut W,
    body: &[u8],
    max_size: usize,
) -> Result<(), FramingError> {
    if body.len() > max_size {
        return Err(FramingError::FrameTooLarge {
            got: body.len(),
            max: max_size,
        });
    }
    let len = u32::try_from(body.len()).map_err(|_| FramingError::FrameTooLarge {
        got: body.len(),
        max: max_size,
    })?;
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(body);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

pub async fn write_json<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    val: &T,
    max_size: usize,
) -> Result<(), FramingError> {
    let body = serde_json::to_vec(val)?;
    write_bytes(w, &body, max_size).await
}

pub async fn read_bytes<R: AsyncRead + Unpin>(
    r: &mut R,
    max_size: usize,
) -> Result<Vec<u8>, FramingError> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 {
        return Err(FramingError::EmptyFrame);
    }
    if len > max_size {
        return Err(FramingError::FrameTooLarge {
            got: len,
            max: max_size,
        });
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(body)
}
