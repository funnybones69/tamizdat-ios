//! Protocol-level destination sniffing (TLS ClientHello SNI and HTTP `Host:`).
//!
//! Direct Rust port of Go `internal/sniff/{sniff,tls,http}.go`.
//! Peeks up to [`MAX_PEEK_BYTES`] (4 KiB) from a TCP/H2 stream without
//! consuming bytes, returning a [`BufferedStream`] that replays the captured
//! prefix before delegating to the underlying stream.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::oneshot;
use tokio::task::AbortHandle;

/// Maximum bytes read from the stream prefix during sniffing (4 KiB).
pub const MAX_PEEK_BYTES: usize = 4096;

/// How long [`peek_stream`] waits for initial bytes before proceeding without
/// a sniff override (matches Go `PeekTimeout = 1500ms`).
pub const PEEK_TIMEOUT: Duration = Duration::from_millis(1500);

/// Function inspecting the peeked stream prefix and returning an extracted hostname.
pub type Sniffer = fn(&[u8]) -> Option<String>;

/// Errors returned by [`peek_stream`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SniffError {
    #[error("sniff: no data within timeout")]
    NoData,
    #[error("sniff: no sniffer matched")]
    NoSniffer,
}

/// Default ordered sniffer chain (TLS SNI first, then plain HTTP `Host:`).
pub fn default_sniffers() -> &'static [Sniffer] {
    &[tls_client_hello, http_host]
}

/// Result of a background initial read on the split `ReadHalf`.
struct PeekOutcome<S> {
    reader: ReadHalf<S>,
    buf: Vec<u8>,
    offset: usize,
    read_err: Option<io::Error>,
}

enum ReadState<S> {
    /// Background initial read still in flight; receiver yields `(ReadHalf, buf)`.
    Pending(oneshot::Receiver<PeekOutcome<S>>),
    /// Initial read completed; drain `buf[offset..]`, then read directly from `reader`.
    Ready(PeekOutcome<S>),
}

/// Prefix-replaying stream wrapper returned by [`peek_stream`].
///
/// Mirrors Go's `sniff.BufferedConn`: `stream` is split into independent
/// `ReadHalf` and `WriteHalf`. A single background task performs the initial
/// read on `ReadHalf` (up to [`MAX_PEEK_BYTES`]) without touching any deadline,
/// while `WriteHalf` remains immediately writable for server-speaks-first
/// protocols (SSH, SMTP, IMAP, MySQL) even if the initial peek timed out.
pub struct BufferedStream<S> {
    read_state: ReadState<S>,
    writer: WriteHalf<S>,
    abort_handle: Option<AbortHandle>,
}

impl<S> Drop for BufferedStream<S> {
    fn drop(&mut self) {
        if let Some(handle) = self.abort_handle.take() {
            handle.abort();
        }
    }
}

impl<S> Unpin for BufferedStream<S> {}

impl<S: AsyncRead + AsyncWrite> BufferedStream<S> {
    /// Construct a `BufferedStream` from an already-captured prefix and stream.
    pub fn from_parts(inner: S, prefix: Vec<u8>) -> Self {
        let (reader, writer) = tokio::io::split(inner);
        Self {
            read_state: ReadState::Ready(PeekOutcome {
                reader,
                buf: prefix,
                offset: 0,
                read_err: None,
            }),
            writer,
            abort_handle: None,
        }
    }
}

impl<S: AsyncRead> AsyncRead for BufferedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.read_state {
                ReadState::Pending(rx) => match Pin::new(rx).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(outcome)) => {
                        self.abort_handle = None;
                        self.read_state = ReadState::Ready(outcome);
                    }
                    Poll::Ready(Err(_)) => {
                        self.abort_handle = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "sniff background reader task cancelled",
                        )));
                    }
                },
                ReadState::Ready(outcome) => {
                    if outcome.offset < outcome.buf.len() {
                        let avail = &outcome.buf[outcome.offset..];
                        let n = avail.len().min(dst.remaining());
                        dst.put_slice(&avail[..n]);
                        outcome.offset += n;
                        if outcome.offset == outcome.buf.len() {
                            outcome.buf = Vec::new();
                            outcome.offset = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if let Some(err) = outcome.read_err.take() {
                        return Poll::Ready(Err(err));
                    }
                    return Pin::new(&mut outcome.reader).poll_read(cx, dst);
                }
            }
        }
    }
}

impl<S: AsyncWrite> AsyncWrite for BufferedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

/// Peek up to [`MAX_PEEK_BYTES`] from `stream` waiting at most [`PEEK_TIMEOUT`],
/// run `sniffers` in order, and always return a [`BufferedStream`] that replays
/// every read byte downstream while keeping the write half immediately usable.
pub async fn peek_stream<S>(
    stream: S,
    sniffers: &[Sniffer],
) -> (Option<String>, BufferedStream<S>, Option<SniffError>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    peek_stream_with_timeout(stream, sniffers, PEEK_TIMEOUT).await
}

/// Returns `true` when `buf` looks like an incomplete TLS ClientHello record
/// or plain HTTP request header that may yield an SNI/Host with more bytes.
fn needs_more_peek_bytes(buf: &[u8]) -> bool {
    if buf.is_empty() || buf.len() >= MAX_PEEK_BYTES {
        return false;
    }
    if buf[0] == 0x16 {
        if tls_client_hello(buf).is_some() {
            return false;
        }
        if buf.len() < 5 {
            return true;
        }
        if buf[1] != 0x03 {
            return false;
        }
        let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let target = 5usize.saturating_add(record_len).min(MAX_PEEK_BYTES);
        return buf.len() < target;
    }
    if http_host(buf).is_some() {
        return false;
    }
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
        return false;
    }
    if looks_like_http_method(buf) {
        return true;
    }
    // Partial HTTP method prefix (e.g. "GE" or "PO" in first tiny TCP segment).
    if buf.len() < 8 && buf.iter().all(|&b| b.is_ascii_uppercase()) {
        const METHODS: &[&[u8]] = &[
            b"GET ",
            b"POST ",
            b"HEAD ",
            b"PUT ",
            b"DELETE ",
            b"OPTIONS ",
            b"PATCH ",
            b"CONNECT ",
        ];
        return METHODS.iter().any(|m| m.starts_with(buf));
    }
    false
}

/// Same as [`peek_stream`] with an explicit wait timeout (useful for tests).
pub async fn peek_stream_with_timeout<S>(
    stream: S,
    sniffers: &[Sniffer],
    timeout: Duration,
) -> (Option<String>, BufferedStream<S>, Option<SniffError>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, writer) = tokio::io::split(stream);
    let (tx, rx) = oneshot::channel::<PeekOutcome<S>>();
    let preview: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let preview_writer = Arc::clone(&preview);
    let (notify_tx, notify_rx) = oneshot::channel::<()>();

    // Reserve a tiny margin inside the follow-up read budget so a stalled
    // fragmented ClientHello flushes its partial prefix before the outer timeout.
    let follow_up_budget = if timeout > Duration::from_millis(15) {
        timeout - Duration::from_millis(5)
    } else {
        timeout
    };
    let follow_up_deadline = tokio::time::Instant::now() + follow_up_budget;

    let join_handle = tokio::spawn(async move {
        let mut buf = Vec::with_capacity(MAX_PEEK_BYTES.min(512));
        let mut tmp = [0u8; MAX_PEEK_BYTES];
        let mut read_err = None;

        // First read has no internal timeout so server-speaks-first protocols
        // (SSH/SMTP) can still complete after `WriteHalf` sends the banner.
        match reader.read(&mut tmp).await {
            Ok(0) => {}
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                // Keep reading fragments until a complete TLS ClientHello record
                // or HTTP header is assembled (up to MAX_PEEK_BYTES) or deadline hits.
                while needs_more_peek_bytes(&buf) {
                    let now = tokio::time::Instant::now();
                    if now >= follow_up_deadline {
                        break;
                    }
                    let rem = MAX_PEEK_BYTES - buf.len();
                    match tokio::time::timeout_at(follow_up_deadline, reader.read(&mut tmp[..rem]))
                        .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(k)) => buf.extend_from_slice(&tmp[..k]),
                        Ok(Err(e)) => {
                            read_err = Some(e);
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            Err(e) => {
                read_err = Some(e);
            }
        }

        if !buf.is_empty() {
            *preview_writer.lock() = Some(buf.clone());
        }
        let _ = notify_tx.send(());
        let _ = tx.send(PeekOutcome {
            reader,
            buf,
            offset: 0,
            read_err,
        });
    });
    let abort_handle = join_handle.abort_handle();

    // Wait up to `timeout` for the background read to produce bytes.
    // On timeout, the background read task keeps running on `ReadHalf` while
    // `WriteHalf` is immediately writable on the returned `BufferedStream`;
    // dropping `BufferedStream` aborts the task so `S` is never leaked.
    let timed_out = tokio::time::timeout(timeout, notify_rx).await.is_err();

    let (read_state, kept_abort) = if !timed_out {
        match rx.await {
            Ok(outcome) => (ReadState::Ready(outcome), None),
            Err(_) => {
                let (_, dead_rx) = oneshot::channel();
                (ReadState::Pending(dead_rx), None)
            }
        }
    } else {
        (ReadState::Pending(rx), Some(abort_handle))
    };

    let buffered = BufferedStream {
        read_state,
        writer,
        abort_handle: kept_abort,
    };

    let data = preview.lock().take().unwrap_or_default();
    if data.is_empty() {
        return (None, buffered, Some(SniffError::NoData));
    }
    for sniffer in sniffers {
        if let Some(host) = sniffer(&data) {
            if !host.is_empty() {
                return (Some(host), buffered, None);
            }
        }
    }
    (None, buffered, Some(SniffError::NoSniffer))
}

/// Extract the TLS ClientHello SNI hostname (RFC 5246 §7.4.1.2, RFC 6066 §3).
///
/// Tolerates truncated trailing extensions and normalizes the hostname to
/// lowercase trimmed ASCII.
pub fn tls_client_hello(data: &[u8]) -> Option<String> {
    if data.len() < 5 {
        return None;
    }
    // content_type = 0x16 (handshake), legacy_version major = 0x03 (TLS 1.0–1.3)
    if data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let mut record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if record_len < 4 || 5 + record_len > data.len() {
        record_len = data.len() - 5;
    }
    let body = &data[5..5 + record_len];
    if body.len() < 4 || body[0] != 0x01 {
        return None;
    }
    let hs_len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | (body[3] as usize);
    let mut hello = &body[4..];
    if hs_len < hello.len() {
        hello = &hello[..hs_len];
    }
    parse_client_hello_extensions(hello)
}

fn parse_client_hello_extensions(hello: &[u8]) -> Option<String> {
    // legacy_version (2) + random (32) = 34 bytes
    if hello.len() < 34 {
        return None;
    }
    let mut p = 34usize;

    // session_id
    let sid_len = *hello.get(p)? as usize;
    p += 1;
    p = p.checked_add(sid_len)?;
    if p > hello.len() {
        return None;
    }

    // cipher_suites
    if p + 2 > hello.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
    p += 2;
    p = p.checked_add(cs_len)?;
    if p > hello.len() {
        return None;
    }

    // compression_methods
    let cm_len = *hello.get(p)? as usize;
    p += 1;
    p = p.checked_add(cm_len)?;
    if p > hello.len() {
        return None;
    }

    // extensions length
    if p + 2 > hello.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
    p += 2;
    let ext_end = p.saturating_add(ext_len).min(hello.len());

    while p + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hello[p], hello[p + 1]]);
        let ext_data_len = u16::from_be_bytes([hello[p + 2], hello[p + 3]]) as usize;
        p += 4;
        if p + ext_data_len > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            return parse_sni(&hello[p..p + ext_data_len]);
        }
        p += ext_data_len;
    }
    None
}

fn parse_sni(ext: &[u8]) -> Option<String> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if list_len + 2 > ext.len() {
        return None;
    }
    let list = &ext[2..2 + list_len];
    let mut p = 0usize;
    while p + 3 <= list.len() {
        let name_type = list[p];
        let name_len = u16::from_be_bytes([list[p + 1], list[p + 2]]) as usize;
        p += 3;
        if p + name_len > list.len() {
            return None;
        }
        if name_type == 0x00 {
            let name = std::str::from_utf8(&list[p..p + name_len])
                .ok()?
                .trim()
                .to_ascii_lowercase();
            if name.is_empty() {
                return None;
            }
            return Some(name);
        }
        p += name_len;
    }
    None
}

/// Extract the `Host:` header value from an HTTP/1.x request prefix.
///
/// Strips any optional `:port` suffix and lowercases the hostname.
pub fn http_host(data: &[u8]) -> Option<String> {
    if data.len() < 16 || !looks_like_http_method(data) {
        return None;
    }
    let first_crlf = find_crlf(data)?;
    if first_crlf + 2 >= data.len() {
        return None;
    }
    let mut header_block = &data[first_crlf + 2..];
    while !header_block.is_empty() {
        let line = match find_crlf(header_block) {
            Some(end) => {
                let l = &header_block[..end];
                header_block = &header_block[end + 2..];
                l
            }
            None => {
                let l = header_block;
                header_block = &[];
                l
            }
        };
        if line.is_empty() {
            return None;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = std::str::from_utf8(&line[..colon]).ok()?.trim();
        if !name.eq_ignore_ascii_case("host") {
            continue;
        }
        let mut val = std::str::from_utf8(&line[colon + 1..]).ok()?.trim();
        // Strip port: handle bracketed IPv6 (`[::1]:8080`) or `host:port`.
        if let Some(rest) = val.strip_prefix('[') {
            if let Some((ip6, _)) = rest.split_once(']') {
                val = ip6;
            }
        } else if let Some((host, _)) = val.split_once(':') {
            val = host;
        }
        let lower = val.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        return Some(lower);
    }
    None
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

fn looks_like_http_method(data: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    METHODS.iter().any(|m| data.starts_with(m))
}
