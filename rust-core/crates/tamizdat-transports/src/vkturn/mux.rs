//! VK TURN 7-byte frame multiplexer — 1:1 wire-compatible port of Go
//! `internal/transport/vkturn/mux.go`.
//!
//! Wire format: `typ(1B) || streamID(4B BE) || payloadLen(2B BE) || payload`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use parking_lot::Mutex;
use tamizdat_core::traits::AsyncStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify};

use super::server::ServerHandler;
use super::{clamp_max_frame_payload, VkTurnError, SHORT_ID_LEN};

pub const FRAME_HELLO: u8 = 0x01;
pub const FRAME_HELLO_OK: u8 = 0x02;
pub const FRAME_HELLO_ERR: u8 = 0x03;
pub const FRAME_OPEN: u8 = 0x10;
pub const FRAME_OPEN_OK: u8 = 0x11;
pub const FRAME_OPEN_ERR: u8 = 0x12;
pub const FRAME_DATA: u8 = 0x20;
pub const FRAME_CLOSE: u8 = 0x21;
pub const FRAME_PING: u8 = 0x30;

pub const FRAME_HEADER_LEN: usize = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub typ: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

pub fn encode_frame(typ: u8, sid: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vkturn: frame payload too large",
        ));
    }
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    buf.push(typ);
    buf.extend_from_slice(&sid.to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    Ok(buf)
}

pub fn decode_frame(buf: &[u8]) -> Result<Frame, VkTurnError> {
    if buf.len() < FRAME_HEADER_LEN {
        return Err(VkTurnError::Protocol("short frame header".into()));
    }
    let n = u16::from_be_bytes([buf[5], buf[6]]) as usize;
    if buf.len() < FRAME_HEADER_LEN + n {
        return Err(VkTurnError::Protocol("truncated frame payload".into()));
    }
    Ok(Frame {
        typ: buf[0],
        stream_id: u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
        payload: buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + n].to_vec(),
    })
}

pub async fn read_raw_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Frame> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    r.read_exact(&mut hdr).await?;
    let n = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
    let mut payload = vec![0u8; n];
    if n > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Frame {
        typ: hdr[0],
        stream_id: u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]),
        payload,
    })
}

pub async fn write_raw_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    typ: u8,
    sid: u32,
    payload: &[u8],
) -> io::Result<()> {
    let buf = encode_frame(typ, sid, payload)?;
    w.write_all(&buf).await
}

struct StreamSlot {
    read_tx: mpsc::Sender<Bytes>,
    open_tx: Mutex<Option<oneshot::Sender<Result<(), VkTurnError>>>>,
    remote_closed: Arc<AtomicBool>,
}

struct SessionShared {
    max_payload: usize,
    is_server: bool,
    short_id: [u8; SHORT_ID_LEN],
    handler: Option<ServerHandler>,
    write_tx: mpsc::Sender<Vec<u8>>,
    ctrl_tx: mpsc::UnboundedSender<Vec<u8>>,
    streams: Mutex<HashMap<u32, StreamSlot>>,
    next_id: AtomicU32,
    closed: AtomicBool,
    done_notify: Notify,
}

impl SessionShared {
    fn remove_stream(&self, id: u32) {
        self.streams.lock().remove(&id);
    }

    fn close_all(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut map = self.streams.lock();
        for (_, slot) in map.drain() {
            slot.remote_closed.store(true, Ordering::Release);
            if let Some(tx) = slot.open_tx.lock().take() {
                let _ = tx.send(Err(VkTurnError::Closed));
            }
        }
        self.done_notify.notify_waiters();
    }
}

pub struct MuxSession {
    shared: Arc<SessionShared>,
}

impl MuxSession {
    pub fn new<S: AsyncStream + 'static>(
        conn: S,
        max_payload: usize,
        is_server: bool,
        short_id: [u8; SHORT_ID_LEN],
        handler: Option<ServerHandler>,
    ) -> Arc<Self> {
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(512);
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let shared = Arc::new(SessionShared {
            max_payload: clamp_max_frame_payload(max_payload),
            is_server,
            short_id,
            handler,
            write_tx,
            ctrl_tx,
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(if is_server { 2 } else { 1 }),
            closed: AtomicBool::new(false),
            done_notify: Notify::new(),
        });

        let (mut reader, mut writer) = tokio::io::split(conn);

        let sh_w = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                let closed_fut = sh_w.done_notify.notified();
                tokio::pin!(closed_fut);
                closed_fut.as_mut().enable();
                if sh_w.closed.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = closed_fut => break,
                    maybe_ctrl = ctrl_rx.recv() => {
                        let Some(frame) = maybe_ctrl else { break };
                        if writer.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                    maybe_frame = write_rx.recv() => {
                        let Some(frame) = maybe_frame else { break };
                        if writer.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = writer.shutdown().await;
            sh_w.close_all();
        });

        let sh_r = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                let closed_fut = sh_r.done_notify.notified();
                tokio::pin!(closed_fut);
                closed_fut.as_mut().enable();
                if sh_r.closed.load(Ordering::Acquire) {
                    break;
                }
                let fr = tokio::select! {
                    _ = closed_fut => break,
                    res = read_raw_frame(&mut reader) => match res {
                        Ok(f) => f,
                        Err(_) => break,
                    }
                };
                handle_frame(&sh_r, fr);
            }
            sh_r.close_all();
        });

        Arc::new(Self { shared })
    }

    pub async fn open_stream(
        &self,
        destination: &str,
    ) -> Result<(MuxStream, oneshot::Receiver<Result<(), VkTurnError>>), VkTurnError> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(VkTurnError::Closed);
        }
        let id = self.shared.next_id.fetch_add(2, Ordering::Relaxed);
        let (read_tx, read_rx) = mpsc::channel::<Bytes>(128);
        let (open_tx, open_rx) = oneshot::channel();
        let remote_closed = Arc::new(AtomicBool::new(false));
        self.shared.streams.lock().insert(
            id,
            StreamSlot {
                read_tx,
                open_tx: Mutex::new(Some(open_tx)),
                remote_closed: Arc::clone(&remote_closed),
            },
        );
        let frame = encode_frame(FRAME_OPEN, id, destination.as_bytes())?;
        if self.shared.write_tx.send(frame).await.is_err() {
            self.shared.remove_stream(id);
            return Err(VkTurnError::Closed);
        }
        Ok((
            MuxStream::new(Arc::clone(&self.shared), id, read_rx, remote_closed),
            open_rx,
        ))
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    pub async fn wait_closed(&self) {
        if self.is_closed() {
            return;
        }
        self.shared.done_notify.notified().await;
    }

    pub fn close(&self) {
        self.shared.close_all();
    }
}

fn handle_frame(shared: &Arc<SessionShared>, fr: Frame) {
    match fr.typ {
        FRAME_PING => {}
        FRAME_OPEN => {
            if !shared.is_server {
                return;
            }
            let destination = String::from_utf8_lossy(&fr.payload).into_owned();
            if destination.is_empty() {
                if let Ok(err_f) = encode_frame(FRAME_OPEN_ERR, fr.stream_id, &[]) {
                    let _ = shared.ctrl_tx.send(err_f);
                }
                return;
            }
            let (read_tx, read_rx) = mpsc::channel::<Bytes>(128);
            let remote_closed = Arc::new(AtomicBool::new(false));
            {
                let mut map = shared.streams.lock();
                if shared.closed.load(Ordering::Acquire) {
                    return;
                }
                map.insert(
                    fr.stream_id,
                    StreamSlot {
                        read_tx,
                        open_tx: Mutex::new(None),
                        remote_closed: Arc::clone(&remote_closed),
                    },
                );
            }
            if let Ok(ok_f) = encode_frame(FRAME_OPEN_OK, fr.stream_id, &[]) {
                if shared.ctrl_tx.send(ok_f).is_err() {
                    shared.remove_stream(fr.stream_id);
                    return;
                }
            }
            let stream = MuxStream::new(Arc::clone(shared), fr.stream_id, read_rx, remote_closed);
            if let Some(handler) = &shared.handler {
                let h = Arc::clone(handler);
                let sid = shared.short_id;
                tokio::spawn(async move {
                    h(stream, destination, sid).await;
                });
            }
        }
        FRAME_OPEN_OK | FRAME_OPEN_ERR => {
            let tx = shared
                .streams
                .lock()
                .get(&fr.stream_id)
                .and_then(|s| s.open_tx.lock().take());
            if let Some(tx) = tx {
                let res = if fr.typ == FRAME_OPEN_OK {
                    Ok(())
                } else {
                    Err(VkTurnError::AuthFailed)
                };
                let _ = tx.send(res);
            }
        }
        FRAME_DATA => {
            if fr.payload.is_empty() {
                return;
            }
            let tx = shared
                .streams
                .lock()
                .get(&fr.stream_id)
                .map(|s| s.read_tx.clone());
            if let Some(tx) = tx {
                // Non-blocking delivery: never stall the session reader for a slow stream.
                if let Err(err) = tx.try_send(Bytes::from(fr.payload)) {
                    if let Some(slot) = shared.streams.lock().remove(&fr.stream_id) {
                        slot.remote_closed.store(true, Ordering::Release);
                    }
                    if matches!(err, mpsc::error::TrySendError::Full(_)) {
                        if let Ok(close_f) = encode_frame(FRAME_CLOSE, fr.stream_id, &[]) {
                            let _ = shared.ctrl_tx.send(close_f);
                        }
                    }
                }
            }
        }
        FRAME_CLOSE => {
            if let Some(slot) = shared.streams.lock().remove(&fr.stream_id) {
                slot.remote_closed.store(true, Ordering::Release);
            }
        }
        _ => {}
    }
}

type PendingSendFut =
    Pin<Box<dyn Future<Output = Result<(), mpsc::error::SendError<Vec<u8>>>> + Send + Sync>>;

pub struct MuxStream {
    shared: Arc<SessionShared>,
    id: u32,
    read_rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    remote_closed: Arc<AtomicBool>,
    local_closed: AtomicBool,
    pending_send: Option<(PendingSendFut, usize)>,
}

impl MuxStream {
    fn new(
        shared: Arc<SessionShared>,
        id: u32,
        read_rx: mpsc::Receiver<Bytes>,
        remote_closed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            shared,
            id,
            read_rx,
            read_buf: Bytes::new(),
            remote_closed,
            local_closed: AtomicBool::new(false),
            pending_send: None,
        }
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    fn send_close_best_effort(&self) {
        if self.local_closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.shared.remove_stream(self.id);
        if let Ok(f) = encode_frame(FRAME_CLOSE, self.id, &[]) {
            // Preserve FIFO order behind queued FRAME_DATA frames.
            if self.shared.write_tx.try_send(f.clone()).is_err() {
                let _ = self.shared.ctrl_tx.send(f);
            }
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.send_close_best_effort();
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..n]);
            let _ = self.read_buf.split_to(n);
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.read_rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.read_buf = chunk.slice(n..);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {
                    if self.remote_closed.load(Ordering::Acquire)
                        || self.shared.closed.load(Ordering::Acquire)
                    {
                        return Poll::Ready(Ok(()));
                    } else {
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.local_closed.load(Ordering::Acquire) || self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vkturn stream closed",
            )));
        }

        if let Some((fut, len)) = &mut self.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let n = *len;
                    self.pending_send = None;
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(_)) => {
                    self.pending_send = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "vkturn session closed",
                    )));
                }
            }
        }

        let n = data.len().min(self.shared.max_payload);
        let frame = match encode_frame(FRAME_DATA, self.id, &data[..n]) {
            Ok(f) => f,
            Err(e) => return Poll::Ready(Err(e)),
        };
        match self.shared.write_tx.try_send(frame) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vkturn session closed",
            ))),
            Err(mpsc::error::TrySendError::Full(frame)) => {
                let tx = self.shared.write_tx.clone();
                let mut fut: PendingSendFut = Box::pin(async move { tx.send(frame).await });
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "vkturn session closed",
                    ))),
                    Poll::Pending => {
                        self.pending_send = Some((fut, n));
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((fut, _)) = &mut self.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    self.pending_send = None;
                }
                Poll::Ready(Err(_)) => {
                    self.pending_send = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "vkturn session closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((fut, _)) = &mut self.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => {
                    self.pending_send = None;
                }
            }
        }
        self.send_close_best_effort();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn mux_stalled_stream_does_not_block_session_and_zero_data_not_eof() {
        let (mut raw_client, server_side) = tokio::io::duplex(64 * 1024);
        let (tx_streams, mut rx_streams) = mpsc::channel::<(MuxStream, String)>(8);
        let handler: ServerHandler = Arc::new(move |stream, dest, _sid| {
            let tx = tx_streams.clone();
            Box::pin(async move {
                let _ = tx.send((stream, dest)).await;
            })
        });
        let srv = MuxSession::new(server_side, 1024, true, [0u8; SHORT_ID_LEN], Some(handler));

        // Open stream 1 (will stay unread and overflow its channel) and stream 3 (active).
        raw_client
            .write_all(&encode_frame(FRAME_OPEN, 1, b"slow:80").unwrap())
            .await
            .unwrap();
        raw_client
            .write_all(&encode_frame(FRAME_OPEN, 3, b"fast:80").unwrap())
            .await
            .unwrap();

        let (_st1, _) = rx_streams.recv().await.unwrap();
        let (mut st3, _) = rx_streams.recv().await.unwrap();

        // Flood stream 1 past its 128-frame channel without reading it.
        let chunk = vec![0x77u8; 64];
        for _ in 0..200 {
            raw_client
                .write_all(&encode_frame(FRAME_DATA, 1, &chunk).unwrap())
                .await
                .unwrap();
        }

        // Send a 0-length FRAME_DATA followed by "ok" on stream 3.
        raw_client
            .write_all(&encode_frame(FRAME_DATA, 3, &[]).unwrap())
            .await
            .unwrap();
        raw_client
            .write_all(&encode_frame(FRAME_DATA, 3, b"ok").unwrap())
            .await
            .unwrap();

        let mut got = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(2), st3.read_exact(&mut got))
            .await
            .expect("stream 3 blocked by flooded stream 1")
            .unwrap();
        assert_eq!(&got, b"ok");
        srv.close();
    }
}
