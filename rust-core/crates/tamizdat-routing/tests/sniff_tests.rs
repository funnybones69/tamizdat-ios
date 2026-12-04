use std::time::Duration;

use tamizdat_routing::sniff::{
    default_sniffers, http_host, peek_stream, peek_stream_with_timeout, tls_client_hello,
    SniffError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    // server_name extension (0x0000)
    let name_bytes = sni.as_bytes();
    let mut sni_list = Vec::new();
    sni_list.push(0x00); // host_name
    sni_list.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(name_bytes);

    let mut sni_ext_data = Vec::new();
    sni_ext_data.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_ext_data.extend_from_slice(&sni_list);

    let mut extensions = Vec::new();
    // Dummy preceding extension (0x0017 extended_master_secret, empty)
    extensions.extend_from_slice(&0x0017u16.to_be_bytes());
    extensions.extend_from_slice(&0u16.to_be_bytes());
    // SNI extension
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext_data);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    hello.extend_from_slice(&[0x42; 32]); // random
    hello.push(32); // session_id len
    hello.extend_from_slice(&[0xaa; 32]); // session_id
    hello.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len
    hello.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    hello.push(1); // compression_methods len
    hello.push(0); // null compression
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let hs_len = hello.len();
    let mut handshake = vec![
        0x01, // ClientHello
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&hello);

    let mut record = Vec::new();
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn parses_tls_sni_and_http_host() {
    let ch = build_tls_client_hello("API.Example.COM");
    assert_eq!(tls_client_hello(&ch).as_deref(), Some("api.example.com"));
    assert_eq!(
        tls_client_hello(b"GET / HTTP/1.1\r\nHost: foo\r\n\r\n"),
        None
    );

    let http_req =
        b"GET /index.html HTTP/1.1\r\nUser-Agent: test\r\nHost: Sub.Example.Org:8080\r\n\r\n";
    assert_eq!(http_host(http_req).as_deref(), Some("sub.example.org"));

    let ipv6_req = b"CONNECT [::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n";
    assert_eq!(http_host(ipv6_req).as_deref(), Some("2001:db8::1"));

    let no_host = b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n";
    assert_eq!(http_host(no_host), None);
}

#[tokio::test]
async fn peek_stream_replays_tls_and_http_bytes_losslessly() {
    // 1. TLS ClientHello + trailing application payload
    let mut payload = build_tls_client_hello("chat.openai.com");
    let tail = b"trailing-after-client-hello";
    payload.extend_from_slice(tail);

    let (mut client, server) = tokio::io::duplex(8192);
    let sent = payload.clone();
    tokio::spawn(async move {
        client.write_all(&sent).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let (host, mut buffered, err) = peek_stream(server, default_sniffers()).await;
    assert!(err.is_none());
    assert_eq!(host.as_deref(), Some("chat.openai.com"));

    let mut replayed = Vec::new();
    buffered.read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, payload);

    // 2. HTTP Host + body replay
    let http_full =
        b"POST /api HTTP/1.1\r\nHost: api.service.io:80\r\nContent-Length: 5\r\n\r\nhello";
    let (mut c2, s2) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        c2.write_all(http_full).await.unwrap();
        c2.shutdown().await.unwrap();
    });

    let (host2, mut buf2, err2) = peek_stream(s2, default_sniffers()).await;
    assert!(err2.is_none());
    assert_eq!(host2.as_deref(), Some("api.service.io"));

    let mut out2 = Vec::new();
    buf2.read_to_end(&mut out2).await.unwrap();
    assert_eq!(out2, http_full);
}

#[tokio::test]
async fn peek_stream_timeout_preserves_late_bytes_without_killing_conn() {
    let (mut client, server) = tokio::io::duplex(1024);
    let delayed = b"delayed-ssh-banner-2.0";
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        client.write_all(delayed).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let (host, mut buffered, err) =
        peek_stream_with_timeout(server, default_sniffers(), Duration::from_millis(20)).await;
    assert_eq!(host, None);
    assert_eq!(err, Some(SniffError::NoData));

    let mut received = Vec::new();
    buffered.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, delayed);
}

#[tokio::test]
async fn peek_stream_server_speaks_first_no_deadlock() {
    // Regression for #30 defect #1: on SSH/SMTP/IMAP/MySQL the client waits for
    // the server banner before sending anything. After peek timeout, writing
    // the server banner through BufferedStream must NOT block on Pending(rx).
    let (mut client, server) = tokio::io::duplex(1024);
    let server_banner = b"SSH-2.0-OpenSSH_9.6\r\n";
    let client_reply = b"SSH-2.0-TamizdatClient\r\n";

    let client_task = tokio::spawn(async move {
        let mut banner = vec![0u8; server_banner.len()];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, server_banner);
        client.write_all(client_reply).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let (host, mut buffered, err) =
        peek_stream_with_timeout(server, default_sniffers(), Duration::from_millis(25)).await;
    assert_eq!(host, None);
    assert_eq!(err, Some(SniffError::NoData));

    // Must write immediately without deadlocking while ReadHalf is still Pending.
    tokio::time::timeout(Duration::from_secs(2), async {
        buffered.write_all(server_banner).await.unwrap();
        buffered.flush().await.unwrap();

        let mut got = Vec::new();
        buffered.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, client_reply);
    })
    .await
    .expect("server-speaks-first flow must not deadlock");

    client_task.await.unwrap();
}

#[tokio::test]
async fn buffered_stream_drop_aborts_pending_sniff_task() {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    struct DropFlagStream {
        inner: DuplexStream,
        dropped: Arc<AtomicBool>,
    }
    impl Drop for DropFlagStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }
    impl AsyncRead for DropFlagStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for DropFlagStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let (_client_kept_open, server) = tokio::io::duplex(1024);
    let dropped = Arc::new(AtomicBool::new(false));
    let wrapped = DropFlagStream {
        inner: server,
        dropped: Arc::clone(&dropped),
    };

    // Client sends nothing -> peek times out with background reader task Pending.
    let (host, buffered, err) =
        peek_stream_with_timeout(wrapped, default_sniffers(), Duration::from_millis(20)).await;
    assert_eq!(host, None);
    assert_eq!(err, Some(SniffError::NoData));
    assert!(!dropped.load(Ordering::Acquire));

    // Dropping BufferedStream must abort the background reader and release the inner stream.
    drop(buffered);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !dropped.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("BufferedStream::drop must abort pending sniff reader task");
}

#[tokio::test]
async fn peek_stream_reassembles_fragmented_tls_client_hello() {
    let ch = build_tls_client_hello("fragmented.sni.example");
    let (mut client, server) = tokio::io::duplex(4096);
    let ch_expected = ch.clone();
    tokio::spawn(async move {
        // Split across TLS record header (< 5 bytes) and multiple body fragments.
        let splits = [3usize, 12, 35.min(ch.len()), ch.len()];
        let mut prev = 0;
        for end in splits {
            if end > prev {
                client.write_all(&ch[prev..end]).await.unwrap();
                prev = end;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        client.shutdown().await.unwrap();
    });

    let (host, mut buffered, err) =
        peek_stream_with_timeout(server, default_sniffers(), Duration::from_secs(2)).await;
    assert_eq!(err, None);
    assert_eq!(host.as_deref(), Some("fragmented.sni.example"));

    let mut replayed = Vec::new();
    buffered.read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, ch_expected);
}
