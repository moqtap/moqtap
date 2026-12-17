//! A peer on raw quinn streams, for any draft.
//!
//! Raw rather than framed, so a gate can stop reading, read part of a frame,
//! write part of one, or stop the control stream. Frames are encoded and
//! decoded with the crate's codec; only the stream handling is by hand.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use moqtap_codec::dispatch::AnyControlMessage;
use moqtap_codec::error::CodecError;
use moqtap_codec::types::TrackNamespace;
use moqtap_codec::varint::{VarInt, VarIntError};
use moqtap_codec::version::DraftVersion;

pub const PATIENCE: Duration = Duration::from_secs(10);

/// Long enough that a write which could go out would have gone out.
pub const BRIEF: Duration = Duration::from_millis(300);

/// The receive credit a windowed peer gives each stream.
pub const WINDOW: u32 = 256;

/// The Request ID ceiling the peer gives the client.
pub const CEILING: u64 = 1000;

/// How many of the futures [`counted`] wrapped have been polled.
#[derive(Clone, Default)]
pub struct Polled(Arc<AtomicUsize>);

impl Polled {
    /// Wait until `n` of them have been polled at least once.
    pub async fn reach(&self, n: usize) {
        tokio::time::timeout(PATIENCE, async {
            while self.0.load(Ordering::SeqCst) < n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a future was never polled");
    }
}

/// `fut`, counted in `polled` once its first poll has returned.
pub fn counted<F: Future>(fut: F, polled: &Polled) -> impl Future<Output = F::Output> {
    let polled = polled.0.clone();
    let mut fut = Box::pin(fut);
    let mut first = true;
    std::future::poll_fn(move |cx| {
        let out = fut.as_mut().poll(cx);
        if std::mem::take(&mut first) {
            polled.fetch_add(1, Ordering::SeqCst);
        }
        out
    })
}

/// A name several times [`WINDOW`], so a frame carrying it cannot be written
/// while the peer is not reading.
pub fn long_name() -> Vec<u8> {
    vec![b'n'; 2000]
}

pub fn v(n: u64) -> VarInt {
    VarInt::from_u64(n).unwrap()
}

pub fn namespace() -> TrackNamespace {
    TrackNamespace(vec![b"concurrency".to_vec()])
}

pub fn encode(msg: &AnyControlMessage) -> Vec<u8> {
    let mut out = Vec::new();
    msg.encode(&mut out).expect("encode");
    out
}

/// `fut`, failing with `step` in the message if it does not finish within
/// [`PATIENCE`].
pub async fn within<F: std::future::IntoFuture>(step: &str, fut: F) -> F::Output {
    match tokio::time::timeout(PATIENCE, fut.into_future()).await {
        Ok(out) => out,
        Err(_) => panic!("stalled: {step}"),
    }
}

/// How the session is set up.
#[derive(Clone, Copy, Default)]
pub struct Setup {
    /// Per-stream receive credit the peer gives; unlimited when `None`.
    pub window: Option<u32>,
    /// The Request ID ceiling the client gives the peer in its SETUP.
    pub grant: Option<u64>,
}

/// A server endpoint for `draft` under `setup`.
pub fn server(draft: DraftVersion, setup: Setup) -> (quinn::Endpoint, std::net::SocketAddr) {
    super::init_crypto();
    let alpn = [draft.quic_alpn()];
    match setup.window {
        Some(window) => super::spawn_server_with_window(&alpn, window),
        None => super::spawn_server(&alpn),
    }
}

/// The server end of one session.
pub struct Peer {
    pub conn: quinn::Connection,
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    draft: DraftVersion,
    buf: Vec<u8>,
    _endpoint: quinn::Endpoint,
}

impl Peer {
    /// Accept one client, read its SETUP and answer with `answer`. The
    /// control stream is bidirectional when `bidi`, else one unidirectional
    /// stream each way.
    pub async fn accept(
        endpoint: quinn::Endpoint,
        draft: DraftVersion,
        bidi: bool,
        answer: AnyControlMessage,
    ) -> Peer {
        let incoming = within("the peer's accept", endpoint.accept()).await.expect("accept");
        let conn = within("the TLS handshake", incoming).await.expect("tls handshake");
        let mut peer = if bidi {
            let (send, recv) =
                within("the client's control stream", conn.accept_bi()).await.expect("accept_bi");
            Peer { conn, send, recv, draft, buf: Vec::new(), _endpoint: endpoint }
        } else {
            let recv =
                within("the client's control stream", conn.accept_uni()).await.expect("accept_uni");
            let send =
                within("the peer's control stream", conn.open_uni()).await.expect("open_uni");
            Peer { conn, send, recv, draft, buf: Vec::new(), _endpoint: endpoint }
        };
        let setup = peer.read().await;
        assert!(setup.is_setup(), "expected the client's SETUP, got {setup:?}");
        peer.write(&answer).await;
        peer
    }

    /// `n` bytes off the control stream, taking first what was read ahead.
    pub async fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let held = n.min(self.buf.len());
        let mut out: Vec<u8> = self.buf.drain(..held).collect();
        if out.len() < n {
            let mut rest = vec![0; n - out.len()];
            within("the peer's read of the control stream", self.recv.read_exact(&mut rest))
                .await
                .expect("read from the control stream");
            out.extend(rest);
        }
        out
    }

    /// One whole control message.
    pub async fn read(&mut self) -> AnyControlMessage {
        read_frame(&mut self.recv, &mut self.buf, self.draft).await
    }

    /// The next request stream the client opens.
    pub async fn accept_request(&self) -> RequestPeer {
        let (send, recv) =
            within("the client's request stream", self.conn.accept_bi()).await.expect("accept_bi");
        RequestPeer { send, recv, draft: self.draft, buf: Vec::new() }
    }

    /// A request stream the peer opens, with `bytes` written on it.
    pub async fn open_request(&self, bytes: &[u8]) -> RequestPeer {
        let (mut send, recv) = within("open_bi", self.conn.open_bi()).await.expect("open_bi");
        within("the peer's request", send.write_all(bytes)).await.expect("write the request");
        RequestPeer { send, recv, draft: self.draft, buf: Vec::new() }
    }

    /// The rest of a message whose first bytes, `head`, were already read.
    pub async fn finish(&mut self, head: Vec<u8>) -> AnyControlMessage {
        let mut buf = head;
        buf.append(&mut self.buf);
        self.buf = buf;
        self.read().await
    }

    pub async fn write(&mut self, msg: &AnyControlMessage) {
        self.write_bytes(&encode(msg)).await;
    }

    pub async fn write_bytes(&mut self, bytes: &[u8]) {
        within("the peer's write", self.send.write_all(bytes))
            .await
            .expect("write to the control stream");
    }

    /// The application error code the client closed the session with.
    pub async fn close_code(&self) -> u64 {
        match tokio::time::timeout(PATIENCE, self.conn.closed()).await.expect("session not closed")
        {
            quinn::ConnectionError::ApplicationClosed(frame) => u64::from(frame.error_code),
            other => panic!("expected an application close, got {other:?}"),
        }
    }
}

/// One whole control message off `recv`, taking first what `buf` holds.
async fn read_frame(
    recv: &mut quinn::RecvStream,
    buf: &mut Vec<u8>,
    draft: DraftVersion,
) -> AnyControlMessage {
    loop {
        let mut cursor = &buf[..];
        match AnyControlMessage::decode(draft, &mut cursor) {
            Ok(msg) => {
                let used = buf.len() - cursor.len();
                buf.drain(..used);
                return msg;
            }
            Err(CodecError::UnexpectedEnd | CodecError::VarInt(VarIntError::UnexpectedEnd)) => {
                let mut chunk = [0u8; 4096];
                let read = within("the peer's read of a frame", recv.read(&mut chunk));
                match read.await.expect("read a frame") {
                    Some(n) => buf.extend_from_slice(&chunk[..n]),
                    None => panic!("the stream ended mid-frame"),
                }
            }
            Err(e) => panic!("the peer could not decode what the client wrote: {e}"),
        }
    }
}

/// The peer's end of one request stream.
pub struct RequestPeer {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    draft: DraftVersion,
    buf: Vec<u8>,
}

impl RequestPeer {
    pub async fn read(&mut self) -> AnyControlMessage {
        read_frame(&mut self.recv, &mut self.buf, self.draft).await
    }

    pub async fn write(&mut self, msg: &AnyControlMessage) {
        self.write_bytes(&encode(msg)).await;
    }

    pub async fn write_bytes(&mut self, bytes: &[u8]) {
        within("the peer's write", self.send.write_all(bytes))
            .await
            .expect("write to the request stream");
    }

    /// The code the client reset the stream with.
    pub async fn reset_code(&mut self) -> u64 {
        let read = async {
            loop {
                match self.recv.read_chunk(usize::MAX, true).await {
                    Ok(Some(_)) => continue,
                    Ok(None) => panic!("the stream was finished, not reset"),
                    Err(quinn::ReadError::Reset(code)) => return code.into_inner(),
                    Err(e) => panic!("the stream failed: {e}"),
                }
            }
        };
        within("the client's reset", read).await
    }

    /// Whether the client finished the stream after what was read.
    pub async fn finished(&mut self) -> bool {
        let mut rest = [0u8; 64];
        matches!(within("the end of the stream", self.recv.read(&mut rest)).await, Ok(None))
    }
}
