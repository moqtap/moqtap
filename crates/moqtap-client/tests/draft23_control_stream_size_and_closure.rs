#![cfg(feature = "draft23")]
//! The control stream's size limits and its closure, on the wire.
//!
//! draft-23 Section 9: "An endpoint MUST NOT send a control message with a
//! length larger than the peer's MAX_CONTROL_MESSAGE_SIZE (Section 9.1.8). If
//! an endpoint receives a control message with a length larger than its
//! MAX_CONTROL_MESSAGE_SIZE, it MUST close the session with
//! FIELD_LENGTH_EXCEEDED."
//!
//! draft-23 Section 6.3: "A control stream MUST NOT be closed at the
//! underlying transport layer during the session's lifetime. If the control
//! stream is closed, the peer MUST close the session with
//! CLOSED_CONTROL_STREAM."

mod common;

use std::time::Duration;

use moqtap_client::draft23::connection::{
    ClientConfig, Connection, ConnectionError, TransportType,
};
use moqtap_codec::dispatch::AnyControlMessage;
use moqtap_codec::draft23::message::{
    encode_max_control_message_size, ControlMessage, GoAway, Subscribe,
    MAX_CONTROL_MESSAGE_SIZE_OPTION,
};
use moqtap_codec::error::CodecError;
use moqtap_codec::kvp::{KeyValuePair, KvpValue};
use moqtap_codec::types::TrackNamespace;
use moqtap_codec::varint::VarInt;
use moqtap_codec::version::DraftVersion;

/// CLOSED_CONTROL_STREAM, draft-23 Section 12.2.
const CLOSED_CONTROL_STREAM: u64 = 0x306;

/// FIELD_LENGTH_EXCEEDED, draft-23 Section 12.2.
const FIELD_LENGTH_EXCEEDED: u64 = 0x401;

/// What the client advertises: above the default of 65535, so a message
/// between the two is one only the advertised value admits.
const CLIENT_LIMIT: u64 = 70_000;

/// What the peer advertises: small enough for a short GOAWAY to exceed it.
const PEER_LIMIT: u64 = 16;

const PATIENCE: Duration = Duration::from_secs(10);

fn v(n: u64) -> VarInt {
    VarInt::from_u64(n).expect("a fixture value fits a varint")
}

fn size_option(size: u64) -> KeyValuePair {
    KeyValuePair {
        key: v(MAX_CONTROL_MESSAGE_SIZE_OPTION),
        value: KvpValue::Bytes(encode_max_control_message_size(size)),
    }
}

fn client_config(options: Vec<KeyValuePair>) -> ClientConfig {
    let mut config = ClientConfig::new(DraftVersion::Draft23, TransportType::Quic)
        .with_skip_cert_verification(true);
    config.setup_parameters = options;
    config
}

fn encode(message: ControlMessage) -> Vec<u8> {
    let mut out = Vec::new();
    message.encode_with_limit(&mut out, u64::MAX).expect("the message encodes");
    out
}

/// A SUBSCRIBE whose body is a little over `2 * token` bytes: two
/// AUTHORIZATION TOKENs, Alias Type USE_VALUE (0x3), Token Type 0.
fn subscribe_of(token: usize) -> Vec<u8> {
    let mut value = vec![0x03, 0x00];
    value.extend(std::iter::repeat_n(b't', token));
    let token = KeyValuePair { key: v(0x03), value: KvpValue::Bytes(value) };
    encode(ControlMessage::Subscribe(Subscribe {
        request_id: v(1),
        track_namespace: TrackNamespace(vec![b"ns".to_vec()]),
        track_name: b"t".to_vec(),
        parameters: vec![token.clone(), token],
    }))
}

/// A SETUP carrying `options`, framed by hand: the codec will not encode a
/// MAX_CONTROL_MESSAGE_SIZE below the minimum, and a receiver takes one as it
/// arrived.
fn setup(options: &[KeyValuePair]) -> Vec<u8> {
    let mut body = Vec::new();
    for option in options {
        let KvpValue::Bytes(value) = &option.value else { panic!("an odd option has bytes") };
        body.push(u8::try_from(option.key.into_inner()).expect("a one-byte option type"));
        body.push(u8::try_from(value.len()).expect("a one-byte length"));
        body.extend_from_slice(value);
    }
    // SETUP (0x2F00) as a two-byte varint, then a one-byte Length.
    let mut out = vec![0xaf, 0x00, u8::try_from(body.len()).expect("a one-byte length")];
    out.extend_from_slice(&body);
    out
}

fn goaway(uri: &[u8]) -> ControlMessage {
    ControlMessage::GoAway(GoAway { new_session_uri: uri.to_vec(), timeout: v(0) })
}

/// Pulls whole control messages off one quinn stream.
struct PeerStream {
    recv: quinn::RecvStream,
    buf: Vec<u8>,
}

impl PeerStream {
    fn new(recv: quinn::RecvStream) -> Self {
        Self { recv, buf: Vec::new() }
    }

    async fn read_control(&mut self) -> Option<AnyControlMessage> {
        use moqtap_codec::varint::VarIntError;

        loop {
            let mut cursor = &self.buf[..];
            match AnyControlMessage::decode(DraftVersion::Draft23, &mut cursor) {
                Ok(msg) => {
                    let consumed = self.buf.len() - cursor.len();
                    self.buf.drain(..consumed);
                    return Some(msg);
                }
                Err(CodecError::UnexpectedEnd | CodecError::VarInt(VarIntError::UnexpectedEnd)) => {
                    let mut tmp = [0u8; 2048];
                    match self.recv.read(&mut tmp).await {
                        Ok(Some(n)) => self.buf.extend_from_slice(&tmp[..n]),
                        _ => return None,
                    }
                }
                Err(_) => return None,
            }
        }
    }
}

/// The peer's half of the handshake: read the client's SETUP and answer
/// with `options`. Returns the client's control stream and the peer's own.
async fn handshake(
    conn: &quinn::Connection,
    options: Vec<KeyValuePair>,
) -> (PeerStream, quinn::SendStream) {
    let mut control = PeerStream::new(conn.accept_uni().await.expect("accept_uni"));
    control.read_control().await.expect("read the client's SETUP");
    let mut ours = conn.open_uni().await.expect("open the peer's control stream");
    ours.write_all(&setup(&options)).await.expect("write the peer's SETUP");
    (control, ours)
}

async fn closed_with(conn: &quinn::Connection) -> u64 {
    match tokio::time::timeout(PATIENCE, conn.closed())
        .await
        .expect("the client never closed the session")
    {
        quinn::ConnectionError::ApplicationClosed(frame) => u64::from(frame.error_code),
        other => panic!("expected an application close, got {other:?}"),
    }
}

async fn connect(addr: std::net::SocketAddr, options: Vec<KeyValuePair>) -> Connection {
    tokio::time::timeout(PATIENCE, Connection::connect(&addr.to_string(), client_config(options)))
        .await
        .expect("connect did not finish")
        .expect("connect")
}

/// A message between the default and the client's advertised size is read;
/// one past the advertised size closes the session with
/// FIELD_LENGTH_EXCEEDED.
#[tokio::test]
async fn a_control_message_past_the_advertised_size_closes_the_session() {
    common::init_crypto();
    let (endpoint, addr) = common::spawn_server(&[DraftVersion::Draft23.quic_alpn()]);
    let peer = tokio::spawn(async move {
        let conn = endpoint.accept().await.expect("accept").await.expect("tls handshake");
        let (_control, mut ours) = handshake(&conn, Vec::new()).await;
        ours.write_all(&subscribe_of(33_000)).await.expect("write the admitted SUBSCRIBE");
        ours.write_all(&subscribe_of(36_000)).await.expect("write the oversized SUBSCRIBE");
        closed_with(&conn).await
    });

    let conn = connect(addr, vec![size_option(CLIENT_LIMIT)]).await;
    match conn.recv_control().await {
        Ok(ControlMessage::Subscribe(_)) => {}
        other => panic!("a message under the advertised size must be read, got {other:?}"),
    }
    let err = conn.recv_control().await.expect_err("the oversized message is refused");
    assert!(
        matches!(
            err,
            ConnectionError::Codec(CodecError::ControlMessageExceedsLimit {
                limit: CLIENT_LIMIT,
                ..
            })
        ),
        "expected a refusal under the advertised size, got {err:?}"
    );
    let code = tokio::time::timeout(PATIENCE * 3, peer)
        .await
        .expect("the peer hung")
        .expect("the peer task panicked");
    assert_eq!(code, FIELD_LENGTH_EXCEEDED);
}

/// A control message past the peer's advertised size is refused and nothing
/// of it is written; a shorter one after it is sent.
#[tokio::test]
async fn a_control_message_past_the_peers_size_is_not_written() {
    common::init_crypto();
    let (endpoint, addr) = common::spawn_server(&[DraftVersion::Draft23.quic_alpn()]);
    let peer = tokio::spawn(async move {
        let conn = endpoint.accept().await.expect("accept").await.expect("tls handshake");
        let (mut control, ours) = handshake(&conn, vec![size_option(PEER_LIMIT)]).await;
        let first = tokio::time::timeout(PATIENCE, control.read_control())
            .await
            .expect("the client wrote nothing")
            .expect("a whole message");
        (first, conn, ours)
    });

    let conn = connect(addr, Vec::new()).await;
    let err = conn
        .send_control(&goaway(b"https://relay.example/a-long-path"))
        .await
        .expect_err("the long GOAWAY is refused");
    assert!(
        matches!(
            err,
            ConnectionError::Codec(CodecError::ControlMessageExceedsLimit {
                limit: PEER_LIMIT,
                ..
            })
        ),
        "expected a refusal under the peer's size, got {err:?}"
    );
    conn.send_control(&goaway(b"")).await.expect("a GOAWAY under the peer's size is sent");

    let (first, _conn, _ours) = tokio::time::timeout(PATIENCE * 3, peer)
        .await
        .expect("the peer hung")
        .expect("the peer task panicked");
    match first {
        AnyControlMessage::Draft23(message) => {
            assert_eq!(message, goaway(b""), "the refused GOAWAY must not reach the peer")
        }
        #[allow(unreachable_patterns)]
        other => panic!("expected a draft-23 message, got {other:?}"),
    }
    conn.close(0, b"done");
}

/// How the peer ends its control stream.
#[derive(Clone, Copy)]
enum End {
    /// A FIN between two messages.
    Fin,
    /// A FIN one byte short of a whole message.
    FinInside,
    /// A reset.
    Reset,
}

/// The peer ends its control stream; the client's next read fails and the
/// session closes with CLOSED_CONTROL_STREAM.
async fn a_closed_control_stream(end: End) {
    common::init_crypto();
    let (endpoint, addr) = common::spawn_server(&[DraftVersion::Draft23.quic_alpn()]);
    let (connected, is_connected) = tokio::sync::oneshot::channel::<()>();
    let peer = tokio::spawn(async move {
        let conn = endpoint.accept().await.expect("accept").await.expect("tls handshake");
        let (_control, mut ours) = handshake(&conn, Vec::new()).await;
        // Ended only once the client holds the SETUP.
        is_connected.await.expect("the client connected");
        match end {
            End::Fin => ours.finish().expect("finish the control stream"),
            End::FinInside => {
                let whole = encode(goaway(b""));
                ours.write_all(&whole[..whole.len() - 1]).await.expect("write part of a GOAWAY");
                ours.finish().expect("finish the control stream");
            }
            End::Reset => ours.reset(quinn::VarInt::from_u32(0)).expect("reset the control stream"),
        }
        closed_with(&conn).await
    });

    let conn = connect(addr, Vec::new()).await;
    connected.send(()).expect("the peer is waiting");
    conn.recv_control().await.expect_err("the control stream ended");
    let code = tokio::time::timeout(PATIENCE * 3, peer)
        .await
        .expect("the peer hung")
        .expect("the peer task panicked");
    assert_eq!(code, CLOSED_CONTROL_STREAM);
}

#[tokio::test]
async fn a_finished_control_stream_closes_the_session() {
    a_closed_control_stream(End::Fin).await;
}

#[tokio::test]
async fn a_control_stream_finished_inside_a_message_closes_the_session() {
    a_closed_control_stream(End::FinInside).await;
}

#[tokio::test]
async fn a_reset_control_stream_closes_the_session() {
    a_closed_control_stream(End::Reset).await;
}
