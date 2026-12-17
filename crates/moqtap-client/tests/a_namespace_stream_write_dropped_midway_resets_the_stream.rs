#![cfg(feature = "draft16")]
//! A draft-16 namespace-stream write that is dropped before it completes
//! resets the stream, and a peer's cancel is still returned after a panic has
//! ended the session.
//!
//! The peer grants each stream a few bytes of receive window and reads nothing
//! past them, so a longer message stalls mid-frame and the write can be
//! dropped there. Half a frame cannot be finished by anyone else, so the
//! client resets the stream rather than leave the peer a truncated message.

mod common;

use std::time::Duration;

use moqtap_client::draft16::connection::{
    ClientConfig, Connection, ConnectionError, FramedRecvStream, FramedSendStream, NamespaceStream,
    TransportType,
};
use moqtap_client::transport::{RecvStream, SendStream, TransportError};
use moqtap_codec::dispatch::AnyControlMessage;
use moqtap_codec::draft16::message::{
    ClientSetup, ControlMessage, RequestError, RequestOk, ServerSetup, SubscribeNamespace,
};
use moqtap_codec::kvp::{KeyValuePair, KvpValue};
use moqtap_codec::types::TrackNamespace;
use moqtap_codec::varint::VarInt;
use moqtap_codec::version::DraftVersion;

const PATIENCE: Duration = Duration::from_secs(10);

/// How long a step that must not finish is given.
const BRIEF: Duration = Duration::from_millis(300);

/// The bytes the peer grants each stream, so a longer write waits for the
/// peer to read.
const WINDOW: u32 = 16;

/// The code a dropped write resets with. Draft-16 names none for a namespace
/// stream, so the client uses INTERNAL_ERROR.
const ABANDONED: u64 = 0x0;

fn varint(v: u64) -> VarInt {
    VarInt::from_u64(v).unwrap()
}

/// A namespace no message carrying it fits in [`WINDOW`].
fn long_namespace() -> TrackNamespace {
    TrackNamespace(vec![vec![b'x'; 64]])
}

fn short_namespace() -> TrackNamespace {
    TrackNamespace(vec![b"t".to_vec()])
}

/// A REQUEST_ERROR for `request_id` whose reason does not fit in [`WINDOW`].
fn long_refusal(request_id: u64) -> ControlMessage {
    ControlMessage::RequestError(RequestError {
        request_id: varint(request_id),
        error_code: varint(0),
        retry_interval: varint(0),
        reason_phrase: vec![b'x'; 64],
    })
}

/// A config that grants the peer a request budget, so its namespace
/// subscription is not refused for having no room.
fn config() -> ClientConfig {
    ClientConfig::new(DraftVersion::Draft16, TransportType::Quic)
        .with_skip_cert_verification(true)
        .with_setup_parameters(vec![KeyValuePair {
            key: varint(0x02),
            value: KvpValue::Varint(varint(100)),
        }])
}

/// A connected client and the peer's side of it. The peer reads the client's
/// control stream to its end in a task of its own.
async fn connected(window: Option<u32>) -> (Connection, quinn::Connection, quinn::Endpoint) {
    common::init_crypto();
    let alpn = [DraftVersion::Draft16.quic_alpn()];
    let (endpoint, addr) = match window {
        Some(window) => common::spawn_server_with_window(&alpn, window),
        None => common::spawn_server(&alpn),
    };
    let accept = async {
        let conn = endpoint.accept().await.expect("accept").await.expect("tls handshake");
        let (send, recv) = conn.accept_bi().await.expect("the client's control stream");
        let mut send = FramedSendStream::new(SendStream::Quic(send), DraftVersion::Draft16);
        let mut recv = FramedRecvStream::new(RecvStream::Quic(recv), DraftVersion::Draft16);
        let (msg, _) = recv.read_control(false).await.expect("read CLIENT_SETUP");
        assert!(
            matches!(
                msg,
                AnyControlMessage::Draft16(ControlMessage::ClientSetup(ClientSetup { .. }))
            ),
            "{msg:?}"
        );
        send.write_control(&AnyControlMessage::Draft16(ControlMessage::ServerSetup(ServerSetup {
            parameters: vec![KeyValuePair {
                key: varint(0x02),
                value: KvpValue::Varint(varint(100)),
            }],
        })))
        .await
        .expect("write SERVER_SETUP");
        tokio::spawn(async move {
            let _hold = send;
            while recv.read_control(false).await.is_ok() {}
        });
        conn
    };
    let addr = addr.to_string();
    let (client, peer) = tokio::join!(Connection::connect(&addr, config()), accept);
    (client.expect("client connect"), peer, endpoint)
}

/// Read `recv` until the peer's reset, and return its code.
async fn reset_code(mut recv: quinn::RecvStream) -> u64 {
    let read = async {
        loop {
            match recv.read_chunk(usize::MAX, true).await {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("the stream was finished, not reset"),
                Err(quinn::ReadError::Reset(code)) => return code.into_inner(),
                Err(e) => panic!("the stream failed: {e}"),
            }
        }
    };
    tokio::time::timeout(PATIENCE, read).await.expect("the stream was not reset")
}

/// The client's next namespace stream, as the peer sees it.
async fn their_stream(peer: &quinn::Connection) -> (quinn::SendStream, quinn::RecvStream) {
    tokio::time::timeout(PATIENCE, peer.accept_bi())
        .await
        .expect("the client opened no stream")
        .expect("accept_bi")
}

/// Whether the endpoint still takes an answer to the client's first
/// namespace subscription.
fn takes_an_answer(conn: &Connection) -> bool {
    conn.with_endpoint_mut(|ep| {
        let ok = ControlMessage::RequestOk(RequestOk { request_id: varint(0), parameters: vec![] });
        ep.receive_on_namespace_stream(varint(0), &ok).is_ok()
    })
}

/// Panic in a closure on the endpoint, which ends the session.
fn poison(conn: &Connection) {
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        conn.with_endpoint_mut(|_| panic!("a closure panics"))
    }));
    assert!(caught.is_err());
}

/// The client's subscription to [`short_namespace`], read by the peer, and the
/// peer's halves of its stream.
async fn subscribed(
    conn: &Connection,
    peer: &quinn::Connection,
) -> (NamespaceStream, quinn::SendStream, FramedRecvStream) {
    let (stream, (their_send, their_recv)) =
        tokio::join!(conn.subscribe_namespace(short_namespace(), varint(0), vec![]), async {
            let (their_send, their_recv) = their_stream(peer).await;
            let mut framed =
                FramedRecvStream::new(RecvStream::Quic(their_recv), DraftVersion::Draft16);
            let (msg, _) = framed.read_control(false).await.expect("read the request");
            assert!(
                matches!(msg, AnyControlMessage::Draft16(ControlMessage::SubscribeNamespace(_))),
                "{msg:?}"
            );
            (their_send, framed)
        });
    (stream.expect("subscribe_namespace"), their_send, their_recv)
}

#[tokio::test]
async fn a_request_dropped_mid_write_resets_its_stream_and_is_recorded_cancelled() {
    let (conn, peer, _endpoint) = connected(Some(WINDOW)).await;
    let dropped =
        tokio::time::timeout(BRIEF, conn.subscribe_namespace(long_namespace(), varint(0), vec![]))
            .await;
    assert!(dropped.is_err(), "the request was written past the peer's window");
    let (_, their_recv) = their_stream(&peer).await;
    assert_eq!(reset_code(their_recv).await, ABANDONED);
    assert!(!takes_an_answer(&conn), "the endpoint did not record the cancel");
}

#[tokio::test]
async fn a_follow_up_dropped_mid_write_resets_its_stream_and_is_recorded_cancelled() {
    let (conn, peer, _endpoint) = connected(Some(WINDOW)).await;
    let (mut stream, _their_send, mut their_recv) = subscribed(&conn, &peer).await;
    let follow_up = long_refusal(0);
    let dropped =
        tokio::time::timeout(BRIEF, conn.send_on_namespace_stream(&mut stream, &follow_up)).await;
    assert!(dropped.is_err(), "the follow-up was written past the peer's window");
    assert!(stream.is_closed());
    let reset = tokio::time::timeout(PATIENCE, their_recv.received_reset()).await;
    assert_eq!(reset.expect("the stream was not reset").expect("reset"), Some(ABANDONED));
    assert!(!takes_an_answer(&conn), "the endpoint did not record the cancel");
}

#[tokio::test]
async fn an_answer_dropped_mid_write_resets_the_peers_stream() {
    let (conn, peer, _endpoint) = connected(Some(WINDOW)).await;
    let (their_send, their_recv) = peer.open_bi().await.expect("open_bi");
    let mut their_send = FramedSendStream::new(SendStream::Quic(their_send), DraftVersion::Draft16);
    // A server's Request IDs are odd and start at 1.
    their_send
        .write_control(&AnyControlMessage::Draft16(ControlMessage::SubscribeNamespace(
            SubscribeNamespace {
                request_id: varint(1),
                namespace_prefix: short_namespace(),
                subscribe_options: varint(0),
                parameters: vec![],
            },
        )))
        .await
        .expect("write the request");
    let (msg, mut stream) = tokio::time::timeout(PATIENCE, conn.accept_namespace_stream())
        .await
        .expect("no request arrived")
        .expect("accept the request");
    assert!(matches!(msg, ControlMessage::SubscribeNamespace(_)), "{msg:?}");
    let dropped = tokio::time::timeout(
        BRIEF,
        conn.respond_error_on_namespace_stream(&mut stream, varint(0), varint(0), vec![b'x'; 64]),
    )
    .await;
    assert!(dropped.is_err(), "the answer was written past the peer's window");
    assert!(stream.is_closed());
    assert_eq!(reset_code(their_recv).await, ABANDONED);
}

/// The client's subscription, cancelled by the peer with a reset that has
/// already arrived, then a panic that ends the session.
async fn reset_then_poisoned(conn: &Connection, peer: &quinn::Connection) -> NamespaceStream {
    let (mut stream, mut their_send, _their_recv) = subscribed(conn, peer).await;
    their_send.reset(quinn::VarInt::from_u32(0x1)).expect("reset");
    let seen = tokio::time::timeout(PATIENCE, stream.peer_cancelled()).await;
    assert_eq!(seen.expect("no reset arrived").expect("reset"), Some(0x1));
    poison(conn);
    stream
}

#[tokio::test]
async fn a_read_after_a_panic_still_returns_the_peers_reset() {
    let (conn, peer, _endpoint) = connected(None).await;
    let mut stream = reset_then_poisoned(&conn, &peer).await;
    let read = conn.recv_on_namespace_stream(&mut stream).await;
    assert!(
        matches!(read, Err(ConnectionError::Transport(TransportError::StreamReset(0x1)))),
        "{read:?}"
    );
}

#[tokio::test]
async fn a_cancel_wait_after_a_panic_still_returns_the_peers_reset() {
    let (conn, peer, _endpoint) = connected(None).await;
    let mut stream = reset_then_poisoned(&conn, &peer).await;
    let seen = conn.peer_cancelled_on_namespace_stream(&mut stream).await;
    assert!(matches!(seen, Ok(Some(0x1))), "{seen:?}");
}

#[tokio::test]
async fn a_read_after_a_panic_still_returns_the_peers_fin() {
    let (conn, peer, _endpoint) = connected(None).await;
    let (mut stream, mut their_send, _their_recv) = subscribed(&conn, &peer).await;
    their_send.finish().expect("FIN");
    // Resolves once the client's transport has acknowledged the FIN.
    let acked = tokio::time::timeout(PATIENCE, their_send.stopped()).await;
    assert_eq!(acked.expect("the FIN was not acknowledged").expect("stopped"), None);
    poison(&conn);
    let read = conn.recv_on_namespace_stream(&mut stream).await;
    assert!(matches!(read, Ok(None)), "{read:?}");
}
