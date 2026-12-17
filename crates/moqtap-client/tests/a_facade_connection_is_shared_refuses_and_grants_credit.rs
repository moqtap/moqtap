//! `AnyConnection` takes `&self`: one task reads control while another accepts
//! a data stream, and `recv_and_dispatch` returns the message it read.
//! `refuse` answers a peer's request with the negotiated draft's code,
//! `grant_requests` raises the peer's request ceiling, and concurrent
//! subscribes on drafts 07-11 never share a Track Alias.

// Each fixture serves a subset of the per-draft gates.
#![allow(dead_code, unused_macros, unused_imports)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use moqtap_client::dispatch::{
    AnyArrival, AnyClientConfig, AnyConnection, AnyInboundRequest, AnyTransportType, ErrorCause,
    Refusal, RefusalWrite,
};
use moqtap_codec::dispatch::AnyControlMessage;
use moqtap_codec::fields::FieldValue;
use moqtap_codec::kvp::{KeyValuePair, KvpValue};
use moqtap_codec::types::TrackNamespace;
use moqtap_codec::varint::VarInt;
use moqtap_codec::version::DraftVersion;

/// How long one step may take before the test fails; a correct build never
/// comes near it.
const PATIENCE: Duration = Duration::from_secs(10);

/// A refusal's write owns what it needs, so it can run on another task.
const _: fn() = || {
    fn send_static<T: Send + 'static>() {}
    send_static::<RefusalWrite>();
    fn send_sync<T: Send + Sync>() {}
    send_sync::<AnyConnection>();
};

fn v(n: u64) -> VarInt {
    VarInt::from_u64(n).expect("fixture value fits a varint")
}

fn namespace() -> TrackNamespace {
    TrackNamespace(vec![b"refusals".to_vec()])
}

fn encoded(msg: AnyControlMessage) -> Vec<u8> {
    let mut out = Vec::new();
    msg.encode(&mut out).expect("encode a control message");
    out
}

/// The SETUP parameter key that grants request credit: MAX_SUBSCRIBE_ID on
/// drafts 07-10, MAX_REQUEST_ID on drafts 11-16.
fn budget(n: u64) -> KeyValuePair {
    KeyValuePair { key: v(0x02), value: KvpValue::Varint(v(n)) }
}

/// ROLE PubSub, which draft-07 requires of both endpoints.
fn role() -> KeyValuePair {
    KeyValuePair { key: v(0x00), value: KvpValue::Bytes(vec![0x03]) }
}

fn config(draft: DraftVersion, parameters: Vec<KeyValuePair>) -> AnyClientConfig {
    let mut parameters = parameters;
    if draft == DraftVersion::Draft07 {
        parameters.push(role());
    }
    AnyClientConfig::new(draft, AnyTransportType::Quic)
        .with_skip_cert_verification(true)
        .with_setup_parameters(parameters)
}

/// The peer's SETUP for the client's, granting it `credit` on drafts 07-16.
macro_rules! answer {
    (role, $variant:ident, $module:ident, $client:expr, $credit:expr) => {{
        use moqtap_codec::$module::message::{ControlMessage, ServerSetup};
        let selected = match $client {
            AnyControlMessage::$variant(ControlMessage::ClientSetup(c)) => c.supported_versions[0],
            other => panic!("expected a CLIENT_SETUP, got {other:?}"),
        };
        AnyControlMessage::$variant(ControlMessage::ServerSetup(ServerSetup {
            selected_version: selected,
            parameters: vec![role(), budget($credit)],
        }))
    }};
    (selected, $variant:ident, $module:ident, $client:expr, $credit:expr) => {{
        use moqtap_codec::$module::message::{ControlMessage, ServerSetup};
        let selected = match $client {
            AnyControlMessage::$variant(ControlMessage::ClientSetup(c)) => c.supported_versions[0],
            other => panic!("expected a CLIENT_SETUP, got {other:?}"),
        };
        AnyControlMessage::$variant(ControlMessage::ServerSetup(ServerSetup {
            selected_version: selected,
            parameters: vec![budget($credit)],
        }))
    }};
    (server, $variant:ident, $module:ident, $client:expr, $credit:expr) => {{
        use moqtap_codec::$module::message::{ControlMessage, ServerSetup};
        AnyControlMessage::$variant(ControlMessage::ServerSetup(ServerSetup {
            parameters: vec![budget($credit)],
        }))
    }};
    (unified, $variant:ident, $module:ident, $client:expr, $credit:expr) => {{
        use moqtap_codec::$module::message::{ControlMessage, Setup};
        AnyControlMessage::$variant(ControlMessage::Setup(Setup { options: Vec::new() }))
    }};
}

macro_rules! drafts {
    ($( $feat:literal => $variant:ident, $module:ident, $kind:ident; )+) => {
        fn compiled(draft: DraftVersion) -> bool {
            match draft {
                $( DraftVersion::$variant => cfg!(feature = $feat), )+
            }
        }

        fn unidirectional_control(draft: DraftVersion) -> bool {
            match draft {
                $( DraftVersion::$variant => stringify!($kind) == "unified", )+
            }
        }

        #[allow(unused_variables, unreachable_code)]
        fn answer(draft: DraftVersion, client: &AnyControlMessage, credit: u64) -> Vec<u8> {
            let reply = match draft {
                $(
                    #[cfg(feature = $feat)]
                    DraftVersion::$variant => answer!($kind, $variant, $module, client, credit),
                )+
                #[allow(unreachable_patterns)]
                other => panic!("{other:?} is not compiled"),
            };
            encoded(reply)
        }
    };
}

drafts! {
    "draft07" => Draft07, draft07, role;
    "draft08" => Draft08, draft08, selected;
    "draft09" => Draft09, draft09, selected;
    "draft10" => Draft10, draft10, selected;
    "draft11" => Draft11, draft11, selected;
    "draft12" => Draft12, draft12, selected;
    "draft13" => Draft13, draft13, selected;
    "draft14" => Draft14, draft14, selected;
    "draft15" => Draft15, draft15, server;
    "draft16" => Draft16, draft16, server;
    "draft17" => Draft17, draft17, unified;
    "draft18" => Draft18, draft18, unified;
    "draft19" => Draft19, draft19, unified;
    "draft20" => Draft20, draft20, unified;
    "draft21" => Draft21, draft21, unified;
    "draft22" => Draft22, draft22, unified;
    "draft23" => Draft23, draft23, unified;
}

fn compiled_drafts() -> impl Iterator<Item = DraftVersion> {
    DraftVersion::ALL.into_iter().filter(|draft| compiled(*draft))
}

/// Whole control messages off one stream.
struct PeerStream {
    recv: quinn::RecvStream,
    draft: DraftVersion,
    buf: Vec<u8>,
}

impl PeerStream {
    fn new(recv: quinn::RecvStream, draft: DraftVersion) -> Self {
        Self { recv, draft, buf: Vec::new() }
    }

    /// The next message, or `None` once the stream has ended.
    async fn read_control(&mut self) -> Option<AnyControlMessage> {
        use moqtap_codec::error::CodecError;
        use moqtap_codec::varint::VarIntError;

        loop {
            let mut cursor = &self.buf[..];
            match AnyControlMessage::decode(self.draft, &mut cursor) {
                Ok(msg) => {
                    let read = self.buf.len() - cursor.len();
                    self.buf.drain(..read);
                    return Some(msg);
                }
                Err(CodecError::UnexpectedEnd | CodecError::VarInt(VarIntError::UnexpectedEnd)) => {
                    let mut tmp = [0u8; 2048];
                    match self.recv.read(&mut tmp).await {
                        Ok(Some(n)) => self.buf.extend_from_slice(&tmp[..n]),
                        _ => return None,
                    }
                }
                Err(e) => panic!("the peer could not decode what the client wrote: {e}"),
            }
        }
    }
}

/// The peer's end of a session, after the setup exchange.
struct Peer {
    conn: quinn::Connection,
    send: quinn::SendStream,
    control: PeerStream,
}

/// Accept the client, answer its SETUP granting it `credit`.
async fn handshake(endpoint: quinn::Endpoint, draft: DraftVersion, credit: u64) -> Peer {
    let conn = endpoint.accept().await.expect("a client").await.expect("tls handshake");
    let (send, control) = if unidirectional_control(draft) {
        let mut control = PeerStream::new(conn.accept_uni().await.expect("control"), draft);
        let setup = control.read_control().await.expect("the client's SETUP");
        let mut send = conn.open_uni().await.expect("open the peer's control stream");
        send.write_all(&answer(draft, &setup, credit)).await.expect("write SETUP");
        (send, control)
    } else {
        let (mut send, recv) = conn.accept_bi().await.expect("the control stream");
        let mut control = PeerStream::new(recv, draft);
        let setup = control.read_control().await.expect("the client's CLIENT_SETUP");
        send.write_all(&answer(draft, &setup, credit)).await.expect("write SERVER_SETUP");
        (send, control)
    };
    Peer { conn, send, control }
}

async fn connect(
    draft: DraftVersion,
    parameters: Vec<KeyValuePair>,
    credit: u64,
) -> (AnyConnection, tokio::task::JoinHandle<Peer>) {
    common::init_crypto();
    let (endpoint, addr) = common::spawn_server(&[draft.quic_alpn()]);
    let peer = tokio::spawn(handshake(endpoint, draft, credit));
    let conn = tokio::time::timeout(
        PATIENCE,
        AnyConnection::connect(&addr.to_string(), config(draft, parameters)),
    )
    .await
    .expect("connect did not finish")
    .expect("connect");
    (conn, peer)
}

fn goaway(draft: DraftVersion) -> Vec<u8> {
    macro_rules! goaway {
        ($variant:ident, $module:ident $(, $field:ident: $value:expr)*) => {{
            use moqtap_codec::$module::message::{ControlMessage, GoAway};
            AnyControlMessage::$variant(ControlMessage::GoAway(GoAway {
                new_session_uri: Vec::new(),
                $($field: $value,)*
            }))
        }};
    }
    let msg = match draft {
        #[cfg(feature = "draft07")]
        DraftVersion::Draft07 => goaway!(Draft07, draft07),
        #[cfg(feature = "draft08")]
        DraftVersion::Draft08 => goaway!(Draft08, draft08),
        #[cfg(feature = "draft09")]
        DraftVersion::Draft09 => goaway!(Draft09, draft09),
        #[cfg(feature = "draft10")]
        DraftVersion::Draft10 => goaway!(Draft10, draft10),
        #[cfg(feature = "draft11")]
        DraftVersion::Draft11 => goaway!(Draft11, draft11),
        #[cfg(feature = "draft12")]
        DraftVersion::Draft12 => goaway!(Draft12, draft12),
        #[cfg(feature = "draft13")]
        DraftVersion::Draft13 => goaway!(Draft13, draft13),
        #[cfg(feature = "draft14")]
        DraftVersion::Draft14 => goaway!(Draft14, draft14),
        #[cfg(feature = "draft15")]
        DraftVersion::Draft15 => goaway!(Draft15, draft15),
        #[cfg(feature = "draft16")]
        DraftVersion::Draft16 => goaway!(Draft16, draft16),
        #[cfg(feature = "draft17")]
        DraftVersion::Draft17 => goaway!(Draft17, draft17, timeout: v(0)),
        #[cfg(feature = "draft18")]
        DraftVersion::Draft18 => goaway!(Draft18, draft18, timeout: v(0), request_id: Some(v(0))),
        #[cfg(feature = "draft19")]
        DraftVersion::Draft19 => goaway!(Draft19, draft19, timeout: v(0)),
        #[cfg(feature = "draft20")]
        DraftVersion::Draft20 => goaway!(Draft20, draft20, timeout: v(0)),
        #[cfg(feature = "draft21")]
        DraftVersion::Draft21 => goaway!(Draft21, draft21, timeout: v(0)),
        #[cfg(feature = "draft22")]
        DraftVersion::Draft22 => goaway!(Draft22, draft22, timeout: v(0)),
        #[cfg(feature = "draft23")]
        DraftVersion::Draft23 => goaway!(Draft23, draft23, timeout: v(0)),
        #[allow(unreachable_patterns)]
        other => panic!("{other:?} is not compiled"),
    };
    encoded(msg)
}

fn uint(message: &AnyControlMessage, field: &str) -> Option<u64> {
    match message.fields().get(field) {
        Some(FieldValue::Uint(n)) => Some(*n),
        _ => None,
    }
}

// -- one task reads control while another accepts data ----------------------

/// Both client tasks are pending when the peer opens a data stream and then
/// sends GOAWAY: the reader returns the GOAWAY, the acceptor the stream.
async fn read_and_accept_at_once(draft: DraftVersion) {
    let (conn, peer) = connect(draft, Vec::new(), 10).await;
    let conn = Arc::new(conn);
    let mut peer = tokio::time::timeout(PATIENCE, peer).await.expect("handshake").expect("peer");

    let reader = tokio::spawn({
        let conn = Arc::clone(&conn);
        async move { conn.recv_and_dispatch().await }
    });
    let acceptor = tokio::spawn({
        let conn = Arc::clone(&conn);
        async move { conn.accept_data_stream().await.map(|stream| stream.stream_id()) }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!reader.is_finished() && !acceptor.is_finished(), "{draft:?}: both are waiting");

    let mut data = peer.conn.open_uni().await.expect("open a data stream");
    data.write_all(&[0x04]).await.expect("write on the data stream");
    let opened = u64::from(data.id());
    peer.send.write_all(&goaway(draft)).await.expect("write GOAWAY");

    let accepted = tokio::time::timeout(PATIENCE, acceptor)
        .await
        .expect("the accept did not finish")
        .expect("the accept task")
        .expect("accept the data stream");
    let message = tokio::time::timeout(PATIENCE, reader)
        .await
        .expect("the read did not finish")
        .expect("the read task")
        .expect("read the GOAWAY");
    assert_eq!(message.message_type_name(), "goaway", "{draft:?}: the message read is returned");
    assert_eq!(accepted, opened, "{draft:?}: the accept returns the peer's stream");
    conn.close(0, b"done");
    drop(data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_task_reads_control_while_another_accepts_a_data_stream() {
    for draft in compiled_drafts() {
        read_and_accept_at_once(draft).await;
    }
}

// -- the refusal codes ------------------------------------------------------

#[test]
fn a_refusal_maps_to_each_drafts_code() {
    for draft in DraftVersion::ALL {
        let n = draft.number();
        let not_supported = if n == 7 { None } else { Some(0x3) };
        let (request, offer) = match n {
            7 => (Some(0x3), None),
            8..=14 => (Some(0x4), Some(0x4)),
            _ => (Some(0x10), Some(0x20)),
        };
        assert_eq!(Refusal::NotSupported.code(draft, false), not_supported, "{draft:?}");
        assert_eq!(Refusal::NotSupported.code(draft, true), not_supported, "{draft:?}");
        assert_eq!(Refusal::DoesNotExist.code(draft, false), request, "{draft:?}");
        assert_eq!(Refusal::DoesNotExist.code(draft, true), offer, "{draft:?}");
        assert_eq!(Refusal::Code(0x99).code(draft, true), Some(0x99), "{draft:?}");
    }
}

/// Refuse `request` and drive the write to its end.
async fn refuse(
    conn: &AnyConnection,
    request: AnyInboundRequest,
    why: Refusal,
) -> Result<(), moqtap_client::dispatch::AnyConnectionError> {
    let write = conn.refuse(request, why)?;
    tokio::time::timeout(PATIENCE, write).await.expect("the refusal write did not finish")
}

async fn next_inbound(conn: &AnyConnection) -> AnyArrival {
    tokio::time::timeout(PATIENCE, conn.recv_inbound())
        .await
        .expect("nothing arrived")
        .expect("read what the peer sent")
}

fn subscribe_handle(arrival: AnyArrival) -> AnyInboundRequest {
    match arrival {
        AnyArrival::Subscribe { request, .. } => request,
        AnyArrival::Other(other) => {
            panic!("expected a SUBSCRIBE, got {}", other.message_type_name())
        }
    }
}

/// What the peer reads after granting and refusing, as (name, code) pairs.
async fn read_answers(peer: &mut Peer, n: usize) -> Vec<(String, Option<u64>)> {
    let mut seen = Vec::new();
    for _ in 0..n {
        let msg = tokio::time::timeout(PATIENCE, peer.control.read_control())
            .await
            .expect("the client's answer")
            .expect("the control stream ended");
        let code = uint(&msg, "error_code")
            .or_else(|| uint(&msg, "subscribe_id"))
            .or_else(|| uint(&msg, "request_id"))
            .or_else(|| uint(&msg, "max_request_id"));
        seen.push((msg.message_type_name().to_string(), code));
    }
    seen
}

#[cfg(feature = "draft07")]
#[tokio::test]
async fn draft07_grants_with_max_subscribe_id_and_refuses_a_subscribe_with_track_does_not_exist() {
    use moqtap_codec::draft07::message::{ControlMessage, Subscribe};
    let draft = DraftVersion::Draft07;
    let (conn, peer) = connect(draft, Vec::new(), 10).await;
    let mut peer = peer.await.expect("peer");

    conn.grant_requests(v(5)).await.expect("grant credit");
    let subscribe = Subscribe {
        subscribe_id: v(0),
        track_alias: v(4),
        track_namespace: namespace(),
        track_name: b"a".to_vec(),
        subscriber_priority: 128,
        group_order: moqtap_codec::types::GroupOrder::Ascending,
        filter_type: moqtap_codec::types::FilterType::LargestObject,
        start_location: None,
        end_group: None,
        end_object: None,
        parameters: Vec::new(),
    };
    peer.send
        .write_all(&encoded(AnyControlMessage::Draft07(ControlMessage::Subscribe(subscribe))))
        .await
        .expect("write SUBSCRIBE");

    let request = subscribe_handle(next_inbound(&conn).await);
    let refused = refuse(&conn, request, Refusal::NotSupported).await.expect_err("no code");
    assert_eq!(refused.cause(), &ErrorCause::Facade, "draft-07 has no Not Supported");
    let again = AnyInboundRequest::ControlPlane { request_id: v(0), draft };
    refuse(&conn, again, Refusal::DoesNotExist).await.expect("refuse");
    peer.send.write_all(&goaway(draft)).await.expect("write GOAWAY");
    next_inbound(&conn).await;

    let seen = read_answers(&mut peer, 2).await;
    assert_eq!(
        seen,
        vec![("max_subscribe_id".into(), Some(5)), ("subscribe_error".into(), Some(0x3))],
        "the ceiling, then the one refusal draft-07 has a code for"
    );
    conn.close(0, b"done");
}

#[cfg(feature = "draft09")]
#[tokio::test]
async fn draft09_grants_with_max_subscribe_id_and_refuses_with_its_codes() {
    use moqtap_codec::draft09::message::{ControlMessage, Subscribe};
    let draft = DraftVersion::Draft09;
    let (conn, peer) = connect(draft, Vec::new(), 10).await;
    let mut peer = peer.await.expect("peer");

    conn.grant_requests(v(5)).await.expect("grant credit");
    for (id, name) in [(0u64, b"a"), (1, b"b")] {
        let subscribe = Subscribe {
            subscribe_id: v(id),
            track_alias: v(4 + id),
            track_namespace: namespace(),
            track_name: name.to_vec(),
            subscriber_priority: 128,
            group_order: moqtap_codec::types::GroupOrder::Ascending,
            filter_type: moqtap_codec::types::FilterType::LargestObject,
            start_location: None,
            end_group: None,
            parameters: Vec::new(),
        };
        peer.send
            .write_all(&encoded(AnyControlMessage::Draft09(ControlMessage::Subscribe(subscribe))))
            .await
            .expect("write SUBSCRIBE");
    }
    let first = subscribe_handle(next_inbound(&conn).await);
    refuse(&conn, first, Refusal::NotSupported).await.expect("refuse");
    let second = subscribe_handle(next_inbound(&conn).await);
    refuse(&conn, second, Refusal::DoesNotExist).await.expect("refuse");
    peer.send.write_all(&goaway(draft)).await.expect("write GOAWAY");
    next_inbound(&conn).await;

    let seen = read_answers(&mut peer, 3).await;
    assert_eq!(
        seen,
        vec![
            ("max_subscribe_id".into(), Some(5)),
            ("subscribe_error".into(), Some(0x3)),
            ("subscribe_error".into(), Some(0x4)),
        ]
    );
    conn.close(0, b"done");
}

#[cfg(feature = "draft14")]
#[tokio::test]
async fn draft14_grants_with_max_request_id_and_refuses_with_its_codes() {
    use moqtap_codec::draft14::message::{ControlMessage, Subscribe};
    let draft = DraftVersion::Draft14;
    let (conn, peer) = connect(draft, vec![budget(10)], 10).await;
    let mut peer = peer.await.expect("peer");

    conn.grant_requests(v(20)).await.expect("grant credit");
    for (id, name) in [(1u64, b"a"), (3, b"b")] {
        let subscribe = Subscribe {
            request_id: v(id),
            track_namespace: namespace(),
            track_name: name.to_vec(),
            subscriber_priority: 128,
            group_order: moqtap_codec::types::GroupOrder::Ascending,
            forward: moqtap_codec::types::Forward::Forward,
            filter_type: moqtap_codec::types::FilterType::LargestObject,
            start_location: None,
            end_group: None,
            parameters: Vec::new(),
        };
        peer.send
            .write_all(&encoded(AnyControlMessage::Draft14(ControlMessage::Subscribe(subscribe))))
            .await
            .expect("write SUBSCRIBE");
    }
    let first = subscribe_handle(next_inbound(&conn).await);
    refuse(&conn, first, Refusal::NotSupported).await.expect("refuse");
    let second = subscribe_handle(next_inbound(&conn).await);
    refuse(&conn, second, Refusal::DoesNotExist).await.expect("refuse");
    peer.send.write_all(&goaway(draft)).await.expect("write GOAWAY");
    next_inbound(&conn).await;

    let seen = read_answers(&mut peer, 3).await;
    assert_eq!(
        seen,
        vec![
            ("max_request_id".into(), Some(20)),
            ("subscribe_error".into(), Some(0x3)),
            ("subscribe_error".into(), Some(0x4)),
        ]
    );
    conn.close(0, b"done");
}

#[cfg(feature = "draft15")]
#[tokio::test]
async fn draft15_refuses_an_offer_as_uninteresting_and_a_subscribe_as_absent() {
    use moqtap_codec::draft15::message::{ControlMessage, PublishNamespace, Subscribe};
    let draft = DraftVersion::Draft15;
    let (conn, peer) = connect(draft, vec![budget(10)], 10).await;
    let mut peer = peer.await.expect("peer");

    conn.grant_requests(v(20)).await.expect("grant credit");
    let offer =
        PublishNamespace { request_id: v(1), track_namespace: namespace(), parameters: Vec::new() };
    let subscribe = Subscribe {
        request_id: v(3),
        track_namespace: namespace(),
        track_name: b"a".to_vec(),
        parameters: Vec::new(),
    };
    for msg in [ControlMessage::PublishNamespace(offer), ControlMessage::Subscribe(subscribe)] {
        peer.send.write_all(&encoded(AnyControlMessage::Draft15(msg))).await.expect("write");
    }
    match next_inbound(&conn).await {
        AnyArrival::Other(m) => assert_eq!(m.message_type_name(), "publish_namespace"),
        AnyArrival::Subscribe { .. } => panic!("the offer came back as a SUBSCRIBE"),
    }
    let offered = AnyInboundRequest::ControlPlane { request_id: v(1), draft };
    refuse(&conn, offered, Refusal::DoesNotExist).await.expect("refuse the offer");
    let request = subscribe_handle(next_inbound(&conn).await);
    refuse(&conn, request, Refusal::DoesNotExist).await.expect("refuse the SUBSCRIBE");
    peer.send.write_all(&goaway(draft)).await.expect("write GOAWAY");
    next_inbound(&conn).await;

    let seen = read_answers(&mut peer, 3).await;
    assert_eq!(
        seen,
        vec![
            ("max_request_id".into(), Some(20)),
            ("request_error".into(), Some(0x20)),
            ("request_error".into(), Some(0x10)),
        ]
    );
    conn.close(0, b"done");
}

#[cfg(feature = "draft23")]
#[tokio::test]
async fn draft23_refuses_on_the_request_stream_and_has_no_ceiling_to_grant() {
    use moqtap_codec::draft23::message::{ControlMessage, PublishNamespace, Subscribe};
    let draft = DraftVersion::Draft23;
    let (conn, peer) = connect(draft, Vec::new(), 10).await;
    let peer = peer.await.expect("peer");

    let refused = conn.grant_requests(v(20)).await.expect_err("no ceiling on draft-23");
    assert_eq!(refused.cause(), &ErrorCause::Facade);

    let offer =
        PublishNamespace { request_id: v(1), track_namespace: namespace(), parameters: Vec::new() };
    let (mut offer_send, offer_recv) = peer.conn.open_bi().await.expect("open a request stream");
    offer_send
        .write_all(&encoded(AnyControlMessage::Draft23(ControlMessage::PublishNamespace(offer))))
        .await
        .expect("write PUBLISH_NAMESPACE");
    let inner = match &conn {
        AnyConnection::Draft23(inner) => inner,
        #[allow(unreachable_patterns)]
        _ => unreachable!("a draft-23 session"),
    };
    let mut pending = tokio::time::timeout(PATIENCE, inner.accept_request_pair())
        .await
        .expect("no request stream")
        .expect("accept the request stream");
    let (_, stream) = inner.read_request(&mut pending).await.expect("read the offer");
    refuse(&conn, AnyInboundRequest::Draft23(stream), Refusal::DoesNotExist)
        .await
        .expect("refuse the offer");

    let subscribe = Subscribe {
        request_id: v(3),
        track_namespace: namespace(),
        track_name: b"a".to_vec(),
        parameters: Vec::new(),
    };
    let (mut sub_send, sub_recv) = peer.conn.open_bi().await.expect("open a request stream");
    sub_send
        .write_all(&encoded(AnyControlMessage::Draft23(ControlMessage::Subscribe(subscribe))))
        .await
        .expect("write SUBSCRIBE");
    let request = subscribe_handle(next_inbound(&conn).await);
    refuse(&conn, request, Refusal::DoesNotExist).await.expect("refuse the SUBSCRIBE");

    let mut seen = Vec::new();
    for recv in [offer_recv, sub_recv] {
        let mut stream = PeerStream::new(recv, draft);
        let msg = tokio::time::timeout(PATIENCE, stream.read_control())
            .await
            .expect("the answer")
            .expect("a message before the end");
        let ended = tokio::time::timeout(PATIENCE, stream.read_control()).await.expect("FIN");
        seen.push((msg.message_type_name().to_string(), uint(&msg, "error_code"), ended.is_none()));
    }
    assert_eq!(
        seen,
        vec![
            ("request_error".into(), Some(0x20), true),
            ("request_error".into(), Some(0x10), true),
        ],
        "each refusal is written on its own stream, which is then finished"
    );
    conn.close(0, b"done");
    drop((offer_send, sub_send, peer));
}

// -- concurrent subscribes on drafts 07-11 ----------------------------------

const RACERS: u64 = 64;

/// The aliases the peer read on `RACERS` SUBSCRIBEs, and the peer, held open.
async fn collect_aliases(mut peer: Peer) -> (Vec<u64>, Peer) {
    let mut aliases = Vec::new();
    while (aliases.len() as u64) < RACERS {
        let msg = tokio::time::timeout(PATIENCE, peer.control.read_control())
            .await
            .expect("a SUBSCRIBE")
            .expect("the control stream ended");
        assert_eq!(msg.message_type_name(), "subscribe");
        aliases.push(uint(&msg, "track_alias").expect("a Track Alias"));
    }
    (aliases, peer)
}

async fn subscribers_race(draft: DraftVersion) {
    let (conn, peer) = connect(draft, Vec::new(), 1000).await;
    let peer = peer.await.expect("peer");
    let reader = tokio::spawn(collect_aliases(peer));
    let conn = Arc::new(conn);
    let tasks: Vec<_> = (0..RACERS)
        .map(|n| {
            let conn = Arc::clone(&conn);
            tokio::spawn(async move {
                conn.subscribe(
                    namespace(),
                    format!("track-{n}").into_bytes(),
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    moqtap_codec::types::FilterType::LargestObject,
                )
                .await
                .map(|request| request.request_id())
            })
        })
        .collect();
    let mut failed = Vec::new();
    for task in tasks {
        if let Err(e) = tokio::time::timeout(PATIENCE, task).await.expect("hung").expect("task") {
            failed.push(e.to_string());
        }
    }
    assert!(failed.is_empty(), "{draft:?}: every subscribe succeeds: {failed:?}");
    let (mut aliases, _peer) =
        tokio::time::timeout(PATIENCE, reader).await.expect("peer").expect("peer");
    conn.close(0, b"done");
    aliases.sort_unstable();
    aliases.dedup();
    assert_eq!(aliases.len() as u64, RACERS, "{draft:?}: no two subscriptions share an alias");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_subscribes_on_the_drafts_that_pick_the_alias_never_share_one() {
    for draft in compiled_drafts().filter(|d| d.number() <= 11) {
        for _ in 0..8 {
            subscribers_race(draft).await;
        }
    }
}
