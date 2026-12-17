//! One module per draft, each giving the gates the same names for that
//! draft's shapes: the client's config, the peer's SETUP, the messages a gate
//! exchanges and the data it sends.
//!
//! Every frame is one of the codec's own structs, encoded by the codec.
//!
//! A "control frame" is what a gate has the client write on its control
//! stream: a SUBSCRIBE through draft-16, a GOAWAY from draft-17 on, where
//! requests have streams of their own. [`send`]/[`queue`] write one under a
//! name, [`sent`] reads the name back.

/// Items every draft shares, with the paths that differ passed in.
macro_rules! base {
    ($m:ident, $V:ident, $bidi:expr) => {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;

        use moqtap_client::transport::SendStream;
        use moqtap_client::$m::connection::{
            ClientConfig, Connection, ConnectionError, FramedSendStream, TransportType,
        };
        use moqtap_client::$m::endpoint::Endpoint;
        use moqtap_codec::dispatch::{
            AnyControlMessage, AnyDatagramHeader, AnyFetchHeader, AnySubgroupHeader,
        };
        use moqtap_codec::kvp::{KeyValuePair, KvpValue};
        #[allow(unused_imports)]
        use moqtap_codec::varint::VarInt;
        use moqtap_codec::version::DraftVersion;
        use moqtap_codec::$m::data_stream as ds;
        use moqtap_codec::$m::error_codes::SessionErrorCode;
        use moqtap_codec::$m::message::{self as msg, ControlMessage};

        use super::super::peer::{self, v, Peer, Setup, PATIENCE};
        #[allow(unused_imports)]
        use super::super::peer::{namespace, CEILING};

        pub const DRAFT: DraftVersion = DraftVersion::$V;

        /// Whether the control stream is one bidirectional stream.
        pub const BIDI: bool = $bidi;

        pub const INTERNAL_ERROR: u64 = SessionErrorCode::InternalError as u64;

        pub fn any(m: ControlMessage) -> AnyControlMessage {
            AnyControlMessage::$V(m)
        }

        pub fn typed(m: &AnyControlMessage) -> &ControlMessage {
            match m {
                AnyControlMessage::$V(m) => m,
                #[allow(unreachable_patterns)]
                other => panic!("unexpected draft: {other:?}"),
            }
        }

        pub fn encode(m: ControlMessage) -> Vec<u8> {
            peer::encode(&any(m))
        }

        /// A connected client and its peer, with the handshake done.
        pub async fn pair(setup: Setup) -> (Connection, Peer) {
            let (endpoint, addr) = peer::server(DRAFT, setup);
            let accepting = tokio::spawn(Peer::accept(endpoint, DRAFT, BIDI, any(server_setup())));
            let conn = tokio::time::timeout(
                PATIENCE,
                Connection::connect(&addr.to_string(), config(setup)),
            )
            .await
            .expect("connect did not finish")
            .expect("connect");
            (conn, peer::within("the peer's handshake", accepting).await.expect("peer task"))
        }

        /// [`pair`] with the client behind an `Arc`, for gates that share it.
        pub async fn shared(setup: Setup) -> (Arc<Connection>, Peer) {
            let (conn, peer) = pair(setup).await;
            (Arc::new(conn), peer)
        }

        /// The SETUP parameter that grants request credit.
        fn credit(n: u64) -> KeyValuePair {
            KeyValuePair { key: v(0x02), value: KvpValue::Varint(v(n)) }
        }

        /// A fresh Track Alias, for the drafts whose subscriber picks one.
        #[allow(dead_code)]
        fn next_alias() -> u64 {
            static NEXT: AtomicU64 = AtomicU64::new(100);
            NEXT.fetch_add(1, Ordering::Relaxed)
        }

        pub fn subgroup_bytes(alias: u64) -> Vec<u8> {
            let mut buf = Vec::new();
            subgroup_header(alias).encode_stream(&mut buf);
            buf
        }

        pub fn fetch_bytes(request_id: u64) -> Vec<u8> {
            let mut buf = Vec::new();
            fetch_header(request_id).encode_stream(&mut buf);
            buf
        }

        /// The GOAWAY a peer sends, with `uri` as its New Session URI.
        pub fn peer_goaway(uri: &[u8]) -> ControlMessage {
            goaway(uri)
        }

        #[allow(dead_code)]
        fn endpoint_type_is_used(_: &Endpoint) {}
    };
}

/// `ClientConfig`, with the grant as a SETUP parameter on 07-16.
macro_rules! config {
    (role) => {
        /// ROLE PubSub, which draft-07 requires of both endpoints.
        fn role() -> KeyValuePair {
            KeyValuePair { key: v(0x00), value: KvpValue::Bytes(vec![0x03]) }
        }

        pub fn config(setup: Setup) -> ClientConfig {
            let mut params = vec![role()];
            params.extend(setup.grant.map(credit));
            ClientConfig::new(TransportType::Quic)
                .with_skip_cert_verification(true)
                .with_setup_parameters(params)
        }

        pub fn server_setup() -> ControlMessage {
            ControlMessage::ServerSetup(msg::ServerSetup {
                selected_version: DRAFT.version_varint(),
                parameters: vec![role(), credit(CEILING)],
            })
        }
    };
    (early) => {
        pub fn config(setup: Setup) -> ClientConfig {
            ClientConfig::new(TransportType::Quic)
                .with_skip_cert_verification(true)
                .with_setup_parameters(setup.grant.map(credit).into_iter().collect())
        }

        pub fn server_setup() -> ControlMessage {
            ControlMessage::ServerSetup(msg::ServerSetup {
                selected_version: DRAFT.version_varint(),
                parameters: vec![credit(CEILING)],
            })
        }
    };
    (selected) => {
        pub fn config(setup: Setup) -> ClientConfig {
            ClientConfig::new(DRAFT, TransportType::Quic)
                .with_skip_cert_verification(true)
                .with_setup_parameters(setup.grant.map(credit).into_iter().collect())
        }

        pub fn server_setup() -> ControlMessage {
            ControlMessage::ServerSetup(msg::ServerSetup {
                selected_version: DRAFT.version_varint(),
                parameters: vec![credit(CEILING)],
            })
        }
    };
    (server) => {
        pub fn config(setup: Setup) -> ClientConfig {
            ClientConfig::new(DRAFT, TransportType::Quic)
                .with_skip_cert_verification(true)
                .with_setup_parameters(setup.grant.map(credit).into_iter().collect())
        }

        pub fn server_setup() -> ControlMessage {
            ControlMessage::ServerSetup(msg::ServerSetup { parameters: vec![credit(CEILING)] })
        }
    };
    (unified) => {
        /// Requests have streams of their own here, so no gate grants credit.
        pub fn config(_: Setup) -> ClientConfig {
            ClientConfig::new(DRAFT, TransportType::Quic).with_skip_cert_verification(true)
        }

        pub fn server_setup() -> ControlMessage {
            let _ = credit;
            ControlMessage::Setup(msg::Setup { options: Vec::new() })
        }
    };
}

/// GOAWAY, with and without the timeout draft-17 added.
macro_rules! goaway {
    (plain) => {
        pub fn goaway(uri: &[u8]) -> ControlMessage {
            ControlMessage::GoAway(msg::GoAway { new_session_uri: uri.to_vec() })
        }
    };
    (timeout) => {
        pub fn goaway(uri: &[u8]) -> ControlMessage {
            ControlMessage::GoAway(msg::GoAway { new_session_uri: uri.to_vec(), timeout: v(0) })
        }
    };
    (request) => {
        pub fn goaway(uri: &[u8]) -> ControlMessage {
            ControlMessage::GoAway(msg::GoAway {
                new_session_uri: uri.to_vec(),
                timeout: v(0),
                request_id: None,
            })
        }
    };
}

/// The client's control frame on drafts that carry requests on the control
/// stream: a SUBSCRIBE named `name`, in the shape each draft gives
/// `subscribe`. `$id` names the request ID field.
#[cfg(any(
    feature = "draft07",
    feature = "draft08",
    feature = "draft09",
    feature = "draft10",
    feature = "draft11",
    feature = "draft12",
    feature = "draft13",
    feature = "draft14",
    feature = "draft15",
    feature = "draft16"
))]
macro_rules! requests {
    ($id:ident, $step:expr, $peer_id:expr, $too_many:ident, ($($call:tt)*)) => {
        /// The step between two of the client's Request IDs.
        pub const ID_STEP: u64 = $step;

        /// The first Request ID a peer may use.
        pub const PEER_ID: u64 = $peer_id;

        /// The code the client closes with over a request past its ceiling.
        pub const TOO_MANY: u64 = SessionErrorCode::$too_many as u64;

        pub async fn subscribe(conn: &Connection, name: Vec<u8>) -> Result<VarInt, ConnectionError> {
            subscribe_as(conn, name, next_alias()).await
        }

        /// SUBSCRIBE under `alias` where the subscriber picks the alias.
        #[allow(unused_variables)]
        pub async fn subscribe_as(
            conn: &Connection,
            name: Vec<u8>,
            alias: u64,
        ) -> Result<VarInt, ConnectionError> {
            requests!(@call conn, name, alias, $($call)*).await
        }

        pub fn queue_subscribe(conn: &Connection, name: Vec<u8>) -> Result<VarInt, ConnectionError> {
            let alias = next_alias();
            let _ = alias;
            conn.queue_request(|ep| requests!(@call ep, name, alias, $($call)*))
        }

        /// Write a control frame named `name` and return its Request ID.
        pub async fn send(conn: &Connection, name: Vec<u8>) -> Result<u64, ConnectionError> {
            subscribe(conn, name).await.map(VarInt::into_inner)
        }

        /// Queue a control frame named `name` and return its Request ID.
        pub fn queue(conn: &Connection, name: Vec<u8>) -> Result<u64, ConnectionError> {
            queue_subscribe(conn, name).map(VarInt::into_inner)
        }

        /// The Request ID and name of a control frame the client wrote.
        pub fn sent(m: &AnyControlMessage) -> Option<(u64, Vec<u8>)> {
            match typed(m) {
                ControlMessage::Subscribe(s) => Some((s.$id.into_inner(), s.track_name.clone())),
                _ => None,
            }
        }

        /// The peer's answer to the client's request `id`.
        pub fn answer(id: u64) -> ControlMessage {
            subscribe_ok(v(id), 30 + id)
        }

        pub fn is_answer(m: &AnyControlMessage, id: u64) -> bool {
            subscribe_ok_id(typed(m)) == Some(v(id))
        }

        pub fn subscribe_id(m: &ControlMessage) -> Option<VarInt> {
            match m {
                ControlMessage::Subscribe(s) => Some(s.$id),
                _ => None,
            }
        }

        pub fn subscribe_ok_id(m: &ControlMessage) -> Option<VarInt> {
            match m {
                ControlMessage::SubscribeOk(ok) => Some(ok.$id),
                _ => None,
            }
        }

        pub fn unsubscribe_id(m: &ControlMessage) -> Option<VarInt> {
            match m {
                ControlMessage::Unsubscribe(u) => Some(u.$id),
                _ => None,
            }
        }
    };
    (@call $conn:expr, $name:expr, $alias:expr, alias_filter) => {
        $conn.subscribe(
            v($alias),
            namespace(),
            $name,
            128,
            moqtap_codec::types::GroupOrder::Ascending,
            moqtap_codec::types::FilterType::LargestObject,
        )
    };
    (@call $conn:expr, $name:expr, $alias:expr, alias_varint) => {
        $conn.subscribe(
            v($alias),
            namespace(),
            $name,
            128,
            moqtap_codec::types::GroupOrder::Ascending,
            v(moqtap_codec::types::FilterType::LargestObject as u64),
        )
    };
    (@call $conn:expr, $name:expr, $alias:expr, varint) => {
        $conn.subscribe(
            namespace(),
            $name,
            128,
            moqtap_codec::types::GroupOrder::Ascending,
            v(moqtap_codec::types::FilterType::LargestObject as u64),
            Vec::new(),
        )
    };
    (@call $conn:expr, $name:expr, $alias:expr, filter) => {
        $conn.subscribe(
            namespace(),
            $name,
            128,
            moqtap_codec::types::GroupOrder::Ascending,
            moqtap_codec::types::FilterType::LargestObject,
            Vec::new(),
        )
    };
    (@call $conn:expr, $name:expr, $alias:expr, params) => {
        $conn.subscribe(namespace(), $name, Vec::new())
    };
}

/// The client's control frame from draft-17 on: a GOAWAY whose New Session
/// URI is the name, since requests no longer travel on the control stream.
#[cfg(any(
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
    feature = "draft20",
    feature = "draft21",
    feature = "draft22",
    feature = "draft23"
))]
macro_rules! control_only {
    () => {
        pub async fn send(conn: &Connection, name: Vec<u8>) -> Result<u64, ConnectionError> {
            queue(conn, name)?;
            conn.flush_control().await.map(|()| 0)
        }

        pub fn queue(conn: &Connection, name: Vec<u8>) -> Result<u64, ConnectionError> {
            conn.queue(|_| Ok(goaway(&name))).map(|()| 0)
        }

        pub fn sent(m: &AnyControlMessage) -> Option<(u64, Vec<u8>)> {
            match typed(m) {
                ControlMessage::GoAway(g) => Some((0, g.new_session_uri.clone())),
                _ => None,
            }
        }

        /// The only message a peer sends on the control stream here is one
        /// GOAWAY.
        pub fn answer(_: u64) -> ControlMessage {
            goaway(b"")
        }

        pub fn is_answer(m: &AnyControlMessage, _: u64) -> bool {
            matches!(typed(m), ControlMessage::GoAway(_))
        }

        #[allow(dead_code)]
        fn next_alias_is_used() -> u64 {
            next_alias()
        }
    };
}

/// SUBSCRIBE_OK as the peer writes it.
#[cfg(any(
    feature = "draft07",
    feature = "draft08",
    feature = "draft09",
    feature = "draft10",
    feature = "draft11",
    feature = "draft12",
    feature = "draft13",
    feature = "draft14",
    feature = "draft15",
    feature = "draft16"
))]
macro_rules! subscribe_ok {
    (sid) => {
        /// The subscriber picked the alias, so the answer carries none.
        pub fn subscribe_ok(id: VarInt, _alias: u64) -> ControlMessage {
            ControlMessage::SubscribeOk(msg::SubscribeOk {
                subscribe_id: id,
                expires: v(0),
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                content_exists: moqtap_codec::types::ContentExists::NoLargestLocation,
                largest_group_id: None,
                largest_object_id: None,
                parameters: Vec::new(),
            })
        }
    };
    (r11) => {
        /// The subscriber picked the alias, so the answer carries none.
        pub fn subscribe_ok(id: VarInt, _alias: u64) -> ControlMessage {
            ControlMessage::SubscribeOk(msg::SubscribeOk {
                request_id: id,
                expires: v(0),
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                content_exists: moqtap_codec::types::ContentExists::NoLargestLocation,
                largest_location: None,
                parameters: Vec::new(),
            })
        }
    };
    (rich) => {
        pub fn subscribe_ok(id: VarInt, alias: u64) -> ControlMessage {
            ControlMessage::SubscribeOk(msg::SubscribeOk {
                request_id: id,
                track_alias: v(alias),
                expires: v(0),
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                content_exists: moqtap_codec::types::ContentExists::NoLargestLocation,
                largest_location: None,
                parameters: Vec::new(),
            })
        }
    };
    (plain) => {
        pub fn subscribe_ok(id: VarInt, alias: u64) -> ControlMessage {
            ControlMessage::SubscribeOk(msg::SubscribeOk {
                request_id: id,
                track_alias: v(alias),
                parameters: Vec::new(),
            })
        }
    };
    (ext) => {
        pub fn subscribe_ok(id: VarInt, alias: u64) -> ControlMessage {
            ControlMessage::SubscribeOk(msg::SubscribeOk {
                request_id: id,
                track_alias: v(alias),
                parameters: Vec::new(),
                track_extensions: Vec::new(),
            })
        }
    };
}

/// The message that ends a subscription, with TRACK_ENDED.
#[cfg(any(
    feature = "draft07",
    feature = "draft08",
    feature = "draft09",
    feature = "draft10",
    feature = "draft11",
    feature = "draft12",
    feature = "draft13",
    feature = "draft14",
    feature = "draft15",
    feature = "draft16"
))]
macro_rules! done {
    (d07) => {
        pub fn done(id: VarInt, _streams: u64) -> ControlMessage {
            ControlMessage::SubscribeDone(msg::SubscribeDone {
                subscribe_id: id,
                status_code: v(0x3),
                reason_phrase: Vec::new(),
                content_exists: moqtap_codec::types::ContentExists::NoLargestLocation,
                final_group: None,
                final_object: None,
            })
        }
    };
    (sid) => {
        pub fn done(id: VarInt, streams: u64) -> ControlMessage {
            ControlMessage::SubscribeDone(msg::SubscribeDone {
                subscribe_id: id,
                status_code: v(0x2),
                stream_count: v(streams),
                reason_phrase: Vec::new(),
            })
        }
    };
    (rid) => {
        pub fn done(id: VarInt, streams: u64) -> ControlMessage {
            ControlMessage::SubscribeDone(msg::SubscribeDone {
                request_id: id,
                status_code: v(0x2),
                stream_count: v(streams),
                reason_phrase: Vec::new(),
            })
        }
    };
    (publish) => {
        pub fn done(id: VarInt, streams: u64) -> ControlMessage {
            ControlMessage::PublishDone(msg::PublishDone {
                request_id: id,
                status_code: v(0x2),
                stream_count: v(streams),
                reason_phrase: Vec::new(),
            })
        }
    };
}

/// A SUBSCRIBE the peer sends, for a track in [`namespace`].
#[cfg(any(
    feature = "draft07",
    feature = "draft08",
    feature = "draft09",
    feature = "draft10",
    feature = "draft11",
    feature = "draft12",
    feature = "draft13",
    feature = "draft14",
    feature = "draft15",
    feature = "draft16"
))]
macro_rules! peer_subscribe {
    (d07) => {
        pub fn peer_subscribe(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                subscribe_id: v(id),
                track_alias: v(id),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                subscriber_priority: 128,
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                filter_type: moqtap_codec::types::FilterType::LargestObject,
                start_location: None,
                end_group: None,
                end_object: None,
                parameters: Vec::new(),
            })
        }
    };
    (d08) => {
        pub fn peer_subscribe(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                subscribe_id: v(id),
                track_alias: v(id),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                subscriber_priority: 128,
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                filter_type: moqtap_codec::types::FilterType::LargestObject,
                start_location: None,
                end_group: None,
                parameters: Vec::new(),
            })
        }
    };
    (d11) => {
        pub fn peer_subscribe(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                request_id: v(id),
                track_alias: v(id),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                subscriber_priority: 128,
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                forward: moqtap_codec::types::Forward::Forward,
                filter_type: v(moqtap_codec::types::FilterType::LargestObject as u64),
                start_group: None,
                start_object: None,
                end_group: None,
                parameters: Vec::new(),
            })
        }
    };
    (d12) => {
        pub fn peer_subscribe(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                request_id: v(id),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                subscriber_priority: 128,
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                forward: moqtap_codec::types::Forward::Forward,
                filter_type: v(moqtap_codec::types::FilterType::LargestObject as u64),
                start_group: None,
                start_object: None,
                end_group: None,
                parameters: Vec::new(),
            })
        }
    };
    (d13) => {
        pub fn peer_subscribe(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                request_id: v(id),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                subscriber_priority: 128,
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                forward: moqtap_codec::types::Forward::Forward,
                filter_type: moqtap_codec::types::FilterType::LargestObject,
                start_group: None,
                start_object: None,
                end_group: None,
                parameters: Vec::new(),
            })
        }
    };
    (d14) => {
        pub fn peer_subscribe(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                request_id: v(id),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                subscriber_priority: 128,
                group_order: moqtap_codec::types::GroupOrder::Ascending,
                forward: moqtap_codec::types::Forward::Forward,
                filter_type: moqtap_codec::types::FilterType::LargestObject,
                start_location: None,
                end_group: None,
                parameters: Vec::new(),
            })
        }
    };
    (d15) => {
        pub fn peer_subscribe(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                request_id: v(id),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                parameters: Vec::new(),
            })
        }
    };
}

/// Announcing [`namespace`], the peer's OK for it, and the client's answer to
/// a peer's SUBSCRIBE.
#[cfg(any(
    feature = "draft07",
    feature = "draft08",
    feature = "draft09",
    feature = "draft10",
    feature = "draft11",
    feature = "draft12",
    feature = "draft13",
    feature = "draft14",
    feature = "draft15",
    feature = "draft16"
))]
macro_rules! publisher {
    (d07) => {
        pub async fn announce(conn: &Connection) -> Result<Option<VarInt>, ConnectionError> {
            conn.announce(namespace()).await.map(|()| None)
        }

        pub fn announced(m: &ControlMessage) -> Option<Option<VarInt>> {
            match m {
                ControlMessage::Announce(_) => Some(None),
                _ => None,
            }
        }

        pub fn announce_ok(_: Option<VarInt>) -> ControlMessage {
            ControlMessage::AnnounceOk(msg::AnnounceOk { track_namespace: namespace() })
        }

        pub fn is_announce_ok(m: &ControlMessage) -> bool {
            matches!(m, ControlMessage::AnnounceOk(_))
        }

        pub fn max_id(m: &ControlMessage) -> Option<u64> {
            match m {
                ControlMessage::MaxSubscribeId(x) => Some(x.subscribe_id.into_inner()),
                _ => None,
            }
        }

        pub async fn accept_subscribe(
            conn: &Connection,
            id: VarInt,
            _alias: u64,
        ) -> Result<(), ConnectionError> {
            conn.subscribe_ok(id, v(0), moqtap_codec::types::GroupOrder::Ascending, None, Vec::new())
                .await
        }
    };
    (d11) => {
        pub async fn announce(conn: &Connection) -> Result<Option<VarInt>, ConnectionError> {
            conn.announce(namespace()).await.map(Some)
        }
        publisher!(@announce Announce AnnounceOk);
        publisher!(@max);

        pub async fn accept_subscribe(
            conn: &Connection,
            id: VarInt,
            _alias: u64,
        ) -> Result<(), ConnectionError> {
            conn.subscribe_ok(id, v(0), moqtap_codec::types::GroupOrder::Ascending, None, Vec::new())
                .await
        }
    };
    (d12) => {
        pub async fn announce(conn: &Connection) -> Result<Option<VarInt>, ConnectionError> {
            conn.announce(namespace(), Vec::new()).await.map(Some)
        }
        publisher!(@announce Announce AnnounceOk);
        publisher!(@max);
        publisher!(@accept_rich);
    };
    (d14) => {
        pub async fn announce(conn: &Connection) -> Result<Option<VarInt>, ConnectionError> {
            conn.publish_namespace(namespace(), Vec::new()).await.map(Some)
        }
        publisher!(@announce PublishNamespace PublishNamespaceOk);
        publisher!(@max);
        publisher!(@accept_rich);
    };
    (d15) => {
        pub async fn announce(conn: &Connection) -> Result<Option<VarInt>, ConnectionError> {
            conn.publish_namespace(namespace(), Vec::new()).await.map(Some)
        }

        pub fn announced(m: &ControlMessage) -> Option<Option<VarInt>> {
            match m {
                ControlMessage::PublishNamespace(a) => Some(Some(a.request_id)),
                _ => None,
            }
        }

        pub fn announce_ok(id: Option<VarInt>) -> ControlMessage {
            ControlMessage::RequestOk(msg::RequestOk {
                request_id: id.expect("a Request ID"),
                parameters: Vec::new(),
            })
        }

        pub fn is_announce_ok(m: &ControlMessage) -> bool {
            matches!(m, ControlMessage::RequestOk(_))
        }
        publisher!(@max);

        pub async fn accept_subscribe(
            conn: &Connection,
            id: VarInt,
            alias: u64,
        ) -> Result<(), ConnectionError> {
            conn.subscribe_ok(id, v(alias), Vec::new()).await
        }
    };
    (d16) => {
        pub async fn announce(conn: &Connection) -> Result<Option<VarInt>, ConnectionError> {
            conn.publish_namespace(namespace(), Vec::new()).await.map(Some)
        }

        pub fn announced(m: &ControlMessage) -> Option<Option<VarInt>> {
            match m {
                ControlMessage::PublishNamespace(a) => Some(Some(a.request_id)),
                _ => None,
            }
        }

        pub fn announce_ok(id: Option<VarInt>) -> ControlMessage {
            ControlMessage::RequestOk(msg::RequestOk {
                request_id: id.expect("a Request ID"),
                parameters: Vec::new(),
            })
        }

        pub fn is_announce_ok(m: &ControlMessage) -> bool {
            matches!(m, ControlMessage::RequestOk(_))
        }
        publisher!(@max);

        pub async fn accept_subscribe(
            conn: &Connection,
            id: VarInt,
            alias: u64,
        ) -> Result<(), ConnectionError> {
            conn.subscribe_ok(id, v(alias), Vec::new(), Vec::new()).await
        }
    };
    (@announce $ann:ident $ok:ident) => {
        pub fn announced(m: &ControlMessage) -> Option<Option<VarInt>> {
            match m {
                ControlMessage::$ann(a) => Some(Some(a.request_id)),
                _ => None,
            }
        }

        pub fn announce_ok(id: Option<VarInt>) -> ControlMessage {
            ControlMessage::$ok(msg::$ok { request_id: id.expect("a Request ID") })
        }

        pub fn is_announce_ok(m: &ControlMessage) -> bool {
            matches!(m, ControlMessage::$ok(_))
        }
    };
    (@max) => {
        pub fn max_id(m: &ControlMessage) -> Option<u64> {
            match m {
                ControlMessage::MaxRequestId(x) => Some(x.request_id.into_inner()),
                _ => None,
            }
        }
    };
    (@accept_rich) => {
        pub async fn accept_subscribe(
            conn: &Connection,
            id: VarInt,
            alias: u64,
        ) -> Result<(), ConnectionError> {
            conn.subscribe_ok(
                id,
                v(alias),
                v(0),
                moqtap_codec::types::GroupOrder::Ascending,
                None,
                Vec::new(),
            )
            .await
        }
    };
}

/// The Track Aliases of `ids`, where the endpoint can say.
#[cfg(any(
    feature = "draft07",
    feature = "draft08",
    feature = "draft09",
    feature = "draft10",
    feature = "draft11",
    feature = "draft12",
    feature = "draft13",
    feature = "draft14",
    feature = "draft15",
    feature = "draft16"
))]
macro_rules! aliases {
    (none) => {
        /// The subscriber picked these, and the endpoint keeps no lookup.
        pub fn aliases(_: &Endpoint, _: &[VarInt]) -> String {
            String::new()
        }
    };
    (lookup) => {
        pub fn aliases(ep: &Endpoint, ids: &[VarInt]) -> String {
            format!("{:?}", ids.iter().map(|id| ep.track_alias_for(*id)).collect::<Vec<_>>())
        }
    };
}

/// A subgroup header, an object for it, a FETCH_HEADER and a framed writer.
macro_rules! streams {
    (plain, $V:ident, $fetch_id:ident, $object:tt, $framed:tt) => {
        pub fn subgroup_header(alias: u64) -> AnySubgroupHeader {
            AnySubgroupHeader::$V(ds::SubgroupHeader {
                track_alias: v(alias),
                group_id: v(0),
                subgroup_id: v(0),
                publisher_priority: 128,
            })
        }
        streams!(@rest $V, $fetch_id, $object, $framed);
    };
    (typed, $V:ident, $fetch_id:ident, $object:tt, $framed:tt) => {
        pub fn subgroup_header(alias: u64) -> AnySubgroupHeader {
            AnySubgroupHeader::$V(ds::SubgroupHeader {
                stream_type: ds::StreamType::SubgroupExplicit,
                track_alias: v(alias),
                group_id: v(0),
                subgroup_id: v(0),
                publisher_priority: 128,
            })
        }
        streams!(@rest $V, $fetch_id, $object, $framed);
    };
    (flags, $V:ident, $fetch_id:ident, $object:tt, $framed:tt) => {
        pub fn subgroup_header(alias: u64) -> AnySubgroupHeader {
            AnySubgroupHeader::$V(ds::SubgroupHeader {
                stream_type: ds::SubgroupStreamType::from_flags(false, false, false, false),
                track_alias: v(alias),
                group_id: v(0),
                subgroup_id: None,
                publisher_priority: 128,
            })
        }
        streams!(@rest $V, $fetch_id, $object, $framed);
    };
    (byte, $V:ident, $fetch_id:ident, $object:tt, $framed:tt) => {
        pub fn subgroup_header(alias: u64) -> AnySubgroupHeader {
            AnySubgroupHeader::$V(ds::SubgroupHeader {
                // The explicit Subgroup ID bit (0x04) on the subgroup base
                // (0x10), with the priority present.
                header_type: 0x14,
                track_alias: v(alias),
                group_id: v(0),
                subgroup_id: v(0),
                publisher_priority: Some(128),
            })
        }
        streams!(@rest $V, $fetch_id, $object, $framed);
    };
    (@rest $V:ident, $fetch_id:ident, $object:tt, $framed:tt) => {
        pub fn fetch_header(id: u64) -> AnyFetchHeader {
            AnyFetchHeader::$V(ds::FetchHeader { $fetch_id: v(id) })
        }
        streams!(@object $object);
        streams!(@framed $framed);
    };
    (@object d07) => {
        pub type SubgroupObject = moqtap_client::draft07::event::SubgroupObject;
        pub fn object(id: u64) -> SubgroupObject {
            SubgroupObject {
                header: ds::ObjectHeader {
                    object_id: v(id),
                    payload_length: v(6),
                    object_status: moqtap_codec::draft07::types::ObjectStatus::Normal,
                },
                payload: b"object".to_vec(),
            }
        }
    };
    (@object d08) => {
        pub type SubgroupObject = moqtap_client::draft08::event::SubgroupObject;
        pub fn object(id: u64) -> SubgroupObject {
            SubgroupObject {
                header: ds::ObjectHeader {
                    object_id: v(id),
                    extension_count: v(0),
                    extensions: Vec::new(),
                    payload_length: v(6),
                    object_status: moqtap_codec::draft08::types::ObjectStatus::Normal,
                },
                payload: b"object".to_vec(),
            }
        }
    };
    (@object ($m:ident)) => {
        pub type SubgroupObject = moqtap_client::$m::event::SubgroupObject;
        pub fn object(id: u64) -> SubgroupObject {
            SubgroupObject {
                header: ds::ObjectHeader {
                    object_id: v(id),
                    extension_headers_length: v(0),
                    extensions: Vec::new(),
                    payload_length: v(6),
                    object_status: moqtap_codec::$m::types::ObjectStatus::Normal,
                },
                payload: b"object".to_vec(),
            }
        }
    };
    (@object d14) => {
        pub type SubgroupObject = ds::SubgroupObject;
        pub fn object(id: u64) -> SubgroupObject {
            SubgroupObject {
                object_id: v(id),
                extension_headers: Vec::new(),
                status: None,
                payload: b"object".to_vec(),
            }
        }
    };
    (@object late) => {
        pub type SubgroupObject = ds::SubgroupObject;
        pub fn object(id: u64) -> SubgroupObject {
            SubgroupObject {
                object_id: v(id),
                extension_headers: Vec::new(),
                payload_length: v(6),
                object_status: None,
                payload: b"object".to_vec(),
            }
        }
    };
    (@framed early) => {
        pub fn framed_send(send: quinn::SendStream) -> FramedSendStream {
            FramedSendStream::new(SendStream::Quic(send))
        }
    };
    (@framed versioned) => {
        pub fn framed_send(send: quinn::SendStream) -> FramedSendStream {
            FramedSendStream::new(SendStream::Quic(send), DRAFT)
        }
    };
}

/// A payload datagram for `alias`, as the client's header and as the peer's
/// bytes. `$ext` builds one whose extensions are the given block.
macro_rules! datagrams {
    (d07) => {
        pub fn datagram_header(alias: u64) -> AnyDatagramHeader {
            AnyDatagramHeader::Draft07(ds::Datagram::Payload(ds::DatagramHeader {
                track_alias: v(alias),
                group_id: v(0),
                object_id: v(1),
                publisher_priority: 128,
                object_status: moqtap_codec::draft07::types::ObjectStatus::Normal,
                payload_length: v(8),
            }))
        }
        datagrams!(@appended);
    };
    (d08) => {
        pub fn datagram_header(alias: u64) -> AnyDatagramHeader {
            AnyDatagramHeader::Draft08(ds::Datagram::Payload(ds::DatagramHeader {
                track_alias: v(alias),
                group_id: v(0),
                object_id: v(1),
                publisher_priority: 128,
                extension_count: v(0),
                extensions: Vec::new(),
                object_status: moqtap_codec::draft08::types::ObjectStatus::Normal,
                payload_length: v(8),
            }))
        }
        datagrams!(@appended);
    };
    (d09, $V:ident) => {
        pub fn datagram_header(alias: u64) -> AnyDatagramHeader {
            AnyDatagramHeader::$V(ds::Datagram::Payload(ds::DatagramHeader {
                track_alias: v(alias),
                group_id: v(0),
                object_id: v(1),
                publisher_priority: 128,
                extension_headers_length: v(0),
                extensions: Vec::new(),
            }))
        }
        datagrams!(@appended);
    };
    (d12, $V:ident) => {
        pub fn datagram_header(alias: u64) -> AnyDatagramHeader {
            ext_datagram(alias, Vec::new())
        }

        fn ext_datagram(alias: u64, extensions: Vec<u8>) -> AnyDatagramHeader {
            AnyDatagramHeader::$V(ds::Datagram::Payload(ds::DatagramHeader {
                track_alias: v(alias),
                group_id: v(1),
                object_id: v(0),
                publisher_priority: 128,
                extension_headers_length: v(extensions.len() as u64),
                extensions,
                end_of_group: false,
            }))
        }
        datagrams!(@appended);
        datagrams!(@gap);
    };
    (d14) => {
        pub fn datagram_header(alias: u64) -> AnyDatagramHeader {
            AnyDatagramHeader::Draft14(ds::DatagramObject {
                datagram_type: ds::DatagramType::payload(true, false, false),
                track_alias: v(alias),
                group_id: v(0),
                object_id: v(1),
                publisher_priority: 128,
                extension_headers: Vec::new(),
                status: None,
                payload: b"datagram".to_vec(),
            })
        }

        fn ext_datagram(alias: u64, extensions: Vec<u8>) -> AnyDatagramHeader {
            AnyDatagramHeader::Draft14(ds::DatagramObject {
                datagram_type: ds::DatagramType::payload(true, true, false),
                track_alias: v(alias),
                group_id: v(1),
                object_id: v(0),
                publisher_priority: 128,
                extension_headers: extensions,
                status: None,
                payload: Vec::new(),
            })
        }

        /// The payload travels inside the header here.
        pub fn datagram(alias: u64) -> Vec<u8> {
            let mut buf = Vec::new();
            datagram_header(alias).encode(&mut buf).expect("encode the datagram");
            buf
        }
        datagrams!(@gap);
    };
    (d15, $V:ident) => {
        pub fn datagram_header(alias: u64) -> AnyDatagramHeader {
            ext_datagram(alias, Vec::new())
        }

        fn ext_datagram(alias: u64, extensions: Vec<u8>) -> AnyDatagramHeader {
            AnyDatagramHeader::$V(ds::DatagramHeader {
                // The EXTENSIONS bit (0x01) when there are any, the Object ID
                // written, the priority present, and no status.
                datagram_type: u8::from(!extensions.is_empty()),
                track_alias: v(alias),
                group_id: v(1),
                object_id: v(0),
                publisher_priority: Some(128),
                extension_headers: extensions,
                object_status: None,
            })
        }
        datagrams!(@appended);
        datagrams!(@gap);
    };
    (d17, $V:ident) => {
        pub fn datagram_header(alias: u64) -> AnyDatagramHeader {
            AnyDatagramHeader::$V(ds::DatagramHeader {
                datagram_type: 0x00,
                track_alias: v(alias),
                group_id: v(0),
                object_id: v(1),
                publisher_priority: Some(128),
                properties: Vec::new(),
                object_status: None,
            })
        }
    };
    (@appended) => {
        pub fn datagram(alias: u64) -> Vec<u8> {
            let mut buf = Vec::new();
            datagram_header(alias).encode(&mut buf).expect("encode the datagram");
            buf.extend_from_slice(b"datagram");
            buf
        }
    };
    (@gap) => {
        /// A datagram for `alias` whose Prior Group ID Gap reaches below
        /// group 0, which makes its track malformed.
        pub fn gap_datagram(alias: u64) -> Vec<u8> {
            let mut extensions = Vec::new();
            v(ds::PRIOR_GROUP_ID_GAP).encode(&mut extensions);
            v(2).encode(&mut extensions);
            let mut buf = Vec::new();
            ext_datagram(alias, extensions).encode(&mut buf).expect("encode the datagram");
            buf
        }
    };
}

#[cfg(feature = "draft07")]
pub mod draft07 {
    base!(draft07, Draft07, true);
    config!(role);
    goaway!(plain);
    requests!(subscribe_id, 1, 0, TooManySubscribes, (alias_filter));
    subscribe_ok!(sid);
    done!(d07);
    peer_subscribe!(d07);
    publisher!(d07);
    aliases!(none);
    streams!(plain, Draft07, subscribe_id, d07, early);
    datagrams!(d07);
}

#[cfg(feature = "draft08")]
pub mod draft08 {
    base!(draft08, Draft08, true);
    config!(early);
    goaway!(plain);
    requests!(subscribe_id, 1, 0, TooManySubscribes, (alias_filter));
    subscribe_ok!(sid);
    done!(sid);
    peer_subscribe!(d08);
    publisher!(d07);
    aliases!(none);
    streams!(plain, Draft08, subscribe_id, d08, early);
    datagrams!(d08);
}

#[cfg(feature = "draft09")]
pub mod draft09 {
    base!(draft09, Draft09, true);
    config!(early);
    goaway!(plain);
    requests!(subscribe_id, 1, 0, TooManySubscribes, (alias_filter));
    subscribe_ok!(sid);
    done!(sid);
    peer_subscribe!(d08);
    publisher!(d07);
    aliases!(none);
    streams!(plain, Draft09, subscribe_id, (draft09), early);
    datagrams!(d09, Draft09);
}

#[cfg(feature = "draft10")]
pub mod draft10 {
    base!(draft10, Draft10, true);
    config!(early);
    goaway!(plain);
    requests!(subscribe_id, 1, 0, TooManySubscribes, (alias_filter));
    subscribe_ok!(sid);
    done!(sid);
    peer_subscribe!(d08);
    publisher!(d07);
    aliases!(none);
    streams!(plain, Draft10, subscribe_id, (draft10), early);
    datagrams!(d09, Draft10);
}

#[cfg(feature = "draft11")]
pub mod draft11 {
    base!(draft11, Draft11, true);
    config!(early);
    goaway!(plain);
    requests!(request_id, 2, 1, TooManyRequests, (alias_varint));
    subscribe_ok!(r11);
    done!(rid);
    peer_subscribe!(d11);
    publisher!(d11);
    aliases!(none);
    streams!(typed, Draft11, request_id, (draft11), early);
    datagrams!(d09, Draft11);
}

#[cfg(feature = "draft12")]
pub mod draft12 {
    base!(draft12, Draft12, true);
    config!(early);
    goaway!(plain);
    requests!(request_id, 2, 1, TooManyRequests, (varint));
    subscribe_ok!(rich);
    done!(rid);
    peer_subscribe!(d12);
    publisher!(d12);
    aliases!(lookup);
    streams!(typed, Draft12, request_id, (draft12), early);
    datagrams!(d12, Draft12);
}

#[cfg(feature = "draft13")]
pub mod draft13 {
    base!(draft13, Draft13, true);
    config!(early);
    goaway!(plain);
    requests!(request_id, 2, 1, TooManyRequests, (filter));
    subscribe_ok!(rich);
    done!(rid);
    peer_subscribe!(d13);
    publisher!(d12);
    aliases!(lookup);
    streams!(typed, Draft13, request_id, (draft13), early);
    datagrams!(d12, Draft13);
}

#[cfg(feature = "draft14")]
pub mod draft14 {
    base!(draft14, Draft14, true);
    config!(selected);
    goaway!(plain);
    requests!(request_id, 2, 1, TooManyRequests, (filter));
    subscribe_ok!(rich);
    done!(publish);
    peer_subscribe!(d14);
    publisher!(d14);
    aliases!(lookup);
    streams!(flags, Draft14, request_id, d14, versioned);
    datagrams!(d14);
}

#[cfg(feature = "draft15")]
pub mod draft15 {
    base!(draft15, Draft15, true);
    config!(server);
    goaway!(plain);
    requests!(request_id, 2, 1, TooManyRequests, (params));
    subscribe_ok!(plain);
    done!(publish);
    peer_subscribe!(d15);
    publisher!(d15);
    aliases!(lookup);
    streams!(byte, Draft15, request_id, late, versioned);
    datagrams!(d15, Draft15);
}

#[cfg(feature = "draft16")]
pub mod draft16 {
    base!(draft16, Draft16, true);
    config!(server);
    goaway!(plain);
    requests!(request_id, 2, 1, TooManyRequests, (params));
    subscribe_ok!(ext);
    done!(publish);
    peer_subscribe!(d15);
    publisher!(d16);
    aliases!(lookup);
    streams!(byte, Draft16, request_id, late, versioned);
    datagrams!(d15, Draft16);
}

/// A SUBSCRIBE the peer opens a request stream with, from draft-17 on.
#[cfg(any(
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
    feature = "draft20",
    feature = "draft21",
    feature = "draft22",
    feature = "draft23"
))]
macro_rules! peer_request {
    (delta) => {
        pub fn peer_request(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                request_id: v(id),
                required_request_id_delta: v(0),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                parameters: Vec::new(),
            })
        }
    };
    (plain) => {
        pub fn peer_request(id: u64) -> ControlMessage {
            ControlMessage::Subscribe(msg::Subscribe {
                request_id: v(id),
                track_namespace: namespace(),
                track_name: b"published".to_vec(),
                parameters: Vec::new(),
            })
        }
    };
}

/// The client's requests and the peer's answers on request streams, from
/// draft-17 on. `$error` names REQUEST_ERROR's trailing field.
#[cfg(any(
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
    feature = "draft20",
    feature = "draft21",
    feature = "draft22",
    feature = "draft23"
))]
macro_rules! late_requests {
    ($m:ident, $V:ident, $error:ident) => {
        #[allow(unused_imports)]
        pub use moqtap_client::$m::connection::{
            RequestStream, REQUEST_CANCELLED, REQUEST_UNANSWERED,
        };

        pub async fn subscribe(
            conn: &Connection,
            name: Vec<u8>,
        ) -> Result<RequestStream, ConnectionError> {
            conn.subscribe(namespace(), name, Vec::new()).await
        }

        pub fn subscribe_ok(alias: u64) -> msg::SubscribeOk {
            msg::SubscribeOk {
                track_alias: v(alias),
                parameters: Vec::new(),
                track_properties: Vec::new(),
            }
        }

        pub fn publish_done() -> ControlMessage {
            ControlMessage::PublishDone(msg::PublishDone {
                status_code: v(0),
                stream_count: v(0),
                reason_phrase: Vec::new(),
            })
        }

        /// A datagram for `alias` whose Prior Group ID Gap reaches below
        /// group 0, which makes its track malformed.
        pub fn gap_datagram(alias: u64) -> Vec<u8> {
            let mut properties = Vec::new();
            v(ds::PRIOR_GROUP_ID_GAP).encode(&mut properties);
            v(2).encode(&mut properties);
            let header = ds::DatagramHeader {
                // The PROPERTIES bit.
                datagram_type: 0x01,
                track_alias: v(alias),
                group_id: v(1),
                object_id: v(0),
                publisher_priority: Some(128),
                properties,
                object_status: None,
            };
            let mut buf = Vec::new();
            AnyDatagramHeader::$V(header).encode(&mut buf).expect("encode the datagram");
            buf
        }

        late_requests!(@error $error);
    };
    (@error plain) => {
        pub fn request_error(code: u64, reason: Vec<u8>) -> msg::RequestError {
            msg::RequestError { error_code: v(code), retry_interval: v(0), reason_phrase: reason }
        }
    };
    (@error redirect) => {
        pub fn request_error(code: u64, reason: Vec<u8>) -> msg::RequestError {
            msg::RequestError {
                error_code: v(code),
                retry_interval: v(0),
                reason_phrase: reason,
                redirect: None,
            }
        }
    };
    (@error details) => {
        pub fn request_error(code: u64, reason: Vec<u8>) -> msg::RequestError {
            msg::RequestError {
                error_code: v(code),
                retry_interval: v(0),
                reason_phrase: reason,
                error_details: Vec::new(),
            }
        }
    };
}

macro_rules! late_draft {
    ($m:ident, $feat:literal, $V:ident, $goaway:ident, $request:ident, $error:ident) => {
        #[cfg(feature = $feat)]
        pub mod $m {
            base!($m, $V, false);
            config!(unified);
            goaway!($goaway);
            control_only!();
            peer_request!($request);
            late_requests!($m, $V, $error);
            streams!(byte, $V, request_id, late, versioned);
            datagrams!(d17, $V);
        }
    };
}

late_draft!(draft17, "draft17", Draft17, timeout, delta, plain);
late_draft!(draft18, "draft18", Draft18, request, plain, redirect);
late_draft!(draft19, "draft19", Draft19, timeout, plain, redirect);
late_draft!(draft20, "draft20", Draft20, timeout, plain, redirect);
late_draft!(draft21, "draft21", Draft21, timeout, plain, redirect);
late_draft!(draft22, "draft22", Draft22, timeout, plain, redirect);
late_draft!(draft23, "draft23", Draft23, timeout, plain, details);
