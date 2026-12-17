//! An accept dropped before it returns puts the stream it was reading back,
//! ahead of streams that arrived after it, and each accept hands out only the
//! streams of its own kind.

mod common;

use common::peer::{within, BRIEF, PATIENCE};

async fn open(peer: &quinn::Connection, bytes: &[u8]) -> quinn::SendStream {
    let mut send = within("open_uni", peer.open_uni()).await.expect("open_uni");
    within("write the stream", send.write_all(bytes)).await.expect("write the stream");
    send
}

/// The peer opens a stream with only its type byte, the accept is dropped
/// while it reads the header, and a second whole stream opens. Returns both
/// streams once the first one's header is complete.
async fn withhold_then_complete(
    peer: &quinn::Connection,
    first: &[u8],
    second: &[u8],
    dropped: impl std::future::Future,
) -> [quinn::SendStream; 2] {
    let mut withheld = open(peer, &first[..1]).await;
    assert!(
        tokio::time::timeout(BRIEF, dropped).await.is_err(),
        "an accept returned a stream whose header had not arrived"
    );
    let mut later = open(peer, second).await;
    // Acknowledged whole, so the client holds it before the first completes.
    later.finish().expect("finish the second stream");
    let acked = tokio::time::timeout(PATIENCE, later.stopped()).await;
    assert_eq!(acked.expect("the second stream was never acknowledged"), Ok(None));
    within("complete the header", withheld.write_all(&first[1..]))
        .await
        .expect("complete the header");
    [withheld, later]
}

/// Request streams, from draft-17 on.
#[cfg(any(
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
    feature = "draft20",
    feature = "draft21",
    feature = "draft22",
    feature = "draft23"
))]
macro_rules! extra {
    (requests) => {
        /// The peer opens a request stream and withholds all but the first
        /// byte; the dropped accept leaves the stream for the next one, and
        /// the client neither resets nor stops it.
        #[tokio::test]
        async fn a_dropped_request_accept_returns_the_same_stream_unreset() {
            let (conn, peer) = p::pair(Setup::default()).await;
            let request = p::peer_request(1);
            let frame = p::encode(request.clone());
            let (mut send, mut recv) =
                within("open_bi", peer.conn.open_bi()).await.expect("open_bi");
            within("the first byte", send.write_all(&frame[..1]))
                .await
                .expect("write the first byte");
            assert!(
                tokio::time::timeout(BRIEF, conn.accept_request_stream()).await.is_err(),
                "a request was read from its first byte"
            );
            within("the rest of the request", send.write_all(&frame[1..]))
                .await
                .expect("write the rest");
            let (msg, stream) = tokio::time::timeout(PATIENCE, conn.accept_request_stream())
                .await
                .expect("the request stream was lost")
                .expect("accept_request_stream");
            assert_eq!(msg, request);
            assert_eq!(stream.stream_id(), u64::from(send.id()));
            assert!(
                tokio::time::timeout(BRIEF, send.stopped()).await.is_err(),
                "the client stopped the request stream"
            );
            let mut byte = [0u8; 1];
            assert!(
                tokio::time::timeout(BRIEF, recv.read(&mut byte)).await.is_err(),
                "the client reset or wrote to the request stream"
            );
        }
    };
}

macro_rules! gates {
    ($m:ident, $feat:literal $(, $extra:ident)*) => {
        #[cfg(feature = $feat)]
        mod $m {
            use std::sync::Arc;

            use super::{open, withhold_then_complete};
            use crate::common::drafts::$m as p;
            use crate::common::peer::{within, counted, Polled, Setup, BRIEF, PATIENCE};
            use moqtap_client::$m::connection::{Connection, IncomingHeader};

            #[tokio::test]
            async fn a_dropped_subgroup_accept_returns_its_stream_first() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let _streams = withhold_then_complete(
                    &peer.conn,
                    &p::subgroup_bytes(1),
                    &p::subgroup_bytes(2),
                    conn.accept_subgroup_stream(),
                )
                .await;
                for expected in [1, 2] {
                    let (header, _) = tokio::time::timeout(PATIENCE, conn.accept_subgroup_stream())
                        .await
                        .expect("a stream was lost")
                        .expect("accept_subgroup_stream");
                    assert_eq!(header.track_alias(), expected);
                }
            }

            #[tokio::test]
            async fn a_dropped_subgroup_accept_gives_its_stream_to_the_next_data_accept() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let _streams = withhold_then_complete(
                    &peer.conn,
                    &p::subgroup_bytes(1),
                    &p::subgroup_bytes(2),
                    conn.accept_subgroup_stream(),
                )
                .await;
                let mut stream = tokio::time::timeout(PATIENCE, conn.accept_data_stream())
                    .await
                    .expect("a stream was lost")
                    .expect("accept_data_stream");
                match within("read_header", stream.read_header()).await.expect("read_header") {
                    IncomingHeader::Subgroup(header) => assert_eq!(header.track_alias(), 1),
                    other => panic!("expected a subgroup header, got {other:?}"),
                }
            }

            #[tokio::test]
            async fn a_dropped_fetch_accept_returns_its_stream_first() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let _streams = withhold_then_complete(
                    &peer.conn,
                    &p::fetch_bytes(1),
                    &p::fetch_bytes(3),
                    conn.accept_fetch_stream(),
                )
                .await;
                for expected in [1, 3] {
                    let (header, _) = tokio::time::timeout(PATIENCE, conn.accept_fetch_stream())
                        .await
                        .expect("a stream was lost")
                        .expect("accept_fetch_stream");
                    assert_eq!(header.request_id(), expected);
                }
            }

            #[tokio::test]
            async fn a_subgroup_passed_over_by_a_fetch_accept_goes_to_a_subgroup_accept() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let _stream = open(&peer.conn, &p::subgroup_bytes(1)).await;
                assert!(
                    tokio::time::timeout(BRIEF, conn.accept_fetch_stream()).await.is_err(),
                    "a fetch accept returned a subgroup stream"
                );
                let (header, _) = tokio::time::timeout(PATIENCE, conn.accept_subgroup_stream())
                    .await
                    .expect("the subgroup stream was lost")
                    .expect("accept_subgroup_stream");
                assert_eq!(header.track_alias(), 1);
            }

            #[tokio::test]
            async fn a_stream_set_aside_for_fetch_is_not_handed_out_again_as_data() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let _stream = open(&peer.conn, &p::fetch_bytes(1)).await;
                let stream = tokio::time::timeout(PATIENCE, conn.accept_data_stream())
                    .await
                    .expect("no stream")
                    .expect("accept_data_stream");
                conn.set_aside_fetch_stream(stream).expect("set_aside_fetch_stream");
                assert!(
                    tokio::time::timeout(BRIEF, conn.accept_data_stream()).await.is_err(),
                    "a stream set aside for fetch was handed out again"
                );
                let (header, _) = tokio::time::timeout(PATIENCE, conn.accept_fetch_stream())
                    .await
                    .expect("the set-aside stream was lost")
                    .expect("accept_fetch_stream");
                assert_eq!(header.request_id(), 1);
            }

            /// Whichever of two waiting accepts the transport hands a subgroup
            /// stream to, the subgroup accept returns it.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_subgroup_reaches_the_subgroup_accept_whichever_task_took_it() {
                for _ in 0..4 {
                    let (conn, peer) = p::shared(Setup::default()).await;
                    let polled = Polled::default();
                    let counter = polled.clone();
                    let fetching = spawn_accept(&conn, |c| async move {
                        let accept = counted(c.accept_fetch_stream(), &counter);
                        accept.await.map(|_| ()).map_err(|e| e.to_string())
                    });
                    let counter = polled.clone();
                    let subgrouping = spawn_accept(&conn, |c| async move {
                        let accept = counted(c.accept_subgroup_stream(), &counter);
                        accept.await.map(|(h, _)| h.track_alias()).map_err(|e| e.to_string())
                    });
                    polled.reach(2).await;
                    let _stream = open(&peer.conn, &p::subgroup_bytes(1)).await;
                    let got = tokio::time::timeout(PATIENCE, subgrouping)
                        .await
                        .expect("the subgroup accept never returned")
                        .expect("task");
                    assert_eq!(got, Ok(1));
                    assert!(
                        !fetching.is_finished(),
                        "the fetch accept returned: {:?}",
                        fetching.await
                    );
                    fetching.abort();
                }
            }

            fn spawn_accept<T, F>(
                conn: &Arc<Connection>,
                f: impl FnOnce(Arc<Connection>) -> F,
            ) -> tokio::task::JoinHandle<T>
            where
                F: std::future::Future<Output = T> + Send + 'static,
                T: Send + 'static,
            {
                tokio::spawn(f(conn.clone()))
            }

            $(extra!($extra);)*
        }
    };
}

gates!(draft07, "draft07");
gates!(draft08, "draft08");
gates!(draft09, "draft09");
gates!(draft10, "draft10");
gates!(draft11, "draft11");
gates!(draft12, "draft12");
gates!(draft13, "draft13");
gates!(draft14, "draft14");
gates!(draft15, "draft15");
gates!(draft16, "draft16");
gates!(draft17, "draft17", requests);
gates!(draft18, "draft18", requests);
gates!(draft19, "draft19", requests);
gates!(draft20, "draft20", requests);
gates!(draft21, "draft21", requests);
gates!(draft22, "draft22", requests);
gates!(draft23, "draft23", requests);
