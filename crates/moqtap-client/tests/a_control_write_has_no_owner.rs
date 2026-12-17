//! A control message, once queued, is written by whichever call on the
//! connection is pending next, and every call waiting on a write is released
//! when the stream can no longer be written.

mod common;

use std::future::Future;
use std::task::{Context, Poll, Waker};

/// Poll `fut` once with a waker that wakes nothing, as a future held by a task
/// that never polls it again.
fn poll_detached<F: Future>(fut: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    fut.poll(&mut Context::from_waker(Waker::noop()))
}

/// Poll `fut` once with this task's waker.
async fn poll_once<F: Future>(mut fut: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
}

/// Gates that hold only where requests travel on the control stream.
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
macro_rules! extra {
    (order, $m:ident) => {
        use crate::common::peer::within;

        /// Sixty-four tasks subscribe at once, and the peer reads their
        /// Request IDs in the order they were allocated.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn requests_from_many_tasks_reach_the_peer_in_allocation_order() {
            let (conn, mut peer) = p::shared(Setup::default()).await;
            let tasks: Vec<_> = (0..64u64)
                .map(|n| {
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        let id = p::send(&conn, format!("track-{n}").into_bytes()).await;
                        (id.expect("SUBSCRIBE"), n)
                    })
                })
                .collect();
            let mut allocated = std::collections::HashMap::new();
            for task in tasks {
                let (id, n) = within("a subscribing task", task).await.expect("task");
                allocated.insert(id, n);
            }
            for expected in (0..64u64).map(|n| n * p::ID_STEP) {
                let (id, name) = sent(&peer.read().await);
                assert_eq!(id, expected, "Request IDs reached the peer out of order");
                assert_eq!(name, format!("track-{}", allocated[&id]).into_bytes());
            }
        }
    };
    (withdraw, $m:ident) => {
        use moqtap_client::$m::connection::ConnectionError;

        const ALIAS: u64 = 7;

        /// A datagram that makes its track malformed is returned at once, with
        /// the peer not reading control, and the UNSUBSCRIBE it queued is
        /// written by the next `recv_datagram`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_withdrawal_does_not_wait_for_the_peer_to_read() {
            let (conn, mut peer) = p::shared(WINDOWED).await;
            let id = within("the SUBSCRIBE", p::subscribe(&conn, b"track".to_vec()))
                .await
                .expect("SUBSCRIBE");
            peer.read().await;
            peer.write(&p::any(p::subscribe_ok(id, ALIAS))).await;
            tokio::time::timeout(PATIENCE, conn.recv_and_dispatch())
                .await
                .expect("no SUBSCRIBE_OK")
                .expect("recv_and_dispatch");

            block_the_stream(&conn);
            assert!(tokio::time::timeout(BRIEF, conn.flush_control()).await.is_err());

            peer.conn.send_datagram(p::gap_datagram(ALIAS).into()).expect("send the datagram");
            let err = tokio::time::timeout(PATIENCE, conn.recv_datagram())
                .await
                .expect("recv_datagram waited for the withdrawal to be written")
                .expect_err("the gap datagram was accepted");
            assert!(
                matches!(
                    err,
                    ConnectionError::Codec(moqtap_codec::error::CodecError::MalformedTrack { .. })
                ),
                "expected a Malformed Track, got {err:?}"
            );

            let next = tokio::spawn({
                let conn = conn.clone();
                async move {
                    let _ = conn.recv_datagram().await;
                }
            });
            let blocking = tokio::time::timeout(PATIENCE, peer.read()).await;
            let withdrawal = tokio::time::timeout(PATIENCE, peer.read()).await;
            next.abort();
            assert_eq!(
                sent(&blocking.expect("the blocking SUBSCRIBE was never written")).1,
                long_name()
            );
            let withdrawal = withdrawal.expect("the UNSUBSCRIBE was never written");
            assert_eq!(p::unsubscribe_id(p::typed(&withdrawal)), Some(id), "{withdrawal:?}");
        }
    };
}

macro_rules! gates {
    ($m:ident, $feat:literal $(, $extra:ident)*) => {
        #[cfg(feature = $feat)]
        mod $m {
            use std::future::Future;
            use std::panic::{catch_unwind, AssertUnwindSafe};
            use std::pin::pin;
            use std::sync::Arc;

            use super::{poll_detached, poll_once};
            use crate::common::drafts::$m as p;
            use crate::common::peer::{counted, long_name, Peer, Polled, Setup, BRIEF, PATIENCE, WINDOW,
            };
            use moqtap_client::$m::connection::Connection;
            use moqtap_codec::dispatch::AnyControlMessage;

            const WINDOWED: Setup = Setup { window: Some(WINDOW), grant: None };

            /// The Request ID and name of the control frame the peer read.
            fn sent(msg: &AnyControlMessage) -> (u64, Vec<u8>) {
                p::sent(msg).unwrap_or_else(|| panic!("expected the client's frame, got {msg:?}"))
            }

            /// Drop a control frame that cannot be written, then leave
            /// `pending` as the only future on the connection and check the
            /// peer reads the whole frame.
            async fn a_dropped_frame_is_written_by(
                peer: &mut Peer,
                pending: tokio::task::JoinHandle<()>,
            ) {
                let read = tokio::time::timeout(PATIENCE, peer.read()).await;
                pending.abort();
                let (_, name) = sent(&read.expect("the dropped frame was never written"));
                assert_eq!(name, long_name());
            }

            async fn drop_a_blocked_send(conn: &Connection) {
                let dropped = tokio::time::timeout(BRIEF, p::send(conn, long_name())).await;
                assert!(dropped.is_err(), "the frame was written with the peer not reading");
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_pending_control_read_writes_a_dropped_frame() {
                let (conn, mut peer) = p::shared(WINDOWED).await;
                drop_a_blocked_send(&conn).await;
                let reader = tokio::spawn({
                    let conn = conn.clone();
                    async move {
                        let _ = conn.recv_and_dispatch().await;
                    }
                });
                a_dropped_frame_is_written_by(&mut peer, reader).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_pending_data_accept_writes_a_dropped_frame() {
                let (conn, mut peer) = p::shared(WINDOWED).await;
                drop_a_blocked_send(&conn).await;
                let accept = tokio::spawn({
                    let conn = conn.clone();
                    async move {
                        let _ = conn.accept_data_stream().await;
                    }
                });
                a_dropped_frame_is_written_by(&mut peer, accept).await;
            }

            /// Queue a frame too long to write while the peer is not reading.
            fn block_the_stream(conn: &Connection) {
                p::queue(conn, long_name()).expect("queue the blocking frame");
            }

            /// Await `waiter` while the peer reads `frames` frames.
            async fn complete_while_the_peer_reads<F: Future>(
                peer: &mut Peer,
                waiter: F,
                frames: usize,
            ) {
                let reading = async {
                    for _ in 0..frames {
                        peer.read().await;
                    }
                };
                tokio::time::timeout(PATIENCE, async { tokio::join!(waiter, reading) })
                    .await
                    .expect("a pending write was stranded");
            }

            /// A flusher polled first and then held unpolled does not stop the
            /// next.
            #[tokio::test]
            async fn a_flusher_polled_first_and_then_held_does_not_stop_another() {
                let (conn, mut peer) = p::shared(WINDOWED).await;
                block_the_stream(&conn);
                let mut held = pin!(conn.flush_control());
                assert!(poll_detached(held.as_mut()).is_pending());
                let other = p::send(&conn, b"other".to_vec());
                complete_while_the_peer_reads(&mut peer, other, 2).await;
            }

            /// A flusher polled last and then held unpolled does not stop one
            /// polled before it.
            #[tokio::test]
            async fn a_flusher_polled_last_and_then_held_does_not_stop_another() {
                let (conn, mut peer) = p::shared(WINDOWED).await;
                block_the_stream(&conn);
                let mut other = pin!(p::send(&conn, b"other".to_vec()));
                assert!(poll_once(other.as_mut()).await.is_pending());
                let mut held = pin!(conn.flush_control());
                assert!(poll_detached(held.as_mut()).is_pending());
                complete_while_the_peer_reads(&mut peer, other, 2).await;
            }

            /// The same, with the last flusher dropped rather than held.
            #[tokio::test]
            async fn a_flusher_polled_last_and_then_dropped_does_not_stop_another() {
                let (conn, mut peer) = p::shared(WINDOWED).await;
                block_the_stream(&conn);
                let mut other = pin!(p::send(&conn, b"other".to_vec()));
                assert!(poll_once(other.as_mut()).await.is_pending());
                {
                    let mut dropped = pin!(conn.flush_control());
                    assert!(poll_detached(dropped.as_mut()).is_pending());
                }
                complete_while_the_peer_reads(&mut peer, other, 2).await;
            }

            /// Three waits on queued frames, each spawned so it is pending on
            /// its own.
            async fn three_pending_flushes(
                conn: &Arc<Connection>,
            ) -> Vec<tokio::task::JoinHandle<bool>> {
                block_the_stream(conn);
                let polled = Polled::default();
                let waits = (0..3)
                    .map(|_| {
                        let conn = conn.clone();
                        let polled = polled.clone();
                        tokio::spawn(
                            async move { counted(conn.flush_control(), &polled).await.is_err() },
                        )
                    })
                    .collect();
                polled.reach(3).await;
                waits
            }

            async fn every_wait_fails(waits: Vec<tokio::task::JoinHandle<bool>>) {
                for wait in waits {
                    let failed = tokio::time::timeout(PATIENCE, wait)
                        .await
                        .expect("a pending flush was not released")
                        .expect("flush task");
                    assert!(failed, "a pending flush reported success");
                }
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn stop_sending_releases_every_pending_flush() {
                let (conn, mut peer) = p::shared(WINDOWED).await;
                let waits = three_pending_flushes(&conn).await;
                peer.recv.stop(quinn::VarInt::from_u32(0x10)).expect("stop the control stream");
                every_wait_fails(waits).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_close_releases_every_pending_flush() {
                let (conn, _peer) = p::shared(WINDOWED).await;
                let waits = three_pending_flushes(&conn).await;
                conn.close(0, b"done");
                every_wait_fails(waits).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_panic_releases_every_pending_flush() {
                let (conn, _peer) = p::shared(WINDOWED).await;
                let waits = three_pending_flushes(&conn).await;
                let caught = catch_unwind(AssertUnwindSafe(|| {
                    conn.with_endpoint_mut(|_| panic!("on purpose"))
                }));
                assert!(caught.is_err());
                every_wait_fails(waits).await;
            }

            /// A queued frame is not written until something flushes, and a
            /// later `flush_control` writes it.
            #[tokio::test]
            async fn a_queued_frame_is_written_by_a_later_flush() {
                let (conn, mut peer) = p::shared(WINDOWED).await;
                let id = p::queue(&conn, b"queued".to_vec()).expect("queue");
                assert!(
                    tokio::time::timeout(BRIEF, peer.read_exact(1)).await.is_err(),
                    "a queued frame was written before anything flushed"
                );
                let (flushed, read) = tokio::time::timeout(PATIENCE, async {
                    tokio::join!(conn.flush_control(), peer.read())
                })
                .await
                .expect("the queued frame was never written");
                flushed.expect("flush_control");
                assert_eq!(sent(&read), (id, b"queued".to_vec()));
            }

            $(extra!($extra, $m);)*
        }
    };
}

// The crate withdraws from a malformed track from draft-12 on, so the
// withdrawal gate starts there.
gates!(draft07, "draft07", order);
gates!(draft08, "draft08", order);
gates!(draft09, "draft09", order);
gates!(draft10, "draft10", order);
gates!(draft11, "draft11", order);
gates!(draft12, "draft12", order, withdraw);
gates!(draft13, "draft13", order, withdraw);
gates!(draft14, "draft14", order, withdraw);
gates!(draft15, "draft15", order, withdraw);
gates!(draft16, "draft16", order, withdraw);
// From draft-17 each request has a stream of its own, so there is no
// allocation order on the control stream to keep, and a withdrawal is a write
// on the request's stream rather than a queued control frame.
gates!(draft17, "draft17");
gates!(draft18, "draft18");
gates!(draft19, "draft19");
gates!(draft20, "draft20");
gates!(draft21, "draft21");
gates!(draft22, "draft22");
gates!(draft23, "draft23");
