//! A connection is shared by reference across tasks and threads. A closure or
//! observer that calls back into it panics rather than deadlocking, and a
//! panic inside the connection ends the session with INTERNAL_ERROR.

mod common;

/// The futures only drafts 07-16 have: requests on the control stream.
macro_rules! request_futures {
    (requests, $conn:expr) => {
        send(&$conn.grant_requests(crate::common::peer::v(1)));
        send(&p::subscribe($conn, Vec::new()));
        send(&$conn.unsubscribe(crate::common::peer::v(0)));
        send(&p::accept_subscribe($conn, crate::common::peer::v(1), 1));
        send(&p::announce($conn));
    };
    (control, $conn:expr) => {};
}

macro_rules! gates {
    ($m:ident, $feat:literal, $kind:ident) => {
        #[cfg(feature = $feat)]
        mod $m {
            use std::future::Future;
            use std::panic::{catch_unwind, AssertUnwindSafe};
            use std::pin::pin;
            use std::sync::{Arc, OnceLock, Weak};
            use std::task::{Context, Waker};

            use crate::common::drafts::$m as p;
            use crate::common::peer::{within, Peer, Setup, PATIENCE};
            use moqtap_client::$m::connection::{Connection, ConnectionError, IncomingDataStream};
            use moqtap_client::$m::event::{ClientEvent, Direction};
            use moqtap_client::$m::observer::ConnectionObserver;

            fn send_sync<T: Send + Sync>() {}

            fn send<T: Send>(_: &T) {}

            #[test]
            fn the_connection_is_send_and_sync() {
                send_sync::<Connection>();
            }

            /// Compiled, never run: each public future must be `Send`.
            #[allow(dead_code)]
            fn every_public_future_is_send(conn: &Connection, stream: IncomingDataStream) {
                let header = p::subgroup_header(5);
                send(&Connection::connect("", p::config(Setup::default())));
                send(&conn.recv_and_dispatch());
                send(&conn.recv_control());
                send(&conn.flush_control());
                send(&p::send(conn, Vec::new()));
                send(&conn.open_subgroup_stream(&header));
                send(&conn.accept_data_stream());
                send(&conn.accept_subgroup_stream());
                send(&conn.accept_fetch_stream());
                send(&conn.recv_datagram());
                send(&conn.adopt_subgroup_stream(stream));
                request_futures!($kind, conn);
            }

            struct Quiet;

            impl ConnectionObserver for Quiet {
                fn on_event(&self, _: &ClientEvent) {}
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn synchronous_calls_and_drops_run_on_a_thread_with_no_runtime() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let stream =
                    within("open a stream", conn.open_subgroup_stream(&p::subgroup_header(5)))
                        .await
                        .expect("open a stream");
                std::thread::spawn(move || {
                    assert!(tokio::runtime::Handle::try_current().is_err());
                    p::queue(&conn, b"track".to_vec()).expect("queue");
                    conn.send_datagram(&p::datagram_header(6), b"datagram").expect("send_datagram");
                    conn.with_endpoint(|ep| ep.active_subscription_count());
                    conn.with_endpoint_mut(|_| ());
                    conn.set_observer(Arc::new(Quiet));
                    conn.clear_observer();
                    drop(stream);
                    conn.close(0, b"done");
                    drop(conn);
                })
                .join()
                .expect("a synchronous call needed a runtime");
                assert_eq!(peer.close_code().await, 0);
            }

            /// Every fallible control call on a poisoned connection returns
            /// `Poisoned`, reading the endpoint does not panic, and the peer
            /// sees INTERNAL_ERROR.
            async fn poisoned(conn: &Connection, peer: &Peer) {
                for err in [
                    within("a send", p::send(conn, b"after".to_vec())).await.expect_err("send"),
                    within("a read", conn.recv_and_dispatch())
                        .await
                        .expect_err("recv_and_dispatch"),
                    within("a flush", conn.flush_control()).await.expect_err("flush_control"),
                    p::queue(conn, b"queued".to_vec()).expect_err("queue"),
                ] {
                    assert!(
                        matches!(err, ConnectionError::Poisoned),
                        "expected Poisoned, got {err:?}"
                    );
                }
                assert!(
                    within("an accept", conn.accept_data_stream()).await.is_err(),
                    "an accept succeeded after the poison"
                );
                conn.with_endpoint(|ep| ep.active_subscription_count());
                assert_eq!(peer.close_code().await, p::INTERNAL_ERROR);

                let (other, _peer) = p::pair(Setup::default()).await;
                p::send(&other, b"elsewhere".to_vec())
                    .await
                    .expect("a second connection was poisoned");
            }

            #[tokio::test]
            async fn a_closure_that_reads_the_endpoint_again_panics_and_poisons_it() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let caught = catch_unwind(AssertUnwindSafe(|| {
                    conn.with_endpoint(|_| conn.with_endpoint(|_| ()))
                }));
                assert!(caught.is_err(), "a nested endpoint read returned");
                poisoned(&conn, &peer).await;
            }

            #[tokio::test]
            async fn a_closure_that_closes_the_connection_panics_and_poisons_it() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let caught =
                    catch_unwind(AssertUnwindSafe(|| conn.with_endpoint(|_| conn.close(0, b""))));
                assert!(caught.is_err(), "a close from inside a closure returned");
                poisoned(&conn, &peer).await;
            }

            #[tokio::test]
            async fn a_closure_panic_ends_the_session_with_internal_error() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let caught = catch_unwind(AssertUnwindSafe(|| {
                    conn.with_endpoint_mut(|_| panic!("on purpose"))
                }));
                assert!(caught.is_err());
                poisoned(&conn, &peer).await;
            }

            /// An observer that runs `act` on the connection when a control
            /// frame is sent.
            struct OnSent<F> {
                conn: Arc<OnceLock<Weak<Connection>>>,
                act: F,
            }

            impl<F: Fn(&Connection) + Send + Sync> ConnectionObserver for OnSent<F> {
                fn on_event(&self, event: &ClientEvent) {
                    if let ClientEvent::ControlMessage { direction: Direction::Send, .. } = event {
                        if let Some(conn) = self.conn.get().and_then(Weak::upgrade) {
                            (self.act)(&conn);
                        }
                    }
                }
            }

            async fn observed_by(
                act: impl Fn(&Connection) + Send + Sync + 'static,
            ) -> (Arc<Connection>, Peer) {
                let (conn, peer) = p::shared(Setup::default()).await;
                let slot = Arc::new(OnceLock::new());
                conn.set_observer(Arc::new(OnSent { conn: slot.clone(), act }));
                slot.set(Arc::downgrade(&conn)).expect("set once");
                (conn, peer)
            }

            /// Send a control frame on another task and report whether that
            /// task panicked.
            async fn send_panics(conn: &Arc<Connection>) -> bool {
                let conn = conn.clone();
                let task = tokio::spawn(async move { p::send(&conn, b"track".to_vec()).await });
                tokio::time::timeout(PATIENCE, task).await.expect("the send hung").is_err()
            }

            #[tokio::test]
            async fn an_observer_that_flushes_from_a_sent_report_panics() {
                let (conn, peer) = observed_by(|conn| {
                    let mut flush = pin!(conn.flush_control());
                    let _ = flush.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                })
                .await;
                assert!(send_panics(&conn).await, "a flush inside a sent report returned");
                poisoned(&conn, &peer).await;
            }

            #[tokio::test]
            async fn an_observer_panic_in_a_sent_report_ends_the_session() {
                let (conn, peer) = observed_by(|_| panic!("on purpose")).await;
                assert!(send_panics(&conn).await);
                poisoned(&conn, &peer).await;
            }

            #[tokio::test]
            async fn an_observer_may_detach_itself() {
                let (conn, _peer) = observed_by(|conn| conn.clear_observer()).await;
                assert!(!send_panics(&conn).await, "an observer detaching itself panicked");
                within("a send after the detach", p::send(&conn, b"again".to_vec()))
                    .await
                    .expect("the connection still works");
            }
        }
    };
}

gates!(draft07, "draft07", requests);
gates!(draft08, "draft08", requests);
gates!(draft09, "draft09", requests);
gates!(draft10, "draft10", requests);
gates!(draft11, "draft11", requests);
gates!(draft12, "draft12", requests);
gates!(draft13, "draft13", requests);
gates!(draft14, "draft14", requests);
gates!(draft15, "draft15", requests);
gates!(draft16, "draft16", requests);
gates!(draft17, "draft17", control);
gates!(draft18, "draft18", control);
gates!(draft19, "draft19", control);
gates!(draft20, "draft20", control);
gates!(draft21, "draft21", control);
gates!(draft22, "draft22", control);
gates!(draft23, "draft23", control);
