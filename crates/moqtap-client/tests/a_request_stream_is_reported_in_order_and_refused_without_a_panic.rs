//! On a request stream the observer sees each frame in the order it crossed
//! the wire, a refused frame is reported, and a panic in the connection lets
//! every write and read on one be dropped without another panic.
//!
//! Drafts 17-23. The peer may send one GOAWAY on the control stream and
//! nothing else there, so the frames it writes in order are written on a
//! request stream. Two frames are never queued together on a request stream:
//! each write is awaited by its own caller.

mod common;

macro_rules! gates {
    ($m:ident, $feat:literal, $V:ident) => {
        #[cfg(feature = $feat)]
        mod $m {
            use std::panic::{catch_unwind, AssertUnwindSafe};
            use std::sync::{Arc, Mutex};

            use crate::common::drafts::$m as p;
            use crate::common::peer::{
                long_name, within, Peer, RequestPeer, Setup, BRIEF, WINDOW,
            };
            use moqtap_client::dispatch::{AnyConnection, AnyInboundRequest, Refusal};
            use moqtap_client::$m::connection::{Connection, ConnectionError, RequestStream};
            use moqtap_client::$m::event::{ClientEvent, Direction};
            use moqtap_client::$m::observer::ConnectionObserver;
            use moqtap_codec::dispatch::AnyControlMessage;
            use moqtap_codec::$m::message::ControlMessage;

            const WINDOWED: Setup = Setup { window: Some(WINDOW), grant: None };

            const ALIAS: u64 = 7;

            #[derive(Clone, Default)]
            struct Recorder {
                events: Arc<Mutex<Vec<ClientEvent>>>,
            }

            impl ConnectionObserver for Recorder {
                fn on_event(&self, event: &ClientEvent) {
                    self.events.lock().unwrap().push(event.clone());
                }
            }

            impl Recorder {
                /// The frames reported on stream `id`, in order, each marked
                /// sent.
                fn on(&self, id: u64) -> Vec<(bool, AnyControlMessage)> {
                    self.events
                        .lock()
                        .unwrap()
                        .iter()
                        .filter_map(|e| match e {
                            ClientEvent::ControlMessage {
                                direction,
                                message,
                                stream_id: Some(on),
                                ..
                            } if *on == id => {
                                Some((matches!(direction, Direction::Send), message.clone()))
                            }
                            _ => None,
                        })
                        .collect()
                }

                fn refused_on(&self, id: u64) -> bool {
                    self.events.lock().unwrap().iter().any(|e| {
                        matches!(
                            e,
                            ClientEvent::ControlMessageRefused { stream_id: Some(on), .. }
                                if *on == id
                        )
                    })
                }
            }

            async fn observed() -> (Connection, Peer, Recorder) {
                let (conn, peer) = p::pair(Setup::default()).await;
                let recorder = Recorder::default();
                conn.set_observer(Arc::new(recorder.clone()));
                (conn, peer, recorder)
            }

            /// A SUBSCRIBE the peer has read, and the peer's end of its
            /// stream.
            async fn subscribed(conn: &Connection, peer: &Peer) -> (RequestStream, RequestPeer) {
                let (stream, theirs) = tokio::join!(
                    within("the SUBSCRIBE", p::subscribe(conn, b"track".to_vec())),
                    async {
                        let mut theirs = peer.accept_request().await;
                        let read = theirs.read().await;
                        assert!(matches!(p::typed(&read), ControlMessage::Subscribe(_)), "{read:?}");
                        theirs
                    }
                );
                (stream.expect("subscribe"), theirs)
            }

            /// A SUBSCRIBE the peer opens a request stream with, taken in.
            async fn their_request(conn: &Connection, peer: &Peer) -> (RequestStream, RequestPeer) {
                let theirs = peer.open_request(&p::encode(p::peer_request(1))).await;
                let (_, stream) = within("accept_request_stream", conn.accept_request_stream())
                    .await
                    .expect("accept_request_stream");
                (stream, theirs)
            }

            /// A reason phrase no REQUEST_ERROR carrying it fits in
            /// [`WINDOW`].
            fn long_reason() -> Vec<u8> {
                vec![b'r'; 1000]
            }

            fn ok() -> ControlMessage {
                ControlMessage::SubscribeOk(p::subscribe_ok(ALIAS))
            }

            /// Panic in a closure on the endpoint, which ends the session.
            fn poison(conn: &Connection) {
                let caught = catch_unwind(AssertUnwindSafe(|| {
                    conn.with_endpoint_mut(|_| panic!("on purpose"))
                }));
                assert!(caught.is_err());
            }

            #[tokio::test]
            async fn frames_on_a_request_stream_are_reported_in_the_order_the_peer_wrote_them() {
                let (conn, peer, recorder) = observed().await;
                let (mut stream, mut theirs) = subscribed(&conn, &peer).await;
                let written = [ok(), p::publish_done()];
                for msg in &written {
                    theirs.write(&p::any(msg.clone())).await;
                }
                for _ in &written {
                    within("an answer", conn.recv_on_request_stream(&mut stream))
                        .await
                        .expect("recv_on_request_stream");
                }
                let received: Vec<_> = recorder
                    .on(stream.stream_id())
                    .into_iter()
                    .filter(|(sent, _)| !sent)
                    .map(|(_, msg)| p::typed(&msg).clone())
                    .collect();
                assert_eq!(received, written.to_vec());
            }

            /// The peer answers once the request's first bytes arrive; the
            /// request is still reported before the answer.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_request_is_reported_before_the_answer_to_its_first_bytes() {
                let (conn, peer, recorder) = observed().await;
                let (stream, _theirs) = tokio::join!(
                    within("the SUBSCRIBE", p::subscribe(&conn, b"track".to_vec())),
                    async {
                        let mut theirs = peer.accept_request().await;
                        theirs.write(&p::any(ok())).await;
                        theirs.read().await;
                        theirs
                    }
                );
                let mut stream = stream.expect("subscribe");
                within("the answer", conn.recv_on_request_stream(&mut stream))
                    .await
                    .expect("recv_on_request_stream");
                let seen = recorder.on(stream.stream_id());
                assert_eq!(seen.len(), 2, "{seen:?}");
                assert!(
                    seen[0].0 && matches!(p::typed(&seen[0].1), ControlMessage::Subscribe(_)),
                    "{seen:?}"
                );
                assert!(!seen[1].0 && p::typed(&seen[1].1) == &ok(), "{seen:?}");
            }

            /// A SUBSCRIBE where the answer to the client's belongs.
            #[tokio::test]
            async fn a_frame_refused_on_a_request_stream_is_reported() {
                let (conn, peer, recorder) = observed().await;
                let (mut stream, mut theirs) = subscribed(&conn, &peer).await;
                theirs.write(&p::any(p::peer_request(1))).await;
                let refused = within("the answer", conn.recv_on_request_stream(&mut stream)).await;
                assert!(refused.is_err(), "a SUBSCRIBE was accepted as an answer");
                assert!(recorder.refused_on(stream.stream_id()), "the refusal was not reported");
            }

            #[tokio::test]
            async fn a_stream_that_opens_with_an_answer_is_refused_and_reported() {
                let (conn, peer, recorder) = observed().await;
                let _theirs = peer.open_request(&p::encode(ok())).await;
                let mut pending = within("accept_request_pair", conn.accept_request_pair())
                    .await
                    .expect("accept_request_pair");
                let id = pending.stream_id().expect("not yet read");
                let refused = within("read_request", conn.read_request(&mut pending)).await;
                assert!(
                    matches!(refused, Err(ConnectionError::NonRequestOnRequestStream(_))),
                    "{:?}",
                    refused.map(|(msg, _)| msg)
                );
                assert!(recorder.refused_on(id), "the refusal was not reported");
            }

            #[tokio::test]
            async fn a_refusal_dropped_mid_write_resets_its_stream() {
                let (conn, peer) = p::pair(WINDOWED).await;
                let (stream, mut theirs) = their_request(&conn, &peer).await;
                let refusal =
                    conn.refuse_request(stream, p::request_error(0x10, long_reason())).expect("refuse");
                assert!(
                    tokio::time::timeout(BRIEF, refusal).await.is_err(),
                    "the refusal was written with the peer not reading"
                );
                assert_eq!(theirs.reset_code().await, p::REQUEST_UNANSWERED);
            }

            #[tokio::test]
            async fn a_refusal_through_the_facade_is_written_by_its_own_task() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let (stream, mut theirs) = their_request(&conn, &peer).await;
                let conn = AnyConnection::$V(conn);
                let write = conn
                    .refuse(AnyInboundRequest::$V(stream), Refusal::DoesNotExist)
                    .expect("refuse");
                within("the refusal's task", tokio::spawn(write))
                    .await
                    .expect("task")
                    .expect("write the refusal");
                match p::typed(&theirs.read().await) {
                    ControlMessage::RequestError(e) => assert_eq!(e.error_code.into_inner(), 0x10),
                    other => panic!("expected a REQUEST_ERROR, got {other:?}"),
                }
                assert!(theirs.finished().await, "the refusal did not end its stream");
            }

            #[tokio::test]
            async fn a_refusal_after_a_panic_returns_the_poison() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let (stream, _theirs) = their_request(&conn, &peer).await;
                poison(&conn);
                let conn = AnyConnection::$V(conn);
                let refused = conn
                    .refuse(AnyInboundRequest::$V(stream), Refusal::DoesNotExist)
                    .expect_err("a refusal was recorded after the panic");
                assert!(
                    refused.message().contains("a panic inside the connection"),
                    "{}",
                    refused.message()
                );
                assert_eq!(peer.close_code().await, p::INTERNAL_ERROR);
            }

            #[tokio::test]
            async fn a_request_write_dropped_after_a_panic_panics_nobody() {
                let (conn, peer) = p::pair(WINDOWED).await;
                {
                    let mut pending = std::pin::pin!(p::subscribe(&conn, long_name()));
                    assert!(
                        tokio::time::timeout(BRIEF, pending.as_mut()).await.is_err(),
                        "the request was written with the peer not reading"
                    );
                    let _theirs = peer.accept_request().await;
                    poison(&conn);
                }
                assert_eq!(peer.close_code().await, p::INTERNAL_ERROR);
            }

            #[tokio::test]
            async fn half_read_streams_dropped_after_a_panic_panic_nobody() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let (mut stream, mut theirs) = subscribed(&conn, &peer).await;
                theirs.write_bytes(&p::encode(ok())[..2]).await;
                assert!(
                    tokio::time::timeout(BRIEF, conn.recv_on_request_stream(&mut stream))
                        .await
                        .is_err(),
                    "half a frame was returned as a message"
                );
                let _their_request = peer.open_request(&p::encode(p::peer_request(1))[..2]).await;
                let mut pending = within("accept_request_pair", conn.accept_request_pair())
                    .await
                    .expect("accept_request_pair");
                assert!(
                    tokio::time::timeout(BRIEF, conn.read_request(&mut pending)).await.is_err(),
                    "half a request was read as a whole one"
                );
                poison(&conn);
                drop(stream);
                drop(pending);
                assert_eq!(peer.close_code().await, p::INTERNAL_ERROR);
            }
        }
    };
}

gates!(draft17, "draft17", Draft17);
gates!(draft18, "draft18", Draft18);
gates!(draft19, "draft19", Draft19);
gates!(draft20, "draft20", Draft20);
gates!(draft21, "draft21", Draft21);
gates!(draft22, "draft22", Draft22);
gates!(draft23, "draft23", Draft23);
