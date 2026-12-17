//! A request stream is written and read by its own caller: a write waiting on
//! the peer holds up no control read, control write, withdrawal or data wait,
//! and a read dropped mid-frame loses nothing.
//!
//! Drafts 17-23. Request credit there is the QUIC stream limit, which the
//! transport enforces before the client sees a request, so no gate sends a
//! request over it.

mod common;

macro_rules! gates {
    ($m:ident, $feat:literal) => {
        #[cfg(feature = $feat)]
        mod $m {
            use std::sync::Arc;

            use crate::common::drafts::$m as p;
            use crate::common::peer::{
                counted, long_name, within, Peer, Polled, RequestPeer, Setup, BRIEF, PATIENCE,
                WINDOW,
            };
            use moqtap_client::$m::connection::{Connection, ConnectionError, RequestStream};
            use moqtap_codec::$m::message::ControlMessage;

            const WINDOWED: Setup = Setup { window: Some(WINDOW), grant: None };

            const ALIAS: u64 = 7;

            type Waiting = tokio::task::JoinHandle<Result<RequestStream, ConnectionError>>;

            /// A SUBSCRIBE the peer has read, and the peer's end of its
            /// stream.
            async fn subscribed(conn: &Connection, peer: &Peer) -> (RequestStream, RequestPeer) {
                let (stream, theirs) = tokio::join!(
                    within("the SUBSCRIBE", p::subscribe(conn, b"track".to_vec())),
                    async {
                        let mut theirs = peer.accept_request().await;
                        let read = theirs.read().await;
                        assert!(
                            matches!(p::typed(&read), ControlMessage::Subscribe(_)),
                            "{read:?}"
                        );
                        theirs
                    }
                );
                (stream.expect("subscribe"), theirs)
            }

            /// [`subscribed`], answered with SUBSCRIBE_OK for [`ALIAS`].
            async fn answered(conn: &Connection, peer: &Peer) -> (RequestStream, RequestPeer) {
                let (mut stream, mut theirs) = subscribed(conn, peer).await;
                theirs.write(&p::any(ControlMessage::SubscribeOk(p::subscribe_ok(ALIAS)))).await;
                let ok = within("the SUBSCRIBE_OK", conn.recv_on_request_stream(&mut stream))
                    .await
                    .expect("read SUBSCRIBE_OK");
                assert!(matches!(ok, ControlMessage::SubscribeOk(_)), "{ok:?}");
                (stream, theirs)
            }

            /// A SUBSCRIBE too long to write while the peer is not reading,
            /// left waiting on a task of its own, and the peer's end of it.
            async fn a_waiting_request(
                conn: &Arc<Connection>,
                peer: &Peer,
            ) -> (Waiting, RequestPeer) {
                let task = tokio::spawn({
                    let conn = conn.clone();
                    async move { p::subscribe(&conn, long_name()).await }
                });
                let theirs = peer.accept_request().await;
                tokio::time::sleep(BRIEF).await;
                assert!(
                    !task.is_finished(),
                    "the request was written with the peer not reading: {:?}",
                    task.await.map(|done| done.map(|stream| stream.stream_id()))
                );
                (task, theirs)
            }

            /// The waiting request returns once the peer reads it, with no
            /// other call on the connection.
            async fn returns_once_read(waiting: Waiting, mut theirs: RequestPeer) {
                let read = theirs.read().await;
                assert!(matches!(p::typed(&read), ControlMessage::Subscribe(_)), "{read:?}");
                let _stream =
                    within("the waiting request", waiting).await.expect("task").expect("subscribe");
            }

            /// Queue a control frame too long to write while the peer is not
            /// reading control.
            async fn block_the_control_stream(conn: &Connection) {
                p::queue(conn, long_name()).expect("queue the blocking frame");
                assert!(
                    tokio::time::timeout(BRIEF, conn.flush_control()).await.is_err(),
                    "the blocking frame was written with the peer not reading"
                );
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn control_reads_and_writes_go_on_while_a_request_write_waits() {
                let (conn, mut peer) = p::shared(WINDOWED).await;
                let (waiting, theirs) = a_waiting_request(&conn, &peer).await;

                within("the control write", p::send(&conn, b"client".to_vec()))
                    .await
                    .expect("send");
                let written = peer.read().await;
                assert_eq!(p::sent(&written).map(|(_, name)| name), Some(b"client".to_vec()));

                peer.write(&p::any(p::peer_goaway(b""))).await;
                let msg = within("the control read", conn.recv_and_dispatch())
                    .await
                    .expect("recv_and_dispatch");
                assert!(matches!(msg, ControlMessage::GoAway(_)), "{msg:?}");

                assert!(
                    !waiting.is_finished(),
                    "the request write returned before the peer read it"
                );
                returns_once_read(waiting, theirs).await;
            }

            #[tokio::test]
            async fn a_request_is_written_while_the_control_stream_is_blocked() {
                let (conn, peer) = p::pair(WINDOWED).await;
                block_the_control_stream(&conn).await;
                let (_stream, _theirs) = subscribed(&conn, &peer).await;
            }

            /// A datagram that makes a track malformed is returned at once
            /// while another request waits on the peer and the control stream
            /// is blocked, and the subscription is withdrawn by a reset of its
            /// own stream.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_withdrawal_goes_on_while_a_request_write_waits() {
                let (conn, peer) = p::shared(WINDOWED).await;
                let (mut subscription, mut theirs) = answered(&conn, &peer).await;
                let (waiting, other) = a_waiting_request(&conn, &peer).await;
                block_the_control_stream(&conn).await;

                peer.conn.send_datagram(p::gap_datagram(ALIAS).into()).expect("send the datagram");
                let err = within("recv_datagram", conn.recv_datagram())
                    .await
                    .expect_err("the gap datagram was accepted");
                assert!(matches!(err, ConnectionError::MalformedTrackDatagram { .. }), "{err:?}");
                assert_eq!(conn.requests_to_cancel(&err), vec![subscription.request_id()]);
                conn.cancel_request_stream(&mut subscription, p::REQUEST_CANCELLED)
                    .expect("withdraw");
                assert_eq!(theirs.reset_code().await, p::REQUEST_CANCELLED);

                assert!(
                    !waiting.is_finished(),
                    "the request write returned before the peer read it"
                );
                returns_once_read(waiting, other).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_second_task_cancels_a_subscription_while_the_first_waits_on_data() {
                let (conn, peer) = p::shared(Setup::default()).await;
                let (subscription, mut theirs) = answered(&conn, &peer).await;

                let polled = Polled::default();
                let waiting = tokio::spawn({
                    let conn = conn.clone();
                    let polled = polled.clone();
                    async move { counted(conn.accept_data_stream(), &polled).await.map(|_| ()) }
                });
                polled.reach(1).await;
                within(
                    "the cancelling task",
                    tokio::spawn({
                        let conn = conn.clone();
                        async move {
                            let mut subscription = subscription;
                            conn.cancel_request_stream(&mut subscription, p::REQUEST_CANCELLED)
                        }
                    }),
                )
                .await
                .expect("task")
                .expect("cancel");

                assert_eq!(theirs.reset_code().await, p::REQUEST_CANCELLED);
                assert!(!waiting.is_finished(), "the data wait returned: {:?}", waiting.await);
                waiting.abort();
            }

            /// A publisher's loop takes two SUBSCRIBEs, answers one and has
            /// another task refuse the other, while a third writes objects.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_publisher_answers_and_refuses_subscribes_while_it_writes_objects() {
                let (conn, peer) = p::shared(Setup::default()).await;
                let writer = tokio::spawn({
                    let conn = conn.clone();
                    async move {
                        let mut stream = conn.open_subgroup_stream(&p::subgroup_header(9)).await?;
                        let mut id = 0;
                        loop {
                            stream.write_subgroup_object(&p::object(id)).await?;
                            id += 1;
                            tokio::task::yield_now().await;
                        }
                        #[allow(unreachable_code)]
                        Ok::<(), ConnectionError>(())
                    }
                });
                let mut accepted = peer.open_request(&p::encode(p::peer_request(1))).await;
                let mut refused = peer.open_request(&p::encode(p::peer_request(3))).await;

                let mut taken = Vec::new();
                while taken.len() < 2 {
                    tokio::select! {
                        got = conn.accept_request_stream() => {
                            taken.push(got.expect("accept_request_stream"));
                        }
                        msg = conn.recv_and_dispatch() => {
                            panic!("the peer sent no control message: {msg:?}");
                        }
                        _ = tokio::time::sleep(PATIENCE) => {
                            panic!("only {} of 2 requests arrived", taken.len());
                        }
                    }
                }
                taken.sort_by_key(|(msg, _)| match msg {
                    ControlMessage::Subscribe(s) => s.request_id.into_inner(),
                    other => panic!("expected a SUBSCRIBE, got {other:?}"),
                });
                let (_, mut first) = taken.remove(0);
                let (_, second) = taken.remove(0);

                within(
                    "the SUBSCRIBE_OK",
                    conn.respond_subscribe_ok(&mut first, p::subscribe_ok(5)),
                )
                .await
                .expect("respond_subscribe_ok");
                let refusal = conn
                    .refuse_request(second, p::request_error(0x10, Vec::new()))
                    .expect("refuse");
                within("the refusal's task", tokio::spawn(refusal))
                    .await
                    .expect("task")
                    .expect("write the refusal");

                let ok = accepted.read().await;
                assert!(matches!(p::typed(&ok), ControlMessage::SubscribeOk(_)), "{ok:?}");
                match p::typed(&refused.read().await) {
                    ControlMessage::RequestError(e) => assert_eq!(e.error_code.into_inner(), 0x10),
                    other => panic!("expected a REQUEST_ERROR, got {other:?}"),
                }
                assert!(refused.finished().await, "the refusal did not end its stream");
                assert!(!writer.is_finished(), "the object writer stopped: {:?}", writer.await);
                writer.abort();
            }

            /// The handle is borrowed mutably by its read, so a request stream
            /// has one reader at a time by type.
            #[tokio::test]
            async fn a_request_stream_read_dropped_mid_frame_loses_nothing() {
                let (conn, peer) = p::pair(Setup::default()).await;
                let (mut stream, mut theirs) = subscribed(&conn, &peer).await;
                let ok = ControlMessage::SubscribeOk(p::subscribe_ok(ALIAS));
                let frame = p::encode(ok.clone());
                let (head, tail) = frame.split_at(frame.len() / 2);

                theirs.write_bytes(head).await;
                assert!(
                    tokio::time::timeout(BRIEF, conn.recv_on_request_stream(&mut stream))
                        .await
                        .is_err(),
                    "half a frame was returned as a message"
                );
                theirs.write_bytes(tail).await;
                let msg = within("the rest of the frame", conn.recv_on_request_stream(&mut stream))
                    .await
                    .expect("recv_on_request_stream");
                assert_eq!(msg, ok);
            }
        }
    };
}

gates!(draft17, "draft17");
gates!(draft18, "draft18");
gates!(draft19, "draft19");
gates!(draft20, "draft20");
gates!(draft21, "draft21");
gates!(draft22, "draft22");
gates!(draft23, "draft23");
