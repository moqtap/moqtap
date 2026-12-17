//! One shared connection serves the control stream and the data plane at
//! once: a loop that waits on both returns whatever arrives, and a second task
//! can send while the first waits.
//!
//! Drafts 07-16 only. From draft-17 each request and its answers have a
//! stream of their own; the concurrency tests beside each of those drafts'
//! connections read them alongside the control stream.

mod common;

macro_rules! gates {
    ($m:ident, $feat:literal) => {
        #[cfg(feature = $feat)]
        mod $m {
            use std::sync::Arc;

            use crate::common::drafts::$m as p;
            use crate::common::peer::{counted, v, within, Peer, Polled, Setup, PATIENCE};
            use moqtap_client::$m::connection::{Connection, ConnectionError};
            use moqtap_codec::dispatch::AnyControlMessage;
            use moqtap_codec::varint::VarInt;

            /// The type name the draft gives `m`.
            fn name(m: &AnyControlMessage) -> &'static str {
                m.message_type_name()
            }

            /// A subscriber that never granted credit waits on data and
            /// control in one `select!`, and every control message the peer
            /// sends is returned.
            #[tokio::test]
            async fn a_subscriber_loop_returns_every_control_message_while_it_waits_on_data() {
                let (conn, mut peer) = p::pair(Setup::default()).await;
                within("the first SUBSCRIBE", p::subscribe(&conn, b"first".to_vec()))
                    .await
                    .expect("first SUBSCRIBE");
                let second =
                    within("the second SUBSCRIBE", p::subscribe_as(&conn, b"second".to_vec(), 4))
                        .await
                        .expect("SUBSCRIBE");
                peer.read().await;
                peer.read().await;

                let sent = [
                    p::any(p::subscribe_ok(second, 4)),
                    p::any(p::done(second, 0)),
                    p::any(p::goaway(b"")),
                ];
                for msg in &sent {
                    peer.write(msg).await;
                }

                let mut got = Vec::new();
                while got.len() < 3 {
                    tokio::select! {
                        msg = conn.recv_and_dispatch() => {
                            got.push(p::any(msg.expect("recv_and_dispatch")));
                        }
                        stream = conn.accept_data_stream() => {
                            panic!("the peer opened no stream: {stream:?}");
                        }
                        _ = tokio::time::sleep(PATIENCE) => {
                            panic!("only {} of 3 messages arrived", got.len());
                        }
                    }
                }
                let got: Vec<_> = got.iter().map(name).collect();
                let sent: Vec<_> = sent.iter().map(name).collect();
                assert_eq!(got, sent);
            }

            /// A publisher grants credit, announces a namespace, and answers
            /// the SUBSCRIBE its loop reads while another task writes objects.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_publisher_answers_a_subscribe_while_it_writes_objects() {
                let (conn, mut peer) = p::shared(Setup::default()).await;

                within("grant_requests", conn.grant_requests(v(10))).await.expect("grant_requests");
                let granted = peer.read().await;
                assert_eq!(p::max_id(p::typed(&granted)), Some(10), "{granted:?}");
                let announced = within("the announce", p::announce(&conn)).await.expect("announce");
                let read = peer.read().await;
                assert_eq!(p::announced(p::typed(&read)), Some(announced), "{read:?}");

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

                peer.write(&p::any(p::announce_ok(announced))).await;
                peer.write(&p::any(p::peer_subscribe(p::PEER_ID))).await;

                let request = loop {
                    let msg = tokio::time::timeout(PATIENCE, conn.recv_and_dispatch())
                        .await
                        .expect("the SUBSCRIBE never arrived")
                        .expect("recv_and_dispatch");
                    if let Some(id) = p::subscribe_id(&msg) {
                        break id;
                    }
                    assert!(p::is_announce_ok(&msg), "unexpected {msg:?}");
                };
                within("the SUBSCRIBE_OK", p::accept_subscribe(&conn, request, 5))
                    .await
                    .expect("subscribe_ok");
                let answer = tokio::time::timeout(PATIENCE, peer.read()).await.expect("no answer");
                assert_eq!(p::subscribe_ok_id(p::typed(&answer)), Some(request), "{answer:?}");
                assert!(!writer.is_finished(), "the object writer stopped: {:?}", writer.await);
                writer.abort();
            }

            /// A SUBSCRIBE over a ceiling of zero closes the session while the
            /// client waits on data.
            #[tokio::test]
            async fn a_subscribe_without_credit_closes_the_session_while_the_client_waits_on_data()
            {
                let (conn, mut peer) = p::pair(Setup::default()).await;
                peer.write(&p::any(p::peer_subscribe(p::PEER_ID))).await;

                let outcome = tokio::time::timeout(PATIENCE, async {
                    tokio::select! {
                        msg = conn.recv_and_dispatch() => msg,
                        stream = conn.accept_data_stream() => {
                            panic!("the peer opened no stream: {stream:?}")
                        }
                    }
                })
                .await
                .expect("the read never returned");
                assert!(outcome.is_err(), "the SUBSCRIBE was accepted: {outcome:?}");
                assert_eq!(peer.close_code().await, p::TOO_MANY);
            }

            /// A second task unsubscribes while the first waits on data.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_second_task_unsubscribes_while_the_first_waits_on_data() {
                let (conn, mut peer) = p::shared(Setup::default()).await;
                let id = within("the SUBSCRIBE", p::subscribe_as(&conn, b"track".to_vec(), 3))
                    .await
                    .expect("SUBSCRIBE");
                peer.read().await;
                peer.write(&p::any(p::subscribe_ok(id, 3))).await;
                tokio::time::timeout(PATIENCE, conn.recv_and_dispatch())
                    .await
                    .expect("no SUBSCRIBE_OK")
                    .expect("recv_and_dispatch");

                let polled = Polled::default();
                let waiting = tokio::spawn({
                    let conn = conn.clone();
                    let polled = polled.clone();
                    async move { counted(conn.accept_data_stream(), &polled).await.map(|_| ()) }
                });
                polled.reach(1).await;
                within(
                    "the unsubscribe task",
                    tokio::spawn({
                        let conn = conn.clone();
                        async move { conn.unsubscribe(id).await }
                    }),
                )
                .await
                .expect("unsubscribe task")
                .expect("unsubscribe");

                let read =
                    tokio::time::timeout(PATIENCE, peer.read()).await.expect("no UNSUBSCRIBE");
                assert_eq!(p::unsubscribe_id(p::typed(&read)), Some(id), "{read:?}");
                assert!(!waiting.is_finished(), "the data wait returned: {:?}", waiting.await);
                waiting.abort();
            }

            const TRACKS: u64 = 4;

            /// Subscribe to [`TRACKS`] tracks, then have the peer answer each,
            /// send it one object, and end it. Even tracks carry their object
            /// on a stream and odd ones in a datagram, since a track keeps one
            /// forwarding preference.
            async fn traffic() -> (Arc<Connection>, Peer, Vec<VarInt>) {
                let (conn, mut peer) = p::shared(Setup::default()).await;
                let mut ids = Vec::new();
                for track in 0..TRACKS {
                    let name = format!("track-{track}").into_bytes();
                    ids.push(
                        within("a SUBSCRIBE", p::subscribe_as(&conn, name, 10 + track))
                            .await
                            .expect("SUBSCRIBE"),
                    );
                    peer.read().await;
                }
                for (track, id) in ids.iter().enumerate() {
                    let alias = 10 + track as u64;
                    peer.write(&p::any(p::subscribe_ok(*id, alias))).await;
                    if track % 2 == 0 {
                        let mut send = p::framed_send(
                            within("open_uni", peer.conn.open_uni()).await.expect("open_uni"),
                        );
                        send.write_subgroup_header(&p::subgroup_header(alias))
                            .await
                            .expect("write the header");
                        within("the object", send.write_subgroup_object(&p::object(0)))
                            .await
                            .expect("write the object");
                        within("finish", send.finish()).await.expect("finish");
                        peer.write(&p::any(p::done(*id, 1))).await;
                    } else {
                        peer.conn
                            .send_datagram(p::datagram(alias).into())
                            .expect("send the datagram");
                        peer.write(&p::any(p::done(*id, 0))).await;
                    }
                }
                (conn, peer, ids)
            }

            async fn take_control(conn: &Connection) {
                for _ in 0..TRACKS * 2 {
                    tokio::time::timeout(PATIENCE, conn.recv_and_dispatch())
                        .await
                        .expect("a control message was missing")
                        .expect("recv_and_dispatch");
                }
            }

            async fn take_streams(conn: &Connection) {
                for _ in 0..TRACKS / 2 {
                    let (_, mut stream) =
                        tokio::time::timeout(PATIENCE, conn.accept_subgroup_stream())
                            .await
                            .expect("a stream was missing")
                            .expect("accept_subgroup_stream");
                    within("read the object", stream.read_subgroup_object())
                        .await
                        .expect("read the object");
                }
            }

            async fn take_datagrams(conn: &Connection) {
                for _ in 0..TRACKS / 2 {
                    tokio::time::timeout(PATIENCE, conn.recv_datagram())
                        .await
                        .expect("a datagram was missing")
                        .expect("recv_datagram");
                }
            }

            fn snapshot(conn: &Connection, ids: &[VarInt]) -> String {
                conn.with_endpoint(|ep| {
                    format!(
                        "subscriptions={} aliases={} state={:?}",
                        ep.active_subscription_count(),
                        p::aliases(ep, ids),
                        ep.session_state()
                    )
                })
            }

            /// Control and data taken in by three tasks leave the endpoint
            /// where taking them one after another does.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn data_and_control_together_end_where_a_sequential_run_does() {
                let (conn, _peer, ids) = traffic().await;
                take_control(&conn).await;
                take_streams(&conn).await;
                take_datagrams(&conn).await;
                let sequential = snapshot(&conn, &ids);

                let (conn, _peer, ids) = traffic().await;
                let tasks = [
                    tokio::spawn({
                        let conn = conn.clone();
                        async move { take_control(&conn).await }
                    }),
                    tokio::spawn({
                        let conn = conn.clone();
                        async move { take_streams(&conn).await }
                    }),
                    tokio::spawn({
                        let conn = conn.clone();
                        async move { take_datagrams(&conn).await }
                    }),
                ];
                for task in tasks {
                    within("a taking task", task).await.expect("a task panicked");
                }
                assert_eq!(snapshot(&conn, &ids), sequential);
            }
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
