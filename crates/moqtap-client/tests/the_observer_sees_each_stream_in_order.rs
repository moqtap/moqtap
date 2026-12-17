//! The observer sees control frames in wire order: a sent frame just before
//! its first byte goes out, once, and a received frame once it is whole.

mod common;

/// Gates that need the peer to send more than one answer on the control
/// stream, which only drafts 07-16 allow.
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
    (answers) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn received_frames_are_reported_in_the_order_the_peer_wrote_them() {
            let (conn, mut peer, recorder) = observed(Setup::default()).await;
            let mut ids = Vec::new();
            for n in 0..8 {
                ids.push(
                    within("a send", p::send(&conn, format!("track-{n}").into_bytes()))
                        .await
                        .expect("send"),
                );
                peer.read().await;
            }
            let written: Vec<_> = ids.iter().rev().copied().collect();
            for id in &written {
                peer.write(&p::any(p::answer(*id))).await;
            }
            for _ in 0..8 {
                tokio::time::timeout(PATIENCE, conn.recv_and_dispatch())
                    .await
                    .expect("an answer was missing")
                    .expect("recv_and_dispatch");
            }
            let answered: Vec<_> = recorder
                .received()
                .iter()
                .filter_map(|m| p::subscribe_ok_id(p::typed(m)))
                .map(|id| id.into_inner())
                .collect();
            assert_eq!(answered, written);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn two_frames_queued_together_are_each_reported_before_their_answers() {
            let (conn, mut peer, recorder) = observed(Setup::default()).await;
            let ids = [
                p::queue(&conn, b"one".to_vec()).expect("queue"),
                p::queue(&conn, b"two".to_vec()).expect("queue"),
            ];
            let reads = spawn_reads(&conn, 2);
            let flushing = tokio::spawn({
                let conn = conn.clone();
                async move { conn.flush_control().await }
            });
            answered_at_the_first_byte(&mut peer, &ids).await;
            tokio::time::timeout(PATIENCE, reads)
                .await
                .expect("an answer was missing")
                .expect("reads");
            within("the flush", flushing).await.expect("task").expect("flush_control");
            for (id, name) in ids.iter().zip([&b"one"[..], b"two"]) {
                assert!(recorder.reported_before_its_answer(name, *id), "{:?}", recorder.all());
            }
        }
    };
}

macro_rules! gates {
    ($m:ident, $feat:literal $(, $extra:ident)*) => {
        #[cfg(feature = $feat)]
        mod $m {
            use std::sync::{Arc, Mutex};

            use crate::common::drafts::$m as p;
            use crate::common::peer::{within, long_name, Peer, Setup, BRIEF, PATIENCE, WINDOW};
            use moqtap_client::$m::connection::Connection;
            use moqtap_client::$m::event::{ClientEvent, Direction};
            use moqtap_client::$m::observer::ConnectionObserver;
            use moqtap_codec::dispatch::AnyControlMessage;

            #[derive(Clone, Default)]
            struct Recorder {
                events: Arc<Mutex<Vec<ClientEvent>>>,
            }

            impl ConnectionObserver for Recorder {
                fn on_event(&self, event: &ClientEvent) {
                    self.events.lock().unwrap().push(event.clone());
                }
            }

            /// An observer that holds the report of the client's named frame
            /// until released, and counts the other sent reports it is given.
            #[derive(Default)]
            struct Held {
                gate: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
                others: Mutex<usize>,
            }

            impl ConnectionObserver for Held {
                fn on_event(&self, event: &ClientEvent) {
                    let ClientEvent::ControlMessage { direction: Direction::Send, message, .. } =
                        event
                    else {
                        return;
                    };
                    if p::sent(message).is_none() {
                        // The handshake, replayed to a late observer on the
                        // caller's thread: holding it would hold the caller.
                        *self.others.lock().unwrap() += 1;
                        return;
                    }
                    if let Some((entered, release)) = self.gate.lock().unwrap().take() {
                        let _ = entered.send(());
                        let _ = release.recv();
                    }
                }
            }

            /// While the report of a sent frame is held, none of its bytes
            /// reach the peer.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn no_byte_of_a_frame_reaches_the_peer_before_it_is_reported() {
                let (conn, mut peer) = p::shared(Setup::default()).await;
                let (entered, reported) = std::sync::mpsc::channel();
                let (release, held) = std::sync::mpsc::channel();
                let observer = Arc::new(Held::default());
                *observer.gate.lock().unwrap() = Some((entered, held));
                conn.set_observer(observer.clone());
                assert!(*observer.others.lock().unwrap() > 0, "the handshake was not replayed");
                // The report is held on a thread outside the test runtime, so
                // no runtime worker is blocked while the peer reads.
                let sending = std::thread::spawn({
                    let conn = conn.clone();
                    move || {
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .expect("runtime")
                            .block_on(p::send(&conn, b"track".to_vec()))
                    }
                });
                within(
                    "the sent report",
                    tokio::task::spawn_blocking(move || reported.recv_timeout(PATIENCE)),
                )
                .await
                .expect("task")
                .expect("the frame was never reported");
                assert!(
                    tokio::time::timeout(BRIEF, peer.read_exact(1)).await.is_err(),
                    "a byte reached the peer before its frame was reported"
                );
                drop(release);
                peer.read().await;
                within("the send", tokio::task::spawn_blocking(move || sending.join()))
                    .await
                    .expect("task")
                    .expect("thread")
                    .expect("send");
            }

            impl Recorder {
                /// The control messages reported, in order, each marked sent.
                fn all(&self) -> Vec<(bool, AnyControlMessage)> {
                    self.events
                        .lock()
                        .unwrap()
                        .iter()
                        .filter_map(|e| match e {
                            ClientEvent::ControlMessage { direction, message, .. } => {
                                Some((matches!(direction, Direction::Send), message.clone()))
                            }
                            _ => None,
                        })
                        .collect()
                }

                fn received(&self) -> Vec<AnyControlMessage> {
                    self.all().into_iter().filter(|(sent, _)| !sent).map(|(_, m)| m).collect()
                }

                /// The names of the client's control frames reported sent.
                fn sent_names(&self) -> Vec<Vec<u8>> {
                    self.all()
                        .into_iter()
                        .filter(|(sent, _)| *sent)
                        .filter_map(|(_, m)| p::sent(&m).map(|(_, name)| name))
                        .collect()
                }

                fn position(&self, f: impl Fn(&(bool, AnyControlMessage)) -> bool) -> usize {
                    let seen = self.all();
                    seen.iter().position(f).unwrap_or_else(|| panic!("not reported; saw {seen:?}"))
                }

                /// Whether the frame named `name` was reported before the
                /// answer to request `id`.
                fn reported_before_its_answer(&self, name: &[u8], id: u64) -> bool {
                    let sent = self.position(|(sent, m)| {
                        *sent && p::sent(m).is_some_and(|(_, n)| n == name)
                    });
                    let answer = self.position(|(sent, m)| !*sent && p::is_answer(m, id));
                    sent < answer
                }
            }

            async fn observed(setup: Setup) -> (Arc<Connection>, Peer, Recorder) {
                let (conn, peer) = p::shared(setup).await;
                let recorder = Recorder::default();
                conn.set_observer(Arc::new(recorder.clone()));
                (conn, peer, recorder)
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn sent_frames_are_reported_in_the_order_they_cross_the_wire() {
                let (conn, mut peer, recorder) = observed(Setup::default()).await;
                let tasks: Vec<_> = (0..8)
                    .map(|n| {
                        let conn = conn.clone();
                        tokio::spawn(
                            async move { p::send(&conn, format!("track-{n}").into_bytes()).await },
                        )
                    })
                    .collect();
                for task in tasks {
                    within("a sending task", task).await.expect("task").expect("send");
                }
                let mut read = Vec::new();
                for _ in 0..8 {
                    let msg = peer.read().await;
                    let (_, name) = p::sent(&msg)
                        .unwrap_or_else(|| panic!("expected the client's frame, got {msg:?}"));
                    read.push(name);
                }
                assert_eq!(recorder.sent_names(), read);
            }

            /// The peer answers each frame the moment it reads the frame's
            /// first byte; each report still comes before its answer.
            async fn answered_at_the_first_byte(peer: &mut Peer, ids: &[u64]) {
                for id in ids {
                    let head = peer.read_exact(1).await;
                    peer.write(&p::any(p::answer(*id))).await;
                    peer.finish(head).await;
                }
            }

            fn spawn_reads(conn: &Arc<Connection>, count: usize) -> tokio::task::JoinHandle<()> {
                let conn = conn.clone();
                tokio::spawn(async move {
                    for _ in 0..count {
                        conn.recv_and_dispatch().await.expect("recv_and_dispatch");
                    }
                })
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn a_sent_frame_is_reported_before_an_answer_to_its_first_byte() {
                let (conn, mut peer, recorder) = observed(Setup::default()).await;
                let reads = spawn_reads(&conn, 1);
                let sending = tokio::spawn({
                    let conn = conn.clone();
                    async move { p::send(&conn, b"track".to_vec()).await }
                });
                // The session's first request.
                answered_at_the_first_byte(&mut peer, &[0]).await;
                tokio::time::timeout(PATIENCE, reads).await.expect("no answer").expect("reads");
                within("the send", sending).await.expect("task").expect("send");
                assert!(recorder.reported_before_its_answer(b"track", 0), "{:?}", recorder.all());
            }

            #[tokio::test]
            async fn a_frame_retried_while_the_peer_is_not_reading_is_reported_once() {
                let setup = Setup { window: Some(WINDOW), grant: None };
                let (conn, _peer, recorder) = observed(setup).await;
                p::queue(&conn, long_name()).expect("queue");
                for _ in 0..3 {
                    assert!(tokio::time::timeout(BRIEF, conn.flush_control()).await.is_err());
                }
                assert_eq!(recorder.sent_names(), vec![long_name()]);

                p::queue(&conn, b"behind".to_vec()).expect("queue");
                conn.close(0, b"done");
                assert!(
within("the flush after the close", conn.flush_control()).await.is_err(),
"a flush succeeded after the close"
);
                assert_eq!(
                    recorder.sent_names(),
                    vec![long_name()],
                    "a frame behind the close was reported"
                );
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn an_observer_attached_mid_frame_is_given_that_frame_and_the_handshake() {
                let (conn, mut peer) = p::shared(Setup::default()).await;
                let goaway = p::goaway(b"");
                let frame = p::encode(goaway.clone());
                let (head, last) = frame.split_at(frame.len() - 1);
                peer.write_bytes(head).await;
                let reads = spawn_reads(&conn, 1);
                tokio::time::sleep(BRIEF).await;

                let recorder = Recorder::default();
                conn.set_observer(Arc::new(recorder.clone()));
                peer.write_bytes(last).await;
                tokio::time::timeout(PATIENCE, reads).await.expect("no GOAWAY").expect("reads");

                let events = recorder.events.lock().unwrap().clone();
                assert!(
                    events.iter().any(|e| matches!(e, ClientEvent::SetupComplete { .. })),
                    "the buffered handshake was not replayed: {events:?}"
                );
                assert!(
                    recorder.received().iter().any(|m| p::typed(m) == &goaway),
                    "{:?}",
                    recorder.all()
                );
            }

            $(extra!($extra);)*
        }
    };
}

gates!(draft07, "draft07", answers);
gates!(draft08, "draft08", answers);
gates!(draft09, "draft09", answers);
gates!(draft10, "draft10", answers);
gates!(draft11, "draft11", answers);
gates!(draft12, "draft12", answers);
gates!(draft13, "draft13", answers);
gates!(draft14, "draft14", answers);
gates!(draft15, "draft15", answers);
gates!(draft16, "draft16", answers);
// From draft-17 the peer's only control message is one GOAWAY, so no gate can
// have it send a second answer.
gates!(draft17, "draft17");
gates!(draft18, "draft18");
gates!(draft19, "draft19");
gates!(draft20, "draft20");
gates!(draft21, "draft21");
gates!(draft22, "draft22");
gates!(draft23, "draft23");
