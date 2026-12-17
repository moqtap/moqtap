//! The control stream has one reader at a time, and a read dropped mid-frame
//! loses none of the bytes it had taken.

mod common;

macro_rules! gates {
    ($m:ident, $feat:literal) => {
        #[cfg(feature = $feat)]
        mod $m {
            use crate::common::drafts::$m as p;
            use crate::common::peer::{counted, Polled, Setup, BRIEF, PATIENCE};
            use moqtap_client::$m::connection::ConnectionError;

            fn goaway() -> moqtap_codec::$m::message::ControlMessage {
                p::goaway(&b"https://relay.example/moq".repeat(8))
            }

            #[tokio::test]
            async fn a_read_dropped_mid_frame_loses_nothing() {
                let (conn, mut peer) = p::pair(Setup::default()).await;
                let frame = p::encode(goaway());
                let (head, tail) = frame.split_at(frame.len() / 2);

                peer.write_bytes(head).await;
                assert!(
                    tokio::time::timeout(BRIEF, conn.recv_and_dispatch()).await.is_err(),
                    "half a frame was returned as a message"
                );
                peer.write_bytes(tail).await;
                let msg = tokio::time::timeout(PATIENCE, conn.recv_and_dispatch())
                    .await
                    .expect("the rest of the frame never arrived")
                    .expect("recv_and_dispatch");
                assert_eq!(msg, goaway());
            }

            #[tokio::test]
            async fn of_two_overlapping_reads_one_is_refused() {
                let (conn, mut peer) = p::pair(Setup::default()).await;
                let polled = Polled::default();
                let (first, second, ()) = tokio::time::timeout(PATIENCE, async {
                    tokio::join!(
                        counted(conn.recv_and_dispatch(), &polled),
                        counted(conn.recv_and_dispatch(), &polled),
                        async {
                            polled.reach(2).await;
                            peer.write(&p::any(goaway())).await;
                        }
                    )
                })
                .await
                .expect("neither read returned");

                let (message, refused) = match (first, second) {
                    (Ok(m), Err(e)) | (Err(e), Ok(m)) => (m, e),
                    other => panic!("expected one message and one refusal, got {other:?}"),
                };
                assert_eq!(message, goaway());
                assert!(
                    matches!(refused, ConnectionError::ControlReadInProgress),
                    "expected ControlReadInProgress, got {refused:?}"
                );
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
gates!(draft17, "draft17");
gates!(draft18, "draft18");
gates!(draft19, "draft19");
gates!(draft20, "draft20");
gates!(draft21, "draft21");
gates!(draft22, "draft22");
gates!(draft23, "draft23");
