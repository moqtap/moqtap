//! The plane's rules, against a toy endpoint on a loopback quinn session.

use super::*;

use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::time::Duration;

use crate::transport::RecvStream;

const PATIENCE: Duration = Duration::from_secs(5);
/// The peer's receive window for the control stream, so a frame larger than
/// this blocks until the peer reads.
const WINDOW: u32 = 256;
/// How long a peer waits to show that nothing reached it.
const QUIET: Duration = Duration::from_millis(300);
/// A frame with this padding cannot be encoded.
const UNENCODABLE: u32 = u32::MAX;
/// A received frame with this ID or above fails the toy's check.
const FAILS_THE_CHECK: u64 = 2000;
/// The session code the toy closes with over a failed check.
const CHECK_CLOSE: u32 = 0x22;

#[derive(Clone, Debug, PartialEq)]
struct Msg {
    id: u64,
    pad: u32,
}

#[derive(Default)]
struct Toy {
    next: u64,
    seen: Vec<u64>,
    /// Where the check records each frame it judged, beside the observer's
    /// events.
    log: Option<Arc<Mutex<Vec<Ev>>>>,
}

#[derive(Debug)]
struct Refused(u64);

#[derive(Debug)]
enum ToyError {
    Plane(PlaneError),
    Refused(u64),
    Transport,
    Ended,
    Unencodable,
    Checked(u64),
}

impl From<PlaneError> for ToyError {
    fn from(e: PlaneError) -> Self {
        ToyError::Plane(e)
    }
}

impl From<Refused> for ToyError {
    fn from(e: Refused) -> Self {
        ToyError::Refused(e.0)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Sent(u64),
    Received(u64),
    Dispatched(u64),
    Closed(u32),
    Refused(usize),
    Checked(u64),
}

struct ToyReader {
    recv: RecvStream,
    buf: Vec<u8>,
}

type Obs = dyn Fn(Ev) + Send + Sync;

fn frame(id: u64, pad: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&pad.to_be_bytes());
    out.resize(out.len() + pad as usize, 0);
    out
}

impl ControlEndpoint for Toy {
    type Message = Msg;
    type EndpointError = Refused;
    type Error = ToyError;
    type Event = Ev;
    type Observer = Obs;
    type Reader = ToyReader;
    type Limits = ();

    fn encode(_limits: &(), msg: &Msg, out: &mut Vec<u8>) -> Result<(), ToyError> {
        if msg.pad == UNENCODABLE {
            return Err(ToyError::Unencodable);
        }
        out.extend_from_slice(&frame(msg.id, msg.pad));
        Ok(())
    }

    fn deliver(observer: &Obs, event: Ev) {
        observer(event)
    }

    fn sent_event(msg: Msg, _raw: Vec<u8>) -> Ev {
        Ev::Sent(msg.id)
    }

    fn received_event(msg: &Msg, _raw: Vec<u8>) -> Ev {
        Ev::Received(msg.id)
    }

    fn closed_event(code: u32, _reason: &[u8]) -> Ev {
        Ev::Closed(code)
    }

    fn dispatched_event(msg: &Msg) -> Option<Ev> {
        Some(Ev::Dispatched(msg.id))
    }

    async fn read_frame(reader: &mut ToyReader, _limits: &()) -> Result<(Msg, Vec<u8>), ToyError> {
        loop {
            if reader.buf.len() >= 12 {
                let id = u64::from_be_bytes(reader.buf[..8].try_into().unwrap());
                let pad = u32::from_be_bytes(reader.buf[8..12].try_into().unwrap());
                let total = 12 + pad as usize;
                if reader.buf.len() >= total {
                    let raw: Vec<u8> = reader.buf.drain(..total).collect();
                    return Ok((Msg { id, pad }, raw));
                }
            }
            let mut chunk = [0u8; 4096];
            match reader.recv.read(&mut chunk).await {
                Ok(Some(n)) => reader.buf.extend_from_slice(&chunk[..n]),
                Ok(None) => return Err(ToyError::Ended),
                Err(_) => return Err(ToyError::Transport),
            }
        }
    }

    fn check_received(&mut self, msg: &Msg) -> Result<(), ToyError> {
        if let Some(log) = &self.log {
            log.lock().unwrap().push(Ev::Checked(msg.id));
        }
        if msg.id >= FAILS_THE_CHECK {
            return Err(ToyError::Checked(msg.id));
        }
        Ok(())
    }

    fn take_refused(_reader: &mut ToyReader) -> Option<Vec<u8>> {
        None
    }

    fn read_close(err: &ToyError) -> Option<(u32, String)> {
        matches!(err, ToyError::Checked(_)).then(|| (CHECK_CLOSE, "checked".into()))
    }

    fn dispatch_close(err: &Refused) -> Option<(u32, String)> {
        Some((err.0 as u32, "refused".into()))
    }

    fn refused_event(err: &ToyError, raw: Vec<u8>) -> Option<Ev> {
        matches!(err, ToyError::Refused(_) | ToyError::Checked(_)).then_some(Ev::Refused(raw.len()))
    }
}

/// The toy's request: the next ID, in a frame `pad` bytes past its fields.
fn ask(pad: u32) -> impl FnOnce(&mut Toy) -> Result<(u64, Msg), Refused> {
    move |toy| {
        toy.next += 1;
        Ok((toy.next, Msg { id: toy.next, pad }))
    }
}

/// The toy's dispatch: record the ID, and refuse one of 1000 or more.
fn record(toy: &mut Toy, msg: &Msg) -> Result<(), Refused> {
    if msg.id >= 1000 {
        return Err(Refused(0x10));
    }
    toy.seen.push(msg.id);
    Ok(())
}

struct Pair {
    plane: Arc<ControlPlane<Toy>>,
    peer: quinn::Connection,
    peer_send: quinn::SendStream,
    peer_recv: quinn::RecvStream,
    events: Arc<Mutex<Vec<Ev>>>,
    _server: quinn::Endpoint,
}

impl Pair {
    fn events(&self) -> Vec<Ev> {
        self.events.lock().unwrap().clone()
    }

    /// Read one toy frame the plane wrote.
    async fn read_frame(&mut self) -> Msg {
        let mut head = [0u8; 12];
        self.peer_recv.read_exact(&mut head).await.expect("frame fields");
        let id = u64::from_be_bytes(head[..8].try_into().unwrap());
        let pad = u32::from_be_bytes(head[8..12].try_into().unwrap());
        let mut rest = vec![0u8; pad as usize];
        self.peer_recv.read_exact(&mut rest).await.expect("frame padding");
        Msg { id, pad }
    }
}

fn server_endpoint() -> (quinn::Endpoint, SocketAddr) {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keypair");
    let params = CertificateParams::new(vec!["localhost".into()]).expect("params");
    let cert = params.self_signed(&key_pair).expect("self-sign");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let mut crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    crypto.alpn_protocols = vec![b"toy".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto).expect("quic crypto");
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(quinn::VarInt::from_u32(WINDOW));
    config.transport_config(Arc::new(transport));
    let endpoint =
        quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).expect("bind server");
    let addr = endpoint.local_addr().expect("local_addr");
    (endpoint, addr)
}

async fn pair() -> Pair {
    pair_with(true, Vec::new()).await
}

/// A pair whose plane reports to the pair's event list if `observed`, and
/// otherwise holds `pending` for the first observer attached.
async fn pair_with(observed: bool, pending: Vec<Ev>) -> Pair {
    let (server, addr) = server_endpoint();
    let dial = async {
        let options = crate::transport::QuicDialOptions::new(vec![b"toy".to_vec()]).insecure(true);
        let (transport, _) =
            crate::transport::dial_quic(&addr.to_string(), &options).await.expect("dial");
        let (mut send, recv) = transport.open_bi().await.expect("open control");
        send.write_all(&[0xAA]).await.expect("open the stream at the peer");
        (transport, send, recv)
    };
    let accept = async {
        let conn = server.accept().await.expect("accept").await.expect("handshake");
        let (send, mut recv) = conn.accept_bi().await.expect("accept control");
        let mut first = [0u8; 1];
        recv.read_exact(&mut first).await.expect("opening byte");
        (conn, send, recv)
    };
    let ((transport, send, recv), (peer, peer_send, peer_recv)) = tokio::join!(dial, accept);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let observer: Arc<Obs> = Arc::new(move |ev| sink.lock().unwrap().push(ev));
    let observer = observed.then_some(observer);
    let reader = ToyReader { recv, buf: Vec::new() };
    let handle = transport.clone_handle();
    let toy = Toy { log: Some(events.clone()), ..Toy::default() };
    let plane = Arc::new(ControlPlane::new(toy, send, reader, (), handle, observer, pending));
    std::mem::forget(transport);
    Pair { plane, peer, peer_send, peer_recv, events, _server: server }
}

fn poll_once<F: Future>(fut: Pin<&mut F>) -> Poll<F::Output> {
    fut.poll(&mut Context::from_waker(Waker::noop()))
}

/// Read everything the plane writes from now on, in the background.
fn drain(mut recv: quinn::RecvStream) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let mut all = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(Some(n)) = recv.read(&mut chunk).await {
            all.extend_from_slice(&chunk[..n]);
        }
        all
    })
}

async fn wait_for(what: impl Fn() -> bool) {
    tokio::time::timeout(PATIENCE, async {
        while !what() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition not reached");
}

// ── Allocation and queueing in one critical section ─────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_from_many_tasks_reach_the_wire_in_allocation_order() {
    let mut p = pair().await;
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let plane = p.plane.clone();
        tasks.push(tokio::spawn(async move {
            let (id, seq) = plane.request(ask(0)).expect("request");
            plane.flushed(seq).await.expect("flushed");
            id
        }));
    }
    for want in 1..=64 {
        assert_eq!(p.read_frame().await.id, want, "frames left out of allocation order");
    }
    for task in tasks {
        task.await.expect("task");
    }
}

// ── One waker serves every flusher ──────────────────────────────────

#[tokio::test]
async fn a_flusher_polled_first_and_then_held_does_not_stop_another() {
    let p = pair().await;
    let (_, seq) = p.plane.request(ask(4000)).expect("request");
    let mut stalled = Box::pin(p.plane.flushed(seq));
    assert!(poll_once(stalled.as_mut()).is_pending(), "a frame past the window was written whole");
    let plane = p.plane.clone();
    let live = tokio::spawn(async move { plane.flushed(seq).await.is_ok() });
    wait_for(|| p.plane.flusher_count() == 2).await;
    let reading = drain(p.peer_recv);
    assert!(tokio::time::timeout(PATIENCE, live).await.expect("stranded").expect("task"));
    drop(stalled);
    drop(reading);
}

#[tokio::test]
async fn a_flusher_polled_last_and_then_held_or_dropped_does_not_stop_another() {
    for drop_it in [false, true] {
        let p = pair().await;
        let (_, seq) = p.plane.request(ask(4000)).expect("request");
        let plane = p.plane.clone();
        let live = tokio::spawn(async move { plane.flushed(seq).await.is_ok() });
        wait_for(|| p.plane.flusher_count() == 1).await;
        let mut stalled = Box::pin(p.plane.flushed(seq));
        assert!(poll_once(stalled.as_mut()).is_pending());
        if drop_it {
            drop(stalled);
            assert_eq!(p.plane.flusher_count(), 1, "a dropped flusher stayed registered");
        } else {
            std::mem::forget(stalled);
        }
        let reading = drain(p.peer_recv);
        assert!(
            tokio::time::timeout(PATIENCE, live).await.expect("stranded").expect("task"),
            "the live flusher failed"
        );
        drop(reading);
    }
}

#[tokio::test]
async fn try_flush_between_polls_does_not_strand_a_flusher() {
    let p = pair().await;
    let (_, seq) = p.plane.request(ask(4000)).expect("request");
    let plane = p.plane.clone();
    let live = tokio::spawn(async move { plane.flushed(seq).await.is_ok() });
    wait_for(|| p.plane.flusher_count() == 1).await;
    assert!(p.plane.try_flush() > 0, "nothing was left queued");
    let reading = drain(p.peer_recv);
    assert!(tokio::time::timeout(PATIENCE, live).await.expect("stranded").expect("task"));
    drop(reading);
}

async fn three_pending(p: &Pair) -> Vec<tokio::task::JoinHandle<bool>> {
    let mut pending = Vec::new();
    for _ in 0..3 {
        let (_, seq) = p.plane.request(ask(4000)).expect("request");
        let plane = p.plane.clone();
        pending.push(tokio::spawn(async move { plane.flushed(seq).await.is_err() }));
    }
    wait_for(|| p.plane.flusher_count() == 3).await;
    pending
}

async fn all_failed(pending: Vec<tokio::task::JoinHandle<bool>>) {
    for task in pending {
        assert!(
            tokio::time::timeout(PATIENCE, task).await.expect("left pending").expect("task"),
            "a pending flush succeeded"
        );
    }
}

#[tokio::test]
async fn stop_sending_releases_every_pending_flush() {
    let mut p = pair().await;
    let pending = three_pending(&p).await;
    p.peer_recv.stop(quinn::VarInt::from_u32(7)).expect("stop");
    all_failed(pending).await;
    assert!(matches!(p.plane.terminal(), Some(PlaneError::Transport(TransportError::Stopped(7)))));
}

#[tokio::test]
async fn a_close_releases_every_pending_flush() {
    let p = pair().await;
    let pending = three_pending(&p).await;
    p.plane.close(0x0, b"done");
    all_failed(pending).await;
}

#[tokio::test]
async fn a_close_releases_pending_flushes_before_the_transport_closes() {
    let p = pair().await;
    let pending = three_pending(&p).await;
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(held);
    let observer: Arc<Obs> = Arc::new(move |ev| {
        if matches!(ev, Ev::Closed(_)) {
            let _ = held.lock().unwrap().recv();
        }
    });
    p.plane.set_observer(observer);
    let plane = p.plane.clone();
    let closing = std::thread::spawn(move || plane.close(0, b"done"));
    all_failed(pending).await;
    release.send(()).unwrap();
    closing.join().unwrap();
}

#[tokio::test]
async fn a_panic_releases_every_pending_flush() {
    let p = pair().await;
    let pending = three_pending(&p).await;
    let plane = p.plane.clone();
    let _ = catch_unwind(AssertUnwindSafe(|| plane.with(|_| panic!("closure failed"))));
    all_failed(pending).await;
}

// ── Who flushes ─────────────────────────────────────────────────────

#[tokio::test]
async fn a_pending_read_writes_a_frame_whose_request_was_dropped() {
    let mut p = pair().await;
    let (_, seq) = p.plane.request(ask(4000)).expect("request");
    let mut dropped = Box::pin(p.plane.flushed(seq));
    assert!(poll_once(dropped.as_mut()).is_pending());
    drop(dropped);
    let plane = p.plane.clone();
    let reading = tokio::spawn(async move { plane.read(record).await.map(|(msg, ())| msg.id) });
    let got = tokio::time::timeout(PATIENCE, p.read_frame()).await.expect("never written");
    assert_eq!(got.id, 1);
    reading.abort();
}

#[tokio::test]
async fn driving_writes_a_frame_whose_request_was_dropped() {
    let mut p = pair().await;
    let (_, seq) = p.plane.request(ask(4000)).expect("request");
    let mut dropped = Box::pin(p.plane.flushed(seq));
    assert!(poll_once(dropped.as_mut()).is_pending());
    drop(dropped);
    let plane = p.plane.clone();
    let driving = tokio::spawn(async move { plane.driving(std::future::pending::<()>()).await });
    let got = tokio::time::timeout(PATIENCE, p.read_frame()).await.expect("never written");
    assert_eq!(got.id, 1);
    driving.abort();
}

#[tokio::test]
async fn driving_a_ready_future_writes_what_is_queued() {
    let mut p = pair().await;
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    p.plane.driving(std::future::ready(())).await;
    let got = tokio::time::timeout(PATIENCE, p.read_frame()).await.expect("never written");
    assert_eq!(got.id, 1);
}

#[tokio::test]
async fn frames_queued_before_an_unencodable_one_are_written() {
    let mut p = pair().await;
    let plane = p.plane.clone();
    let driving = tokio::spawn(async move { plane.driving(std::future::pending::<()>()).await });
    wait_for(|| p.plane.flusher_count() == 1).await;
    let refused = p
        .plane
        .request_all(|_| Ok(((), vec![Msg { id: 1, pad: 0 }, Msg { id: 2, pad: UNENCODABLE }])));
    assert!(matches!(refused, Err(ToyError::Unencodable)));
    let got = tokio::time::timeout(PATIENCE, p.read_frame()).await.expect("never written");
    assert_eq!(got.id, 1);
    driving.abort();
}

#[tokio::test]
async fn a_frame_pushed_while_driving_is_written() {
    let mut p = pair().await;
    let plane = p.plane.clone();
    let driving = tokio::spawn(async move { plane.driving(std::future::pending::<()>()).await });
    wait_for(|| p.plane.flusher_count() == 1).await;
    p.plane.push(Msg { id: 9, pad: 0 }).expect("push");
    let got = tokio::time::timeout(PATIENCE, p.read_frame()).await.expect("never written");
    assert_eq!(got.id, 9);
    driving.abort();
}

// ── One control read at a time ──────────────────────────────────────

#[tokio::test]
async fn of_two_overlapping_reads_one_is_refused() {
    let mut p = pair().await;
    let mut first = Box::pin(p.plane.read(record));
    assert!(poll_once(first.as_mut()).is_pending());
    let second = p.plane.read(record).await;
    assert!(matches!(second, Err(ToyError::Plane(PlaneError::ControlReadInProgress))));
    p.peer_send.write_all(&frame(5, 0)).await.expect("write");
    let (msg, ()) = tokio::time::timeout(PATIENCE, first).await.expect("read").expect("frame");
    assert_eq!(msg.id, 5);
}

#[tokio::test]
async fn a_cancelled_read_loses_nothing() {
    let mut p = pair().await;
    let whole = frame(6, 40);
    p.peer_send.write_all(&whole[..20]).await.expect("first half");
    // Start reads and drop them until one has taken the first half in.
    wait_for(|| {
        let mut read = Box::pin(p.plane.read(record));
        assert!(poll_once(read.as_mut()).is_pending(), "half a frame was read whole");
        drop(read);
        let mut held = p.plane.take_control_reader().expect("reader returned");
        held.reader().buf.len() == 20
    })
    .await;
    p.peer_send.write_all(&whole[20..]).await.expect("second half");
    let (msg, ()) =
        tokio::time::timeout(PATIENCE, p.plane.read(record)).await.expect("read").expect("frame");
    assert_eq!(msg, Msg { id: 6, pad: 40 });
    assert_eq!(p.plane.with(|toy| toy.seen.clone()).unwrap(), vec![6]);
}

#[tokio::test]
async fn a_taken_reader_refuses_every_read_until_it_is_returned() {
    let mut p = pair().await;
    let mut held = p.plane.take_control_reader().expect("take");
    assert_eq!(p.plane.take_control_reader().err(), Some(TakeError::Taken));
    assert!(matches!(
        p.plane.read(record).await,
        Err(ToyError::Plane(PlaneError::NoControlStream))
    ));
    p.peer_send.write_all(&frame(2, 0)).await.expect("write");
    let (msg, _) = Toy::read_frame(held.reader(), &()).await.expect("read through the holder");
    assert_eq!(msg.id, 2);
    drop(held);
    let mut read = Box::pin(p.plane.read(record));
    assert!(poll_once(read.as_mut()).is_pending());
    assert_eq!(p.plane.take_control_reader().err(), Some(TakeError::ReadInProgress));
    p.peer_send.write_all(&frame(3, 0)).await.expect("write");
    assert!(tokio::time::timeout(PATIENCE, read).await.expect("read").is_ok());
}

// ── Lock order and re-entry ─────────────────────────────────────────

/// Run `f` on its own thread and fail if it does not finish.
fn finishes(f: impl FnOnce() + Send + 'static) {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        f();
        let _ = done.send(());
    });
    finished.recv_timeout(PATIENCE).expect("deadlocked or panicked");
}

fn leaked_registry() -> &'static Flushers {
    Box::leak(Box::default())
}

/// A waker that drops a registration when it is woken.
struct DropsOnWake(Mutex<Option<Registration<'static>>>);

impl Wake for DropsOnWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        drop(self.0.lock().unwrap().take());
    }
}

/// A waker that drops a registration when it is dropped.
struct DropsOnDrop(Option<Registration<'static>>);

// Its drop is the test; waking it is meant to do nothing.
#[allow(clippy::manual_noop_waker)]
impl Wake for DropsOnDrop {
    fn wake(self: Arc<Self>) {}
}

impl Drop for DropsOnDrop {
    fn drop(&mut self) {
        drop(self.0.take());
    }
}

#[test]
fn a_waker_that_reenters_the_registry_when_woken_does_not_deadlock() {
    finishes(|| {
        let flushers = leaked_registry();
        let waker = Arc::new(DropsOnWake(Mutex::new(Some(Registration::new(flushers)))));
        let waiting = Registration::new(flushers);
        waiting.register(&Waker::from(waker));
        flushers.wake_all();
        assert_eq!(flushers.len(), 1);
    });
}

#[test]
fn a_replaced_waker_that_reenters_the_registry_when_dropped_does_not_deadlock() {
    finishes(|| {
        let flushers = leaked_registry();
        let waiting = Registration::new(flushers);
        waiting.register(&Waker::from(Arc::new(DropsOnDrop(Some(Registration::new(flushers))))));
        waiting.register(Waker::noop());
        assert_eq!(flushers.len(), 1);
    });
}

#[test]
fn a_removed_waker_that_reenters_the_registry_when_dropped_does_not_deadlock() {
    finishes(|| {
        let flushers = leaked_registry();
        let waiting = Registration::new(flushers);
        waiting.register(&Waker::from(Arc::new(DropsOnDrop(Some(Registration::new(flushers))))));
        drop(waiting);
        assert_eq!(flushers.len(), 0);
    });
}

fn panics(f: impl FnOnce()) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// The message `f` panicked with, if it panicked.
fn panic_message(f: impl FnOnce()) -> Option<String> {
    let payload = catch_unwind(AssertUnwindSafe(f)).err()?;
    let text = payload.downcast_ref::<&str>().map(|s| s.to_string());
    Some(text.or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_default())
}

const CLOSE_UNDER_LOCK: &str =
    "the session is closed while the endpoint or the control writer is locked";

#[tokio::test]
async fn a_closure_that_reenters_the_plane_panics_and_poisons_it() {
    for case in 0..4 {
        let p = pair().await;
        let plane = &p.plane;
        let hit = panic_message(|| {
            let _ = plane.with(|_| match case {
                0 => drop(plane.with(|_| ())),
                1 => plane.emit(Ev::Sent(0)),
                2 => plane.close(0, b""),
                _ => drop(plane.try_flush()),
            });
        });
        let message = hit.unwrap_or_else(|| panic!("re-entry {case} did not panic"));
        if case == 2 {
            assert_eq!(message, CLOSE_UNDER_LOCK);
        }
        assert!(plane.is_poisoned(), "re-entry {case} left the plane usable");
    }
}

#[tokio::test]
async fn an_observer_that_flushes_from_a_sent_report_panics() {
    let p = pair().await;
    let plane = p.plane.clone();
    let observer: Arc<Obs> = Arc::new(move |ev| {
        if matches!(ev, Ev::Sent(_)) {
            plane.try_flush();
        }
    });
    p.plane.set_observer(observer);
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    assert!(panics(|| {
        let _ = p.plane.try_flush();
    }));
    assert!(p.plane.is_poisoned());
}

#[tokio::test]
async fn an_observer_that_closes_from_a_sent_report_panics() {
    let p = pair().await;
    let plane = p.plane.clone();
    let observer: Arc<Obs> = Arc::new(move |ev| {
        if matches!(ev, Ev::Sent(_)) {
            plane.close(0, b"");
        }
    });
    p.plane.set_observer(observer);
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    let message = panic_message(|| {
        let _ = p.plane.try_flush();
    });
    assert_eq!(message.as_deref(), Some(CLOSE_UNDER_LOCK));
    assert!(p.plane.is_poisoned());
}

#[tokio::test]
async fn an_observer_may_detach_itself_and_read_the_endpoint() {
    let p = pair().await;
    let plane = p.plane.clone();
    let observer: Arc<Obs> = Arc::new(move |_| {
        let _ = plane.with_recovered(|toy| toy.next);
        plane.clear_observer();
    });
    p.plane.set_observer(observer);
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    p.plane.try_flush();
    assert!(!p.plane.has_observer());
    assert!(!p.plane.is_poisoned());
}

#[tokio::test]
async fn a_second_plane_is_not_confused_with_the_first() {
    let a = pair().await;
    let b = pair().await;
    let inner = a.plane.with(|_| b.plane.with(|toy| toy.next)).expect("outer");
    assert_eq!(inner.expect("inner"), 0);
    let _ = catch_unwind(AssertUnwindSafe(|| a.plane.with(|_| panic!("closure failed"))));
    assert!(a.plane.is_poisoned());
    assert!(!b.plane.is_poisoned());
    let c = pair().await;
    assert_eq!(c.plane.with(|toy| toy.next).expect("fresh plane"), 0);
    assert!(HELD.with(|held| held.borrow().is_empty()), "a caught panic left a lock recorded");
}

// ── Poison ends the session ─────────────────────────────────────────

#[tokio::test]
async fn a_closure_panic_ends_the_session_with_internal_error() {
    let p = pair().await;
    let _ = catch_unwind(AssertUnwindSafe(|| p.plane.with(|_| panic!("closure failed"))));
    assert!(matches!(p.plane.with(|_| ()), Err(PlaneError::Poisoned)));
    assert!(matches!(p.plane.request(ask(0)), Err(ToyError::Plane(PlaneError::Poisoned))));
    assert!(matches!(
        p.plane.push(Msg { id: 1, pad: 0 }),
        Err(ToyError::Plane(PlaneError::Poisoned))
    ));
    assert!(matches!(p.plane.read(record).await, Err(ToyError::Plane(PlaneError::Poisoned))));
    assert_eq!(p.plane.with_recovered(|toy| toy.next), 0);
    let closed = tokio::time::timeout(PATIENCE, p.peer.closed()).await.expect("left open");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, quinn::VarInt::from_u32(INTERNAL_ERROR));
        }
        other => panic!("closed with {other:?}"),
    }
}

#[tokio::test]
async fn a_poison_is_reported_once_as_internal_error() {
    let p = pair().await;
    let _ = catch_unwind(AssertUnwindSafe(|| p.plane.with(|_| panic!("closure failed"))));
    assert_eq!(p.events(), vec![], "a report was made as the panic unwound");
    assert!(p.plane.push(Msg { id: 1, pad: 0 }).is_err());
    p.plane.close(0x10, b"later");
    assert!(p.plane.with(|_| ()).is_err());
    assert_eq!(p.events(), vec![Ev::Closed(INTERNAL_ERROR)]);
}

#[tokio::test]
async fn a_second_close_reports_nothing() {
    let p = pair().await;
    p.plane.close(0x0, b"first");
    p.plane.close(0x10, b"second");
    assert_eq!(p.events(), vec![Ev::Closed(0x0)]);
}

#[tokio::test]
async fn an_observer_panic_in_a_sent_report_ends_the_session() {
    let p = pair().await;
    let observer: Arc<Obs> = Arc::new(|ev| {
        if matches!(ev, Ev::Sent(_)) {
            panic!("observer failed");
        }
    });
    p.plane.set_observer(observer);
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    assert!(panics(|| {
        let _ = p.plane.try_flush();
    }));
    assert!(p.plane.is_poisoned());
    assert!(matches!(p.plane.flushed_all().await, Err(ToyError::Plane(PlaneError::Poisoned))));
}

// ── Refusals are reported and closed outside the endpoint lock ──────

#[tokio::test]
async fn a_refused_frame_is_reported_and_closes_the_session() {
    let mut p = pair().await;
    p.peer_send.write_all(&frame(1000, 3)).await.expect("write");
    let read = p.plane.read(record).await;
    assert!(matches!(read, Err(ToyError::Refused(0x10))));
    assert_eq!(
        p.events(),
        vec![Ev::Received(1000), Ev::Checked(1000), Ev::Closed(0x10), Ev::Refused(15)]
    );
}

// ── A received frame is checked against the endpoint ───────────────

#[tokio::test]
async fn a_dispatched_frame_is_checked_after_its_report_and_before_its_dispatch() {
    let mut p = pair().await;
    p.peer_send.write_all(&frame(7, 0)).await.expect("write");
    let (msg, ()) = p.plane.read(record).await.expect("read");
    assert_eq!(msg.id, 7);
    assert_eq!(p.events(), vec![Ev::Received(7), Ev::Checked(7), Ev::Dispatched(7)]);
}

#[tokio::test]
async fn an_undispatched_frame_is_checked_after_its_report() {
    let mut p = pair().await;
    p.peer_send.write_all(&frame(8, 0)).await.expect("write");
    assert_eq!(p.plane.read_undispatched().await.expect("read").id, 8);
    assert_eq!(p.events(), vec![Ev::Received(8), Ev::Checked(8)]);
}

#[tokio::test]
async fn a_frame_that_fails_the_check_is_refused_before_its_dispatch() {
    let mut p = pair().await;
    p.peer_send.write_all(&frame(FAILS_THE_CHECK, 3)).await.expect("write");
    let read = p.plane.read(record).await;
    assert!(matches!(read, Err(ToyError::Checked(FAILS_THE_CHECK))), "{read:?}");
    assert_eq!(
        p.events(),
        vec![
            Ev::Received(FAILS_THE_CHECK),
            Ev::Checked(FAILS_THE_CHECK),
            Ev::Closed(CHECK_CLOSE),
            Ev::Refused(15)
        ]
    );
    assert!(p.plane.with(|toy| toy.seen.is_empty()).unwrap(), "a refused frame was dispatched");
}

#[tokio::test]
async fn a_frame_read_without_dispatch_that_fails_the_check_closes_the_session() {
    let mut p = pair().await;
    p.peer_send.write_all(&frame(FAILS_THE_CHECK, 3)).await.expect("write");
    let read = p.plane.read_undispatched().await;
    assert!(matches!(read, Err(ToyError::Checked(FAILS_THE_CHECK))), "{read:?}");
    assert_eq!(
        p.events(),
        vec![
            Ev::Received(FAILS_THE_CHECK),
            Ev::Checked(FAILS_THE_CHECK),
            Ev::Closed(CHECK_CLOSE),
            Ev::Refused(15)
        ]
    );
}

// ── Observer order ──────────────────────────────────────────────────

#[tokio::test]
async fn a_frame_retried_after_pending_is_reported_once() {
    let p = pair().await;
    let (_, seq) = p.plane.request(ask(4000)).expect("request");
    for _ in 0..5 {
        p.plane.try_flush();
    }
    assert_eq!(p.events(), vec![Ev::Sent(1)]);
    p.plane.request(ask(0)).expect("second");
    p.plane.close(0, b"");
    let _ = p.plane.flushed(seq).await;
    p.plane.try_flush();
    assert_eq!(p.events(), vec![Ev::Sent(1), Ev::Closed(0)], "a frame was reported after the end");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_sent_report_precedes_the_answer_to_it() {
    let p = pair().await;
    let events = p.events.clone();
    // The peer answers each frame the moment its first byte arrives.
    let mut peer_send = p.peer_send;
    let mut peer_recv = p.peer_recv;
    let answering = tokio::spawn(async move {
        for _ in 0..2 {
            let mut first = [0u8; 1];
            peer_recv.read_exact(&mut first).await.expect("first byte");
            let mut rest = [0u8; 11];
            peer_recv.read_exact(&mut rest).await.expect("rest");
            let id = u64::from_be_bytes([
                first[0], rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6],
            ]);
            peer_send.write_all(&frame(id + 100, 0)).await.expect("answer");
        }
    });
    p.plane.request(ask(0)).expect("first");
    let (_, seq) = p.plane.request(ask(0)).expect("second");
    let plane = p.plane.clone();
    let writer = tokio::spawn(async move { plane.flushed(seq).await });
    for _ in 0..2 {
        tokio::time::timeout(PATIENCE, p.plane.read(record)).await.expect("answer").expect("frame");
    }
    writer.await.expect("task").expect("flushed");
    answering.await.expect("peer");
    let seen = events.lock().unwrap().clone();
    let at = |ev: Ev| seen.iter().position(|e| *e == ev).expect("reported");
    assert!(at(Ev::Sent(1)) < at(Ev::Received(101)));
    assert!(at(Ev::Sent(2)) < at(Ev::Received(102)));
    assert!(at(Ev::Received(101)) < at(Ev::Dispatched(101)));
    assert!(at(Ev::Received(101)) < at(Ev::Received(102)));
}

#[tokio::test]
async fn a_sent_frame_is_reported_before_its_first_byte_is_written() {
    let mut p = pair().await;
    let (entered, reported) = std::sync::mpsc::channel::<()>();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new((entered, held));
    let observer: Arc<Obs> = Arc::new(move |ev| {
        if matches!(ev, Ev::Sent(_)) {
            let gate = gate.lock().unwrap();
            gate.0.send(()).unwrap();
            let _ = gate.1.recv();
        }
    });
    p.plane.set_observer(observer);
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    let plane = p.plane.clone();
    let flushing = std::thread::spawn(move || plane.try_flush());
    reported.recv_timeout(PATIENCE).expect("the frame was never reported");
    let mut first = [0u8; 1];
    let early = tokio::time::timeout(QUIET, p.peer_recv.read_exact(&mut first)).await;
    assert!(early.is_err(), "a byte reached the peer before its frame was reported");
    release.send(()).unwrap();
    flushing.join().unwrap();
    tokio::time::timeout(PATIENCE, p.peer_recv.read_exact(&mut first))
        .await
        .expect("never written")
        .expect("read");
}

#[tokio::test]
async fn a_frame_queued_before_a_close_is_not_reported_after_it() {
    let p = pair().await;
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    p.plane.close(0, b"");
    p.plane.try_flush();
    assert_eq!(p.events(), vec![Ev::Closed(0)]);
}

#[tokio::test]
async fn a_request_after_a_close_is_refused_and_moves_nothing() {
    let p = pair().await;
    p.plane.close(0, b"");
    assert!(matches!(p.plane.request(ask(0)), Err(ToyError::Plane(PlaneError::Transport(_)))));
    assert!(matches!(
        p.plane.push(Msg { id: 9, pad: 0 }),
        Err(ToyError::Plane(PlaneError::Transport(_)))
    ));
    assert_eq!(p.plane.with(|toy| toy.next).expect("with"), 0);
    assert_eq!(p.plane.queued(), 0);
}

#[tokio::test]
async fn a_request_after_stop_sending_is_refused_and_moves_nothing() {
    let mut p = pair().await;
    p.peer_recv.stop(quinn::VarInt::from_u32(7)).expect("stop");
    // The plane learns of the STOP_SENDING from a write.
    wait_for(|| {
        let _ = p.plane.push(Msg { id: 0, pad: 0 });
        p.plane.try_flush();
        p.plane.terminal().is_some()
    })
    .await;
    assert!(matches!(
        p.plane.request(ask(0)),
        Err(ToyError::Plane(PlaneError::Transport(TransportError::Stopped(7))))
    ));
    assert_eq!(p.plane.with(|toy| toy.next).expect("with"), 0);
}

#[tokio::test]
async fn a_live_event_waits_for_the_replay() {
    let p = pair_with(false, vec![Ev::Closed(1), Ev::Closed(2)]).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let (entered, replaying) = std::sync::mpsc::channel::<()>();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new((entered, held));
    let observer: Arc<Obs> = Arc::new(move |ev| {
        let first = ev == Ev::Closed(1);
        sink.lock().unwrap().push(ev);
        if first {
            let gate = gate.lock().unwrap();
            gate.0.send(()).unwrap();
            let _ = gate.1.recv();
        }
    });
    let plane = p.plane.clone();
    let attaching = std::thread::spawn(move || plane.set_observer(observer));
    replaying.recv_timeout(PATIENCE).expect("the replay never began");
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    p.plane.try_flush();
    release.send(()).unwrap();
    attaching.join().unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![Ev::Closed(1), Ev::Closed(2), Ev::Sent(1)]);
}

#[tokio::test]
async fn a_late_observer_is_given_the_held_events_first() {
    let p = pair_with(false, vec![Ev::Closed(1), Ev::Closed(2)]).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    p.plane.set_observer(Arc::new(move |ev| sink.lock().unwrap().push(ev)));
    p.plane.push(Msg { id: 1, pad: 0 }).expect("push");
    p.plane.try_flush();
    assert_eq!(*seen.lock().unwrap(), vec![Ev::Closed(1), Ev::Closed(2), Ev::Sent(1)]);
}

// ── Nothing synchronous needs a runtime ─────────────────────────────

#[tokio::test]
async fn synchronous_calls_run_on_a_thread_with_no_runtime() {
    let p = pair().await;
    let plane = p.plane.clone();
    std::thread::spawn(move || {
        let (_, _) = plane.request(ask(0)).expect("request");
        plane.push(Msg { id: 2, pad: 0 }).expect("push");
        plane.try_flush();
        plane.with(|toy| toy.next).expect("with");
        plane.close(0, b"");
    })
    .join()
    .expect("a synchronous call needed a runtime");
}
