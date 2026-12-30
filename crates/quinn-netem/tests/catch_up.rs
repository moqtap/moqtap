//! What leaves the socket after its release thread, or the task reading it,
//! has been stalled.
//!
//! The stall is made by the inner socket, whose `try_send` blocks. A machine that
//! stalls again can put a few chunks back to back, so the bound on a burst is a
//! quarter of what an unpaced release sends at once.

#![cfg(feature = "quinn-socket")]

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use quinn_netem::model::{DelayModel, RateModel};
use quinn_netem::profile::{DirectionProfile, ImpairProfile};
use quinn_netem::socket::ImpairedUdpSocket;

/// Payload and on-wire bytes of every datagram here, over IPv4.
const PAYLOAD: usize = 1_200;
const WIRE: usize = PAYLOAD + 28;
/// About 200 ms of traffic at [`RATE_BPS`].
const COUNT: usize = 400;
const RATE_BPS: u64 = 20_000_000;
const BURST_LIMIT: usize = COUNT * WIRE / 4;
const PATIENCE: Duration = Duration::from_secs(20);

#[derive(Debug, Default)]
struct Inner {
    /// Blocks the first send for this long.
    stall: Duration,
    fail: bool,
    /// The first two payload bytes of each datagram sent, and when.
    sent: Mutex<Vec<(u16, Instant)>>,
    calls: Mutex<usize>,
    /// Datagrams still to serve from `poll_recv`.
    incoming: Mutex<usize>,
}

#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for Inner {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let first = {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            *calls == 1
        };
        if first {
            std::thread::sleep(self.stall);
        }
        if self.fail {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let tag = u16::from_be_bytes([t.contents[0], t.contents[1]]);
        self.sent.lock().unwrap().push((tag, Instant::now()));
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut left = self.incoming.lock().unwrap();
        if *left == 0 {
            return Poll::Pending;
        }
        *left -= 1;
        bufs[0][..PAYLOAD].fill(1);
        meta[0] = RecvMeta { addr: peer(), len: PAYLOAD, stride: PAYLOAD, ecn: None, dst_ip: None };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(peer())
    }
}

fn peer() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 4433))
}

fn send(socket: &ImpairedUdpSocket, tag: usize) {
    let mut contents = vec![0u8; PAYLOAD];
    contents[..2].copy_from_slice(&u16::try_from(tag).unwrap().to_be_bytes());
    socket
        .try_send(&Transmit {
            destination: peer(),
            ecn: None,
            contents: &contents,
            segment_size: None,
            src_ip: None,
        })
        .expect("the queue has room");
}

fn wait_until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() && start.elapsed() < PATIENCE {
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn link(delay_ms: u64) -> ImpairProfile {
    let direction = DirectionProfile {
        rate: Some(RateModel { bps: RATE_BPS, burst_bytes: 3_000, queue_bytes: 1_000_000 }),
        delay: (delay_ms > 0).then(|| DelayModel::Fixed { mean_ns: delay_ms * 1_000_000 }),
        ..DirectionProfile::default()
    };
    ImpairProfile { downlink: direction.clone(), uplink: direction, ..ImpairProfile::default() }
}

/// 200 ms of overdue datagrams do not leave in one burst.
#[test]
fn a_stalled_release_thread_does_not_send_everything_at_once() {
    let inner = Arc::new(Inner { stall: Duration::from_millis(250), ..Inner::default() });
    let (socket, handle) = ImpairedUdpSocket::wrap(inner.clone());
    handle.arm(link(20)).unwrap();
    (0..COUNT).for_each(|i| send(&socket, i));
    wait_until(|| inner.sent.lock().unwrap().len() == COUNT);

    let sent = inner.sent.lock().unwrap().clone();
    let tags: Vec<usize> = sent.iter().map(|s| usize::from(s.0)).collect();
    assert_eq!(tags, (0..COUNT).collect::<Vec<_>>(), "all of them, in order");
    let window = Duration::from_millis(2);
    let most = (0..COUNT)
        .map(|i| sent[i..].iter().take_while(|s| s.1 <= sent[i].1 + window).count() * WIRE)
        .max()
        .unwrap();
    assert!(most < BURST_LIMIT, "{most} bytes left within {window:?}");
}

/// The same on the way in, when the task reading the socket was stalled.
#[test]
fn a_stalled_reader_is_not_handed_everything_at_once() {
    let inner = Arc::new(Inner { incoming: Mutex::new(COUNT), ..Inner::default() });
    let (socket, handle) = ImpairedUdpSocket::wrap(inner);
    handle.arm(link(20)).unwrap();

    let mut buf = vec![0u8; 2_048];
    // Returns the datagrams handed up before the socket had nothing more.
    let mut read = || {
        let mut n = 0;
        let mut cx = Context::from_waker(Waker::noop());
        let mut meta = [RecvMeta::default()];
        while socket.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut meta).is_ready() {
            n += 1;
        }
        n
    };
    let mut total = read();
    std::thread::sleep(Duration::from_millis(250));
    let burst = read();
    assert!(burst * WIRE < BURST_LIMIT, "{} bytes at once", burst * WIRE);

    total += burst;
    wait_until(|| {
        total += read();
        total == COUNT
    });
    assert_eq!(total, COUNT, "and all of them arrive");
}

/// The rate model sees an idle link once the stall outlasts the schedule. A
/// datagram it passes at once still waits behind the ones catching up.
#[test]
fn a_new_datagram_does_not_overtake_a_queue_catching_up() {
    let stalled = Arc::new(Inner { stall: Duration::from_millis(400), ..Inner::default() });
    let (socket, handle) = ImpairedUdpSocket::wrap(stalled.clone());
    // One held datagram takes the stall on the release thread.
    handle.arm(link(5)).unwrap();
    send(&socket, 0);
    wait_until(|| *stalled.calls.lock().unwrap() == 1);
    handle.arm(link(0)).unwrap();
    (1..100).for_each(|i| send(&socket, i));
    std::thread::sleep(Duration::from_millis(200));
    send(&socket, 100);
    wait_until(|| stalled.sent.lock().unwrap().len() == 101);

    let sent = stalled.sent.lock().unwrap();
    assert_eq!(sent.last().map(|s| s.0), Some(100));
}

#[test]
fn a_held_datagram_the_inner_socket_cannot_send_is_counted() {
    let inner = Arc::new(Inner { fail: true, ..Inner::default() });
    let (socket, handle) = ImpairedUdpSocket::wrap(inner);
    handle.arm(link(5)).unwrap();
    (0..10).for_each(|i| send(&socket, i));
    wait_until(|| handle.send_errors() == 10);
    assert_eq!(handle.send_errors(), 10);
}
