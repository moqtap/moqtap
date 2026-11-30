//! The clocks and timers the monitor runs on: the system's, or a manual
//! clock that a test harness moves.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

pub(crate) enum Clock {
    System,
    Manual(TestClock),
}

impl Clock {
    pub(crate) fn now(&self) -> Instant {
        match self {
            Clock::System => Instant::now(),
            Clock::Manual(m) => m.now(),
        }
    }

    /// The monotonic instant and the wall time, read together so that a
    /// manual clock's advance cannot fall between them and read as a break.
    pub(crate) fn now_and_wall(&self) -> (Instant, Option<i64>) {
        match self {
            Clock::System => (Instant::now(), self.wall_us()),
            Clock::Manual(m) => {
                let (mono, wall) = m.mono_and_wall_us();
                (m.instant_at(mono), Some(wall))
            }
        }
    }

    /// Wall time, µs since 1970.
    pub(crate) fn wall_us(&self) -> Option<i64> {
        match self {
            Clock::System => {
                let d = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
                i64::try_from(d.as_micros()).ok()
            }
            Clock::Manual(m) => Some(m.wall_us()),
        }
    }

    pub(crate) fn resolution_us(&self) -> u64 {
        match self {
            Clock::System => crate::clock::resolution_us(),
            Clock::Manual(_) => 1,
        }
    }

    pub(crate) async fn sleep_until(&self, deadline: Instant) {
        match self {
            Clock::System => tokio::time::sleep_until(deadline.into()).await,
            Clock::Manual(m) => m.sleep_until(deadline).await,
        }
    }

    /// `f`'s output, or `None` once `deadline` passes.
    pub(crate) async fn until<F: Future>(&self, deadline: Instant, f: F) -> Option<F::Output> {
        tokio::select! {
            v = f => Some(v),
            _ = self.sleep_until(deadline) => None,
        }
    }

    /// The sealer was asked to wake.
    pub(crate) fn seal_asked(&self) {
        if let Clock::Manual(m) = self {
            m.inner.asked.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The wake requests the sealer has taken in.
    pub(crate) fn seal_requests(&self) -> u64 {
        match self {
            Clock::System => 0,
            Clock::Manual(m) => m.inner.asked.load(Ordering::SeqCst),
        }
    }

    /// The sealer waits until `deadline`, having handled `seen` requests.
    pub(crate) fn sealer_parked(&self, deadline: Instant, seen: u64) {
        if let Clock::Manual(m) = self {
            let until = m.mono_of(deadline);
            m.inner.sealer.send_modify(|p| {
                p.until_us = Some(until);
                p.seen = seen;
            });
        }
    }

    pub(crate) fn sealer_started(&self) {
        if let Clock::Manual(m) = self {
            m.inner.sealer.send_modify(|p| p.attached = true);
        }
    }

    pub(crate) fn sealer_done(&self) {
        if let Clock::Manual(m) = self {
            m.inner.sealer.send_modify(|p| p.done = true);
        }
    }

    /// The sender was told of a body, or that the sealer has finished.
    pub(crate) fn sender_told(&self) {
        if let Clock::Manual(m) = self {
            m.inner.told.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The sender was woken from a wait: a clock exchange is due, or shutdown.
    pub(crate) fn sender_kicked(&self) {
        if let Clock::Manual(m) = self {
            m.inner.kicks.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The sender's wakes so far.
    pub(crate) fn sender_wakes(&self) -> Wakes {
        match self {
            Clock::System => Wakes::default(),
            Clock::Manual(m) => Wakes {
                told: m.inner.told.load(Ordering::SeqCst),
                kicked: m.inner.kicks.load(Ordering::SeqCst),
            },
        }
    }

    pub(crate) fn sender_started(&self) {
        self.sender(|s| s.attached = true);
    }

    pub(crate) fn sender_done(&self) {
        self.sender(|s| s.done = true);
    }

    /// The sender waits to be told of a body or kicked, having taken in `seen`.
    pub(crate) fn sender_waits(&self, seen: Wakes) {
        self.sender(|s| s.wait = Wait::Work { seen });
    }

    /// The sender waits until `deadline` or a kick, having taken in `seen` kicks.
    pub(crate) fn sender_waits_until(&self, deadline: Instant, seen: Wakes) {
        if let Clock::Manual(m) = self {
            let until_us = m.mono_of(deadline);
            self.sender(|s| s.wait = Wait::Timer { until_us, kicked: seen.kicked });
        }
    }

    /// The sender is running.
    pub(crate) fn sender_busy(&self) {
        self.sender(|s| s.wait = Wait::Busy);
    }

    /// The sender's request, which times out at `deadline`, has been polled
    /// once: a connection it needs is being made.
    pub(crate) fn sender_requests(&self, deadline: Instant) {
        if let Clock::Manual(m) = self {
            let until_us = m.mono_of(deadline);
            self.sender(|s| {
                s.requests += 1;
                s.wait = Wait::Response { until_us };
            });
        }
    }

    /// The sender read its request's response head.
    pub(crate) fn sender_read_head(&self) {
        self.sender(|s| s.heads += 1);
    }

    /// The sender is done with its request.
    pub(crate) fn sender_finished(&self, end: RequestEnd) {
        self.sender(|s| {
            match end {
                RequestEnd::Reached => s.finished += 1,
                RequestEnd::Unreached => s.requests -= 1,
            }
            s.wait = Wait::Busy;
        });
    }

    fn sender(&self, f: impl FnOnce(&mut SenderPark)) {
        if let Clock::Manual(m) = self {
            m.inner.sender.send_modify(f);
        }
    }
}

/// How a request ended: it reached the endpoint (a response read, or given
/// up after its connection was made), or no connection was made for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestEnd {
    Reached,
    Unreached,
}

/// The sender's wakes, counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Wakes {
    told: u64,
    kicked: u64,
}

/// What the sender waits on.
#[derive(Clone, Copy, Debug, Default)]
enum Wait {
    #[default]
    Busy,
    Work {
        seen: Wakes,
    },
    Timer {
        until_us: i64,
        kicked: u64,
    },
    Response {
        until_us: i64,
    },
}

#[derive(Clone, Copy, Debug, Default)]
struct SenderPark {
    attached: bool,
    done: bool,
    wait: Wait,
    /// Requests started, less those no connection was made for.
    requests: u64,
    /// Of those, the ones done with.
    finished: u64,
    /// Connections being made.
    connecting: u64,
    /// Response heads read.
    heads: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Park {
    attached: bool,
    until_us: Option<i64>,
    seen: u64,
    done: bool,
}

#[derive(Debug, Default)]
struct State {
    mono_us: i64,
    wall_step_us: i64,
    /// Pending sleeps by deadline, mono µs.
    sleepers: BTreeMap<(i64, u64), ()>,
    next_sleeper: u64,
}

#[derive(Debug)]
struct Inner {
    base: Instant,
    wall0_us: i64,
    state: Mutex<State>,
    now: watch::Sender<i64>,
    sealer: watch::Sender<Park>,
    asked: AtomicU64,
    sender: watch::Sender<SenderPark>,
    told: AtomicU64,
    kicks: AtomicU64,
}

/// A manual monotonic and wall clock for a test harness. Not part of the
/// supported API.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct TestClock {
    inner: Arc<Inner>,
}

impl TestClock {
    /// A clock whose monotonic time reads 0 and whose wall time reads
    /// `wall_us` (µs since 1970).
    pub fn new(wall_us: i64) -> Self {
        TestClock {
            inner: Arc::new(Inner {
                base: Instant::now(),
                wall0_us: wall_us,
                state: Mutex::new(State::default()),
                now: watch::channel(0).0,
                sealer: watch::channel(Park::default()).0,
                asked: AtomicU64::new(0),
                sender: watch::channel(SenderPark::default()).0,
                told: AtomicU64::new(0),
                kicks: AtomicU64::new(0),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Monotonic µs since the clock was made.
    pub fn mono_us(&self) -> i64 {
        self.state().mono_us
    }

    /// Wall µs since 1970.
    pub fn wall_us(&self) -> i64 {
        self.mono_and_wall_us().1
    }

    fn mono_and_wall_us(&self) -> (i64, i64) {
        let s = self.state();
        (s.mono_us, self.inner.wall0_us.saturating_add(s.mono_us).saturating_add(s.wall_step_us))
    }

    /// The instant at monotonic `mono_us`.
    pub fn instant_at(&self, mono_us: i64) -> Instant {
        let d = Duration::from_micros(mono_us.unsigned_abs());
        let at = if mono_us >= 0 {
            self.inner.base.checked_add(d)
        } else {
            self.inner.base.checked_sub(d)
        };
        at.unwrap_or(self.inner.base)
    }

    fn now(&self) -> Instant {
        self.instant_at(self.mono_us())
    }

    fn mono_of(&self, at: Instant) -> i64 {
        match at.checked_duration_since(self.inner.base) {
            Some(d) => i64::try_from(d.as_micros()).unwrap_or(i64::MAX),
            None => -i64::try_from((self.inner.base - at).as_micros()).unwrap_or(i64::MAX),
        }
    }

    /// A connection is being made.
    pub(crate) fn connect_started(&self) {
        self.inner.sender.send_modify(|s| s.connecting += 1);
    }

    /// A connection's making ended; one that failed fails its request,
    /// which the sender has yet to take in.
    pub(crate) fn connect_ended(&self, made: bool) {
        self.inner.sender.send_modify(|s| {
            s.connecting -= 1;
            if !made {
                s.wait = Wait::Busy;
            }
        });
    }

    /// Move the wall clock alone by `us`, as a step of the system clock.
    pub fn step_wall(&self, us: i64) {
        let mut s = self.state();
        s.wall_step_us = s.wall_step_us.saturating_add(us);
    }

    /// Move both clocks forward by `by`, stopping at each timer due on the
    /// way. At each stop, wait until the monitor has packed every seal it
    /// starts and the sender has taken it in; return once that holds at the
    /// last stop.
    pub async fn advance(&self, by: Duration) {
        let target = {
            let s = self.state();
            s.mono_us.saturating_add(i64::try_from(by.as_micros()).unwrap_or(i64::MAX))
        };
        self.quiesce(0).await;
        loop {
            // The sealer's and the sender's parks are stops too: a sleep
            // registers only once polled, which can be after the park.
            let sealer = self.inner.sealer.borrow().until_us;
            let sender = match self.inner.sender.borrow().wait {
                Wait::Timer { until_us, .. } | Wait::Response { until_us } => Some(until_us),
                Wait::Busy | Wait::Work { .. } => None,
            };
            let parked = match (sealer, sender) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let to = {
                let mut s = self.state();
                let now = s.mono_us;
                let next = s.sleepers.range((now + 1, 0)..).next().map(|((d, _), _)| *d);
                let next = match (next, parked.filter(|&u| u > now)) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                s.mono_us = next.filter(|&d| d < target).unwrap_or(target);
                s.mono_us
            };
            self.inner.now.send_replace(to);
            self.quiesce(0).await;
            if to >= target {
                return;
            }
        }
    }

    /// Wait until the sealer has handled every request and waits on a timer
    /// not yet due, or has finished.
    pub async fn settle(&self) {
        let mut rx = self.inner.sealer.subscribe();
        loop {
            if self.sealer_idle(*rx.borrow_and_update()) {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    fn sealer_idle(&self, p: Park) -> bool {
        let now = self.mono_us();
        let asked = self.inner.asked.load(Ordering::SeqCst);
        let parked = p.until_us.is_some_and(|u| u > now) && p.seen >= asked;
        !p.attached || p.done || parked
    }

    /// Wait until the sender has read `n` response heads.
    pub async fn heads(&self, n: u64) {
        let mut rx = self.inner.sender.subscribe();
        while rx.borrow_and_update().heads < n {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// Wait until the sealer is settled and the sender is done with its
    /// first `answered` requests and waits on a body, a timer not yet due, or
    /// the response to a request already on its connection, or has finished.
    /// Returns the requests the sender has started, less those no connection
    /// was made for; one in flight is the last of them.
    pub async fn quiesce(&self, answered: u64) -> u64 {
        let mut sealer = self.inner.sealer.subscribe();
        let mut sender = self.inner.sender.subscribe();
        loop {
            let s = *sender.borrow_and_update();
            let p = *sealer.borrow_and_update();
            if self.sealer_idle(p) && self.sender_idle(s, answered) {
                return s.requests;
            }
            tokio::select! {
                r = sealer.changed() => if r.is_err() { return s.requests },
                r = sender.changed() => if r.is_err() { return s.requests },
            }
        }
    }

    fn sender_idle(&self, s: SenderPark, answered: u64) -> bool {
        if !s.attached || s.done {
            return true;
        }
        let now = self.mono_us();
        let told = self.inner.told.load(Ordering::SeqCst);
        let kicks = self.inner.kicks.load(Ordering::SeqCst);
        s.finished >= answered
            && match s.wait {
                Wait::Busy => false,
                Wait::Work { seen } => seen.told >= told && seen.kicked >= kicks,
                Wait::Timer { until_us, kicked } => until_us > now && kicked >= kicks,
                Wait::Response { until_us } => until_us > now && s.connecting == 0,
            }
    }

    async fn sleep_until(&self, deadline: Instant) {
        let d = self.mono_of(deadline);
        let id = {
            let mut s = self.state();
            s.next_sleeper += 1;
            let id = s.next_sleeper;
            s.sleepers.insert((d, id), ());
            id
        };
        let _registered = Sleeper { clock: self, key: (d, id) };
        let mut rx = self.inner.now.subscribe();
        loop {
            if *rx.borrow_and_update() >= d {
                return;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

struct Sleeper<'a> {
    clock: &'a TestClock,
    key: (i64, u64),
}

impl Drop for Sleeper<'_> {
    fn drop(&mut self) {
        self.clock.state().sleepers.remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_sleep_ends_when_the_clock_reaches_it() {
        let clock = TestClock::new(1_000_000);
        let c = Clock::Manual(clock.clone());
        let at = clock.instant_at(5_000_000);
        let woke = tokio::spawn(async move { c.sleep_until(at).await });
        tokio::task::yield_now().await;
        clock.advance(Duration::from_secs(4)).await;
        assert!(!woke.is_finished());
        clock.advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(5), woke).await.expect("woke").expect("task");
        assert_eq!(clock.mono_us(), 5_000_000);
        assert_eq!(clock.wall_us(), 6_000_000);
        clock.step_wall(-2_000_000);
        assert_eq!(clock.wall_us(), 4_000_000);
        assert_eq!(clock.mono_us(), 5_000_000);
    }

    #[tokio::test]
    async fn an_advance_stops_at_each_timer_on_the_way() {
        let clock = TestClock::new(0);
        let c = Arc::new(Clock::Manual(clock.clone()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (c2, clock2, seen2) = (Arc::clone(&c), clock.clone(), Arc::clone(&seen));
        c.sealer_started();
        tokio::spawn(async move {
            for i in 1..=3 {
                let deadline = clock2.instant_at(i * 1_000_000);
                c2.sealer_parked(deadline, c2.seal_requests());
                c2.sleep_until(deadline).await;
                seen2.lock().unwrap().push(clock2.mono_us());
            }
            c2.sealer_done();
        });
        clock.advance(Duration::from_secs(10)).await;
        assert_eq!(*seen.lock().unwrap(), vec![1_000_000, 2_000_000, 3_000_000]);
        assert_eq!(clock.mono_us(), 10_000_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_advance_stops_at_a_park_whose_sleep_is_not_yet_polled() {
        let clock = TestClock::new(0);
        let c = Arc::new(Clock::Manual(clock.clone()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (c2, clock2, seen2) = (Arc::clone(&c), clock.clone(), Arc::clone(&seen));
        let (go, gate) = tokio::sync::oneshot::channel::<()>();
        c.sealer_started();
        c.sealer_parked(clock.instant_at(1_000_000), 0);
        tokio::spawn(async move {
            // The first sleep is polled only after the clock has moved.
            let _ = gate.await;
            for i in 1..=3 {
                let deadline = clock2.instant_at(i * 1_000_000);
                if i > 1 {
                    c2.sealer_parked(deadline, c2.seal_requests());
                }
                c2.sleep_until(deadline).await;
                seen2.lock().unwrap().push(clock2.mono_us());
            }
            c2.sealer_done();
        });
        let adv = tokio::spawn({
            let clock = clock.clone();
            async move { clock.advance(Duration::from_secs(10)).await }
        });
        while clock.mono_us() == 0 {
            tokio::task::yield_now().await;
        }
        let _ = go.send(());
        adv.await.expect("advance");
        assert_eq!(*seen.lock().unwrap(), vec![1_000_000, 2_000_000, 3_000_000]);
        assert_eq!(clock.mono_us(), 10_000_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_advance_stops_at_a_sender_park_whose_sleep_is_not_yet_polled() {
        let clock = TestClock::new(0);
        let c = Arc::new(Clock::Manual(clock.clone()));
        let woke = Arc::new(Mutex::new(None));
        let (c2, clock2, woke2) = (Arc::clone(&c), clock.clone(), Arc::clone(&woke));
        let (go, gate) = tokio::sync::oneshot::channel::<()>();
        c.sender_started();
        let deadline = clock.instant_at(1_000_000);
        c.sender_waits_until(deadline, c.sender_wakes());
        tokio::spawn(async move {
            // The retry wait is polled only after the clock has moved.
            let _ = gate.await;
            c2.sleep_until(deadline).await;
            *woke2.lock().unwrap() = Some(clock2.mono_us());
            c2.sender_waits(c2.sender_wakes());
        });
        let adv = tokio::spawn({
            let clock = clock.clone();
            async move { clock.advance(Duration::from_secs(10)).await }
        });
        while clock.mono_us() == 0 {
            tokio::task::yield_now().await;
        }
        let _ = go.send(());
        adv.await.expect("advance");
        assert_eq!(*woke.lock().unwrap(), Some(1_000_000));
        assert_eq!(clock.mono_us(), 10_000_000);
    }

    #[test]
    fn instants_and_mono_times_round_trip() {
        let clock = TestClock::new(0);
        for us in [-3_000_000, -1, 0, 1, 42_000_000] {
            assert_eq!(clock.mono_of(clock.instant_at(us)), us);
        }
    }
}
