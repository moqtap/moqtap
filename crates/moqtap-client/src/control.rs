//! The control stream and endpoint shared by every method of a connection.
//!
//! [`ControlPlane`] holds the endpoint, the control stream's reader and writer,
//! and the observer, and is reached through `&self`. Nothing here spawns a
//! task or reads the wire unless a method is called.
//!
//! Locks, in the only order they may nest: `wire`, then `core`, then the
//! endpoint's own track records. The reader slot, the flusher registry, the
//! observer slot and the terminal error are leaves. `core` runs the endpoint
//! and nothing else; `wire` runs one write and the report of the frame it
//! starts. A per-thread record of which plane holds which lock turns a
//! violation into a panic instead of a deadlock.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};

use crate::transport::{SendStream, Transport, TransportError};

/// INTERNAL_ERROR, the session close code a poisoned plane sends. 0x1 on
/// every draft from 07 through 23.
pub(crate) const INTERNAL_ERROR: u32 = 0x1;

/// The reason phrase a poisoned plane closes the session with.
const POISON_REASON: &[u8] = b"internal error";

/// What a draft's endpoint tells the control plane about its messages, its
/// reader and its observer.
pub(crate) trait ControlEndpoint: Send + 'static {
    /// The draft's control message.
    type Message: Clone + Send + 'static;
    /// What the endpoint's own calls fail with.
    type EndpointError;
    /// The draft's connection error.
    type Error: From<PlaneError> + From<Self::EndpointError> + Send;
    /// The draft's observer event.
    type Event: Send;
    /// The draft's observer trait object.
    type Observer: ?Sized + Send + Sync;
    /// The control stream's framed reader.
    type Reader: Send + 'static;
    /// What the handshake settled that framing depends on, such as a size
    /// limit. Fixed for the session.
    type Limits: Send + Sync + 'static;

    /// The framed bytes of `msg`.
    fn encode(
        limits: &Self::Limits,
        msg: &Self::Message,
        out: &mut Vec<u8>,
    ) -> Result<(), Self::Error>;
    /// Hand `event` to `observer`.
    fn deliver(observer: &Self::Observer, event: Self::Event);
    /// The report of a frame this side is about to write.
    fn sent_event(msg: Self::Message, raw: Vec<u8>) -> Self::Event;
    /// The report of a frame read off the control stream.
    fn received_event(msg: &Self::Message, raw: Vec<u8>) -> Self::Event;
    /// The report of this side closing the session.
    fn closed_event(code: u32, reason: &[u8]) -> Self::Event;
    /// A report that follows a dispatched frame, if any.
    fn dispatched_event(msg: &Self::Message) -> Option<Self::Event>;
    /// Read one whole frame, with its bytes. A dropped read consumes nothing.
    fn read_frame<'a>(
        reader: &'a mut Self::Reader,
        limits: &'a Self::Limits,
    ) -> impl Future<Output = Result<(Self::Message, Vec<u8>), Self::Error>> + Send + 'a;
    /// Judge a received frame against the endpoint's state, after it is
    /// reported and before it is dispatched. An error refuses the frame as a
    /// failed read does.
    fn check_received(&mut self, msg: &Self::Message) -> Result<(), Self::Error> {
        let _ = msg;
        Ok(())
    }
    /// The bytes of the frame the last read refused, if it refused one.
    fn take_refused(reader: &mut Self::Reader) -> Option<Vec<u8>>;
    /// The session close a failed read requires: code and reason.
    fn read_close(err: &Self::Error) -> Option<(u32, String)>;
    /// The session close a refused dispatch requires: code and reason.
    fn dispatch_close(err: &Self::EndpointError) -> Option<(u32, String)>;
    /// The report of a received frame `err` refused, when the fault is the
    /// peer's.
    fn refused_event(err: &Self::Error, raw: Vec<u8>) -> Option<Self::Event>;
}

/// What the plane itself fails with, before a draft names it.
#[derive(Debug, Clone)]
pub(crate) enum PlaneError {
    /// A closure run on the endpoint panicked; the session is closed.
    Poisoned,
    /// Another control read holds the reader.
    ControlReadInProgress,
    /// The reader was taken for good.
    NoControlStream,
    /// The control stream or the session failed or was closed.
    Transport(TransportError),
}

/// A frame's place in the outbound queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Seq(u64);

/// Why [`ControlPlane::take_control_reader`] declined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TakeError {
    /// Another holder has it.
    Taken,
    /// A read holds it.
    ReadInProgress,
}

struct Frame<M> {
    seq: u64,
    bytes: Vec<u8>,
    written: usize,
    /// Moved out when the frame is reported.
    msg: Option<M>,
}

struct Core<E: ControlEndpoint> {
    endpoint: E,
    queue: VecDeque<Frame<E::Message>>,
}

struct Wire<M> {
    stream: SendStream,
    head: Option<Frame<M>>,
    head_reported: bool,
}

enum Slot<R> {
    In(R),
    Reading,
    Out,
}

struct ObserverSlot<E: ControlEndpoint> {
    observer: Option<Arc<E::Observer>>,
    /// Events from before any observer was attached, replayed to the first.
    pending: Vec<E::Event>,
    /// A replay is running; live events wait in `held` behind it.
    replaying: bool,
    held: VecDeque<E::Event>,
}

/// The wakers of every task waiting on the control stream's writer.
///
/// The control stream keeps one waker, and every poll of it is given this
/// one, which wakes them all: a flusher that is dropped or never polled again
/// cannot take the wake-up with it.
#[derive(Default)]
pub(crate) struct Flushers {
    wakers: Mutex<Vec<(u64, Waker)>>,
    next_key: AtomicU64,
}

impl Flushers {
    fn wakers(&self) -> MutexGuard<'_, Vec<(u64, Waker)>> {
        self.wakers.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wake_all(&self) {
        // Woken with the lock released: quinn calls this under its own lock.
        let wakers: Vec<Waker> = self.wakers().iter().map(|(_, w)| w.clone()).collect();
        for waker in wakers {
            waker.wake();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.wakers().len()
    }
}

impl Wake for Flushers {
    fn wake(self: Arc<Self>) {
        self.wake_all();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wake_all();
    }
}

/// One task's entry in [`Flushers`], removed when it is dropped.
struct Registration<'a> {
    flushers: &'a Flushers,
    key: u64,
}

impl<'a> Registration<'a> {
    fn new(flushers: &'a Flushers) -> Self {
        Self { flushers, key: flushers.next_key.fetch_add(1, Ordering::Relaxed) }
    }

    fn register(&self, waker: &Waker) {
        let mut wakers = self.flushers.wakers();
        // A replaced waker is dropped after the lock: its drop may re-enter.
        let _replaced = match wakers.iter_mut().find(|(key, _)| *key == self.key) {
            Some((_, held)) if held.will_wake(waker) => None,
            Some((_, held)) => Some(std::mem::replace(held, waker.clone())),
            None => {
                wakers.push((self.key, waker.clone()));
                None
            }
        };
        drop(wakers);
    }
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut wakers = self.flushers.wakers();
        let removed =
            wakers.iter().position(|(key, _)| *key == self.key).map(|at| wakers.remove(at));
        drop(wakers);
        drop(removed);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lock {
    Core,
    Wire,
}

thread_local! {
    /// The locks this thread holds, by plane.
    static HELD: RefCell<Vec<(usize, Lock)>> = const { RefCell::new(Vec::new()) };
}

/// This thread's hold on one plane's lock, released when dropped.
struct Depth {
    plane: usize,
    lock: Lock,
}

fn holds(plane: usize, lock: Lock) -> bool {
    HELD.try_with(|held| held.borrow().contains(&(plane, lock))).unwrap_or(false)
}

impl Depth {
    fn enter(plane: usize, lock: Lock) -> Self {
        if !std::thread::panicking() {
            match lock {
                Lock::Core => {
                    assert!(
                        !holds(plane, Lock::Core),
                        "the endpoint is already locked on this thread"
                    )
                }
                Lock::Wire => {
                    assert!(
                        !holds(plane, Lock::Wire),
                        "the control writer is already locked on this thread"
                    );
                    assert!(
                        !holds(plane, Lock::Core),
                        "the control writer is locked while the endpoint is"
                    );
                }
            }
        }
        let _ = HELD.try_with(|held| held.borrow_mut().push((plane, lock)));
        Self { plane, lock }
    }
}

impl Drop for Depth {
    fn drop(&mut self) {
        let _ = HELD.try_with(|held| {
            let mut held = held.borrow_mut();
            if let Some(at) = held.iter().rposition(|entry| *entry == (self.plane, self.lock)) {
                held.remove(at);
            }
        });
    }
}

struct CoreGuard<'a, E: ControlEndpoint> {
    plane: &'a ControlPlane<E>,
    guard: Option<MutexGuard<'a, Core<E>>>,
    panicking_at_entry: bool,
    _depth: Depth,
}

impl<E: ControlEndpoint> CoreGuard<'_, E> {
    fn core(&mut self) -> &mut Core<E> {
        self.guard.as_mut().expect("held until dropped")
    }
}

impl<E: ControlEndpoint> Drop for CoreGuard<'_, E> {
    fn drop(&mut self) {
        drop(self.guard.take());
        if std::thread::panicking() && !self.panicking_at_entry {
            self.plane.poison();
        }
    }
}

struct WireGuard<'a, E: ControlEndpoint> {
    plane: &'a ControlPlane<E>,
    guard: Option<MutexGuard<'a, Wire<E::Message>>>,
    panicking_at_entry: bool,
    _depth: Depth,
}

impl<E: ControlEndpoint> Drop for WireGuard<'_, E> {
    fn drop(&mut self) {
        drop(self.guard.take());
        if std::thread::panicking() && !self.panicking_at_entry {
            self.plane.poison();
        }
    }
}

/// The control reader, out of its slot for one read, put back when dropped
/// with whatever it had buffered.
struct ReaderGuard<'a, E: ControlEndpoint> {
    plane: &'a ControlPlane<E>,
    reader: Option<E::Reader>,
}

impl<E: ControlEndpoint> ReaderGuard<'_, E> {
    fn reader(&mut self) -> &mut E::Reader {
        self.reader.as_mut().expect("held until dropped")
    }
}

impl<E: ControlEndpoint> Drop for ReaderGuard<'_, E> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            *self.plane.slot() = Slot::In(reader);
        }
    }
}

/// The control reader, taken for good until dropped.
pub(crate) struct ControlReader<E: ControlEndpoint> {
    plane: Arc<ControlPlane<E>>,
    reader: Option<E::Reader>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl<E: ControlEndpoint> ControlReader<E> {
    /// The reader itself.
    pub(crate) fn reader(&mut self) -> &mut E::Reader {
        self.reader.as_mut().expect("held until dropped")
    }
}

impl<E: ControlEndpoint> Drop for ControlReader<E> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            *self.plane.slot() = Slot::In(reader);
        }
    }
}

static NEXT_PLANE_ID: AtomicUsize = AtomicUsize::new(0);

/// The endpoint, the control stream and the observer of one connection.
pub(crate) struct ControlPlane<E: ControlEndpoint> {
    id: usize,
    reader: Mutex<Slot<E::Reader>>,
    wire: Mutex<Wire<E::Message>>,
    core: Mutex<Core<E>>,
    flushers: Arc<Flushers>,
    observer: Mutex<ObserverSlot<E>>,
    /// Closes the session; the plane writes nothing else on it.
    transport: Transport,
    limits: E::Limits,
    next_seq: AtomicU64,
    /// Every frame with a lower sequence number has been written whole.
    written: AtomicU64,
    /// Bytes queued and not yet written.
    queued: AtomicUsize,
    poisoned: AtomicBool,
    /// The poison's Closed report is owed to the observer.
    poison_unreported: AtomicBool,
    /// This side closed the session; a later close reports nothing.
    closed: AtomicBool,
    terminal: Mutex<Option<PlaneError>>,
}

impl<E: ControlEndpoint> ControlPlane<E> {
    /// A plane over an endpoint whose handshake is done, with `pending` held
    /// for the first observer attached after this.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        endpoint: E,
        send: SendStream,
        reader: E::Reader,
        limits: E::Limits,
        transport: Transport,
        observer: Option<Arc<E::Observer>>,
        pending: Vec<E::Event>,
    ) -> Self {
        Self {
            id: NEXT_PLANE_ID.fetch_add(1, Ordering::Relaxed),
            reader: Mutex::new(Slot::In(reader)),
            wire: Mutex::new(Wire { stream: send, head: None, head_reported: false }),
            core: Mutex::new(Core { endpoint, queue: VecDeque::new() }),
            flushers: Arc::new(Flushers::default()),
            observer: Mutex::new(ObserverSlot {
                observer,
                pending,
                replaying: false,
                held: VecDeque::new(),
            }),
            transport,
            limits,
            next_seq: AtomicU64::new(0),
            written: AtomicU64::new(0),
            queued: AtomicUsize::new(0),
            poisoned: AtomicBool::new(false),
            poison_unreported: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            terminal: Mutex::new(None),
        }
    }

    fn slot(&self) -> MutexGuard<'_, Slot<E::Reader>> {
        self.reader.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_core(&self) -> CoreGuard<'_, E> {
        let depth = Depth::enter(self.id, Lock::Core);
        let panicking_at_entry = std::thread::panicking();
        let guard = self.core.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        CoreGuard { plane: self, guard: Some(guard), panicking_at_entry, _depth: depth }
    }

    fn lock_wire(&self) -> WireGuard<'_, E> {
        let depth = Depth::enter(self.id, Lock::Wire);
        let panicking_at_entry = std::thread::panicking();
        let guard = self.wire.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        WireGuard { plane: self, guard: Some(guard), panicking_at_entry, _depth: depth }
    }

    /// Whether a closure panicked on this plane.
    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }

    /// The error every pending and later flush returns, once there is one.
    fn terminal(&self) -> Option<PlaneError> {
        if self.is_poisoned() {
            return Some(PlaneError::Poisoned);
        }
        self.terminal.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    /// [`Self::terminal`], reporting the poison if it is owed.
    fn terminal_reported(&self) -> Option<PlaneError> {
        self.check_poisoned();
        self.terminal()
    }

    /// Record `err` as terminal unless something already is.
    fn fail(&self, err: PlaneError) {
        let mut terminal = self.terminal.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if terminal.is_none() {
            *terminal = Some(err);
        }
        drop(terminal);
        self.flushers.wake_all();
    }

    /// End the session over a panic under one of the plane's locks. Runs as
    /// the panic unwinds, so its Closed report waits for the next call made
    /// with the endpoint unlocked.
    fn poison(&self) {
        if !self.poisoned.swap(true, Ordering::AcqRel) {
            self.poison_unreported.store(true, Ordering::Release);
            self.transport.close(INTERNAL_ERROR, POISON_REASON);
        }
        self.flushers.wake_all();
    }

    /// Report the poison's close, once, if it is owed and the endpoint is
    /// not locked on this thread.
    fn report_poison(&self) {
        if std::thread::panicking() || holds(self.id, Lock::Core) {
            return;
        }
        if self.poison_unreported.swap(false, Ordering::AcqRel) {
            self.deliver(E::closed_event(INTERNAL_ERROR, POISON_REASON));
        }
    }

    /// [`Self::is_poisoned`], reporting the poison if it is owed.
    fn check_poisoned(&self) -> bool {
        let poisoned = self.is_poisoned();
        if poisoned {
            self.report_poison();
        }
        poisoned
    }

    /// Run `f` on the endpoint.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut E) -> R) -> Result<R, PlaneError> {
        if self.check_poisoned() {
            return Err(PlaneError::Poisoned);
        }
        let mut core = self.lock_core();
        Ok(f(&mut core.core().endpoint))
    }

    /// Run `f` on the endpoint from a `Drop`. Skipped, and never panics,
    /// when the plane is poisoned or this thread holds the endpoint already.
    #[cfg_attr(
        not(any(
            feature = "draft16",
            feature = "draft17",
            feature = "draft18",
            feature = "draft19",
            feature = "draft20",
            feature = "draft21",
            feature = "draft22",
            feature = "draft23"
        )),
        allow(dead_code)
    )]
    pub(crate) fn try_with<R>(&self, f: impl FnOnce(&mut E) -> R) -> Option<R> {
        if self.is_poisoned() || holds(self.id, Lock::Core) {
            return None;
        }
        let mut core = self.lock_core();
        Some(f(&mut core.core().endpoint))
    }

    /// Run `f` on the endpoint as it is, poisoned or not.
    pub(crate) fn with_recovered<R>(&self, f: impl FnOnce(&mut E) -> R) -> R {
        let mut core = self.lock_core();
        f(&mut core.core().endpoint)
    }

    /// Run `f` and queue the frame it returns, in one critical section.
    #[cfg_attr(
        not(any(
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
        )),
        allow(dead_code)
    )]
    pub(crate) fn request<T>(
        &self,
        f: impl FnOnce(&mut E) -> Result<(T, E::Message), E::EndpointError>,
    ) -> Result<(T, Seq), E::Error> {
        let (value, seq) = self.request_all(|ep| f(ep).map(|(value, msg)| (value, vec![msg])))?;
        Ok((value, seq.expect("one frame was queued")))
    }

    /// [`Self::request`] for an endpoint call that returns only the frame.
    #[cfg_attr(
        not(any(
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
        )),
        allow(dead_code)
    )]
    pub(crate) fn answer(
        &self,
        f: impl FnOnce(&mut E) -> Result<E::Message, E::EndpointError>,
    ) -> Result<Seq, E::Error> {
        self.request(|ep| f(ep).map(|msg| ((), msg))).map(|((), seq)| seq)
    }

    /// [`Self::request`] for any number of frames, queued in order. The
    /// sequence number is the last frame's.
    pub(crate) fn request_all<T>(
        &self,
        f: impl FnOnce(&mut E) -> Result<(T, Vec<E::Message>), E::EndpointError>,
    ) -> Result<(T, Option<Seq>), E::Error> {
        if let Some(err) = self.terminal_reported() {
            return Err(err.into());
        }
        let (value, queued) = {
            let mut guard = self.lock_core();
            let core = guard.core();
            let (value, msgs) = f(&mut core.endpoint)?;
            let mut queued = Ok(None);
            for msg in msgs {
                match self.enqueue(core, msg) {
                    Ok(seq) => queued = Ok(Some(seq)),
                    Err(err) => {
                        queued = Err(err);
                        break;
                    }
                }
            }
            (value, queued)
        };
        // Frames before a refused one are queued, and someone must write them.
        self.flushers.wake_all();
        Ok((value, queued?))
    }

    /// Queue a frame with no endpoint call.
    pub(crate) fn push(&self, msg: E::Message) -> Result<Seq, E::Error> {
        if let Some(err) = self.terminal_reported() {
            return Err(err.into());
        }
        let seq = {
            let mut guard = self.lock_core();
            self.enqueue(guard.core(), msg)?
        };
        self.flushers.wake_all();
        Ok(seq)
    }

    fn enqueue(&self, core: &mut Core<E>, msg: E::Message) -> Result<Seq, E::Error> {
        let mut bytes = Vec::new();
        E::encode(&self.limits, &msg, &mut bytes)?;
        let seq = self.next_seq.fetch_add(1, Ordering::AcqRel);
        self.queued.fetch_add(bytes.len(), Ordering::AcqRel);
        core.queue.push_back(Frame { seq, bytes, written: 0, msg: Some(msg) });
        Ok(Seq(seq))
    }

    /// Bytes queued and not yet written.
    pub(crate) fn queued(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }

    /// Poll the writer once, with the shared waker. Returns the bytes still
    /// queued.
    #[cfg_attr(
        not(any(
            feature = "draft12",
            feature = "draft13",
            feature = "draft14",
            feature = "draft15",
            feature = "draft16"
        )),
        allow(dead_code)
    )]
    pub(crate) fn try_flush(&self) -> usize {
        self.check_poisoned();
        self.poll_writer();
        self.queued()
    }

    /// Lock the writer and write until the queue is empty, the stream will
    /// take no more, or the session has failed.
    fn poll_writer(&self) {
        let mut guard = self.lock_wire();
        let wire: &mut Wire<E::Message> = guard.guard.as_mut().expect("held until dropped");
        let waker = Waker::from(self.flushers.clone());
        let mut cx = Context::from_waker(&waker);
        loop {
            if self.terminal().is_some() {
                return;
            }
            if wire.head.is_none() {
                let next = self.lock_core().core().queue.pop_front();
                match next {
                    Some(frame) => {
                        wire.head = Some(frame);
                        wire.head_reported = false;
                    }
                    None => return,
                }
            }
            let head = wire.head.as_mut().expect("set above");
            if !wire.head_reported {
                // Reported before its first byte is offered, so the report
                // precedes any answer the peer can send.
                wire.head_reported = true;
                if let Some(msg) = head.msg.take() {
                    if self.has_observer() {
                        self.emit(E::sent_event(msg, head.bytes.clone()));
                    }
                }
            }
            match wire.stream.poll_write(&mut cx, &head.bytes[head.written..]) {
                Poll::Ready(Ok(n)) => {
                    head.written += n;
                    self.queued.fetch_sub(n, Ordering::AcqRel);
                    if head.written == head.bytes.len() {
                        self.written.store(head.seq + 1, Ordering::Release);
                        wire.head = None;
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.fail(PlaneError::Transport(e));
                    return;
                }
                Poll::Pending => return,
            }
        }
    }

    /// Wait until `done` returns true, flushing while it does not.
    async fn flush_until(&self, done: impl Fn() -> bool) -> Result<(), E::Error> {
        let registration = Registration::new(&self.flushers);
        poll_fn(|cx| {
            if self.check_poisoned() {
                return Poll::Ready(Err(PlaneError::Poisoned.into()));
            }
            if done() {
                return Poll::Ready(Ok(()));
            }
            if let Some(err) = self.terminal() {
                return Poll::Ready(Err(err.into()));
            }
            registration.register(cx.waker());
            self.poll_writer();
            if done() {
                return Poll::Ready(Ok(()));
            }
            if let Some(err) = self.terminal_reported() {
                return Poll::Ready(Err(err.into()));
            }
            Poll::Pending
        })
        .await
    }

    /// Wait until frame `seq` has been written. Cancel-safe: the frame stays
    /// queued for whoever flushes next.
    pub(crate) async fn flushed(&self, seq: Seq) -> Result<(), E::Error> {
        self.flush_until(|| self.written.load(Ordering::Acquire) > seq.0).await
    }

    /// Wait until every frame queued before this call has been written.
    pub(crate) async fn flushed_all(&self) -> Result<(), E::Error> {
        let target = self.next_seq.load(Ordering::Acquire);
        self.flush_until(|| self.written.load(Ordering::Acquire) >= target).await
    }

    /// Await `fut`, writing queued frames while it is pending.
    pub(crate) async fn driving<F: Future>(&self, fut: F) -> F::Output {
        let mut fut = pin!(fut);
        let registration = Registration::new(&self.flushers);
        poll_fn(|cx| {
            registration.register(cx.waker());
            // Written first, so a future that is ready at once still flushes.
            if self.queued() > 0 && self.terminal().is_none() {
                self.poll_writer();
            }
            fut.as_mut().poll(cx)
        })
        .await
    }

    fn take_reader(&self) -> Result<ReaderGuard<'_, E>, PlaneError> {
        let mut slot = self.slot();
        match std::mem::replace(&mut *slot, Slot::Reading) {
            Slot::In(reader) => Ok(ReaderGuard { plane: self, reader: Some(reader) }),
            Slot::Reading => Err(PlaneError::ControlReadInProgress),
            Slot::Out => {
                *slot = Slot::Out;
                Err(PlaneError::NoControlStream)
            }
        }
    }

    /// Take the reader out of the plane until the returned holder is dropped.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn take_control_reader(self: &Arc<Self>) -> Result<ControlReader<E>, TakeError> {
        let mut slot = self.slot();
        match std::mem::replace(&mut *slot, Slot::Out) {
            Slot::In(reader) => Ok(ControlReader { plane: self.clone(), reader: Some(reader) }),
            Slot::Reading => {
                *slot = Slot::Reading;
                Err(TakeError::ReadInProgress)
            }
            Slot::Out => Err(TakeError::Taken),
        }
    }

    /// Read one frame, report it, check it and run `dispatch` on it in one
    /// endpoint call, and on a refusal close the session and report the
    /// refusal after the endpoint is released. The reader is held until all of that is done, so frames are
    /// reported and dispatched in arrival order.
    pub(crate) async fn read<R>(
        &self,
        dispatch: impl FnOnce(&mut E, &E::Message) -> Result<R, E::EndpointError>,
    ) -> Result<(E::Message, R), E::Error> {
        self.read_with(Some(dispatch)).await.map(|(msg, value)| (msg, value.expect("dispatched")))
    }

    /// [`Self::read`] with no dispatch: the frame is read, reported and
    /// checked, and nothing else moves the endpoint.
    pub(crate) async fn read_undispatched(&self) -> Result<E::Message, E::Error> {
        type NoDispatch<E> = fn(
            &mut E,
            &<E as ControlEndpoint>::Message,
        ) -> Result<(), <E as ControlEndpoint>::EndpointError>;
        self.read_with(None::<NoDispatch<E>>).await.map(|(msg, _)| msg)
    }

    async fn read_with<R>(
        &self,
        dispatch: Option<impl FnOnce(&mut E, &E::Message) -> Result<R, E::EndpointError>>,
    ) -> Result<(E::Message, Option<R>), E::Error> {
        if self.check_poisoned() {
            return Err(PlaneError::Poisoned.into());
        }
        let mut reader = self.take_reader()?;
        let (msg, raw) = match self.driving(E::read_frame(reader.reader(), &self.limits)).await {
            Ok(read) => read,
            Err(err) => {
                let raw = E::take_refused(reader.reader());
                if let Some((code, reason)) = E::read_close(&err) {
                    self.close(code, reason.as_bytes());
                }
                if let Some(event) = raw.and_then(|raw| E::refused_event(&err, raw)) {
                    self.emit(event);
                }
                return Err(err);
            }
        };
        if self.has_observer() {
            self.emit(E::received_event(&msg, raw.clone()));
        }
        enum Refusal<C, D> {
            Checked(C),
            Dispatched(D),
        }
        // The check and the dispatch see one state of the endpoint.
        let outcome = self.with(|ep| {
            ep.check_received(&msg).map_err(Refusal::Checked)?;
            match dispatch {
                Some(dispatch) => dispatch(ep, &msg).map(Some).map_err(Refusal::Dispatched),
                None => Ok(None),
            }
        })?;
        match outcome {
            Ok(None) => Ok((msg, None)),
            Ok(Some(value)) => {
                if let Some(event) = E::dispatched_event(&msg) {
                    self.emit(event);
                }
                Ok((msg, Some(value)))
            }
            Err(Refusal::Checked(err)) => {
                if let Some((code, reason)) = E::read_close(&err) {
                    self.close(code, reason.as_bytes());
                }
                if let Some(event) = E::refused_event(&err, raw) {
                    self.emit(event);
                }
                Err(err)
            }
            Err(Refusal::Dispatched(refused)) => {
                if let Some((code, reason)) = E::dispatch_close(&refused) {
                    self.close(code, reason.as_bytes());
                }
                let err = E::Error::from(refused);
                if let Some(event) = E::refused_event(&err, raw) {
                    self.emit(event);
                }
                Err(err)
            }
        }
    }

    fn observer_slot(&self) -> MutexGuard<'_, ObserverSlot<E>> {
        self.observer.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether an observer is attached.
    pub(crate) fn has_observer(&self) -> bool {
        self.observer_slot().observer.is_some()
    }

    /// Report `event` to the observer, if one is attached. Never under the
    /// endpoint lock.
    pub(crate) fn emit(&self, event: E::Event) {
        if !std::thread::panicking() {
            assert!(
                !holds(self.id, Lock::Core),
                "an event is reported while the endpoint is locked"
            );
        }
        self.report_poison();
        self.deliver(event);
    }

    /// Hand `event` to the observer, or hold it behind a running replay.
    fn deliver(&self, event: E::Event) {
        let observer = {
            let mut slot = self.observer_slot();
            if slot.replaying {
                slot.held.push_back(event);
                return;
            }
            slot.observer.clone()
        };
        if let Some(observer) = observer {
            E::deliver(&observer, event);
        }
    }

    /// Attach `observer`, replaying the events held for the first one before
    /// any reported after this call began.
    pub(crate) fn set_observer(&self, observer: Arc<E::Observer>) {
        {
            let mut slot = self.observer_slot();
            slot.observer = Some(observer);
            if slot.replaying || slot.pending.is_empty() {
                return;
            }
            let pending = std::mem::take(&mut slot.pending);
            slot.held.extend(pending);
            slot.replaying = true;
        }
        // An observer that panics mid-replay must not leave live events held.
        struct EndReplay<'a, E: ControlEndpoint>(&'a ControlPlane<E>);
        impl<E: ControlEndpoint> Drop for EndReplay<'_, E> {
            fn drop(&mut self) {
                self.0.observer_slot().replaying = false;
            }
        }
        let _end = EndReplay(self);
        loop {
            let (observer, event) = {
                let mut slot = self.observer_slot();
                let Some(event) = slot.held.pop_front() else {
                    slot.replaying = false;
                    return;
                };
                (slot.observer.clone(), event)
            };
            if let Some(observer) = observer {
                E::deliver(&observer, event);
            }
        }
    }

    /// Detach the observer.
    pub(crate) fn clear_observer(&self) {
        self.observer_slot().observer = None;
    }

    /// Close the session with `code`. Never under the endpoint or writer
    /// lock.
    pub(crate) fn close(&self, code: u32, reason: &[u8]) {
        if !std::thread::panicking() {
            assert!(
                !holds(self.id, Lock::Core) && !holds(self.id, Lock::Wire),
                "the session is closed while the endpoint or the control writer is locked"
            );
        }
        self.fail(PlaneError::Transport(TransportError::from(quinn::WriteError::ConnectionLost(
            quinn::ConnectionError::LocallyClosed,
        ))));
        // Once the session has ended, the wire carried the first close.
        if self.check_poisoned() || self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.emit(E::closed_event(code, reason));
        self.transport.close(code, reason);
    }

    #[cfg(test)]
    fn flusher_count(&self) -> usize {
        self.flushers.len()
    }
}

#[cfg(test)]
mod tests;
