//! Unidirectional streams taken off the transport and not yet handed out.
//!
//! One queue per connection, ordered by the stamp each stream got when it
//! was accepted. An accept takes the lowest stamp whose kind it may hand
//! out, holds the stream in a [`Held`] while it reads the type and header,
//! and a [`Held`] dropped before that is done puts the stream back with its
//! stamp, its kind and its buffered bytes. Every insert wakes the accepts
//! waiting on the transport, so a stream another accept put back is not left
//! behind a transport that will deliver nothing more.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::task::Waker;

/// Which accepts may hand a parked stream out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Known not to be a fetch stream.
    Data,
    /// Known to be a fetch stream.
    Fetch,
    /// A fetch stream the caller gave to `set_aside_fetch_stream`.
    SetAside,
    /// Type not read yet.
    Unread,
}

/// What `accept_data_stream` drains. Never a set-aside stream: the caller
/// set it aside for the fetch accepts.
pub(crate) const DATA_STREAM: &[Kind] = &[Kind::Data, Kind::Fetch, Kind::Unread];
/// What `accept_subgroup_stream` drains.
pub(crate) const SUBGROUP: &[Kind] = &[Kind::Data, Kind::Unread];
/// What `accept_fetch_stream` and `accept_fill_stream` drain.
pub(crate) const FETCH: &[Kind] = &[Kind::Fetch, Kind::SetAside, Kind::Unread];

/// A stream in the queue.
pub(crate) struct Parked<S> {
    /// Its place in the order the connection took streams off the transport.
    pub(crate) stamp: usize,
    pub(crate) kind: Kind,
    pub(crate) stream: S,
}

struct Inner<S> {
    entries: VecDeque<Parked<S>>,
    waiters: Vec<(u64, Waker)>,
}

/// The queue.
pub(crate) struct Park<S> {
    inner: Mutex<Inner<S>>,
    next_key: AtomicU64,
}

impl<S> Default for Park<S> {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner { entries: VecDeque::new(), waiters: Vec::new() }),
            next_key: AtomicU64::new(0),
        }
    }
}

impl<S> Park<S> {
    fn inner(&self) -> MutexGuard<'_, Inner<S>> {
        // Every mutation is one insert or one remove, so a poisoned queue is
        // still a valid one.
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Put `parked` in stamp order and wake every waiting accept.
    pub(crate) fn insert(&self, parked: Parked<S>) {
        let wakers: Vec<Waker> = {
            let mut inner = self.inner();
            let at = inner.entries.partition_point(|p| p.stamp < parked.stamp);
            inner.entries.insert(at, parked);
            inner.waiters.iter().map(|(_, w)| w.clone()).collect()
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// Take the lowest-stamped stream whose kind is in `kinds`.
    pub(crate) fn take(&self, kinds: &[Kind]) -> Option<Parked<S>> {
        let mut inner = self.inner();
        let at = inner.entries.iter().position(|p| kinds.contains(&p.kind))?;
        inner.entries.remove(at)
    }

    /// How many streams are queued.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn len(&self) -> usize {
        self.inner().entries.len()
    }

    /// Hold `parked`, to be put back if the holder is dropped.
    pub(crate) fn hold(&self, parked: Parked<S>) -> Held<'_, S> {
        Held { park: self, entry: Some(parked) }
    }

    /// A place on the list of accepts an insert wakes.
    pub(crate) fn waiter(&self) -> Waiter<'_, S> {
        Waiter { park: self, key: self.next_key.fetch_add(1, Ordering::Relaxed) }
    }

    #[cfg(test)]
    fn waiter_count(&self) -> usize {
        self.inner().waiters.len()
    }
}

/// A stream an accept is working on. Dropped, it goes back to the queue.
pub(crate) struct Held<'a, S> {
    park: &'a Park<S>,
    entry: Option<Parked<S>>,
}

impl<S> Held<'_, S> {
    fn entry(&mut self) -> &mut Parked<S> {
        self.entry.as_mut().expect("held until released")
    }

    /// The stream.
    pub(crate) fn stream(&mut self) -> &mut S {
        &mut self.entry().stream
    }

    /// Its kind.
    pub(crate) fn kind(&self) -> Kind {
        self.entry.as_ref().expect("held until released").kind
    }

    /// Record what the accept learned about the stream.
    pub(crate) fn set_kind(&mut self, kind: Kind) {
        self.entry().kind = kind;
    }

    /// Keep the stream: it is handed out, or dropped with an error.
    pub(crate) fn release(mut self) -> Parked<S> {
        self.entry.take().expect("held until released")
    }
}

impl<S> Drop for Held<'_, S> {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            self.park.insert(entry);
        }
    }
}

/// An accept's entry on the waiter list, removed when dropped.
pub(crate) struct Waiter<'a, S> {
    park: &'a Park<S>,
    key: u64,
}

impl<S> Waiter<'_, S> {
    /// Be woken by the next insert. Replaces the waker only when it would
    /// wake a different task.
    pub(crate) fn register(&self, waker: &Waker) {
        let mut inner = self.park.inner();
        // A replaced waker is dropped after the lock: its drop may re-enter.
        let _replaced = match inner.waiters.iter_mut().find(|(key, _)| *key == self.key) {
            Some((_, held)) if held.will_wake(waker) => None,
            Some((_, held)) => Some(std::mem::replace(held, waker.clone())),
            None => {
                inner.waiters.push((self.key, waker.clone()));
                None
            }
        };
        drop(inner);
    }
}

impl<S> Drop for Waiter<'_, S> {
    fn drop(&mut self) {
        let mut inner = self.park.inner();
        let at = inner.waiters.iter().position(|(key, _)| *key == self.key);
        let removed = at.map(|at| inner.waiters.remove(at));
        drop(inner);
        drop(removed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use std::task::Wake;

    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A waker that drops a waiter when it is dropped.
    struct DropsOnDrop(Option<Waiter<'static, usize>>);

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

    /// Run `f` on its own thread and fail if it does not finish.
    fn finishes(f: impl FnOnce() + Send + 'static) {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            let _ = done.send(());
        });
        finished.recv_timeout(std::time::Duration::from_secs(5)).expect("deadlocked or panicked");
    }

    fn reentrant_waker(park: &'static Park<usize>) -> Waker {
        Waker::from(Arc::new(DropsOnDrop(Some(park.waiter()))))
    }

    #[test]
    fn a_replaced_waker_that_reenters_the_queue_when_dropped_does_not_deadlock() {
        finishes(|| {
            let park: &'static Park<usize> = Box::leak(Box::default());
            let waiting = park.waiter();
            waiting.register(&reentrant_waker(park));
            waiting.register(Waker::noop());
            assert_eq!(park.waiter_count(), 1);
        });
    }

    #[test]
    fn a_removed_waker_that_reenters_the_queue_when_dropped_does_not_deadlock() {
        finishes(|| {
            let park: &'static Park<usize> = Box::leak(Box::default());
            let waiting = park.waiter();
            waiting.register(&reentrant_waker(park));
            drop(waiting);
            assert_eq!(park.waiter_count(), 0);
        });
    }

    fn parked(stamp: usize, kind: Kind) -> Parked<usize> {
        Parked { stamp, kind, stream: stamp }
    }

    #[test]
    fn each_accept_takes_the_lowest_stamp_it_may() {
        let park = Park::default();
        park.insert(parked(3, Kind::Data));
        park.insert(parked(1, Kind::SetAside));
        park.insert(parked(2, Kind::Fetch));
        park.insert(parked(0, Kind::Unread));
        assert_eq!(park.take(SUBGROUP).map(|p| p.stamp), Some(0));
        assert_eq!(park.take(SUBGROUP).map(|p| p.stamp), Some(3));
        assert!(park.take(SUBGROUP).is_none());
        assert_eq!(park.take(FETCH).map(|p| p.stamp), Some(1));
        assert_eq!(park.take(FETCH).map(|p| p.stamp), Some(2));
        assert_eq!(park.len(), 0);
    }

    #[test]
    fn a_data_stream_accept_never_takes_a_set_aside_stream() {
        let park = Park::default();
        park.insert(parked(0, Kind::SetAside));
        assert!(park.take(DATA_STREAM).is_none());
        park.insert(parked(1, Kind::Fetch));
        assert_eq!(park.take(DATA_STREAM).map(|p| p.stamp), Some(1));
    }

    #[test]
    fn a_dropped_hold_puts_the_stream_back_with_its_stamp_and_kind() {
        let park = Park::default();
        park.insert(parked(4, Kind::Unread));
        park.insert(parked(9, Kind::Data));
        let mut held = park.hold(park.take(SUBGROUP).unwrap());
        held.set_kind(Kind::Fetch);
        drop(held);
        assert!(park.take(SUBGROUP).is_some_and(|p| p.stamp == 9));
        let back = park.take(FETCH).unwrap();
        assert_eq!((back.stamp, back.kind), (4, Kind::Fetch));
    }

    #[test]
    fn a_released_hold_puts_nothing_back() {
        let park = Park::default();
        park.insert(parked(0, Kind::Data));
        let held = park.hold(park.take(SUBGROUP).unwrap());
        assert_eq!(held.release().stream, 0);
        assert_eq!(park.len(), 0);
    }

    #[test]
    fn an_insert_wakes_every_waiter_and_a_dropped_waiter_is_forgotten() {
        let park: Park<usize> = Park::default();
        let a = Arc::new(Count(AtomicUsize::new(0)));
        let b = Arc::new(Count(AtomicUsize::new(0)));
        let first = park.waiter();
        let second = park.waiter();
        first.register(&Waker::from(a.clone()));
        first.register(&Waker::from(a.clone()));
        second.register(&Waker::from(b.clone()));
        assert_eq!(park.waiter_count(), 2);
        park.insert(parked(0, Kind::Data));
        assert_eq!(a.0.load(Ordering::SeqCst), 1);
        assert_eq!(b.0.load(Ordering::SeqCst), 1);
        drop(second);
        assert_eq!(park.waiter_count(), 1);
        drop(park.hold(park.take(SUBGROUP).unwrap()));
        assert_eq!(a.0.load(Ordering::SeqCst), 2);
        assert_eq!(b.0.load(Ordering::SeqCst), 1);
        drop(first);
        assert_eq!(park.waiter_count(), 0);
    }
}
