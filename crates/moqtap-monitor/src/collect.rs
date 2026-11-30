//! What the producer reports, held until the next seal: per interval, an
//! open run per flow `(connection, track, group, subgroup)`, the runs that
//! ended, marks, events, pacing and group facts.
//!
//! An interval is cut (sealed) at the timer, at a clock break, and before it
//! would outgrow one body: the byte seal, the flow cap, or a body's
//! connection or track cap. Nothing is dropped for being late or old; the
//! few bounds that refuse input are named below.

#![allow(
    clippy::mutable_key_type,
    reason = "a track hashes by its key and compares by its name bytes, not by its atomics"
)]

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::hist::key_of;
use crate::wire::bound;
use crate::wire::{
    leb_len, zigzag_len, EventKind, MarkKind, Track, DT_QUANTUM_US, MAX_BODY_CONNS,
    MAX_BODY_TRACKS, MAX_CONN_ORDINAL, MAX_FULL_NAME_BYTES, MAX_NAMESPACE_FIELDS, MAX_SAFE_INTEGER,
    MAX_VARINT_ID,
};

/// Relay connections open at once.
pub(crate) const MAX_CONNECTIONS: usize = 256;
/// Distinct tracks one connection may report over its life.
pub(crate) const MAX_TRACKS_PER_CONNECTION: usize = 1024;
/// Open runs in one interval; past it the interval is sealed early.
pub(crate) const MAX_FLOWS: usize = 4096;
/// Events and marks one interval holds; past it they are dropped and counted.
const MAX_FACTS: usize = 10_000;

pub(crate) type TrackRef = Arc<Track>;

/// A flow: the unit a run belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Flow {
    pub c: u64,
    pub track: TrackRef,
    pub g: u64,
    pub sub: Option<u64>,
}

#[derive(Clone, Debug)]
pub(crate) struct Run {
    /// Creation order within the interval, shared with [`Clear`]s.
    pub order: u64,
    pub flow: Flow,
    pub ids: Vec<u64>,
    pub times: Vec<i64>,
    /// Each object's end, device mono µs.
    pub ends: Vec<i64>,
    /// Each object's payload bytes.
    pub sizes: Vec<u64>,
    pub b: u64,
    pub gs: bool,
    pub fo: bool,
    pub eog: bool,
    /// Some id is not one past the one before, so every id is written.
    pub xid: bool,
}

/// A point after which a flow's next run continues nothing.
#[derive(Clone, Debug)]
pub(crate) enum Clear {
    Track(u64, TrackRef),
    Conn(u64),
}

#[derive(Clone, Debug)]
pub(crate) struct Mark {
    pub c: u64,
    pub track: TrackRef,
    pub kind: MarkKind,
    pub g: u64,
    pub o: u64,
    pub n: u64,
    pub t: i64,
}

#[derive(Clone, Debug)]
pub(crate) struct Event {
    pub c: u64,
    pub track: Option<TrackRef>,
    pub e: EventKind,
    pub code: Option<u64>,
    pub at_us: i64,
}

#[derive(Clone, Debug)]
pub(crate) struct ConnInfo {
    pub origin: String,
    pub draft: Option<u64>,
}

/// A track's distinct groups in one interval.
#[derive(Clone, Debug, Default)]
pub(crate) struct TrackGroups {
    pub groups: BTreeSet<u64>,
    /// First and last handoff.
    pub span: Option<(i64, i64)>,
    /// The LEB bytes `xg` would take if every group were excluded.
    xg_leb: usize,
}

impl TrackGroups {
    /// The LEB bytes `g` adds to `xg_leb`: only the gaps beside it change.
    fn xg_added(&self, g: u64) -> usize {
        if self.groups.contains(&g) {
            return 0;
        }
        let gap = |a: u64, b: u64| leb_len(b - a - 1);
        let below = self.groups.range(..g).next_back().copied();
        let above = self.groups.range(g..).next().copied();
        match (below, above) {
            (None, None) => leb_len(g),
            (None, Some(s)) => leb_len(g) + gap(g, s) - leb_len(s),
            (Some(p), None) => gap(p, g),
            (Some(p), Some(s)) => gap(p, g) + gap(g, s) - gap(p, s),
        }
    }

    fn add(&mut self, g: u64) {
        self.xg_leb += self.xg_added(g);
        self.groups.insert(g);
    }
}

/// Gaps by bucket key: before a `starts_group` object, and before the others.
#[derive(Clone, Debug, Default)]
pub(crate) struct Pace {
    pub first: BTreeMap<u32, u64>,
    pub later: BTreeMap<u32, u64>,
}

/// One sealed interval, ready to pack.
#[derive(Debug)]
pub(crate) struct Interval {
    pub from_us: i64,
    pub through_us: i64,
    pub epoch: u64,
    pub is_final: bool,
    pub runs: Vec<Run>,
    pub clears: Vec<(u64, Clear)>,
    pub marks: Vec<Mark>,
    pub events: Vec<Event>,
    pub pace: HashMap<(u64, TrackRef), Pace>,
    pub gdec: HashMap<(u64, TrackRef), u64>,
    pub groups: HashMap<TrackRef, TrackGroups>,
    /// The connections the interval references.
    pub conns: BTreeMap<u64, ConnInfo>,
    /// The tracks the body lists, in order.
    pub tracks: Vec<TrackRef>,
    pub dropped_records: u64,
}

/// The interval being collected.
#[derive(Clone, Debug)]
struct Open {
    from_us: i64,
    epoch: u64,
    order: u64,
    open: HashMap<Flow, Run>,
    runs: Vec<Run>,
    clears: Vec<(u64, Clear)>,
    marks: Vec<Mark>,
    events: Vec<Event>,
    pace: HashMap<(u64, TrackRef), Pace>,
    gdec: HashMap<(u64, TrackRef), u64>,
    groups: HashMap<TrackRef, TrackGroups>,
    conns: BTreeMap<u64, ConnInfo>,
    tracks: Vec<TrackRef>,
    listed: HashSet<TrackRef>,
    dropped_records: u64,
    /// The group of each track's latest run, and the latest run's first
    /// time: what the next run's are written against.
    last_g: HashMap<TrackRef, u64>,
    last_t0: i64,
    /// The most bytes the body's frames take before compression.
    bytes: usize,
    /// The track list's part of `bytes`.
    list_bytes: usize,
    sampled: bool,
}

impl Open {
    /// `fixed`: what every body holds, [`bound::fixed`].
    fn new(from_us: i64, epoch: u64, active: Vec<TrackRef>, sampled: bool, fixed: usize) -> Self {
        let mut o = Open {
            from_us,
            epoch,
            order: 0,
            open: HashMap::new(),
            runs: Vec::new(),
            clears: Vec::new(),
            marks: Vec::new(),
            events: Vec::new(),
            pace: HashMap::new(),
            gdec: HashMap::new(),
            groups: HashMap::new(),
            conns: BTreeMap::new(),
            tracks: Vec::new(),
            listed: HashSet::new(),
            dropped_records: 0,
            last_g: HashMap::new(),
            last_t0: from_us,
            bytes: fixed,
            list_bytes: 0,
            sampled,
        };
        for t in active {
            o.list(&t);
        }
        o
    }

    fn list(&mut self, t: &TrackRef) {
        if self.listed.insert(Arc::clone(t)) {
            let cost = bound::track(t, self.sampled);
            self.bytes += cost;
            self.list_bytes += cost;
            self.tracks.push(Arc::clone(t));
        }
    }

    /// Price the track list again: a track whose names ingest has since
    /// accepted in a body is listed by its key alone.
    fn reprice_tracks(&mut self) {
        let list = self.tracks.iter().map(|t| bound::track(t, self.sampled)).sum::<usize>();
        self.bytes = self.bytes - self.list_bytes + list;
        self.list_bytes = list;
    }

    fn has_facts(&self) -> bool {
        !(self.open.is_empty()
            && self.runs.is_empty()
            && self.marks.is_empty()
            && self.events.is_empty())
    }

    fn next_order(&mut self) -> u64 {
        self.order += 1;
        self.order
    }

    fn end_runs(&mut self, keep: impl Fn(&Flow) -> bool) {
        let ended: Vec<Flow> = self.open.keys().filter(|f| !keep(f)).cloned().collect();
        for f in ended {
            if let Some(r) = self.open.remove(&f) {
                self.runs.push(r);
            }
        }
    }

    fn seal(mut self, through_us: i64, is_final: bool) -> Interval {
        self.end_runs(|_| false);
        self.runs.sort_by_key(|r| r.order);
        Interval {
            from_us: self.from_us,
            through_us: through_us.max(self.from_us),
            epoch: self.epoch,
            is_final,
            runs: self.runs,
            clears: self.clears,
            marks: self.marks,
            events: self.events,
            pace: self.pace,
            gdec: self.gdec,
            groups: self.groups,
            conns: self.conns,
            tracks: self.tracks,
            dropped_records: self.dropped_records,
        }
    }
}

#[derive(Debug, Default)]
struct Pair {
    last_at: Option<i64>,
    last_group: Option<u64>,
}

#[derive(Debug)]
struct Conn {
    info: ConnInfo,
    active: HashSet<TrackRef>,
    pairs: HashMap<TrackRef, Pair>,
}

/// Why a call was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    Input,
    Closed,
}

/// What a report asks of the sealer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wake {
    No,
    Seal,
}

/// One object as the integrator reported it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Handoff {
    pub g: u64,
    pub sub: Option<u64>,
    pub o: u64,
    pub size: u64,
    pub starts_group: bool,
    pub opens_subgroup: bool,
    pub ends_group: bool,
}

#[derive(Debug)]
pub(crate) struct Collector {
    conns: BTreeMap<u64, Conn>,
    next_conn: u64,
    /// Tracks by a hash of their name parts.
    names: HashMap<u64, Vec<TrackRef>>,
    /// Connections each track is active on.
    active: HashMap<TrackRef, usize>,
    cur: Open,
    /// Sealed intervals waiting for the sealer.
    pub cuts: VecDeque<Interval>,
    pub epoch: u64,
    pub rejected: u64,
    pub stopped: bool,
    /// A clock break was seen: a clock exchange is due.
    pub probe_due: bool,
    breaks: crate::clock::BreakCheck,
    /// Mono µs of the latest call.
    last_mono: i64,
    /// A sampling target is set: bodies may carry `smp` and `xg`.
    sampled: bool,
    /// The most frame bytes a body may hold.
    budget: usize,
    /// What every body holds, [`bound::fixed`].
    fixed: usize,
}

impl Collector {
    pub(crate) fn new(sampled: bool) -> Self {
        Collector {
            conns: BTreeMap::new(),
            next_conn: 0,
            names: HashMap::new(),
            active: HashMap::new(),
            cur: Open::new(0, 0, Vec::new(), sampled, bound::fixed(sampled)),
            fixed: bound::fixed(sampled),
            sampled,
            budget: bound::frames_budget(),
            cuts: VecDeque::new(),
            epoch: 0,
            rejected: 0,
            stopped: false,
            probe_due: false,
            breaks: crate::clock::BreakCheck::default(),
            last_mono: 0,
        }
    }

    fn refuse<T>(&mut self, r: Refused) -> Result<T, Refused> {
        self.rejected += 1;
        Err(r)
    }

    /// Check the clocks at a captured time. A break seals what came before
    /// under the old epoch and starts the next.
    pub(crate) fn observe(&mut self, mono_us: i64, wall_us: Option<i64>) -> Wake {
        self.last_mono = self.last_mono.max(mono_us);
        let Some(wall) = wall_us else { return Wake::No };
        if !self.breaks.check(wall, mono_us) {
            return Wake::No;
        }
        self.cut(mono_us, false);
        self.epoch += 1;
        self.cur.epoch = self.epoch;
        self.probe_due = true;
        Wake::Seal
    }

    /// Seal the open interval at `through_us`. An interval with no facts and
    /// no listed track is not sealed, unless `is_final`.
    pub(crate) fn cut(&mut self, through_us: i64, is_final: bool) -> bool {
        if !is_final && !self.cur.has_facts() && self.cur.tracks.is_empty() {
            return false;
        }
        self.cut_due_or_final(through_us, is_final)
    }

    /// Seal the open interval at `through_us`, empty or not: the seal its
    /// last body said was due.
    pub(crate) fn cut_due(&mut self, through_us: i64) {
        self.cut_due_or_final(through_us, false);
    }

    fn cut_due_or_final(&mut self, through_us: i64, is_final: bool) -> bool {
        if self.stopped {
            return false;
        }
        let active: Vec<TrackRef> = self.active_tracks();
        let from = through_us.max(self.cur.from_us);
        let next = Open::new(from, self.epoch, active, self.sampled, self.fixed);
        let done = std::mem::replace(&mut self.cur, next);
        self.cuts.push_back(done.seal(through_us, is_final));
        self.prune();
        true
    }

    /// Take no more reports, and drop what is not packed. Returns the bodies
    /// lost so: intervals cut but not packed, and the open one when the
    /// final seal has not cut it and it holds anything.
    pub(crate) fn stop(&mut self) -> u64 {
        let open = !self.stopped && (self.cur.has_facts() || !self.cur.tracks.is_empty());
        let lost = self.cuts.len() as u64 + u64::from(open);
        self.stopped = true;
        self.cuts.clear();
        self.cur = Open::new(self.cur.from_us, self.epoch, Vec::new(), self.sampled, self.fixed);
        lost
    }

    fn active_tracks(&self) -> Vec<TrackRef> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for c in self.conns.values() {
            for t in &c.active {
                if seen.insert(Arc::clone(t)) {
                    out.push(Arc::clone(t));
                }
            }
        }
        out.sort_by(|a, b| (&a.ns, &a.name).cmp(&(&b.ns, &b.name)));
        out
    }

    /// Forget names nothing refers to any more.
    fn prune(&mut self) {
        self.names.retain(|_, v| {
            v.retain(|t| Arc::strong_count(t) > 1);
            !v.is_empty()
        });
    }

    /// Mono µs the open interval starts at.
    pub(crate) fn open_from_us(&self) -> i64 {
        self.cur.from_us
    }

    /// Mono µs no seal still to pack precedes.
    pub(crate) fn unpacked_from_us(&self) -> i64 {
        self.cuts.front().map_or(self.cur.from_us, |iv| iv.through_us)
    }

    pub(crate) fn open(&mut self, origin: String, mono_us: i64) -> Option<(u64, Wake)> {
        if self.stopped || self.conns.len() >= MAX_CONNECTIONS || self.next_conn > MAX_CONN_ORDINAL
        {
            return None;
        }
        let c = self.next_conn;
        self.next_conn += 1;
        let info = ConnInfo { origin, draft: None };
        self.conns.insert(c, Conn { info, active: HashSet::new(), pairs: HashMap::new() });
        let cost = bound::pev(c, false, EventKind::ConnOpen, None, mono_us);
        let wake = self.room(c, None, |_| cost);
        self.push_event(Event {
            c,
            track: None,
            e: EventKind::ConnOpen,
            code: None,
            at_us: mono_us,
        });
        Some((c, wake))
    }

    /// Set a connection's draft. The open interval is sealed first when it
    /// holds runs or marks on the connection, which were checked against
    /// the draft known when they were reported.
    pub(crate) fn set_draft(&mut self, c: u64, draft: u64) -> Result<Wake, Refused> {
        if !(1..=65_535).contains(&draft) {
            return self.refuse(Refused::Input);
        }
        let Some(conn) = self.conns.get_mut(&c) else { return self.refuse(Refused::Closed) };
        if conn.info.draft == Some(draft) {
            return Ok(Wake::No);
        }
        conn.info.draft = Some(draft);
        let cur = &self.cur;
        let checked = cur.marks.iter().any(|m| m.c == c)
            || cur.runs.iter().any(|r| r.flow.c == c)
            || cur.open.keys().any(|f| f.c == c);
        let wake = if checked && self.cut(self.last_mono, false) { Wake::Seal } else { Wake::No };
        if let Some(i) = self.cur.conns.get_mut(&c) {
            i.draft = Some(draft);
        }
        Ok(wake)
    }

    fn draft(&self, c: u64) -> Option<u64> {
        self.conns.get(&c).and_then(|x| x.info.draft)
    }

    /// Ids past 2^62 - 1 exist only from draft 17.
    fn id_ok(&self, c: u64, id: u64) -> bool {
        id <= MAX_VARINT_ID || self.draft(c).is_none_or(|d| d > 16)
    }

    /// The interned track for these name parts, or `None` past MoQT's limits.
    fn track<N: AsRef<[u8]>>(&mut self, ns: &[N], name: &[u8]) -> Option<TrackRef> {
        let bytes = name.len() + ns.iter().map(|f| f.as_ref().len()).sum::<usize>();
        if ns.len() > MAX_NAMESPACE_FIELDS || bytes > MAX_FULL_NAME_BYTES {
            return None;
        }
        let mut h = DefaultHasher::new();
        ns.len().hash(&mut h);
        for f in ns {
            f.as_ref().hash(&mut h);
        }
        name.hash(&mut h);
        let key = h.finish();
        let same = |t: &TrackRef| {
            t.name == name
                && t.ns.len() == ns.len()
                && t.ns.iter().zip(ns).all(|(a, b)| a.as_slice() == b.as_ref())
        };
        let bucket = self.names.entry(key).or_default();
        if let Some(t) = bucket.iter().find(|t| same(t)) {
            return Some(Arc::clone(t));
        }
        let t =
            Arc::new(Track::new(ns.iter().map(|f| f.as_ref().to_vec()).collect(), name.to_vec()));
        bucket.push(Arc::clone(&t));
        Some(t)
    }

    /// Make room in the interval for a fact on `c` and `track` that adds
    /// `cost` bytes to the open interval, with the connection and track
    /// entries it adds, sealing it first when the fact would not fit one
    /// body.
    fn room(&mut self, c: u64, track: Option<&TrackRef>, cost: impl Fn(&Open) -> usize) -> Wake {
        let new_conn = !self.cur.conns.contains_key(&c);
        let new_track = track.is_some_and(|t| !self.cur.listed.contains(t));
        let mut fact = cost(&self.cur);
        let over = |s: &Self, fact: usize| {
            let conn = match s.conns.get(&c) {
                Some(x) if new_conn => bound::conn(&x.info.origin),
                _ => 0,
            };
            let list = match track {
                Some(t) if new_track => bound::track(t, s.sampled),
                _ => 0,
            };
            s.cur.has_facts() && s.cur.bytes + conn + list + fact > s.budget
        };
        let mut full = over(self, fact);
        if full {
            self.cur.reprice_tracks();
            full = over(self, fact);
        }
        let full = full
            || (new_conn && self.cur.conns.len() >= MAX_BODY_CONNS)
            || (new_track && self.cur.tracks.len() >= MAX_BODY_TRACKS);
        let wake = if full && self.cut(self.last_mono, false) {
            fact = cost(&self.cur);
            Wake::Seal
        } else {
            Wake::No
        };
        if !self.cur.conns.contains_key(&c) {
            if let Some(info) = self.conns.get(&c).map(|x| x.info.clone()) {
                self.cur.bytes += bound::conn(&info.origin);
                self.cur.conns.insert(c, info);
            }
        }
        if let Some(t) = track {
            self.cur.list(t);
        }
        self.cur.bytes += fact;
        wake
    }

    /// One object the producer's MoQ library accepted.
    pub(crate) fn object_sent<N: AsRef<[u8]>>(
        &mut self,
        c: u64,
        ns: &[N],
        name: &[u8],
        h: Handoff,
        at_us: i64,
        end_us: i64,
    ) -> Result<Wake, Refused> {
        if self.stopped {
            return self.refuse(Refused::Closed);
        }
        if !self.conns.contains_key(&c) {
            return self.refuse(Refused::Closed);
        }
        let ids_ok =
            self.id_ok(c, h.g) && self.id_ok(c, h.o) && h.sub.is_none_or(|s| self.id_ok(c, s));
        if !ids_ok || h.size > MAX_SAFE_INTEGER || end_us < at_us {
            return self.refuse(Refused::Input);
        }
        let Some(track) = self.track(ns, name) else { return self.refuse(Refused::Input) };
        {
            let conn = &self.conns[&c];
            let new_pair = !conn.pairs.contains_key(&track);
            let new_active = !self.active.contains_key(&track);
            if (new_pair && conn.pairs.len() >= MAX_TRACKS_PER_CONNECTION)
                || (new_active && self.active.len() >= MAX_BODY_TRACKS)
            {
                return self.refuse(Refused::Input);
            }
        }
        let flow = Flow { c, track: Arc::clone(&track), g: h.g, sub: h.sub };
        let (pace, fell) = match self.conns[&c].pairs.get(&track) {
            Some(p) => (
                p.last_at.map(|last| key_of(at_us.saturating_sub(last))),
                p.last_group.is_some_and(|last| h.g < last),
            ),
            None => (None, false),
        };
        let fact = ObjectFact { flow: &flow, h: &h, at_us, end_us, pace, fell };
        let mut wake = Wake::No;
        if self.cur.open.len() >= MAX_FLOWS
            && !self.cur.open.contains_key(&flow)
            && self.cut(self.last_mono, false)
        {
            wake = Wake::Seal;
        }
        if self.room(c, Some(&track), |o| object_cost(o, &fact)) == Wake::Seal {
            wake = Wake::Seal;
        }

        let conn = self.conns.get_mut(&c).expect("checked above");
        if conn.active.insert(Arc::clone(&track)) {
            *self.active.entry(Arc::clone(&track)).or_default() += 1;
        }
        let pair = conn.pairs.entry(Arc::clone(&track)).or_default();
        pair.last_at = Some(at_us);
        pair.last_group = Some(h.g);

        let cur = &mut self.cur;
        if let Some(key) = pace {
            let p = cur.pace.entry((c, Arc::clone(&track))).or_default();
            let hist = if h.starts_group { &mut p.first } else { &mut p.later };
            *hist.entry(key).or_insert(0) += 1;
        }
        if fell {
            *cur.gdec.entry((c, Arc::clone(&track))).or_insert(0) += 1;
        }
        let groups = cur.groups.entry(Arc::clone(&track)).or_default();
        groups.add(h.g);
        groups.span = Some(match groups.span {
            None => (at_us, at_us),
            Some((lo, hi)) => (lo.min(at_us), hi.max(at_us)),
        });

        let breaks = cur.open.get(&flow).is_some_and(|run| !continues(run, &h, end_us));
        if breaks {
            if let Some(run) = cur.open.remove(&flow) {
                cur.runs.push(run);
            }
        }
        match cur.open.get_mut(&flow) {
            Some(run) => {
                run.xid |= run.ids.last().and_then(|l| l.checked_add(1)) != Some(h.o);
                run.ids.push(h.o);
                run.times.push(at_us);
                run.ends.push(end_us);
                run.sizes.push(h.size);
                run.b += h.size;
            }
            None => {
                let order = cur.next_order();
                cur.last_g.insert(Arc::clone(&track), h.g);
                cur.last_t0 = at_us;
                cur.open.insert(
                    flow.clone(),
                    Run {
                        order,
                        flow: flow.clone(),
                        ids: vec![h.o],
                        times: vec![at_us],
                        ends: vec![end_us],
                        sizes: vec![h.size],
                        b: h.size,
                        gs: h.starts_group,
                        fo: h.opens_subgroup,
                        eog: false,
                        xid: false,
                    },
                );
            }
        }
        if h.ends_group {
            if let Some(mut run) = cur.open.remove(&flow) {
                run.eog = true;
                cur.runs.push(run);
            }
        }
        Ok(wake)
    }

    /// A status the producer sent, as a mark.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mark<N: AsRef<[u8]>>(
        &mut self,
        c: u64,
        ns: &[N],
        name: &[u8],
        kind: MarkKind,
        g: u64,
        o: u64,
        n: u64,
        t: i64,
    ) -> Result<Wake, Refused> {
        if self.stopped || !self.conns.contains_key(&c) {
            return self.refuse(Refused::Closed);
        }
        let in_draft = match self.draft(c) {
            Some(d) if (7..=23).contains(&d) => {
                let (lo, hi) = kind.drafts();
                (lo..=hi).contains(&d)
            }
            _ => true,
        };
        if !in_draft || !self.id_ok(c, g) || !self.id_ok(c, o) {
            return self.refuse(Refused::Input);
        }
        let Some(track) = self.track(ns, name) else { return self.refuse(Refused::Input) };
        if !self.cur.listed.contains(&track)
            && !self.active.contains_key(&track)
            && self.active.len() >= MAX_BODY_TRACKS
        {
            return self.refuse(Refused::Input);
        }
        let n_len = if kind.has_n() { leb_len(n) } else { 0 };
        let cost = 1 + leb_len(c) + bound::TI + leb_len(g) + leb_len(o) + n_len + bound::DELTA;
        let wake = self.room(c, Some(&track), |_| cost);
        if self.cur.marks.len() >= MAX_FACTS {
            self.cur.dropped_records += 1;
        } else {
            self.cur.marks.push(Mark { c, track, kind, g, o, n, t });
        }
        Ok(wake)
    }

    /// A `pev` event. `publish_done` ends the track on the connection.
    pub(crate) fn event<N: AsRef<[u8]>>(
        &mut self,
        c: u64,
        track: Option<(&[N], &[u8])>,
        e: EventKind,
        code: Option<u64>,
        at_us: i64,
    ) -> Result<Wake, Refused> {
        if self.stopped || !self.conns.contains_key(&c) {
            return self.refuse(Refused::Closed);
        }
        if code.is_some_and(|v| v > MAX_SAFE_INTEGER) {
            return self.refuse(Refused::Input);
        }
        let track = match track {
            None => None,
            Some((ns, name)) => match self.track(ns, name) {
                Some(t) => Some(t),
                None => return self.refuse(Refused::Input),
            },
        };
        if let Some(t) = &track {
            if !self.cur.listed.contains(t)
                && !self.active.contains_key(t)
                && self.active.len() >= MAX_BODY_TRACKS
            {
                return self.refuse(Refused::Input);
            }
        }
        let cost = bound::pev(c, track.is_some(), e, code, at_us);
        let wake = self.room(c, track.as_ref(), |_| cost);
        if let Some(t) = &track {
            if matches!(e, EventKind::PublishDone | EventKind::StreamReset) {
                self.clear(Clear::Track(c, Arc::clone(t)));
            }
            if e == EventKind::PublishDone {
                self.deactivate(c, t);
            }
        }
        self.push_event(Event { c, track, e, code, at_us });
        Ok(wake)
    }

    fn push_event(&mut self, ev: Event) {
        if self.cur.events.len() >= MAX_FACTS {
            self.cur.dropped_records += 1;
        } else {
            self.cur.events.push(ev);
        }
    }

    fn clear(&mut self, clear: Clear) {
        let order = self.cur.next_order();
        match &clear {
            Clear::Track(c, t) => self.cur.end_runs(|f| !(f.c == *c && &f.track == t)),
            Clear::Conn(c) => self.cur.end_runs(|f| f.c != *c),
        }
        self.cur.clears.push((order, clear));
    }

    fn deactivate(&mut self, c: u64, t: &TrackRef) {
        let Some(conn) = self.conns.get_mut(&c) else { return };
        if conn.active.remove(t) {
            if let Some(n) = self.active.get_mut(t) {
                *n -= 1;
                if *n == 0 {
                    self.active.remove(t);
                }
            }
        }
    }

    /// Close a connection, with its close code. A code past 2^53 - 1 is
    /// refused, and the connection closes without one.
    pub(crate) fn close(&mut self, c: u64, code: Option<u64>, at_us: i64) -> Result<Wake, Refused> {
        if !self.conns.contains_key(&c) {
            return Ok(Wake::No);
        }
        let valid = code.is_none_or(|v| v <= MAX_SAFE_INTEGER);
        let cost = bound::pev(c, false, EventKind::ConnClose, code.filter(|_| valid), at_us);
        let wake = self.room(c, None, |_| cost);
        self.clear(Clear::Conn(c));
        let tracks: Vec<TrackRef> = self.conns[&c].active.iter().cloned().collect();
        for t in &tracks {
            self.deactivate(c, t);
        }
        self.conns.remove(&c);
        let code = code.filter(|_| valid);
        self.push_event(Event { c, track: None, e: EventKind::ConnClose, code, at_us });
        if valid {
            Ok(wake)
        } else {
            self.refuse(Refused::Input)
        }
    }
}

/// One object as [`object_cost`] prices it.
struct ObjectFact<'a> {
    flow: &'a Flow,
    h: &'a Handoff,
    at_us: i64,
    end_us: i64,
    /// Its pace bucket, after an earlier handoff of the track on the connection.
    pace: Option<u32>,
    /// Its group is below the previous handoff's.
    fell: bool,
}

/// Whether the object continues its flow's open run rather than starting one.
fn continues(run: &Run, h: &Handoff, end_us: i64) -> bool {
    let last = *run.ids.last().expect("a run has an object");
    let q = (end_us - run.times[0]).div_euclid(DT_QUANTUM_US);
    !(h.o <= last
        || h.starts_group
        || h.opens_subgroup
        || i32::try_from(q).is_err()
        || run.b + h.size > MAX_SAFE_INTEGER)
}

/// The most bytes the object adds to `o`'s body: its run columns, or a new
/// run, and the pace, `gdec`, `span` and `xg` entries it starts.
fn object_cost(o: &Open, f: &ObjectFact) -> usize {
    let h = f.h;
    let q = |t: i64, t0: i64| (t - t0).div_euclid(DT_QUANTUM_US);
    let run = match o.open.get(f.flow).filter(|r| continues(r, h, f.end_us)) {
        Some(r) => {
            let t0 = r.times[0];
            let last = *r.ids.last().expect("a run has an object");
            let prev = *r.times.last().expect("a run has an object");
            let gap = h.o - last;
            let pair = match h.sub {
                Some(_) => leb_len(gap - 1),
                None => zigzag_len(gap as i64),
            };
            // The first gap writes every id: one byte for each pair before it.
            let ids = if r.xid {
                pair
            } else if gap == 1 {
                0
            } else {
                pair + r.ids.len() - 1
            };
            let n = r.ids.len() as u64;
            ids + leb_len(n + 1) - leb_len(n)
                + zigzag_len(q(f.at_us, t0) - q(prev, t0))
                + zigzag_len(q(f.end_us, t0) - q(f.at_us, t0))
                + leb_len(h.size)
        }
        None => {
            // A body writes its runs in creation order, each group against
            // its track's previous run, or 0, and each first time against
            // the previous run's, or the base. Where sampling leaves a run
            // out, the next delta is the sum of two priced ones and encodes no
            // longer than they do.
            let prev_g = o.last_g.get(&f.flow.track).copied().unwrap_or(0);
            1 + leb_len(f.flow.c)
                + bound::TI
                + zigzag_len(h.g.wrapping_sub(prev_g) as i64)
                + h.sub.map_or(1, |s| 1 + leb_len(s))
                + leb_len(h.o)
                + 1
                + zigzag_len(f.at_us.wrapping_sub(o.last_t0))
                + zigzag_len(q(f.end_us, f.at_us))
                + leb_len(h.size)
        }
    };
    let key = (f.flow.c, Arc::clone(&f.flow.track));
    let pace = match (f.pace, o.pace.get(&key)) {
        (None, _) => 0,
        (Some(_), None) => leb_len(f.flow.c) + bound::TI + 2 * bound::COUNT + bound::PACE_KEY,
        (Some(k), Some(p)) => {
            let hist = if h.starts_group { &p.first } else { &p.later };
            if hist.contains_key(&k) {
                0
            } else {
                bound::PACE_KEY
            }
        }
    };
    let gdec = if f.fell && !o.gdec.contains_key(&key) { bound::GDEC_ROW } else { 0 };
    let groups = o.groups.get(&f.flow.track);
    let span = if groups.is_none() { bound::SPAN } else { 0 };
    // Sampling excludes a subset of the groups, whose `xg` is no longer than
    // with every group excluded.
    let xg = match groups {
        _ if !o.sampled => 0,
        None => bound::xg(leb_len(h.g)),
        Some(g) => {
            let leb = g.xg_leb;
            bound::xg(leb + g.xg_added(h.g)) - bound::xg(leb)
        }
    };
    run + pace + gdec + span + xg
}

#[cfg(test)]
mod tests;
