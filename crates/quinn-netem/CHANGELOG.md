# Changelog

All notable changes to quinn-netem will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.2] - 2026-12-30

### Added

- `ImpairHandle::send_errors`: held datagrams the inner socket failed to send,
  previously lost without a count.

### Fixed

- After a stall, a peer's overdue datagrams left in one burst that could
  overflow the receiver's socket buffer. They now go out in 12 KiB chunks, at up
  to three times the pace they were scheduled at.
- On Windows held datagrams could leave a whole 15 ms timer tick late, in bursts
  above 64 KiB on fast links. The release thread now waits more precisely.
- A datagram due immediately could overtake a peer's overdue ones, and a sending
  thread interrupted at the wrong moment let later datagrams overtake one.

## [0.3.1] - 2026-11-03

- Shorter code comments; no change in behaviour.

## [0.3.0] - 2026-10-29

### Added

- Every peer of an `ImpairedUdpSocket` has its own link: engines, numbering,
  tick origin, held-datagram queues and counters. Peers no longer share a rate
  budget or a queue.
- `ImpairHandle::arm_peer`, `disarm_peer` and `clear_peer` set or remove one
  peer's own profile. `peers`, `peer_stats`, `take_logs` and
  `set_peer_idle_timeout`; idle links, and the profile a peer was given, are
  dropped after `DEFAULT_PEER_IDLE_TIMEOUT`.
- `peer_seed`: the seed a peer inheriting the socket profile runs with. The
  first inheriting peer runs the profile's own seed.
- `StatsSnapshot::ingress_overflow`: received datagrams discarded because the
  peer's queue was full.

### Changed

- `ImpairHandle::take_log` takes the peer address.
- `try_send` refuses with `WouldBlock` only when the destination peer's queue
  is full, and only that connection's poller waits.

### Fixed

- A datagram the rate model deferred did not hold its tokens, so a burst left
  well above the configured rate.

## [0.2.0] - 2026-10-27

### Added

- `DropCause::RateOversize` and `StatsSnapshot::dropped_rate_oversize`, for
  datagrams larger than the rate model's queue or burst, which were previously
  counted as `RateQueueFull`.

### Changed

- `ProfileError::RateWithZeroQueue` is replaced by `RateQueueBelowDatagram`,
  which rejects a queue smaller than one datagram.

## [0.1.3] - 2026-09-02

### Fixed

- **A single oversized UDP datagram aborted the process.** `Impairer::decide`
  reached a `panic!` on the token bucket's `RateGrant::Never`, on the premise
  that `validate_models` refuses every profile that could produce it. It does
  not: the validator sizes `burst_bytes` against the direction's
  `mtu_blackhole`, or `ASSUMED_PATH_WIRE_BYTES` (1500) where none is set, while
  a UDP datagram is up to 65535 bytes on the wire. `LossyEdge`, `ThreeG`, `Lte`
  uplink and `Bufferbloat` all carry a `burst_bytes` between those numbers with
  a larger `queue_bytes`.

  The shim decides about every datagram arriving at the port, so this was
  reachable **before the QUIC handshake, from any sender**, with no session and
  no valid QUIC in the datagram. The profile was valid; the size was the peer's.

  Such a datagram is now dropped and reported as `DropCause::RateQueueFull`.
  That cause is imprecise — the queue may hold nothing — but it is the same
  imprecision `Admission::NeverFits` already accepts about the same rate model.

  **Present in 0.1.0 and 0.1.1.** Upgrade if you expose an impaired socket to
  traffic you do not control.

### Added

- **`QueueState::withdraw`**, which takes back the occupancy of a datagram the
  queue admitted and the bucket then refused for good. The queue is consulted
  first, so such a datagram is already in the backlog by the time it is
  refused; leaving it there would tail-drop the datagrams behind it against
  occupancy that does not exist.

### Changed

- Prose across `control`, `log`, `model`, `profile`, `queue` and `stats` now
  describes callers and profiles in the vocabulary of the types it documents.
  `Preset` is a named profile, which is what it builds. Documentation only: no
  code path changed and no emitted value moved.

## [0.1.1] - 2026-08-31

No behaviour change. The SHA-256 used to pin the distribution tables reads its
input through `as_chunks` rather than `chunks_exact`, which carries the block
and word sizes in the type and lets a word be handed to `from_be_bytes`
directly instead of rebuilt index by index. Rust 1.98's
`clippy::chunks_exact_to_as_chunks` is what prompted it; the determinism gate
is what confirms the digest is unchanged.

## [0.1.0] - 2026-08-29

Initial release.

### Added

- `Impairer::decide`, a pure function of profile, seed, sequence, on-wire size
  and tick, returning a `Decision` with a `Verdict`, an optional `DropCause`,
  release ticks and a corruption site. No clock, no socket, no allocation.
- Six models: loss (Bernoulli, Gilbert-Elliott, exact pattern, every-nth), delay
  (fixed, uniform, normal, pareto, paretonormal), reorder, duplication,
  single-bit corruption, and a token bucket with a bounded byte queue.
- `Prob`, an integer probability over `[0, 2^32]` in which both endpoints are
  exactly representable, so a "drop everything" row is exact rather than
  approached.
- `Pcg32` and twelve frozen PRNG stream ids, one per `(direction, model)` pair,
  so disabling one model cannot shift another model's decisions.
- Three committed integer inverse-CDF tables — normal, pareto, paretonormal —
  with `tabledist` and `crandom`, and an offline generator kept as an example so
  no floating point appears under `src/`. The tables carry a SHA-256 that a test
  checks, and are re-derivable and diffable on demand.
- `wire_bytes`, charging the UDP and IP headers a datagram really costs, so the
  MTU black hole and the rate model measure what the link measures. An
  IPv4-mapped address is charged an IPv4 header.
- `ImpairProfile`, `DirectionProfile`, a peer filter, a timeline that replaces
  the profile wholesale at a tick boundary, and `ProfileError`: a profile that
  cannot be honoured is refused at construction rather than accepted and
  ignored.
- Seven presets in `ALL_PRESETS`: LTE, consumer Wi-Fi, a geostationary satellite
  hop, a lossy access edge, a 3G cellular link, a bufferbloated access link, and
  a clean datacentre path as the control.
- `DecisionLog` and `Record` — integers and enum discriminants only, rendered
  one line per decision under a stated header, with `diff_fixture` returning a
  typed mismatch naming the line and both sides rather than asserting.
- `BucketState`, `charge` and `RateGrant` — a deficit-based token bucket whose
  zero value is a full bucket — and a bounded byte queue that distinguishes a
  tail drop from a datagram that can never fit.
- `Stats` and `StatsSnapshot`: atomic counters and a plain-integer snapshot
  satisfying an exact conservation identity across every verdict and cause.
- `ImpairHandle`, a `Send + Sync` control surface that arms, disarms, reseeds
  and reports, sharing one state across clones. A refused profile leaves the
  previous one running rather than half-replacing it.
- `ImpairedUdpSocket` behind the non-default `quinn-socket` feature: an
  `AsyncUdpSocket` decorator that splits segmented transmits and receives, parks
  held datagrams on its own release thread, and applies every decision to the
  datagram that crosses to the inner socket.
- `Serialize` and `Deserialize` for every type reachable from `ImpairProfile`
  and `Preset`, behind the non-default `serde` feature. Unknown keys are refused
  rather than skipped, and probabilities are written as integer parts per
  billion in a key that says so — `p-ppb`, with a value above certainty refused
  rather than saturated.
- `RELEASE_FLOOR_NS`, `RELEASE_SLICE_NS`, `DEFAULT_QUEUE_BYTES`, `RECORD_FIELDS`
  and `RECORD_HEADER` as public constants, so an integration test can name a
  value instead of restating it.
- A committed send-anyway shim under `tests/fixtures/`, together with the test
  that runs all eight wire gates against it and requires every one to fail. It
  is what distinguishes a gate that observes the wire from one that observes the
  crate's own bookkeeping.
- No default feature set: the engine and everything the determinism gate needs
  compile with zero dependencies, and each feature adds exactly one dependency.

### Known limits

- **Only one platform has ever been measured.** Every timing figure comes from
  one Windows machine. The determinism claim is a claim about arithmetic and is
  expected to hold anywhere; it has not been observed anywhere else.
- **This crate reproduces a rate, not a spacing.** `std::thread::sleep` has a
  flat floor of roughly 550 µs for every requested duration from 10 µs to
  200 µs, so above roughly 1 800 releases per second the release path clumps at
  floor ÷ requested spacing. The average rate stays exact. The floor is reported
  through `RELEASE_FLOOR_NS` and the release counters, never enforced.
- **The presets have no committed decision fixture.** A retune that changed a
  preset's numbers while keeping it valid and distinct would not be caught.
- **The distribution claim is made against the committed tables**, not against a
  large sample: the sampler's end-to-end mean and variance are not measured.
- **A peer filter naming well-formed addresses no peer will present is
  accepted.** Only the forms decidable before a run exists — an empty filter,
  port 0, the unspecified address — are refused.
- **The `serde` derives are checked by compiling and by conversion**, not by a
  round trip through a data format.
- **The wire gates run only where `quinn-socket` is on.** A build without that
  feature tests the decision engine alone.
