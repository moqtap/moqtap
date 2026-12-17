# moqtap-client

MoQT client — session state, protocol flows and framed I/O over QUIC and
WebTransport, for every draft from draft-07 through draft-23.

A library with no UI: it is driven by another application that decides what to
do and presents the results.

## What it does

Connect to a MoQT relay over QUIC or WebTransport and perform subscriber-side
or publisher-side operations. The caller decides what to subscribe, fetch,
or publish; moqtap-client handles the protocol. On drafts 17 through 23 it
also serves requests a peer opens on a bidirectional stream of its own.

Supports every MoQT draft from **draft-07 through draft-23**. Each draft
lives in its own top-level module (`draft07`..`draft23`) with its own
connection, endpoint state machine, event types, observer trait, and
per-flow state machines. The `transport` module (QUIC / WebTransport) is
shared across drafts.

The newest draft here is not a default anywhere: it is not the interop target,
and nothing in this crate promotes it to a connection default or an
auto-selected draft. Three of the changes draft-20 brought — and drafts 21
through 23 inherit — are visible in the API rather than
only on the wire: `draft20::connection::Connection::fetch` takes a parameter
list where earlier drafts took four location varints, because draft-20 moved
the range into the `LOCATION_FILTER` parameter and deleted the joining fetch; `draft20::fill` builds that filter and the `FILL_PARAMETERS`
that asks for a fill fetch stream; and `accept_fill_stream` reads the stream
that answers one. **Ranges are inclusive at both ends on drafts 20 through 23**, so a
call ported from draft-19 must drop the `+ 1` its end location carried.

Draft-22 changes one thing on the wire: `LOCATION_FILTER` opens with a
`Location Filter Type` and carries no length. `draft22::fill::LocationFilter`
writes the type, so on draft-22 `{0, 0}` is an absolute start at the beginning
of the track and the live edge is `LocationFilter::next_object`, type 0x05;
draft-19's Filter Type numbers are not draft-22's.

On draft-23 a FETCH is answered with REQUEST_OK (`respond_ok`), the pause is
the `PAUSED` parameter (0x11, 1 for paused), overlapping namespace
subscriptions are accepted, and sessions close with draft-23's session error
codes (0x200-0x203, 0x300-0x306, 0x400-0x401). Received control messages
are refused above the MAX_CONTROL_MESSAGE_SIZE the client's own SETUP
advertised (65535 unless it advertised more), and sent ones above the
server's.

```rust
use moqtap_client::draft14::connection::{Connection, ClientConfig, TransportType};
use moqtap_codec::version::DraftVersion;
use moqtap_codec::types::*;

let config = ClientConfig::new(DraftVersion::Draft14, TransportType::Quic)
    .with_skip_cert_verification(true);
let conn = Connection::connect("127.0.0.1:4443", config).await?;

// Wait for MAX_REQUEST_ID, then subscribe
let _ = conn.recv_and_dispatch().await?;
let _req_id = conn.subscribe(
    TrackNamespace(vec![b"live".to_vec()]),
    b"video".to_vec(),
    128,
    GroupOrder::Ascending,
    FilterType::NextGroupStart,
    Vec::new(), // subscribe parameters
).await?;

conn.close(0, b"done");
```

A connection takes `&self` and is `Send + Sync`, so one task can read the
control stream while others accept data streams or send requests: share it
through an `Arc`. Only one control read runs at a time; a second fails with
`ConnectionError::ControlReadInProgress`.

Control messages are queued and written by the next read, accept or
`flush_control`. A stream of the wrong kind waits for the accept of its own
kind, so a caller that accepts only subgroup streams does not see fetch
streams. `with_endpoint` and `with_endpoint_mut` run a closure on the
endpoint state; a message the closure builds is not sent, and the closure
must not call the connection.

## Draft-agnostic entry point (`dispatch`)

The `dispatch` module is the shared facade for downstream consumers that
need to hold a MoQT connection without compile-time coupling to one draft:

- `AnyConnection` — enum wrapping each enabled draft's `Connection`.
  Exposes `draft`, `set_observer`, `clear_observer`, `close`, `refuse`,
  `grant_requests`, and draft-agnostic shorthands for the common requests (`subscribe`, `fetch`,
  `track_status`, `subscribe_namespace`). For anything the shorthands do not
  carry — parameters, a fill, a draft's own fields — match on the variant.
- `FetchRange` and `FetchEnd` — the range `AnyConnection::fetch` asks for.
  A type rather than four numbers because the drafts disagree about the
  fourth: drafts 14 through 19 write "the last Object, plus 1; or 0 for the
  entire Group", and draft-20 writes the last Object itself in an inclusive
  `LOCATION_FILTER`. `FetchEnd::Object(n)` fetches `n`; `FetchEnd::EntireGroup`
  fetches the whole end Group; each draft is converted to.
- `AnyClientEvent` — enum wrapping each draft's `ClientEvent`.
- `AnyConnectionObserver` — trait receiving `AnyClientEvent`.
  `AnyConnection::set_observer` installs a per-draft adapter on the inner
  connection; `AnyConnection::adopt_observed` installs it before the
  handshake, so the SETUP sent and a SETUP refused reach it too.
  `AnyClientEvent::refused_frame` gives the bytes of a received control frame
  the connection refused.
  `AnyClientEvent::setup_unread` gives the bytes on the peer's control stream,
  from its first byte, when the read of its SETUP ended without one (the
  stream ended or failed, or the caller's timeout dropped the handshake), up
  to a frame with a 65535-byte payload (on draft-23, a payload of the
  MAX_CONTROL_MESSAGE_SIZE the client advertised). On drafts 17-23 the first
  bytes are the control stream's type, which is SETUP's type.
- `AnyConnection::transport_close` — the code the QUIC connection closed with,
  and whether the peer sent it. `AnyConnectionError::transport_close` gives the
  same for a failed `adopt`.

## Architecture

```
┌──────────────────────────────────────────────────┐
│  Caller (application code)                       │
│  Decides what to do, processes events            │
└───────────────────┬──────────────────────────────┘
                    │ drives
┌───────────────────▼──────────────────────────────┐
│  moqtap-client                                   │
│                                                  │
│  ┌────────────────────────────────────────────┐  │
│  │ dispatch                                   │  │
│  │   AnyConnection / AnyClientEvent /         │  │
│  │   AnyConnectionObserver                    │  │
│  └────────────────────┬───────────────────────┘  │
│                       │ wraps                    │
│  ┌────────────────────▼───────────────────────┐  │
│  │ draft07 | draft08 | ... | draft23          │  │
│  │   connection · endpoint · session          │  │
│  │   subscribe · fetch · publish · namespace  │  │
│  │   subgroup streams · datagrams             │  │
│  │   observer · event                         │  │
│  └────────────────────┬───────────────────────┘  │
│                       │                          │
│  ┌────────────────────▼───────────────────────┐  │
│  │ transport (shared across drafts)           │  │
│  │   QuicTransport | WebTransport             │  │
│  └────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────┘
         │ uses
┌────────▼────────┐
│  moqtap-codec   │
│  (wire format)  │
└─────────────────┘
```

## Responsibility boundaries

**moqtap-client IS responsible for:**
- Outbound QUIC and WebTransport connection lifecycle (connect, handshake, close)
- MoQT session state (setup exchange, active, draining, closed)
- All MoQT protocol flows (subscribe, fetch, publish, namespace, track status)
- Request ID allocation with parity enforcement and MAX_REQUEST_ID
- Framed message I/O (control messages with varint- or fixed-length framing,
  measured with the variable-length integer the draft uses)
- Data stream I/O (subgroup streams, fetch streams, datagrams)
- Per-draft wire formats for drafts 07 through 23
- TLS configuration (system roots, custom CAs, skip verification)
- Event emission via the per-draft `ConnectionObserver` trait and the
  draft-agnostic `AnyConnectionObserver`

**moqtap-client is NOT responsible for:**
- Accepting inbound connections — that's `moqtap-proxy`
- TLS certificate generation — that's `moqtap-proxy` (behind `cert-gen` feature)
- Intercepting proxy logic — that's `moqtap-proxy`
- Trace file I/O — that's `moqtap-trace`
- User interface — no stdout, no prompts, no progress bars
- Wire encoding/decoding — that's `moqtap-codec`

## Feature flags

| Feature | Default | Description |
|---------|---------|-------------|
| `draft07`..`draft23` | no | Enable the matching draft's module; forwards the feature to `moqtap-codec` |
| `all-drafts` | yes | Enables every draft; this is `default` |
| `webtransport` | no | WebTransport client support via `wtransport` |

`transport`, `track_locations`, `forwarding_preference` and `malformed_tracks`
are shared across drafts. `transport` serves every draft; each of the other
three is compiled for the drafts named in its module docs.

## License

MIT
