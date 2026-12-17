//! Unified multi-draft entry-point types.
//!
//! This module is the facade downstream consumers use to hold a MoQT
//! connection without caring which draft was negotiated.
//! It mirrors [`moqtap_codec::dispatch`]: one enum variant per enabled draft,
//! gated on its feature flag.
//!
//! Four types live here:
//!
//! - `AnyConnection` — wraps a draft-specific `Connection`.
//! - `AnyClientEvent` — wraps a draft-specific `ClientEvent`.
//! - `AnyConnectionObserver` — a trait that receives `AnyClientEvent`s.
//!   Attached to an `AnyConnection` via `AnyConnection::set_observer`,
//!   which installs a per-draft adapter on the inner connection.
//! - `AnyRequest` — what a request made through `AnyConnection` leaves the
//!   caller holding. Drafts 07-16 put every request on the one control
//!   stream and hand back only a request ID; from draft-17 on each request
//!   owns a bidirectional stream, and the handle owns that stream.
//!
//! `AnyConnection` carries only the handful of protocol methods whose
//! arguments can be reconciled across every draft that has the message
//! (`subscribe`, `fetch`, `track_status`, `subscribe_namespace`,
//! `publish_namespace`, `publish`, `subscribe_tracks`). The rest differ too
//! much in signature — match on the variant to reach them.

use std::sync::Arc;

use moqtap_codec::kvp::KeyValuePair;
use moqtap_codec::version::DraftVersion;

/// Await a subscribe on drafts 07-11 under the lowest free Track Alias,
/// taking the next free one when another task bound that alias first.
///
/// The endpoint refuses an alias another track holds before it allocates
/// anything, so a refused attempt spends nothing. The same alias refused twice
/// means nothing changed, and that refusal is returned.
#[allow(unused_macros)]
macro_rules! with_free_alias {
    ($c:ident, $module:ident, |$alias:ident| $call:expr) => {{
        let mut refused = None;
        loop {
            let $alias = $c.next_free_track_alias();
            match $call.await {
                Err(crate::$module::connection::ConnectionError::Endpoint(
                    crate::$module::endpoint::EndpointError::TrackAliasInUse { .. },
                )) if refused != Some($alias) => refused = Some($alias),
                result => break result,
            }
        }
    }};
}

/// Generates the `AnyConnection` and `AnyClientEvent` enums plus the per-draft
/// observer adapter, with one variant per enabled draft feature.
macro_rules! dispatch_all {
    (
        $(
            #[cfg(feature = $feat:literal)]
            $variant:ident => $module:ident,
        )+
    ) => {
        /// A MoQT client connection of any enabled draft version.
        ///
        /// Wraps the draft-specific `Connection` type. Methods common to all
        /// drafts are forwarded; for draft-specific protocol calls, match on
        /// the variant.
        pub enum AnyConnection {
            $(
                #[cfg(feature = $feat)]
                #[doc = concat!("A draft-", $feat, " connection.")]
                $variant(crate::$module::connection::Connection),
            )+
        }

        impl AnyConnection {
            /// Returns the draft version this connection is using.
            #[allow(unreachable_code)]
            pub fn draft(&self) -> DraftVersion {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(_) => DraftVersion::$variant,
                    )+
                    #[allow(unreachable_patterns)]
                    _ => unreachable!("AnyConnection has no enabled variants"),
                }
            }

            /// The SETUP message the server answered the handshake with.
            ///
            /// `SERVER_SETUP` through draft-16, the server's half of the
            /// unified `SETUP` from draft-17.
            /// [`fields`](moqtap_codec::dispatch::AnyControlMessage::fields)
            /// renders its parameters under the negotiated draft's own names,
            /// in the order they arrived — which is what makes one relay's
            /// setup response comparable to another's.
            #[allow(unreachable_code)]
            pub fn server_setup(&self) -> &moqtap_codec::dispatch::AnyControlMessage {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(c) => c.server_setup(),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => unreachable!("AnyConnection has no enabled variants"),
                }
            }

            /// The framed wire bytes of [`Self::server_setup`], as they
            /// arrived.
            pub fn server_setup_raw(&self) -> Option<&[u8]> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(c) => c.server_setup_raw(),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => None,
                }
            }

            /// Attach an observer. The observer is adapted into the
            /// draft-specific observer trait and installed on the inner
            /// connection; events are forwarded as [`AnyClientEvent`].
            ///
            /// Replaces any previously attached observer.
            #[allow(unused_variables)]
            pub fn set_observer(&self, observer: Arc<dyn AnyConnectionObserver>) {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(c) => c.set_observer(Arc::new($variant::Adapter(observer))),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => {}
                }
            }

            /// Remove any attached observer.
            pub fn clear_observer(&self) {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(c) => c.clear_observer(),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => {}
                }
            }

            /// How the QUIC connection was closed, once it has been. See
            /// [`TransportClose`](crate::transport::TransportClose).
            pub fn transport_close(&self) -> Option<crate::transport::TransportClose> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(c) => c.transport_close(),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => None,
                }
            }

            /// The smallest round-trip time seen on this path, ignoring ack
            /// delay. `None` until the peer has acknowledged a packet.
            pub fn min_rtt(&self) -> Option<std::time::Duration> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(c) => c.min_rtt(),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => None,
                }
            }

            /// Close the connection with the given application error code
            /// and reason.
            #[allow(unused_variables)]
            pub fn close(&self, code: u32, reason: &[u8]) {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(c) => c.close(code, reason),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => {}
                }
            }
        }

        /// A unidirectional data stream the peer opened, not yet taken in by
        /// the connection, on any enabled draft.
        ///
        /// Returned by [`AnyConnection::accept_data_stream`]. Owns its stream
        /// and borrows nothing, so [`read_header`](Self::read_header) can run
        /// in its own task.
        pub enum AnyIncomingDataStream {
            $(
                #[cfg(feature = $feat)]
                #[doc = concat!("A draft-", $feat, " stream.")]
                $variant(crate::$module::connection::IncomingDataStream),
            )+
        }

        impl AnyIncomingDataStream {
            /// The draft of the connection that accepted the stream.
            #[allow(unreachable_code)]
            pub fn draft(&self) -> DraftVersion {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(_) => DraftVersion::$variant,
                    )+
                    #[allow(unreachable_patterns)]
                    _ => unreachable!("AnyIncomingDataStream has no enabled variants"),
                }
            }

            /// The transport-level stream ID.
            #[allow(unreachable_code)]
            pub fn stream_id(&self) -> u64 {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(s) => s.stream_id(),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => unreachable!("AnyIncomingDataStream has no enabled variants"),
                }
            }

            /// Read the stream type and nothing after it.
            ///
            /// The type stays buffered, so [`read_header`](Self::read_header)
            /// and the adopts work on the stream afterwards, and calling this
            /// again returns the kind without reading the stream. A stream
            /// reset before its type arrived fails with
            /// [`ErrorCause::StreamReset`], and one that ended before it with
            /// [`ErrorCause::StreamEnded`].
            #[allow(unreachable_code)]
            pub async fn read_kind(&mut self) -> Result<AnyDataStreamKind, AnyConnectionError> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(s) => match s.read_kind().await {
                            Ok(crate::$module::connection::DataStreamKind::Subgroup) => {
                                Ok(AnyDataStreamKind::Subgroup)
                            }
                            Ok(crate::$module::connection::DataStreamKind::Fetch) => {
                                Ok(AnyDataStreamKind::Fetch)
                            }
                            Err(e) => Err(AnyConnectionError::from(e)),
                        },
                    )+
                    #[allow(unreachable_patterns)]
                    _ => unreachable!("AnyIncomingDataStream has no enabled variants"),
                }
            }

            /// Read the stream type and the header after it.
            ///
            /// A FETCH_HEADER stream reads as [`AnyIncomingHeader::Fetch`] and
            /// any other as [`AnyIncomingHeader::Subgroup`]. The header stays
            /// buffered until the stream is adopted, so calling this again
            /// returns it without reading the stream again. The errors are the ones
            /// [`AnyConnection::accept_subgroup`] and
            /// [`AnyConnection::accept_fetch`] return for the same bytes.
            #[allow(unreachable_code)]
            pub async fn read_header(&mut self) -> Result<AnyIncomingHeader, AnyConnectionError> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(s) => match s.read_header().await {
                            Ok(crate::$module::connection::IncomingHeader::Subgroup(h)) => {
                                Ok(AnyIncomingHeader::Subgroup(h))
                            }
                            Ok(crate::$module::connection::IncomingHeader::Fetch(h)) => {
                                Ok(AnyIncomingHeader::Fetch(h))
                            }
                            Err(e) => Err(AnyConnectionError::from(e)),
                        },
                    )+
                    #[allow(unreachable_patterns)]
                    _ => unreachable!("AnyIncomingDataStream has no enabled variants"),
                }
            }
        }

        impl AnyConnection {
            /// Accept the next unidirectional data stream without reading from
            /// it.
            ///
            /// Returns as soon as the transport hands the stream over, so a
            /// stream whose header is late holds up no stream accepted after
            /// it. Read the header with
            /// [`AnyIncomingDataStream::read_header`], or only the stream type
            /// with [`AnyIncomingDataStream::read_kind`], then pass the stream to
            /// [`adopt_subgroup`](Self::adopt_subgroup) or
            /// [`adopt_fetch`](Self::adopt_fetch), or set a fetch stream aside
            /// for [`accept_fetch`](Self::accept_fetch) with
            /// [`set_aside_fetch`](Self::set_aside_fetch).
            pub async fn accept_data_stream(
                &self,
            ) -> Result<AnyIncomingDataStream, AnyConnectionError> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(c) => c
                            .accept_data_stream()
                            .await
                            .map(AnyIncomingDataStream::$variant)
                            .map_err(AnyConnectionError::from),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => Err(AnyConnectionError::facade("no draft feature is enabled")),
                }
            }

            /// Take in a stream [`accept_data_stream`](Self::accept_data_stream)
            /// returned as a subgroup stream.
            ///
            /// What [`accept_subgroup`](Self::accept_subgroup) does once it has
            /// a stream, with the same events and errors. A stream another
            /// connection accepted, of this draft or another, is refused with
            /// [`ErrorCause::Facade`] and dropped.
            #[allow(unused_variables)]
            pub async fn adopt_subgroup(
                &self,
                stream: AnyIncomingDataStream,
            ) -> Result<
                (moqtap_codec::dispatch::AnySubgroupHeader, AnySubgroupReader),
                AnyConnectionError,
            > {
                match (self, stream) {
                    $(
                        #[cfg(feature = $feat)]
                        (Self::$variant(c), AnyIncomingDataStream::$variant(s)) => c
                            .adopt_subgroup_stream(s)
                            .await
                            .map(|(header, stream)| (header, AnySubgroupReader::$variant(stream)))
                            .map_err(AnyConnectionError::from),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => Err(AnyConnectionError::facade(
                        "adopt_subgroup: the stream is from another draft's connection",
                    )),
                }
            }

            /// Queue a stream [`accept_data_stream`](Self::accept_data_stream)
            /// returned for [`accept_fetch`](Self::accept_fetch), which hands the
            /// streams set aside out in arrival order, before any stream it
            /// accepts itself.
            ///
            /// A stream another connection accepted, of this draft or another,
            /// is refused with [`ErrorCause::Facade`] and dropped.
            #[allow(unused_variables)]
            pub fn set_aside_fetch(
                &self,
                stream: AnyIncomingDataStream,
            ) -> Result<(), AnyConnectionError> {
                match (self, stream) {
                    $(
                        #[cfg(feature = $feat)]
                        (Self::$variant(c), AnyIncomingDataStream::$variant(s)) => {
                            c.set_aside_fetch_stream(s).map_err(AnyConnectionError::from)
                        }
                    )+
                    #[allow(unreachable_patterns)]
                    _ => Err(AnyConnectionError::facade(
                        "set_aside_fetch: the stream is from another draft's connection",
                    )),
                }
            }
        }

        /// An event from a MoQT connection of any enabled draft version.
        ///
        /// Event shapes differ across drafts (e.g. draft-17's
        /// `SubgroupObjectReceived` carries header types, while earlier
        /// drafts carry decoded objects). Match on the variant to inspect
        /// the draft-specific event.
        #[non_exhaustive]
        #[derive(Debug, Clone)]
        pub enum AnyClientEvent {
            $(
                #[cfg(feature = $feat)]
                #[doc = concat!("A draft-", $feat, " event.")]
                $variant(crate::$module::event::ClientEvent),
            )+
        }

        impl AnyClientEvent {
            /// Returns the draft version this event belongs to.
            #[allow(unreachable_code)]
            pub fn draft(&self) -> DraftVersion {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(_) => DraftVersion::$variant,
                    )+
                    #[allow(unreachable_patterns)]
                    _ => unreachable!("AnyClientEvent has no enabled variants"),
                }
            }

            /// This event as a [`ControlFrame`], or `None` if it is not a
            /// control message.
            ///
            /// The wildcard arm is over the *other* event variants — a stream
            /// opening, an object arriving — and not over drafts, so it stays
            /// reachable in every build and says nothing about which drafts are
            /// enabled.
            ///
            /// `stream_id` is deliberately not carried. Drafts 07 through 15
            /// have no such field on this event, request streams arriving with
            /// draft-16, so one arm cannot read it from every draft — and a
            /// second accessor split across two draft lists is a cost to pay
            /// when something needs the correlation, not before.
            pub fn control_frame(&self) -> Option<ControlFrame<'_>> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(crate::$module::event::ClientEvent::ControlMessage {
                            direction,
                            message,
                            raw,
                            ..
                        }) => Some(ControlFrame {
                            draft: DraftVersion::$variant,
                            outbound: matches!(
                                direction,
                                crate::$module::event::Direction::Send
                            ),
                            message,
                            raw: raw.as_deref(),
                        }),
                    )+
                    _ => None,
                }
            }

            /// This event as a [`RefusedFrame`], or `None` if it is not a
            /// refused control frame.
            ///
            /// A frame the connection refused: the decoder refused it, or it
            /// decoded and broke a rule this endpoint holds the peer to. The
            /// call that read it returns its error after the event.
            pub fn refused_frame(&self) -> Option<RefusedFrame<'_>> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(event) => event.refused().map(|(stream_id, raw)| {
                            RefusedFrame { draft: DraftVersion::$variant, stream_id, raw }
                        }),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => None,
                }
            }

            /// The bytes on the peer's control stream when the read of its
            /// SETUP ended without one, or `None` if this is another event.
            ///
            /// Reported when that read fails without refusing a frame (the
            /// stream ended or was reset, or the connection failed), and when
            /// the caller drops the handshake future, as a timeout does. It
            /// reaches only an observer attached before the handshake, and
            /// only once bytes have arrived. The bytes run from the stream's
            /// first, up to a frame with a 65535-byte payload, or on draft-23
            /// one whose payload is the MAX_CONTROL_MESSAGE_SIZE this side
            /// advertised (65535 if it advertised none).
            pub fn setup_unread(&self) -> Option<&[u8]> {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$variant(event) => event.setup_unread(),
                    )+
                    #[allow(unreachable_patterns)]
                    _ => None,
                }
            }
        }

        // The classification, written once and instantiated per draft.
        //
        // Per draft rather than generic because the two facts worth keeping are
        // both the draft's: `ConnectionError` is a distinct type on each, and
        // `close` comes from `codec_session_error_code`, which is the draft's
        // own reading of its own text. A blanket impl could reach neither.
        $(
            #[cfg(feature = $feat)]
            impl From<crate::$module::connection::ConnectionError> for AnyConnectionError {
                fn from(err: crate::$module::connection::ConnectionError) -> Self {
                    use crate::above_codec_rules::{DraftSpecificCause, EndpointFault};
                    use crate::$module::connection::{Connection, ConnectionError};
                    use crate::transport::TransportError;

                    let message = err.to_string();
                    // Read before the match below moves `err`. Answers `None`
                    // for every variant that match names, so the two tables
                    // partition this draft's error type between them.
                    let own = Connection::draft_specific_cause(&err);
                    let cause = match err {
                        ConnectionError::Codec(error) => ErrorCause::Codec {
                            close: Connection::codec_session_error_code(&error)
                                .map(|code| code.as_u64()),
                            error,
                        },
                        // A varint that would not decode is a decode failure
                        // like any other, and every draft's `CodecError` has a
                        // variant that says so — so it is reported as the codec
                        // error it is rather than as a class of its own.
                        ConnectionError::VarInt(e) => {
                            let error = moqtap_codec::error::CodecError::VarInt(e);
                            ErrorCause::Codec {
                                close: Connection::codec_session_error_code(&error)
                                    .map(|code| code.as_u64()),
                                error,
                            }
                        }
                        // The endpoint's error type holds both findings at
                        // once. `fault` says which end,
                        // `session_error_code` says what the draft requires be
                        // done about it, and the pair is read here rather than
                        // guessed at from either half alone.
                        ConnectionError::Endpoint(e) => match e.fault() {
                            EndpointFault::Peer(rule) => ErrorCause::PeerViolation {
                                rule,
                                close: e.session_error_code().map(|code| code.as_u64()),
                            },
                            EndpointFault::ThisEndpoint | EndpointFault::EitherEnd => {
                                ErrorCause::Endpoint
                            }
                        },
                        ConnectionError::Transport(TransportError::StreamReset(code)) => {
                            ErrorCause::StreamReset(code)
                        }
                        ConnectionError::Transport(TransportError::Stopped(code)) => {
                            ErrorCause::Stopped(code)
                        }
                        ConnectionError::Transport(TransportError::SessionClosed {
                            code, ..
                        }) => ErrorCause::SessionClosed(code),
                        ConnectionError::Transport(TransportError::StreamClosed) => {
                            ErrorCause::StreamEnded
                        }
                        ConnectionError::Transport(_) => ErrorCause::Transport,
                        ConnectionError::UnexpectedEnd | ConnectionError::StreamFinished => {
                            ErrorCause::StreamEnded
                        }
                        // Nothing was written: no control stream to write on, an
                        // address that is not one — or a socket this machine
                        // would not open, which `From<DialError>` folds in here
                        // for exactly this reason — a TLS config this build will
                        // not build, an object asked for before the header it is
                        // framed against. `DataStreamState` is the caller
                        // reaching for a data stream out of order, which is this
                        // side's mistake.
                        ConnectionError::NoControlStream
                        | ConnectionError::InvalidAddress(_)
                        | ConnectionError::TlsConfig(_)
                        | ConnectionError::DataStreamState(_) => ErrorCause::Facade,
                        // Whatever this draft adds of its own, read by the draft
                        // rather than guessed at here.
                        #[allow(unreachable_patterns)]
                        _ => match own {
                            Some(DraftSpecificCause::LocalRefusal) => ErrorCause::Facade,
                            Some(DraftSpecificCause::PeerViolation { rule, close }) => {
                                ErrorCause::PeerViolation { rule, close }
                            }
                            Some(DraftSpecificCause::Codec { error, close }) => {
                                ErrorCause::Codec { error, close }
                            }
                            None => ErrorCause::Unclassified,
                        },
                    };
                    AnyConnectionError { message, cause, transport_close: None }
                }
            }
        )+

        // Per-draft adapter modules. Each holds an `Adapter` struct that
        // implements the draft's `ConnectionObserver` trait by forwarding to
        // an `AnyConnectionObserver`.
        $(
            #[cfg(feature = $feat)]
            #[allow(non_snake_case)]
            mod $variant {
                use super::{AnyClientEvent, AnyConnectionObserver};
                use std::sync::Arc;

                pub(super) struct Adapter(pub(super) Arc<dyn AnyConnectionObserver>);

                impl crate::$module::observer::ConnectionObserver for Adapter {
                    fn on_event(&self, event: &crate::$module::event::ClientEvent) {
                        self.0.on_event(&AnyClientEvent::$variant(event.clone()));
                    }

                    fn on_event_owned(&self, event: crate::$module::event::ClientEvent) {
                        self.0.on_event(&AnyClientEvent::$variant(event));
                    }
                }
            }
        )+
    };
}

dispatch_all! {
    #[cfg(feature = "draft07")]
    Draft07 => draft07,
    #[cfg(feature = "draft08")]
    Draft08 => draft08,
    #[cfg(feature = "draft09")]
    Draft09 => draft09,
    #[cfg(feature = "draft10")]
    Draft10 => draft10,
    #[cfg(feature = "draft11")]
    Draft11 => draft11,
    #[cfg(feature = "draft12")]
    Draft12 => draft12,
    #[cfg(feature = "draft13")]
    Draft13 => draft13,
    #[cfg(feature = "draft14")]
    Draft14 => draft14,
    #[cfg(feature = "draft15")]
    Draft15 => draft15,
    #[cfg(feature = "draft16")]
    Draft16 => draft16,
    #[cfg(feature = "draft17")]
    Draft17 => draft17,
    #[cfg(feature = "draft18")]
    Draft18 => draft18,
    #[cfg(feature = "draft19")]
    Draft19 => draft19,
    #[cfg(feature = "draft20")]
    Draft20 => draft20,
    #[cfg(feature = "draft21")]
    Draft21 => draft21,
    #[cfg(feature = "draft22")]
    Draft22 => draft22,
    #[cfg(feature = "draft23")]
    Draft23 => draft23,
}

/// Draft-agnostic transport choice for [`AnyConnection::connect`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AnyTransportType {
    /// Raw QUIC via quinn. The `addr` passed to `connect` should be `host:port`.
    Quic,
    /// WebTransport via wtransport. The `url` is the WebTransport endpoint.
    WebTransport {
        /// The WebTransport endpoint URL (e.g., `https://host:port/path`).
        url: String,
    },
}

/// Draft-agnostic client configuration. The exact per-draft `ClientConfig`
/// is constructed internally by [`AnyConnection::connect`] based on `draft`.
///
/// Fields that aren't meaningful for the selected draft are ignored:
/// `additional_versions` is not carried by drafts 15–23 (single-version
/// setup) and drafts 07–14 always offer their own draft first.
///
/// Build it with [`new`](Self::new), then set fields with the `with_` methods
/// or by assignment.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AnyClientConfig {
    /// Primary draft version for the connection.
    pub draft: DraftVersion,
    /// Additional draft versions to offer in CLIENT_SETUP.
    pub additional_versions: Vec<DraftVersion>,
    /// Transport type (QUIC or WebTransport).
    pub transport: AnyTransportType,
    /// Whether to skip TLS certificate verification (for testing).
    pub skip_cert_verification: bool,
    /// Custom CA certificates to trust (DER-encoded).
    pub ca_certs: Vec<Vec<u8>>,
    /// Setup parameters to include in CLIENT_SETUP (e.g., auth tokens).
    pub setup_parameters: Vec<KeyValuePair>,
}

impl AnyClientConfig {
    /// A configuration for `draft` over `transport`, verifying certificates and with every
    /// other field empty.
    pub const fn new(draft: DraftVersion, transport: AnyTransportType) -> Self {
        Self {
            draft,
            additional_versions: Vec::new(),
            transport,
            skip_cert_verification: false,
            ca_certs: Vec::new(),
            setup_parameters: Vec::new(),
        }
    }

    /// This configuration with [`draft`](Self::draft) set.
    #[must_use]
    pub const fn with_draft(mut self, draft: DraftVersion) -> Self {
        self.draft = draft;
        self
    }

    /// This configuration with [`additional_versions`](Self::additional_versions) set.
    #[must_use]
    pub fn with_additional_versions(mut self, additional_versions: Vec<DraftVersion>) -> Self {
        self.additional_versions = additional_versions;
        self
    }

    /// This configuration with [`transport`](Self::transport) set.
    #[must_use]
    pub fn with_transport(mut self, transport: AnyTransportType) -> Self {
        self.transport = transport;
        self
    }

    /// This configuration with [`skip_cert_verification`](Self::skip_cert_verification) set.
    #[must_use]
    pub const fn with_skip_cert_verification(mut self, skip_cert_verification: bool) -> Self {
        self.skip_cert_verification = skip_cert_verification;
        self
    }

    /// This configuration with [`ca_certs`](Self::ca_certs) set.
    #[must_use]
    pub fn with_ca_certs(mut self, ca_certs: Vec<Vec<u8>>) -> Self {
        self.ca_certs = ca_certs;
        self
    }

    /// This configuration with [`setup_parameters`](Self::setup_parameters) set.
    #[must_use]
    pub fn with_setup_parameters(mut self, setup_parameters: Vec<KeyValuePair>) -> Self {
        self.setup_parameters = setup_parameters;
        self
    }
}

/// Why a call through this facade stopped, kept as a value rather than as
/// words.
///
/// # What flattening cost, and what it bought
///
/// The drafts each state their own `ConnectionError`, and this facade
/// exists so that a caller never has to branch on which. Rendering every draft
/// through `Display` bought exactly that — at the price of the *variant*, which
/// is the half a caller most often needs. Three questions could not be asked of
/// a sentence:
///
/// - **Did the peer reset this stream, or finish it?** A subgroup ends when its
///   stream ends, so every reader's last read fails; whether it failed because
///   the peer abandoned the stream or because there was nothing more to send is
///   the difference between two entirely different findings, and both arrived
///   spelled as prose.
/// - **Which rule stopped a decode?** A decoder built for the negotiated draft
///   refusing a frame is sometimes this build failing to keep up and sometimes
///   this build doing what the draft *requires*. [`Self::Codec`] carries the
///   error itself and the code the draft answers it with, so the two are
///   separable without reading the message.
/// - **Was it the peer's fault at all?** [`AnyConnectionError::is_local`].
///
/// # The ten every draft shares, and the ones only some do
///
/// The first ten variants of `ConnectionError` are identical across all
/// drafts — `Endpoint`, `Codec`, `Transport`, `VarInt`,
/// `NoControlStream`, `UnexpectedEnd`, `StreamFinished`, `InvalidAddress`,
/// `TlsConfig`, `DataStreamState` — and those are classified here, once, rather
/// than once per draft.
///
/// Six of the drafts add variants of their own, and those are read by
/// `Connection::draft_specific_cause` on each draft, beside the doc comment
/// quoting the sentence it enforces. They divide into this endpoint refusing to
/// write something ([`Self::Facade`]) and a peer breaking a rule the decoder
/// could not see ([`Self::PeerViolation`]) — two opposite findings that reached
/// a caller as prose and read exactly alike. See
/// [`crate::above_codec_rules`].
///
/// # The same split, one layer in
///
/// `ConnectionError::Endpoint` wraps one more type per draft — that draft's
/// `EndpointError`, twenty-six to forty-one variants holding the same two
/// findings under one name. `EndpointError::fault` divides it the same way and
/// by the same rule: a variant raised while **reading** what the peer sent is
/// the peer's, and one raised while **writing**, or refusing to, is this
/// side's. A handful are raised on both paths and the variant cannot say which;
/// those stay on this side, where they already were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorCause {
    /// A decoder built for the negotiated draft refused what arrived.
    ///
    /// `close` is the session error code **that draft's own text** requires be
    /// sent for this error, where it names one — which is the whole of what
    /// separates a relay's defect from this build's shortfall. A decoder
    /// stopping is not by itself a finding about the peer; a decoder stopping on
    /// a rule the draft answers with "MUST close the session" is.
    ///
    /// `None` covers both a rule the draft states without a close and an error
    /// the draft says nothing about, and deliberately does not distinguish
    /// them: neither is grounds to name a relay.
    Codec {
        /// The decoder's own error, unflattened.
        error: moqtap_codec::error::CodecError,
        /// The code the negotiated draft answers it with, where it names one.
        close: Option<u64>,
    },
    /// A message that did not fit the session's state, and the fault is not the
    /// peer's.
    ///
    /// Two things reach here, and `EndpointError::fault` tells them apart on
    /// each draft. Most are this endpoint refusing on the way out — a response
    /// offered for a request the draft says to refuse, an alias it was asked to
    /// give to a second track, a session that has closed — where nothing
    /// reached the wire. The rest are variants raised on **both** a receive path
    /// and a send path, which the variant alone cannot tell apart: the state
    /// machines, which render as *invalid transition from X on event Y*
    /// whichever end asked for the transition, and the unknown-request errors.
    ///
    /// Those land here because that is the safe direction: a failure that has
    /// not been told apart is not evidence against a relay. The peer's half
    /// does not land here at all — it is [`Self::PeerViolation`], which
    /// [`AnyConnectionError::is_local`] answers false for.
    ///
    /// The draft's `EndpointError` is not carried through because it is one of
    /// one per draft, unrelated, with no shared spine; the message has it.
    Endpoint,
    /// The peer abandoned this stream by resetting it, with the application
    /// error code it named.
    ///
    /// Distinct from [`Self::StreamEnded`] and the distinction is the point: a
    /// reset says the peer stopped on purpose, and several of the drafts' rules
    /// turn on exactly that. Section 2.2 forbids one Subgroup's Objects on
    /// different streams "unless one of the streams was reset prematurely" —
    /// a sentence no caller can apply without being able to see a reset.
    StreamReset(u64),
    /// The peer stopped reading this stream (`STOP_SENDING`), with its code.
    Stopped(u64),
    /// The peer closed the whole session, with the code it named.
    ///
    /// Over MoQT that code is a draft's own session error, which is the
    /// sharpest thing a refusal says.
    SessionClosed(u64),
    /// The stream ended and the peer did not reset it.
    ///
    /// Every way a stream can run out short of a reset: a clean FIN with a read
    /// still wanting bytes, a truncation, a closed stream. They are together
    /// because most drafts' readers do not tell them apart — their
    /// `ConnectionError` raises `UnexpectedEnd` for the first two alike — and
    /// putting a name on a distinction that is not observable would invent it.
    /// A draft whose reader does tell a truncation apart reports it as a
    /// [`Self::PeerViolation`].
    StreamEnded,
    /// A transport error naming none of the above — a lost connection, a write
    /// that failed, a datagram that would not send.
    Transport,
    /// This facade refused the call itself. Nothing was written and nothing
    /// reached the wire.
    ///
    /// A value that will not fit the field the draft puts it in, a request
    /// handle from a different draft than the connection, a draft whose feature
    /// this build was compiled without, an object asked for before the header it
    /// is framed against, a message handed to the control stream that belongs on
    /// a request stream of its own. Local by construction, which is why
    /// [`AnyConnectionError::is_local`] counts it: without a value saying so, a
    /// facade refusal carries no prefix and reads to a caller exactly like a
    /// relay hanging up.
    Facade,
    /// The peer broke a rule this endpoint enforces **above** its decoder.
    ///
    /// The frame read perfectly well and is forbidden anyway, and the fact that
    /// forbids it is one of two kinds. Some are a comparison inside the frame:
    /// properties on an Object whose status permits none, a payload after a
    /// datagram header that permits none, a bidirectional stream opened with a
    /// message type the draft does not let one open with. The rest are a
    /// comparison against the session — a second GOAWAY, a Request ID out of
    /// the peer's own sequence, a Track Alias already naming another track, an
    /// Object past the one the track ended at.
    ///
    /// A decoder can see none of it, so none of it ever reaches [`Self::Codec`]
    /// and a caller reading only that would find the peer blameless. Without
    /// this variant the second group arrives as [`Self::Endpoint`], which
    /// [`AnyConnectionError::is_local`] counts as **this** side's fault, so a
    /// relay breaking one of these rules is filed against this build's own
    /// state machine.
    ///
    /// `close` has exactly [`Self::Codec`]'s contract — the code **this draft's
    /// own text** names for the rule, or `None` where it states the rule and
    /// attaches no consequence. It comes from the draft's own
    /// `EndpointError::session_error_code` or
    /// `Connection::codec_session_error_code`, so the rule and its consequence
    /// are never two readings of one sentence.
    PeerViolation {
        /// Which rule, named the same way on every draft that states it.
        rule: crate::above_codec_rules::AboveCodecRule,
        /// The code the negotiated draft answers it with, where it names one.
        close: Option<u64>,
    },
    /// A variant neither this facade nor its draft has classified.
    ///
    /// Reachable only if the two tables disagree: a variant the match above does
    /// not name, and that the draft's own `draft_specific_cause` answered `None`
    /// for. Both are exhaustive today — neither has a wildcard arm — so adding a
    /// variant to a draft's `ConnectionError` is a compile error in that draft's
    /// file rather than a silent arrival here.
    ///
    /// Kept because the alternative in that arm is a panic, and a facade that
    /// panics on an error is worse than one that declines to characterise it.
    /// It answers [`AnyConnectionError::is_local`] false, which is the safe
    /// direction: an unclassified failure is not evidence about anybody.
    Unclassified,
}

/// Error returned by [`AnyConnection::connect`], [`AnyConnection::recv_response`]
/// and the rest of this facade.
///
/// Renders as the draft-specific error it came from, so nothing that read the
/// message reads anything different. What is new beside it is
/// [`Self::cause`] — the same failure as a value, so a caller can ask which
/// kind of failure it was without branching on draft and without parsing the
/// sentence. See [`ErrorCause`] for why the sentence was not enough.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct AnyConnectionError {
    message: String,
    cause: ErrorCause,
    transport_close: Option<crate::transport::TransportClose>,
}

impl AnyConnectionError {
    /// A refusal by this facade itself: nothing was written, nothing reached
    /// the wire. [`ErrorCause::Facade`].
    pub fn facade(message: impl Into<String>) -> Self {
        Self { message: message.into(), cause: ErrorCause::Facade, transport_close: None }
    }

    /// The draft-specific error's own words, unedited.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// What stopped the call, as a value.
    pub fn cause(&self) -> &ErrorCause {
        &self.cause
    }

    /// How the QUIC connection was closed, for a handshake that failed over a
    /// connection that had closed.
    ///
    /// Set by [`AnyConnection::adopt`] and the other `adopt` calls, which
    /// consume the transport and leave the caller nothing else to ask. On a
    /// live connection, ask [`AnyConnection::transport_close`] instead.
    pub fn transport_close(&self) -> Option<&crate::transport::TransportClose> {
        self.transport_close.as_ref()
    }

    /// Whether the failure was on **this** side rather than the peer's.
    ///
    /// True for a decode this build would not complete, a message that did not
    /// fit the state machine this side drives, and a call this facade refused
    /// before writing anything. False for every way a peer can end a stream or
    /// a session — which is what an unimplemented message type or an unwelcome
    /// parameter looks like from here — and false for
    /// [`ErrorCause::PeerViolation`], which is the peer's doing by definition.
    ///
    /// [`ErrorCause::Endpoint`] answers **true**, and it is a narrow claim: the
    /// peer's half of the endpoint's error type leaves through
    /// [`ErrorCause::PeerViolation`] before it gets here. What reaches this
    /// answer is this endpoint refusing on the way out, plus the variants
    /// raised on both paths that no table can tell apart. Those answer true
    /// because that is the safe direction, not because they have been shown to
    /// be this side's.
    ///
    /// [`ErrorCause::Unclassified`] answers false, which is the safe direction:
    /// a failure that has not been classified is not evidence of anything.
    pub fn is_local(&self) -> bool {
        matches!(self.cause, ErrorCause::Codec { .. } | ErrorCause::Endpoint | ErrorCause::Facade)
    }
}

/// Where a FETCH's range ends, said once in a way no draft can read two ways.
///
/// The drafts do not agree about what a number in an "end object" field means,
/// and the disagreement is silent: draft-19 Section 10.13 defines `End
/// Location` as "the last Object, plus 1; or 0 to indicate the entire Group",
/// while draft-20 Section 5.1.2 and draft-20 Section 10.13 make the
/// `LOCATION_FILTER` range "inclusive" at both ends and delete both conventions
/// without a note in the change log. The same `end_object = 10` therefore asks
/// for objects 0 through 9 on one draft and 0 through 10 on the other, and
/// nothing on the wire says which was meant.
///
/// So this enum, not a number. [`FetchEnd::Object`] is the last Object the
/// fetch covers and the range **holds** it; [`FetchEnd::EntireGroup`] is
/// draft-19's `0` spelled out. [`AnyConnection::fetch`] converts to whichever
/// the negotiated draft writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchEnd {
    /// Through this Object ID, **inclusive** — it is the last Object the fetch
    /// covers, and the range holds it.
    ///
    /// `Object(0)` is a range ending at Object 0, one object long if it also
    /// starts there. It is not "the whole group"; that is
    /// [`FetchEnd::EntireGroup`].
    Object(u64),
    /// Through the last Object of the end Group, however many it turns out to
    /// hold.
    ///
    /// Drafts 14-19 write this as `End Location.Object = 0`. Draft-20 writes it
    /// as a three-field `LOCATION_FILTER`, which Section 5.1.2 defines as
    /// covering all Objects in the end Group.
    EntireGroup,
}

/// The range one [`AnyConnection::fetch`] asks for.
///
/// Four numbers on drafts 14 through 19, a `LOCATION_FILTER` parameter on
/// draft-20, and one meaning here. The end Group is **absolute** on both sides
/// of that split — draft-20's `EndGroupDelta` is derived from it, not asked for
/// — and the end Object is [`FetchEnd`], which is the whole point of the type.
///
/// # Porting a draft-19 call
///
/// A caller that wrote `end_object` as "the last Object plus one" writes
/// [`FetchEnd::Object`] with the last Object, and one that wrote `0` for a whole
/// group writes [`FetchEnd::EntireGroup`]. Both send exactly the bytes they sent
/// before on drafts 14 through 19, and the same request on draft-20.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchRange {
    /// The Group the range starts in.
    pub start_group: u64,
    /// The Object within `start_group` the range starts at, inclusive.
    pub start_object: u64,
    /// The Group the range ends in, absolute. Must not be below
    /// `start_group`: draft-20 encodes it as an unsigned delta from the start
    /// and has no way to say "backwards".
    pub end_group: u64,
    /// Where the range stops inside `end_group`.
    pub end: FetchEnd,
}

impl FetchRange {
    /// A range ending at `end_object` in `end_group`, **inclusive** — that
    /// Object is fetched.
    pub fn through_object(
        start_group: u64,
        start_object: u64,
        end_group: u64,
        end_object: u64,
    ) -> Self {
        Self { start_group, start_object, end_group, end: FetchEnd::Object(end_object) }
    }

    /// A range covering every Object of `end_group`, however many there are.
    pub fn through_end_of_group(start_group: u64, start_object: u64, end_group: u64) -> Self {
        Self { start_group, start_object, end_group, end: FetchEnd::EntireGroup }
    }

    /// A range holding exactly one Object.
    ///
    /// The shape an off-by-one is loudest in: a draft-19 encoder writing
    /// `end_object = object` rather than `object + 1` asks for nothing at all,
    /// and one that ports that arithmetic to draft-20 unchanged asks for two.
    pub fn one_object(group: u64, object: u64) -> Self {
        Self::through_object(group, object, group, object)
    }

    /// The `End Location.Object` drafts 14 through 19 carry inline in FETCH.
    ///
    /// Their field is "The end Location, plus 1. A Location.Object value of 0
    /// means the entire group is requested." — draft-19 Section 10.12.1, and
    /// drafts 14 through 18 in the same words. So [`FetchEnd::Object`] gains
    /// one here and
    /// [`FetchEnd::EntireGroup`] is `0`. **This is the only place that `+ 1`
    /// lives**, which is what keeps it from reaching draft-20.
    ///
    /// # Errors
    ///
    /// `FetchEnd::Object(u64::MAX)` has no encoding in that field — the plus
    /// one leaves the number space — and is the one range these drafts cannot
    /// express that draft-20 can. Refused rather than wrapped to `0`, which
    /// would silently ask for the whole group.
    pub fn inline_end_object(&self) -> Result<u64, AnyConnectionError> {
        match self.end {
            FetchEnd::EntireGroup => Ok(0),
            FetchEnd::Object(last) => last.checked_add(1).ok_or_else(|| {
                AnyConnectionError::facade(format!(
                    "fetch: a range ending at Object {last} cannot be expressed on drafts 14 \
                     through 19, whose End Location.Object is the last Object plus 1"
                ))
            }),
        }
    }

    /// The draft-20 `LOCATION_FILTER` that carries this range.
    ///
    /// Draft-20 Section 10.13 deleted `Start Location` and `End Location` from
    /// FETCH and moved the range into the parameter, whose ranges Section 5.1.2
    /// calls inclusive. So [`FetchEnd::Object`] is written **as it stands** —
    /// nothing here adds one — and [`FetchEnd::EntireGroup`] becomes the
    /// three-field filter, which Section 5.1.2 defines as covering all Objects
    /// in the end Group. The end Group travels as `EndGroupDelta`, "delta
    /// encoded from StartGroup", so it is `end_group - start_group`.
    ///
    /// # Errors
    ///
    /// [`AnyConnectionError`] when `end_group` is below `start_group`: the
    /// delta is unsigned and there is no such filter. Drafts 14 through 19 have
    /// two absolute fields and would put such a range on the wire, where the
    /// publisher answers it with `INVALID_RANGE`; the difference is where the
    /// refusal happens, not whether the fetch is legal.
    /// The name carries the draft because the type does: `LOCATION_FILTER`
    /// is draft-20's and later's, and each draft's `fill` module declares its
    /// own `LocationFilter`. An unsuffixed name would be two inherent methods
    /// of one name the moment a second draft defines the parameter.
    #[cfg(feature = "draft20")]
    pub fn location_filter_draft20(
        &self,
    ) -> Result<crate::draft20::fill::LocationFilter, AnyConnectionError> {
        use crate::draft20::fill::LocationFilter;

        let delta = self.end_group.checked_sub(self.start_group).ok_or_else(|| {
            AnyConnectionError::facade(format!(
                "fetch: a range from Group {} to Group {} runs backwards, and draft-20 \
                 Section 5.1.2 encodes the end Group as an unsigned delta from the start",
                self.start_group, self.end_group
            ))
        })?;
        let filter = match self.end {
            FetchEnd::EntireGroup => {
                LocationFilter::range(self.start_group, self.start_object, delta)
            }
            FetchEnd::Object(last) => {
                LocationFilter::range_to(self.start_group, self.start_object, delta, last)
            }
        };
        filter.map_err(|e| AnyConnectionError::facade(e.to_string()))
    }
    /// The draft-21 `LOCATION_FILTER` that carries this range.
    ///
    /// Draft-21 Section 9.11 deleted `Start Location` and `End Location` from
    /// FETCH and moved the range into the parameter, whose ranges Section 3.3.1
    /// calls inclusive. So [`FetchEnd::Object`] is written **as it stands** —
    /// nothing here adds one — and [`FetchEnd::EntireGroup`] becomes the
    /// three-field filter, which Section 9.20.10 defines as covering all Objects
    /// in the end Group. The end Group travels as `EndGroupDelta`, "delta
    /// encoded from StartGroup", so it is `end_group - start_group`.
    ///
    /// # Errors
    ///
    /// [`AnyConnectionError`] when `end_group` is below `start_group`: the
    /// delta is unsigned and there is no such filter. Drafts 14 through 19 have
    /// two absolute fields and would put such a range on the wire, where the
    /// publisher answers it with `INVALID_RANGE`; the difference is where the
    /// refusal happens, not whether the fetch is legal.
    /// The name carries the draft because the type does: `LOCATION_FILTER`
    /// is draft-21's and later's, and each draft's `fill` module declares its
    /// own `LocationFilter`. An unsuffixed name would be two inherent methods
    /// of one name the moment a second draft defines the parameter.
    #[cfg(feature = "draft21")]
    pub fn location_filter_draft21(
        &self,
    ) -> Result<crate::draft21::fill::LocationFilter, AnyConnectionError> {
        use crate::draft21::fill::LocationFilter;

        let delta = self.end_group.checked_sub(self.start_group).ok_or_else(|| {
            AnyConnectionError::facade(format!(
                "fetch: a range from Group {} to Group {} runs backwards, and draft-21 \
                 Section 9.20.10 encodes the end Group as an unsigned delta from the start",
                self.start_group, self.end_group
            ))
        })?;
        let filter = match self.end {
            FetchEnd::EntireGroup => {
                LocationFilter::range(self.start_group, self.start_object, delta)
            }
            FetchEnd::Object(last) => {
                LocationFilter::range_to(self.start_group, self.start_object, delta, last)
            }
        };
        filter.map_err(|e| AnyConnectionError::facade(e.to_string()))
    }
    /// The draft-22 `LOCATION_FILTER` that carries this range.
    ///
    /// Draft-22 Section 9.11 gives FETCH no `Start Location` or `End Location`
    /// field: the range is the parameter, and draft-22 Section 3.2 has a FETCH
    /// request Objects "between a Start Location and an End Location,
    /// inclusive". So [`FetchEnd::Object`] is written **as it stands** —
    /// Location Filter Type 0x04, Absolute Range — and
    /// [`FetchEnd::EntireGroup`] is type 0x03, which draft-22 Section 9.20.9
    /// ends at the "last Object of Group StartGroup + EndGroupDelta". The end
    /// Group travels as `EndGroupDelta`, "delta encoded from StartGroup", so it
    /// is `end_group - start_group`.
    ///
    /// # Errors
    ///
    /// [`AnyConnectionError`] when `end_group` is below `start_group`: the
    /// delta is unsigned and there is no such filter.
    /// The name carries the draft because the type does: each draft's `fill`
    /// module declares its own `LocationFilter`, and draft-22's writes a
    /// `Location Filter Type` that draft-21's has no field for.
    #[cfg(feature = "draft22")]
    pub fn location_filter_draft22(
        &self,
    ) -> Result<crate::draft22::fill::LocationFilter, AnyConnectionError> {
        use crate::draft22::fill::LocationFilter;

        let delta = self.end_group.checked_sub(self.start_group).ok_or_else(|| {
            AnyConnectionError::facade(format!(
                "fetch: a range from Group {} to Group {} runs backwards, and draft-22 \
                 Section 9.20.9 encodes the end Group as an unsigned delta from the start",
                self.start_group, self.end_group
            ))
        })?;
        let filter = match self.end {
            FetchEnd::EntireGroup => {
                LocationFilter::range(self.start_group, self.start_object, delta)
            }
            FetchEnd::Object(last) => {
                LocationFilter::range_to(self.start_group, self.start_object, delta, last)
            }
        };
        filter.map_err(|e| AnyConnectionError::facade(e.to_string()))
    }
    /// The draft-23 `LOCATION_FILTER` that carries this range.
    ///
    /// Draft-23 Section 9.11 gives FETCH no `Start Location` or `End Location`
    /// field: the range is the parameter, and draft-23 Section 3.2 has a FETCH
    /// request Objects "between a Start Location and an End Location,
    /// inclusive". So [`FetchEnd::Object`] is written as it stands, Location
    /// Filter Type 0x04 (Absolute Range), and [`FetchEnd::EntireGroup`] is type
    /// 0x03, which draft-23 Section 9.19.9 ends at the "last Object of Group
    /// StartGroup + EndGroupDelta". The end Group travels as `EndGroupDelta`,
    /// "delta encoded from StartGroup", so it is `end_group - start_group`.
    /// Both types are absolute, so neither meets draft-23 Section 3.2's "If the
    /// Location filter is relative (see Section 9.19.9), the publisher MUST
    /// return REQUEST_ERROR with error code INVALID_RANGE."
    ///
    /// # Errors
    ///
    /// [`AnyConnectionError`] when `end_group` is below `start_group`: the
    /// delta is unsigned and there is no such filter.
    #[cfg(feature = "draft23")]
    pub fn location_filter_draft23(
        &self,
    ) -> Result<crate::draft23::fill::LocationFilter, AnyConnectionError> {
        use crate::draft23::fill::LocationFilter;

        let delta = self.end_group.checked_sub(self.start_group).ok_or_else(|| {
            AnyConnectionError::facade(format!(
                "fetch: a range from Group {} to Group {} runs backwards, and draft-23 \
                 Section 9.19.9 encodes the end Group as an unsigned delta from the start",
                self.start_group, self.end_group
            ))
        })?;
        let filter = match self.end {
            FetchEnd::EntireGroup => {
                LocationFilter::range(self.start_group, self.start_object, delta)
            }
            FetchEnd::Object(last) => {
                LocationFilter::range_to(self.start_group, self.start_object, delta, last)
            }
        };
        filter.map_err(|e| AnyConnectionError::facade(e.to_string()))
    }
}

/// Where a **Joining** FETCH starts, said once for the two forms the drafts
/// give it.
///
/// A Joining FETCH names no track and no end. Draft-19 Section 10.12.2: "A
/// Joining Fetch is associated with a Subscribe request by specifying the
/// Request ID of an active subscription. A publisher receiving a Joining Fetch
/// uses properties of the associated Subscribe to determine the Track
/// Namespace, Track Name and End Location such that it is contiguous with the
/// associated Subscribe." So the only thing a subscriber still has to say is
/// where the range *begins* — and the field that says it is one varint called
/// Joining Start, which means two different things depending on a **Fetch
/// Type** written six bytes earlier.
///
/// That is why this is an enum and not a `u64`. Section 10.12.2.1 gives the
/// publisher two sentences for the same field: for a Relative Joining Fetch it
/// sets the Start Location to "{Subscribe Largest Location.Group - Joining
/// Start, 0}", and for an Absolute Joining Fetch it sets the Start Location "to
/// Joining Start". A caller handing `3` to a single-number entry point would be
/// asking for three groups of history on one call and for the whole track from
/// Group 3 on the other, with nothing in the argument to say which was meant.
///
/// [`AnyConnection::fetch_joining`] turns the variant into the Fetch Type as
/// well as the number, so the two cannot come apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoiningStart {
    /// Start this many Groups **before** the joined subscription's Largest
    /// Location — Fetch Type `0x2`, Relative Joining.
    ///
    /// `GroupsBefore(0)` is the subscription's own current Group and nothing
    /// earlier; `GroupsBefore(1)` adds the Group before it. The publisher
    /// clamps at zero — "{Subscribe Largest Location.Group - Joining Start,
    /// 0}" — so an offset larger than the track is long asks for the whole of
    /// it rather than being an error.
    ///
    /// This is the form a subscriber that has **not** been told a Largest
    /// Location can still use, which is most of them: it is the publisher that
    /// does the subtraction.
    GroupsBefore(u64),
    /// Start at this Group, absolutely — Fetch Type `0x3`, Absolute Joining.
    ///
    /// The Start Location is `{Group, 0}`. Drafts 08 through 10 have no such
    /// Fetch Type — their FETCH offers Standalone and one Joining kind, and
    /// draft-11 is where the pair arrives — so this variant is refused there
    /// rather than sent as the relative one, which would ask a completely
    /// different question.
    Group(u64),
}

/// Where a subscription's range stops, said once in a way no draft can read two
/// ways.
///
/// A SUBSCRIBE that names a start location may also name an end, and the
/// drafts spell that end three different ways. Draft-07 Section 6.4
/// gives the AbsoluteRange filter an End Group **and** an End Object, with
/// FETCH's own conventions — "the end Object ID, plus 1. A value of 0 means the
/// entire group is requested." Draft-08 deleted the End Object and redefined
/// the End Group as "the end Group ID, inclusive", and drafts 09 through 19
/// kept it that way. Draft-20 Section 5.1.2 then brought an end Object back, as
/// the fourth field of a `LOCATION_FILTER` whose range is **inclusive** at both
/// ends with no plus one anywhere.
///
/// One `end_object: u64` at this boundary would therefore have meant the last
/// Object on four drafts, the last Object plus one on one of them, and nothing
/// at all on the other twelve — which is [`FetchEnd`]'s problem a second time,
/// in a place where it is worse: there, every draft could at least carry the
/// field.
///
/// So [`SubscribeEnd::EndOfGroup`] is the end every draft with a range can
/// express, and [`SubscribeEnd::ThroughObject`] is the one only draft-07 and
/// drafts 20 through 23 can. The twelve drafts between them **refuse** it rather than
/// rounding it up to the whole group, because a subscription that quietly
/// covers more than it asked for is one whose extra objects look like a relay
/// ignoring the range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscribeEnd {
    /// No end at all — the AbsoluteStart filter. Every draft has it.
    ///
    /// On drafts 20 and 21 this is not expressible from the start location
    /// `{0, 0}`; see [`SubscribeRange::location_filter_draft20`] for the collision and
    /// for the two ways round it.
    Open,
    /// Through the whole of this Group, however many Objects it turns out to
    /// hold. The Group is **absolute** on every draft, including the ones that
    /// put a delta on the wire.
    EndOfGroup(u64),
    /// Through this Object of this Group, **inclusive** — it is the last Object
    /// the subscription covers, and the range holds it.
    ///
    /// Expressible on draft-07 and drafts 20 through 23, and on nothing between
    /// them. See [`SubscribeEnd`] for why those and not the twelve in the middle, and
    /// [`SubscribeRange::inline_end_location`] for the plus one draft-07 needs
    /// and draft-20 must not have.
    ThroughObject {
        /// The Group the range ends in, absolute.
        end_group: u64,
        /// The last Object of `end_group` the range covers.
        end_object: u64,
    },
}

/// The range one [`AnyConnection::subscribe_range`] asks for.
///
/// The start is a plain Location on all the drafts and needs no type; the
/// end is [`SubscribeEnd`], which is the whole point. What the drafts do to the
/// **end Group** is handled here rather than by the caller: drafts 08 through 16
/// write it out in full, drafts 17 through 20 write it as a delta from the start
/// Group, and this type takes the absolute value and derives the delta — the
/// same split, and the same direction of travel, as [`FetchRange`].
///
/// # Which filter this is
///
/// [`SubscribeEnd::Open`] is the AbsoluteStart filter and everything else is
/// AbsoluteRange. The Filter Type is never taken as an argument beside the
/// fields, because that is the bug this type exists to make unavailable: a
/// SUBSCRIBE naming AbsoluteStart with no Start Location beside it is a frame
/// whose declared length is short by the fields its own type promised, and the
/// publisher reading it runs off the end of the message with nothing local to
/// complain. See `AnyConnection::subscribe`, which refuses both filters for
/// exactly that reason and points here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscribeRange {
    /// The Group the range starts in.
    pub start_group: u64,
    /// The Object within `start_group` the range starts at, inclusive.
    pub start_object: u64,
    /// Where the range stops.
    pub end: SubscribeEnd,
}

impl SubscribeRange {
    /// From this Location onward, with no end: the AbsoluteStart filter.
    pub fn starting_at(start_group: u64, start_object: u64) -> Self {
        Self { start_group, start_object, end: SubscribeEnd::Open }
    }

    /// From this Location through the whole of `end_group`.
    ///
    /// `end_group` is absolute and must not be below `start_group` — drafts 17
    /// and later encode it as an unsigned delta from the start and have no way
    /// to say "backwards".
    pub fn through_end_of_group(start_group: u64, start_object: u64, end_group: u64) -> Self {
        Self { start_group, start_object, end: SubscribeEnd::EndOfGroup(end_group) }
    }

    /// From this Location through `end_object` of `end_group`, **inclusive**.
    ///
    /// Drafts 07 and 20 through 23 only. See [`SubscribeEnd::ThroughObject`].
    pub fn through_object(
        start_group: u64,
        start_object: u64,
        end_group: u64,
        end_object: u64,
    ) -> Self {
        Self {
            start_group,
            start_object,
            end: SubscribeEnd::ThroughObject { end_group, end_object },
        }
    }

    /// The whole of one Group, from its first Object.
    ///
    /// The shape a caller asking "what has this track carried in group N"
    /// wants, and the one that is expressible on all the drafts.
    pub fn whole_group(group: u64) -> Self {
        Self::through_end_of_group(group, 0, group)
    }

    /// Which of the two filters this range names.
    pub fn filter_type(&self) -> moqtap_codec::types::FilterType {
        match self.end {
            SubscribeEnd::Open => moqtap_codec::types::FilterType::AbsoluteStart,
            _ => moqtap_codec::types::FilterType::AbsoluteRange,
        }
    }

    /// The Start Location every draft carrying this range puts on the wire.
    pub fn start_location(&self) -> moqtap_codec::types::Location {
        moqtap_codec::types::Location {
            group: moqtap_codec::varint::VarInt::from_u64_moqt(self.start_group),
            object: moqtap_codec::varint::VarInt::from_u64_moqt(self.start_object),
        }
    }

    /// The end Group in full, or `None` for an open-ended range.
    pub fn end_group(&self) -> Option<u64> {
        match self.end {
            SubscribeEnd::Open => None,
            SubscribeEnd::EndOfGroup(group)
            | SubscribeEnd::ThroughObject { end_group: group, .. } => Some(group),
        }
    }

    /// The `End Location` draft-07 carries inline: the end Group, and the end
    /// Object **plus one**, with `0` meaning the whole Group.
    ///
    /// Draft-07 Section 6.4 gives its AbsoluteRange filter FETCH's two fields
    /// and FETCH's two conventions, in the same words, which is why
    /// `moqtap_codec::types::check_location_range` checks both. So this is
    /// [`FetchRange::inline_end_object`]'s arithmetic on the one draft where a
    /// *subscription* needs it, and it lives here rather than being reached for
    /// from there so that the two cannot drift into disagreeing about a
    /// sentence they share.
    ///
    /// # Errors
    ///
    /// [`SubscribeEnd::ThroughObject`] with `end_object` at `u64::MAX`: the plus
    /// one leaves the number space, and wrapping it to `0` would silently widen
    /// the range to the whole Group. Draft-20 can express that range and
    /// draft-07 cannot.
    pub fn inline_end_location(
        &self,
    ) -> Result<Option<moqtap_codec::types::Location>, AnyConnectionError> {
        let raw = match self.end {
            SubscribeEnd::Open => return Ok(None),
            SubscribeEnd::EndOfGroup(group) => (group, 0),
            SubscribeEnd::ThroughObject { end_group, end_object } => {
                let plus_one = end_object.checked_add(1).ok_or_else(|| {
                    AnyConnectionError::facade(format!(
                        "subscribe_range: a range ending at Object {end_object} cannot be \
                         expressed on draft-07, whose End Location.Object is the last Object plus 1"
                    ))
                })?;
                (end_group, plus_one)
            }
        };
        Ok(Some(moqtap_codec::types::Location {
            group: moqtap_codec::varint::VarInt::from_u64_moqt(raw.0),
            object: moqtap_codec::varint::VarInt::from_u64_moqt(raw.1),
        }))
    }

    /// The end Group drafts 08 through 19 carry, which is a Group and never a
    /// Location.
    ///
    /// # Errors
    ///
    /// [`SubscribeEnd::ThroughObject`], which those twelve drafts deleted the
    /// field for. Refused rather than widened to the whole Group: see
    /// [`SubscribeEnd`].
    fn group_only_end(&self, draft: DraftVersion) -> Result<Option<u64>, AnyConnectionError> {
        match self.end {
            SubscribeEnd::Open => Ok(None),
            SubscribeEnd::EndOfGroup(group) => Ok(Some(group)),
            SubscribeEnd::ThroughObject { .. } => Err(AnyConnectionError::facade(format!(
                "subscribe_range: draft-{:02} carries no End Object on SUBSCRIBE — draft-08 \
                 deleted the field and draft-20 restored it inside LOCATION_FILTER, so a range \
                 ending inside a group is expressible on draft-07 and drafts 20 through 23 \
                 alone. Ask for \
                 the whole group with SubscribeEnd::EndOfGroup",
                draft.number()
            ))),
        }
    }

    /// The end Group as drafts 17 and later write it: a delta from the start
    /// Group.
    ///
    /// # Errors
    ///
    /// An `end_group` below `start_group`. The delta is unsigned and there is no
    /// such filter; drafts 08 through 16 have an absolute field and would put
    /// the range on the wire, where the publisher refuses it. The difference is
    /// where the refusal happens, not whether the range is legal.
    pub fn end_group_delta(&self) -> Result<Option<u64>, AnyConnectionError> {
        let Some(end_group) = self.end_group() else {
            return Ok(None);
        };
        end_group.checked_sub(self.start_group).map(Some).ok_or_else(|| {
            AnyConnectionError::facade(format!(
                "subscribe_range: a range from Group {} to Group {end_group} runs backwards, and \
                 drafts 17 and later encode the end Group as an unsigned delta from the start",
                self.start_group
            ))
        })
    }

    /// This range as the filter parameter drafts 15 through 19 carry it in.
    ///
    /// `delta` is what those drafts disagree about among themselves: 15 and 16
    /// write the End Group out in full, and 17 introduced the delta. The codec's
    /// [`SubscriptionFilter`](moqtap_codec::subscription_filter::SubscriptionFilter)
    /// refuses a filter whose end is spelled the other draft's way, so the two
    /// cannot be mixed up silently here.
    ///
    /// # Errors
    ///
    /// [`SubscribeEnd::ThroughObject`], which these five drafts have no field
    /// for — the same wall drafts 08 through 14 hit, one layer along. It is
    /// worth saying twice because it is not obvious from the shape of the code:
    /// the filter these drafts carry has a Start *Location* and an End *Group*,
    /// so a range ending inside a group has nowhere to put its Object and would
    /// otherwise be written out as the whole group with nothing to say it had
    /// been widened.
    ///
    /// And an `end_group` below `start_group` on the drafts that write a delta.
    pub fn subscription_filter(
        &self,
        draft: DraftVersion,
        delta: bool,
    ) -> Result<moqtap_codec::subscription_filter::SubscriptionFilter, AnyConnectionError> {
        use moqtap_codec::subscription_filter::{FilterEnd, SubscriptionFilter};

        let end_group = match (self.group_only_end(draft)?, delta) {
            (None, _) => None,
            (Some(group), false) => Some(FilterEnd::Group(group)),
            (Some(_), true) => {
                Some(FilterEnd::GroupDelta(self.end_group_delta()?.unwrap_or_default()))
            }
        };
        Ok(SubscriptionFilter {
            filter_type: self.filter_type(),
            start_location: Some(self.start_location()),
            end_group,
        })
    }

    /// This range as the draft-20 `LOCATION_FILTER` that carries it.
    ///
    /// Two fields for an open-ended range, three for one through the end of a
    /// Group, four for one ending at an Object — Section 5.1.2 selects the shape
    /// by how many fields the value holds, so each of the three is a different
    /// constructor rather than the same one with values left out.
    ///
    /// # `{0, 0}` means the opposite here, and is refused
    ///
    /// On drafts 07 through 19 and on draft-22 an AbsoluteStart at `{0, 0}` is
    /// the beginning of the track. Draft-20 Section 5.1.2 gives the two-field filter `{0, 0}` to
    /// **Next Object** — `{Largest Object.Group, Largest Object.Object + 1}`,
    /// or `{0,0}` where nothing has been delivered — which is the live edge and
    /// not the beginning. The identical call would therefore ask every other draft
    /// for everything and draft-20 for nothing that has already happened, and
    /// nothing on the wire says which was meant.
    ///
    /// So it is refused, and the error names both ways round it: a range
    /// (`through_end_of_group`, which is three fields and unambiguous) for the
    /// beginning of the track, and
    /// [`LocationFilter::next_object`](crate::draft20::fill::LocationFilter::next_object)
    /// through the draft-20 variant for the live edge. This is the only value, on
    /// drafts 20 and 21, where the two readings collide: a `{0, 0}` start with an
    /// end beside it is three or four fields and means what it says, and any
    /// other start location is unambiguous with or without one.
    ///
    /// # Errors
    ///
    /// The `{0, 0}` collision above, and an `end_group` below `start_group`, for
    /// which see [`Self::end_group_delta`].
    /// The name carries the draft because the type does: `LOCATION_FILTER`
    /// is draft-20's and later's, and each draft's `fill` module declares its
    /// own `LocationFilter`. An unsuffixed name would be two inherent methods
    /// of one name the moment a second draft defines the parameter.
    #[cfg(feature = "draft20")]
    pub fn location_filter_draft20(
        &self,
    ) -> Result<crate::draft20::fill::LocationFilter, AnyConnectionError> {
        use crate::draft20::fill::LocationFilter;

        let filter = match self.end {
            SubscribeEnd::Open if self.start_group == 0 && self.start_object == 0 => {
                return Err(AnyConnectionError::facade(
                    "subscribe_range: draft-20 Section 5.1.2 reads a two-field LOCATION_FILTER of \
                     {0, 0} as Next Object — the live edge — where drafts 07 through 19 read an \
                     AbsoluteStart at {0, 0} as the beginning of the track. For the beginning, \
                     give the range an end: SubscribeRange::through_end_of_group. For the live \
                     edge, LocationFilter::next_object through the Draft20 variant",
                ));
            }
            SubscribeEnd::Open => {
                Ok(LocationFilter::absolute_start(self.start_group, self.start_object))
            }
            SubscribeEnd::EndOfGroup(_) => LocationFilter::range(
                self.start_group,
                self.start_object,
                self.end_group_delta()?.unwrap_or_default(),
            ),
            SubscribeEnd::ThroughObject { end_object, .. } => LocationFilter::range_to(
                self.start_group,
                self.start_object,
                self.end_group_delta()?.unwrap_or_default(),
                end_object,
            ),
        };
        filter.map_err(|e| AnyConnectionError::facade(e.to_string()))
    }
    /// This range as the draft-21 `LOCATION_FILTER` that carries it.
    ///
    /// Two fields for an open-ended range, three for one through the end of a
    /// Group, four for one ending at an Object — Section 9.20.10 selects the shape
    /// by how many fields the value holds, so each of the three is a different
    /// constructor rather than the same one with values left out.
    ///
    /// # `{0, 0}` means the opposite here, and is refused
    ///
    /// On drafts 07 through 19 and on draft-22 an AbsoluteStart at `{0, 0}` is
    /// the beginning of the track. Draft-21 Section 9.20.10 gives the two-field filter `{0, 0}` to
    /// **Next Object** — `{Largest Object.Group, Largest Object.Object + 1}`,
    /// or `{0,0}` where nothing has been delivered — which is the live edge and
    /// not the beginning. The identical call would therefore ask every other draft
    /// for everything and draft-21 for nothing that has already happened, and
    /// nothing on the wire says which was meant.
    ///
    /// So it is refused, and the error names both ways round it: a range
    /// (`through_end_of_group`, which is three fields and unambiguous) for the
    /// beginning of the track, and
    /// [`LocationFilter::next_object`](crate::draft21::fill::LocationFilter::next_object)
    /// through the draft-21 variant for the live edge. This is the only value, on
    /// drafts 20 and 21, where the two readings collide: a `{0, 0}` start with an
    /// end beside it is three or four fields and means what it says, and any
    /// other start location is unambiguous with or without one.
    ///
    /// # Errors
    ///
    /// The `{0, 0}` collision above, and an `end_group` below `start_group`, for
    /// which see [`Self::end_group_delta`].
    /// The name carries the draft because the type does: `LOCATION_FILTER`
    /// is draft-21's and later's, and each draft's `fill` module declares its
    /// own `LocationFilter`. An unsuffixed name would be two inherent methods
    /// of one name the moment a second draft defines the parameter.
    #[cfg(feature = "draft21")]
    pub fn location_filter_draft21(
        &self,
    ) -> Result<crate::draft21::fill::LocationFilter, AnyConnectionError> {
        use crate::draft21::fill::LocationFilter;

        let filter = match self.end {
            SubscribeEnd::Open if self.start_group == 0 && self.start_object == 0 => {
                return Err(AnyConnectionError::facade(
                    "subscribe_range: draft-21 Section 9.20.10 reads a two-field LOCATION_FILTER of \
                     {0, 0} as Next Object — the live edge — where drafts 07 through 19 read an \
                     AbsoluteStart at {0, 0} as the beginning of the track. For the beginning, \
                     give the range an end: SubscribeRange::through_end_of_group. For the live \
                     edge, LocationFilter::next_object through the Draft21 variant",
                ));
            }
            SubscribeEnd::Open => {
                Ok(LocationFilter::absolute_start(self.start_group, self.start_object))
            }
            SubscribeEnd::EndOfGroup(_) => LocationFilter::range(
                self.start_group,
                self.start_object,
                self.end_group_delta()?.unwrap_or_default(),
            ),
            SubscribeEnd::ThroughObject { end_object, .. } => LocationFilter::range_to(
                self.start_group,
                self.start_object,
                self.end_group_delta()?.unwrap_or_default(),
                end_object,
            ),
        };
        filter.map_err(|e| AnyConnectionError::facade(e.to_string()))
    }
    /// This range as the draft-22 `LOCATION_FILTER` that carries it.
    ///
    /// Location Filter Type 0x02 for an open-ended range, 0x03 for one through
    /// the end of a Group, 0x04 for one ending at an Object — Section 9.20.9
    /// names the shape by its type, so each is a different constructor.
    ///
    /// # `{0, 0}` means what it says here
    ///
    /// An open range from `{0, 0}` is type 0x02 with both fields zero, which
    /// draft-22 reads as an absolute start at the beginning of the track, as
    /// an AbsoluteStart at `{0, 0}` was read before the field count chose the
    /// shape. The live edge is a type of its own, "If Location Filter Type is
    /// 0x05, no fields follow and it specifies the Next Object", so nothing on
    /// this draft collides with the beginning of the track and nothing is
    /// refused for it.
    /// [`LocationFilter::next_object`](crate::draft22::fill::LocationFilter::next_object)
    /// through the draft-22 variant is the live edge.
    ///
    /// # Errors
    ///
    /// An `end_group` below `start_group`, for which see
    /// [`Self::end_group_delta`].
    /// The name carries the draft because the type does: each draft's `fill`
    /// module declares its own `LocationFilter`, and draft-22's writes a
    /// `Location Filter Type` that draft-21's has no field for.
    #[cfg(feature = "draft22")]
    pub fn location_filter_draft22(
        &self,
    ) -> Result<crate::draft22::fill::LocationFilter, AnyConnectionError> {
        use crate::draft22::fill::LocationFilter;

        let filter = match self.end {
            SubscribeEnd::Open => {
                Ok(LocationFilter::absolute_start(self.start_group, self.start_object))
            }
            SubscribeEnd::EndOfGroup(_) => LocationFilter::range(
                self.start_group,
                self.start_object,
                self.end_group_delta()?.unwrap_or_default(),
            ),
            SubscribeEnd::ThroughObject { end_object, .. } => LocationFilter::range_to(
                self.start_group,
                self.start_object,
                self.end_group_delta()?.unwrap_or_default(),
                end_object,
            ),
        };
        filter.map_err(|e| AnyConnectionError::facade(e.to_string()))
    }
    /// This range as the draft-23 `LOCATION_FILTER` that carries it.
    ///
    /// Location Filter Type 0x02 for an open-ended range, 0x03 for one through
    /// the end of a Group, 0x04 for one ending at an Object (draft-23 Section
    /// 9.19.9). An open range from `{0, 0}` is type 0x02 with both fields zero,
    /// the beginning of the track; the live edge is type 0x05, "If Location
    /// Filter Type is 0x05, no fields follow and it specifies the Next Object",
    /// built by
    /// [`LocationFilter::next_object`](crate::draft23::fill::LocationFilter::next_object).
    ///
    /// # Errors
    ///
    /// An `end_group` below `start_group`, for which see
    /// [`Self::end_group_delta`].
    #[cfg(feature = "draft23")]
    pub fn location_filter_draft23(
        &self,
    ) -> Result<crate::draft23::fill::LocationFilter, AnyConnectionError> {
        use crate::draft23::fill::LocationFilter;

        let filter = match self.end {
            SubscribeEnd::Open => {
                Ok(LocationFilter::absolute_start(self.start_group, self.start_object))
            }
            SubscribeEnd::EndOfGroup(_) => LocationFilter::range(
                self.start_group,
                self.start_object,
                self.end_group_delta()?.unwrap_or_default(),
            ),
            SubscribeEnd::ThroughObject { end_object, .. } => LocationFilter::range_to(
                self.start_group,
                self.start_object,
                self.end_group_delta()?.unwrap_or_default(),
                end_object,
            ),
        };
        filter.map_err(|e| AnyConnectionError::facade(e.to_string()))
    }
}

/// A request made through [`AnyConnection`], in whichever form the negotiated
/// draft carries it.
///
/// Drafts 07-15 put every request on the single bidirectional control stream,
/// so all a requester keeps is the request ID it was allocated. Draft-16 moved
/// one request off it: Section 3.3 there names "two uses of bidirectional
/// streams, the control stream, which begins with CLIENT_SETUP, and
/// SUBSCRIBE_NAMESPACE", so a namespace subscription on that draft owns a
/// stream and everything else does not. From draft-17 on every request does,
/// and the stream *is* the correlation — responses on those drafts carry no
/// request ID at all. The variants reflect that split rather than hiding it.
///
/// Hold on to this value for as long as the request is live. Dropping a
/// per-request variant while its request is live cancels it: an unfinished one
/// resets its stream, a finished one stops its receive half. Dropping
/// [`AnyRequest::ControlPlane`] does nothing, because there is no stream.
///
/// The per-request variants are large — a `RequestStream` holds both halves of
/// a QUIC stream — and `ControlPlane` is two small fields. That disparity is
/// only visible when a single draft from 17 on is the only one enabled; with
/// more than one, the largest variants are the same size as each other.
/// Boxing them to close it would put an allocation on every request of every
/// draft to flatter a build no released configuration uses.
#[allow(clippy::large_enum_variant)]
#[must_use = "dropping a request stream cancels the request"]
pub enum AnyRequest {
    /// Drafts 07-16: the request was written on the control stream and is
    /// identified only by its request ID.
    ControlPlane {
        /// The request ID the endpoint allocated.
        request_id: moqtap_codec::varint::VarInt,
        /// The draft that allocated it.
        draft: DraftVersion,
    },
    /// Draft-16: a namespace subscription, the one request on that draft that
    /// owns a bidirectional stream. Every other draft-16 request comes back as
    /// [`AnyRequest::ControlPlane`].
    #[cfg(feature = "draft16")]
    Draft16(crate::draft16::connection::NamespaceStream),
    /// Draft-17: the request owns a bidirectional stream.
    #[cfg(feature = "draft17")]
    Draft17(crate::draft17::connection::RequestStream),
    /// Draft-18: the request owns a bidirectional stream.
    #[cfg(feature = "draft18")]
    Draft18(crate::draft18::connection::RequestStream),
    /// Draft-19: the request owns a bidirectional stream.
    #[cfg(feature = "draft19")]
    Draft19(crate::draft19::connection::RequestStream),
    /// Draft-20: the request owns a bidirectional stream.
    #[cfg(feature = "draft20")]
    Draft20(crate::draft20::connection::RequestStream),
    /// Draft-21: the request owns a bidirectional stream.
    #[cfg(feature = "draft21")]
    Draft21(crate::draft21::connection::RequestStream),
    /// Draft-22: the request owns a bidirectional stream.
    #[cfg(feature = "draft22")]
    Draft22(crate::draft22::connection::RequestStream),
    /// Draft-23: the request owns a bidirectional stream.
    #[cfg(feature = "draft23")]
    Draft23(crate::draft23::connection::RequestStream),
}

impl AnyRequest {
    /// The request ID this request was allocated.
    pub fn request_id(&self) -> moqtap_codec::varint::VarInt {
        match self {
            Self::ControlPlane { request_id, .. } => *request_id,
            #[cfg(feature = "draft16")]
            Self::Draft16(r) => r.request_id(),
            #[cfg(feature = "draft17")]
            Self::Draft17(r) => r.request_id(),
            #[cfg(feature = "draft18")]
            Self::Draft18(r) => r.request_id(),
            #[cfg(feature = "draft19")]
            Self::Draft19(r) => r.request_id(),
            #[cfg(feature = "draft20")]
            Self::Draft20(r) => r.request_id(),
            #[cfg(feature = "draft21")]
            Self::Draft21(r) => r.request_id(),
            #[cfg(feature = "draft22")]
            Self::Draft22(r) => r.request_id(),
            #[cfg(feature = "draft23")]
            Self::Draft23(r) => r.request_id(),
        }
    }

    /// The draft that carries this request.
    pub fn draft(&self) -> DraftVersion {
        match self {
            Self::ControlPlane { draft, .. } => *draft,
            #[cfg(feature = "draft16")]
            Self::Draft16(r) => r.draft(),
            #[cfg(feature = "draft17")]
            Self::Draft17(r) => r.draft(),
            #[cfg(feature = "draft18")]
            Self::Draft18(r) => r.draft(),
            #[cfg(feature = "draft19")]
            Self::Draft19(r) => r.draft(),
            #[cfg(feature = "draft20")]
            Self::Draft20(r) => r.draft(),
            #[cfg(feature = "draft21")]
            Self::Draft21(r) => r.draft(),
            #[cfg(feature = "draft22")]
            Self::Draft22(r) => r.draft(),
            #[cfg(feature = "draft23")]
            Self::Draft23(r) => r.draft(),
        }
    }

    /// Which stream this request owns, or `None` on a draft that carries
    /// requests on the shared control stream.
    ///
    /// This is the observable difference between the two variants: a caller
    /// that needs to correlate a response by stream — which is the only
    /// correlation drafts 17-19 offer — gets `Some` exactly when the draft
    /// provides one.
    ///
    /// The number is the QUIC stream ID (RFC 9000 Section 2.1), as on
    /// [`AnySubgroupWriter::stream_id`].
    pub fn stream_id(&self) -> Option<u64> {
        match self {
            Self::ControlPlane { .. } => None,
            #[cfg(feature = "draft16")]
            Self::Draft16(r) => Some(r.stream_id()),
            #[cfg(feature = "draft17")]
            Self::Draft17(r) => Some(r.stream_id()),
            #[cfg(feature = "draft18")]
            Self::Draft18(r) => Some(r.stream_id()),
            #[cfg(feature = "draft19")]
            Self::Draft19(r) => Some(r.stream_id()),
            #[cfg(feature = "draft20")]
            Self::Draft20(r) => Some(r.stream_id()),
            #[cfg(feature = "draft21")]
            Self::Draft21(r) => Some(r.stream_id()),
            #[cfg(feature = "draft22")]
            Self::Draft22(r) => Some(r.stream_id()),
            #[cfg(feature = "draft23")]
            Self::Draft23(r) => Some(r.stream_id()),
        }
    }

    /// Cancel the request by resetting its stream with `code`.
    ///
    /// Only a request that owns a stream can do this, which is a draft-16
    /// namespace subscription and every request from draft-17 on. Cancelling a
    /// request that lives on the control stream means sending a message
    /// (UNSUBSCRIBE, FETCH_CANCEL, and so on), which needs the connection and
    /// is therefore not reachable from the request handle alone. There this
    /// refuses rather than silently doing nothing.
    #[allow(unused_variables)]
    pub fn cancel(&mut self, code: u64) -> Result<(), AnyConnectionError> {
        match self {
            Self::ControlPlane { draft, .. } => Err(AnyConnectionError::facade(format!(
                "cancel: draft {draft:?} carries this request on the control stream, so the \
                 request handle has no stream to reset; send the draft's own cancellation \
                 message instead"
            ))),
            #[cfg(feature = "draft16")]
            Self::Draft16(r) => r.cancel(code).map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            Self::Draft17(r) => r.cancel(code).map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            Self::Draft18(r) => r.cancel(code).map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(r) => r.cancel(code).map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(r) => r.cancel(code).map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            Self::Draft21(r) => r.cancel(code).map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            Self::Draft22(r) => r.cancel(code).map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            Self::Draft23(r) => r.cancel(code).map_err(AnyConnectionError::from),
        }
    }
}

/// A request the **peer** made, and the handle this side answers it through.
///
/// The mirror of [`AnyRequest`], and split the same way and for the same
/// reason: drafts 07 through 16 carry every request on one shared control
/// stream and identify it by its Request ID, and from draft-17 each request
/// owns a bidirectional stream that *is* its identity. What differs is who
/// allocated the ID — here the peer did, so it is read off the message rather
/// than out of this endpoint's own sequence.
///
/// There is no `Draft16` stream variant, unlike [`AnyRequest`]. Draft-16 gave a
/// stream to namespace *subscriptions* alone, and an inbound SUBSCRIBE on that
/// draft still arrives on the control stream.
///
/// Dropping an unanswered request from draft-17 on resets its stream, which the
/// peer reads as a refusal. Dropping a [`AnyInboundRequest::ControlPlane`] does
/// nothing at all, and the peer is left waiting: refuse it with
/// [`AnyConnection::refuse`].
#[allow(clippy::large_enum_variant)]
#[must_use = "dropping an unanswered request refuses it on the drafts that can"]
pub enum AnyInboundRequest {
    /// Drafts 07-16: identified only by the Request ID the peer allocated.
    ControlPlane {
        /// The Request ID the peer put on the message.
        request_id: moqtap_codec::varint::VarInt,
        /// The draft that carried it.
        draft: DraftVersion,
    },
    /// Draft-17: the request arrived on a bidirectional stream of its own.
    #[cfg(feature = "draft17")]
    Draft17(crate::draft17::connection::RequestStream),
    /// Draft-18: the request arrived on a bidirectional stream of its own.
    #[cfg(feature = "draft18")]
    Draft18(crate::draft18::connection::RequestStream),
    /// Draft-19: the request arrived on a bidirectional stream of its own.
    #[cfg(feature = "draft19")]
    Draft19(crate::draft19::connection::RequestStream),
    /// Draft-20: the request arrived on a bidirectional stream of its own.
    #[cfg(feature = "draft20")]
    Draft20(crate::draft20::connection::RequestStream),
    /// Draft-21: the request arrived on a bidirectional stream of its own.
    #[cfg(feature = "draft21")]
    Draft21(crate::draft21::connection::RequestStream),
    /// Draft-22: the request arrived on a bidirectional stream of its own.
    #[cfg(feature = "draft22")]
    Draft22(crate::draft22::connection::RequestStream),
    /// Draft-23: the request arrived on a bidirectional stream of its own.
    #[cfg(feature = "draft23")]
    Draft23(crate::draft23::connection::RequestStream),
}

impl AnyInboundRequest {
    /// The Request ID the peer allocated for this request.
    pub fn request_id(&self) -> moqtap_codec::varint::VarInt {
        match self {
            Self::ControlPlane { request_id, .. } => *request_id,
            #[cfg(feature = "draft17")]
            Self::Draft17(r) => r.request_id(),
            #[cfg(feature = "draft18")]
            Self::Draft18(r) => r.request_id(),
            #[cfg(feature = "draft19")]
            Self::Draft19(r) => r.request_id(),
            #[cfg(feature = "draft20")]
            Self::Draft20(r) => r.request_id(),
            #[cfg(feature = "draft21")]
            Self::Draft21(r) => r.request_id(),
            #[cfg(feature = "draft22")]
            Self::Draft22(r) => r.request_id(),
            #[cfg(feature = "draft23")]
            Self::Draft23(r) => r.request_id(),
        }
    }

    /// The draft that carries this request.
    pub fn draft(&self) -> DraftVersion {
        match self {
            Self::ControlPlane { draft, .. } => *draft,
            #[cfg(feature = "draft17")]
            Self::Draft17(r) => r.draft(),
            #[cfg(feature = "draft18")]
            Self::Draft18(r) => r.draft(),
            #[cfg(feature = "draft19")]
            Self::Draft19(r) => r.draft(),
            #[cfg(feature = "draft20")]
            Self::Draft20(r) => r.draft(),
            #[cfg(feature = "draft21")]
            Self::Draft21(r) => r.draft(),
            #[cfg(feature = "draft22")]
            Self::Draft22(r) => r.draft(),
            #[cfg(feature = "draft23")]
            Self::Draft23(r) => r.draft(),
        }
    }

    /// The transport stream this request arrived on, or `None` on a draft that
    /// carries inbound requests on the shared control stream.
    ///
    /// The same observable difference [`AnyRequest::stream_id`] exposes, in the
    /// other direction.
    pub fn stream_id(&self) -> Option<u64> {
        match self {
            Self::ControlPlane { .. } => None,
            #[cfg(feature = "draft17")]
            Self::Draft17(r) => Some(r.stream_id()),
            #[cfg(feature = "draft18")]
            Self::Draft18(r) => Some(r.stream_id()),
            #[cfg(feature = "draft19")]
            Self::Draft19(r) => Some(r.stream_id()),
            #[cfg(feature = "draft20")]
            Self::Draft20(r) => Some(r.stream_id()),
            #[cfg(feature = "draft21")]
            Self::Draft21(r) => Some(r.stream_id()),
            #[cfg(feature = "draft22")]
            Self::Draft22(r) => Some(r.stream_id()),
            #[cfg(feature = "draft23")]
            Self::Draft23(r) => Some(r.stream_id()),
        }
    }
}

/// What arrived from the peer, and whether this facade has a handle for it.
///
/// [`AnyConnection::recv_inbound`] returns one of these per message. Everything
/// is returned rather than filtered, because on drafts 07 through 16 the same
/// stream carries the peer's requests *and* the answers to this side's own —
/// a reader that quietly dropped what it was not looking for would swallow a
/// SUBSCRIBE_OK somebody was waiting on.
///
/// The variants differ in size for the reason [`AnyRequest`]'s do — one of them
/// carries a request stream and the other does not — and boxing to close the
/// gap would put an allocation on every message of every draft to flatter a
/// build no released configuration uses.
#[allow(clippy::large_enum_variant)]
pub enum AnyArrival {
    /// The peer subscribed to a track this session publishes.
    ///
    /// Answer it with [`AnyConnection::accept_subscribe`]. The message is the
    /// SUBSCRIBE as it arrived, which is where the track it names lives — and,
    /// on drafts 07 through 11, the Track Alias the subscriber chose.
    Subscribe {
        /// The SUBSCRIBE, decoded by the negotiated draft.
        message: moqtap_codec::dispatch::AnyControlMessage,
        /// The handle to answer it through.
        request: AnyInboundRequest,
    },
    /// Anything else the peer sent.
    ///
    /// On drafts 07 through 16 that is any control message which is not a
    /// SUBSCRIBE: a response to one of this side's own requests, or something
    /// sent unprompted such as MAX_REQUEST_ID. It has already been dispatched
    /// into the endpoint by the time it arrives here, so the session's state is
    /// correct whether the caller reads it or not. A FETCH on drafts 08-16 has
    /// already been refused with NOT_SUPPORTED, as [`AnyConnection::recv_inbound`]
    /// describes.
    ///
    /// From draft-17 it is a request of a kind this facade has no entry point
    /// for, and **it has already been refused**: REQUEST_ERROR with
    /// NOT_SUPPORTED and a retry interval of 0, then FIN. There is no handle in
    /// this variant to answer it otherwise. That asymmetry is real: on the
    /// older drafts this variant is passive, and on the newer ones producing it
    /// refuses something.
    Other(moqtap_codec::dispatch::AnyControlMessage),
}

/// One object on a subgroup stream, in the terms every draft shares.
///
/// The drafts give a subgroup object five different struct shapes, and
/// what varies between them is bookkeeping rather than content: whether the
/// extension block is counted or measured, whether the status is a field that
/// is always present or an `Option`, whether the declared length is stored
/// beside the payload or derived from it. None of that is a choice a caller
/// makes. What a caller has is an ID and some bytes.
///
/// The extension block is absent here for a different reason than the rest. It
/// is a property of the **stream**, not of the object — the header settles it
/// once, and an object with nothing to put in the block still writes a length
/// of zero on a stream that carries one, which is why
/// [`moqtap_codec::dispatch::AnySubgroupHeader::carries_extension_block`] is
/// asked of the header. [`AnyConnection::open_subgroup`] opens streams that
/// carry none wherever a draft has a way to say so — eleven of the drafts;
/// [`AnyConnection::accept_subgroup`] reads whichever kind the peer opened, and
/// hands the header over so a caller can ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyObject {
    /// The Object ID, resolved.
    ///
    /// Drafts 14 and later encode it as a delta against the object before it on
    /// the same stream. The per-draft reader has already undone that, so this
    /// is the absolute ID on every draft and a caller never sees the encoding.
    pub object_id: u64,
    /// The payload. Empty when `status` is `Some`.
    pub payload: Vec<u8>,
    /// The Object Status wire code, or `None` when the object carried a payload
    /// instead.
    ///
    /// `None` means the same thing on all the drafts, which is why this is
    /// an `Option` even though half of them model the status as a field that is
    /// always there. Every draft writes the status **only** when the declared
    /// payload length is zero, because the status and the payload occupy the
    /// same position on the wire: no sequence of bytes states both. So the
    /// question "did this object carry a status?" has one answer per object,
    /// and it is the answer the wire gives rather than the one a particular
    /// draft's struct happens to hold.
    pub status: Option<u64>,
}

/// Whether a stream [`AnyConnection::open_subgroup`] opens begins its subgroup.
///
/// draft-18 Section 2.2, unchanged through draft-23 Section 2.2: "When the
/// Original Publisher opens a new subgroup, it MUST set the FIRST_OBJECT bit".
/// Drafts 07-17 define no such bit, and the two values write the same header
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubgroupStart {
    /// The stream opens a new subgroup: its first object is the first ever
    /// published in that subgroup. Sets FIRST_OBJECT on drafts 18-23.
    First,
    /// The stream continues a subgroup an earlier stream began. Leaves
    /// FIRST_OBJECT clear.
    Later,
}

/// A subgroup stream this endpoint opened and is writing objects to.
///
/// Returned by [`AnyConnection::open_subgroup`]. The header is already on the
/// wire by the time this exists — opening the stream and framing it are one
/// step, because a unidirectional stream with no header on it is not a subgroup
/// stream and there is nothing a caller could do with one.
///
/// End it with [`Self::finish`]. Dropping it unfinished resets the stream with
/// code 0x1, which is CANCELLED where the draft defines stream reset codes. The
/// drafts that define none get the same value.
///
/// Unlike [`AnyRequest`], there is no era split here and no variant that stands
/// for "the draft has no stream for this". Every draft from 07 on carries
/// subgroup objects on a unidirectional stream of their own, and this is the
/// first part of the facade that spans every draft without a footnote. The
/// walls that stop the control plane at draft-11 — no ANNOUNCE, no
/// TRACK_STATUS_REQUEST, a request ceiling granted by a message this crate
/// cannot send — are all about *requests*, and none of them touches a data
/// stream.
#[allow(clippy::large_enum_variant)]
pub enum AnySubgroupWriter {
    /// Draft-07's subgroup stream.
    #[cfg(feature = "draft07")]
    Draft07(crate::draft07::connection::FramedSendStream),
    /// Draft-08's subgroup stream.
    #[cfg(feature = "draft08")]
    Draft08(crate::draft08::connection::FramedSendStream),
    /// Draft-09's subgroup stream.
    #[cfg(feature = "draft09")]
    Draft09(crate::draft09::connection::FramedSendStream),
    /// Draft-10's subgroup stream.
    #[cfg(feature = "draft10")]
    Draft10(crate::draft10::connection::FramedSendStream),
    /// Draft-11's subgroup stream.
    #[cfg(feature = "draft11")]
    Draft11(crate::draft11::connection::FramedSendStream),
    /// Draft-12's subgroup stream.
    #[cfg(feature = "draft12")]
    Draft12(crate::draft12::connection::FramedSendStream),
    /// Draft-13's subgroup stream.
    #[cfg(feature = "draft13")]
    Draft13(crate::draft13::connection::FramedSendStream),
    /// Draft-14's subgroup stream.
    #[cfg(feature = "draft14")]
    Draft14(crate::draft14::connection::FramedSendStream),
    /// Draft-15's subgroup stream.
    #[cfg(feature = "draft15")]
    Draft15(crate::draft15::connection::FramedSendStream),
    /// Draft-16's subgroup stream.
    #[cfg(feature = "draft16")]
    Draft16(crate::draft16::connection::FramedSendStream),
    /// Draft-17's subgroup stream.
    #[cfg(feature = "draft17")]
    Draft17(crate::draft17::connection::FramedSendStream),
    /// Draft-18's subgroup stream.
    #[cfg(feature = "draft18")]
    Draft18(crate::draft18::connection::FramedSendStream),
    /// Draft-19's subgroup stream.
    #[cfg(feature = "draft19")]
    Draft19(crate::draft19::connection::FramedSendStream),
    /// Draft-20's subgroup stream.
    #[cfg(feature = "draft20")]
    Draft20(crate::draft20::connection::FramedSendStream),
    /// Draft-21's subgroup stream.
    #[cfg(feature = "draft21")]
    Draft21(crate::draft21::connection::FramedSendStream),
    /// Draft-22's subgroup stream.
    #[cfg(feature = "draft22")]
    Draft22(crate::draft22::connection::FramedSendStream),
    /// Draft-23's subgroup stream.
    #[cfg(feature = "draft23")]
    Draft23(crate::draft23::connection::FramedSendStream),
}

/// Expands one body per group of drafts that share a shape, over
/// [`AnySubgroupWriter`], [`AnySubgroupReader`] or [`AnyFetchReader`].
///
/// Every arm is `#[cfg]`-gated on its own draft feature and a catch-all closes
/// the match, so a single-draft build compiles with every other draft's arm removed and a
/// no-draft build compiles with all of them removed. The same shape
/// `moqtap_codec`'s `subgroup_header_accessor!` generates, and for the same
/// reason: the alternative is a hand-written arm per draft per method, of which
/// at most five differ.
///
/// Named for data streams rather than for subgroups because a fetch stream is
/// the other kind and reads through the same shape. Every variant it is used
/// over therefore holds **exactly one** field — which is why
/// [`AnyFetchReader::Draft16`] wraps its stream and its resolver in a
/// [`Draft16FetchStream`] instead of being a two-field variant.
macro_rules! data_stream_dispatch {
    (
        $enum:ident, $self:expr,
        $( [ $( $variant:ident @ $feat:literal ),+ $(,)? ] => |$s:ident, $draft:ident| $body:expr ),+ $(,)?
    ) => {
        match $self {
            $($(
                #[cfg(feature = $feat)]
                $enum::$variant($s) => {
                    #[allow(unused_variables)]
                    let $draft = DraftVersion::$variant;
                    $body
                }
            )+)+
            #[allow(unreachable_patterns)]
            _ => unreachable!("no draft feature is enabled"),
        }
    };
}

impl AnySubgroupWriter {
    /// The draft framing this stream.
    pub fn draft(&self) -> DraftVersion {
        data_stream_dispatch! {
            AnySubgroupWriter, self,
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13", Draft14 @ "draft14", Draft15 @ "draft15",
                Draft16 @ "draft16", Draft17 @ "draft17", Draft18 @ "draft18",
                Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |_s, draft| draft,
        }
    }

    /// Which stream this subgroup is being written on.
    ///
    /// Bare rather than an `Option`, unlike [`AnyRequest::stream_id`]: a
    /// subgroup stream *is* a stream on every draft, so there is no era for the
    /// option to describe.
    ///
    /// The number is the QUIC stream ID (RFC 9000 Section 2.1): its low two
    /// bits say who opened the stream and which way it runs.
    pub fn stream_id(&self) -> u64 {
        data_stream_dispatch! {
            AnySubgroupWriter, self,
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13", Draft14 @ "draft14", Draft15 @ "draft15",
                Draft16 @ "draft16", Draft17 @ "draft17", Draft18 @ "draft18",
                Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |s, _draft| s.stream_id(),
        }
    }

    /// Append one object carrying `payload` under `object_id`.
    ///
    /// # What this fills in, and why none of it is an argument
    ///
    /// The declared payload length is `payload.len()`, always. Drafts 15 and
    /// later store it as a field of the object and refuse an object whose
    /// field disagrees with the bytes beside it — the length is already on the
    /// wire ahead of the payload, so a disagreement produces a frame no reader
    /// can parse and no writer can repair. Drafts 07 through 14 overwrite the
    /// field for the same reason. A caller has no way to want a third answer.
    ///
    /// The status is `Normal` when the payload is empty and absent when it is
    /// not, which is the only pair the wire can express: the status field and
    /// the payload occupy the same position. An object with bytes and a
    /// non-Normal status is asking for two framings at once, and the per-draft
    /// writers refuse it. Sending a real status — END_OF_GROUP, END_OF_TRACK —
    /// is a different call with different rules about where on the track it may
    /// appear, and is reached through the draft's own `Connection` rather than
    /// invented here.
    ///
    /// The extension block is empty, and whether one is written at all was
    /// settled by the header [`AnyConnection::open_subgroup`] put on the
    /// stream. That is not this method's to change: an object that guessed
    /// differently from its header would misframe every object after it.
    // `length` is read by every family but draft-14's, which derives it, and
    // `empty` by draft-14's and later alone, where the status is an `Option`.
    // A single-draft build keeps one arm and so leaves one of them unread.
    #[allow(unused_variables)]
    pub async fn write_object(
        &mut self,
        object_id: u64,
        payload: &[u8],
    ) -> Result<(), AnyConnectionError> {
        use moqtap_codec::varint::VarInt;
        let id = VarInt::from_u64(object_id)
            .map_err(|e| AnyConnectionError::facade(format!("object id {object_id}: {e}")))?;
        let length = VarInt::from_usize(payload.len());
        let empty = payload.is_empty();
        // Five shapes across the drafts, and each one is written once
        // as a macro taking the draft's module. A macro rather than a shared
        // arm because the stream in hand is a different concrete type in every
        // variant: `FramedSendStream` names one struct per draft, not one, so a
        // body written once and matched against several variants type-checks
        // against none of them.
        #[allow(unused_macros)]
        macro_rules! bare {
            // Draft-07 is the one draft with no extension block anywhere, so
            // its object header has no field for one.
            ($s:ident, $m:ident) => {{
                let object = crate::$m::event::SubgroupObject {
                    header: moqtap_codec::$m::data_stream::ObjectHeader {
                        object_id: id,
                        payload_length: length,
                        object_status: moqtap_codec::$m::types::ObjectStatus::Normal,
                    },
                    payload: payload.to_vec(),
                };
                $s.write_subgroup_object(&object).await.map_err(AnyConnectionError::from)
            }};
        }
        #[allow(unused_macros)]
        macro_rules! counted {
            // Draft-08 counts its extensions rather than measuring them.
            ($s:ident, $m:ident) => {{
                let object = crate::$m::event::SubgroupObject {
                    header: moqtap_codec::$m::data_stream::ObjectHeader {
                        object_id: id,
                        extension_count: VarInt::from_usize(0),
                        extensions: Vec::new(),
                        payload_length: length,
                        object_status: moqtap_codec::$m::types::ObjectStatus::Normal,
                    },
                    payload: payload.to_vec(),
                };
                $s.write_subgroup_object(&object).await.map_err(AnyConnectionError::from)
            }};
        }
        #[allow(unused_macros)]
        macro_rules! measured {
            // Draft-09 changed that count to a byte length, and every draft
            // through 13 kept it that way.
            ($s:ident, $m:ident) => {{
                let object = crate::$m::event::SubgroupObject {
                    header: moqtap_codec::$m::data_stream::ObjectHeader {
                        object_id: id,
                        extension_headers_length: VarInt::from_usize(0),
                        extensions: Vec::new(),
                        payload_length: length,
                        object_status: moqtap_codec::$m::types::ObjectStatus::Normal,
                    },
                    payload: payload.to_vec(),
                };
                $s.write_subgroup_object(&object).await.map_err(AnyConnectionError::from)
            }};
        }
        #[allow(unused_macros)]
        macro_rules! derived {
            // Draft-14 takes the declared length from the payload and so has no
            // field for it, and is the one draft to name the status field
            // `status` rather than `object_status`.
            ($s:ident, $m:ident) => {{
                let object = moqtap_codec::$m::data_stream::SubgroupObject {
                    object_id: id,
                    extension_headers: Vec::new(),
                    status: empty.then_some(moqtap_codec::$m::types::ObjectStatus::Normal),
                    payload: payload.to_vec(),
                };
                $s.write_subgroup_object(&object).await.map_err(AnyConnectionError::from)
            }};
        }
        #[allow(unused_macros)]
        macro_rules! declared {
            // Drafts 15 and later put the length back and refuse an object
            // whose field disagrees with the bytes beside it.
            ($s:ident, $m:ident) => {{
                let object = moqtap_codec::$m::data_stream::SubgroupObject {
                    object_id: id,
                    extension_headers: Vec::new(),
                    payload_length: length,
                    object_status: empty.then_some(moqtap_codec::$m::types::ObjectStatus::Normal),
                    payload: payload.to_vec(),
                };
                $s.write_subgroup_object(&object).await.map_err(AnyConnectionError::from)
            }};
        }

        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(s) => bare!(s, draft07),
            #[cfg(feature = "draft08")]
            Self::Draft08(s) => counted!(s, draft08),
            #[cfg(feature = "draft09")]
            Self::Draft09(s) => measured!(s, draft09),
            #[cfg(feature = "draft10")]
            Self::Draft10(s) => measured!(s, draft10),
            #[cfg(feature = "draft11")]
            Self::Draft11(s) => measured!(s, draft11),
            #[cfg(feature = "draft12")]
            Self::Draft12(s) => measured!(s, draft12),
            #[cfg(feature = "draft13")]
            Self::Draft13(s) => measured!(s, draft13),
            #[cfg(feature = "draft14")]
            Self::Draft14(s) => derived!(s, draft14),
            #[cfg(feature = "draft15")]
            Self::Draft15(s) => declared!(s, draft15),
            #[cfg(feature = "draft16")]
            Self::Draft16(s) => declared!(s, draft16),
            #[cfg(feature = "draft17")]
            Self::Draft17(s) => declared!(s, draft17),
            #[cfg(feature = "draft18")]
            Self::Draft18(s) => declared!(s, draft18),
            #[cfg(feature = "draft19")]
            Self::Draft19(s) => declared!(s, draft19),
            #[cfg(feature = "draft20")]
            Self::Draft20(s) => declared!(s, draft20),
            #[cfg(feature = "draft21")]
            Self::Draft21(s) => declared!(s, draft21),
            #[cfg(feature = "draft22")]
            Self::Draft22(s) => declared!(s, draft22),
            #[cfg(feature = "draft23")]
            Self::Draft23(s) => declared!(s, draft23),
            #[allow(unreachable_patterns)]
            _ => Err(AnyConnectionError::facade("no draft feature is enabled")),
        }
    }

    /// Close the stream, which ends the subgroup.
    ///
    /// A subgroup has no terminator message on any draft: the stream ending
    /// *is* the end of it. So this is not a courtesy — a reader on the far side
    /// is waiting for either another object or the end, and cannot tell which
    /// is coming until one of them arrives.
    pub async fn finish(&mut self) -> Result<(), AnyConnectionError> {
        data_stream_dispatch! {
            AnySubgroupWriter, self,
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13", Draft14 @ "draft14", Draft15 @ "draft15",
                Draft16 @ "draft16", Draft17 @ "draft17", Draft18 @ "draft18",
                Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |s, _draft| {
                s.finish().await.map_err(AnyConnectionError::from)
            },
        }
    }

    /// Abandon the stream, handing the peer `code` as the `RESET_STREAM`
    /// application error code.
    ///
    /// [`Self::finish`] ends the stream cleanly, and dropping the writer
    /// unfinished resets it with code 0x1. This resets it with a code of the
    /// caller's choosing.
    // A build with no draft feature reads `code` nowhere.
    #[allow(unused_variables)]
    pub fn reset(&mut self, code: u64) -> Result<(), AnyConnectionError> {
        data_stream_dispatch! {
            AnySubgroupWriter, self,
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13", Draft14 @ "draft14", Draft15 @ "draft15",
                Draft16 @ "draft16", Draft17 @ "draft17", Draft18 @ "draft18",
                Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |s, _draft| s.reset(code).map_err(AnyConnectionError::from),
        }
    }
}

/// A subgroup stream the **peer** opened, that this endpoint is reading.
///
/// The mirror of [`AnySubgroupWriter`], returned by
/// [`AnyConnection::accept_subgroup`] beside the header the peer framed it
/// with.
#[allow(clippy::large_enum_variant)]
pub enum AnySubgroupReader {
    /// Draft-07's subgroup stream.
    #[cfg(feature = "draft07")]
    Draft07(crate::draft07::connection::FramedRecvStream),
    /// Draft-08's subgroup stream.
    #[cfg(feature = "draft08")]
    Draft08(crate::draft08::connection::FramedRecvStream),
    /// Draft-09's subgroup stream.
    #[cfg(feature = "draft09")]
    Draft09(crate::draft09::connection::FramedRecvStream),
    /// Draft-10's subgroup stream.
    #[cfg(feature = "draft10")]
    Draft10(crate::draft10::connection::FramedRecvStream),
    /// Draft-11's subgroup stream.
    #[cfg(feature = "draft11")]
    Draft11(crate::draft11::connection::FramedRecvStream),
    /// Draft-12's subgroup stream.
    #[cfg(feature = "draft12")]
    Draft12(crate::draft12::connection::FramedRecvStream),
    /// Draft-13's subgroup stream.
    #[cfg(feature = "draft13")]
    Draft13(crate::draft13::connection::FramedRecvStream),
    /// Draft-14's subgroup stream.
    #[cfg(feature = "draft14")]
    Draft14(crate::draft14::connection::FramedRecvStream),
    /// Draft-15's subgroup stream.
    #[cfg(feature = "draft15")]
    Draft15(crate::draft15::connection::FramedRecvStream),
    /// Draft-16's subgroup stream.
    #[cfg(feature = "draft16")]
    Draft16(crate::draft16::connection::FramedRecvStream),
    /// Draft-17's subgroup stream.
    #[cfg(feature = "draft17")]
    Draft17(crate::draft17::connection::FramedRecvStream),
    /// Draft-18's subgroup stream.
    #[cfg(feature = "draft18")]
    Draft18(crate::draft18::connection::FramedRecvStream),
    /// Draft-19's subgroup stream.
    #[cfg(feature = "draft19")]
    Draft19(crate::draft19::connection::FramedRecvStream),
    /// Draft-20's subgroup stream.
    #[cfg(feature = "draft20")]
    Draft20(crate::draft20::connection::FramedRecvStream),
    /// Draft-21's subgroup stream.
    #[cfg(feature = "draft21")]
    Draft21(crate::draft21::connection::FramedRecvStream),
    /// Draft-22's subgroup stream.
    #[cfg(feature = "draft22")]
    Draft22(crate::draft22::connection::FramedRecvStream),
    /// Draft-23's subgroup stream.
    #[cfg(feature = "draft23")]
    Draft23(crate::draft23::connection::FramedRecvStream),
}

impl AnySubgroupReader {
    /// The draft framing this stream.
    pub fn draft(&self) -> DraftVersion {
        data_stream_dispatch! {
            AnySubgroupReader, self,
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13", Draft14 @ "draft14", Draft15 @ "draft15",
                Draft16 @ "draft16", Draft17 @ "draft17", Draft18 @ "draft18",
                Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |_s, draft| draft,
        }
    }

    /// Which stream this subgroup arrived on, on the terms
    /// [`AnySubgroupWriter::stream_id`] describes.
    pub fn stream_id(&self) -> u64 {
        data_stream_dispatch! {
            AnySubgroupReader, self,
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13", Draft14 @ "draft14", Draft15 @ "draft15",
                Draft16 @ "draft16", Draft17 @ "draft17", Draft18 @ "draft18",
                Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |s, _draft| s.stream_id(),
        }
    }

    /// Read the next object on this subgroup.
    ///
    /// # The stream's end arrives as an error, not as `None`
    ///
    /// A subgroup ends when its stream ends. Most per-draft readers cannot
    /// tell that end from a truncation: both leave the reader wanting bytes
    /// that never come, and both surface as `ConnectionError::UnexpectedEnd`.
    /// Returning `Option` here would have to invent the distinction, and
    /// inventing it means reporting a stream the peer cut off mid-object as a
    /// subgroup that finished — which is exactly the case a caller most needs
    /// to know about. A reader that can tell them apart reports the truncation
    /// as an [`ErrorCause::PeerViolation`].
    ///
    /// So a caller that expects a known number of objects reads that many, and
    /// one that does not treats the error as the end and keeps whatever it read
    /// before it. Neither has to guess.
    pub async fn read_object(&mut self) -> Result<AnyObject, AnyConnectionError> {
        data_stream_dispatch! {
            AnySubgroupReader, self,
            // Drafts 07 through 13 model the status as a field that is always
            // present. The wire does not: it carries one only when the declared
            // length is zero, and the per-draft decoder fills in `Normal` for
            // every object it read a payload for. Reporting that filled-in value
            // as though the peer had sent it would make `AnyObject::status` mean
            // something different on these seven drafts than on the other seven.
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13",
            ] => |s, _draft| {
                let object = s.read_subgroup_object().await
                    .map_err(AnyConnectionError::from)?;
                Ok(AnyObject {
                    object_id: object.header.object_id.into_inner(),
                    status: object
                        .payload
                        .is_empty()
                        .then_some(object.header.object_status as u64),
                    payload: object.payload,
                })
            },
            [Draft14 @ "draft14"] => |s, _draft| {
                let object = s.read_subgroup_object().await
                    .map_err(AnyConnectionError::from)?;
                Ok(AnyObject {
                    object_id: object.object_id.into_inner(),
                    status: object.status.map(|s| s as u64),
                    payload: object.payload,
                })
            },
            [
                Draft15 @ "draft15", Draft16 @ "draft16", Draft17 @ "draft17",
                Draft18 @ "draft18", Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |s, _draft| {
                let object = s.read_subgroup_object().await
                    .map_err(AnyConnectionError::from)?;
                Ok(AnyObject {
                    object_id: object.object_id.into_inner(),
                    status: object.object_status.map(|s| s as u64),
                    payload: object.payload,
                })
            },
        }
    }
}

/// One object on a **fetch** stream, in the terms every draft shares.
///
/// [`AnyObject`]'s twin, and it needs three fields that one does not, because a
/// fetch stream is not a subgroup stream with a different header on it. A
/// subgroup stream's header names the Group and the Subgroup once and every
/// object on it belongs to them; a fetch stream carries a whole range, so each
/// object states its own Location — and from draft-15 it states it by
/// *inheritance*, leaving fields off the wire that the object before it
/// supplies. Every value here is resolved: what a caller gets is where the
/// object is, never what the wire happened to write down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyFetchObject {
    /// The Group this object belongs to, resolved.
    pub group_id: u64,
    /// The Subgroup, resolved, and `None` where the draft lets an object on a
    /// fetch stream have none.
    ///
    /// Drafts 07 through 15 always carry it. From draft-16 an object whose
    /// Forwarding Preference is Datagram omits it — draft-16 Section 10.2.1 —
    /// and so does an end-of-range marker, which is a span rather than an
    /// object.
    pub subgroup_id: Option<u64>,
    /// The Object ID, resolved. Drafts 15 and later may encode it as a step
    /// from the object before it on the stream, and the reader has undone that.
    pub object_id: u64,
    /// The payload. Empty when `status` is `Some`, and empty on every
    /// end-of-range marker.
    pub payload: Vec<u8>,
    /// The Object Status wire code, on the same terms as [`AnyObject::status`]:
    /// `Some` exactly when the object carried no payload, because the two
    /// occupy the same position on the wire.
    ///
    /// **Always `None` from draft-16 on**, and that is the drafts talking
    /// rather than this type giving up: draft-16 deleted the Object Status
    /// field from a fetch object and put [`Self::end_of_range`] in its place.
    /// The pair covers one question between them — *is this an object, or a
    /// statement about objects that are not here* — and which of the two answers
    /// it depends on the draft.
    pub status: Option<u64>,
    /// The end-of-range marker's own wire code, where this "object" is one.
    ///
    /// Drafts 16 through 23 end a fetch that cannot serve part of its range
    /// with a marker rather than with silence, and the marker covers the whole
    /// span from the last serialized object to this Location inclusive:
    /// `0x8C` for a span known not to exist, `0x10C` for one whose status is
    /// unknown, `0x20C` (drafts 20 through 23) for one the publisher abandoned,
    /// and `0x40C` (draft-23) for one that is Gone.
    ///
    /// Draft-23 also has `0x80` (End of Group) and `0x81` (End of Track),
    /// which cover no span: their Location is the prior Object's, which
    /// draft-23 Section 11.4.2.2 makes "the last Object in its Group, or in
    /// the Track, respectively".
    ///
    /// A number rather than an enum for the reason [`crate::dispatch`]'s
    /// neighbours are: the code is the fingerprint, and a later draft
    /// assigning a fourth marker should widen a report rather than fail to
    /// parse. `None` on drafts 07 through 15, which have no such marker — there
    /// the same news arrives, when it arrives at all, as a [`Self::status`].
    pub end_of_range: Option<u64>,
}

/// Draft-16's fetch stream, carried with the resolver its objects need.
///
/// The one variant of [`AnyFetchReader`] that is not a bare stream, and the
/// reason is a gap one draft wide. All but one of the per-draft
/// `FramedRecvStream`s resolve a fetch object's elided fields themselves —
/// drafts 07 through 14 have nothing to resolve, and 15, 17, 18, 19 and 20 each
/// hold a `FetchObjectReader` on the stream. Draft-16's does not, though
/// `moqtap_codec::draft16::data_stream::FetchObjectReader` exists and does
/// exactly the job.
///
/// So the state lives here. It has to live *somewhere* per stream: a draft-16
/// object may leave out its Group ID, its Subgroup ID, its Object ID and its
/// Priority, and Table 5 gives each absent field a meaning drawn from the
/// object before it. A reader without the object before it does not get a worse
/// answer, it gets no answer at all.
#[cfg(feature = "draft16")]
pub struct Draft16FetchStream {
    stream: crate::draft16::connection::FramedRecvStream,
    reader: moqtap_codec::draft16::data_stream::FetchObjectReader,
}

#[cfg(feature = "draft16")]
impl Draft16FetchStream {
    /// Which stream this fetch arrived on, on the terms
    /// [`AnySubgroupWriter::stream_id`] describes.
    pub fn stream_id(&self) -> u64 {
        self.stream.stream_id()
    }
}

/// The Group Order a FETCH_OK named, for handing to
/// [`AnyConnection::accept_fetch`].
///
/// # Why this is a function and not a field lookup at the call site
///
/// Because the field moved twice and the answer is silent when it is wrong.
/// Drafts 07 through 14 put Group Order on FETCH_OK outright. Drafts 15 and 16
/// deleted it from the message. Drafts 17 through 20 brought it back as
/// **Track Property `0x22`**, `DEFAULT PUBLISHER GROUP ORDER`, which is
/// optional — so on the three drafts where the value decides how every Group ID
/// after the first is resolved, the commonest FETCH_OK does not carry it at all.
///
/// [`moqtap_codec::types::GroupOrder::Ascending`] is the answer in that case, and
/// it is the draft's answer rather than this function's: draft-20 Section 10.2.8
/// makes Ascending the default for an omitted property.
///
/// A message that is not a FETCH_OK answers `Ascending` too, and that is not a
/// claim about it — nothing else here has a Group Order to report, and a caller
/// holding the wrong message has a different problem than this can name.
///
/// Written against [`moqtap_codec::dispatch::AnyControlMessage::fields`] rather
/// than as an arm per draft, so a draft that moves the field again is one entry
/// here rather than a match that still compiles.
pub fn fetch_group_order(
    message: &moqtap_codec::dispatch::AnyControlMessage,
) -> moqtap_codec::types::GroupOrder {
    use moqtap_codec::fields::FieldValue;
    use moqtap_codec::types::GroupOrder;

    let named = |code: u64| match code {
        0x2 => GroupOrder::Descending,
        0x1 => GroupOrder::Ascending,
        // Including `0x0`, Publisher — which says the publisher decides and so
        // states no direction. Every consumer of this value needs one.
        _ => GroupOrder::Ascending,
    };

    let fields = message.fields();
    // Drafts 07 through 14, where it is a field of the message.
    if let Some(FieldValue::Uint(code)) = fields.get("group_order") {
        return named(*code);
    }
    // Drafts 17 through 20, where it is one entry of a property list that need
    // not contain it.
    if let Some(FieldValue::Array(properties)) = fields.get("track_properties") {
        for property in properties {
            let FieldValue::Map(entry) = property else { continue };
            if entry.get("name") != Some(&FieldValue::Text("default_publisher_group_order".into()))
            {
                continue;
            }
            if let Some(FieldValue::Uint(code)) = entry.get("value") {
                return named(*code);
            }
        }
    }
    GroupOrder::Ascending
}

/// A fetch stream the **peer** opened, that this endpoint is reading.
///
/// [`AnySubgroupReader`]'s twin, returned by [`AnyConnection::accept_fetch`]
/// beside the FETCH_HEADER the peer framed it with.
///
/// The two are separate types for the reason the per-draft connections keep
/// `accept_fetch_stream` and `accept_subgroup_stream` separate: the header
/// decides how every object after it is framed, so a caller has to know which
/// kind it is expecting before the first byte is read. Nothing here can be
/// handed a subgroup stream and cope.
#[allow(clippy::large_enum_variant)]
pub enum AnyFetchReader {
    /// Draft-07's fetch stream.
    #[cfg(feature = "draft07")]
    Draft07(crate::draft07::connection::FramedRecvStream),
    /// Draft-08's fetch stream.
    #[cfg(feature = "draft08")]
    Draft08(crate::draft08::connection::FramedRecvStream),
    /// Draft-09's fetch stream.
    #[cfg(feature = "draft09")]
    Draft09(crate::draft09::connection::FramedRecvStream),
    /// Draft-10's fetch stream.
    #[cfg(feature = "draft10")]
    Draft10(crate::draft10::connection::FramedRecvStream),
    /// Draft-11's fetch stream.
    #[cfg(feature = "draft11")]
    Draft11(crate::draft11::connection::FramedRecvStream),
    /// Draft-12's fetch stream.
    #[cfg(feature = "draft12")]
    Draft12(crate::draft12::connection::FramedRecvStream),
    /// Draft-13's fetch stream.
    #[cfg(feature = "draft13")]
    Draft13(crate::draft13::connection::FramedRecvStream),
    /// Draft-14's fetch stream.
    #[cfg(feature = "draft14")]
    Draft14(crate::draft14::connection::FramedRecvStream),
    /// Draft-15's fetch stream.
    #[cfg(feature = "draft15")]
    Draft15(crate::draft15::connection::FramedRecvStream),
    /// Draft-16's fetch stream, and the resolver its objects need. See
    /// [`Draft16FetchStream`].
    #[cfg(feature = "draft16")]
    Draft16(Draft16FetchStream),
    /// Draft-17's fetch stream.
    #[cfg(feature = "draft17")]
    Draft17(crate::draft17::connection::FramedRecvStream),
    /// Draft-18's fetch stream.
    #[cfg(feature = "draft18")]
    Draft18(crate::draft18::connection::FramedRecvStream),
    /// Draft-19's fetch stream.
    #[cfg(feature = "draft19")]
    Draft19(crate::draft19::connection::FramedRecvStream),
    /// Draft-20's fetch stream.
    #[cfg(feature = "draft20")]
    Draft20(crate::draft20::connection::FramedRecvStream),
    /// Draft-21's fetch stream.
    #[cfg(feature = "draft21")]
    Draft21(crate::draft21::connection::FramedRecvStream),
    /// Draft-22's fetch stream.
    #[cfg(feature = "draft22")]
    Draft22(crate::draft22::connection::FramedRecvStream),
    /// Draft-23's fetch stream.
    #[cfg(feature = "draft23")]
    Draft23(crate::draft23::connection::FramedRecvStream),
}

impl AnyFetchReader {
    /// The draft framing this stream.
    pub fn draft(&self) -> DraftVersion {
        data_stream_dispatch! {
            AnyFetchReader, self,
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13", Draft14 @ "draft14", Draft15 @ "draft15",
                Draft16 @ "draft16", Draft17 @ "draft17", Draft18 @ "draft18",
                Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |_s, draft| draft,
        }
    }

    /// Which stream this fetch arrived on, on the terms
    /// [`AnySubgroupWriter::stream_id`] describes.
    pub fn stream_id(&self) -> u64 {
        data_stream_dispatch! {
            AnyFetchReader, self,
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13", Draft14 @ "draft14", Draft15 @ "draft15",
                Draft16 @ "draft16", Draft17 @ "draft17", Draft18 @ "draft18",
                Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
                Draft23 @ "draft23",
            ] => |s, _draft| s.stream_id(),
        }
    }

    /// Read the next object on this fetch stream.
    ///
    /// # The stream's end arrives as an error, not as `None`
    ///
    /// For the reason [`AnySubgroupReader::read_object`] gives, and one more of
    /// its own: a fetch stream ends when the range it was serving runs out, and
    /// the only thing that says so is the FIN. Returning `Option` would have to
    /// tell that FIN from a peer that stopped mid-object, which no per-draft
    /// reader can.
    ///
    /// # Errors
    ///
    /// Everything [`AnySubgroupReader::read_object`] can raise, and on drafts 15
    /// through 20 one more class of its own: an object that inherits from an
    /// object that does not exist. The first object of a stream may not leave
    /// out its Group ID or its Object ID, and a stream whose first object does
    /// is refused here rather than resolved against zero — draft-16 Section
    /// 10.4.4.1 makes it a PROTOCOL_VIOLATION, and there is no value to produce
    /// even where it does not.
    ///
    /// On drafts 11-23, the Prior gap conditions the stream shows, refused with
    /// `CodecError::MalformedTrack` as each draft's `FetchGaps` refuses them,
    /// and a property block that does not parse, refused with
    /// `CodecError::MalformedObjectProperties`, which drafts 14-23 make a
    /// Malformed Track.
    ///
    /// This reader does not withdraw from the track over either. The caller
    /// answers them with the draft's own `Connection::withdraw_for_fetch_stream`
    /// (drafts 12-16) or `Connection::requests_to_cancel_for_fetch_stream`
    /// (drafts 17-23), passing `ConnectionError::Codec` of the error that
    /// [`ErrorCause::Codec`] carries.
    pub async fn read_object(&mut self) -> Result<AnyFetchObject, AnyConnectionError> {
        data_stream_dispatch! {
            AnyFetchReader, self,
            // Drafts 07 through 13 model the status as a field that is always
            // present, exactly as their subgroup objects do, and the same rule
            // applies for the same reason: the wire carries a status only where
            // the declared length is zero, so a filled-in `Normal` beside a
            // payload is the decoder talking and not the peer.
            [
                Draft07 @ "draft07", Draft08 @ "draft08", Draft09 @ "draft09",
                Draft10 @ "draft10", Draft11 @ "draft11", Draft12 @ "draft12",
                Draft13 @ "draft13",
            ] => |s, _draft| {
                let object = s.read_fetch_object().await
                    .map_err(AnyConnectionError::from)?;
                Ok(AnyFetchObject {
                    group_id: object.header.group_id.into_inner(),
                    subgroup_id: Some(object.header.subgroup_id.into_inner()),
                    object_id: object.header.object_id.into_inner(),
                    status: object
                        .payload
                        .is_empty()
                        .then_some(object.header.object_status as u64),
                    payload: object.payload,
                    end_of_range: None,
                })
            },
            [Draft14 @ "draft14"] => |s, _draft| {
                let object = s.read_fetch_object().await
                    .map_err(AnyConnectionError::from)?;
                Ok(AnyFetchObject {
                    group_id: object.group_id.into_inner(),
                    subgroup_id: Some(object.subgroup_id.into_inner()),
                    object_id: object.object_id.into_inner(),
                    status: object.status.map(|s| s as u64),
                    payload: object.payload,
                    end_of_range: None,
                })
            },
            // Draft-15 elides fields too, and its own reader resolves them, so
            // what comes back is a header whose every field is a value.
            [Draft15 @ "draft15"] => |s, _draft| {
                let (header, payload) = s.read_fetch_object().await
                    .map_err(AnyConnectionError::from)?;
                Ok(AnyFetchObject {
                    group_id: header.group_id.into_inner(),
                    subgroup_id: Some(header.subgroup_id.into_inner()),
                    object_id: header.object_id.into_inner(),
                    status: header.object_status.map(|s| s as u64),
                    payload,
                    end_of_range: None,
                })
            },
            // The one arm that resolves rather than reads a resolution. See
            // `Draft16FetchStream` for why the state is here and not on the
            // stream.
            [Draft16 @ "draft16"] => |s, _draft| {
                let (header, payload) = s.stream.read_fetch_object().await
                    .map_err(AnyConnectionError::from)?;
                // A Malformed Track is the peer's, and reaches the caller as
                // the codec error the draft's withdrawal reads.
                let at = s.reader.resolve(&header).map_err(|e| match e {
                    moqtap_codec::error::CodecError::MalformedTrack { .. }
                    | moqtap_codec::error::CodecError::MalformedObjectProperties { .. } => {
                        AnyConnectionError::from(
                            crate::draft16::connection::ConnectionError::Codec(e),
                        )
                    }
                    e => AnyConnectionError::facade(e.to_string()),
                })?;
                Ok(AnyFetchObject {
                    group_id: at.group_id,
                    subgroup_id: at.subgroup_id,
                    object_id: at.object_id,
                    status: None,
                    payload,
                    end_of_range: at.end_of_range.map(|marker| marker.as_u64()),
                })
            },
            // Drafts 17 through 20 hand back the resolved Location beside the
            // header the wire carried, and the marker is read off the flags
            // rather than off the enum: three drafts name two markers and
            // draft-20 names three, so a shared body naming them would not
            // compile on all four.
            [
                Draft17 @ "draft17", Draft19 @ "draft19", Draft20 @ "draft20", Draft21 @ "draft21",
                Draft22 @ "draft22",
            ] => |s, _draft| {
                let (object, payload) = s.read_fetch_object().await
                    .map_err(AnyConnectionError::from)?;
                let flags = object.header.serialization_flags.into_inner();
                Ok(AnyFetchObject {
                    group_id: object.group_id,
                    subgroup_id: object.subgroup_id,
                    object_id: object.object_id,
                    status: None,
                    payload,
                    end_of_range: object.header.end_of_range().map(|_| flags),
                })
            },
            // draft-23 Section 11.4.2.2: "When Serialization Flags is 0x80 (End
            // of Group) or 0x81 (End of Track), no other fields are present.
            // The prior Object is the last Object in its Group, or in the
            // Track, respectively." Those two are indicators as well as the
            // End of Range ones, so `is_indicator` rather than `end_of_range`.
            [Draft23 @ "draft23"] => |s, _draft| {
                let (object, payload) = s.read_fetch_object().await
                    .map_err(AnyConnectionError::from)?;
                let flags = object.header.serialization_flags.into_inner();
                Ok(AnyFetchObject {
                    group_id: object.group_id,
                    subgroup_id: object.subgroup_id,
                    object_id: object.object_id,
                    status: None,
                    payload,
                    end_of_range: object.header.is_indicator().then_some(flags),
                })
            },
            // Identical but for the flags field's type, which draft-18 alone
            // holds as a bare `u64`.
            [Draft18 @ "draft18"] => |s, _draft| {
                let (object, payload) = s.read_fetch_object().await
                    .map_err(AnyConnectionError::from)?;
                let flags = object.header.serialization_flags;
                Ok(AnyFetchObject {
                    group_id: object.group_id,
                    subgroup_id: object.subgroup_id,
                    object_id: object.object_id,
                    status: None,
                    payload,
                    end_of_range: object.header.end_of_range().map(|_| flags),
                })
            },
        }
    }
}

/// `forward` as the FORWARD parameter, key 0x10, which is where drafts 15
/// through 22 carry the field drafts 12 through 14 write inline in a PUBLISH.
/// The codec owns the value's encoding on each draft, so this hands it over as
/// a plain varint.
#[cfg(any(
    feature = "draft15",
    feature = "draft16",
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
    feature = "draft20",
    feature = "draft21",
    feature = "draft22",
))]
fn forward_parameter(forward: moqtap_codec::types::Forward) -> Vec<KeyValuePair> {
    use moqtap_codec::kvp::KvpValue;
    use moqtap_codec::varint::VarInt;
    vec![KeyValuePair {
        key: VarInt::from_u64(0x10).expect("0x10 fits in VarInt"),
        value: KvpValue::Varint(VarInt::from_u64(forward as u64).expect("0 or 1 fits in VarInt")),
    }]
}

impl std::fmt::Debug for AnyIncomingDataStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyIncomingDataStream")
            .field("stream_id", &self.stream_id())
            .field("draft", &self.draft())
            .finish_non_exhaustive()
    }
}

/// The header an [`AnyIncomingDataStream`] opened with.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AnyIncomingHeader {
    /// A subgroup header. Adopt the stream with
    /// [`AnyConnection::adopt_subgroup`].
    Subgroup(moqtap_codec::dispatch::AnySubgroupHeader),
    /// A FETCH_HEADER. Adopt the stream with [`AnyConnection::adopt_fetch`],
    /// or queue it for [`AnyConnection::accept_fetch`] with
    /// [`AnyConnection::set_aside_fetch`].
    Fetch(moqtap_codec::dispatch::AnyFetchHeader),
}

/// What an [`AnyIncomingDataStream`] carries, told from its stream type alone.
///
/// Returned by [`AnyIncomingDataStream::read_kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnyDataStreamKind {
    /// Any type but FETCH_HEADER. [`AnyIncomingDataStream::read_header`]
    /// reads a subgroup header from it.
    Subgroup,
    /// A FETCH_HEADER stream.
    Fetch,
}

/// Wrap one draft's accepted fetch stream in its [`AnyFetchReader`] variant.
#[allow(unused_macros)]
macro_rules! fetch_reader {
    ($accepted:expr, $variant:ident) => {{
        $accepted
            .await
            .map(|(header, stream)| (header, AnyFetchReader::$variant(stream)))
            .map_err(AnyConnectionError::from)
    }};
    // The resolver is created here rather than seeded from the header,
    // because draft-16's first object supplies its own Location and
    // every later one inherits from the object before it.
    ($accepted:expr, draft16 resolver) => {{
        $accepted
            .await
            .map(|(header, stream)| {
                (
                    header,
                    AnyFetchReader::Draft16(Draft16FetchStream {
                        stream,
                        reader: moqtap_codec::draft16::data_stream::FetchObjectReader::new(),
                    }),
                )
            })
            .map_err(AnyConnectionError::from)
    }};
    // The drafts whose object reader has to be pointed in a
    // direction before it will read anything. Each of them declares its
    // own two-valued `GroupOrder` beside the reader that consumes it,
    // because a delta either adds or subtracts and there is no third
    // thing it could do. `Publisher` — the third value of the control
    // plane's own enum, and the one a FETCH_OK omitting the property
    // leaves — becomes Ascending here, which is what draft-20 Section
    // 10.2.8 makes the default.
    ($accepted:expr, $variant:ident, $module:ident, $group_order:ident) => {{
        let order = match $group_order {
            moqtap_codec::types::GroupOrder::Descending => {
                moqtap_codec::$module::data_stream::GroupOrder::Descending
            }
            _ => moqtap_codec::$module::data_stream::GroupOrder::Ascending,
        };
        $accepted
            .await
            .map(|(header, mut stream)| {
                stream.begin_fetch_objects(order);
                (header, AnyFetchReader::$variant(stream))
            })
            .map_err(AnyConnectionError::from)
    }};
}

impl AnyConnection {
    /// Connect to a MoQT server using the requested draft. Builds the
    /// draft-specific `ClientConfig` from the provided [`AnyClientConfig`]
    /// and dispatches to the appropriate `Connection::connect`.
    pub async fn connect(addr: &str, config: AnyClientConfig) -> Result<Self, AnyConnectionError> {
        // Every arm of the match below is `#[cfg(feature = "draftNN")]`. A build
        // with no draft feature enabled keeps only the catch-all, which never
        // dials anything, so `addr` is genuinely unread in exactly that build.
        #[cfg(not(any(
            feature = "draft07",
            feature = "draft08",
            feature = "draft09",
            feature = "draft10",
            feature = "draft11",
            feature = "draft12",
            feature = "draft13",
            feature = "draft14",
            feature = "draft15",
            feature = "draft16",
            feature = "draft17",
            feature = "draft18",
            feature = "draft19",
            feature = "draft20",
            feature = "draft21",
            feature = "draft22",
            feature = "draft23"
        )))]
        let _ = addr;
        match config.draft {
            #[cfg(feature = "draft07")]
            DraftVersion::Draft07 => {
                use crate::draft07::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    additional_versions: config.additional_versions,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft07(c))
            }
            #[cfg(feature = "draft08")]
            DraftVersion::Draft08 => {
                use crate::draft08::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    additional_versions: config.additional_versions,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft08(c))
            }
            #[cfg(feature = "draft09")]
            DraftVersion::Draft09 => {
                use crate::draft09::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    additional_versions: config.additional_versions,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft09(c))
            }
            #[cfg(feature = "draft10")]
            DraftVersion::Draft10 => {
                use crate::draft10::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    additional_versions: config.additional_versions,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft10(c))
            }
            #[cfg(feature = "draft11")]
            DraftVersion::Draft11 => {
                use crate::draft11::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    additional_versions: config.additional_versions,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft11(c))
            }
            #[cfg(feature = "draft12")]
            DraftVersion::Draft12 => {
                use crate::draft12::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    additional_versions: config.additional_versions,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft12(c))
            }
            #[cfg(feature = "draft13")]
            DraftVersion::Draft13 => {
                use crate::draft13::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    additional_versions: config.additional_versions,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft13(c))
            }
            #[cfg(feature = "draft14")]
            DraftVersion::Draft14 => {
                use crate::draft14::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    additional_versions: config.additional_versions,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft14(c))
            }
            #[cfg(feature = "draft15")]
            DraftVersion::Draft15 => {
                use crate::draft15::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft15(c))
            }
            #[cfg(feature = "draft16")]
            DraftVersion::Draft16 => {
                use crate::draft16::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft16(c))
            }
            #[cfg(feature = "draft17")]
            DraftVersion::Draft17 => {
                use crate::draft17::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft17(c))
            }
            #[cfg(feature = "draft18")]
            DraftVersion::Draft18 => {
                use crate::draft18::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft18(c))
            }
            #[cfg(feature = "draft19")]
            DraftVersion::Draft19 => {
                use crate::draft19::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft19(c))
            }
            #[cfg(feature = "draft20")]
            DraftVersion::Draft20 => {
                use crate::draft20::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft20(c))
            }
            #[cfg(feature = "draft21")]
            DraftVersion::Draft21 => {
                use crate::draft21::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft21(c))
            }
            #[cfg(feature = "draft22")]
            DraftVersion::Draft22 => {
                use crate::draft22::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft22(c))
            }
            #[cfg(feature = "draft23")]
            DraftVersion::Draft23 => {
                use crate::draft23::connection::{ClientConfig, Connection, TransportType};
                let transport = match config.transport {
                    AnyTransportType::Quic => TransportType::Quic,
                    AnyTransportType::WebTransport { url } => TransportType::WebTransport { url },
                };
                let inner = ClientConfig {
                    draft: config.draft,
                    transport,
                    skip_cert_verification: config.skip_cert_verification,
                    ca_certs: config.ca_certs,
                    setup_parameters: config.setup_parameters,
                };
                let c = Connection::connect(addr, inner).await.map_err(AnyConnectionError::from)?;
                Ok(AnyConnection::Draft23(c))
            }
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "draft {other:?} not enabled in this build",
            ))),
        }
    }

    /// Run the MoQT setup handshake over a transport somebody else established.
    ///
    /// [`connect`](Self::connect) dials its own socket, which is right for a
    /// caller that wants a connection and wrong for one that wants to *measure*
    /// how a peer behaves: choosing the address, the SNI, the ALPN offer or the
    /// certificate policy all mean dialling first and adopting after. Every
    /// draft module has `Connection::adopt` for exactly this, and this wrapper
    /// is how a caller reaches it without re-implementing the per-draft
    /// match over `AnyConnection` for itself.
    ///
    /// `config.draft` selects the module. Nothing here re-checks it against the
    /// ALPN the transport was negotiated with: adopting a transport under a
    /// draft the peer did not agree to is a legitimate probe, and refusing it
    /// would remove the ability to ask.
    pub async fn adopt(
        transport: crate::transport::Transport,
        config: AnyClientConfig,
    ) -> Result<Self, AnyConnectionError> {
        Self::adopt_offering(transport, config, None).await
    }

    /// [`Self::adopt`], offering exactly `versions` in CLIENT_SETUP.
    ///
    /// `None` offers what `config` implies. `Some` replaces the list outright,
    /// and takes raw varints rather than [`DraftVersion`]s because the reason
    /// to reach for this is to offer a version no draft assigns — which an enum
    /// of drafts cannot name.
    ///
    /// Drafts 07-14 only. Drafts 15-23 settle the version by ALPN and put no
    /// version list on the wire, so there is nothing there to offer and a
    /// `Some` on one of them is refused rather than quietly ignored: silently
    /// sending the ordinary handshake would answer a question that was never
    /// asked.
    pub async fn adopt_offering(
        transport: crate::transport::Transport,
        config: AnyClientConfig,
        versions: Option<Vec<moqtap_codec::varint::VarInt>>,
    ) -> Result<Self, AnyConnectionError> {
        Self::adopt_with(transport, config, versions, None).await
    }

    /// [`Self::adopt`] with `observer` attached before the handshake, so it
    /// sees the SETUP this side sends as it is sent, and a SETUP from the peer
    /// that this side refuses as a
    /// [`refused_frame`](AnyClientEvent::refused_frame). A read of the peer's
    /// SETUP that ends without one, including when the caller drops this
    /// future, reports what had arrived as
    /// [`setup_unread`](AnyClientEvent::setup_unread).
    ///
    /// [`Self::set_observer`] after `adopt` sees the same handshake events
    /// replayed, but only once the handshake has succeeded.
    pub async fn adopt_observed(
        transport: crate::transport::Transport,
        config: AnyClientConfig,
        observer: Arc<dyn AnyConnectionObserver>,
    ) -> Result<Self, AnyConnectionError> {
        Self::adopt_with(transport, config, None, Some(observer)).await
    }

    /// [`Self::adopt_offering`] with `observer` attached before the handshake,
    /// as [`Self::adopt_observed`].
    pub async fn adopt_offering_observed(
        transport: crate::transport::Transport,
        config: AnyClientConfig,
        versions: Option<Vec<moqtap_codec::varint::VarInt>>,
        observer: Arc<dyn AnyConnectionObserver>,
    ) -> Result<Self, AnyConnectionError> {
        Self::adopt_with(transport, config, versions, Some(observer)).await
    }

    // `versions`, `observer` and `quic` are read only by the per-draft arms,
    // which the `<zero drafts>` build has none of.
    #[allow(unused_variables)]
    async fn adopt_with(
        transport: crate::transport::Transport,
        config: AnyClientConfig,
        versions: Option<Vec<moqtap_codec::varint::VarInt>>,
        observer: Option<Arc<dyn AnyConnectionObserver>>,
    ) -> Result<Self, AnyConnectionError> {
        // Kept beside the transport the handshake consumes, so a failure over
        // a connection that closed can still say how it closed.
        let quic = transport.quinn_connection();
        // Three shapes, not one, because `ClientConfig` is not the same struct
        // in every era and a single arm cannot spell all three:
        //
        //   07-13  no `draft` field (the module is the draft), offers a
        //          version list through `additional_versions`
        //   14     both — the last draft that can offer several versions at once
        //   15-23  `draft` only. One connection offers exactly one version,
        //          which is why enumerating these costs a connection each.
        macro_rules! adopt_dispatch {
            (
                legacy: [ $( ($lf:literal, $lv:ident, $lm:ident) ),* $(,)? ],
                versioned: [ $( ($vf:literal, $vv:ident, $vm:ident) ),* $(,)? ],
                single: [ $( ($sf:literal, $sv:ident, $sm:ident) ),* $(,)? ],
            ) => {
                match config.draft {
                    $(
                        #[cfg(feature = $lf)]
                        DraftVersion::$lv => {
                            use crate::$lm::connection::{ClientConfig, Connection, TransportType};
                            let inner = ClientConfig {
                                additional_versions: config.additional_versions,
                                transport: match config.transport {
                                    AnyTransportType::Quic => TransportType::Quic,
                                    AnyTransportType::WebTransport { url } => {
                                        TransportType::WebTransport { url }
                                    }
                                },
                                skip_cert_verification: config.skip_cert_verification,
                                ca_certs: config.ca_certs,
                                setup_parameters: config.setup_parameters,
                            };
                            let observer = observer.map(|o| {
                                Box::new($lv::Adapter(o))
                                    as Box<dyn crate::$lm::observer::ConnectionObserver>
                            });
                            let c = Connection::adopt_with(transport, inner, versions, observer)
                                .await
                                .map_err(|e| AnyConnectionError {
                                    transport_close: crate::transport::TransportClose::read(&quic),
                                    ..AnyConnectionError::from(e)
                                })?;
                            Ok(AnyConnection::$lv(c))
                        }
                    )*
                    $(
                        #[cfg(feature = $vf)]
                        DraftVersion::$vv => {
                            use crate::$vm::connection::{ClientConfig, Connection, TransportType};
                            let inner = ClientConfig {
                                draft: config.draft,
                                additional_versions: config.additional_versions,
                                transport: match config.transport {
                                    AnyTransportType::Quic => TransportType::Quic,
                                    AnyTransportType::WebTransport { url } => {
                                        TransportType::WebTransport { url }
                                    }
                                },
                                skip_cert_verification: config.skip_cert_verification,
                                ca_certs: config.ca_certs,
                                setup_parameters: config.setup_parameters,
                            };
                            let observer = observer.map(|o| {
                                Box::new($vv::Adapter(o))
                                    as Box<dyn crate::$vm::observer::ConnectionObserver>
                            });
                            let c = Connection::adopt_with(transport, inner, versions, observer)
                                .await
                                .map_err(|e| AnyConnectionError {
                                    transport_close: crate::transport::TransportClose::read(&quic),
                                    ..AnyConnectionError::from(e)
                                })?;
                            Ok(AnyConnection::$vv(c))
                        }
                    )*
                    $(
                        #[cfg(feature = $sf)]
                        DraftVersion::$sv => {
                            use crate::$sm::connection::{ClientConfig, Connection, TransportType};
                            if versions.is_some() {
                                return Err(AnyConnectionError::facade(format!(
                                    "draft {:?} settles its version by ALPN and puts no version \
                                     list on the wire, so there is nothing to offer",
                                    config.draft
                                )));
                            }
                            let inner = ClientConfig {
                                draft: config.draft,
                                transport: match config.transport {
                                    AnyTransportType::Quic => TransportType::Quic,
                                    AnyTransportType::WebTransport { url } => {
                                        TransportType::WebTransport { url }
                                    }
                                },
                                skip_cert_verification: config.skip_cert_verification,
                                ca_certs: config.ca_certs,
                                setup_parameters: config.setup_parameters,
                            };
                            let observer = observer.map(|o| {
                                Box::new($sv::Adapter(o))
                                    as Box<dyn crate::$sm::observer::ConnectionObserver>
                            });
                            let c = Connection::adopt_with(transport, inner, observer)
                                .await
                                .map_err(|e| AnyConnectionError {
                                    transport_close: crate::transport::TransportClose::read(&quic),
                                    ..AnyConnectionError::from(e)
                                })?;
                            Ok(AnyConnection::$sv(c))
                        }
                    )*
                    #[allow(unreachable_patterns)]
                    other => Err(AnyConnectionError::facade(format!(
                        "draft {other:?} not enabled in this build"
                    ))),
                }
            };
        }

        adopt_dispatch! {
            legacy: [
                ("draft07", Draft07, draft07),
                ("draft08", Draft08, draft08),
                ("draft09", Draft09, draft09),
                ("draft10", Draft10, draft10),
                ("draft11", Draft11, draft11),
                ("draft12", Draft12, draft12),
                ("draft13", Draft13, draft13),
            ],
            versioned: [
                ("draft14", Draft14, draft14),
            ],
            single: [
                ("draft15", Draft15, draft15),
                ("draft16", Draft16, draft16),
                ("draft17", Draft17, draft17),
                ("draft18", Draft18, draft18),
                ("draft19", Draft19, draft19),
                ("draft20", Draft20, draft20),
                ("draft21", Draft21, draft21),
                ("draft22", Draft22, draft22),
                ("draft23", Draft23, draft23),
            ],
        }
    }

    /// The version SERVER_SETUP selected, when the draft has a version list to
    /// select from.
    ///
    /// Not the same question as [`draft`](Self::draft), and the difference is
    /// the whole point for a caller enumerating what a relay supports:
    /// `draft()` reports the module the connection is running, which is the one
    /// the *client* chose, while this reports what the *server* picked out of
    /// the versions offered. Offer 11 through 14 and a server that settles on
    /// 12 leaves `draft()` saying 14 and this saying 12.
    ///
    /// `None` for drafts 15-23, which is a fact about those drafts rather than
    /// a gap here: they carry no `additional_versions`, so a connection offers
    /// exactly one version and there is nothing for a server to choose between.
    /// What a peer supports there is discovered by ALPN instead.
    pub fn negotiated_version(&self) -> Option<moqtap_codec::varint::VarInt> {
        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => c.negotiated_version(),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => c.negotiated_version(),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => c.negotiated_version(),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => c.negotiated_version(),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c.negotiated_version(),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c.negotiated_version(),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c.negotiated_version(),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c.negotiated_version(),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Read and dispatch one control message on the active draft, and return
    /// it.
    ///
    /// The endpoint has acted on the message before it is returned, so the
    /// session's state is correct whether the caller inspects it or not.
    pub async fn recv_and_dispatch(
        &self,
    ) -> Result<moqtap_codec::dispatch::AnyControlMessage, AnyConnectionError> {
        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft07)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft08)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft09)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft10)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft11)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft12)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft13)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft14)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft15)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft16)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft17)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft18)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft19)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft20)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft21)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft22)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => c
                .recv_and_dispatch()
                .await
                .map(moqtap_codec::dispatch::AnyControlMessage::Draft23)
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            _ => Err(AnyConnectionError::facade("AnyConnection has no enabled variants")),
        }
    }

    /// Read the next control message that could answer `request`, wherever the
    /// negotiated draft carries it.
    ///
    /// This is the read half of the split [`AnyRequest`] describes, and without
    /// it the facade can send a request on drafts 17-23 and then has no way to
    /// hear the answer: those drafts put every response on the request's own
    /// bidirectional stream, which [`recv_and_dispatch`](Self::recv_and_dispatch)
    /// — a control-stream read — never touches.
    ///
    /// # What "could answer" means, and why it is not "does answer"
    ///
    /// Which of the two happens depends on the draft, and the difference is the
    /// protocol's, not this method's:
    ///
    /// - **Drafts 07-16, [`AnyRequest::ControlPlane`].** Every request shares
    ///   the one control stream, so this returns *the next control message on
    ///   it*, which is the answer only if nothing else was in flight. A peer is
    ///   free to send MAX_REQUEST_ID or a PUBLISH_NAMESPACE of its own first.
    ///   Correlate on the `request_id` the response carries against
    ///   [`AnyRequest::request_id`], and read again if it is not this one.
    /// - **Draft-16 namespace subscriptions and drafts 17-23.** The read is on
    ///   the request's own stream, so nothing else can arrive on it. Those
    ///   drafts' responses carry no request id at all — the stream *is* the
    ///   correlation — which is exactly why the read has to be addressed by the
    ///   handle rather than by the connection.
    ///
    /// # `Ok(None)`
    ///
    /// The peer ended the stream cleanly without a message on it. Reachable
    /// today only on a draft-16 namespace stream, whose reader distinguishes a
    /// FIN from a message; drafts 17-23 report the same event as an error. A
    /// distinct value rather than an error because a peer that answered nothing
    /// and closed is a different fact from a read that failed, and a caller
    /// that has to tell them apart should not be reading either one out of a
    /// message string. Neither phrase carries quotation marks and neither may:
    /// they are this crate naming two outcomes, and the marks would hand them
    /// to the drafts the line above names.
    ///
    /// # Errors
    ///
    /// Whatever the underlying read or dispatch produced, flattened to a
    /// string like every other error here — a transport failure, a peer reset,
    /// or an endpoint refusing a message that does not fit the request's
    /// state. A message the endpoint refuses has still been emitted to any
    /// attached observer by the time this returns, so an observer is the way to
    /// see *what arrived* when the return value only says that something did
    /// not fit.
    ///
    /// A `request` from a different draft than this connection is refused
    /// rather than silently read on the wrong stream.
    #[allow(unused_variables)]
    pub async fn recv_response(
        &self,
        request: &mut AnyRequest,
    ) -> Result<Option<moqtap_codec::dispatch::AnyControlMessage>, AnyConnectionError> {
        // Used only by the per-draft arms below, so a build with no draft
        // feature enabled — the `<zero drafts>` row of `just draft-matrix`,
        // which exists to prove the crate still compiles with nothing
        // selected — compiles this import and reaches no arm that reads it.
        #[allow(unused_imports)]
        use moqtap_codec::dispatch::AnyControlMessage;

        match (self, request) {
            #[cfg(feature = "draft07")]
            (Self::Draft07(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft07(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft08")]
            (Self::Draft08(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft08(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft09")]
            (Self::Draft09(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft09(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft10")]
            (Self::Draft10(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft10(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft11")]
            (Self::Draft11(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft11(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            (Self::Draft12(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft12(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            (Self::Draft13(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft13(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            (Self::Draft14(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft14(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            (Self::Draft15(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft15(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            (Self::Draft16(c), AnyRequest::ControlPlane { .. }) => c
                .recv_and_dispatch()
                .await
                .map(|m| Some(AnyControlMessage::Draft16(m)))
                .map_err(AnyConnectionError::from),
            // The one request draft-16 moved off the control stream, and so the
            // one place on that draft where this reads a stream instead.
            #[cfg(feature = "draft16")]
            (Self::Draft16(c), AnyRequest::Draft16(s)) => c
                .recv_on_namespace_stream(s)
                .await
                .map(|m| m.map(AnyControlMessage::Draft16))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            (Self::Draft17(c), AnyRequest::Draft17(s)) => c
                .recv_on_request_stream(s)
                .await
                .map(|m| Some(AnyControlMessage::Draft17(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            (Self::Draft18(c), AnyRequest::Draft18(s)) => c
                .recv_on_request_stream(s)
                .await
                .map(|m| Some(AnyControlMessage::Draft18(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            (Self::Draft19(c), AnyRequest::Draft19(s)) => c
                .recv_on_request_stream(s)
                .await
                .map(|m| Some(AnyControlMessage::Draft19(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            (Self::Draft20(c), AnyRequest::Draft20(s)) => c
                .recv_on_request_stream(s)
                .await
                .map(|m| Some(AnyControlMessage::Draft20(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            (Self::Draft21(c), AnyRequest::Draft21(s)) => c
                .recv_on_request_stream(s)
                .await
                .map(|m| Some(AnyControlMessage::Draft21(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            (Self::Draft22(c), AnyRequest::Draft22(s)) => c
                .recv_on_request_stream(s)
                .await
                .map(|m| Some(AnyControlMessage::Draft22(m)))
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            (Self::Draft23(c), AnyRequest::Draft23(s)) => c
                .recv_on_request_stream(s)
                .await
                .map(|m| Some(AnyControlMessage::Draft23(m)))
                .map_err(AnyConnectionError::from),
            // A handle from another draft, or a build with no drafts enabled.
            // Refused rather than read on whatever stream happens to be at
            // hand: the two kinds of handle address different streams, so
            // guessing here would read the control stream for a request that is
            // waiting on its own.
            #[allow(unreachable_patterns)]
            (connection, request) => Err(AnyConnectionError::facade(format!(
                "recv_response: a draft {:?} request cannot be read on a draft {:?} connection",
                request.draft(),
                connection.draft(),
            ))),
        }
    }

    // ── Unified control-message helpers ──────────────────────────────────
    //
    // Draft-agnostic shorthands. Each dispatches to the active variant and
    // defaults fields not expressible in the unified shape; drafts that
    // lack the operation return an `AnyConnectionError`. Match on the
    // variant directly when full per-draft control is needed.

    /// Send an UNSUBSCRIBE for the given request ID. Drafts 07 through 16.
    ///
    /// # Drafts 17 through 23 have no such message
    ///
    /// Draft-17 deleted UNSUBSCRIBE, and every later draft keeps it deleted:
    /// a subscriber ends a subscription by **resetting its request stream**,
    /// which is [`AnyRequest::cancel`], or waits for PUBLISH_DONE. So the error
    /// those drafts return is not a gap to be filled later — there is nothing to
    /// wire — and a caller reaching for it on one of them wants `cancel` on the
    /// handle `subscribe` returned.
    #[allow(unused_variables)]
    pub async fn unsubscribe(
        &self,
        request_id: moqtap_codec::varint::VarInt,
    ) -> Result<(), AnyConnectionError> {
        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c.unsubscribe(request_id).await.map_err(AnyConnectionError::from),
            // The text names the protocol reason and an alternative rather than
            // reporting the draft as unimplemented: there is nothing here left
            // to wire, and an error that contradicts this method's own docs is
            // worse than no error text at all, because the next reader believes
            // the error.
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "unsubscribe: draft-{:02} has no UNSUBSCRIBE — draft-17 deleted it and the drafts \
                 after it keep it deleted. End the subscription with AnyRequest::cancel on the \
                 handle subscribe returned, or wait for PUBLISH_DONE",
                other.draft().number()
            ))),
        }
    }

    /// Send a SUBSCRIBE with the given filter, priority, and group order.
    /// Supported on **every draft this build carries**. Drafts 15 onward
    /// carry priority/order/filter as parameters rather than fields;
    /// this helper passes an empty parameter list, so on those drafts all three
    /// take the protocol default and the three arguments here are ignored.
    ///
    /// # The Track Alias, and why it is not an argument
    ///
    /// Drafts 07 through 11 carry a Track Alias on SUBSCRIBE and make it the
    /// **subscriber's** to choose; draft-12 moved the field to SUBSCRIBE_OK and
    /// made it the publisher's. An argument here would therefore do nothing on
    /// nine of the drafts, and a fixed value would collide the moment
    /// a caller subscribed to a second track.
    ///
    /// So the value is read off the endpoint —
    /// `Connection::next_free_track_alias`, the lowest alias no live binding
    /// holds — rather than asked of the caller. That table is the same one the
    /// endpoint checks before writing, so a caller mixing these calls with a
    /// draft's own `Connection::subscribe` and aliases of its own is correct by
    /// construction rather than by convention, and a genuine duplicate is still
    /// refused with `EndpointError::TrackAliasInUse` before anything reaches
    /// the wire.
    ///
    /// There is no range to get wrong *here*: a subscription with no filter is
    /// one that starts where the draft says it starts, and nothing is
    /// converted. The two filters that name a Start Location —
    /// `AbsoluteStart` and `AbsoluteRange` — are refused by this call on every
    /// draft that takes a Filter Type as an argument, because it has no start
    /// location to put beside them; [`AnyConnection::subscribe_range`] is the
    /// entry point that takes one.
    /// A draft-20 caller that wants a Location filter, a fill, or anything else
    /// from Section 10.2 reaches
    /// [`draft20::connection::Connection::subscribe`](crate::draft20::connection::Connection::subscribe)
    /// through the variant with the parameters it wants.
    ///
    /// The returned [`AnyRequest`] must be held while the request is live: on
    /// drafts 17-23 it owns the bidirectional stream the request went out on
    /// and dropping it cancels the subscription. See [`AnyRequest`] for how
    /// the two kinds of handle differ.
    #[allow(unused_variables)]
    pub async fn subscribe(
        &self,
        namespace: moqtap_codec::types::TrackNamespace,
        track_name: Vec<u8>,
        subscriber_priority: u8,
        group_order: moqtap_codec::types::GroupOrder,
        filter_type: moqtap_codec::types::FilterType,
    ) -> Result<AnyRequest, AnyConnectionError> {
        // Only the draft-11 and draft-12 arms below convert `filter_type` by
        // hand: those two draw that field as a variable-length integer, where
        // the drafts on either side of them take the typed value straight
        // through. So the import is dead outside those builds.
        #[cfg(any(feature = "draft11", feature = "draft12"))]
        use moqtap_codec::varint::VarInt;
        let draft = self.draft();
        match self {
            // Drafts 07 through 11 put the Track Alias on SUBSCRIBE and leave
            // its choice to the subscriber, and have no parameter block. The
            // alias comes from the endpoint's own table of live bindings; see
            // this method's docs for why it is not an argument.
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => with_free_alias!(c, draft07, |alias| c.subscribe(
                alias,
                namespace.clone(),
                track_name.clone(),
                subscriber_priority,
                group_order,
                filter_type,
            ))
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => with_free_alias!(c, draft08, |alias| c.subscribe(
                alias,
                namespace.clone(),
                track_name.clone(),
                subscriber_priority,
                group_order,
                filter_type,
            ))
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => with_free_alias!(c, draft09, |alias| c.subscribe(
                alias,
                namespace.clone(),
                track_name.clone(),
                subscriber_priority,
                group_order,
                filter_type,
            ))
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => with_free_alias!(c, draft10, |alias| c.subscribe(
                alias,
                namespace.clone(),
                track_name.clone(),
                subscriber_priority,
                group_order,
                filter_type,
            ))
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => {
                let ft = VarInt::from_u64(filter_type as u64)
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                with_free_alias!(c, draft11, |alias| c.subscribe(
                    alias,
                    namespace.clone(),
                    track_name.clone(),
                    subscriber_priority,
                    group_order,
                    ft
                ))
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => {
                let ft = VarInt::from_u64(filter_type as u64)
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, subscriber_priority, group_order, ft, Vec::new())
                    .await
                    .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c
                .subscribe(
                    namespace,
                    track_name,
                    subscriber_priority,
                    group_order,
                    filter_type,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c
                .subscribe(
                    namespace,
                    track_name,
                    subscriber_priority,
                    group_order,
                    filter_type,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft17)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft18)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft19)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft20)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft21)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft22)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => c
                .subscribe(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft23)
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "subscribe: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }

    /// Send a SUBSCRIBE that names where the subscription starts, and
    /// optionally where it stops. Wired on **every draft this build carries**.
    ///
    /// This is the half of SUBSCRIBE [`AnyConnection::subscribe`] cannot reach.
    /// The two filters that ask a relay for anything it has **already carried**
    /// — AbsoluteStart and AbsoluteRange — both put a Start Location on the
    /// wire, and a call taking the Filter Type beside the other arguments has
    /// none to give. So `subscribe` refuses them and this takes a
    /// [`SubscribeRange`] instead, from which the Filter Type is **derived**:
    /// the message cannot name a filter whose fields it does not carry, because
    /// nothing here gets to name one.
    ///
    /// Without it there is no way to ask whether a relay holds a cache at all,
    /// which is a question about relays and not about ranges.
    ///
    /// # What each draft is handed
    ///
    /// Five wire shapes for one range, and the conversions are
    /// [`SubscribeRange`]'s rather than each arm's:
    ///
    /// * **draft-07** — a Start Location and an End *Location*, whose Object is
    ///   the last one plus 1 with `0` for the whole Group, exactly as FETCH
    ///   words it. [`SubscribeRange::inline_end_location`].
    /// * **drafts 08 through 14** — a Start Location and an absolute End
    ///   *Group*, the End Object having been deleted in draft-08.
    /// * **drafts 15 and 16** — the same two, moved into the
    ///   `SUBSCRIPTION_FILTER` parameter draft-15 introduced.
    /// * **drafts 17 through 19** — the same parameter, with the End Group
    ///   written as a delta from the start.
    /// * **drafts 20 and 21** — `LOCATION_FILTER`, whose shape comes from its
    ///   field count rather than from a Filter Type, and whose ranges are
    ///   inclusive. [`SubscribeRange::location_filter_draft20`], which is also
    ///   where the one value this facade refuses on those drafts is documented.
    /// * **draft-22** — the same parameter, opening with a `Location Filter
    ///   Type` that names the shape, so `{0, 0}` is the beginning of the track
    ///   and nothing is refused for it.
    ///   [`SubscribeRange::location_filter_draft22`].
    ///
    /// # What this does not carry
    ///
    /// An empty parameter list on every draft that has one beside the filter,
    /// and the same priority and group order defaults
    /// [`AnyConnection::subscribe`] passes: those are fields of SUBSCRIBE on
    /// drafts 07 through 14 and parameters on drafts 15 and later, so they are
    /// taken here for the drafts that have the fields and ignored by the six
    /// that do not — which is the arrangement `subscribe` already documents.
    ///
    /// # Errors
    ///
    /// A range the negotiated draft cannot express, before anything is written.
    /// There are three, and each is a genuine difference between the drafts
    /// rather than a limitation of this call:
    /// [`SubscribeEnd::ThroughObject`] on drafts 08 through 19; an `end_group`
    /// below `start_group` on drafts 17 through 23; and a `{0, 0}`
    /// [`SubscribeEnd::Open`] on drafts 20 and 21, which read it as the live
    /// edge, where every other draft reads the beginning of the track.
    ///
    /// The returned [`AnyRequest`] must be held while the request is live: on
    /// drafts 17-23 it owns the bidirectional stream the request went out on
    /// and dropping it cancels the subscription.
    #[allow(unused_variables)]
    pub async fn subscribe_range(
        &self,
        namespace: moqtap_codec::types::TrackNamespace,
        track_name: Vec<u8>,
        subscriber_priority: u8,
        group_order: moqtap_codec::types::GroupOrder,
        range: SubscribeRange,
    ) -> Result<AnyRequest, AnyConnectionError> {
        // The Start Location every arm below 15 puts on the wire directly, and
        // every arm from 15 puts inside a parameter. Built once because it is
        // the one field none of the drafts disagree about.
        let start = range.start_location();
        let draft = self.draft();
        match self {
            // Draft-07 alone carries an End Location rather than an End Group,
            // and carries it with FETCH's plus-one convention. The arithmetic
            // is `inline_end_location`'s, in one place, so it cannot reach the
            // drafts that must not have it.
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => {
                let end = range.inline_end_location()?;
                with_free_alias!(c, draft07, |alias| c.subscribe_range(
                    alias,
                    namespace.clone(),
                    track_name.clone(),
                    subscriber_priority,
                    group_order,
                    start,
                    end,
                ))
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            // Drafts 08 through 11 put the Track Alias on SUBSCRIBE and make it
            // the subscriber's to choose, and have no parameter block; see
            // `subscribe` for why the alias is read off the endpoint rather
            // than taken as an argument.
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => {
                let end =
                    range.group_only_end(draft)?.map(moqtap_codec::varint::VarInt::from_u64_moqt);
                with_free_alias!(c, draft08, |alias| c.subscribe_range(
                    alias,
                    namespace.clone(),
                    track_name.clone(),
                    subscriber_priority,
                    group_order,
                    start,
                    end,
                ))
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => {
                let end =
                    range.group_only_end(draft)?.map(moqtap_codec::varint::VarInt::from_u64_moqt);
                with_free_alias!(c, draft09, |alias| c.subscribe_range(
                    alias,
                    namespace.clone(),
                    track_name.clone(),
                    subscriber_priority,
                    group_order,
                    start,
                    end,
                ))
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => {
                let end =
                    range.group_only_end(draft)?.map(moqtap_codec::varint::VarInt::from_u64_moqt);
                with_free_alias!(c, draft10, |alias| c.subscribe_range(
                    alias,
                    namespace.clone(),
                    track_name.clone(),
                    subscriber_priority,
                    group_order,
                    start,
                    end,
                ))
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => {
                let end =
                    range.group_only_end(draft)?.map(moqtap_codec::varint::VarInt::from_u64_moqt);
                with_free_alias!(c, draft11, |alias| c.subscribe_range(
                    alias,
                    namespace.clone(),
                    track_name.clone(),
                    subscriber_priority,
                    group_order,
                    start,
                    end,
                ))
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            // Drafts 12 through 14: the alias moved to SUBSCRIBE_OK and a
            // parameter block arrived, and the range is still two fields on
            // SUBSCRIBE itself.
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => {
                let end =
                    range.group_only_end(draft)?.map(moqtap_codec::varint::VarInt::from_u64_moqt);
                c.subscribe_range(
                    namespace,
                    track_name,
                    subscriber_priority,
                    group_order,
                    start,
                    end,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => {
                let end =
                    range.group_only_end(draft)?.map(moqtap_codec::varint::VarInt::from_u64_moqt);
                c.subscribe_range(
                    namespace,
                    track_name,
                    subscriber_priority,
                    group_order,
                    start,
                    end,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => {
                let end =
                    range.group_only_end(draft)?.map(moqtap_codec::varint::VarInt::from_u64_moqt);
                c.subscribe_range(
                    namespace,
                    track_name,
                    subscriber_priority,
                    group_order,
                    start,
                    end,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from)
            }
            // From draft-15 the whole filter is a parameter value, so the
            // range does not reach the endpoint as arguments at all and there
            // is no `subscribe_range` under here to call. `group_only_end`
            // still runs, inside `subscription_filter`, because these drafts
            // deleted the End Object along with drafts 08 through 14.
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => {
                let filter = range
                    .subscription_filter(draft, false)?
                    .parameter()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => {
                let filter = range
                    .subscription_filter(draft, false)?
                    .parameter()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                    .map_err(AnyConnectionError::from)
            }
            // Draft-17 introduced the End Group Delta and its own integer
            // encoding, in which the 7-byte length is an invalid code point.
            // Draft-18 restored that length, which is why the profile differs
            // between this arm and the two below it.
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => {
                let filter = range
                    .subscription_filter(draft, true)?
                    .parameter_moqt::<moqtap_codec::varint::Moqt17>()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(AnyRequest::Draft17)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => {
                let filter = range
                    .subscription_filter(draft, true)?
                    .parameter_moqt::<moqtap_codec::varint::Moqt18>()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(AnyRequest::Draft18)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => {
                let filter = range
                    .subscription_filter(draft, true)?
                    .parameter_moqt::<moqtap_codec::varint::Moqt18>()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(AnyRequest::Draft19)
                    .map_err(AnyConnectionError::from)
            }
            // Draft-20 deleted the Filter Type enum and reads the shape off the
            // field count, so this arm builds a different value from the same
            // range rather than the same value with a different integer
            // encoding.
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => {
                let filter = range
                    .location_filter_draft20()?
                    .parameter()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(AnyRequest::Draft20)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => {
                let filter = range
                    .location_filter_draft21()?
                    .parameter()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(AnyRequest::Draft21)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => {
                let filter = range
                    .location_filter_draft22()?
                    .parameter()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(AnyRequest::Draft22)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => {
                let filter = range
                    .location_filter_draft23()?
                    .parameter()
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                c.subscribe(namespace, track_name, vec![filter])
                    .await
                    .map(AnyRequest::Draft23)
                    .map_err(AnyConnectionError::from)
            }
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "subscribe_range: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }

    /// Send a standalone FETCH for `range`. Wired on **every draft this build
    /// carries**.
    ///
    /// # What the range means here
    ///
    /// **[`FetchEnd::Object`] is the last Object the fetch covers, and the
    /// range holds it. [`FetchEnd::EntireGroup`] covers the whole end Group.
    /// `end_group` is absolute.** That is the whole contract, and it is stated
    /// in [`FetchEnd`] as well because it is the one thing about this call a
    /// caller can get wrong without being told.
    ///
    /// The drafts do not agree, which is why the argument is a
    /// [`FetchRange`] rather than four numbers. Drafts 07 through 19 carry the
    /// start and the end inline in FETCH and all thirteen word the end alike —
    /// draft-19 Section 10.12.1: "The end Location, plus 1. A Location.Object
    /// value of 0 means the entire group is requested." The section number
    /// moves between drafts and the fields are regrouped into a `Location`
    /// along the way; the sentence does not change, which is why
    /// `moqtap_codec::types::check_location_range` is one shared function
    /// rather than thirteen.
    /// Draft-20 Section 10.13 deleted both fields and
    /// moved the range into the `LOCATION_FILTER` parameter, whose ranges
    /// Section 5.1.2 calls **inclusive** — the `+ 1` and the `0`-means-whole-
    /// group convention are both gone, and neither deletion is in the draft's
    /// own change log. A single `end_object: u64` at this boundary would have
    /// meant one of those two things and looked like the other.
    ///
    /// The conversion is [`FetchRange::inline_end_object`] for the first group
    /// and [`FetchRange::location_filter_draft20`] for draft-20. **The `+ 1` exists in
    /// exactly one place**, the first of those, so it cannot reach draft-20 by
    /// being ported.
    ///
    /// # What this does not carry
    ///
    /// An empty parameter list, on every draft that has one — drafts 07 through
    /// 11 have no parameter field on FETCH at all. Drafts 07 through 14 carry
    /// subscriber priority and group order as fields of FETCH and no later
    /// draft does, so those arms send the defaults rather than widening an
    /// entry point shared with six drafts that have no such fields. Reach a
    /// draft's own `Connection::fetch` through the variant for anything past a
    /// plain range.
    ///
    /// # Errors
    ///
    /// A range the negotiated draft cannot express, before anything is written:
    /// `FetchEnd::Object(u64::MAX)` on drafts 14 through 19, and an `end_group`
    /// below `start_group` on draft-20. See the two conversions for why each is
    /// inexpressible rather than merely unusual.
    ///
    /// The returned [`AnyRequest`] must be held while the request is live: on
    /// drafts 17-23 it owns the bidirectional stream the request went out on
    /// and dropping it cancels the fetch.
    #[allow(unused_variables)]
    pub async fn fetch(
        &self,
        namespace: moqtap_codec::types::TrackNamespace,
        track_name: Vec<u8>,
        range: FetchRange,
    ) -> Result<AnyRequest, AnyConnectionError> {
        // The three fields drafts 14 through 19 carry unchanged, built once for
        // whichever arm runs. `from_u64_moqt` rather than `from_u64` because
        // MoQT's varint reaches the full 64-bit range (Section 1.4.1) and the
        // newtype *is* the value: a `VarInt` a caller could have handed the old
        // four-argument form is the same `VarInt` this makes, so every draft
        // that was wired before writes the bytes it wrote before. The fourth
        // field is the one that differs, and it is built inside each arm from
        // `inline_end_object`.
        let start_group = moqtap_codec::varint::VarInt::from_u64_moqt(range.start_group);
        let start_object = moqtap_codec::varint::VarInt::from_u64_moqt(range.start_object);
        let end_group = moqtap_codec::varint::VarInt::from_u64_moqt(range.end_group);
        // The fourth field, which is the one that differs: draft-19 Section
        // 10.13 makes `End Location.Object` the last Object plus 1, or 0 for
        // the whole Group. Built here so the six arms that need it stay
        // identical, and lazily so that draft-20 — which can express a range
        // those six cannot — is not refused on their behalf.
        let inline_end_object = || -> Result<moqtap_codec::varint::VarInt, AnyConnectionError> {
            Ok(moqtap_codec::varint::VarInt::from_u64_moqt(range.inline_end_object()?))
        };
        let draft = self.draft();
        match self {
            // Drafts 07 through 11 take the four location fields and nothing
            // else: FETCH gained its parameter block in draft-12. The
            // priority and the order are fields of FETCH on every draft up to
            // and including 14 and of no later draft's, so these arms send the
            // defaults rather than widening an entry point shared with six
            // drafts that have no such fields.
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => c
                .fetch(
                    namespace,
                    track_name,
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => c
                .fetch(
                    namespace,
                    track_name,
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => c
                .fetch(
                    namespace,
                    track_name,
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => c
                .fetch(
                    namespace,
                    track_name,
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c
                .fetch(
                    namespace,
                    track_name,
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c
                .fetch(
                    namespace,
                    track_name,
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c
                .fetch(
                    namespace,
                    track_name,
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c
                .fetch(
                    namespace,
                    track_name,
                    // The last draft that carries these two on FETCH; see the
                    // comment above the draft-07 arm.
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c
                .fetch(
                    namespace,
                    track_name,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c
                .fetch(
                    namespace,
                    track_name,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => c
                .fetch(
                    namespace,
                    track_name,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                    Vec::new(),
                )
                .await
                .map(AnyRequest::Draft17)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => c
                .fetch(
                    namespace,
                    track_name,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                    Vec::new(),
                )
                .await
                .map(AnyRequest::Draft18)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => c
                .fetch(
                    namespace,
                    track_name,
                    start_group,
                    start_object,
                    end_group,
                    inline_end_object()?,
                    Vec::new(),
                )
                .await
                .map(AnyRequest::Draft19)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => {
                // Draft-20 Section 10.13 has no location fields to fill in:
                // `fetch_range` puts the whole range in the `LOCATION_FILTER`
                // parameter, at the position ascending Parameter Type order
                // requires. Nothing here adds one to the end —
                // draft-20 Section 5.1.2 makes the filter's range inclusive,
                // and the `+ 1` the six arms above apply lives in
                // `inline_end_object` alone.
                let filter = range.location_filter_draft20()?;
                c.fetch_range(namespace, track_name, &filter, Vec::new())
                    .await
                    .map(AnyRequest::Draft20)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => {
                // Draft-21 Section 9.11 has no location fields to fill in:
                // `fetch_range` puts the whole range in the `LOCATION_FILTER`
                // parameter, at the position ascending Parameter Type order
                // requires. Nothing here adds one to the end —
                // draft-21 Section 3.3.1 makes the filter's range inclusive,
                // and the `+ 1` the six arms above apply lives in
                // `inline_end_object` alone.
                let filter = range.location_filter_draft21()?;
                c.fetch_range(namespace, track_name, &filter, Vec::new())
                    .await
                    .map(AnyRequest::Draft21)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => {
                // Draft-22 Section 9.11 has no location fields to fill in:
                // `fetch_range` puts the whole range in the `LOCATION_FILTER`
                // parameter, at the position ascending Parameter Type order
                // requires. Nothing here adds one to the end —
                // draft-22 Section 3.3.1 makes the filter's range inclusive,
                // and the `+ 1` the six arms above apply lives in
                // `inline_end_object` alone.
                let filter = range.location_filter_draft22()?;
                c.fetch_range(namespace, track_name, &filter, Vec::new())
                    .await
                    .map(AnyRequest::Draft22)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => {
                // Draft-23 Section 9.11 has no location fields to fill in:
                // `fetch_range` puts the whole range in the `LOCATION_FILTER`
                // parameter, at the position ascending Parameter Type order
                // requires. Nothing here adds one to the end —
                // draft-23 Section 3.3.1 makes the filter's range inclusive,
                // and the `+ 1` the six arms above apply lives in
                // `inline_end_object` alone.
                let filter = range.location_filter_draft23()?;
                c.fetch_range(namespace, track_name, &filter, Vec::new())
                    .await
                    .map(AnyRequest::Draft23)
                    .map_err(AnyConnectionError::from)
            }
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "fetch: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }

    /// Send a **Joining** FETCH against a subscription this session already
    /// holds. Drafts 08 through 19.
    ///
    /// [`AnyConnection::fetch`]'s other half, and a different question rather
    /// than a shorthand for the same one. A standalone FETCH names a track and
    /// a range and asks a relay's store for it. A Joining FETCH names **a
    /// subscription** and asks for the part of that subscription's track that
    /// precedes it, and the publisher fills in the namespace, the name and the
    /// end from the subscription itself. So a subscriber that wants "what I am
    /// watching, plus the run-up to it" has one request for the pair instead of
    /// a subscription and a fetch whose range it had to compute — and, on a
    /// live track, could not compute, because the run-up ends wherever the
    /// subscription happened to start.
    ///
    /// `joining_request_id` is the Request ID of that subscription, which is
    /// [`AnyRequest::request_id`] on the handle [`AnyConnection::subscribe`]
    /// returned. Nothing here checks that it names one: draft-19 Section
    /// 10.12.2 puts that check at the publisher — "it MUST respond with a Fetch
    /// Error with code Invalid Joining Request ID" — and this side is the
    /// subscriber. The subscription must still be live when the FETCH
    /// *arrives*, which is a thing about ordering rather than about this call.
    ///
    /// `start` is [`JoiningStart`], and it carries the Fetch Type as well as
    /// the number for the reason that type documents.
    ///
    /// # The two drafts at the ends, and what each of them deleted
    ///
    /// **Draft-07 has no Joining Fetch at all.** Its FETCH has no Fetch Type
    /// field, so there is no bit in the message that could ask for one; the
    /// field and the second Fetch Type both arrive in draft-08.
    ///
    /// **Draft-20 deleted the whole mechanism** — Section 10.13 removed the
    /// Fetch Type field, both payload structures and the Fetch Type registry
    /// together, and promoted the namespace and the name to fields of FETCH
    /// itself. There is no joining form to fall back to and no parameter that
    /// restores one, so this refuses on draft-20 rather than sending something
    /// adjacent. **This is the entry point that makes "one suite run per draft"
    /// concrete**: a relay speaking both 14 and 20 answers this question on one
    /// of them and cannot be asked it on the other, and a probe that tested only
    /// the newest draft would never learn that the relay implements it.
    ///
    /// Drafts 08 through 10 carry only the relative form, so
    /// [`JoiningStart::Group`] is refused there — see that variant.
    ///
    /// # What this does not carry
    ///
    /// The same three things [`AnyConnection::fetch`] leaves out, for the same
    /// reasons: an empty parameter list on every draft that has one (drafts 08
    /// through 11 have no parameter field on FETCH), and the subscriber
    /// priority and group order as defaults on drafts 08 through 14, which are
    /// the only drafts carrying them as fields of FETCH.
    ///
    /// The returned [`AnyRequest`] must be held while the fetch is live: on
    /// drafts 17 through 19 it owns the bidirectional stream the request went
    /// out on and dropping it cancels the fetch.
    #[allow(unused_variables)]
    pub async fn fetch_joining(
        &self,
        joining_request_id: moqtap_codec::varint::VarInt,
        start: JoiningStart,
    ) -> Result<AnyRequest, AnyConnectionError> {
        let draft = self.draft();
        let joining_start = moqtap_codec::varint::VarInt::from_u64_moqt(match start {
            JoiningStart::GroupsBefore(n) => n,
            JoiningStart::Group(g) => g,
        });
        // Refused once, here, rather than in three arms: drafts 08 through 10
        // define Fetch Types 0x1 and 0x2 and nothing else, and sending the
        // relative form with an absolute number in it would ask for the last
        // `g` Groups of the track when the caller asked for everything from
        // Group `g`.
        // The return type is spelled out because a single-draft build can
        // compile this closure without ever calling it: with only draft-20
        // enabled every arm that would have pinned `T` is gone, and inference
        // has nothing left to work from. Annotating it keeps `just draft-matrix`
        // green on all single-draft rows.
        let absolute_unavailable = || -> Result<AnyRequest, AnyConnectionError> {
            Err(AnyConnectionError::facade(format!(
                "fetch_joining: draft {draft:?} has no Absolute Joining Fetch — its FETCH offers \
                 Fetch Types 0x1 and 0x2, and 0x3 arrives in draft-11. Ask relatively, or reach \
                 the draft's own Connection::joining_fetch"
            )))
        };
        // The two fields drafts 08 through 14 carry on FETCH and no later draft
        // does. Sent as defaults for `fetch`'s reason: widening an entry point
        // shared with five drafts that have no such fields would give a caller
        // two arguments that are silently dropped on more than a third of them.
        //
        // Both are read only by the draft-08 through draft-14 arms, so a build
        // that enables none of those seven — `--features draft07,draft22` is
        // the pair `just draft-pairs` picks — compiles them and never reaches
        // them. Allowing the dead code is preferred to a seven-feature `cfg`
        // here: the `cfg` would have to be repeated and kept in step with the
        // arms below, and the day a draft joined or left that range the two
        // would drift apart silently, where an unused constant costs nothing
        // and cannot be wrong.
        #[allow(dead_code)]
        const PRIORITY: u8 = 128;
        #[allow(unused_variables)]
        let order = moqtap_codec::types::GroupOrder::Ascending;
        match self {
            // Draft-07's FETCH has no Fetch Type field, so this is not a gap to
            // be filled later — there is nothing in the message to set.
            #[cfg(feature = "draft07")]
            Self::Draft07(_) => Err(AnyConnectionError::facade(
                "fetch_joining: draft-07's FETCH has no Fetch Type field and no Joining Fetch; \
                 draft-08 is where both arrive",
            )),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => match start {
                JoiningStart::Group(_) => absolute_unavailable(),
                JoiningStart::GroupsBefore(_) => c
                    .joining_fetch(PRIORITY, order, joining_request_id, joining_start)
                    .await
                    .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                    .map_err(AnyConnectionError::from),
            },
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => match start {
                JoiningStart::Group(_) => absolute_unavailable(),
                JoiningStart::GroupsBefore(_) => c
                    .joining_fetch(PRIORITY, order, joining_request_id, joining_start)
                    .await
                    .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                    .map_err(AnyConnectionError::from),
            },
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => match start {
                JoiningStart::Group(_) => absolute_unavailable(),
                JoiningStart::GroupsBefore(_) => c
                    .joining_fetch(PRIORITY, order, joining_request_id, joining_start)
                    .await
                    .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                    .map_err(AnyConnectionError::from),
            },
            // Draft-11 splits Joining into the relative and absolute pair and
            // has no parameter block on FETCH; draft-12 adds the block.
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(PRIORITY, order, joining_request_id, joining_start).await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(PRIORITY, order, joining_request_id, joining_start)
                        .await
                }
            }
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(PRIORITY, order, joining_request_id, joining_start, Vec::new())
                        .await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(
                        PRIORITY,
                        order,
                        joining_request_id,
                        joining_start,
                        Vec::new(),
                    )
                    .await
                }
            }
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(PRIORITY, order, joining_request_id, joining_start, Vec::new())
                        .await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(
                        PRIORITY,
                        order,
                        joining_request_id,
                        joining_start,
                        Vec::new(),
                    )
                    .await
                }
            }
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            // The last draft carrying the priority and the order on FETCH; see
            // the constants above.
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(PRIORITY, order, joining_request_id, joining_start, Vec::new())
                        .await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(
                        PRIORITY,
                        order,
                        joining_request_id,
                        joining_start,
                        Vec::new(),
                    )
                    .await
                }
            }
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            // From draft-15 the two fields are gone from FETCH and the request
            // is three varints and a parameter block.
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
            }
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
            }
            .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
            .map_err(AnyConnectionError::from),
            // From draft-17 the request travels on a bidirectional stream of its
            // own, so the handle owns that stream rather than naming an id on a
            // shared one.
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
            }
            .map(AnyRequest::Draft17)
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
            }
            .map(AnyRequest::Draft18)
            .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => match start {
                JoiningStart::GroupsBefore(_) => {
                    c.joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
                JoiningStart::Group(_) => {
                    c.absolute_joining_fetch(joining_request_id, joining_start, Vec::new()).await
                }
            }
            .map(AnyRequest::Draft19)
            .map_err(AnyConnectionError::from),
            // Not a gap either. Draft-20 Section 10.13 deleted the Fetch Type
            // field, both Fetch payload structures and the Fetch Type registry
            // in one rewrite, and its change log does not mention the joining
            // mechanism at all.
            #[cfg(feature = "draft20")]
            Self::Draft20(_) => Err(AnyConnectionError::facade(
                "fetch_joining: draft-20 deleted the Fetch Type field and the whole Joining Fetch \
                 mechanism (Section 10.13); a fetch there names its own track and range, which is \
                 AnyConnection::fetch",
            )),
            #[cfg(feature = "draft21")]
            Self::Draft21(_) => Err(AnyConnectionError::facade(
                "fetch_joining: draft-20 deleted the Fetch Type field and the whole Joining Fetch \
                 mechanism and draft-21 keeps it gone (Section 9.11); a fetch there names its own \
                 track and range, which is AnyConnection::fetch",
            )),
            #[cfg(feature = "draft22")]
            Self::Draft22(_) => Err(AnyConnectionError::facade(
                "fetch_joining: draft-20 deleted the Fetch Type field and the whole Joining Fetch \
                 mechanism and draft-22 keeps it gone (Section 9.11); a fetch there names its own \
                 track and range, which is AnyConnection::fetch",
            )),
            #[cfg(feature = "draft23")]
            Self::Draft23(_) => Err(AnyConnectionError::facade(
                "fetch_joining: draft-23 has no Joining Fetch (Section 9.11); a fetch there names \
                 its own track and range, which is AnyConnection::fetch",
            )),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "fetch_joining: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }

    /// Send a TRACK_STATUS query for the given track. Supported on drafts 11
    /// through 22. From draft-15 on, passes an empty parameter list.
    ///
    /// # Which message this sends, and why the name moved
    ///
    /// Up to draft-12 the query is TRACK_STATUS_REQUEST and `track_status` is
    /// the *response* to it; draft-13 renamed the request to TRACK_STATUS and
    /// gave the answer its own TRACK_STATUS_OK. So this method reaches
    /// `Connection::track_status_request` on drafts 11 and 12 and
    /// `Connection::track_status` from draft-13 on — **the same question under
    /// two names, not the same name for two things.** Calling the
    /// same-named method on a draft-11 `Connection` would send a reply to a
    /// question nobody asked, which is why the naming test
    /// `an_unsent_request_is_not_named_from_the_drafts_table` exists.
    ///
    /// # Drafts 07 through 10
    ///
    /// Not supported here, and not for want of a match arm. Their
    /// TRACK_STATUS_REQUEST carries **no Request ID** — `Connection::
    /// track_status_request` returns `()` on those drafts, because the answer
    /// is matched by track namespace and name rather than by an identifier.
    /// [`AnyRequest`] is a handle to a request the endpoint numbered, so there
    /// is nothing for this method to return, and fabricating an ID would put a
    /// number in [`AnyRequest::request_id`] that was never on the wire. Send
    /// the query through the variant's own `Connection` and read the reply with
    /// [`AnyConnection::recv_response`] against any other outstanding request,
    /// or match it by name off `recv_and_dispatch`.
    ///
    /// The returned [`AnyRequest`] must be held until the answer arrives: on
    /// drafts 17-23 it owns the bidirectional stream the query went out on and
    /// dropping it cancels the query.
    #[allow(unused_variables)]
    pub async fn track_status(
        &self,
        namespace: moqtap_codec::types::TrackNamespace,
        track_name: Vec<u8>,
    ) -> Result<AnyRequest, AnyConnectionError> {
        let draft = self.draft();
        match self {
            // Drafts 11 and 12: TRACK_STATUS_REQUEST, which is this question's
            // name before draft-13 renames it. Both drafts carry a parameter
            // block — it arrives with draft-11 — and the two arms differ only
            // because this build's draft-11 entry point takes no parameter list
            // of its own and sends an empty one.
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c
                .track_status_request(namespace, track_name)
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c
                .track_status_request(namespace, track_name, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            // Draft-13 is where the request takes the name and the four
            // SUBSCRIBE-shaped fields, exactly as draft-14 carries them.
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c
                .track_status(
                    namespace,
                    track_name,
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    moqtap_codec::types::Forward::Forward,
                    moqtap_codec::types::FilterType::LargestObject,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c
                .track_status(
                    namespace,
                    track_name,
                    // Drafts 13 and 14 word TRACK_STATUS like a SUBSCRIBE and
                    // no later draft does, so these four are sent as they
                    // always were rather than widening an entry point shared
                    // with six drafts that have no such fields.
                    128,
                    moqtap_codec::types::GroupOrder::Ascending,
                    moqtap_codec::types::Forward::Forward,
                    moqtap_codec::types::FilterType::LargestObject,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft17)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft18)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft19)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft20)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft21)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft22)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => c
                .track_status(namespace, track_name, Vec::new())
                .await
                .map(AnyRequest::Draft23)
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "track_status: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }

    /// Send a SUBSCRIBE_NAMESPACE (or SUBSCRIBE_ANNOUNCES on drafts 11–12).
    /// Supported on drafts 11 through 23. Drafts 16 and 17 pass default
    /// subscribe options; every draft from 12 on passes an empty parameter
    /// list.
    ///
    /// From draft-18 this is the renumbered SUBSCRIBE_NAMESPACE (0x50), which
    /// asks for NAMESPACE and NAMESPACE_DONE only. SUBSCRIBE_TRACKS, the other
    /// half of the draft-18 split, is [`AnyConnection::subscribe_tracks`].
    ///
    /// The returned [`AnyRequest`] must be held while the request is live: on
    /// drafts 17-23 it owns the bidirectional stream the request went out on
    /// and dropping it cancels the namespace subscription.
    #[allow(unused_variables)]
    pub async fn subscribe_namespace(
        &self,
        namespace_prefix: moqtap_codec::types::TrackNamespace,
    ) -> Result<AnyRequest, AnyConnectionError> {
        // Only the draft-16 and draft-17 arms below build a subscribe-options
        // varint; the other drafts' wrappers take no such argument, so the
        // import is dead outside those two builds.
        #[cfg(any(feature = "draft16", feature = "draft17"))]
        use moqtap_codec::varint::VarInt;
        let draft = self.draft();
        match self {
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c
                .subscribe_announces(namespace_prefix)
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c
                .subscribe_announces(namespace_prefix, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => {
                let opts = VarInt::from_u64(0).expect("0 fits in VarInt");
                c.subscribe_namespace(namespace_prefix, opts, Vec::new())
                    .await
                    .map(AnyRequest::Draft16)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => {
                let opts = VarInt::from_u64(0).expect("0 fits in VarInt");
                c.subscribe_namespace(namespace_prefix, opts, Vec::new())
                    .await
                    .map(AnyRequest::Draft17)
                    .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(AnyRequest::Draft18)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(AnyRequest::Draft19)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(AnyRequest::Draft20)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(AnyRequest::Draft21)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(AnyRequest::Draft22)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => c
                .subscribe_namespace(namespace_prefix, Vec::new())
                .await
                .map(AnyRequest::Draft23)
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "subscribe_namespace: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }

    /// Offer a namespace to the peer: PUBLISH_NAMESPACE, or ANNOUNCE on the
    /// drafts that called it that. Supported on drafts 11 through 23. From
    /// draft-12 on, passes an empty parameter list.
    ///
    /// This is the first entry point here that asks the peer to **hold state**
    /// rather than to answer a question and forget it. A relay that accepts it
    /// records this session as the publisher for that namespace and will route
    /// matching subscriptions back down this connection, so a caller that
    /// announces owes the peer either a withdrawal — see
    /// [`AnyConnection::publish_namespace_done`] — or a closed session.
    ///
    /// # One request under two names
    ///
    /// Drafts 07 through 13 call it ANNOUNCE; draft-14 renamed it
    /// PUBLISH_NAMESPACE and every later draft keeps that name. The rename is
    /// the whole of the difference — the same namespace goes out and the same
    /// acceptance comes back — so this is one method rather than two, on the
    /// same reasoning as [`AnyConnection::track_status`], where the *request*
    /// changed names in the other direction.
    ///
    /// # Drafts 07 through 10
    ///
    /// Not supported here, and for the reason drafts 07 through 10 have no
    /// [`AnyConnection::track_status`] either: their ANNOUNCE carries **no
    /// Request ID**. `Connection::announce` returns `()` on those four drafts
    /// because ANNOUNCE_OK is matched by track namespace rather than by an
    /// identifier, so there is nothing for this method to hand back and a
    /// fabricated ID would put a number in [`AnyRequest::request_id`] that was
    /// never on the wire. Draft-11 is where the request ID arrives, and where
    /// this method starts. Send the announcement through the variant's own
    /// `Connection` if an older draft is the target.
    ///
    /// The returned [`AnyRequest`] must be held while the announcement is live:
    /// on drafts 17-23 it owns the bidirectional stream the request went out on
    /// and dropping it withdraws the namespace, which on those drafts is the
    /// only way to withdraw one.
    #[allow(unused_variables)]
    pub async fn publish_namespace(
        &self,
        namespace: moqtap_codec::types::TrackNamespace,
    ) -> Result<AnyRequest, AnyConnectionError> {
        let draft = self.draft();
        match self {
            // Draft-11 is the first draft to number the request, and the last
            // to take no parameter block.
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c
                .announce(namespace)
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c
                .announce(namespace, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c
                .announce(namespace, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            // Draft-14 is the rename. Nothing else about the request moved.
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            // Draft-16 gave a bidirectional stream to namespace *subscriptions*
            // and to nothing else, so this one stays on the control stream —
            // which is why the handle is a `ControlPlane` here and a stream one
            // line down.
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(AnyRequest::Draft17)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(AnyRequest::Draft18)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(AnyRequest::Draft19)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(AnyRequest::Draft20)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(AnyRequest::Draft21)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(AnyRequest::Draft22)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => c
                .publish_namespace(namespace, Vec::new())
                .await
                .map(AnyRequest::Draft23)
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "publish_namespace: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }

    /// Withdraw a namespace this session announced: PUBLISH_NAMESPACE_DONE, or
    /// UNANNOUNCE on the drafts that called it that. Drafts 11 through 16.
    ///
    /// # Why this takes both the handle and the namespace
    ///
    /// Because the drafts disagree about which of the two identifies the
    /// announcement being withdrawn, and they disagree twice:
    ///
    /// - **Drafts 11 through 15** name the namespace. UNANNOUNCE and, from
    ///   draft-14, PUBLISH_NAMESPACE_DONE carry the tuple itself.
    /// - **Draft-16** names the request ID, having moved the whole message onto
    ///   the identifier the announcement was allocated.
    /// - **Drafts 17 through 23** name neither, because there is no message: the
    ///   announcement lives exactly as long as its bidirectional stream, so
    ///   withdrawing one is [`AnyRequest::cancel`] or simply dropping the
    ///   handle. Those drafts return an error here rather than silently doing
    ///   nothing, on the same terms as [`AnyConnection::unsubscribe`] — it is
    ///   not a gap waiting to be wired, there is nothing to send.
    ///
    /// A signature taking only the namespace would be wrong on draft-16 and one
    /// taking only the handle would be wrong on the five drafts before it.
    /// Taking both keeps the caller from having to know which era it is in,
    /// which is the entire point of this facade.
    ///
    /// `request` is borrowed rather than consumed: on drafts 11 through 16 it
    /// carries no stream, so the caller keeps a handle that is still good for
    /// [`AnyRequest::request_id`] afterwards.
    #[allow(unused_variables)]
    pub async fn publish_namespace_done(
        &self,
        request: &AnyRequest,
        namespace: moqtap_codec::types::TrackNamespace,
    ) -> Result<(), AnyConnectionError> {
        match self {
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c.unannounce(namespace).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c.unannounce(namespace).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c.unannounce(namespace).await.map_err(AnyConnectionError::from),
            // Draft-14 renamed UNANNOUNCE to PUBLISH_NAMESPACE_DONE and kept
            // the namespace on it; draft-16 swapped the namespace for the
            // request ID.
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => {
                c.publish_namespace_done(namespace).await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => {
                c.publish_namespace_done(namespace).await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c
                .publish_namespace_done(request.request_id())
                .await
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "publish_namespace_done: draft {:?} withdraws a namespace by ending the \
                 announcement's own stream, so there is no message to send; cancel or drop \
                 the request handle instead",
                other.draft()
            ))),
        }
    }

    /// Offer the peer a track: PUBLISH. Drafts 12 through 23.
    ///
    /// Like [`AnyConnection::publish_namespace`], this asks the peer to hold
    /// state: a relay that accepts records this session as the track's
    /// publisher and forwards the offer to whoever subscribed to a matching
    /// prefix. A caller whose offer was accepted owes the peer
    /// [`AnyConnection::publish_done`] or a closed session.
    ///
    /// # Why `forward` is the one choice offered
    ///
    /// It is the only property of the offer every draft can express — a field
    /// on drafts 12 through 14, the FORWARD parameter (key 0x10) from draft-15
    /// on — and it decides whether the peer should expect objects at all.
    /// [`Forward::DontForward`](moqtap_codec::types::Forward::DontForward)
    /// offers a track without promising any. Everything else is sent as the
    /// emptiest form its draft allows: ascending group order and no Largest
    /// Location on drafts 12 through 14, and no track extensions or
    /// properties after that.
    ///
    /// # What comes back, and where
    ///
    /// Drafts 12 through 16 carry the offer on the control stream and the
    /// handle is a [`AnyRequest::ControlPlane`]; the answer is PUBLISH_OK or
    /// PUBLISH_ERROR on 12 through 14 and PUBLISH_OK or REQUEST_ERROR on 15 and
    /// 16, correlated by Request ID. From draft-17 the offer owns a
    /// bidirectional stream, and from draft-18 the acceptance on it is
    /// REQUEST_OK. Read either with [`AnyConnection::recv_response`].
    ///
    /// Drafts 07 through 11 have no PUBLISH and are refused.
    ///
    /// The returned [`AnyRequest`] must be held while the offer is live: on
    /// drafts 17-23 dropping it resets the stream, which cancels the offer.
    #[allow(unused_variables)]
    pub async fn publish(
        &self,
        namespace: moqtap_codec::types::TrackNamespace,
        track_name: Vec<u8>,
        track_alias: moqtap_codec::varint::VarInt,
        forward: moqtap_codec::types::Forward,
    ) -> Result<AnyRequest, AnyConnectionError> {
        let draft = self.draft();
        match self {
            // Drafts 12 through 14 carry Forward inline. `None` for the Largest
            // Location is what writes Content Exists as 0.
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c
                .publish(
                    namespace,
                    track_name,
                    track_alias,
                    moqtap_codec::types::GroupOrder::Ascending,
                    None,
                    forward,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c
                .publish(
                    namespace,
                    track_name,
                    track_alias,
                    moqtap_codec::types::GroupOrder::Ascending,
                    None,
                    forward,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c
                .publish(
                    namespace,
                    track_name,
                    track_alias,
                    moqtap_codec::types::GroupOrder::Ascending,
                    None,
                    forward,
                    Vec::new(),
                )
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c
                .publish(namespace, track_name, track_alias, forward_parameter(forward))
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            // Draft-16's helper takes the track extensions *before* the
            // parameters, the reverse of the order drafts 17 on take their
            // properties in.
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c
                .publish(namespace, track_name, track_alias, Vec::new(), forward_parameter(forward))
                .await
                .map(|request_id| AnyRequest::ControlPlane { request_id, draft })
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => c
                .publish(namespace, track_name, track_alias, forward_parameter(forward), Vec::new())
                .await
                .map(AnyRequest::Draft17)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => c
                .publish(namespace, track_name, track_alias, forward_parameter(forward), Vec::new())
                .await
                .map(AnyRequest::Draft18)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => c
                .publish(namespace, track_name, track_alias, forward_parameter(forward), Vec::new())
                .await
                .map(AnyRequest::Draft19)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => c
                .publish(namespace, track_name, track_alias, forward_parameter(forward), Vec::new())
                .await
                .map(AnyRequest::Draft20)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => c
                .publish(namespace, track_name, track_alias, forward_parameter(forward), Vec::new())
                .await
                .map(AnyRequest::Draft21)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => c
                .publish(namespace, track_name, track_alias, forward_parameter(forward), Vec::new())
                .await
                .map(AnyRequest::Draft22)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => c
                .publish(
                    namespace,
                    track_name,
                    track_alias,
                    crate::draft23::publish::paused_parameter(forward),
                    Vec::new(),
                )
                .await
                .map(AnyRequest::Draft23)
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "publish: PUBLISH first appears in draft-12; draft {:?} has no such message",
                other.draft()
            ))),
        }
    }

    /// End a publication this session offered with
    /// [`AnyConnection::publish`]: PUBLISH_DONE, or SUBSCRIBE_DONE on drafts
    /// 12 and 13, which end a PUBLISH-established subscription with the same
    /// message as any other. Drafts 12 through 23.
    ///
    /// Only after the peer accepted. Every draft's endpoint refuses the done
    /// for an offer that was rejected or never answered, because there is no
    /// subscription to end: a rejected offer owes nothing, and an unanswered
    /// one ends with the session on drafts 12 through 16 and with the handle's
    /// reset from draft-17.
    ///
    /// `stream_count` is the number of data streams the publication opened,
    /// which is `0` for an offer that sent no objects.
    ///
    /// # The FIN after it
    ///
    /// From draft-17 the done is the last message on the offer's own stream,
    /// and draft-18 Section 10.11 asks for the FIN straight after it: "A sender
    /// SHOULD send FIN on the subscription's bidi stream immediately after
    /// sending PUBLISH_DONE." Drafts 19 through 23 send it inside their own
    /// helper. The draft-17 and draft-18 helpers leave the send half open, so
    /// this finishes it for them; a finished handle does nothing on drop, so
    /// the publication is not then cancelled by the drop that follows.
    ///
    /// `request` is borrowed: on drafts 12 through 16 the handle carries no
    /// stream, and from draft-17 the receive half stays open after the FIN.
    #[allow(unused_variables)]
    pub async fn publish_done(
        &self,
        request: &mut AnyRequest,
        status_code: moqtap_codec::varint::VarInt,
        stream_count: moqtap_codec::varint::VarInt,
        reason: Vec<u8>,
    ) -> Result<(), AnyConnectionError> {
        match (self, request) {
            #[cfg(feature = "draft12")]
            (Self::Draft12(c), AnyRequest::ControlPlane { request_id, .. }) => c
                .subscribe_done(*request_id, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            (Self::Draft13(c), AnyRequest::ControlPlane { request_id, .. }) => c
                .subscribe_done(*request_id, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            (Self::Draft14(c), AnyRequest::ControlPlane { request_id, .. }) => c
                .publish_done(*request_id, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            (Self::Draft15(c), AnyRequest::ControlPlane { request_id, .. }) => c
                .publish_done(*request_id, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            (Self::Draft16(c), AnyRequest::ControlPlane { request_id, .. }) => c
                .publish_done(*request_id, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            (Self::Draft17(c), AnyRequest::Draft17(s)) => {
                c.publish_done(s, status_code, stream_count, reason)
                    .await
                    .map_err(AnyConnectionError::from)?;
                s.finish().await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft18")]
            (Self::Draft18(c), AnyRequest::Draft18(s)) => {
                c.publish_done(s, status_code, stream_count, reason)
                    .await
                    .map_err(AnyConnectionError::from)?;
                s.finish().await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft19")]
            (Self::Draft19(c), AnyRequest::Draft19(s)) => c
                .publish_done(s, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            (Self::Draft20(c), AnyRequest::Draft20(s)) => c
                .publish_done(s, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            (Self::Draft21(c), AnyRequest::Draft21(s)) => c
                .publish_done(s, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            (Self::Draft22(c), AnyRequest::Draft22(s)) => c
                .publish_done(s, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            (Self::Draft23(c), AnyRequest::Draft23(s)) => c
                .publish_done(s, status_code, stream_count, reason)
                .await
                .map_err(AnyConnectionError::from),
            // A handle from another draft, one `publish` never returns (a
            // draft-16 namespace subscription), a draft with no PUBLISH, or a
            // build with no drafts enabled.
            #[allow(unreachable_patterns)]
            (connection, request) => {
                let (on, of) = (connection.draft(), request.draft());
                Err(AnyConnectionError::facade(if on == of {
                    format!(
                        "publish_done: this draft {on:?} handle is not one `publish` returns; \
                         PUBLISH first appears in draft-12"
                    )
                } else {
                    format!(
                        "publish_done: a draft {of:?} request cannot be ended on a draft {on:?} \
                         connection"
                    )
                }))
            }
        }
    }

    /// Ask the peer to offer every track under a namespace prefix:
    /// SUBSCRIBE_TRACKS. Drafts 18 through 23.
    ///
    /// The other half of the draft-18 split described on
    /// [`AnyConnection::subscribe_namespace`]: that one asks for namespaces,
    /// this one for the tracks inside them. A peer that accepts answers
    /// REQUEST_OK on the request's own stream and then sends a PUBLISH, each on
    /// a new bidirectional stream, for every matching track — and this side
    /// owes each of those an answer. A caller that wants the answer and not
    /// the tracks names a prefix nothing matches.
    ///
    /// `forward` goes out as the FORWARD parameter, and the PUBLISH messages
    /// the subscription brings carry it.
    ///
    /// # Ending it
    ///
    /// Hold the handle for as long as the subscription should stand, and drop
    /// it or [`AnyRequest::cancel`] it to end the subscription: both reset the
    /// stream. What a FIN does depends on the draft. Draft-18 counts it as a
    /// cancellation: "A SUBSCRIBE_NAMESPACE or SUBSCRIBE_TRACKS can be
    /// cancelled by closing the stream with either a FIN or RESET_STREAM."
    /// Drafts 19 through 23 do not — draft-23 Section 6.4.2.2: "A FIN only
    /// indicates that an endpoint will send no further messages in that
    /// direction; it is not a request cancellation."
    ///
    /// # Drafts 12 through 17
    ///
    /// Refused here, though the question exists: those drafts ask it with the
    /// namespace subscription [`AnyConnection::subscribe_namespace`] sends. On
    /// drafts 12 through 15 every SUBSCRIBE_ANNOUNCES or SUBSCRIBE_NAMESPACE
    /// brings the matching PUBLISH messages, with no way to decline them; on
    /// drafts 16 and 17 Subscribe Options value 0x00 requests them, and that is
    /// the value the facade sends. Drafts before 12 have no PUBLISH.
    #[allow(unused_variables)]
    pub async fn subscribe_tracks(
        &self,
        namespace_prefix: moqtap_codec::types::TrackNamespace,
        forward: moqtap_codec::types::Forward,
    ) -> Result<AnyRequest, AnyConnectionError> {
        match self {
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => c
                .subscribe_tracks(namespace_prefix, forward_parameter(forward))
                .await
                .map(AnyRequest::Draft18)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => c
                .subscribe_tracks(namespace_prefix, forward_parameter(forward))
                .await
                .map(AnyRequest::Draft19)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => c
                .subscribe_tracks(namespace_prefix, forward_parameter(forward))
                .await
                .map(AnyRequest::Draft20)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => c
                .subscribe_tracks(namespace_prefix, forward_parameter(forward))
                .await
                .map(AnyRequest::Draft21)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => c
                .subscribe_tracks(namespace_prefix, forward_parameter(forward))
                .await
                .map(AnyRequest::Draft22)
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => c
                .subscribe_tracks(
                    namespace_prefix,
                    crate::draft23::publish::paused_parameter(forward),
                )
                .await
                .map(AnyRequest::Draft23)
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "subscribe_tracks: SUBSCRIBE_TRACKS first appears in draft-18; draft {:?} has \
                 no such message (drafts 12 through 17 bring tracks with \
                 subscribe_namespace: always on 12 to 15, through Subscribe Options on 16 \
                 and 17)",
                other.draft()
            ))),
        }
    }

    /// Wait for the peer to send something, and say whether it is a request
    /// this facade can answer. Supported on **every draft this build carries**.
    ///
    /// This is the direction [`AnyConnection::recv_response`] does not cover: a
    /// relay that accepted a namespace from [`AnyConnection::publish_namespace`]
    /// will send a SUBSCRIBE *down* this connection when somebody asks for a
    /// track under it, and that message answers nothing this side asked for.
    ///
    /// # What "wait" means on either side of draft-17
    ///
    /// Two different waits for one question. Drafts 07 through 16 read the
    /// shared control stream, so every message the peer sends — its requests
    /// and its answers to this side's — arrives through here and is returned,
    /// tagged. From draft-17 this waits on a **new bidirectional stream**, so
    /// only the peer's own requests arrive and an answer to something this side
    /// asked is read with [`AnyConnection::recv_response`] instead.
    ///
    /// That is why [`AnyArrival::Other`] exists rather than a filter. On the
    /// older drafts a reader that dropped what it was not looking for would
    /// swallow a SUBSCRIBE_OK somebody was waiting on; see that variant for
    /// what it costs on the newer ones.
    ///
    /// Every message is dispatched into the endpoint before it is returned, so
    /// the session's state is correct whether the caller inspects it or not.
    ///
    /// # A FETCH is refused
    ///
    /// On drafts 08-23 a FETCH is refused with NOT_SUPPORTED and returned as
    /// [`AnyArrival::Other`], so that it is answered exactly once
    /// (draft-08 Section 4.3, draft-23 Section 3.2). A Joining Fetch for a
    /// subscription this session cannot join is refused with the draft's
    /// Invalid Joining code instead. Draft-07 defines no FETCH_ERROR codes, so
    /// a FETCH there is returned unanswered.
    /// [`AnyConnection::recv_inbound_serving_fetch`] hands a FETCH over to be
    /// served.
    pub async fn recv_inbound(&self) -> Result<AnyArrival, AnyConnectionError> {
        Ok(match self.recv_inbound_serving_fetch().await? {
            AnyServedArrival::Subscribe { message, request } => {
                AnyArrival::Subscribe { message, request }
            }
            AnyServedArrival::Other(message) => AnyArrival::Other(message),
            AnyServedArrival::Fetch { message, mut request } => {
                // The endpoint accepts only the Invalid Joining code for a
                // Joining Fetch for a subscription this session cannot join,
                // so a failed NOT_SUPPORTED is retried with it. If that fails
                // too, the handle's drop resets the stream on drafts 17-23, so
                // it is not this call's error.
                if self.refuse_fetch(&mut request, FetchRefusal::NotSupported, b"").await.is_err()
                    && matches!(request.kind(), InboundFetchKind::Joining { .. })
                {
                    let _ =
                        self.refuse_fetch(&mut request, FetchRefusal::InvalidJoining, b"").await;
                }
                AnyArrival::Other(message)
            }
        })
    }

    /// Answer a peer's SUBSCRIBE with SUBSCRIBE_OK. Supported on **every draft
    /// this build carries**.
    ///
    /// `request` is the handle from [`AnyArrival::Subscribe`]. What the unified
    /// shape cannot express is defaulted: no expiry, ascending group order, and
    /// no parameters beyond those, properties or track extensions — every draft's own
    /// `Connection::subscribe_ok` is reachable through the variant for a
    /// responder that wants any of them.
    ///
    /// `largest_location` is the largest object published on the track, and
    /// `None` when none has been. Drafts 07 through 14 write it as SUBSCRIBE_OK's
    /// Content Exists flag and the location after it; drafts 15 and later as the
    /// LARGEST_OBJECT parameter.
    ///
    /// # The Track Alias, and why it *is* an argument here
    ///
    /// The opposite of [`AnyConnection::subscribe`], and not by inconsistency.
    /// Sending a SUBSCRIBE, the alias is bookkeeping the caller has no opinion
    /// about — any free one names the track locally — so it is read off the
    /// endpoint. Answering one, the alias is what **this side's objects will
    /// carry on the wire**, and draft-14 Section 9.8 and draft-14 Section 9.13
    /// require one alias to name one track: two subscriptions to the same track
    /// must be answered with the *same* alias, and a fresh one per subscription
    /// would be wrong. The endpoint cannot know which track a caller considers
    /// this to be, so the choice is the caller's and cannot be inferred.
    ///
    /// **Drafts 07 through 11 ignore it.** Those drafts put the Track Alias on
    /// SUBSCRIBE and make it the subscriber's, so their SUBSCRIBE_OK has no
    /// such field and the value that counts already arrived — it is on the
    /// message in [`AnyArrival::Subscribe`]. The argument is accepted and
    /// dropped there rather than the signature splitting in two.
    ///
    /// # Credit
    ///
    /// A request is legal only below the ceiling its recipient granted, and a
    /// ceiling nobody granted is zero. Drafts 11-16 let this side grant one in
    /// CLIENT_SETUP; drafts 07-10 grant it only with the MAX_SUBSCRIBE_ID
    /// message. [`AnyConnection::grant_requests`] sends either message.
    #[allow(unused_variables)]
    pub async fn accept_subscribe(
        &self,
        request: &mut AnyInboundRequest,
        track_alias: moqtap_codec::varint::VarInt,
        largest_location: Option<moqtap_codec::types::Location>,
    ) -> Result<(), AnyConnectionError> {
        use moqtap_codec::varint::VarInt;

        // No expiry, which every draft carrying the field spells as zero.
        let never_expires = VarInt::from_u64(0).expect("0 fits in VarInt");

        match (self, request) {
            // Drafts 07 through 11: the subscriber chose the alias, so
            // SUBSCRIBE_OK has nowhere to put one.
            #[cfg(feature = "draft07")]
            (Self::Draft07(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    never_expires,
                    moqtap_codec::types::GroupOrder::Ascending,
                    largest_location,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft08")]
            (Self::Draft08(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    never_expires,
                    moqtap_codec::types::GroupOrder::Ascending,
                    largest_location,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft09")]
            (Self::Draft09(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    never_expires,
                    moqtap_codec::types::GroupOrder::Ascending,
                    largest_location,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft10")]
            (Self::Draft10(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    never_expires,
                    moqtap_codec::types::GroupOrder::Ascending,
                    largest_location,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft11")]
            (Self::Draft11(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    never_expires,
                    moqtap_codec::types::GroupOrder::Ascending,
                    largest_location,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            // Draft-12 moved the alias here, and it stays until draft-17 moves
            // the whole response onto the request's own stream.
            #[cfg(feature = "draft12")]
            (Self::Draft12(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    track_alias,
                    never_expires,
                    moqtap_codec::types::GroupOrder::Ascending,
                    largest_location,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            (Self::Draft13(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    track_alias,
                    never_expires,
                    moqtap_codec::types::GroupOrder::Ascending,
                    largest_location,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            (Self::Draft14(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    track_alias,
                    never_expires,
                    moqtap_codec::types::GroupOrder::Ascending,
                    largest_location,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            // Draft-15 turned expiry and group order into parameters, so the
            // two arguments above are left out rather than defaulted.
            #[cfg(feature = "draft15")]
            (Self::Draft15(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    track_alias,
                    largest_object_parameter(largest_location, |v, buf| v.encode(buf)),
                )
                .await
                .map_err(AnyConnectionError::from),
            // Draft-16 added a Track Extensions list after the parameters;
            // `subscribe_ok` takes it first.
            #[cfg(feature = "draft16")]
            (Self::Draft16(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .subscribe_ok(
                    *request_id,
                    track_alias,
                    Vec::new(),
                    largest_object_parameter(largest_location, |v, buf| v.encode(buf)),
                )
                .await
                .map_err(AnyConnectionError::from),
            // Drafts 17 through 20: the response goes back on the request's own
            // stream, which is why it carries no Request ID — the stream is the
            // correlation.
            #[cfg(feature = "draft17")]
            (Self::Draft17(c), AnyInboundRequest::Draft17(s)) => {
                use moqtap_codec::draft17::message::SubscribeOk;
                c.respond_subscribe_ok(
                    s,
                    SubscribeOk {
                        track_alias,
                        parameters: largest_object_parameter(largest_location, |v, buf| {
                            v.encode_moqt::<moqtap_codec::varint::Moqt17>(buf)
                        }),
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft18")]
            (Self::Draft18(c), AnyInboundRequest::Draft18(s)) => {
                use moqtap_codec::draft18::message::SubscribeOk;
                c.respond_subscribe_ok(
                    s,
                    SubscribeOk {
                        track_alias,
                        parameters: largest_object_parameter(largest_location, |v, buf| {
                            v.encode_moqt::<moqtap_codec::varint::Moqt18>(buf)
                        }),
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft19")]
            (Self::Draft19(c), AnyInboundRequest::Draft19(s)) => {
                use moqtap_codec::draft19::message::SubscribeOk;
                c.respond_subscribe_ok(
                    s,
                    SubscribeOk {
                        track_alias,
                        parameters: largest_object_parameter(largest_location, |v, buf| {
                            v.encode_moqt::<moqtap_codec::varint::Moqt18>(buf)
                        }),
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft20")]
            (Self::Draft20(c), AnyInboundRequest::Draft20(s)) => {
                use moqtap_codec::draft20::message::SubscribeOk;
                c.respond_subscribe_ok(
                    s,
                    SubscribeOk {
                        track_alias,
                        parameters: largest_object_parameter(largest_location, |v, buf| {
                            v.encode_moqt::<moqtap_codec::varint::Moqt18>(buf)
                        }),
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft21")]
            (Self::Draft21(c), AnyInboundRequest::Draft21(s)) => {
                use moqtap_codec::draft21::message::SubscribeOk;
                c.respond_subscribe_ok(
                    s,
                    SubscribeOk {
                        track_alias,
                        parameters: largest_object_parameter(largest_location, |v, buf| {
                            v.encode_moqt::<moqtap_codec::varint::Moqt18>(buf)
                        }),
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft22")]
            (Self::Draft22(c), AnyInboundRequest::Draft22(s)) => {
                use moqtap_codec::draft22::message::SubscribeOk;
                c.respond_subscribe_ok(
                    s,
                    SubscribeOk {
                        track_alias,
                        parameters: largest_object_parameter(largest_location, |v, buf| {
                            v.encode_moqt::<moqtap_codec::varint::Moqt18>(buf)
                        }),
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft23")]
            (Self::Draft23(c), AnyInboundRequest::Draft23(s)) => {
                use moqtap_codec::draft23::message::SubscribeOk;
                c.respond_subscribe_ok(
                    s,
                    SubscribeOk {
                        track_alias,
                        parameters: largest_object_parameter(largest_location, |v, buf| {
                            v.encode_moqt::<moqtap_codec::varint::Moqt18>(buf)
                        }),
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            }
            // A handle from another draft, refused rather than answered on
            // whatever stream happens to be at hand — the same rule
            // [`AnyConnection::recv_response`] follows, for the same reason.
            #[allow(unreachable_patterns)]
            (connection, request) => Err(AnyConnectionError::facade(format!(
                "accept_subscribe: a draft {:?} request cannot be answered on a draft {:?} \
                 connection",
                request.draft(),
                connection.draft(),
            ))),
        }
    }

    /// Open a subgroup stream and frame it, ready for objects.
    ///
    /// The first thing a relay can be asked that is not a question about
    /// control messages. Answering SUBSCRIBE is not delivering a track, and
    /// until something puts an object on the wire there is no way to tell the
    /// two apart from outside.
    ///
    /// # The header this writes, and the four shapes it takes
    ///
    /// An explicit Subgroup ID, no extension block where a draft can say so,
    /// and a publisher priority on the wire — the plainest conforming subgroup
    /// stream each draft can carry. The struct that says so is different four
    /// times over:
    ///
    /// * **Drafts 07 through 10** put the stream type outside the header
    ///   entirely, so the header is four fields and nothing selects a layout.
    /// * **Drafts 11 through 13** name a `StreamType` variant per layout, and
    ///   `SubgroupExplicit` is the one that carries an ID and no extensions.
    /// * **Draft-14** folds the type into the header as a flag word, and the
    ///   Subgroup ID becomes an `Option` that must agree with it — a type
    ///   saying a field follows, with no field, is refused.
    /// * **Drafts 15 through 23** replace the flags with a type byte:
    ///   `0x14` is the subgroup base `0x10`, plus `0x04` for an explicit
    ///   Subgroup ID, with the extension bit `0x01` clear, the end-of-group
    ///   bit `0x08` clear, and the no-priority bit `0x20` clear. Draft-15
    ///   reads those two ID bits as a pair of table columns and drafts 16
    ///   through 23 call them a SUBGROUP_ID_MODE field, which is a difference
    ///   in wording and not in bytes. Drafts 18 through 23 add the
    ///   FIRST_OBJECT bit `0x40`, set for [`SubgroupStart::First`], so the
    ///   byte is `0x54` there and `0x14` for [`SubgroupStart::Later`].
    ///
    /// # Why the extension block is not an argument
    ///
    /// It is not a property of any object, so there is nothing an object-level
    /// caller could be asked. The header settles it for the whole stream, and
    /// an object that disagreed with its header would misframe every object
    /// after it — the missing length is read out of the next field along. A
    /// caller that needs to put extensions on a stream needs to say so when the
    /// stream opens, which is a second entry point rather than an argument
    /// here.
    ///
    /// Three drafts do not offer the choice at all, and in opposite
    /// directions. Draft-07 has no extension block anywhere, so its streams
    /// carry none because there is none to carry. Drafts 08 through 10 have one
    /// on every object and **no header field that could say otherwise**: their
    /// subgroup header is four values with no type byte, so every object writes
    /// a length whether it has anything to put after it or not. On those three
    /// [`moqtap_codec::dispatch::AnySubgroupHeader::carries_extension_block`]
    /// answers without consulting the header, and a caller asking for a stream
    /// without one is asking for a stream the draft does not define.
    ///
    /// Nothing checks that `track_alias` names a track this session agreed to
    /// publish, because a probe measuring a relay may want to send objects for
    /// one it did not.
    ///
    /// `start` says whether this stream begins the subgroup. The facade keeps
    /// no per-track state, so the caller states it; drafts 07-17 have no field
    /// for it and ignore it.
    #[allow(unused_variables)]
    pub async fn open_subgroup(
        &self,
        track_alias: u64,
        group_id: u64,
        subgroup_id: u64,
        publisher_priority: u8,
        start: SubgroupStart,
    ) -> Result<AnySubgroupWriter, AnyConnectionError> {
        // Used only by the per-draft arms below, so a build with no draft
        // feature enabled — the `<zero drafts>` row of `just draft-matrix`,
        // which exists to prove the crate still compiles with nothing
        // selected — compiles this import and reaches no arm that reads it.
        #[allow(unused_imports)]
        use moqtap_codec::dispatch::AnySubgroupHeader;
        use moqtap_codec::varint::VarInt;
        let alias = VarInt::from_u64(track_alias)
            .map_err(|e| AnyConnectionError::facade(format!("track alias {track_alias}: {e}")))?;
        let group = VarInt::from_u64(group_id)
            .map_err(|e| AnyConnectionError::facade(format!("group id {group_id}: {e}")))?;
        let subgroup = VarInt::from_u64(subgroup_id)
            .map_err(|e| AnyConnectionError::facade(format!("subgroup id {subgroup_id}: {e}")))?;
        // Read by the drafts 18-23 arms only.
        let flagged_type: u8 = match start {
            SubgroupStart::First => 0x54,
            SubgroupStart::Later => 0x14,
        };

        #[allow(unused_macros)]
        macro_rules! open {
            ($c:ident, $variant:ident, $header:expr) => {{
                let header = AnySubgroupHeader::$variant($header);
                $c.open_subgroup_stream(&header)
                    .await
                    .map(AnySubgroupWriter::$variant)
                    .map_err(AnyConnectionError::from)
            }};
        }

        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => open!(
                c,
                Draft07,
                moqtap_codec::draft07::data_stream::SubgroupHeader {
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority,
                }
            ),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => open!(
                c,
                Draft08,
                moqtap_codec::draft08::data_stream::SubgroupHeader {
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority,
                }
            ),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => open!(
                c,
                Draft09,
                moqtap_codec::draft09::data_stream::SubgroupHeader {
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority,
                }
            ),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => open!(
                c,
                Draft10,
                moqtap_codec::draft10::data_stream::SubgroupHeader {
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority,
                }
            ),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => open!(
                c,
                Draft11,
                moqtap_codec::draft11::data_stream::SubgroupHeader {
                    stream_type: moqtap_codec::draft11::data_stream::StreamType::SubgroupExplicit,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority,
                }
            ),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => open!(
                c,
                Draft12,
                moqtap_codec::draft12::data_stream::SubgroupHeader {
                    stream_type: moqtap_codec::draft12::data_stream::StreamType::SubgroupExplicit,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority,
                }
            ),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => open!(
                c,
                Draft13,
                moqtap_codec::draft13::data_stream::SubgroupHeader {
                    stream_type: moqtap_codec::draft13::data_stream::StreamType::SubgroupExplicit,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority,
                }
            ),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => open!(
                c,
                Draft14,
                moqtap_codec::draft14::data_stream::SubgroupHeader {
                    // Subgroup ID field present, not taken from the first
                    // object, no extensions, not the end of the group.
                    stream_type: moqtap_codec::draft14::data_stream::SubgroupStreamType::from_flags(
                        true, false, false, false,
                    ),
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: Some(subgroup),
                    publisher_priority,
                }
            ),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => open!(
                c,
                Draft15,
                moqtap_codec::draft15::data_stream::SubgroupHeader {
                    header_type: 0x14,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => open!(
                c,
                Draft16,
                moqtap_codec::draft16::data_stream::SubgroupHeader {
                    header_type: 0x14,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => open!(
                c,
                Draft17,
                moqtap_codec::draft17::data_stream::SubgroupHeader {
                    header_type: 0x14,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => open!(
                c,
                Draft18,
                moqtap_codec::draft18::data_stream::SubgroupHeader {
                    header_type: flagged_type,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => open!(
                c,
                Draft19,
                moqtap_codec::draft19::data_stream::SubgroupHeader {
                    header_type: flagged_type,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => open!(
                c,
                Draft20,
                moqtap_codec::draft20::data_stream::SubgroupHeader {
                    header_type: flagged_type,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => open!(
                c,
                Draft21,
                moqtap_codec::draft21::data_stream::SubgroupHeader {
                    header_type: flagged_type,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => open!(
                c,
                Draft22,
                moqtap_codec::draft22::data_stream::SubgroupHeader {
                    header_type: flagged_type,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => open!(
                c,
                Draft23,
                moqtap_codec::draft23::data_stream::SubgroupHeader {
                    header_type: flagged_type,
                    track_alias: alias,
                    group_id: group,
                    subgroup_id: subgroup,
                    publisher_priority: Some(publisher_priority),
                }
            ),
            #[allow(unreachable_patterns)]
            _ => Err(AnyConnectionError::facade("no draft feature is enabled")),
        }
    }

    /// Accept the next subgroup stream the peer opens, and read its header.
    ///
    /// The header comes back beside the reader because it is the only place
    /// several things are said: which track the objects belong to (by Track
    /// Alias), which group, and — through
    /// [`carries_extension_block`](moqtap_codec::dispatch::AnySubgroupHeader::carries_extension_block)
    /// — whether the objects on this stream write an extension block at all. A
    /// reader that did not know the last of those could not frame a single
    /// object.
    ///
    /// This waits for the stream's header, so a stream whose header is late
    /// holds up every stream after it.
    /// [`accept_data_stream`](Self::accept_data_stream) and
    /// [`adopt_subgroup`](Self::adopt_subgroup) split the two steps.
    ///
    /// On drafts 07-19 this takes the *next* unidirectional stream, whatever it
    /// carries, and a fetch stream fails to parse as a subgroup header. From
    /// draft-20 a FETCH_HEADER stream is set aside for
    /// [`accept_fetch`](Self::accept_fetch). To take both kinds in arrival
    /// order, use [`AnyIncomingDataStream::read_header`].
    pub async fn accept_subgroup(
        &self,
    ) -> Result<(moqtap_codec::dispatch::AnySubgroupHeader, AnySubgroupReader), AnyConnectionError>
    {
        #[allow(unused_macros)]
        macro_rules! accept {
            ($c:ident, $variant:ident) => {{
                $c.accept_subgroup_stream()
                    .await
                    .map(|(header, stream)| (header, AnySubgroupReader::$variant(stream)))
                    .map_err(AnyConnectionError::from)
            }};
        }

        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => accept!(c, Draft07),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => accept!(c, Draft08),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => accept!(c, Draft09),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => accept!(c, Draft10),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => accept!(c, Draft11),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => accept!(c, Draft12),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => accept!(c, Draft13),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => accept!(c, Draft14),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => accept!(c, Draft15),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => accept!(c, Draft16),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => accept!(c, Draft17),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => accept!(c, Draft18),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => accept!(c, Draft19),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => accept!(c, Draft20),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => accept!(c, Draft21),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => accept!(c, Draft22),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => accept!(c, Draft23),
            #[allow(unreachable_patterns)]
            _ => Err(AnyConnectionError::facade("no draft feature is enabled")),
        }
    }

    /// Accept the next fetch stream the peer opens, and read its FETCH_HEADER.
    ///
    /// [`AnyConnection::accept_subgroup`]'s twin. Streams queued with
    /// [`set_aside_fetch`](Self::set_aside_fetch) come first, in arrival order.
    /// On drafts 07-19 it then takes the *next* unidirectional stream, whatever
    /// it carries, and a subgroup stream arriving here fails to parse as a
    /// FETCH_HEADER; from draft-20 a stream of another type is set aside for
    /// `accept_subgroup`. To take both kinds in arrival order, use
    /// [`AnyIncomingDataStream::read_header`].
    ///
    /// The header comes back because it names the request: everything on the
    /// stream after it answers the FETCH whose Request ID it carries, and a
    /// caller with more than one fetch in flight has no other way to tell the
    /// streams apart.
    ///
    /// # Why this takes a Group Order and `accept_subgroup` takes nothing
    ///
    /// Because on drafts 18-23 the reader cannot be started without it, and
    /// starting it wrong is silent. Drafts 18 through 23 encode an object's
    /// Group ID as a **delta**, and draft-18 Section 11.4.4.1 makes that delta
    /// count upward under Ascending and downward under Descending. A reader
    /// started in the wrong direction still parses every frame and reports Group
    /// IDs that walk the wrong way — the same trap
    /// `Connection::accept_fill_stream` documents on draft-20, where the
    /// endpoint happens to know the answer and this facade does not.
    ///
    /// Here nothing on this side holds it: the order is on the FETCH_OK, which
    /// is a control message a data stream never sees, and which the caller has
    /// already read. [`fetch_group_order`] takes it off that message so the
    /// lookup is written once rather than per caller.
    ///
    /// On the other drafts the argument is inert, and it is an argument
    /// rather than an `Option` because a caller that has a FETCH_OK in hand can
    /// always answer it, and one that cannot has not read the answer yet.
    #[allow(unused_variables)]
    pub async fn accept_fetch(
        &self,
        group_order: moqtap_codec::types::GroupOrder,
    ) -> Result<(moqtap_codec::dispatch::AnyFetchHeader, AnyFetchReader), AnyConnectionError> {
        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => fetch_reader!(c.accept_fetch_stream(), Draft07),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => fetch_reader!(c.accept_fetch_stream(), Draft08),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => fetch_reader!(c.accept_fetch_stream(), Draft09),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => fetch_reader!(c.accept_fetch_stream(), Draft10),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => fetch_reader!(c.accept_fetch_stream(), Draft11),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => fetch_reader!(c.accept_fetch_stream(), Draft12),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => fetch_reader!(c.accept_fetch_stream(), Draft13),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => fetch_reader!(c.accept_fetch_stream(), Draft14),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => fetch_reader!(c.accept_fetch_stream(), Draft15),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => fetch_reader!(c.accept_fetch_stream(), draft16 resolver),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => fetch_reader!(c.accept_fetch_stream(), Draft17),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => {
                fetch_reader!(c.accept_fetch_stream(), Draft18, draft18, group_order)
            }
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => {
                fetch_reader!(c.accept_fetch_stream(), Draft19, draft19, group_order)
            }
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => {
                fetch_reader!(c.accept_fetch_stream(), Draft20, draft20, group_order)
            }
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => {
                fetch_reader!(c.accept_fetch_stream(), Draft21, draft21, group_order)
            }
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => {
                fetch_reader!(c.accept_fetch_stream(), Draft22, draft22, group_order)
            }
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => {
                fetch_reader!(c.accept_fetch_stream(), Draft23, draft23, group_order)
            }
            #[allow(unreachable_patterns)]
            _ => Err(AnyConnectionError::facade("no draft feature is enabled")),
        }
    }

    /// Take in a stream [`accept_data_stream`](Self::accept_data_stream)
    /// returned as a fetch stream.
    ///
    /// What [`accept_fetch`](Self::accept_fetch) does once it has a stream,
    /// with the same events, errors and use of `group_order`. A stream another
    /// connection accepted, of this draft or another, is refused with
    /// [`ErrorCause::Facade`] and dropped.
    #[allow(unused_variables)]
    pub async fn adopt_fetch(
        &self,
        stream: AnyIncomingDataStream,
        group_order: moqtap_codec::types::GroupOrder,
    ) -> Result<(moqtap_codec::dispatch::AnyFetchHeader, AnyFetchReader), AnyConnectionError> {
        #[allow(dead_code)]
        type S = AnyIncomingDataStream;
        match (self, stream) {
            #[cfg(feature = "draft07")]
            (Self::Draft07(c), S::Draft07(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft07),
            #[cfg(feature = "draft08")]
            (Self::Draft08(c), S::Draft08(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft08),
            #[cfg(feature = "draft09")]
            (Self::Draft09(c), S::Draft09(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft09),
            #[cfg(feature = "draft10")]
            (Self::Draft10(c), S::Draft10(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft10),
            #[cfg(feature = "draft11")]
            (Self::Draft11(c), S::Draft11(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft11),
            #[cfg(feature = "draft12")]
            (Self::Draft12(c), S::Draft12(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft12),
            #[cfg(feature = "draft13")]
            (Self::Draft13(c), S::Draft13(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft13),
            #[cfg(feature = "draft14")]
            (Self::Draft14(c), S::Draft14(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft14),
            #[cfg(feature = "draft15")]
            (Self::Draft15(c), S::Draft15(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft15),
            #[cfg(feature = "draft16")]
            (Self::Draft16(c), S::Draft16(s)) => {
                fetch_reader!(c.adopt_fetch_stream(s), draft16 resolver)
            }
            #[cfg(feature = "draft17")]
            (Self::Draft17(c), S::Draft17(s)) => fetch_reader!(c.adopt_fetch_stream(s), Draft17),
            #[cfg(feature = "draft18")]
            (Self::Draft18(c), S::Draft18(s)) => {
                fetch_reader!(c.adopt_fetch_stream(s), Draft18, draft18, group_order)
            }
            #[cfg(feature = "draft19")]
            (Self::Draft19(c), S::Draft19(s)) => {
                fetch_reader!(c.adopt_fetch_stream(s), Draft19, draft19, group_order)
            }
            #[cfg(feature = "draft20")]
            (Self::Draft20(c), S::Draft20(s)) => {
                fetch_reader!(c.adopt_fetch_stream(s), Draft20, draft20, group_order)
            }
            #[cfg(feature = "draft21")]
            (Self::Draft21(c), S::Draft21(s)) => {
                fetch_reader!(c.adopt_fetch_stream(s), Draft21, draft21, group_order)
            }
            #[cfg(feature = "draft22")]
            (Self::Draft22(c), S::Draft22(s)) => {
                fetch_reader!(c.adopt_fetch_stream(s), Draft22, draft22, group_order)
            }
            #[cfg(feature = "draft23")]
            (Self::Draft23(c), S::Draft23(s)) => {
                fetch_reader!(c.adopt_fetch_stream(s), Draft23, draft23, group_order)
            }
            #[allow(unreachable_patterns)]
            _ => Err(AnyConnectionError::facade(
                "adopt_fetch: the stream is from another draft's connection",
            )),
        }
    }

    /// Send a SUBSCRIBE_UPDATE for an active subscription. Draft-14 only.
    ///
    /// # Why no later draft is wired, and why that is not this call's to fix
    ///
    /// Draft-15 renamed the message REQUEST_UPDATE and rebuilt it, and from
    /// draft-17 it travels **on the request's own bidirectional stream** rather
    /// than on a control stream — so an update needs the [`AnyRequest`] the
    /// original request returned, which this signature does not take and cannot
    /// be given without becoming a different call. Draft-20 goes further and
    /// has no `start_location` / `end_group` pair at all: Section 10.9 carries
    /// the new range as a `LOCATION_FILTER` parameter, on the same inclusive
    /// terms [`FetchRange`] describes. Reach a draft's own
    /// `Connection::send_on_request_stream` through the variant.
    #[allow(unused_variables)]
    pub async fn subscribe_update(
        &self,
        subscription_request_id: moqtap_codec::varint::VarInt,
        start_location: moqtap_codec::types::Location,
        end_group: moqtap_codec::varint::VarInt,
        subscriber_priority: u8,
        forward: moqtap_codec::types::Forward,
    ) -> Result<(), AnyConnectionError> {
        match self {
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c
                .subscribe_update(
                    subscription_request_id,
                    start_location,
                    end_group,
                    subscriber_priority,
                    forward,
                    Vec::new(),
                )
                .await
                .map(|_| ())
                .map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "subscribe_update: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }
}

/// What arrived from the peer, for a caller that serves FETCH as well as
/// SUBSCRIBE.
///
/// [`AnyConnection::recv_inbound_serving_fetch`] returns one of these per
/// message. `Subscribe` and `Other` mean what they mean on [`AnyArrival`]; the
/// difference is that a FETCH is handed over instead of being refused.
#[allow(clippy::large_enum_variant)]
pub enum AnyServedArrival {
    /// The peer subscribed to a track this session publishes. See
    /// [`AnyArrival::Subscribe`].
    Subscribe {
        /// The SUBSCRIBE, decoded by the negotiated draft.
        message: moqtap_codec::dispatch::AnyControlMessage,
        /// The handle to answer it through.
        request: AnyInboundRequest,
    },
    /// The peer asked for Objects of a track this session publishes.
    ///
    /// Answer it once, with [`AnyConnection::answer_fetch`] or
    /// [`AnyConnection::refuse_fetch`]. draft-23 Section 3.2: "The publisher
    /// MUST send exactly one FETCH_OK or FETCH_ERROR in response to a FETCH."
    /// draft-23 Section 1.5 uses those names as shorthand for a REQUEST_OK and
    /// a REQUEST_ERROR sent in response to a FETCH.
    Fetch {
        /// The FETCH, decoded by the negotiated draft.
        message: moqtap_codec::dispatch::AnyControlMessage,
        /// The handle to answer and serve it through.
        request: AnyInboundFetch,
    },
    /// Anything else the peer sent. See [`AnyArrival::Other`].
    Other(moqtap_codec::dispatch::AnyControlMessage),
}

/// A FETCH the peer sent, read into the terms every draft from 11 on shares.
///
/// Dropping it on drafts 17-23 before [`AnyInboundFetch::finish`] resets the
/// request stream, which the peer reads as a cancellation
/// (draft-23 Section 6.4.2.3). After `finish` it does nothing. On drafts
/// 11-16 the request is a control-stream message and dropping it sends
/// nothing.
#[must_use = "a FETCH is answered exactly once, with answer_fetch or refuse_fetch"]
pub struct AnyInboundFetch {
    request: AnyInboundRequest,
    kind: InboundFetchKind,
    group_order: moqtap_codec::types::GroupOrder,
    range_filters: bool,
}

impl AnyInboundFetch {
    /// The Request ID the peer allocated for this FETCH.
    pub fn request_id(&self) -> moqtap_codec::varint::VarInt {
        self.request.request_id()
    }

    /// The draft that carried it.
    pub fn draft(&self) -> DraftVersion {
        self.request.draft()
    }

    /// The request stream it arrived on, or `None` on drafts 11-16.
    pub fn stream_id(&self) -> Option<u64> {
        self.request.stream_id()
    }

    /// What the FETCH asks for.
    pub fn kind(&self) -> &InboundFetchKind {
        &self.kind
    }

    /// The order the Groups are to be served in: Ascending or Descending.
    ///
    /// Drafts 11-14 carry it as a field, where `0x0` leaves the choice to the
    /// publisher and this facade chooses Ascending. Drafts 15-23 carry it as
    /// GROUP_ORDER (Parameter Type 0x22), and an absent one is Ascending:
    /// draft-23 Section 9.19.8, "If omitted from FETCH, the receiver uses
    /// Ascending (0x1)."
    pub fn group_order(&self) -> moqtap_codec::types::GroupOrder {
        self.group_order
    }

    /// Whether the FETCH carries a Range Filter (Parameter Types 0x25-0x29).
    ///
    /// Drafts 19-23 define them on FETCH. draft-23 Section 3.3.2: "Range
    /// Filters are only allowed if the setup option MAX_FILTER_RANGES is
    /// non-zero", and "If this limit is exceeded, an endpoint MUST reject this
    /// with REQUEST_ERROR with error code INVALID_FILTER." A caller that
    /// advertised no such option refuses with [`FetchRefusal::InvalidFilter`].
    /// Always `false` on drafts 11-18.
    pub fn has_range_filters(&self) -> bool {
        self.range_filters
    }

    /// The request handle, for [`AnyConnection::refuse`].
    pub fn into_request(self) -> AnyInboundRequest {
        self.request
    }

    /// FIN the request stream once the FETCH has been answered, on drafts
    /// 17-23. Nothing happens on drafts 11-16, and nothing happens after a
    /// refusal, which has already finished the stream.
    pub async fn finish(&mut self) -> Result<(), AnyConnectionError> {
        match &mut self.request {
            AnyInboundRequest::ControlPlane { .. } => Ok(()),
            #[cfg(feature = "draft17")]
            AnyInboundRequest::Draft17(s) => s.finish().await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft18")]
            AnyInboundRequest::Draft18(s) => s.finish().await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft19")]
            AnyInboundRequest::Draft19(s) => s.finish().await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft20")]
            AnyInboundRequest::Draft20(s) => s.finish().await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft21")]
            AnyInboundRequest::Draft21(s) => s.finish().await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft22")]
            AnyInboundRequest::Draft22(s) => s.finish().await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft23")]
            AnyInboundRequest::Draft23(s) => s.finish().await.map_err(AnyConnectionError::from),
        }
    }
}

/// What an inbound FETCH asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundFetchKind {
    /// A Standalone Fetch: a range of a track it names.
    Standalone {
        /// The track's namespace.
        namespace: moqtap_codec::types::TrackNamespace,
        /// The track's name.
        name: Vec<u8>,
        /// The range it asks for.
        range: InboundFetchRange,
    },
    /// A Joining Fetch, drafts 11-19: the track and the end come from the
    /// peer's subscription it joins, which the caller holds.
    Joining {
        /// The Request ID of the subscription it joins.
        subscription: u64,
        /// Where it starts, in the form its Fetch Type gives.
        start: JoiningStart,
    },
}

/// A Location in a FETCH and in its answer: a Group ID and an Object ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchLocation {
    /// The Group ID.
    pub group: u64,
    /// The Object ID.
    pub object: u64,
}

/// The range a Standalone Fetch asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundFetchRange {
    /// Where the range starts.
    pub start: InboundFetchStart,
    /// Where it ends, or `None` for a range that runs to the Largest Object:
    /// draft-23 Section 3.2 defaults the End Location to "Largest Object".
    /// Drafts 11-19 always carry an end.
    pub end: Option<InboundFetchEnd>,
}

/// Where a Standalone Fetch starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundFetchStart {
    /// An absolute Location.
    Absolute(FetchLocation),
    /// A number of Groups before the Next Group, resolved against the Largest
    /// Object. draft-22 Section 9.20.9 Location Filter Type 0x01, and on drafts
    /// 20 and 21 a LOCATION_FILTER holding only StartGroup.
    Relative(u64),
    /// The Next Object after the Largest Object. draft-22 Section 9.20.9
    /// Location Filter Type 0x05, and on drafts 20 and 21 a LOCATION_FILTER of
    /// StartGroup 0 and StartObject 0.
    NextObject,
}

/// Where a Standalone Fetch ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundFetchEnd {
    /// The end Group, absolute.
    pub group: u64,
    /// Where the range stops inside it.
    pub end: FetchEnd,
}

/// What [`AnyConnection::answer_fetch`] needs to know about the track.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchAnswer {
    /// The Largest Object this publisher has published. For a Joining Fetch,
    /// the subscription's Largest Location on drafts 11-16, and its Joining
    /// Location on drafts 17-19 (draft-19 Section 5.1). The response ends
    /// just before it on drafts 11-13 and at it on drafts 14-19.
    pub largest_object: FetchLocation,
    /// Whether the track has ended at `largest_object`. The FETCH_OK's End Of
    /// Track is 1 only when this is set and the response reaches it. Not sent
    /// on draft-23, whose answer has no such field.
    pub end_of_track: bool,
    /// The last Object ID of the range's end Group, when the range asks for
    /// the whole of a Group before `largest_object`'s.
    ///
    /// Draft-11 and drafts 20-22 state the End Location inclusively, so that
    /// answer names the last Object of the Group. Unused on the other drafts,
    /// and [`AnyConnection::answer_fetch`] returns an error without it where
    /// it is needed.
    pub end_group_last_object: Option<u64>,
}

/// How [`AnyConnection::answer_fetch`] answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchAnswered {
    /// FETCH_OK (REQUEST_OK on draft-23) went out, and these are the Objects
    /// the response covers.
    Served(ServedFetchRange),
    /// The range cannot be served, and the FETCH was refused with the draft's
    /// INVALID_RANGE.
    RefusedInvalidRange,
}

/// The Objects a served FETCH covers, inclusive at both ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServedFetchRange {
    /// The first Location, with a relative start resolved.
    pub start: FetchLocation,
    /// The last Group.
    pub end_group: u64,
    /// Where the response stops inside `end_group`.
    pub end: FetchEnd,
}

/// Why [`AnyConnection::refuse_fetch`] refuses, mapped to each draft's code by
/// [`FetchRefusal::code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchRefusal {
    /// INVALID_RANGE.
    InvalidRange,
    /// Track Does Not Exist on drafts 08-14, DOES_NOT_EXIST on drafts 15-23.
    DoesNotExist,
    /// NOT_SUPPORTED.
    NotSupported,
    /// The Joining Fetch names no subscription it can join. Drafts 11-19.
    InvalidJoining,
    /// INVALID_FILTER. Drafts 19-23.
    InvalidFilter,
    /// This error code, sent unchanged on every draft.
    Code(u64),
}

impl FetchRefusal {
    /// The error code `draft` assigns this refusal, or `None` where the draft
    /// assigns none.
    ///
    /// Drafts 08-14 put it in FETCH_ERROR's table (draft-11 Section 8.15,
    /// draft-14 Section 9.18): Not Supported 0x3, Track Does Not Exist 0x4,
    /// Invalid Range 0x5, and 0x7 for an invalid Joining Fetch on drafts 11-14
    /// (Invalid Joining Subscribe ID on draft-11, Invalid Joining Request ID
    /// on drafts 12-14). Drafts 15-23 put it in REQUEST_ERROR's
    /// (draft-15 Section 9.8, draft-19 Section 15.11.2,
    /// draft-23 Section 16.12.2): NOT_SUPPORTED 0x3, DOES_NOT_EXIST 0x10,
    /// INVALID_RANGE 0x11, INVALID_JOINING_REQUEST_ID 0x32 through draft-19,
    /// and INVALID_FILTER 0x36 from draft-19.
    pub fn code(self, draft: DraftVersion) -> Option<u64> {
        match (self, draft.number()) {
            (Self::Code(code), _) => Some(code),
            (Self::NotSupported, 8..=23) => Some(0x3),
            (Self::DoesNotExist, 8..=14) => Some(0x4),
            (Self::InvalidRange, 8..=14) => Some(0x5),
            (Self::InvalidJoining, 11..=14) => Some(0x7),
            (Self::DoesNotExist, 15..=23) => Some(0x10),
            (Self::InvalidRange, 15..=23) => Some(0x11),
            (Self::InvalidJoining, 15..=19) => Some(0x32),
            (Self::InvalidFilter, 19..=23) => Some(0x36),
            _ => None,
        }
    }
}

/// Why [`AnyConnection::refuse`] refuses a peer's request, mapped to each
/// draft's code by [`Refusal::code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// This session does not serve the request's kind.
    NotSupported,
    /// The kind is served, and the track or namespace is not here.
    DoesNotExist,
    /// This error code, sent unchanged on every draft.
    Code(u64),
}

impl Refusal {
    /// The error code `draft` assigns this refusal, or `None` where the draft
    /// assigns none. `offer` is true for a PUBLISH or PUBLISH_NAMESPACE the
    /// peer sent.
    ///
    /// Draft-07 has Track Does Not Exist (0x3) for SUBSCRIBE_ERROR, no Not
    /// Supported, and nothing for an offer. Drafts 08-14 use 0x3 for Not Supported and 0x4 for the
    /// kind's own "not here" code in every error message (Track Does Not
    /// Exist, Uninterested, Namespace Prefix Unknown). Drafts 15-23 use
    /// REQUEST_ERROR: NOT_SUPPORTED 0x3, DOES_NOT_EXIST 0x10 for a request and
    /// UNINTERESTED 0x20 for an offer.
    pub fn code(self, draft: DraftVersion, offer: bool) -> Option<u64> {
        match (self, draft.number()) {
            (Self::Code(code), _) => Some(code),
            (Self::NotSupported, 8..=23) => Some(0x3),
            (Self::DoesNotExist, 7) if !offer => Some(0x3),
            (Self::DoesNotExist, 8..=14) => Some(0x4),
            (Self::DoesNotExist, 15..=23) if offer => Some(0x20),
            (Self::DoesNotExist, 15..=23) => Some(0x10),
            _ => None,
        }
    }
}

/// The write of a refusal [`AnyConnection::refuse`] has recorded.
///
/// Owns what it writes with, so it can be awaited in place or on another
/// task. On drafts 07-16 the refusal is already queued on the control stream
/// and this completes at once; the next call that flushes writes it. On
/// drafts 17-23 it writes REQUEST_ERROR on the request's stream and finishes
/// it, and dropping it first resets the stream.
#[must_use = "on drafts 17-23 the refusal is written only when this is awaited"]
pub struct RefusalWrite {
    write: Option<BoxedWrite>,
}

/// The write a [`RefusalWrite`] drives on drafts 17-23.
type BoxedWrite =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AnyConnectionError>> + Send>>;

impl RefusalWrite {
    #[allow(dead_code)]
    fn queued() -> Self {
        Self { write: None }
    }

    #[allow(dead_code)]
    fn on_stream(
        write: impl std::future::Future<Output = Result<(), AnyConnectionError>> + Send + 'static,
    ) -> Self {
        Self { write: Some(Box::pin(write)) }
    }
}

impl std::fmt::Debug for RefusalWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefusalWrite").field("on_stream", &self.write.is_some()).finish()
    }
}

impl std::future::Future for RefusalWrite {
    type Output = Result<(), AnyConnectionError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match self.write.as_mut() {
            None => std::task::Poll::Ready(Ok(())),
            Some(write) => write.as_mut().poll(cx),
        }
    }
}

/// A fetch stream this endpoint opened to serve a peer's FETCH.
///
/// Returned by [`AnyConnection::open_fetch_response`], with the FETCH_HEADER
/// already written. Objects go out in the order the caller writes them, which
/// draft-23 Section 3.2.1 makes the FETCH's group order and then Object ID
/// order within a Group.
///
/// End it with [`Self::finish`]. Dropping it unfinished resets the stream with
/// CANCELLED (0x1).
pub struct AnyFetchWriter {
    inner: FetchWriterInner,
}

/// One draft's fetch stream. Drafts 18-23 encode each Object against the one
/// before it in the stream's group order, so they carry the codec's writer
/// beside the stream.
#[allow(clippy::large_enum_variant)]
enum FetchWriterInner {
    #[cfg(feature = "draft11")]
    Draft11(crate::draft11::connection::FramedSendStream),
    #[cfg(feature = "draft12")]
    Draft12(crate::draft12::connection::FramedSendStream),
    #[cfg(feature = "draft13")]
    Draft13(crate::draft13::connection::FramedSendStream),
    #[cfg(feature = "draft14")]
    Draft14(crate::draft14::connection::FramedSendStream),
    #[cfg(feature = "draft15")]
    Draft15(crate::draft15::connection::FramedSendStream),
    #[cfg(feature = "draft16")]
    Draft16(crate::draft16::connection::FramedSendStream),
    #[cfg(feature = "draft17")]
    Draft17(crate::draft17::connection::FramedSendStream),
    #[cfg(feature = "draft18")]
    Draft18(
        crate::draft18::connection::FramedSendStream,
        moqtap_codec::draft18::data_stream::FetchObjectWriter,
    ),
    #[cfg(feature = "draft19")]
    Draft19(
        crate::draft19::connection::FramedSendStream,
        moqtap_codec::draft19::data_stream::FetchObjectWriter,
    ),
    #[cfg(feature = "draft20")]
    Draft20(
        crate::draft20::connection::FramedSendStream,
        moqtap_codec::draft20::data_stream::FetchObjectWriter,
    ),
    #[cfg(feature = "draft21")]
    Draft21(
        crate::draft21::connection::FramedSendStream,
        moqtap_codec::draft21::data_stream::FetchObjectWriter,
    ),
    #[cfg(feature = "draft22")]
    Draft22(
        crate::draft22::connection::FramedSendStream,
        moqtap_codec::draft22::data_stream::FetchObjectWriter,
    ),
    #[cfg(feature = "draft23")]
    Draft23(
        crate::draft23::connection::FramedSendStream,
        moqtap_codec::draft23::data_stream::FetchObjectWriter,
    ),
}

/// Expands `$body` once per [`FetchWriterInner`] variant, with `$s` bound to the
/// stream.
macro_rules! fetch_writer_stream {
    ($inner:expr, |$s:ident, $draft:ident| $body:expr) => {
        match $inner {
            #[cfg(feature = "draft11")]
            FetchWriterInner::Draft11($s) => {
                let $draft = DraftVersion::Draft11;
                $body
            }
            #[cfg(feature = "draft12")]
            FetchWriterInner::Draft12($s) => {
                let $draft = DraftVersion::Draft12;
                $body
            }
            #[cfg(feature = "draft13")]
            FetchWriterInner::Draft13($s) => {
                let $draft = DraftVersion::Draft13;
                $body
            }
            #[cfg(feature = "draft14")]
            FetchWriterInner::Draft14($s) => {
                let $draft = DraftVersion::Draft14;
                $body
            }
            #[cfg(feature = "draft15")]
            FetchWriterInner::Draft15($s) => {
                let $draft = DraftVersion::Draft15;
                $body
            }
            #[cfg(feature = "draft16")]
            FetchWriterInner::Draft16($s) => {
                let $draft = DraftVersion::Draft16;
                $body
            }
            #[cfg(feature = "draft17")]
            FetchWriterInner::Draft17($s) => {
                let $draft = DraftVersion::Draft17;
                $body
            }
            #[cfg(feature = "draft18")]
            FetchWriterInner::Draft18($s, _) => {
                let $draft = DraftVersion::Draft18;
                $body
            }
            #[cfg(feature = "draft19")]
            FetchWriterInner::Draft19($s, _) => {
                let $draft = DraftVersion::Draft19;
                $body
            }
            #[cfg(feature = "draft20")]
            FetchWriterInner::Draft20($s, _) => {
                let $draft = DraftVersion::Draft20;
                $body
            }
            #[cfg(feature = "draft21")]
            FetchWriterInner::Draft21($s, _) => {
                let $draft = DraftVersion::Draft21;
                $body
            }
            #[cfg(feature = "draft22")]
            FetchWriterInner::Draft22($s, _) => {
                let $draft = DraftVersion::Draft22;
                $body
            }
            #[cfg(feature = "draft23")]
            FetchWriterInner::Draft23($s, _) => {
                let $draft = DraftVersion::Draft23;
                $body
            }
            #[allow(unreachable_patterns)]
            _ => unreachable!("no draft from 11 on is enabled"),
        }
    };
}

impl AnyFetchWriter {
    /// The draft framing this stream.
    pub fn draft(&self) -> DraftVersion {
        fetch_writer_stream!(&self.inner, |_s, draft| draft)
    }

    /// The QUIC stream ID this fetch is being served on.
    pub fn stream_id(&self) -> u64 {
        fetch_writer_stream!(&self.inner, |s, _draft| s.stream_id())
    }

    /// Append one Object.
    ///
    /// Every field is stated on drafts 11-17. Drafts 18-23 state the Group and
    /// Object IDs only where the Object before it does not give them, through
    /// the codec's `FetchObjectWriter`, which refuses an Object that moves
    /// against the FETCH's group order or does not advance within its Group.
    /// An empty payload is an Object with status Normal on drafts 11-15, and
    /// an Object of length 0 from draft-16, whose fetch objects have no status.
    #[allow(unused_variables)]
    pub async fn write_object(
        &mut self,
        group_id: u64,
        subgroup_id: u64,
        object_id: u64,
        publisher_priority: u8,
        payload: &[u8],
    ) -> Result<(), AnyConnectionError> {
        use moqtap_codec::varint::VarInt;
        let field = |n: u64| {
            VarInt::from_u64(n).map_err(|e| AnyConnectionError::facade(format!("{n}: {e}")))
        };
        let length = VarInt::from_usize(payload.len());
        let empty = payload.is_empty();

        // Drafts 11-13: every field stated, an extension length of zero, and
        // an Object Status that goes on the wire only when the payload is
        // empty (draft-11 Section 9.4.4).
        #[allow(unused_macros)]
        macro_rules! measured {
            ($s:ident, $m:ident) => {{
                let object = crate::$m::event::FetchObject {
                    header: moqtap_codec::$m::data_stream::FetchObjectHeader {
                        group_id: field(group_id)?,
                        subgroup_id: field(subgroup_id)?,
                        object_id: field(object_id)?,
                        publisher_priority,
                        extension_headers_length: VarInt::from_usize(0),
                        extensions: Vec::new(),
                        payload_length: length,
                        object_status: moqtap_codec::$m::types::ObjectStatus::Normal,
                    },
                    payload: payload.to_vec(),
                };
                $s.write_fetch_object(&object).await.map_err(AnyConnectionError::from)
            }};
        }
        // Drafts 16 and 17: Serialization Flags 0x1F state the Subgroup ID
        // (0x03), Object ID (0x04), Group ID (0x08) and Publisher Priority
        // (0x10), with no extensions or properties (0x20 clear).
        #[allow(unused_macros)]
        macro_rules! flagged {
            ($s:ident, $m:ident, $block:ident: $none:expr) => {{
                let header = moqtap_codec::$m::data_stream::FetchObjectHeader {
                    serialization_flags: VarInt::from_u64(0x1F).expect("0x1F fits a varint"),
                    group_id: Some(field(group_id)?),
                    subgroup_id: Some(field(subgroup_id)?),
                    object_id: Some(field(object_id)?),
                    publisher_priority: Some(publisher_priority),
                    $block: $none,
                    payload_length: length,
                };
                $s.write_fetch_object(&header, payload).await.map_err(AnyConnectionError::from)
            }};
        }
        // Drafts 18-23: the frame is the Object's resolved Location. Flags
        // 0x13 state the Subgroup ID and Publisher Priority, and the codec's
        // writer adds a Group ID Delta (0x08) and Object ID Delta (0x04) only
        // where the Object before it does not already give them.
        #[allow(unused_macros)]
        macro_rules! delta {
            ($s:ident, $w:ident, $m:ident, $flags:expr, $props:expr) => {{
                use moqtap_codec::$m::data_stream::{FetchObject, FetchObjectHeader};
                let frame = FetchObject {
                    header: FetchObjectHeader {
                        serialization_flags: $flags,
                        group_id_delta: None,
                        subgroup_id: Some(VarInt::from_u64_moqt(subgroup_id)),
                        object_id_delta: None,
                        publisher_priority: Some(publisher_priority),
                        properties: $props,
                        payload_length: length,
                    },
                    group_id,
                    subgroup_id: Some(subgroup_id),
                    object_id,
                    publisher_priority: Some(publisher_priority),
                };
                let header = $w
                    .header_for(&frame)
                    .map_err(|e| AnyConnectionError::facade(format!("fetch object: {e}")))?;
                $s.write_fetch_object(&header, payload).await.map_err(AnyConnectionError::from)?;
                $w.advance(&frame);
                Ok(())
            }};
        }

        match &mut self.inner {
            #[cfg(feature = "draft11")]
            FetchWriterInner::Draft11(s) => measured!(s, draft11),
            #[cfg(feature = "draft12")]
            FetchWriterInner::Draft12(s) => measured!(s, draft12),
            #[cfg(feature = "draft13")]
            FetchWriterInner::Draft13(s) => measured!(s, draft13),
            #[cfg(feature = "draft14")]
            FetchWriterInner::Draft14(s) => {
                let object = moqtap_codec::draft14::data_stream::FetchObject {
                    group_id: field(group_id)?,
                    subgroup_id: field(subgroup_id)?,
                    object_id: field(object_id)?,
                    publisher_priority,
                    extension_headers: Vec::new(),
                    status: empty.then_some(moqtap_codec::draft14::types::ObjectStatus::Normal),
                    payload: payload.to_vec(),
                };
                s.write_fetch_object(&object).await.map_err(AnyConnectionError::from)
            }
            // Draft-15's flags are a byte with the same layout as draft-16's.
            #[cfg(feature = "draft15")]
            FetchWriterInner::Draft15(s) => {
                let header = moqtap_codec::draft15::data_stream::FetchObjectHeader {
                    serialization_flags: 0x1F,
                    group_id: field(group_id)?,
                    subgroup_id: field(subgroup_id)?,
                    object_id: field(object_id)?,
                    publisher_priority,
                    extension_headers: Vec::new(),
                    payload_length: length,
                    object_status: empty
                        .then_some(moqtap_codec::draft15::types::ObjectStatus::Normal),
                };
                s.write_fetch_object(&header, payload).await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft16")]
            FetchWriterInner::Draft16(s) => flagged!(s, draft16, extensions: None),
            #[cfg(feature = "draft17")]
            FetchWriterInner::Draft17(s) => flagged!(s, draft17, properties: Vec::new()),
            #[cfg(feature = "draft18")]
            FetchWriterInner::Draft18(s, w) => delta!(s, w, draft18, 0x13, Vec::new()),
            #[cfg(feature = "draft19")]
            FetchWriterInner::Draft19(s, w) => {
                delta!(s, w, draft19, VarInt::from_u64_moqt(0x13), None)
            }
            #[cfg(feature = "draft20")]
            FetchWriterInner::Draft20(s, w) => {
                delta!(s, w, draft20, VarInt::from_u64_moqt(0x13), None)
            }
            #[cfg(feature = "draft21")]
            FetchWriterInner::Draft21(s, w) => {
                delta!(s, w, draft21, VarInt::from_u64_moqt(0x13), None)
            }
            #[cfg(feature = "draft22")]
            FetchWriterInner::Draft22(s, w) => {
                delta!(s, w, draft22, VarInt::from_u64_moqt(0x13), None)
            }
            #[cfg(feature = "draft23")]
            FetchWriterInner::Draft23(s, w) => {
                delta!(s, w, draft23, VarInt::from_u64_moqt(0x13), None)
            }
            #[allow(unreachable_patterns)]
            _ => Err(AnyConnectionError::facade("no draft from 11 on is enabled")),
        }
    }

    /// FIN the stream, which ends the response. A writer dropped without it is
    /// reset with CANCELLED (0x1).
    pub async fn finish(&mut self) -> Result<(), AnyConnectionError> {
        fetch_writer_stream!(&mut self.inner, |s, _draft| s
            .finish()
            .await
            .map_err(AnyConnectionError::from))
    }

    /// Reset the stream with `code` as the `RESET_STREAM` application error
    /// code, ending the response short.
    #[allow(unused_variables)]
    pub fn reset(&mut self, code: u64) -> Result<(), AnyConnectionError> {
        fetch_writer_stream!(&mut self.inner, |s, _draft| s
            .reset(code)
            .map_err(AnyConnectionError::from))
    }
}

/// The range a Standalone Fetch on drafts 11-19 carries inline.
///
/// draft-11 Section 8.13: "End Object: The end Object ID, plus 1. A value of 0
/// means the entire group is requested." draft-14 Section 9.16.1, the same
/// through draft-19 Section 10.12.1: "End Location: The end Location, plus 1. A
/// Location.Object value of 0 means the entire group is requested."
#[cfg(any(
    feature = "draft11",
    feature = "draft12",
    feature = "draft13",
    feature = "draft14",
    feature = "draft15",
    feature = "draft16",
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
))]
fn inline_fetch_range(
    start_group: u64,
    start_object: u64,
    end_group: u64,
    end_object: u64,
) -> InboundFetchRange {
    InboundFetchRange {
        start: InboundFetchStart::Absolute(FetchLocation {
            group: start_group,
            object: start_object,
        }),
        end: Some(InboundFetchEnd {
            group: end_group,
            end: match end_object {
                0 => FetchEnd::EntireGroup,
                plus_one => FetchEnd::Object(plus_one - 1),
            },
        }),
    }
}

/// GROUP_ORDER (Parameter Type 0x22) on a FETCH, drafts 15-23. Absent is
/// Ascending, as draft-15 Section 9.2.1.6 and draft-23 Section 9.19.8 have it;
/// the codec refuses a value other than 0x1 or 0x2 before it gets here.
#[cfg(any(
    feature = "draft15",
    feature = "draft16",
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
    feature = "draft20",
    feature = "draft21",
    feature = "draft22",
    feature = "draft23",
))]
fn parameter_group_order(parameters: &[KeyValuePair]) -> moqtap_codec::types::GroupOrder {
    use moqtap_codec::kvp::KvpValue;
    use moqtap_codec::types::GroupOrder;
    match parameters.iter().find(|p| p.key.into_inner() == 0x22).map(|p| &p.value) {
        Some(KvpValue::Varint(v)) if v.into_inner() == 0x2 => GroupOrder::Descending,
        _ => GroupOrder::Ascending,
    }
}

/// SUBSCRIBE_OK's largest location as drafts 15-23 carry it: a LARGEST_OBJECT
/// parameter, Type 0x09, or none when nothing has been published.
/// draft-15 Section 9.2.1.9: "It is a length-prefixed Location structure";
/// draft-17 Section 9.3.9: "The LARGEST_OBJECT parameter (Parameter Type 0x9)
/// is a Location." The two varints are written in the draft's own encoding,
/// which `encode` supplies.
#[cfg(any(
    feature = "draft15",
    feature = "draft16",
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
    feature = "draft20",
    feature = "draft21",
    feature = "draft22",
    feature = "draft23",
))]
fn largest_object_parameter(
    at: Option<moqtap_codec::types::Location>,
    encode: fn(moqtap_codec::varint::VarInt, &mut Vec<u8>),
) -> Vec<KeyValuePair> {
    use moqtap_codec::kvp::KvpValue;
    at.map(|at| {
        let mut value = Vec::new();
        encode(at.group, &mut value);
        encode(at.object, &mut value);
        KeyValuePair {
            key: moqtap_codec::varint::VarInt::from_u64_moqt(0x09),
            value: KvpValue::Bytes(value),
        }
    })
    .into_iter()
    .collect()
}

/// Whether a FETCH carries a Range Filter, Parameter Types 0x25-0x29
/// (draft-19 Section 5.1.3, draft-23 Section 3.3.2).
#[cfg(any(
    feature = "draft19",
    feature = "draft20",
    feature = "draft21",
    feature = "draft22",
    feature = "draft23",
))]
fn carries_range_filters(parameters: &[KeyValuePair]) -> bool {
    parameters.iter().any(|p| (0x25..=0x29).contains(&p.key.into_inner()))
}

/// The LOCATION_FILTER (Parameter Type 0x21) value on a FETCH, drafts 20-23.
#[cfg(any(feature = "draft20", feature = "draft21", feature = "draft22", feature = "draft23"))]
fn location_filter_value(parameters: &[KeyValuePair]) -> Result<Option<&[u8]>, AnyConnectionError> {
    use moqtap_codec::kvp::KvpValue;
    match parameters.iter().find(|p| p.key.into_inner() == 0x21).map(|p| &p.value) {
        None => Ok(None),
        Some(KvpValue::Bytes(value)) => Ok(Some(value)),
        Some(KvpValue::Varint(_)) => {
            Err(AnyConnectionError::facade("a LOCATION_FILTER holding a bare varint"))
        }
    }
}

/// The range of a draft-20 or draft-21 LOCATION_FILTER, read by its field count.
///
/// draft-20 Section 5.1.2: one field is a relative StartGroup; "If only
/// StartGroup and StartObject are present and both 0, the start Location is
/// the Next Object"; of EndGroupDelta and EndObject, "When they are omitted
/// from a Fetch, the EndGroup and EndObject are Largest Object"; "When
/// EndObject is omitted, the filter includes all objects in the End Group".
/// No filter is {0, 0} to Largest Object. draft-21 Section 9.20.10 says the same.
#[cfg(any(feature = "draft20", feature = "draft21"))]
fn field_count_filter_range(fields: &[u64]) -> Result<InboundFetchRange, AnyConnectionError> {
    let absolute = |group, object| InboundFetchStart::Absolute(FetchLocation { group, object });
    let end_group = |start: u64, delta: u64| {
        start.checked_add(delta).ok_or_else(|| {
            AnyConnectionError::facade("StartGroup + EndGroupDelta exceeds 2^64 - 1")
        })
    };
    Ok(match *fields {
        [] => InboundFetchRange { start: absolute(0, 0), end: None },
        [groups] => InboundFetchRange { start: InboundFetchStart::Relative(groups), end: None },
        [0, 0] => InboundFetchRange { start: InboundFetchStart::NextObject, end: None },
        [group, object] => InboundFetchRange { start: absolute(group, object), end: None },
        [group, object, delta] => InboundFetchRange {
            start: absolute(group, object),
            end: Some(InboundFetchEnd {
                group: end_group(group, delta)?,
                end: FetchEnd::EntireGroup,
            }),
        },
        [group, object, delta, last] => InboundFetchRange {
            start: absolute(group, object),
            end: Some(InboundFetchEnd {
                group: end_group(group, delta)?,
                end: FetchEnd::Object(last),
            }),
        },
        _ => return Err(AnyConnectionError::facade("a LOCATION_FILTER of more than four fields")),
    })
}

/// The range of a draft-22 or draft-23 LOCATION_FILTER, read by its Location
/// Filter Type.
///
/// draft-22 Section 9.20.9 and draft-23 Section 9.19.9, Table 6: 0x00 is no
/// filter, 0x01 a relative StartGroup, 0x02 an absolute start, 0x03 an absolute
/// start to the "last Object of Group StartGroup + EndGroupDelta", 0x04 an
/// absolute range to "{StartGroup + EndGroupDelta, EndObject}", 0x05 the Next
/// Object. An open end on a FETCH is Largest Object (draft-23 Section 3.2).
#[cfg(any(feature = "draft22", feature = "draft23"))]
fn typed_filter_range(
    filter_type: u64,
    fields: &[u64],
) -> Result<InboundFetchRange, AnyConnectionError> {
    let absolute = |group, object| InboundFetchStart::Absolute(FetchLocation { group, object });
    let end_group = |start: u64, delta: u64| {
        start.checked_add(delta).ok_or_else(|| {
            AnyConnectionError::facade("StartGroup + EndGroupDelta exceeds 2^64 - 1")
        })
    };
    Ok(match (filter_type, fields) {
        (0x00, []) => InboundFetchRange { start: absolute(0, 0), end: None },
        (0x01, [groups]) => {
            InboundFetchRange { start: InboundFetchStart::Relative(*groups), end: None }
        }
        (0x02, [group, object]) => {
            InboundFetchRange { start: absolute(*group, *object), end: None }
        }
        (0x03, [group, object, delta]) => InboundFetchRange {
            start: absolute(*group, *object),
            end: Some(InboundFetchEnd {
                group: end_group(*group, *delta)?,
                end: FetchEnd::EntireGroup,
            }),
        },
        (0x04, [group, object, delta, last]) => InboundFetchRange {
            start: absolute(*group, *object),
            end: Some(InboundFetchEnd {
                group: end_group(*group, *delta)?,
                end: FetchEnd::Object(*last),
            }),
        },
        (0x05, []) => InboundFetchRange { start: InboundFetchStart::NextObject, end: None },
        _ => {
            return Err(AnyConnectionError::facade(format!(
                "a LOCATION_FILTER of type {filter_type:#x} with {} fields",
                fields.len()
            )))
        }
    })
}

/// The Group a relative start resolves to.
///
/// draft-22 Section 9.20.9: "the start Location is {Largest Object.Group + 1 -
/// StartGroup, 0}", and "If a relative start group results in a computed
/// absolute group less than 0, the computed value is set to 0; if greater than
/// 2^64 - 1, it is set to 2^64 - 1." draft-20 Section 5.1.2 says the same.
fn relative_start_group(largest_group: u64, groups: u64) -> u64 {
    let computed = i128::from(largest_group) + 1 - i128::from(groups);
    computed.clamp(0, i128::from(u64::MAX)) as u64
}

/// Where a Joining Fetch ends against `largest`, or `None` when it ends before
/// Group 0.
///
/// Drafts 11-13 end it on the plus-one End Location `largest`, so the last
/// Object covered is the one before it. draft-11 Section 8.13.1: "Fetch End
/// Object: Subscribe Largest Object", where draft-11 Section 8.13 has End
/// Object "The end Object ID, plus 1", and "1 is subtracted from the Fetch
/// End Group if Fetch End Object is 0." draft-12 Section 8.16.1 and
/// draft-13 Section 8.16.1: "Fetch End Location: Subscribe Largest Location",
/// and "1 is subtracted from the Fetch End Location.Group if Fetch End
/// Location.Object is 0." draft-14 Section 9.16.2.1 includes `largest`: "the
/// last Object included in the Joining FETCH response is Subscribe Largest
/// Location", and draft-19 Section 10.12.2.1 says the same of the Joining
/// Location.
fn joining_end(draft: DraftVersion, largest: FetchLocation) -> Option<InboundFetchEnd> {
    if !(11..=13).contains(&draft.number()) {
        return Some(InboundFetchEnd {
            group: largest.group,
            end: FetchEnd::Object(largest.object),
        });
    }
    match largest.object.checked_sub(1) {
        Some(object) => {
            Some(InboundFetchEnd { group: largest.group, end: FetchEnd::Object(object) })
        }
        None => largest
            .group
            .checked_sub(1)
            .map(|group| InboundFetchEnd { group, end: FetchEnd::EntireGroup }),
    }
}

/// The Objects a FETCH from `start` to `end` covers against `largest`, and
/// whether the response reaches `largest`; `None` when the range cannot be
/// served.
///
/// draft-11 Section 8.13: "If Start Group/Start Object is greater than the
/// latest published Object group, the publisher MUST return FETCH_ERROR with
/// error code 'Invalid Range'." draft-23 Section 3.2: "If no Objects have been
/// published for the track or Start Location is greater than the Largest
/// Object (Section 3.1.4) the publisher MUST return FETCH_ERROR with error code
/// INVALID_RANGE." draft-11 Section 8.15 also names "The end of the requested
/// range is earlier than the beginning" as Invalid Range. A range that runs
/// past `largest` ends at it: draft-23 Section 3.2, "If Largest Object is
/// within the requested range, the FETCH response ends at Largest Object".
fn serve_inbound_range(
    start: FetchLocation,
    end: Option<InboundFetchEnd>,
    largest: FetchLocation,
) -> Option<(ServedFetchRange, bool)> {
    let at = |l: FetchLocation| (l.group, l.object);
    if at(start) > at(largest) {
        return None;
    }
    let to_largest =
        ServedFetchRange { start, end_group: largest.group, end: FetchEnd::Object(largest.object) };
    let Some(end) = end else {
        return Some((to_largest, true));
    };
    let before_start = end.group < start.group
        || matches!(end.end, FetchEnd::Object(o) if end.group == start.group && o < start.object);
    if before_start {
        return None;
    }
    let past_largest = match end.end {
        FetchEnd::Object(o) => (end.group, o) >= at(largest),
        FetchEnd::EntireGroup => end.group >= largest.group,
    };
    if past_largest {
        return Some((to_largest, true));
    }
    Some((ServedFetchRange { start, end_group: end.group, end: end.end }, false))
}

/// The inclusive End Location Object of draft-11 and drafts 20-22.
///
/// draft-11 Section 8.14: "End Location: The largest object covered by the
/// FETCH response." draft-22 Section 9.12: "The end of the range covered by the
/// FETCH response, inclusive." Drafts 20 and 21 have no plus one either: their
/// ranges are inclusive (draft-20 Section 5.1.2).
#[cfg(any(feature = "draft11", feature = "draft20", feature = "draft21", feature = "draft22"))]
fn inclusive_end_object(
    served: &ServedFetchRange,
    answer: &FetchAnswer,
) -> Result<u64, AnyConnectionError> {
    match served.end {
        FetchEnd::Object(object) => Ok(object),
        FetchEnd::EntireGroup => answer.end_group_last_object.ok_or_else(|| {
            AnyConnectionError::facade(format!(
                "answer_fetch: the response covers all of Group {}, and this draft's End \
                 Location names its last Object, which FetchAnswer::end_group_last_object \
                 does not carry",
                served.end_group
            ))
        }),
    }
}

/// The End Location Object of drafts 12-19, the last Object plus 1.
///
/// draft-12 Section 8.17: "If the requested FETCH End Location was beyond the
/// Largest known (possibly final) Object, End Location is {Largest.Group,
/// Largest.Object + 1}"; "If End Location.Object in the FETCH request was 0
/// and the response covers the last Object in the Group, End Location is
/// {Fetch.End Location.Group, 0}"; "Otherwise, End Location is Fetch.End
/// Location". draft-19 Section 10.13 uses "the same encoding as the FETCH
/// request End Location (the last Object, plus 1; or 0 to indicate the entire
/// Group)".
#[cfg(any(
    feature = "draft12",
    feature = "draft13",
    feature = "draft14",
    feature = "draft15",
    feature = "draft16",
    feature = "draft17",
    feature = "draft18",
    feature = "draft19",
))]
fn plus_one_end_object(served: &ServedFetchRange) -> Result<u64, AnyConnectionError> {
    match served.end {
        FetchEnd::EntireGroup => Ok(0),
        FetchEnd::Object(object) => object.checked_add(1).ok_or_else(|| {
            AnyConnectionError::facade(format!(
                "answer_fetch: an End Location at Object {object} has no encoding as the last \
                 Object plus 1"
            ))
        }),
    }
}

impl AnyConnection {
    /// Wait for the peer to send something, handing a FETCH over to be served.
    ///
    /// [`AnyConnection::recv_inbound`] with one difference: a FETCH comes back
    /// as [`AnyServedArrival::Fetch`] rather than being refused. Drafts 11-23.
    /// On drafts 07-10 this is `recv_inbound`, which refuses a FETCH on drafts
    /// 08-10.
    #[allow(unused_variables)]
    pub async fn recv_inbound_serving_fetch(&self) -> Result<AnyServedArrival, AnyConnectionError> {
        #[allow(unused_imports)]
        use moqtap_codec::dispatch::AnyControlMessage;

        let draft = self.draft();

        // Drafts 07-10, where the peer's Request ID field on SUBSCRIBE and
        // FETCH is `subscribe_id`. The `refuse` arm is drafts 08-10, which
        // refuse a FETCH: draft-08 Section 4.3, a publisher "MUST send exactly
        // one FETCH_OK or FETCH_ERROR in response to a FETCH".
        #[allow(unused_macros)]
        macro_rules! subscribe_id_era {
            ($conn:ident, $version:ident, $module:ident) => {{
                use moqtap_codec::$module::message::ControlMessage;
                let message = $conn.recv_and_dispatch().await.map_err(AnyConnectionError::from)?;
                Ok(match &message {
                    ControlMessage::Subscribe(s) => {
                        let request_id = s.subscribe_id;
                        AnyServedArrival::Subscribe {
                            message: AnyControlMessage::$version(message),
                            request: AnyInboundRequest::ControlPlane { request_id, draft },
                        }
                    }
                    _ => AnyServedArrival::Other(AnyControlMessage::$version(message)),
                })
            }};
            ($conn:ident, $version:ident, $module:ident, refuse) => {{
                use moqtap_codec::$module::message::ControlMessage;
                let message = $conn.recv_and_dispatch().await.map_err(AnyConnectionError::from)?;
                Ok(match &message {
                    ControlMessage::Subscribe(s) => {
                        let request_id = s.subscribe_id;
                        AnyServedArrival::Subscribe {
                            message: AnyControlMessage::$version(message),
                            request: AnyInboundRequest::ControlPlane { request_id, draft },
                        }
                    }
                    ControlMessage::Fetch(f) => {
                        let code = moqtap_codec::varint::VarInt::from_u64(
                            moqtap_codec::$module::error_codes::FetchErrorCode::NotSupported as u64,
                        )
                        .expect("a fetch error code fits a varint");
                        // A failed refusal leaves the FETCH unanswered and is
                        // not this call's error.
                        let _ = $conn.fetch_error(f.subscribe_id, code, Vec::new()).await;
                        AnyServedArrival::Other(AnyControlMessage::$version(message))
                    }
                    _ => AnyServedArrival::Other(AnyControlMessage::$version(message)),
                })
            }};
        }

        // Drafts 11-16: every request on the shared control stream. `$parts`
        // reads a FETCH (bound to `$f`) into its kind, group order and Range
        // Filter flag.
        #[allow(unused_macros)]
        macro_rules! control_plane {
            ($conn:ident, $version:ident, $module:ident, |$f:ident| $parts:expr) => {{
                use moqtap_codec::$module::message::ControlMessage;
                let message = $conn.recv_and_dispatch().await.map_err(AnyConnectionError::from)?;
                match &message {
                    ControlMessage::Subscribe(s) => {
                        let request_id = s.request_id;
                        Ok(AnyServedArrival::Subscribe {
                            message: AnyControlMessage::$version(message),
                            request: AnyInboundRequest::ControlPlane { request_id, draft },
                        })
                    }
                    ControlMessage::Fetch($f) => {
                        let request_id = $f.request_id;
                        let (kind, group_order, range_filters) = $parts;
                        Ok(AnyServedArrival::Fetch {
                            message: AnyControlMessage::$version(message),
                            request: AnyInboundFetch {
                                request: AnyInboundRequest::ControlPlane { request_id, draft },
                                kind,
                                group_order,
                                range_filters,
                            },
                        })
                    }
                    _ => Ok(AnyServedArrival::Other(AnyControlMessage::$version(message))),
                }
            }};
        }

        // Drafts 17-23: each request on a bidirectional stream of its own. A
        // request this facade has no entry point for is refused as
        // `recv_inbound` documents.
        #[allow(unused_macros)]
        macro_rules! request_stream {
            ($conn:ident, $version:ident, $module:ident, |$f:ident| $parts:expr
             $(, $extra:ident: $value:expr)*) => {{
                use moqtap_codec::$module::message::ControlMessage;
                let (message, mut stream) =
                    $conn.accept_request_stream().await.map_err(AnyConnectionError::from)?;
                let parts = match &message {
                    ControlMessage::Subscribe(_) => {
                        return Ok(AnyServedArrival::Subscribe {
                            message: AnyControlMessage::$version(message),
                            request: AnyInboundRequest::$version(stream),
                        });
                    }
                    ControlMessage::Fetch($f) => Some($parts),
                    _ => None,
                };
                if let Some((kind, group_order, range_filters)) = parts {
                    return Ok(AnyServedArrival::Fetch {
                        message: AnyControlMessage::$version(message),
                        request: AnyInboundFetch {
                            request: AnyInboundRequest::$version(stream),
                            kind,
                            group_order,
                            range_filters,
                        },
                    });
                }
                let refusal = moqtap_codec::$module::message::RequestError {
                    error_code: moqtap_codec::varint::VarInt::from_u64(
                        moqtap_codec::$module::error_codes::RequestErrorCode::NotSupported as u64,
                    )
                    .expect("a request error code fits a varint"),
                    retry_interval: moqtap_codec::varint::VarInt::from_u64(0)
                        .expect("zero fits a varint"),
                    reason_phrase: Vec::new(),
                    $($extra: $value,)*
                };
                // A failed answer falls back to the reset the handle's drop
                // sends, so it is not this call's error.
                let _ = $conn.respond_error(&mut stream, refusal).await;
                Ok(AnyServedArrival::Other(AnyControlMessage::$version(message)))
            }};
        }

        // A FETCH that carries its range inline, drafts 11-19.
        #[allow(unused_macros)]
        macro_rules! inline_kind {
            ($f:ident, $module:ident, $joining:ident) => {{
                use moqtap_codec::$module::message::{FetchPayload, FetchType};
                match &$f.fetch_payload {
                    FetchPayload::Standalone {
                        track_namespace,
                        track_name,
                        start_group,
                        start_object,
                        end_group,
                        end_object,
                    } => InboundFetchKind::Standalone {
                        namespace: track_namespace.clone(),
                        name: track_name.clone(),
                        range: inline_fetch_range(
                            start_group.into_inner(),
                            start_object.into_inner(),
                            end_group.into_inner(),
                            end_object.into_inner(),
                        ),
                    },
                    FetchPayload::Joining { $joining, joining_start } => {
                        InboundFetchKind::Joining {
                            subscription: $joining.into_inner(),
                            start: match $f.fetch_type {
                                FetchType::AbsoluteJoining => {
                                    JoiningStart::Group(joining_start.into_inner())
                                }
                                _ => JoiningStart::GroupsBefore(joining_start.into_inner()),
                            },
                        }
                    }
                }
            }};
        }

        // Drafts 11-14 carry Group Order as a field, where 0x0 is the
        // publisher's preference.
        #[allow(unused_macros)]
        macro_rules! field_order {
            ($f:ident) => {
                match $f.group_order {
                    moqtap_codec::types::GroupOrder::Descending => {
                        moqtap_codec::types::GroupOrder::Descending
                    }
                    _ => moqtap_codec::types::GroupOrder::Ascending,
                }
            };
        }

        // A FETCH whose range is its LOCATION_FILTER, drafts 20-23.
        #[allow(unused_macros)]
        macro_rules! filter_kind {
            ($f:ident, $module:ident, $read:ident) => {{
                let range = match location_filter_value(&$f.parameters)? {
                    None => InboundFetchRange {
                        start: InboundFetchStart::Absolute(FetchLocation { group: 0, object: 0 }),
                        end: None,
                    },
                    Some(value) => $read!(value, $module)?,
                };
                (
                    InboundFetchKind::Standalone {
                        namespace: $f.track_namespace.clone(),
                        name: $f.track_name.clone(),
                        range,
                    },
                    parameter_group_order(&$f.parameters),
                    carries_range_filters(&$f.parameters),
                )
            }};
        }
        #[allow(unused_macros)]
        macro_rules! by_count {
            ($value:expr, $module:ident) => {{
                let fields = moqtap_codec::$module::message::decode_location_filter($value)
                    .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                field_count_filter_range(&fields)
            }};
        }
        #[allow(unused_macros)]
        macro_rules! by_type {
            ($value:expr, $module:ident) => {{
                let (filter_type, fields) =
                    moqtap_codec::$module::message::decode_location_filter($value)
                        .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                typed_filter_range(filter_type, &fields)
            }};
        }
        // A LOCATION_FILTER read here arrived in a FETCH, which a refusal names.
        #[allow(unused_macros)]
        macro_rules! by_type_in_fetch {
            ($value:expr, $module:ident) => {{
                let (filter_type, fields) = moqtap_codec::$module::message::decode_location_filter(
                    $value,
                    moqtap_codec::$module::message::MessageType::Fetch,
                )
                .map_err(|e| AnyConnectionError::facade(e.to_string()))?;
                typed_filter_range(filter_type, &fields)
            }};
        }

        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => subscribe_id_era!(c, Draft07, draft07),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => subscribe_id_era!(c, Draft08, draft08, refuse),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => subscribe_id_era!(c, Draft09, draft09, refuse),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => subscribe_id_era!(c, Draft10, draft10, refuse),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => control_plane!(c, Draft11, draft11, |f| (
                inline_kind!(f, draft11, joining_subscribe_id),
                field_order!(f),
                false
            )),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => control_plane!(c, Draft12, draft12, |f| (
                inline_kind!(f, draft12, joining_request_id),
                field_order!(f),
                false
            )),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => control_plane!(c, Draft13, draft13, |f| (
                inline_kind!(f, draft13, joining_request_id),
                field_order!(f),
                false
            )),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => control_plane!(c, Draft14, draft14, |f| (
                inline_kind!(f, draft14, joining_request_id),
                field_order!(f),
                false
            )),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => control_plane!(c, Draft15, draft15, |f| (
                inline_kind!(f, draft15, joining_request_id),
                parameter_group_order(&f.parameters),
                false
            )),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => control_plane!(c, Draft16, draft16, |f| (
                inline_kind!(f, draft16, joining_request_id),
                parameter_group_order(&f.parameters),
                false
            )),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => request_stream!(c, Draft17, draft17, |f| (
                inline_kind!(f, draft17, joining_request_id),
                parameter_group_order(&f.parameters),
                false
            )),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => request_stream!(c, Draft18, draft18, |f| (
                inline_kind!(f, draft18, joining_request_id),
                parameter_group_order(&f.parameters),
                false
            ), redirect: None),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => request_stream!(c, Draft19, draft19, |f| (
                inline_kind!(f, draft19, joining_request_id),
                parameter_group_order(&f.parameters),
                carries_range_filters(&f.parameters)
            ), redirect: None),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => request_stream!(c, Draft20, draft20, |f| filter_kind!(
                f, draft20, by_count
            ), redirect: None),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => request_stream!(c, Draft21, draft21, |f| filter_kind!(
                f, draft21, by_count
            ), redirect: None),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => request_stream!(c, Draft22, draft22, |f| filter_kind!(
                f, draft22, by_type
            ), redirect: None),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => request_stream!(c, Draft23, draft23, |f| filter_kind!(
                f, draft23, by_type_in_fetch
            ), error_details: Vec::new()),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "recv_inbound_serving_fetch: draft {:?} is not served by AnyConnection",
                other.draft()
            ))),
        }
    }

    /// Answer a peer's FETCH with FETCH_OK, or with REQUEST_OK on draft-23.
    ///
    /// The End Location is computed from the FETCH's range and
    /// `answer.largest_object`, and a relative start is resolved against it.
    /// A Joining Fetch starts where its Joining Start says, counted from
    /// `largest_object`. It ends just before `largest_object` on drafts 11-13
    /// and at it on drafts 14-19.
    ///
    /// Refused with the draft's INVALID_RANGE instead, and
    /// [`FetchAnswered::RefusedInvalidRange`] returned, when the start is past
    /// `largest_object` (draft-11 Section 8.13, the same through
    /// draft-23 Section 3.2), when the end comes before the start
    /// (draft-11 Section 8.15), and for a relative start on draft-23:
    /// draft-23 Section 3.2, "If the Location filter is relative (see
    /// Section 9.19.9), the publisher MUST return REQUEST_ERROR with error
    /// code INVALID_RANGE." A Next Object start is past `largest_object` by
    /// definition.
    ///
    /// # The End Location on the wire
    ///
    /// - Draft-11 and drafts 20-22: the last Object the response covers.
    /// - Drafts 12-19: that Object plus 1, or `{Group, 0}` for a range that
    ///   asked for a whole Group and covers it.
    /// - Draft-23: REQUEST_OK carries LARGEST_OBJECT when the Largest Object is
    ///   within the range, and nothing otherwise (draft-23 Section 3.2).
    ///
    /// Leaves the request stream open on drafts 17-23. Call
    /// [`AnyInboundFetch::finish`] after.
    #[allow(unused_variables)]
    pub async fn answer_fetch(
        &self,
        fetch: &mut AnyInboundFetch,
        answer: FetchAnswer,
    ) -> Result<FetchAnswered, AnyConnectionError> {
        use moqtap_codec::varint::VarInt;

        let largest = answer.largest_object;
        let resolved = match fetch.kind {
            InboundFetchKind::Standalone { range, .. } => match range.start {
                InboundFetchStart::Absolute(start) => Some((start, range.end)),
                InboundFetchStart::Relative(_) if fetch.draft() == DraftVersion::Draft23 => None,
                InboundFetchStart::Relative(groups) => Some((
                    FetchLocation { group: relative_start_group(largest.group, groups), object: 0 },
                    range.end,
                )),
                InboundFetchStart::NextObject => None,
            },
            // draft-12 Section 8.16.1: "Fetch Start Location: {Subscribe
            // Largest Location.Group - Joining Start, 0}".
            // draft-19 Section 10.12.2.1: "{Joining Location.Group - Joining
            // Start, 0}" for a Relative Joining Fetch and "{Joining Start, 0}"
            // for an Absolute one.
            InboundFetchKind::Joining { start, .. } => {
                let start = FetchLocation {
                    group: match start {
                        JoiningStart::GroupsBefore(groups) => largest.group.saturating_sub(groups),
                        JoiningStart::Group(group) => group,
                    },
                    object: 0,
                };
                joining_end(fetch.draft(), largest).map(|end| (start, Some(end)))
            }
        };
        let Some((served, reaches_largest)) =
            resolved.and_then(|(start, end)| serve_inbound_range(start, end, largest))
        else {
            self.refuse_fetch(fetch, FetchRefusal::InvalidRange, b"").await?;
            return Ok(FetchAnswered::RefusedInvalidRange);
        };
        let end_of_track = u8::from(answer.end_of_track && reaches_largest);
        let quic = |n: u64| {
            VarInt::from_u64(n).map_err(|e| AnyConnectionError::facade(format!("{n}: {e}")))
        };
        let group_order = fetch.group_order;

        #[allow(unused_macros)]
        macro_rules! location_ok {
            ($c:ident, $id:expr, $object:expr) => {
                $c.fetch_ok(
                    *$id,
                    group_order,
                    end_of_track,
                    moqtap_codec::types::Location {
                        group: quic(served.end_group)?,
                        object: quic($object)?,
                    },
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from)
            };
        }
        #[allow(unused_macros)]
        macro_rules! stream_ok {
            ($c:ident, $s:ident, $module:ident, $object:expr, $varint:expr) => {
                $c.respond_fetch_ok(
                    $s,
                    moqtap_codec::$module::message::FetchOk {
                        end_of_track,
                        end_group: $varint(served.end_group)?,
                        end_object: $varint($object)?,
                        parameters: Vec::new(),
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            };
        }
        #[allow(unused_variables)]
        let moqt = |n: u64| Ok::<_, AnyConnectionError>(VarInt::from_u64_moqt(n));

        let sent = match (self, &mut fetch.request) {
            #[cfg(feature = "draft11")]
            (Self::Draft11(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                location_ok!(c, request_id, inclusive_end_object(&served, &answer)?)
            }
            #[cfg(feature = "draft12")]
            (Self::Draft12(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                location_ok!(c, request_id, plus_one_end_object(&served)?)
            }
            #[cfg(feature = "draft13")]
            (Self::Draft13(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                location_ok!(c, request_id, plus_one_end_object(&served)?)
            }
            #[cfg(feature = "draft14")]
            (Self::Draft14(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                location_ok!(c, request_id, plus_one_end_object(&served)?)
            }
            #[cfg(feature = "draft15")]
            (Self::Draft15(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .fetch_ok(
                    *request_id,
                    end_of_track,
                    quic(served.end_group)?,
                    quic(plus_one_end_object(&served)?)?,
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            (Self::Draft16(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .fetch_ok(
                    *request_id,
                    end_of_track,
                    quic(served.end_group)?,
                    quic(plus_one_end_object(&served)?)?,
                    Vec::new(),
                    Vec::new(),
                )
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            (Self::Draft17(c), AnyInboundRequest::Draft17(s)) => {
                stream_ok!(c, s, draft17, plus_one_end_object(&served)?, quic)
            }
            #[cfg(feature = "draft18")]
            (Self::Draft18(c), AnyInboundRequest::Draft18(s)) => {
                stream_ok!(c, s, draft18, plus_one_end_object(&served)?, moqt)
            }
            #[cfg(feature = "draft19")]
            (Self::Draft19(c), AnyInboundRequest::Draft19(s)) => {
                stream_ok!(c, s, draft19, plus_one_end_object(&served)?, moqt)
            }
            #[cfg(feature = "draft20")]
            (Self::Draft20(c), AnyInboundRequest::Draft20(s)) => {
                stream_ok!(c, s, draft20, inclusive_end_object(&served, &answer)?, moqt)
            }
            #[cfg(feature = "draft21")]
            (Self::Draft21(c), AnyInboundRequest::Draft21(s)) => {
                stream_ok!(c, s, draft21, inclusive_end_object(&served, &answer)?, moqt)
            }
            #[cfg(feature = "draft22")]
            (Self::Draft22(c), AnyInboundRequest::Draft22(s)) => {
                stream_ok!(c, s, draft22, inclusive_end_object(&served, &answer)?, moqt)
            }
            // draft-23 Section 9.19.17: LARGEST_OBJECT "is a Location", two
            // varints; in FETCH_OK "it is only required when Largest Object is
            // within the requested range".
            #[cfg(feature = "draft23")]
            (Self::Draft23(c), AnyInboundRequest::Draft23(s)) => {
                use moqtap_codec::kvp::KvpValue;
                use moqtap_codec::varint::Moqt18;
                let mut parameters = Vec::new();
                if reaches_largest {
                    let mut value = Vec::new();
                    VarInt::from_u64_moqt(largest.group).encode_moqt::<Moqt18>(&mut value);
                    VarInt::from_u64_moqt(largest.object).encode_moqt::<Moqt18>(&mut value);
                    parameters.push(KeyValuePair {
                        key: VarInt::from_u64_moqt(0x09),
                        value: KvpValue::Bytes(value),
                    });
                }
                c.respond_ok(
                    s,
                    moqtap_codec::draft23::message::RequestOk {
                        parameters,
                        track_properties: Vec::new(),
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            }
            #[allow(unreachable_patterns)]
            (connection, request) => Err(AnyConnectionError::facade(format!(
                "answer_fetch: a draft {:?} FETCH cannot be answered on a draft {:?} connection",
                request.draft(),
                connection.draft(),
            ))),
        };
        sent.map(|()| FetchAnswered::Served(served))
    }

    /// Refuse a request the peer made, without waiting on the peer.
    ///
    /// `why` is mapped to the negotiated draft's code by [`Refusal::code`].
    /// The endpoint has recorded the refusal when this returns; the returned
    /// [`RefusalWrite`] says when it is written. A Joining Fetch for a
    /// subscription this session cannot join is refused with the Invalid
    /// Joining code whatever `why` asks, as the endpoint accepts no other.
    ///
    /// On drafts 07-14 the handle carries only a Request ID, and it is
    /// answered as the SUBSCRIBE or FETCH the endpoint holds under it;
    /// draft-07 refuses only a SUBSCRIBE, and an announcement on drafts 08-14
    /// cannot be refused here. On drafts 15 and 16 REQUEST_ERROR
    /// answers every kind the endpoint holds under the ID.
    ///
    /// # Errors
    ///
    /// A refusal the draft has no code for, a code that does not fit a
    /// varint, a request from another draft, and whatever the endpoint
    /// refuses. Nothing is sent in any of these cases; on drafts 17-23 the
    /// dropped request resets its stream.
    #[allow(unused_variables, unreachable_code)]
    pub fn refuse(
        &self,
        request: AnyInboundRequest,
        why: Refusal,
    ) -> Result<RefusalWrite, AnyConnectionError> {
        #[allow(unused_imports)]
        use moqtap_codec::varint::VarInt;

        let draft = request.draft();
        #[allow(unused_variables)]
        let no_retry = VarInt::from_u64(0).expect("zero fits a varint");
        let code_for = |offer: bool| {
            let code = why.code(draft, offer).ok_or_else(|| {
                AnyConnectionError::facade(format!("refuse: {draft:?} assigns {why:?} no code"))
            })?;
            VarInt::from_u64(code)
                .map_err(|e| AnyConnectionError::facade(format!("error code {code}: {e}")))
        };

        match (self, request) {
            #[cfg(feature = "draft07")]
            (Self::Draft07(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                let code = code_for(false)?;
                c.queue(|ep| {
                    let id = request_id.into_inner();
                    let alias = ep
                        .peer_subscribe(id)
                        .map(|sub| sub.track_alias)
                        .ok_or(crate::draft07::endpoint::EndpointError::UnknownSubscribe(id))?;
                    ep.send_subscribe_error(request_id, code, Vec::new(), alias)
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft08")]
            (Self::Draft08(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                let code = code_for(false)?;
                c.queue(|ep| {
                    let id = request_id.into_inner();
                    match ep.peer_subscribe(id).map(|sub| sub.track_alias) {
                        Some(alias) => ep.send_subscribe_error(request_id, code, Vec::new(), alias),
                        None => ep.send_fetch_error(request_id, code, Vec::new()),
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft09")]
            (Self::Draft09(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                let code = code_for(false)?;
                c.queue(|ep| {
                    let id = request_id.into_inner();
                    match ep.peer_subscribe(id).map(|sub| sub.track_alias) {
                        Some(alias) => ep.send_subscribe_error(request_id, code, Vec::new(), alias),
                        None => ep.send_fetch_error(request_id, code, Vec::new()),
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft10")]
            (Self::Draft10(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                let code = code_for(false)?;
                c.queue(|ep| {
                    let id = request_id.into_inner();
                    match ep.peer_subscribe(id).map(|sub| sub.track_alias) {
                        Some(alias) => ep.send_subscribe_error(request_id, code, Vec::new(), alias),
                        None => ep.send_fetch_error(request_id, code, Vec::new()),
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft11")]
            (Self::Draft11(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                use crate::draft11::endpoint::EndpointError;
                let code = code_for(false)?;
                c.queue(|ep| {
                    let id = request_id.into_inner();
                    match ep.peer_subscribe(id).map(|sub| sub.track_alias) {
                        Some(alias) => ep.send_subscribe_error(request_id, code, Vec::new(), alias),
                        None => match ep.send_fetch_error(request_id, code, Vec::new()) {
                            Err(err @ EndpointError::WrongJoiningRefusal { required, .. }) => {
                                match VarInt::from_u64(required) {
                                    Ok(required) => {
                                        ep.send_fetch_error(request_id, required, Vec::new())
                                    }
                                    Err(_) => Err(err),
                                }
                            }
                            other => other,
                        },
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft12")]
            (Self::Draft12(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                use crate::draft12::endpoint::EndpointError;
                let code = code_for(false)?;
                c.queue(|ep| {
                    if ep.peer_subscribe(request_id.into_inner()).is_some() {
                        ep.send_subscribe_error(request_id, code, Vec::new())
                    } else {
                        match ep.send_fetch_error(request_id, code, Vec::new()) {
                            Err(err @ EndpointError::WrongJoiningRefusal { required, .. }) => {
                                match VarInt::from_u64(required) {
                                    Ok(required) => {
                                        ep.send_fetch_error(request_id, required, Vec::new())
                                    }
                                    Err(_) => Err(err),
                                }
                            }
                            other => other,
                        }
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft13")]
            (Self::Draft13(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                use crate::draft13::endpoint::EndpointError;
                let code = code_for(false)?;
                c.queue(|ep| {
                    if ep.peer_subscribe(request_id.into_inner()).is_some() {
                        ep.send_subscribe_error(request_id, code, Vec::new())
                    } else {
                        match ep.send_fetch_error(request_id, code, Vec::new()) {
                            Err(err @ EndpointError::WrongJoiningRefusal { required, .. }) => {
                                match VarInt::from_u64(required) {
                                    Ok(required) => {
                                        ep.send_fetch_error(request_id, required, Vec::new())
                                    }
                                    Err(_) => Err(err),
                                }
                            }
                            other => other,
                        }
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft14")]
            (Self::Draft14(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                use crate::draft14::endpoint::EndpointError;
                let code = code_for(false)?;
                c.queue(|ep| {
                    if ep.peer_subscribe(request_id.into_inner()).is_some() {
                        ep.send_subscribe_error(request_id, code, Vec::new())
                    } else {
                        match ep.send_fetch_error(request_id, code, Vec::new()) {
                            Err(err @ EndpointError::WrongJoiningRefusal { required, .. }) => {
                                match VarInt::from_u64(required) {
                                    Ok(required) => {
                                        ep.send_fetch_error(request_id, required, Vec::new())
                                    }
                                    Err(_) => Err(err),
                                }
                            }
                            other => other,
                        }
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft15")]
            (Self::Draft15(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                use crate::draft15::endpoint::EndpointError;
                let (code, offer_code) = (code_for(false)?, code_for(true)?);
                c.queue(|ep| {
                    if ep.peer_offers(request_id.into_inner()) {
                        match ep.send_publish_error(request_id, offer_code, Vec::new()) {
                            Err(EndpointError::UnknownRequest(_)) => {
                                ep.send_request_error(request_id, offer_code, Vec::new())
                            }
                            other => other,
                        }
                    } else {
                        match ep.send_request_error(request_id, code, Vec::new()) {
                            Err(err @ EndpointError::WrongJoiningRefusal { required, .. }) => {
                                match VarInt::from_u64(required) {
                                    Ok(required) => {
                                        ep.send_request_error(request_id, required, Vec::new())
                                    }
                                    Err(_) => Err(err),
                                }
                            }
                            other => other,
                        }
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft16")]
            (Self::Draft16(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                use crate::draft16::endpoint::EndpointError;
                let (code, offer_code) = (code_for(false)?, code_for(true)?);
                c.queue(|ep| {
                    if ep.peer_offers(request_id.into_inner()) {
                        match ep.send_publish_error(request_id, offer_code, no_retry, Vec::new()) {
                            Err(EndpointError::UnknownRequest(_)) => {
                                ep.send_request_error(request_id, offer_code, no_retry, Vec::new())
                            }
                            other => other,
                        }
                    } else {
                        match ep.send_request_error(request_id, code, no_retry, Vec::new()) {
                            Err(err @ EndpointError::WrongJoiningRefusal { required, .. }) => {
                                match VarInt::from_u64(required) {
                                    Ok(required) => ep.send_request_error(
                                        request_id,
                                        required,
                                        no_retry,
                                        Vec::new(),
                                    ),
                                    Err(_) => Err(err),
                                }
                            }
                            other => other,
                        }
                    }
                })?;
                Ok(RefusalWrite::queued())
            }
            #[cfg(feature = "draft17")]
            (Self::Draft17(c), AnyInboundRequest::Draft17(s)) => {
                use crate::draft17::connection::RequestKind;
                let offer =
                    matches!(s.kind(), RequestKind::Publish | RequestKind::PublishNamespace);
                let error = moqtap_codec::draft17::message::RequestError {
                    error_code: code_for(offer)?,
                    retry_interval: no_retry,
                    reason_phrase: Vec::new(),
                };
                let write = c.refuse_request(s, error)?;
                Ok(RefusalWrite::on_stream(
                    async move { write.await.map_err(AnyConnectionError::from) },
                ))
            }
            #[cfg(feature = "draft18")]
            (Self::Draft18(c), AnyInboundRequest::Draft18(s)) => {
                use crate::draft18::connection::RequestKind;
                let offer =
                    matches!(s.kind(), RequestKind::Publish | RequestKind::PublishNamespace);
                let error = moqtap_codec::draft18::message::RequestError {
                    error_code: code_for(offer)?,
                    retry_interval: no_retry,
                    reason_phrase: Vec::new(),
                    redirect: None,
                };
                let write = c.refuse_request(s, error)?;
                Ok(RefusalWrite::on_stream(
                    async move { write.await.map_err(AnyConnectionError::from) },
                ))
            }
            #[cfg(feature = "draft19")]
            (Self::Draft19(c), AnyInboundRequest::Draft19(s)) => {
                use crate::draft19::connection::RequestKind;
                let offer =
                    matches!(s.kind(), RequestKind::Publish | RequestKind::PublishNamespace);
                let error = moqtap_codec::draft19::message::RequestError {
                    error_code: code_for(offer)?,
                    retry_interval: no_retry,
                    reason_phrase: Vec::new(),
                    redirect: None,
                };
                let write = c.refuse_request(s, error)?;
                Ok(RefusalWrite::on_stream(
                    async move { write.await.map_err(AnyConnectionError::from) },
                ))
            }
            #[cfg(feature = "draft20")]
            (Self::Draft20(c), AnyInboundRequest::Draft20(s)) => {
                use crate::draft20::connection::RequestKind;
                let offer =
                    matches!(s.kind(), RequestKind::Publish | RequestKind::PublishNamespace);
                let error = moqtap_codec::draft20::message::RequestError {
                    error_code: code_for(offer)?,
                    retry_interval: no_retry,
                    reason_phrase: Vec::new(),
                    redirect: None,
                };
                let write = c.refuse_request(s, error)?;
                Ok(RefusalWrite::on_stream(
                    async move { write.await.map_err(AnyConnectionError::from) },
                ))
            }
            #[cfg(feature = "draft21")]
            (Self::Draft21(c), AnyInboundRequest::Draft21(s)) => {
                use crate::draft21::connection::RequestKind;
                let offer =
                    matches!(s.kind(), RequestKind::Publish | RequestKind::PublishNamespace);
                let error = moqtap_codec::draft21::message::RequestError {
                    error_code: code_for(offer)?,
                    retry_interval: no_retry,
                    reason_phrase: Vec::new(),
                    redirect: None,
                };
                let write = c.refuse_request(s, error)?;
                Ok(RefusalWrite::on_stream(
                    async move { write.await.map_err(AnyConnectionError::from) },
                ))
            }
            #[cfg(feature = "draft22")]
            (Self::Draft22(c), AnyInboundRequest::Draft22(s)) => {
                use crate::draft22::connection::RequestKind;
                let offer =
                    matches!(s.kind(), RequestKind::Publish | RequestKind::PublishNamespace);
                let error = moqtap_codec::draft22::message::RequestError {
                    error_code: code_for(offer)?,
                    retry_interval: no_retry,
                    reason_phrase: Vec::new(),
                    redirect: None,
                };
                let write = c.refuse_request(s, error)?;
                Ok(RefusalWrite::on_stream(
                    async move { write.await.map_err(AnyConnectionError::from) },
                ))
            }
            #[cfg(feature = "draft23")]
            (Self::Draft23(c), AnyInboundRequest::Draft23(s)) => {
                use crate::draft23::connection::RequestKind;
                let offer =
                    matches!(s.kind(), RequestKind::Publish | RequestKind::PublishNamespace);
                let error = moqtap_codec::draft23::message::RequestError {
                    error_code: code_for(offer)?,
                    retry_interval: no_retry,
                    reason_phrase: Vec::new(),
                    error_details: Vec::new(),
                };
                let write = c.refuse_request(s, error)?;
                Ok(RefusalWrite::on_stream(
                    async move { write.await.map_err(AnyConnectionError::from) },
                ))
            }
            #[allow(unreachable_patterns)]
            (connection, request) => Err(AnyConnectionError::facade(format!(
                "refuse: a draft {:?} request cannot be refused on a draft {:?} connection",
                request.draft(),
                connection.draft(),
            ))),
        }
    }

    /// Raise the peer's request ceiling to `ceiling`: MAX_SUBSCRIBE_ID on
    /// drafts 07-10, MAX_REQUEST_ID on drafts 11-16.
    ///
    /// # Errors
    ///
    /// The endpoint refuses a ceiling that does not increase, and nothing is
    /// written. Drafts 17-23 have no request ceiling to raise, and this
    /// returns an error without sending anything.
    #[allow(unused_variables)]
    pub async fn grant_requests(
        &self,
        ceiling: moqtap_codec::varint::VarInt,
    ) -> Result<(), AnyConnectionError> {
        match self {
            #[cfg(feature = "draft07")]
            Self::Draft07(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft08")]
            Self::Draft08(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft09")]
            Self::Draft09(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft10")]
            Self::Draft10(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => c.grant_requests(ceiling).await.map_err(AnyConnectionError::from),
            #[allow(unreachable_patterns)]
            other => Err(AnyConnectionError::facade(format!(
                "grant_requests: draft {:?} has no request ceiling",
                other.draft()
            ))),
        }
    }

    /// Refuse a peer's FETCH with FETCH_ERROR (drafts 11-14) or REQUEST_ERROR
    /// (drafts 15-23), under the code [`FetchRefusal::code`] gives for the
    /// draft. On drafts 17-23 the request stream is then finished.
    ///
    /// # Errors
    ///
    /// A refusal the draft has no code for, and the endpoint's refusal of a
    /// Joining Fetch for a subscription this session cannot join under any
    /// code but [`FetchRefusal::InvalidJoining`]'s. Nothing is sent either way.
    #[allow(unused_variables)]
    pub async fn refuse_fetch(
        &self,
        fetch: &mut AnyInboundFetch,
        refusal: FetchRefusal,
        reason: &[u8],
    ) -> Result<(), AnyConnectionError> {
        use moqtap_codec::varint::VarInt;

        let draft = fetch.draft();
        let code = refusal.code(draft).ok_or_else(|| {
            AnyConnectionError::facade(format!(
                "refuse_fetch: {draft:?} assigns {refusal:?} no code"
            ))
        })?;
        let code = VarInt::from_u64(code)
            .map_err(|e| AnyConnectionError::facade(format!("error code {code}: {e}")))?;
        let reason = reason.to_vec();
        let no_retry = VarInt::from_u64(0).expect("zero fits a varint");

        #[allow(unused_macros)]
        macro_rules! stream_error {
            ($c:ident, $s:ident, $module:ident $(, $extra:ident: $value:expr)*) => {
                $c.respond_error(
                    $s,
                    moqtap_codec::$module::message::RequestError {
                        error_code: code,
                        retry_interval: no_retry,
                        reason_phrase: reason,
                        $($extra: $value,)*
                    },
                )
                .await
                .map_err(AnyConnectionError::from)
            };
        }

        match (self, &mut fetch.request) {
            #[cfg(feature = "draft11")]
            (Self::Draft11(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                c.fetch_error(*request_id, code, reason).await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft12")]
            (Self::Draft12(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                c.fetch_error(*request_id, code, reason).await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft13")]
            (Self::Draft13(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                c.fetch_error(*request_id, code, reason).await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft14")]
            (Self::Draft14(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                c.fetch_error(*request_id, code, reason).await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft15")]
            (Self::Draft15(c), AnyInboundRequest::ControlPlane { request_id, .. }) => {
                c.request_error(*request_id, code, reason).await.map_err(AnyConnectionError::from)
            }
            #[cfg(feature = "draft16")]
            (Self::Draft16(c), AnyInboundRequest::ControlPlane { request_id, .. }) => c
                .request_error(*request_id, code, no_retry, reason)
                .await
                .map_err(AnyConnectionError::from),
            #[cfg(feature = "draft17")]
            (Self::Draft17(c), AnyInboundRequest::Draft17(s)) => stream_error!(c, s, draft17),
            #[cfg(feature = "draft18")]
            (Self::Draft18(c), AnyInboundRequest::Draft18(s)) => {
                stream_error!(c, s, draft18, redirect: None)
            }
            #[cfg(feature = "draft19")]
            (Self::Draft19(c), AnyInboundRequest::Draft19(s)) => {
                stream_error!(c, s, draft19, redirect: None)
            }
            #[cfg(feature = "draft20")]
            (Self::Draft20(c), AnyInboundRequest::Draft20(s)) => {
                stream_error!(c, s, draft20, redirect: None)
            }
            #[cfg(feature = "draft21")]
            (Self::Draft21(c), AnyInboundRequest::Draft21(s)) => {
                stream_error!(c, s, draft21, redirect: None)
            }
            #[cfg(feature = "draft22")]
            (Self::Draft22(c), AnyInboundRequest::Draft22(s)) => {
                stream_error!(c, s, draft22, redirect: None)
            }
            #[cfg(feature = "draft23")]
            (Self::Draft23(c), AnyInboundRequest::Draft23(s)) => {
                stream_error!(c, s, draft23, error_details: Vec::new())
            }
            #[allow(unreachable_patterns)]
            (connection, request) => Err(AnyConnectionError::facade(format!(
                "refuse_fetch: a draft {:?} FETCH cannot be refused on a draft {:?} connection",
                request.draft(),
                connection.draft(),
            ))),
        }
    }

    /// Open the fetch stream that serves `fetch` and write its FETCH_HEADER.
    ///
    /// draft-23 Section 3.2.1: "The publisher creates a single unidirectional
    /// stream (see Section 11.4) that is used to send the Objects." There are
    /// no End of Group or End of Track writers here: [`AnyFetchWriter::finish`]
    /// ends the response, and dropping the writer unfinished resets it with
    /// CANCELLED (0x1).
    // A build with no draft from 11 on has no variant to return.
    #[allow(unused_variables, unreachable_code)]
    pub async fn open_fetch_response(
        &self,
        fetch: &AnyInboundFetch,
    ) -> Result<AnyFetchWriter, AnyConnectionError> {
        #[allow(unused_imports)]
        use moqtap_codec::dispatch::AnyFetchHeader;

        let request_id = fetch.request_id();
        if fetch.draft() != self.draft() {
            return Err(AnyConnectionError::facade(format!(
                "open_fetch_response: a draft {:?} FETCH cannot be served on a draft {:?} \
                 connection",
                fetch.draft(),
                self.draft(),
            )));
        }

        #[allow(unused_macros)]
        macro_rules! open {
            ($c:ident, $version:ident, $module:ident) => {{
                let header =
                    AnyFetchHeader::$version(moqtap_codec::$module::data_stream::FetchHeader {
                        request_id,
                    });
                $c.open_fetch_stream(&header).await.map_err(AnyConnectionError::from)?
            }};
        }
        #[allow(unused_macros)]
        macro_rules! order {
            ($module:ident) => {
                match fetch.group_order {
                    moqtap_codec::types::GroupOrder::Descending => {
                        moqtap_codec::$module::data_stream::GroupOrder::Descending
                    }
                    _ => moqtap_codec::$module::data_stream::GroupOrder::Ascending,
                }
            };
        }
        #[allow(unused_macros)]
        macro_rules! delta {
            ($c:ident, $version:ident, $module:ident) => {
                FetchWriterInner::$version(
                    open!($c, $version, $module),
                    moqtap_codec::$module::data_stream::FetchObjectWriter::new(order!($module)),
                )
            };
        }

        let inner = match self {
            #[cfg(feature = "draft11")]
            Self::Draft11(c) => FetchWriterInner::Draft11(open!(c, Draft11, draft11)),
            #[cfg(feature = "draft12")]
            Self::Draft12(c) => FetchWriterInner::Draft12(open!(c, Draft12, draft12)),
            #[cfg(feature = "draft13")]
            Self::Draft13(c) => FetchWriterInner::Draft13(open!(c, Draft13, draft13)),
            #[cfg(feature = "draft14")]
            Self::Draft14(c) => FetchWriterInner::Draft14(open!(c, Draft14, draft14)),
            #[cfg(feature = "draft15")]
            Self::Draft15(c) => FetchWriterInner::Draft15(open!(c, Draft15, draft15)),
            #[cfg(feature = "draft16")]
            Self::Draft16(c) => FetchWriterInner::Draft16(open!(c, Draft16, draft16)),
            #[cfg(feature = "draft17")]
            Self::Draft17(c) => FetchWriterInner::Draft17(open!(c, Draft17, draft17)),
            #[cfg(feature = "draft18")]
            Self::Draft18(c) => delta!(c, Draft18, draft18),
            #[cfg(feature = "draft19")]
            Self::Draft19(c) => delta!(c, Draft19, draft19),
            #[cfg(feature = "draft20")]
            Self::Draft20(c) => delta!(c, Draft20, draft20),
            #[cfg(feature = "draft21")]
            Self::Draft21(c) => delta!(c, Draft21, draft21),
            #[cfg(feature = "draft22")]
            Self::Draft22(c) => delta!(c, Draft22, draft22),
            #[cfg(feature = "draft23")]
            Self::Draft23(c) => delta!(c, Draft23, draft23),
            #[allow(unreachable_patterns)]
            other => {
                return Err(AnyConnectionError::facade(format!(
                    "open_fetch_response: draft {:?} has no inbound FETCH to serve",
                    other.draft()
                )))
            }
        };
        Ok(AnyFetchWriter { inner })
    }
}

/// Trait for receiving events from an [`AnyConnection`].
///
/// Implementations must be `Send + Sync` because the adapter installed on
/// the inner draft-specific connection may emit events from async tasks.
/// `on_event` takes `&self` — implementations that need mutation should use
/// interior mutability (e.g. `Mutex`, `mpsc::Sender`).
///
/// The per-draft adapter clones the draft-specific event into the matching
/// [`AnyClientEvent`] variant before invoking `on_event`.
pub trait AnyConnectionObserver: Send + Sync {
    /// Called when a connection event occurs on any draft.
    fn on_event(&self, event: &AnyClientEvent);
}

/// A no-op observer that discards all events.
pub struct NoOpObserver;

impl AnyConnectionObserver for NoOpObserver {
    fn on_event(&self, _event: &AnyClientEvent) {}
}

/// One control message as it crossed the wire, lifted out of whichever draft's
/// event carried it.
///
/// [`AnyClientEvent`] wraps a draft's own `ClientEvent`, so an observer holding
/// one can read [`draft`](AnyClientEvent::draft) and nothing else without
/// matching every enabled variant — which means a consumer outside this crate
/// writing its own cascade over every draft, the exact duplication this module
/// exists to hold in one place. [`AnyClientEvent::control_frame`] answers with
/// this instead.
///
/// Everything here borrows from the event, so it is a view rather than a
/// record: a consumer that wants to keep a frame copies the bytes out.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct ControlFrame<'a> {
    /// The draft whose rules were used to decode it.
    pub draft: DraftVersion,
    /// Whether this endpoint sent it, as opposed to receiving it.
    ///
    /// A `bool` rather than a shared direction enum because each draft declares
    /// its own `Direction` and there is no cross-draft one to lift them into;
    /// inventing a shared one to convert every draft's into would be a type
    /// whose only purpose is to be converted.
    pub outbound: bool,
    /// The decoded message. [`message_type_id`] and [`message_type_name`] name
    /// the codepoint it arrived under.
    ///
    /// [`message_type_id`]: moqtap_codec::dispatch::AnyControlMessage::message_type_id
    /// [`message_type_name`]: moqtap_codec::dispatch::AnyControlMessage::message_type_name
    pub message: &'a moqtap_codec::dispatch::AnyControlMessage,
    /// The framed wire bytes — type, length and payload — as they arrived.
    ///
    /// `None` when the connection was reading without an observer attached and
    /// therefore never cloned them. That cannot happen for an event an observer
    /// is being handed, so in practice this is `None` only for a frame built by
    /// hand.
    ///
    /// Kept because the encoding is evidence the decoding discards: two peers
    /// sending the same field can still disagree on how wide a varint they
    /// wrote it in, and the decoded form answers the same either way.
    pub raw: Option<&'a [u8]>,
}

/// A received control frame the connection refused, lifted out of whichever
/// draft's `ControlMessageRefused` event carried it. See
/// [`AnyClientEvent::refused_frame`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedFrame<'a> {
    /// The draft whose rules refused it.
    pub draft: DraftVersion,
    /// The stream it arrived on, or `None` for the control stream. Always
    /// `None` on drafts 07 through 15, which have no other stream for it.
    pub stream_id: Option<u64>,
    /// The framed wire bytes the refusal is about.
    pub raw: &'a [u8],
}
