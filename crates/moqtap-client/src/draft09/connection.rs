use std::future::{poll_fn, Future};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::Poll;

use bytes::{Buf, Bytes, BytesMut};

use crate::control::{ControlEndpoint, ControlPlane, PlaneError};
use crate::draft09::endpoint::{Endpoint, EndpointError, Role};
use crate::draft09::event::{ClientEvent, Direction, FetchObject, StreamKind, SubgroupObject};
use crate::draft09::observer::ConnectionObserver;
use crate::draft09::session::setup;
use crate::forwarding_preference::ObjectForwardingPreference;
use crate::park::{self, Kind, Park, Parked};
use crate::track_locations::{EndOfTrackForm, ObjectLocation, ObjectRole, TrackObjects};
use crate::transport::{RecvStream, SendStream, Transport, TransportError};
use moqtap_codec::dispatch::{
    AnyControlMessage, AnyDatagramHeader, AnyFetchHeader, AnySubgroupHeader,
};
use moqtap_codec::draft09::data_stream::{FetchObjectHeader, ObjectHeader};
use moqtap_codec::draft09::message::ControlMessage;
use moqtap_codec::error::CodecError;
use moqtap_codec::kvp::KeyValuePair;
use moqtap_codec::types::*;
use moqtap_codec::varint::VarInt;
use moqtap_codec::version::DraftVersion;

/// MoQT ALPN identifier (used by raw QUIC transport).
pub const MOQT_ALPN: &[u8] = b"moq-00";

/// Errors from the draft-09 connection layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectionError {
    /// Endpoint state machine error.
    #[error("endpoint error: {0}")]
    Endpoint(#[from] EndpointError),
    /// Wire codec error.
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    /// Transport-level error.
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    /// Variable-length integer decoding error.
    #[error("varint error: {0}")]
    VarInt(#[from] moqtap_codec::varint::VarIntError),
    /// Control stream was not opened.
    #[error("control stream not open")]
    NoControlStream,
    /// Stream ended before a complete message was read.
    #[error("unexpected end of stream")]
    UnexpectedEnd,
    /// Stream was finished by the peer.
    #[error("stream finished")]
    StreamFinished,
    /// Invalid server address string.
    #[error("invalid server address: {0}")]
    InvalidAddress(String),
    /// TLS configuration error.
    #[error("TLS config error: {0}")]
    TlsConfig(String),
    /// Data stream used out of order: an object before its header, or an
    /// Object ID that does not advance on the last one written. Also a data
    /// stream handed to a connection that did not accept it.
    #[error("data stream state error: {0}")]
    DataStreamState(&'static str),
    /// A control message this build decoded for draft-09 and then could not
    /// narrow to draft-09's own message type.
    ///
    /// Unreachable, and that is not the same as harmless. `read_control`
    /// decodes with this connection's own draft, so the `AnyControlMessage` it
    /// hands back can only carry this draft's variant — but the narrowing arm
    /// is compiled in every configuration anyway, under
    /// `#[allow(unreachable_patterns)]` rather than a `cfg` naming the other
    /// drafts, because such a list has to be edited in every draft
    /// module whenever a draft is added, and a copy that omits one leaves the
    /// match non-exhaustive.
    ///
    /// Spelled as `CodecError::UnknownMessageType(0)` it would not stay inert:
    /// every draft's
    /// [`codec_session_error_code`](Connection::codec_session_error_code)
    /// answers that variant `Some(PROTOCOL_VIOLATION)`. So the day the
    /// narrowing did fail, this build's own defect would reach a caller as *the
    /// peer sent a control message type this draft does not assign, and the
    /// session must be closed with a Protocol Violation* — carrying `0x00` as
    /// the codepoint that proved it. A conformance report reading that
    /// publishes a named, well-evidenced accusation against a relay for
    /// something no relay did.
    ///
    /// A variant of its own is what stops that.
    /// [`draft_specific_cause`](Connection::draft_specific_cause) answers it
    /// [`LocalRefusal`], the facade turns that into [`ErrorCause::Facade`], and
    /// nothing downstream can read a rule out of a cause that says nothing
    /// reached the wire. What is pinned is the consequence rather than the
    /// unreachability: nothing pins the arm's reachability, which is exactly
    /// why the consequence must not be an accusation.
    ///
    /// [`LocalRefusal`]: crate::above_codec_rules::DraftSpecificCause::LocalRefusal
    /// [`ErrorCause::Facade`]: crate::dispatch::ErrorCause::Facade
    #[error(
        "a control message decoded for draft-09 did not narrow to draft-09: a defect in this build, and evidence about nothing the peer did"
    )]
    ControlMessageNarrowing,
    /// A closure run on the endpoint, or an observer reporting a sent frame,
    /// panicked, and the session was closed with INTERNAL_ERROR. Every later
    /// call that can fail returns this.
    #[error("a panic inside the connection closed the session")]
    Poisoned,
    /// Another control read is in progress on this connection.
    ///
    /// One read at a time: two `recv_*` calls polled together on one
    /// connection, as two arms of one `select!`, always meet this.
    #[error("another control read is in progress on this connection")]
    ControlReadInProgress,
}

impl From<PlaneError> for ConnectionError {
    fn from(e: PlaneError) -> Self {
        match e {
            PlaneError::Poisoned => ConnectionError::Poisoned,
            PlaneError::ControlReadInProgress => ConnectionError::ControlReadInProgress,
            PlaneError::NoControlStream => ConnectionError::NoControlStream,
            PlaneError::Transport(e) => ConnectionError::Transport(e),
        }
    }
}

impl From<crate::transport::DialError> for ConnectionError {
    /// Maps a dial failure onto the variants this error already has, so a
    /// caller matches `InvalidAddress` or `TlsConfig`.
    ///
    /// A `LocalSocket` failure maps to `InvalidAddress`, which the facade reads
    /// as this side's failure
    /// ([`ErrorCause::Facade`](crate::dispatch::ErrorCause::Facade)). The dial
    /// phase stays on [`DialError::phase`](crate::transport::DialError::phase).
    fn from(e: crate::transport::DialError) -> Self {
        match e {
            // Two variants, one arm, deliberately — see above.
            crate::transport::DialError::InvalidAddress(s)
            | crate::transport::DialError::LocalSocket(s) => ConnectionError::InvalidAddress(s),
            crate::transport::DialError::TlsConfig(s) => ConnectionError::TlsConfig(s),
            crate::transport::DialError::Transport(e) => ConnectionError::Transport(e),
        }
    }
}

/// Transport type for the connection.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TransportType {
    /// Raw QUIC via quinn. The `addr` field should be `host:port`.
    Quic,
    /// WebTransport via wtransport. The `url` field is the WebTransport URL.
    WebTransport {
        /// The WebTransport endpoint URL (e.g., `https://host:port/path`).
        url: String,
    },
}

/// Configuration for a draft-09 MoQT client connection.
///
/// Build it with [`new`](Self::new), then set fields with the `with_` methods
/// or by assignment.
#[non_exhaustive]
pub struct ClientConfig {
    /// Additional draft versions to offer in CLIENT_SETUP (draft-09 is always
    /// offered first).
    pub additional_versions: Vec<DraftVersion>,
    /// The transport type (QUIC or WebTransport).
    pub transport: TransportType,
    /// Whether to skip TLS certificate verification (for testing).
    pub skip_cert_verification: bool,
    /// Custom CA certificates to trust (DER-encoded).
    pub ca_certs: Vec<Vec<u8>>,
    /// Setup parameters to include in CLIENT_SETUP (e.g., auth tokens).
    pub setup_parameters: Vec<moqtap_codec::kvp::KeyValuePair>,
}

impl ClientConfig {
    /// A configuration for `transport`, verifying certificates and with every
    /// other field empty.
    pub const fn new(transport: TransportType) -> Self {
        Self {
            additional_versions: Vec::new(),
            transport,
            skip_cert_verification: false,
            ca_certs: Vec::new(),
            setup_parameters: Vec::new(),
        }
    }

    /// This configuration with [`additional_versions`](Self::additional_versions) set.
    #[must_use]
    pub fn with_additional_versions(mut self, additional_versions: Vec<DraftVersion>) -> Self {
        self.additional_versions = additional_versions;
        self
    }

    /// This configuration with [`transport`](Self::transport) set.
    #[must_use]
    pub fn with_transport(mut self, transport: TransportType) -> Self {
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
    pub fn with_setup_parameters(
        mut self,
        setup_parameters: Vec<moqtap_codec::kvp::KeyValuePair>,
    ) -> Self {
        self.setup_parameters = setup_parameters;
        self
    }

    /// Returns the MoQT version varints for the CLIENT_SETUP message.
    /// Draft-09 first, then any additional versions.
    pub fn supported_versions(&self) -> Vec<VarInt> {
        let mut versions = vec![DraftVersion::Draft09.version_varint()];
        for v in &self.additional_versions {
            let varint = v.version_varint();
            if !versions.contains(&varint) {
                versions.push(varint);
            }
        }
        versions
    }

    /// Returns the ALPN protocol identifiers for the transport.
    pub fn alpn(&self) -> Vec<Vec<u8>> {
        match &self.transport {
            TransportType::Quic => vec![DraftVersion::Draft09.quic_alpn().to_vec()],
            TransportType::WebTransport { .. } => vec![b"h3".to_vec()],
        }
    }
}

/// A framed writer for a send stream. Handles MoQT length-prefixed framing.
///
/// A data stream from [`Connection::open_subgroup_stream`] or
/// [`Connection::open_fetch_stream`] is reset with code 0x1 when it is dropped
/// before [`Self::finish`] or [`Self::reset`] ends it. A stream built with
/// [`Self::new`] sends a FIN when dropped.
pub struct FramedSendStream {
    inner: SendStream,
    /// The last Object ID written on this subgroup stream, once one has been.
    ///
    /// `None` before the first object; the outer `Option` is `None` until a
    /// subgroup header has been written, which is what makes an object sent
    /// before its header answerable rather than unframed bytes.
    subgroup_objects: Option<Option<u64>>,
    /// Whether `finish` or `reset` has ended the stream.
    ended: bool,
    /// Whether dropping the stream before it ended resets it.
    reset_on_drop: bool,
}

/// The code a data stream dropped unfinished is reset with.
///
/// Draft-09 assigns no code for resetting a stream. 0x1 is the value
/// draft-11 Section 9.4.3 later assigns to Cancelled, so a dropped data stream
/// is reset with the same code on every draft.
const DATA_STREAM_CANCELLED: u64 = 0x1;

/// Resets a data stream dropped before `finish` or `reset` ended it.
///
/// draft-09 Section 8.4.2: "If a sender closes the stream before delivering all
/// such objects to the QUIC stream, it MUST use a RESET_STREAM or
/// RESET_STREAM_AT [I-D.draft-ietf-quic-reliable-stream-reset] frame."
/// A fetch stream ended by a FIN would instead say its unsent objects were
/// omitted: draft-09 Section 7.7, "If there are gaps between Objects, the
/// publisher omits them from the fetch response. All omitted objects have
/// status Object Does Not Exist."
impl Drop for FramedSendStream {
    fn drop(&mut self) {
        if self.reset_on_drop {
            self.abandon(DATA_STREAM_CANCELLED);
        }
    }
}

impl FramedSendStream {
    /// Create a new framed send stream.
    pub fn new(inner: SendStream) -> Self {
        Self { inner, subgroup_objects: None, ended: false, reset_on_drop: false }
    }

    /// [`Self::new`] for a data stream, which [`DATA_STREAM_CANCELLED`] resets
    /// if it is dropped before it ended.
    fn data(inner: SendStream) -> Self {
        let mut stream = Self::new(inner);
        stream.reset_on_drop = true;
        stream
    }

    /// Get the transport-level stream ID.
    pub fn stream_id(&self) -> u64 {
        self.inner.stream_id()
    }

    /// Write a control message to the stream with type+length framing.
    /// Returns the raw bytes that were written (for event capture).
    pub async fn write_control(
        &mut self,
        msg: &AnyControlMessage,
    ) -> Result<Vec<u8>, ConnectionError> {
        let mut buf = Vec::new();
        msg.encode(&mut buf)?;
        self.inner.write_all(&buf).await?;
        Ok(buf)
    }

    /// Write a subgroup stream header. Also opens the Object ID bookkeeping
    /// [`FramedSendStream::write_subgroup_object`] holds the stream to.
    ///
    /// Written through the checked encoder, which on this draft refuses
    /// nothing: SUBGROUP_HEADER has one shape here, every field goes out every
    /// time, and no type byte selects between them. The drafts with a header
    /// type table do need the refusal, and every draft's writer makes the same
    /// checked call, so no draft can be the one that skips it.
    pub async fn write_subgroup_header(
        &mut self,
        header: &AnySubgroupHeader,
    ) -> Result<(), ConnectionError> {
        let mut buf = Vec::new();
        header.encode_stream_checked(&mut buf)?;
        self.inner.write_all(&buf).await?;
        self.subgroup_objects = Some(None);
        Ok(())
    }

    /// Write a fetch response header.
    pub async fn write_fetch_header(
        &mut self,
        header: &AnyFetchHeader,
    ) -> Result<(), ConnectionError> {
        let mut buf = Vec::new();
        header.encode_stream(&mut buf);
        self.inner.write_all(&buf).await?;
        Ok(())
    }

    /// Append a draft-09 subgroup object (header + payload) to the stream.
    ///
    /// Section 8.4.1: "A publisher MUST NOT send an Object on a stream if its
    /// Object ID is less than a previously sent Object ID within a given group
    /// in that stream." A subgroup stream carries one group, so the Object IDs
    /// written here are exactly the ones that sentence compares, and the
    /// comparison needs the object before - which no per-header check can see.
    /// The state advances only once the object has been written, so declining to
    /// write an object leaves the next one measured against the last one kept.
    ///
    /// An equal Object ID is refused as well as a smaller one. The draft's own
    /// sentence forbids only "less than", but an Object ID names an Object
    /// within a Group: writing one twice on a stream describes the same Object
    /// with two different payloads, and a reader has no way to choose. The
    /// dispatch-level writer in the codec draws the line in the same place, and
    /// two writers that disagreed about it would be worse than either answer.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::DataStreamState`] if no subgroup header has been
    /// written yet, or if `object` does not advance past the last one written.
    pub async fn write_subgroup_object(
        &mut self,
        object: &SubgroupObject,
    ) -> Result<(), ConnectionError> {
        let previous = self
            .subgroup_objects
            .as_mut()
            .ok_or(ConnectionError::DataStreamState("subgroup header not written yet"))?;
        let object_id = object.header.object_id.into_inner();
        if matches!(*previous, Some(prev) if object_id <= prev) {
            return Err(ConnectionError::DataStreamState(
                "object id does not advance on the last one written to this stream",
            ));
        }
        // The declared length comes from the payload rather than from the
        // caller's field: a header that disagrees with the bytes beside it
        // desynchronises every object after it on the stream, and nothing
        // downstream can recover.
        let mut header = object.header.clone();
        header.payload_length = VarInt::from_usize(object.payload.len());
        let mut buf = Vec::new();
        header.encode_checked(&mut buf)?;
        buf.extend_from_slice(&object.payload);
        self.inner.write_all(&buf).await?;
        *previous = Some(object_id);
        Ok(())
    }

    /// Append a draft-09 fetch object (header + payload) to the stream.
    pub async fn write_fetch_object(
        &mut self,
        object: &FetchObject,
    ) -> Result<(), ConnectionError> {
        // The declared length comes from the payload rather than from the
        // caller's field: a header that disagrees with the bytes beside it
        // desynchronises every object after it on the stream, and nothing
        // downstream can recover.
        let mut header = object.header.clone();
        header.payload_length = VarInt::from_usize(object.payload.len());
        let mut buf = Vec::new();
        header.encode_checked(&mut buf)?;
        buf.extend_from_slice(&object.payload);
        self.inner.write_all(&buf).await?;
        Ok(())
    }

    /// Finish the stream (send FIN).
    pub async fn finish(&mut self) -> Result<(), ConnectionError> {
        self.inner.finish()?;
        self.ended = true;
        Ok(())
    }

    /// Reset the stream with `code`, telling the peer transmission was
    /// abandoned rather than completed.
    ///
    /// A stream built with [`Self::new`] sends a FIN when dropped, which claims
    /// it ended cleanly; this is the only way to say the opposite. A data
    /// stream from `open_subgroup_stream` or `open_fetch_stream` is reset on
    /// drop unless it was finished. See [`SendStream::reset`].
    pub fn reset(&mut self, code: u64) -> Result<(), ConnectionError> {
        self.inner.reset(code)?;
        self.ended = true;
        Ok(())
    }

    /// Reset with `code` unless the stream was already finished or reset: a
    /// reset after FIN can cut off the retransmission of a complete stream.
    fn abandon(&mut self, code: u64) {
        if !self.ended {
            let _ = self.reset(code);
        }
    }
}

/// What an Object Status makes of an object, for Section 8.1.1.1's table.
///
/// `None` is Normal and not "no status": a datagram carrying a payload has no
/// status field at all, and an object with a payload is an ordinary object.
fn object_role(status: Option<u64>) -> ObjectRole {
    match status {
        None | Some(0x0) => ObjectRole::Produced,
        // 0x4, end of Track and Group: its Group ID names the track's last
        // group, so it may equal the largest seen.
        Some(0x4) => ObjectRole::EndsTrack(Some(EndOfTrackForm::LastGroup)),
        // 0x5, end of Track: its Group ID names the group *after* the last, so
        // it may not.
        Some(0x5) => ObjectRole::EndsTrack(Some(EndOfTrackForm::PastLastGroup)),
        // Every other status is a statement about objects rather than one of
        // them. Two of them name an Object ID one past the largest on purpose,
        // so counting one as produced would refuse the end-of-track object the
        // draft goes on to define.
        _ => ObjectRole::Neither,
    }
}

/// The read of the peer's SETUP, reporting what its control stream holds as
/// [`ClientEvent::SetupUnread`] when dropped unless disarmed: on a failed
/// read that refused no frame, and when the handshake future is dropped
/// mid-read.
struct SetupRead<'a> {
    recv: &'a mut FramedRecvStream,
    observer: Option<&'a dyn ConnectionObserver>,
    /// The longest control message payload the read accepts.
    payload_limit: usize,
}

impl SetupRead<'_> {
    /// The longest type and Length fields before a payload: an 8-byte type
    /// varint and an 8-byte Length varint.
    const FIELDS: usize = 16;

    fn disarm(mut self) {
        self.observer = None;
    }
}

impl Drop for SetupRead<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let Some(obs) = self.observer else { return };
        let buf = &self.recv.buf;
        if !buf.is_empty() {
            let cap = self.payload_limit.saturating_add(Self::FIELDS);
            let raw = buf[..buf.len().min(cap)].to_vec();
            obs.on_event_owned(ClientEvent::SetupUnread { raw });
        }
    }
}

/// A framed reader for a recv stream. Handles MoQT varint-length decoding.
pub struct FramedRecvStream {
    inner: RecvStream,
    buf: BytesMut,
    /// The record this stream's objects are measured against, and the Group ID
    /// its header named.
    ///
    /// One group for the whole stream: a subgroup header names it once and no
    /// object header repeats it. `None` on a stream that was never given one —
    /// a stream for an alias no live binding names, and every stream built
    /// outside [`Connection::accept_subgroup_stream`] — and on such a stream
    /// the objects are read without being measured against the track at all.
    tracking: Option<(TrackObjects, u64)>,
    /// The code of a reset the peer sent, returned again by every later read.
    reset: Option<u64>,
    /// The bytes of the last control frame a capturing read refused.
    refused: Option<Vec<u8>>,
}

impl FramedRecvStream {
    /// Create a new framed receive stream.
    pub fn new(inner: RecvStream) -> Self {
        Self {
            inner,
            buf: BytesMut::with_capacity(4096),
            tracking: None,
            reset: None,
            refused: None,
        }
    }

    /// Measure this stream's objects against `objects`, all of them in `group`.
    ///
    /// Called by [`Connection::accept_subgroup_stream`] once the header has been
    /// read, which is the only point at which both the track and the group are
    /// known.
    fn measure_objects_against(&mut self, objects: TrackObjects, group: u64) {
        self.tracking = Some((objects, group));
    }

    /// The bytes of the control frame the last capturing read refused.
    pub(crate) fn take_refused(&mut self) -> Option<Vec<u8>> {
        self.refused.take()
    }

    /// Keep the first `len` buffered bytes as a refused frame when the read is
    /// capturing, and hand `err` back.
    fn refuse(&mut self, capture_raw: bool, len: usize, err: ConnectionError) -> ConnectionError {
        if capture_raw {
            self.refused = Some(self.buf[..len].to_vec());
        }
        err
    }

    /// Record or judge one object this stream carried.
    ///
    /// The whole of Section 8.1.1.1's rule that a single header cannot settle: the
    /// object's Group ID is the stream's, its Object ID is its own, and what
    /// they are measured against is everything the track has carried on any
    /// stream.
    fn note_subgroup_object(&self, header: &ObjectHeader) -> Result<(), ConnectionError> {
        let Some((objects, group)) = &self.tracking else { return Ok(()) };
        let at = ObjectLocation { group: *group, object: header.object_id.into_inner() };
        objects.note(at, object_role(Some(header.object_status as u64))).map_err(|placement| {
            ConnectionError::Endpoint(EndpointError::EndOfTrackOutOfPlace {
                alias: objects.alias(),
                group: at.group,
                object: at.object,
                placement,
            })
        })
    }

    /// Get the transport-level stream ID.
    pub fn stream_id(&self) -> u64 {
        self.inner.stream_id()
    }

    /// Read more data from the stream into the internal buffer.
    async fn fill(&mut self) -> Result<bool, ConnectionError> {
        // quinn reports a reset once, then reads the stream as ended.
        if let Some(code) = self.reset {
            return Err(ConnectionError::Transport(TransportError::StreamReset(code)));
        }
        let mut tmp = [0u8; 4096];
        match self.inner.read(&mut tmp).await {
            Ok(Some(n)) => {
                self.buf.extend_from_slice(&tmp[..n]);
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) => {
                if let TransportError::StreamReset(code) = e {
                    self.reset = Some(code);
                }
                Err(ConnectionError::Transport(e))
            }
        }
    }

    /// Ensure at least `n` bytes are available in the buffer.
    async fn ensure(&mut self, n: usize) -> Result<(), ConnectionError> {
        while self.buf.len() < n {
            if !self.fill().await? {
                return Err(ConnectionError::UnexpectedEnd);
            }
        }
        Ok(())
    }

    /// Read a control message from the stream.
    ///
    /// When `capture_raw` is true, the returned tuple includes a clone of the
    /// framed wire bytes (for observer emission). When false, the second
    /// element is `None` and the payload clone is skipped.
    pub async fn read_control(
        &mut self,
        capture_raw: bool,
    ) -> Result<(AnyControlMessage, Option<Vec<u8>>), ConnectionError> {
        self.refused = None;
        // Read type ID varint
        self.ensure(1).await?;
        let type_len = varint_len(self.buf[0]);
        self.ensure(type_len).await?;

        let mut cursor = &self.buf[..type_len];
        if let Err(e) = VarInt::decode(&mut cursor) {
            return Err(self.refuse(capture_raw, type_len, e.into()));
        }

        // Draft-09 uses varint length framing.
        self.ensure(type_len + 1).await?;
        let payload_len_start = type_len;
        let payload_len_varint_len = varint_len(self.buf[payload_len_start]);
        self.ensure(type_len + payload_len_varint_len).await?;
        let header_len = type_len + payload_len_varint_len;
        let mut cursor = &self.buf[payload_len_start..header_len];
        let payload_len = match VarInt::decode(&mut cursor) {
            Ok(length) => length.into_inner() as usize,
            Err(e) => return Err(self.refuse(capture_raw, header_len, e.into())),
        };
        let len_field_size = payload_len_varint_len;

        // Read full payload
        let total = type_len + len_field_size + payload_len;
        self.ensure(total).await?;

        // Capture raw bytes only if requested (observer attached).
        let raw = capture_raw.then(|| self.buf[..total].to_vec());

        // Now decode the whole message using the draft-09 dispatcher
        let mut frame = &self.buf[..total];
        let msg = match AnyControlMessage::decode(DraftVersion::Draft09, &mut frame) {
            Ok(msg) => msg,
            Err(e) => return Err(self.refuse(capture_raw, total, e.into())),
        };
        self.buf.advance(total);
        Ok((msg, raw))
    }

    /// Read a subgroup stream header.
    pub async fn read_subgroup_header(&mut self) -> Result<AnySubgroupHeader, ConnectionError> {
        self.ensure(1).await?;
        loop {
            let mut cursor = &self.buf[..];
            match AnySubgroupHeader::decode_stream(DraftVersion::Draft09, &mut cursor) {
                Ok(header) => {
                    let consumed = self.buf.len() - cursor.remaining();
                    self.buf.advance(consumed);
                    return Ok(header);
                }
                Err(e) if e.is_incomplete() => {
                    if !self.fill().await? {
                        return Err(ConnectionError::UnexpectedEnd);
                    }
                }
                Err(e) => return Err(ConnectionError::Codec(e)),
            }
        }
    }

    /// Read a fetch response header.
    pub async fn read_fetch_header(&mut self) -> Result<AnyFetchHeader, ConnectionError> {
        self.ensure(1).await?;
        loop {
            let mut cursor = &self.buf[..];
            match AnyFetchHeader::decode_stream(DraftVersion::Draft09, &mut cursor) {
                Ok(header) => {
                    let consumed = self.buf.len() - cursor.remaining();
                    self.buf.advance(consumed);
                    return Ok(header);
                }
                Err(e) if e.is_incomplete() => {
                    if !self.fill().await? {
                        return Err(ConnectionError::UnexpectedEnd);
                    }
                }
                Err(e) => return Err(ConnectionError::Codec(e)),
            }
        }
    }

    /// Read the next draft-09 subgroup object (header + payload). Since
    /// draft-09 subgroup objects are stateless, this does not require any
    /// prior header-decoding state.
    pub async fn read_subgroup_object(&mut self) -> Result<SubgroupObject, ConnectionError> {
        loop {
            let mut cursor = &self.buf[..];
            match ObjectHeader::decode(&mut cursor) {
                Ok(header) => {
                    let header_consumed = self.buf.len() - cursor.remaining();
                    let payload_len = header.payload_length.into_inner() as usize;
                    let total = header_consumed + payload_len;
                    if self.buf.len() < total {
                        if !self.fill().await? {
                            return Err(ConnectionError::UnexpectedEnd);
                        }
                        continue;
                    }
                    let payload = self.buf[header_consumed..total].to_vec();
                    self.buf.advance(total);
                    self.note_subgroup_object(&header)?;
                    return Ok(SubgroupObject { header, payload });
                }
                Err(e) if e.is_incomplete() => {
                    if !self.fill().await? {
                        return Err(ConnectionError::UnexpectedEnd);
                    }
                }
                Err(e) => return Err(ConnectionError::Codec(e)),
            }
        }
    }

    /// Read the next draft-09 fetch object (header + payload).
    pub async fn read_fetch_object(&mut self) -> Result<FetchObject, ConnectionError> {
        loop {
            let mut cursor = &self.buf[..];
            match FetchObjectHeader::decode(&mut cursor) {
                Ok(header) => {
                    let header_consumed = self.buf.len() - cursor.remaining();
                    let payload_len = header.payload_length.into_inner() as usize;
                    let total = header_consumed + payload_len;
                    if self.buf.len() < total {
                        if !self.fill().await? {
                            return Err(ConnectionError::UnexpectedEnd);
                        }
                        continue;
                    }
                    let payload = self.buf[header_consumed..total].to_vec();
                    self.buf.advance(total);
                    return Ok(FetchObject { header, payload });
                }
                Err(e) if e.is_incomplete() => {
                    if !self.fill().await? {
                        return Err(ConnectionError::UnexpectedEnd);
                    }
                }
                Err(e) => return Err(ConnectionError::Codec(e)),
            }
        }
    }
}

/// A live draft-09 MoQT connection over QUIC or WebTransport.
///
/// Every method takes `&self`, and the connection is `Send + Sync`: share it
/// with an `Arc` and read control, accept data and make requests from as
/// many tasks as you like. Nothing reads the wire unless a method is called.
pub struct Connection {
    transport: Transport,
    /// The endpoint, the control stream and the observer.
    control: Arc<ControlPlane<Endpoint>>,
    /// Tells the [`IncomingDataStream`]s this connection accepted from another's.
    id: usize,
    /// Unidirectional streams taken off the transport and not yet handed out.
    park: Park<FramedRecvStream>,
    /// The arrival stamp the next stream taken off the transport gets.
    arrivals: AtomicUsize,
    /// The server's half of the setup handshake, kept whole.
    ///
    /// The endpoint acts on the parameters it recognises and retains none of
    /// them, and which parameters a server sends — in what order, with what
    /// values — is the sharpest thing a session says about the implementation
    /// behind it.
    server_setup: AnyControlMessage,
    /// The framed wire bytes of [`Self::server_setup`].
    server_setup_raw: Option<Vec<u8>>,
}

impl Connection {
    /// Connect to a draft-09 MoQT server as a client.
    pub async fn connect(addr: &str, config: ClientConfig) -> Result<Self, ConnectionError> {
        // PATH is for native QUIC only, and the transport is known here and
        // nowhere further in. Refusing before dialling means a session that
        // the server would close on sight is never opened.
        setup::validate_client_path_transport(
            &config.setup_parameters,
            matches!(config.transport, TransportType::WebTransport { .. }),
        )
        .map_err(EndpointError::from)?;

        let transport = match &config.transport {
            TransportType::Quic => Self::connect_quic(addr, &config).await?,
            TransportType::WebTransport { url } => {
                let url = url.clone();
                Self::connect_webtransport(&url, &config).await?
            }
        };

        Self::adopt(transport, config).await
    }

    /// Run the MoQT setup handshake over a transport somebody else established.
    ///
    /// For choosing the draft from what the server selected: dial once through
    /// [`crate::transport::dial_quic`] offering every ALPN, then bring the
    /// connection to the module its answer names. [`Self::connect`] cannot do
    /// this — it derives its single ALPN from the draft it was given.
    ///
    /// `config.draft` must match this module. The transport is adopted as
    /// given; nothing here re-checks the ALPN it was negotiated with.
    pub async fn adopt(
        transport: Transport,
        config: ClientConfig,
    ) -> Result<Self, ConnectionError> {
        Self::adopt_offering(transport, config, None).await
    }

    /// [`Self::adopt`], offering exactly `versions` in CLIENT_SETUP.
    ///
    /// `None` offers what `config` implies, which is what [`Self::adopt`]
    /// passes. `Some` replaces the list outright, and takes raw varints rather
    /// than [`DraftVersion`]s because the reason to reach for this is to offer
    /// a version no draft assigns — which an enum of drafts cannot name.
    ///
    /// A server MUST answer with a version the client offered and MUST
    /// otherwise close the session; from draft-11 the code for that is
    /// `VERSION_NEGOTIATION_FAILED` (0x15). How a relay spells the refusal is
    /// a conformance measurement, and offering a version deliberately outside
    /// the negotiable set is the only way to ask for it.
    pub async fn adopt_offering(
        transport: Transport,
        config: ClientConfig,
        versions: Option<Vec<VarInt>>,
    ) -> Result<Self, ConnectionError> {
        Self::adopt_with(transport, config, versions, None).await
    }

    /// [`Self::adopt`] with `observer` attached before the handshake.
    ///
    /// The SETUP this side sends is reported as it is written, and a SETUP from
    /// the peer that this side refuses as [`ClientEvent::ControlMessageRefused`].
    /// A read of the peer's SETUP that ends without one reports what had
    /// arrived as [`ClientEvent::SetupUnread`].
    /// [`Self::set_observer`] after `adopt` sees the same handshake events, but
    /// only once the handshake has succeeded.
    pub async fn adopt_observed(
        transport: Transport,
        config: ClientConfig,
        observer: Box<dyn ConnectionObserver>,
    ) -> Result<Self, ConnectionError> {
        Self::adopt_with(transport, config, None, Some(observer)).await
    }

    /// [`Self::adopt_offering`] with `observer` attached before the handshake,
    /// as [`Self::adopt_observed`].
    pub async fn adopt_offering_observed(
        transport: Transport,
        config: ClientConfig,
        versions: Option<Vec<VarInt>>,
        observer: Box<dyn ConnectionObserver>,
    ) -> Result<Self, ConnectionError> {
        Self::adopt_with(transport, config, versions, Some(observer)).await
    }

    /// [`Self::adopt_offering`], reporting to `observer` from the first byte
    /// written.
    pub(crate) async fn adopt_with(
        transport: Transport,
        config: ClientConfig,
        versions: Option<Vec<VarInt>>,
        observer: Option<Box<dyn ConnectionObserver>>,
    ) -> Result<Self, ConnectionError> {
        let observer: Option<Arc<dyn ConnectionObserver>> = observer.map(Arc::from);
        // PATH is for native QUIC only, and the transport is known here and
        // nowhere further in. Refusing before dialling means a session that
        // the server would close on sight is never opened.
        setup::validate_client_path_transport(
            &config.setup_parameters,
            matches!(config.transport, TransportType::WebTransport { .. }),
        )
        .map_err(EndpointError::from)?;

        // Open bidirectional control stream
        let (mut control_send, recv) = transport.open_bi().await?;
        let mut control_recv = FramedRecvStream::new(recv);

        // Perform setup handshake
        let mut endpoint = Endpoint::new(Role::Client);
        endpoint.connect()?;
        let setup_msg = endpoint.send_client_setup(
            versions.unwrap_or_else(|| config.supported_versions()),
            config.setup_parameters.clone(),
        )?;
        let any_setup = AnyControlMessage::Draft09(setup_msg);
        let mut raw_setup = Vec::new();
        any_setup.encode(&mut raw_setup)?;
        control_send.write_all(&raw_setup).await?;
        // Reported as written, so a peer that never answers still leaves it
        // observed.
        if let Some(obs) = &observer {
            obs.on_event_owned(ClientEvent::ControlMessage {
                direction: Direction::Send,
                message: any_setup.clone(),
                raw: Some(raw_setup.clone()),
            });
        }

        let setup_read = SetupRead {
            recv: &mut control_recv,
            observer: observer.as_deref(),
            payload_limit: moqtap_codec::error::MAX_MESSAGE_LENGTH,
        };
        let (server_setup, raw_server_setup) = match setup_read.recv.read_control(true).await {
            Ok(read) => {
                setup_read.disarm();
                read
            }
            Err(e) => {
                if let Some(obs) = &observer {
                    if let Some(event) = Self::refused_event(&e, setup_read.recv.take_refused()) {
                        setup_read.disarm();
                        obs.on_event_owned(event);
                    }
                }
                return Err(e);
            }
        };
        match &server_setup {
            AnyControlMessage::Draft09(ControlMessage::ServerSetup(ref ss)) => {
                if let Err(e) = endpoint.receive_server_setup(ss) {
                    let err = ConnectionError::from(e);
                    Self::refuse_setup(observer.as_deref(), &err, &server_setup, &raw_server_setup);
                    return Err(err);
                }
            }
            _ => {
                // The peer's first control message is not its SERVER_SETUP.
                // refused_event skips NotActive, a non-peer fault, so report it here.
                if let Some(obs) = &observer {
                    obs.on_event_owned(ClientEvent::ControlMessage {
                        direction: Direction::Receive,
                        message: server_setup.clone(),
                        raw: raw_server_setup.clone(),
                    });
                    if let Some(raw) = raw_server_setup {
                        obs.on_event_owned(ClientEvent::ControlMessageRefused { raw });
                    }
                }
                return Err(ConnectionError::Endpoint(EndpointError::NotActive));
            }
        }

        let mut pending_events = Vec::with_capacity(3);
        pending_events.push(ClientEvent::ControlMessage {
            direction: Direction::Send,
            message: any_setup,
            raw: Some(raw_setup),
        });
        pending_events.push(ClientEvent::ControlMessage {
            direction: Direction::Receive,
            message: server_setup.clone(),
            raw: raw_server_setup.clone(),
        });
        if let Some(v) = endpoint.negotiated_version() {
            pending_events.push(ClientEvent::SetupComplete { negotiated_version: v.into_inner() });
        }

        if let Some(obs) = &observer {
            // The SETUP this side sent was reported as it was written.
            for event in pending_events.drain(..).skip(1) {
                obs.on_event_owned(event);
            }
        }

        let control = Arc::new(ControlPlane::new(
            endpoint,
            control_send,
            control_recv,
            (),
            transport.clone_handle(),
            observer,
            pending_events,
        ));
        Ok(Self {
            transport,
            control,
            id: NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed),
            park: Park::default(),
            arrivals: AtomicUsize::new(0),
            server_setup,
            server_setup_raw: raw_server_setup,
        })
    }

    /// Establish a raw QUIC connection.
    ///
    /// Offers this draft's ALPN alone; [`crate::transport::dial_quic`] holds the
    /// TLS and endpoint setup.
    async fn connect_quic(addr: &str, config: &ClientConfig) -> Result<Transport, ConnectionError> {
        let (transport, _negotiated) = crate::transport::dial_quic(
            addr,
            &crate::transport::QuicDialOptions {
                skip_cert_verification: config.skip_cert_verification,
                ca_certs: config.ca_certs.clone(),
                ..crate::transport::QuicDialOptions::new(config.alpn())
            },
        )
        .await?;
        Ok(transport)
    }

    /// Establish a WebTransport connection.
    ///
    /// [`crate::transport::dial_webtransport`] holds the TLS and endpoint
    /// setup, exactly as `connect_quic` above defers its own. That is not
    /// only deduplication: both dials hand the same `QuicDialOptions` to the
    /// same config constructor in `transport::quic`, so the bundled roots and
    /// `config.ca_certs` are what each of them trusts and one relay gets one
    /// verdict whichever transport carries it. Settling trust at this call site
    /// instead — from `wtransport`'s own builder settings, or from a second
    /// config of this draft's own — puts the decision in two places, and a
    /// caller's private CA then reaches only the dials whose call site
    /// installed it.
    #[cfg(feature = "webtransport")]
    async fn connect_webtransport(
        url: &str,
        config: &ClientConfig,
    ) -> Result<Transport, ConnectionError> {
        Ok(crate::transport::dial_webtransport(
            url,
            &crate::transport::QuicDialOptions {
                skip_cert_verification: config.skip_cert_verification,
                ca_certs: config.ca_certs.clone(),
                ..crate::transport::QuicDialOptions::new(config.alpn())
            },
        )
        .await?)
    }

    /// Stub for when the webtransport feature is not enabled.
    #[cfg(not(feature = "webtransport"))]
    async fn connect_webtransport(
        _url: &str,
        _config: &ClientConfig,
    ) -> Result<Transport, ConnectionError> {
        Err(ConnectionError::Transport(TransportError::Connect(
            "webtransport feature not enabled".into(),
        )))
    }

    // ── Observer ───────────────────────────────────────────────

    /// Attach an observer, replacing any attached before. Handshake events
    /// from `connect()` are replayed to the first observer attached, in
    /// arrival order, before this returns.
    ///
    /// Every report but one is made with no lock of this connection's held,
    /// so the observer may call [`Self::clear_observer`] or
    /// [`Self::with_endpoint`]. The exception is a sent frame: it is reported
    /// under the control writer's lock, just before its first byte is offered
    /// to the transport, so that callback must not flush the control stream
    /// or close the connection.
    pub fn set_observer(&self, observer: Arc<dyn ConnectionObserver>) {
        self.control.set_observer(observer);
    }

    /// Remove the observer.
    pub fn clear_observer(&self) {
        self.control.clear_observer();
    }

    /// How the QUIC connection was closed, once it has been. See
    /// [`TransportClose`](crate::transport::TransportClose).
    pub fn transport_close(&self) -> Option<crate::transport::TransportClose> {
        self.transport.transport_close()
    }

    /// The smallest round-trip time seen on this path, ignoring ack delay.
    /// `None` until the peer has acknowledged a packet.
    pub fn min_rtt(&self) -> Option<std::time::Duration> {
        self.transport.min_rtt()
    }

    /// Emit an event to the observer, if one is attached.
    fn emit(&self, event: ClientEvent) {
        self.control.emit(event);
    }

    /// The [`ClientEvent::ControlMessageRefused`] for `raw`, when `err` refuses
    /// what the peer sent: the decoder refused it, or it broke a rule
    /// [`EndpointError::fault`] or [`Self::draft_specific_cause`] lays on the
    /// peer.
    fn refused_event(err: &ConnectionError, raw: Option<Vec<u8>>) -> Option<ClientEvent> {
        use crate::above_codec_rules::{DraftSpecificCause, EndpointFault};
        let peers = match err {
            ConnectionError::Codec(_) | ConnectionError::VarInt(_) => true,
            ConnectionError::Endpoint(e) => matches!(e.fault(), EndpointFault::Peer(_)),
            other => matches!(
                Self::draft_specific_cause(other),
                Some(DraftSpecificCause::PeerViolation { .. } | DraftSpecificCause::Codec { .. })
            ),
        };
        let raw = raw.filter(|_| peers)?;
        Some(ClientEvent::ControlMessageRefused { raw })
    }

    /// Report a peer's SETUP the handshake refused to an observer attached
    /// before it: the message as received, then the refusal.
    fn refuse_setup(
        observer: Option<&dyn ConnectionObserver>,
        err: &ConnectionError,
        setup: &AnyControlMessage,
        raw: &Option<Vec<u8>>,
    ) {
        let Some(obs) = observer else { return };
        obs.on_event_owned(ClientEvent::ControlMessage {
            direction: Direction::Receive,
            message: setup.clone(),
            raw: raw.clone(),
        });
        if let Some(event) = Self::refused_event(err, raw.clone()) {
            obs.on_event_owned(event);
        }
    }

    // ── Control message I/O ─────────────────────────────────

    /// Send a control message on the control stream.
    ///
    /// The message is queued at once, behind any queued before it, and this
    /// waits until it has been written. Dropped before then, the message
    /// stays queued and the next call that flushes writes it.
    pub async fn send_control(&self, msg: &ControlMessage) -> Result<(), ConnectionError> {
        let seq = self.control.push(msg.clone())?;
        self.control.flushed(seq).await
    }

    /// Read the next control message from the control stream, without
    /// dispatching it to the endpoint.
    ///
    /// One control read at a time: a second one started while this is
    /// pending fails with [`ConnectionError::ControlReadInProgress`]. Dropped
    /// mid-frame, it loses nothing: the next read returns the whole frame.
    /// Queued control messages are written while it waits.
    pub async fn recv_control(&self) -> Result<ControlMessage, ConnectionError> {
        self.control.read_undispatched().await
    }

    /// Read and dispatch the next incoming control message through the endpoint
    /// state machine. Returns the decoded message for inspection.
    ///
    /// One control read at a time, cancel-safe and writing queued messages
    /// while it waits, as [`Self::recv_control`].
    pub async fn recv_and_dispatch(&self) -> Result<ControlMessage, ConnectionError> {
        self.control.read(|ep, msg| ep.receive_message(msg.clone())).await.map(|(msg, ())| msg)
    }

    /// Run an endpoint call that builds a request and queue its message, in
    /// one step, without waiting for the write.
    ///
    /// The caller holds what `f` returns, a Request ID for instance, before
    /// anything awaits. The message is written by the next call that flushes:
    /// [`Self::flush_control`], a request, a control read, or an accept.
    pub fn queue_request<T>(
        &self,
        f: impl FnOnce(&mut Endpoint) -> Result<(T, ControlMessage), EndpointError>,
    ) -> Result<T, ConnectionError> {
        self.control.request(f).map(|(value, _)| value)
    }

    /// [`Self::queue_request`] for an endpoint call that returns only the
    /// message, as [`Endpoint::send_subscribe_ok`] and [`Endpoint::unsubscribe`] do.
    pub fn queue<F>(&self, f: F) -> Result<(), ConnectionError>
    where
        F: FnOnce(&mut Endpoint) -> Result<ControlMessage, EndpointError>,
    {
        self.control.answer(f).map(|_| ())
    }

    /// Wait until every control message queued before this call has been
    /// written.
    pub async fn flush_control(&self) -> Result<(), ConnectionError> {
        self.control.flushed_all().await
    }

    /// Raise the peer's request ceiling to `ceiling` with MAX_SUBSCRIBE_ID.
    ///
    /// The endpoint refuses a ceiling that does not increase, and nothing is
    /// written when it does.
    pub async fn grant_requests(&self, ceiling: VarInt) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| ep.send_max_subscribe_id(ceiling))?;
        self.control.flushed(seq).await
    }

    // ── Subscribe flow ──────────────────────────────────────
    /// The lowest Track Alias no live subscription on this connection holds.
    ///
    /// This draft makes the Track Alias the subscriber's to choose, so
    /// [`Self::subscribe`] takes one and every later-era caller has nothing to
    /// pass. See
    /// [`Endpoint::next_free_track_alias`](crate::draft09::endpoint::Endpoint::next_free_track_alias)
    /// for why the value is read off the endpoint rather than asked of the
    /// caller, and why picking one here stays correct alongside a caller that
    /// picks its own.
    pub fn next_free_track_alias(&self) -> VarInt {
        self.control.with_recovered(|ep| ep.next_free_track_alias())
    }

    /// Send a SUBSCRIBE and return the allocated subscribe ID.
    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe(
        &self,
        track_alias: VarInt,
        track_namespace: TrackNamespace,
        track_name: Vec<u8>,
        subscriber_priority: u8,
        group_order: GroupOrder,
        filter_type: FilterType,
    ) -> Result<VarInt, ConnectionError> {
        let (sub_id, seq) = self.control.request(|ep| {
            ep.subscribe(
                track_alias,
                track_namespace,
                track_name,
                subscriber_priority,
                group_order,
                filter_type,
            )
        })?;
        self.control.flushed(seq).await?;
        Ok(sub_id)
    }

    /// Send a SUBSCRIBE for a range of the track and return the allocated ID.
    ///
    /// The Filter Type comes from the arguments, so the message cannot name a
    /// filter whose fields it does not carry.
    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe_range(
        &self,
        track_alias: VarInt,
        track_namespace: TrackNamespace,
        track_name: Vec<u8>,
        subscriber_priority: u8,
        group_order: GroupOrder,
        start_location: Location,
        end_group: Option<VarInt>,
    ) -> Result<VarInt, ConnectionError> {
        let (sub_id, seq) = self.control.request(|ep| {
            ep.subscribe_range(
                track_alias,
                track_namespace,
                track_name,
                subscriber_priority,
                group_order,
                start_location,
                end_group,
            )
        })?;
        self.control.flushed(seq).await?;
        Ok(sub_id)
    }

    /// Send an UNSUBSCRIBE for the given subscribe ID.
    pub async fn unsubscribe(&self, subscribe_id: VarInt) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| ep.unsubscribe(subscribe_id))?;
        self.control.flushed(seq).await
    }

    /// Accept a subscription the peer opened, sending SUBSCRIBE_OK.
    ///
    /// `largest_location` is the largest object published on the track, and
    /// `None` when none has been.
    pub async fn subscribe_ok(
        &self,
        subscribe_id: VarInt,
        expires: VarInt,
        group_order: GroupOrder,
        largest_location: Option<Location>,
        parameters: Vec<KeyValuePair>,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| {
            ep.send_subscribe_ok(subscribe_id, expires, group_order, largest_location, parameters)
        })?;
        self.control.flushed(seq).await
    }

    /// Reject a subscription the peer opened, sending SUBSCRIBE_ERROR.
    ///
    /// The Track Alias travels back with the refusal: under the 'Retry Track
    /// Alias' code it is the alias the peer should try again with, and under
    /// any other code it is ignored.
    pub async fn subscribe_error(
        &self,
        subscribe_id: VarInt,
        error_code: VarInt,
        reason_phrase: Vec<u8>,
        track_alias: VarInt,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| {
            ep.send_subscribe_error(subscribe_id, error_code, reason_phrase, track_alias)
        })?;
        self.control.flushed(seq).await
    }

    /// End a subscription this endpoint accepted, sending SUBSCRIBE_DONE.
    pub async fn subscribe_done(
        &self,
        subscribe_id: VarInt,
        status_code: VarInt,
        stream_count: VarInt,
        reason_phrase: Vec<u8>,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| {
            ep.send_subscribe_done(subscribe_id, status_code, stream_count, reason_phrase)
        })?;
        self.control.flushed(seq).await
    }

    // ── Fetch flow ──────────────────────────────────────────

    /// Send a FETCH and return the allocated subscribe ID.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch(
        &self,
        track_namespace: TrackNamespace,
        track_name: Vec<u8>,
        subscriber_priority: u8,
        group_order: GroupOrder,
        start_group: VarInt,
        start_object: VarInt,
        end_group: VarInt,
        end_object: VarInt,
    ) -> Result<VarInt, ConnectionError> {
        let (sub_id, seq) = self.control.request(|ep| {
            ep.fetch(
                track_namespace,
                track_name,
                subscriber_priority,
                group_order,
                start_group,
                start_object,
                end_group,
                end_object,
            )
        })?;
        self.control.flushed(seq).await?;
        Ok(sub_id)
    }

    /// Send a Joining Fetch and return the allocated subscribe ID.
    ///
    /// `preceding_group_offset` counts groups back from the live edge of the
    /// subscription it names rather than naming a group of its own. Section
    /// 7.7.1 has the publisher compute "Fetch StartGroup: Subscribe Largest
    /// Group - Preceding Group Offset", so 0 asks for the current group and
    /// nothing before it.
    ///
    /// This draft draws one joining kind, at Fetch Type 0x2, so there is
    /// nothing here for a caller to choose between and nothing to choose
    /// wrongly.
    pub async fn joining_fetch(
        &self,
        subscriber_priority: u8,
        group_order: GroupOrder,
        joining_subscribe_id: VarInt,
        preceding_group_offset: VarInt,
    ) -> Result<VarInt, ConnectionError> {
        let (sub_id, seq) = self.control.request(|ep| {
            ep.joining_fetch(
                subscriber_priority,
                group_order,
                joining_subscribe_id,
                preceding_group_offset,
            )
        })?;
        self.control.flushed(seq).await?;
        Ok(sub_id)
    }

    /// Send a FETCH_CANCEL for the given subscribe ID.
    pub async fn fetch_cancel(&self, subscribe_id: VarInt) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| ep.fetch_cancel(subscribe_id))?;
        self.control.flushed(seq).await
    }

    /// Accept a fetch the peer opened, sending FETCH_OK.
    ///
    /// The endpoint refuses a Joining Fetch naming a subscription this session
    /// cannot join and refuses a second answer to one FETCH, so nothing is
    /// written on the wire when it does either.
    pub async fn fetch_ok(
        &self,
        subscribe_id: VarInt,
        group_order: GroupOrder,
        end_of_track: u8,
        largest_group_id: VarInt,
        largest_object_id: VarInt,
        parameters: Vec<KeyValuePair>,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| {
            ep.send_fetch_ok(
                subscribe_id,
                group_order,
                end_of_track,
                largest_group_id,
                largest_object_id,
                parameters,
            )
        })?;
        self.control.flushed(seq).await
    }

    /// Refuse a fetch the peer opened, sending FETCH_ERROR.
    ///
    /// The endpoint refuses a second answer to one FETCH, so nothing is
    /// written on the wire when it does.
    pub async fn fetch_error(
        &self,
        subscribe_id: VarInt,
        error_code: VarInt,
        reason_phrase: Vec<u8>,
    ) -> Result<(), ConnectionError> {
        let seq = self
            .control
            .answer(|ep| ep.send_fetch_error(subscribe_id, error_code, reason_phrase))?;
        self.control.flushed(seq).await
    }

    // ── Namespace flows ─────────────────────────────────────

    /// Send a SUBSCRIBE_ANNOUNCES.
    pub async fn subscribe_announces(
        &self,
        track_namespace_prefix: TrackNamespace,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| ep.subscribe_announces(track_namespace_prefix))?;
        self.control.flushed(seq).await
    }

    /// Accept a namespace subscription the peer made, sending SUBSCRIBE_ANNOUNCES_OK.
    ///
    /// The endpoint refuses a second answer to one SUBSCRIBE_ANNOUNCES, so nothing is
    /// written on the wire when it does.
    pub async fn subscribe_announces_ok(
        &self,
        track_namespace_prefix: TrackNamespace,
    ) -> Result<(), ConnectionError> {
        let seq =
            self.control.answer(|ep| ep.send_subscribe_announces_ok(track_namespace_prefix))?;
        self.control.flushed(seq).await
    }

    /// Refuse a namespace subscription the peer made, sending SUBSCRIBE_ANNOUNCES_ERROR.
    ///
    /// The other half of the same sentence: one answer, and this is the other
    /// one it can be.
    pub async fn subscribe_announces_error(
        &self,
        track_namespace_prefix: TrackNamespace,
        error_code: VarInt,
        reason_phrase: Vec<u8>,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| {
            ep.send_subscribe_announces_error(track_namespace_prefix, error_code, reason_phrase)
        })?;
        self.control.flushed(seq).await
    }

    /// Send an ANNOUNCE.
    pub async fn announce(&self, track_namespace: TrackNamespace) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| ep.announce(track_namespace))?;
        self.control.flushed(seq).await
    }

    /// Send an UNANNOUNCE.
    pub async fn unannounce(&self, track_namespace: TrackNamespace) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| ep.unannounce(track_namespace))?;
        self.control.flushed(seq).await
    }

    /// Accept an announcement the peer made, sending ANNOUNCE_OK.
    ///
    /// The endpoint refuses a second answer to one ANNOUNCE, so nothing is
    /// written on the wire when it does.
    pub async fn announce_ok(
        &self,
        track_namespace: TrackNamespace,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| ep.send_announce_ok(track_namespace))?;
        self.control.flushed(seq).await
    }

    /// Refuse an announcement the peer made, sending ANNOUNCE_ERROR.
    ///
    /// The other half of the same sentence: one answer, and this is the other
    /// one it can be.
    pub async fn announce_error(
        &self,
        track_namespace: TrackNamespace,
        error_code: VarInt,
        reason_phrase: Vec<u8>,
    ) -> Result<(), ConnectionError> {
        let seq = self
            .control
            .answer(|ep| ep.send_announce_error(track_namespace, error_code, reason_phrase))?;
        self.control.flushed(seq).await
    }

    /// Revoke an acceptance, sending ANNOUNCE_CANCEL.
    ///
    /// The endpoint refuses one for an announcement it never accepted, so
    /// nothing is written on the wire when it does.
    pub async fn announce_cancel(
        &self,
        track_namespace: TrackNamespace,
        error_code: VarInt,
        reason_phrase: Vec<u8>,
    ) -> Result<(), ConnectionError> {
        let seq = self
            .control
            .answer(|ep| ep.announce_cancel(track_namespace, error_code, reason_phrase))?;
        self.control.flushed(seq).await
    }
    // ── Track Status flow ────────────────────────────────────

    /// Send a TRACK_STATUS_REQUEST.
    pub async fn track_status_request(
        &self,
        track_namespace: TrackNamespace,
        track_name: Vec<u8>,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| ep.track_status_request(track_namespace, track_name))?;
        self.control.flushed(seq).await
    }

    /// Answer a TRACK_STATUS_REQUEST the peer sent, sending TRACK_STATUS.
    ///
    /// The endpoint refuses a second answer to one request, so nothing is
    /// written on the wire when it does.
    pub async fn track_status(
        &self,
        track_namespace: TrackNamespace,
        track_name: Vec<u8>,
        status_code: VarInt,
        last_group_id: VarInt,
        last_object_id: VarInt,
    ) -> Result<(), ConnectionError> {
        let seq = self.control.answer(|ep| {
            ep.send_track_status(
                track_namespace,
                track_name,
                status_code,
                last_group_id,
                last_object_id,
            )
        })?;
        self.control.flushed(seq).await
    }

    // ── Data streams ────────────────────────────────────────

    /// Open a new unidirectional stream for sending subgroup data.
    ///
    /// End it with [`FramedSendStream::finish`]; dropping it unfinished resets
    /// it with code 0x1.
    pub async fn open_subgroup_stream(
        &self,
        header: &AnySubgroupHeader,
    ) -> Result<FramedSendStream, ConnectionError> {
        // Before the stream is opened: the Original Publisher is who the rule
        // binds, so a header that would mix this track's framing is refused
        // here rather than written and answered by the peer.
        self.control.with(|ep| {
            ep.note_object_forwarding_preference(
                header.track_alias(),
                ObjectForwardingPreference::Subgroup,
            )
        })??;
        let framed = self
            .control
            .driving(async {
                let send = self.transport.open_uni().await?;
                let mut framed = FramedSendStream::data(send);
                framed.write_subgroup_header(header).await?;
                Ok::<_, ConnectionError>(framed)
            })
            .await?;
        let sid = framed.stream_id();
        self.emit(ClientEvent::StreamOpened {
            direction: Direction::Send,
            stream_kind: StreamKind::Subgroup,
            stream_id: sid,
        });
        self.emit(ClientEvent::DataStreamHeader {
            stream_id: sid,
            direction: Direction::Send,
            header: header.clone(),
        });
        Ok(framed)
    }

    /// Open a new unidirectional stream for sending a FETCH's objects.
    ///
    /// The objects answering a FETCH do not go on the request's own stream:
    /// they go on a unidirectional stream of their own, which opens with a
    /// FETCH_HEADER naming the request they belong to. This writes that header
    /// and hands back the stream, the same way
    /// [`open_subgroup_stream`](Self::open_subgroup_stream) does for a
    /// subgroup.
    ///
    /// The caller owns the stream that comes back. Nothing here remembers
    /// which request it belongs to, so an endpoint serving several fetches at
    /// once keeps its own map from Request ID to stream.
    ///
    /// End it with [`FramedSendStream::finish`]; dropping it unfinished resets
    /// it with code 0x1.
    pub async fn open_fetch_stream(
        &self,
        header: &AnyFetchHeader,
    ) -> Result<FramedSendStream, ConnectionError> {
        let framed = self
            .control
            .driving(async {
                let send = self.transport.open_uni().await?;
                let mut framed = FramedSendStream::data(send);
                framed.write_fetch_header(header).await?;
                Ok::<_, ConnectionError>(framed)
            })
            .await?;
        let sid = framed.stream_id();
        self.emit(ClientEvent::StreamOpened {
            direction: Direction::Send,
            stream_kind: StreamKind::Fetch,
            stream_id: sid,
        });
        Ok(framed)
    }

    /// Accept the next unidirectional stream and read its fetch header.
    ///
    /// [`accept_subgroup_stream`](Self::accept_subgroup_stream)'s twin. The two
    /// are separate because the header decides how every object after it is
    /// framed, so a caller has to know which it is expecting before the first
    /// byte is read.
    ///
    /// Objects come off the returned stream with
    /// [`FramedRecvStream::read_fetch_object`].
    ///
    /// Streams given to [`set_aside_fetch_stream`](Self::set_aside_fetch_stream)
    /// or put back by another accept come first, earliest arrival first. A
    /// stream that is not a FETCH_HEADER stream is set aside for the other
    /// accepts, and this waits for the next one. Such a stream stays parked
    /// until another accept takes it, so a caller that runs only this accept
    /// never sees it, and this one stalls while the peer sends only those.
    ///
    /// Cancel-safe: dropped before it returns, it puts the stream it was
    /// reading back for the next accept. Queued control messages are written
    /// while it waits.
    pub async fn accept_fetch_stream(
        &self,
    ) -> Result<(AnyFetchHeader, FramedRecvStream), ConnectionError> {
        self.control
            .driving(async {
                loop {
                    let mut held = self.next_uni(park::FETCH).await?;
                    if held.kind() == Kind::Unread {
                        match held.stream().peek_stream_type().await {
                            Ok(FETCH_STREAM_TYPE) => held.set_kind(Kind::Fetch),
                            Ok(_) => {
                                held.set_kind(Kind::Data);
                                continue;
                            }
                            Err(e) => {
                                drop(held.release());
                                return Err(e);
                            }
                        }
                    }
                    let header = held.stream().read_fetch_header().await;
                    let Parked { stream, .. } = held.release();
                    return Ok(self.took_in_fetch(header?, stream));
                }
            })
            .await
    }

    /// Read the header of a stream [`accept_data_stream`](Self::accept_data_stream)
    /// returned and take it in as a fetch stream.
    ///
    /// What [`accept_fetch_stream`](Self::accept_fetch_stream) does once it has a
    /// stream, with the same events and errors, whether or not
    /// [`IncomingDataStream::read_header`] was called first. A stream another
    /// connection accepted is refused with [`ConnectionError::DataStreamState`]
    /// and dropped.
    pub async fn adopt_fetch_stream(
        &self,
        stream: IncomingDataStream,
    ) -> Result<(AnyFetchHeader, FramedRecvStream), ConnectionError> {
        let framed = self.own(stream)?.1;
        self.take_in_fetch(framed).await
    }

    /// [`adopt_fetch_stream`](Self::adopt_fetch_stream) once the stream is known
    /// to be this connection's.
    async fn take_in_fetch(
        &self,
        mut framed: FramedRecvStream,
    ) -> Result<(AnyFetchHeader, FramedRecvStream), ConnectionError> {
        let header = framed.read_fetch_header().await?;
        Ok(self.took_in_fetch(header, framed))
    }

    /// What taking in a fetch stream does once its header is read.
    fn took_in_fetch(
        &self,
        header: AnyFetchHeader,
        framed: FramedRecvStream,
    ) -> (AnyFetchHeader, FramedRecvStream) {
        let sid = framed.stream_id();
        self.emit(ClientEvent::StreamOpened {
            direction: Direction::Receive,
            stream_kind: StreamKind::Fetch,
            stream_id: sid,
        });
        self.emit(ClientEvent::FetchStreamHeader {
            stream_id: sid,
            direction: Direction::Receive,
            header: header.clone(),
        });
        // A fetch header goes out as `FetchStreamHeader`; `DataStreamHeader`
        // carries an `AnySubgroupHeader` and cannot express one. What
        // `accept_subgroup_stream` does beyond this - the forwarding-preference
        // note, the object measurement - is about a subgroup and has no
        // counterpart on a fetch stream.
        (header, framed)
    }

    /// The stream inside `stream`, with its arrival stamp, refused unless this
    /// connection accepted it.
    fn own(
        &self,
        stream: IncomingDataStream,
    ) -> Result<(usize, FramedRecvStream), ConnectionError> {
        if stream.connection == self.id {
            Ok((stream.arrival, stream.framed))
        } else {
            Err(ConnectionError::DataStreamState("the stream is from another connection"))
        }
    }

    /// Accept the next unidirectional data stream without reading from it.
    ///
    /// Returns as soon as the transport hands the stream over, so a stream whose
    /// header is late holds up no stream accepted after it. Read its header with
    /// [`IncomingDataStream::read_header`], in its own task if need be, then
    /// pass it to [`adopt_subgroup_stream`](Self::adopt_subgroup_stream) or
    /// [`adopt_fetch_stream`](Self::adopt_fetch_stream), or set a fetch stream
    /// aside for [`accept_fetch_stream`](Self::accept_fetch_stream) with
    /// [`set_aside_fetch_stream`](Self::set_aside_fetch_stream).
    ///
    /// Streams another accept put back come first, earliest arrival first. A
    /// stream given to `set_aside_fetch_stream` is not handed out again.
    ///
    /// Cancel-safe, and writes queued control messages while it waits.
    pub async fn accept_data_stream(&self) -> Result<IncomingDataStream, ConnectionError> {
        let held = self.control.driving(self.next_uni(park::DATA_STREAM)).await?;
        let Parked { stamp, stream, .. } = held.release();
        Ok(IncomingDataStream { framed: stream, connection: self.id, arrival: stamp })
    }

    /// The next stream an accept that hands out `kinds` may take: the
    /// earliest parked one, or else the transport's next, stamped. A stream
    /// another accept puts back while this waits on the transport is seen at
    /// once.
    async fn next_uni(
        &self,
        kinds: &[Kind],
    ) -> Result<park::Held<'_, FramedRecvStream>, ConnectionError> {
        let waiter = self.park.waiter();
        let mut accept = pin!(self.transport.accept_uni());
        poll_fn(|cx| {
            waiter.register(cx.waker());
            if let Some(parked) = self.park.take(kinds) {
                return Poll::Ready(Ok(self.park.hold(parked)));
            }
            match accept.as_mut().poll(cx) {
                Poll::Ready(Ok(recv)) => {
                    let stamp = self.arrivals.fetch_add(1, Ordering::Relaxed);
                    let stream = FramedRecvStream::new(recv);
                    Poll::Ready(Ok(self.park.hold(Parked { stamp, kind: Kind::Unread, stream })))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    /// Queue a stream [`accept_data_stream`](Self::accept_data_stream) returned for
    /// [`accept_fetch_stream`](Self::accept_fetch_stream), which hands the streams
    /// set aside out in arrival order, before any stream it accepts itself.
    /// [`accept_data_stream`](Self::accept_data_stream) never hands it out again.
    ///
    /// A stream another connection accepted is refused with
    /// [`ConnectionError::DataStreamState`] and dropped.
    pub fn set_aside_fetch_stream(
        &self,
        stream: IncomingDataStream,
    ) -> Result<(), ConnectionError> {
        let (stamp, stream) = self.own(stream)?;
        self.park.insert(Parked { stamp, kind: Kind::SetAside, stream });
        Ok(())
    }

    /// Accept an incoming unidirectional data stream and read its subgroup
    /// header.
    ///
    /// Streams another accept put back come first, earliest arrival first. A
    /// FETCH_HEADER stream is never read as a subgroup: it is set aside for
    /// [`accept_fetch_stream`](Self::accept_fetch_stream), and this waits for
    /// the next stream. A fetch stream stays parked until a fetch accept takes
    /// it, so a caller that runs only this accept never sees it, and this one
    /// stalls while the peer sends only fetch streams.
    ///
    /// Cancel-safe: dropped before it returns, it puts the stream it was
    /// reading back for the next accept. Queued control messages are written
    /// while it waits.
    pub async fn accept_subgroup_stream(
        &self,
    ) -> Result<(AnySubgroupHeader, FramedRecvStream), ConnectionError> {
        self.control
            .driving(async {
                loop {
                    let mut held = self.next_uni(park::SUBGROUP).await?;
                    match held.stream().peek_stream_type().await {
                        Ok(FETCH_STREAM_TYPE) => held.set_kind(Kind::Fetch),
                        Ok(_) => {
                            held.set_kind(Kind::Data);
                            let header = held.stream().read_subgroup_header().await;
                            let Parked { stream, .. } = held.release();
                            return self.took_in_subgroup(header?, stream);
                        }
                        Err(e) => {
                            drop(held.release());
                            return Err(e);
                        }
                    }
                }
            })
            .await
    }

    /// Read the header of a stream [`accept_data_stream`](Self::accept_data_stream)
    /// returned and take it in as a subgroup stream.
    ///
    /// What [`accept_subgroup_stream`](Self::accept_subgroup_stream) does once it
    /// has a stream, with the same events and errors, whether or not
    /// [`IncomingDataStream::read_header`] was called first. A stream another
    /// connection accepted is refused with [`ConnectionError::DataStreamState`]
    /// and dropped.
    pub async fn adopt_subgroup_stream(
        &self,
        stream: IncomingDataStream,
    ) -> Result<(AnySubgroupHeader, FramedRecvStream), ConnectionError> {
        let framed = self.own(stream)?.1;
        self.take_in_subgroup(framed).await
    }

    /// [`adopt_subgroup_stream`](Self::adopt_subgroup_stream) once the stream is known
    /// to be this connection's.
    async fn take_in_subgroup(
        &self,
        mut framed: FramedRecvStream,
    ) -> Result<(AnySubgroupHeader, FramedRecvStream), ConnectionError> {
        let header = framed.read_subgroup_header().await?;
        self.took_in_subgroup(header, framed)
    }

    /// What taking in a subgroup stream does once its header is read.
    fn took_in_subgroup(
        &self,
        header: AnySubgroupHeader,
        mut framed: FramedRecvStream,
    ) -> Result<(AnySubgroupHeader, FramedRecvStream), ConnectionError> {
        let sid = framed.stream_id();
        self.emit(ClientEvent::StreamOpened {
            direction: Direction::Receive,
            stream_kind: StreamKind::Subgroup,
            stream_id: sid,
        });
        self.emit(ClientEvent::DataStreamHeader {
            stream_id: sid,
            direction: Direction::Receive,
            header: header.clone(),
        });
        // Every object on a subgroup stream has the Subgroup preference, so
        // the header settles the track's framing before a single object is
        // read. The track is resolved here and not inside the stream: it takes
        // the endpoint's alias table, which a stream handle has no way back
        // to. Both in one call, so the alias names one track for both.
        let alias = header.track_alias();
        let (noted, objects) = self.control.with(|ep| {
            let noted =
                ep.note_object_forwarding_preference(alias, ObjectForwardingPreference::Subgroup);
            (noted, ep.track_objects(alias))
        })?;
        noted?;
        if let Some(objects) = objects {
            framed.measure_objects_against(objects, header.group_id());
        }
        Ok((header, framed))
    }

    /// Send an object via datagram.
    ///
    /// The header goes through `AnyDatagramHeader::encode`, which refuses a
    /// header whose Object Status the framing it names cannot carry. Such a
    /// header errors here and nothing is sent, rather than going out as an
    /// ordinary payload datagram with the status quietly dropped.
    pub fn send_datagram(
        &self,
        header: &AnyDatagramHeader,
        payload: &[u8],
    ) -> Result<(), ConnectionError> {
        // Before anything is encoded, for the reason `open_subgroup_stream`
        // gives.
        self.control.with(|ep| {
            ep.note_object_forwarding_preference(
                header.meta().track_alias,
                ObjectForwardingPreference::Datagram,
            )
        })??;
        let mut buf = Vec::new();
        header.encode(&mut buf)?;
        buf.extend_from_slice(payload);
        self.emit(ClientEvent::DatagramReceived {
            direction: Direction::Send,
            header: header.clone(),
            payload_len: payload.len(),
        });
        self.transport.send_datagram(bytes::Bytes::from(buf))?;
        Ok(())
    }

    /// Receive a datagram and decode its header.
    ///
    /// Cancel-safe, and writes queued control messages while it waits.
    pub async fn recv_datagram(&self) -> Result<(AnyDatagramHeader, Bytes), ConnectionError> {
        let data = self.control.driving(self.transport.recv_datagram()).await?;
        let mut cursor = &data[..];
        let header = AnyDatagramHeader::decode(DraftVersion::Draft09, &mut cursor)?;
        let consumed = data.len() - cursor.len();
        let payload = data.slice(consumed..);
        self.emit(ClientEvent::DatagramReceived {
            direction: Direction::Receive,
            header: header.clone(),
            payload_len: payload.len(),
        });
        // A datagram is the other framing, and it settles the track's just as a
        // subgroup header does.
        self.control.with(|ep| {
            ep.note_object_forwarding_preference(
                header.meta().track_alias,
                ObjectForwardingPreference::Datagram,
            )
        })??;
        // A datagram is a whole object, so the connection can measure it
        // without help from the caller.
        let meta = header.meta();
        self.control.with(|ep| {
            ep.note_received_object(
                meta.track_alias,
                ObjectLocation { group: meta.group_id, object: meta.object_id },
                object_role(meta.status),
            )
        })??;
        Ok((header, payload))
    }

    // ── Accessors ───────────────────────────────────────────

    /// Run `f` on the endpoint state machine and return what it returns.
    ///
    /// `f` runs under the connection's lock, so it cannot await and nothing
    /// it borrows outlives it. It must not call a method of this connection
    /// that reaches the endpoint or the control stream: that panics. If an
    /// earlier closure panicked, the session is already closed and `f` sees
    /// the endpoint as that panic left it.
    pub fn with_endpoint<R>(&self, f: impl FnOnce(&Endpoint) -> R) -> R {
        self.control.with_recovered(|ep| f(ep))
    }

    /// [`Self::with_endpoint`] with mutable access. A message `f` builds is
    /// not sent: use [`Self::queue`] or [`Self::queue_request`] for that.
    pub fn with_endpoint_mut<R>(&self, f: impl FnOnce(&mut Endpoint) -> R) -> R {
        self.control.with_recovered(f)
    }

    /// The SETUP message the server answered the handshake with.
    ///
    /// `SERVER_SETUP` through draft-16, the server's half of the unified
    /// `SETUP` from draft-17. [`AnyControlMessage::fields`] renders it under
    /// this draft's own parameter names, in the order they arrived.
    pub fn server_setup(&self) -> &AnyControlMessage {
        &self.server_setup
    }

    /// The framed wire bytes of [`Self::server_setup`], as they arrived.
    ///
    /// Kept beside the decoded form because the encoding is evidence the
    /// decoding discards: two relays sending the same parameter can still
    /// disagree on how wide a varint they wrote it in.
    pub fn server_setup_raw(&self) -> Option<&[u8]> {
        self.server_setup_raw.as_deref()
    }

    /// Get the negotiated MoQT version.
    pub fn negotiated_version(&self) -> Option<VarInt> {
        self.control.with_recovered(|ep| ep.negotiated_version())
    }

    /// Which of this draft's *own* `ConnectionError` variants this error is,
    /// and which kind of thing it says.
    ///
    /// Draft-09 adds none. Every variant of its [`ConnectionError`] is one of the
    /// ten every draft carries, and [`AnyConnectionError`] classifies those
    /// itself — so `None` here is this draft's answer rather than a stub, and it
    /// stays right for exactly as long as that list does.
    ///
    /// Matched exhaustively, with no wildcard arm and deliberately so: a
    /// variant added to this draft's error type has to arrive here as a compile
    /// error, beside the doc comment that quotes the sentence it enforces,
    /// rather than as a silent [`ErrorCause::Unclassified`] in the facade.
    ///
    /// [`AnyConnectionError`]: crate::dispatch::AnyConnectionError
    /// [`ErrorCause::Unclassified`]: crate::dispatch::ErrorCause::Unclassified
    pub fn draft_specific_cause(
        err: &ConnectionError,
    ) -> Option<crate::above_codec_rules::DraftSpecificCause> {
        match err {
            ConnectionError::Endpoint(_)
            | ConnectionError::Codec(_)
            | ConnectionError::Transport(_)
            | ConnectionError::VarInt(_)
            | ConnectionError::NoControlStream
            | ConnectionError::UnexpectedEnd
            | ConnectionError::StreamFinished
            | ConnectionError::InvalidAddress(_)
            | ConnectionError::TlsConfig(_)
            | ConnectionError::DataStreamState(_) => None,
            // This side's state, not the peer's: a closure that panicked, or a
            // second read started while one was in progress.
            ConnectionError::Poisoned | ConnectionError::ControlReadInProgress => {
                Some(crate::above_codec_rules::DraftSpecificCause::LocalRefusal)
            }
            // This build decoding a message and then failing to narrow it to
            // its own draft. Nothing reached the wire and no peer is
            // implicated, which is the whole reason it is not
            // `ConnectionError::Codec`: under that name it would carry
            // `Some(PROTOCOL_VIOLATION)` out of `codec_session_error_code` and
            // publish a relay for this build's defect. See the variant's own
            // doc.
            ConnectionError::ControlMessageNarrowing => {
                Some(crate::above_codec_rules::DraftSpecificCause::LocalRefusal)
            }
        }
    }

    /// The code to close the session with when a message could not be decoded
    /// because the peer broke a rule draft-09 answers with a close.
    ///
    /// Every variant listed here comes from a sentence in this draft that names
    /// the consequence, and the list is per draft: answering a bound this draft
    /// does not state would close a session over traffic a conforming peer may
    /// send.
    ///
    ///   - Track Namespace tuple size: "If an endpoint receives a Track
    ///     Namespace tuple with an N of 0 or more than 32, it MUST close the
    ///     session with a Protocol Violation." Note the lower bound — an empty
    ///     tuple is refused here, where drafts 17 and later permit one.
    ///   - Duplicate parameters, a SHOULD rather than a MUST: "Receivers SHOULD
    ///     check that there are no duplicate parameters and close the session as
    ///     a 'Protocol Violation' if found." Unqualified on this draft, where
    ///     later ones exempt a repeat the message authorizes.
    ///   - Unknown control message type: "An endpoint that receives an unknown
    ///     message type MUST close the session."
    ///   - End of Track at a non-zero Object ID, Section 8.1.1.1: "An object
    ///     with this status that has a Group ID less than or equal to any other
    ///     Group ID, or an Object ID other than zero, is a protocol error, and
    ///     the receiver MUST terminate the session." This one arrives on a data
    ///     stream, so [`Connection::close_for_data_stream`] is what carries it.
    ///   - A parameter whose value does not match the length its type implies —
    ///     the one rule here that is **not** answered with a Protocol Violation:
    ///     "the receiver MUST terminate the session with error code 'Parameter
    ///     Length Mismatch'."
    ///
    /// **Not** the Full Track Name maximum, the Track Namespace byte cap, the
    /// zero-length namespace field, or the parameter value maximum. Those enter
    /// the specification at drafts 11 and 16 and this draft states none of them.
    ///
    /// **Not** [`CodecError::UnexpectedEnd`] either, which reports no rule at
    /// all: the reader raises it whenever a message is still arriving, and
    /// `read_control` loops on it. Closing over it would end a session on an
    /// ordinary short read.
    ///
    /// **Not** the key-value pair serialization rule. Drafts 11 and later
    /// require a close with KEY_VALUE_FORMATTING_ERROR when a value does not
    /// match the serialization its Type defines; this draft has no Key-Value
    /// Pair at all. What it states instead is the Parameter Length Mismatch
    /// rule above, over the Parameter framing it has in its place.
    ///
    /// **Not** the unknown Message Parameter rule, which enters at draft-16 and
    /// requires a close for a Message Parameter type the negotiated version does
    /// not define. This draft states nothing of the kind, and its parameters are
    /// not Key-Value-Pairs at all.
    ///
    /// `None` for everything else, including [`CodecError::InvalidField`]. That
    /// variant is shared by a dozen unrelated malformations, only some of which
    /// the draft answers with a close, so a session cannot be ended on it
    /// without ending sessions the draft does not ask to be ended. Splitting it
    /// is the way to bring the rest of those rules under this function; widening
    /// the match is not.
    pub fn codec_session_error_code(
        err: &CodecError,
    ) -> Option<moqtap_codec::draft09::error_codes::SessionErrorCode> {
        use moqtap_codec::draft09::error_codes::SessionErrorCode;
        use moqtap_codec::kvp::KvpError;
        match err {
            // The declared Length disagreeing with the fields, which every
            // draft answers with a close. Drafts 07 through 10 name no code for
            // it, so it takes the one their other unnamed rules take.
            CodecError::ControlMessageLengthMismatch { .. } => {
                Some(SessionErrorCode::ProtocolViolation)
            }
            CodecError::InvalidNamespaceTupleSize(_)
            | CodecError::DuplicateParameter(_)
            | CodecError::UnknownMessageType(_)
            | CodecError::EndOfTrackObjectId(_) => Some(SessionErrorCode::ProtocolViolation),
            // A Content Exists field that is neither zero nor one,
            // Section 7.15: "Any other value is a protocol error and
            // MUST terminate the session with a Protocol Violation".
            CodecError::InvalidContentExists { .. } => Some(SessionErrorCode::ProtocolViolation),
            CodecError::ParameterLengthMismatch(_) => {
                Some(SessionErrorCode::ParameterLengthMismatch)
            }
            // An unknown data-plane type, Section 8: "An endpoint that
            // receives an unknown stream or datagram type MUST close the
            // session." One sentence covering two tables, which is why both
            // variants sit here.
            CodecError::UnknownStreamType(_) | CodecError::UnknownDatagramType(_) => {
                Some(SessionErrorCode::ProtocolViolation)
            }
            // Everything this draft does not answer, named rather than swept up
            // by a wildcard. The arm is exhaustive deliberately: a new
            // `CodecError` variant will not compile until it has been placed on
            // one side or the other, on this draft, which is the decision a `_`
            // arm makes silently and invisibly in every draft module at once.
            //
            // Adding one variant to `CodecError` produces an `E0004` in every
            // draft module that matches it exhaustively, each naming the
            // variant that has nowhere to go. That is the whole mechanism.
            //
            // The nesting stops at `VarInt`, whose variants report how the bytes
            // ran out rather than a rule an endpoint states, so there is nothing
            // in it for a draft to answer. `Kvp` is spelled out because it does
            // carry one.
            // Not `InvalidForward`: draft-09 has no Forward field. Not
            // `ParameterValueOutOfRange`: no parameter this draft defines
            // restricts its value's range. Both arrive with drafts above.
            CodecError::InvalidForward { .. }
            | CodecError::ParameterValueOutOfRange { .. }
            | CodecError::UnexpectedEnd
            | CodecError::MessageTooLong(_)
            | CodecError::VarInt(_)
            | CodecError::InvalidField
            | CodecError::EmptyNamespaceField
            | CodecError::TrackNameTooLong
            | CodecError::InvalidRange(..)
            | CodecError::KeyDeltaOverflow(..)
            // Not `TrackPropertyValueOutOfRange`: this draft has neither
            // namespace the variant is about. Draft-16 opens an extension header
            // registry with value rules of its own, and draft-17 renames it to
            // the Track Property registry. Before that, everything with a
            // restricted range is either a message field or a Message Parameter.
            | CodecError::TrackPropertyValueOutOfRange { .. }
            | CodecError::ParametersOutOfOrder(..)
            | CodecError::ObjectIdOverflow(..)
            | CodecError::ExtensionsOnNonExistentObject(_)
            | CodecError::InvalidRequiredRequestIdDelta(..)
            | CodecError::InvalidStreamTypeValue { .. }
            | CodecError::InvalidDatagramTypeValue { .. }
            | CodecError::ReasonPhraseTooLong
            | CodecError::GoAwayUriTooLong
            | CodecError::KeyValueFormatting { .. }
            | CodecError::UnknownMessageParameter(_)
            // Not `ParameterOutOfScope`: this draft states the scope rule and
            // answers it the other way. Section 7.1.1 Version Specific Parameters: "Each
            // version-specific parameter definition indicates the message types in which it can
            // appear. If it appears in some other type of message, it MUST be
            // ignored." The codec carries such a parameter on this draft and never
            // raises the variant, so this arm records a rule this draft has and
            // does not close over, not one it is missing. Draft-17 is where the
            // second sentence becomes a close.
            | CodecError::ParameterOutOfScope { .. }
            // A Filter Type outside the set this draft assigns. Section 7.4
            // states the rule and stops there: "A filter type other than the
            // above MUST be treated as error." No code, no close, and no
            // sentence elsewhere in the draft that turns an error into one — so
            // the message is refused and the session stays open.
            // Draft-14 Section 9.7 is where the same sentence gained "MUST be
            // close the session with PROTOCOL_VIOLATION", and it is answered
            // there.
            //
            // The assigned set is not the same on every draft either: 07 and 08
            // assign 0x1 as Latest Group, 09 and 10 withdraw it, and 11 and
            // later reinstate it as Next Group Start. The decoder holds each
            // draft to its own list; this arm only decides what a refusal does
            // to the session.
            //
            // The two rules below belong to the parameter form of the filter,
            // which arrives at draft-15. This draft carries the Filter Type as a
            // field of SUBSCRIBE, so there is no parameter for either to be
            // about.
            | CodecError::InvalidFilterType(_)
            | CodecError::SubscriptionFilterMalformed { .. }
            | CodecError::FilterEndGroupOverflow { .. }
            // A Fetch Type outside the set this draft assigns. Section 7.7
            // states the rule and stops there: "A Fetch Type other than 0x1 or
            // 0x2 MUST be treated as an error", naming no code and no close,
            // exactly as this draft's Filter Type sentence does. The third
            // type, Absolute Joining, arrives at draft-11 and joins the
            // sentence with it. Draft-14 Section 9.16 is where both gained
            // "MUST be close the session with a PROTOCOL_VIOLATION", and it
            // answers them there.
            | CodecError::InvalidFetchType(_)
            // The object payload rule, Section 8.1.1.1: "Any object with a status
            // code other than zero MUST have an empty payload." A MUST on the
            // sender with no receiver action named anywhere — the "SHOULD be
            // treated as a protocol error" in the same paragraph belongs to the
            // sentence before it, which is about a status value this draft does
            // not assign — so an object carrying a payload it may not is refused
            // and the session stays open.
            | CodecError::PayloadNotPermitted { .. }
            | CodecError::MalformedObjectProperties { .. }
            // Raised only by the draft-23 codec.
            | CodecError::ControlMessageExceedsLimit { .. }
            | CodecError::MissingErrorDetail { .. }
            | CodecError::MalformedErrorDetail { .. }
            | CodecError::TokenAliasInSetup { .. }
            | CodecError::UnregisteredTokenAliasInSetup { .. }
            | CodecError::EmptyTrackName
            | CodecError::MalformedAuthToken { .. }
            | CodecError::TrackPropertiesNotPermitted
            | CodecError::DeltaDecodingOverflow { .. }
            | CodecError::MalformedObject { .. }
            | CodecError::FetchEndMarkerFirst { .. }
            | CodecError::MalformedTrack { .. }
            | CodecError::UnknownObjectStatus(_)
            | CodecError::UnsupportedDraft(_)
            | CodecError::Kvp(
                KvpError::ValueTooLong(_)
                | KvpError::MissingLength
                | KvpError::UnexpectedEnd
                | KvpError::VarInt(_),
            ) => None,
        }
    }

    /// Close the session over a rule broken on a data stream, reporting whether
    /// it did.
    ///
    /// A data stream cannot close for itself the way `recv_control` does:
    /// [`Connection::accept_subgroup_stream`] hands the caller a
    /// [`FramedRecvStream`] holding no connection, so the reader that finds the
    /// violation is not the object that can act on it. Keeping it a separate
    /// call is deliberate as well — a permissive caller, one reproducing a
    /// capture, can read a violating stream and report it without tearing the
    /// session down.
    ///
    /// The rule this draft answers here is the end-of-track Object ID, which
    /// arrives on a subgroup or fetch stream and nowhere else. It shares
    /// `codec_session_error_code` with the control path, so a rule is answered
    /// with one code whichever stream carried it.
    ///
    /// Not every rule that reaches here is the decoder's. A track whose objects
    /// mix forwarding preferences is the endpoint's to notice — it takes the
    /// alias table to know which track an object belongs to — and it arrives on
    /// exactly these streams. Both kinds are asked for a code the same way, and
    /// a rule with no code is declined rather than guessed at.
    pub fn close_for_data_stream(&self, err: &ConnectionError) -> bool {
        match err {
            ConnectionError::Codec(inner) => {
                let Some(code) = Self::codec_session_error_code(inner) else { return false };
                let wire_code = u32::try_from(code.as_u64()).unwrap_or(u32::MAX);
                self.close(wire_code, inner.to_string().as_bytes());
                true
            }
            // A rule the endpoint raises rather than the decoder. The two
            // reach their codes through different tables and mean the same
            // thing here: `Some` is a rule this draft ends the session over.
            ConnectionError::Endpoint(inner) => {
                let Some(code) = inner.session_error_code() else { return false };
                let wire_code = u32::try_from(code.as_u64()).unwrap_or(u32::MAX);
                self.close(wire_code, inner.to_string().as_bytes());
                true
            }
            _ => false,
        }
    }

    /// Close the connection.
    ///
    /// Every pending and later write on the control stream fails. Must not
    /// be called from inside [`Self::with_endpoint`] or from an observer's
    /// report of a sent frame: that panics.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.control.close(code, reason);
    }
}

/// The control plane's view of a draft-09 endpoint.
impl ControlEndpoint for Endpoint {
    type Message = ControlMessage;
    type EndpointError = EndpointError;
    type Error = ConnectionError;
    type Event = ClientEvent;
    type Observer = dyn ConnectionObserver;
    type Reader = FramedRecvStream;
    type Limits = ();

    fn encode(_: &(), msg: &ControlMessage, out: &mut Vec<u8>) -> Result<(), ConnectionError> {
        AnyControlMessage::Draft09(msg.clone()).encode(out)?;
        Ok(())
    }

    fn deliver(observer: &dyn ConnectionObserver, event: ClientEvent) {
        observer.on_event_owned(event);
    }

    fn sent_event(msg: ControlMessage, raw: Vec<u8>) -> ClientEvent {
        ClientEvent::ControlMessage {
            direction: Direction::Send,
            message: AnyControlMessage::Draft09(msg),
            raw: Some(raw),
        }
    }

    fn received_event(msg: &ControlMessage, raw: Vec<u8>) -> ClientEvent {
        ClientEvent::ControlMessage {
            direction: Direction::Receive,
            message: AnyControlMessage::Draft09(msg.clone()),
            raw: Some(raw),
        }
    }

    fn closed_event(code: u32, reason: &[u8]) -> ClientEvent {
        ClientEvent::Closed { code, reason: reason.to_vec() }
    }

    fn dispatched_event(msg: &ControlMessage) -> Option<ClientEvent> {
        match msg {
            ControlMessage::GoAway(ga) => {
                Some(ClientEvent::Draining { new_session_uri: ga.new_session_uri.clone() })
            }
            _ => None,
        }
    }

    async fn read_frame(
        reader: &mut FramedRecvStream,
        _: &(),
    ) -> Result<(ControlMessage, Vec<u8>), ConnectionError> {
        let (any, raw) = reader.read_control(true).await?;
        match any {
            AnyControlMessage::Draft09(msg) => Ok((msg, raw.unwrap_or_default())),
            // `AnyControlMessage` carries one variant per enabled draft feature. With draft 09
            // the only one enabled the arm above is exhaustive and this rejection arm
            // unreachable. Compiled in every configuration with the lint allowed, rather than
            // gated on a `cfg` naming the other drafts: such a list has to be edited in every
            // draft module whenever a draft is added, and a copy that omits one leaves this
            // match non-exhaustive.
            #[allow(unreachable_patterns)]
            _ => Err(ConnectionError::ControlMessageNarrowing),
        }
    }

    fn take_refused(reader: &mut FramedRecvStream) -> Option<Vec<u8>> {
        reader.take_refused()
    }

    /// A decode failure draft-09 answers by closing the session, so the
    /// peer that broke the rule sees the close.
    fn read_close(err: &ConnectionError) -> Option<(u32, String)> {
        let ConnectionError::Codec(inner) = err else { return None };
        let code = Connection::codec_session_error_code(inner)?;
        // Saturating: a code past `u32::MAX` is never reported as a different,
        // assigned one.
        Some((u32::try_from(code.as_u64()).unwrap_or(u32::MAX), inner.to_string()))
    }

    /// [`EndpointError::session_error_code`] answers `Some` for exactly the
    /// errors this draft ends the session over, and the endpoint has already
    /// moved itself to Closed. The reason phrase names the rule.
    fn dispatch_close(err: &EndpointError) -> Option<(u32, String)> {
        let code = err.session_error_code()?;
        Some((u32::try_from(code.as_u64()).unwrap_or(u32::MAX), err.to_string()))
    }

    fn refused_event(err: &ConnectionError, raw: Vec<u8>) -> Option<ClientEvent> {
        Connection::refused_event(err, Some(raw))
    }
}

/// Determine the encoded length of a varint from its first byte.
fn varint_len(first_byte: u8) -> usize {
    1 << (first_byte >> 6)
}

/// The stream type a FETCH_HEADER stream opens with.
const FETCH_STREAM_TYPE: u64 = 0x05;

/// Where each [`Connection`] gets its `id`.
static NEXT_CONNECTION_ID: AtomicUsize = AtomicUsize::new(0);

/// A unidirectional data stream the peer opened, not yet taken in by the connection.
///
/// [`Connection::accept_data_stream`] returns one. Its header is read with
/// [`read_header`](Self::read_header), which needs no connection, and the stream
/// is then handed back to the connection: to
/// [`Connection::adopt_subgroup_stream`] or [`Connection::adopt_fetch_stream`],
/// which emit its events and return the stream its objects are read from, or to
/// [`Connection::set_aside_fetch_stream`].
///
/// A connection refuses a stream another connection accepted.
pub struct IncomingDataStream {
    framed: FramedRecvStream,
    /// The `id` of the connection that accepted it.
    connection: usize,
    /// Its place in the order that connection's `accept_data_stream` took
    /// streams off the transport.
    arrival: usize,
}

/// The header an [`IncomingDataStream`] opened with.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum IncomingHeader {
    /// A subgroup header.
    Subgroup(AnySubgroupHeader),
    /// A FETCH_HEADER.
    Fetch(AnyFetchHeader),
}

/// What an [`IncomingDataStream`] carries, told from its stream type alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DataStreamKind {
    /// Any type but FETCH_HEADER. [`IncomingDataStream::read_header`] reads a
    /// subgroup header from it.
    Subgroup,
    /// A FETCH_HEADER stream (type 0x05).
    Fetch,
}

impl std::fmt::Debug for IncomingDataStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingDataStream")
            .field("stream_id", &self.stream_id())
            .field("draft", &DraftVersion::Draft09)
            .finish_non_exhaustive()
    }
}

impl IncomingDataStream {
    /// The transport-level stream ID.
    pub fn stream_id(&self) -> u64 {
        self.framed.stream_id()
    }

    /// Read the stream type and nothing after it.
    ///
    /// The type stays buffered, so [`read_header`](Self::read_header) and the
    /// adopts work on the stream afterwards, and calling this again returns the
    /// kind without reading the stream. A stream reset before this reads its type
    /// fails with the reset, and one that ended before it with
    /// [`ConnectionError::UnexpectedEnd`].
    pub async fn read_kind(&mut self) -> Result<DataStreamKind, ConnectionError> {
        match self.framed.peek_stream_type().await? {
            FETCH_STREAM_TYPE => Ok(DataStreamKind::Fetch),
            _ => Ok(DataStreamKind::Subgroup),
        }
    }

    /// Read the stream type and the header after it.
    ///
    /// A FETCH_HEADER stream (type 0x05) is read as a fetch header, any other as a
    /// subgroup header. The header stays buffered until the stream is adopted, so
    /// calling this again returns it without reading the stream again. The errors
    /// are the ones the matching accept returns for the same bytes.
    pub async fn read_header(&mut self) -> Result<IncomingHeader, ConnectionError> {
        match self.framed.peek_stream_type().await {
            Ok(FETCH_STREAM_TYPE) => self
                .framed
                .buffer_header(|cursor| {
                    AnyFetchHeader::decode_stream(DraftVersion::Draft09, cursor)
                })
                .await
                .map(IncomingHeader::Fetch),
            Ok(_) => self
                .framed
                .buffer_header(|cursor| {
                    AnySubgroupHeader::decode_stream(DraftVersion::Draft09, cursor)
                })
                .await
                .map(IncomingHeader::Subgroup),
            Err(e) => Err(e),
        }
    }
}

impl FramedRecvStream {
    /// Fill the buffer until `decode` reads a whole value off its front, and
    /// leave the bytes there.
    async fn buffer_header<T>(
        &mut self,
        decode: impl Fn(&mut &[u8]) -> Result<T, CodecError>,
    ) -> Result<T, ConnectionError> {
        self.ensure(1).await?;
        loop {
            let mut cursor = &self.buf[..];
            match decode(&mut cursor) {
                Ok(value) => return Ok(value),
                Err(e) if e.is_incomplete() => {
                    if !self.fill().await? {
                        return Err(ConnectionError::UnexpectedEnd);
                    }
                }
                Err(e) => return Err(ConnectionError::Codec(e)),
            }
        }
    }

    /// The stream type at the front of the stream, left in the buffer.
    async fn peek_stream_type(&mut self) -> Result<u64, ConnectionError> {
        self.buffer_header(|cursor| {
            VarInt::decode(cursor).map(VarInt::into_inner).map_err(CodecError::VarInt)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a refusal of what the peer sent is reported as a refused frame,
    /// and only with the bytes it was about.
    #[test]
    fn only_a_refusal_of_the_peers_frame_is_reported() {
        let raw = Some(vec![0x01]);
        let decoder = ConnectionError::Codec(CodecError::UnexpectedEnd);
        assert!(Connection::refused_event(&decoder, raw.clone()).is_some());
        assert!(Connection::refused_event(&decoder, None).is_none());
        let local = ConnectionError::Endpoint(EndpointError::NotActive);
        assert!(Connection::refused_event(&local, raw).is_none());
    }

    /// This build failing to narrow a message it decoded is never a finding
    /// about the peer.
    ///
    /// The arm that raises `ControlMessageNarrowing` is unreachable — this
    /// draft's decoder can only hand back this draft's variant — and nothing
    /// pins that. What is pinned here is the half that matters.
    /// `CodecError::UnknownMessageType(0)` is what the arm must not raise:
    /// `codec_session_error_code` answers it `Some(PROTOCOL_VIOLATION)` on
    /// every draft in range, so the day the narrowing failed a conformance
    /// probe would publish a relay for sending a control message type this
    /// draft does not assign — with `0x00` attached as the codepoint that
    /// proved it, which is an accusation better evidenced than any real one
    /// this build makes. The section stating that rule is numbered differently
    /// on every draft, and the point does not turn on the number.
    ///
    /// Fails if the arm raises
    /// `ConnectionError::Codec(CodecError::UnknownMessageType(0))`, as does the
    /// probe's own `violation::a_message_this_build_could_not_narrow_names_nobody`.
    #[test]
    fn a_message_this_build_could_not_narrow_names_nobody() {
        use crate::dispatch::{AnyConnectionError, ErrorCause};

        let err: AnyConnectionError = ConnectionError::ControlMessageNarrowing.into();
        assert!(err.is_local(), "a narrowing this build could not do is this build's");
        assert_eq!(
            err.cause(),
            &ErrorCause::Facade,
            "nothing reached the wire, so there is no rule and no close code to read"
        );
    }

    #[test]
    fn client_config_supported_versions_default() {
        let config = ClientConfig {
            additional_versions: Vec::new(),
            transport: TransportType::Quic,
            skip_cert_verification: false,
            ca_certs: Vec::new(),
            setup_parameters: Vec::new(),
        };
        let versions = config.supported_versions();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].into_inner(), 0xff000000 + 9);
    }

    #[test]
    fn client_config_alpn_quic() {
        let config = ClientConfig {
            additional_versions: Vec::new(),
            transport: TransportType::Quic,
            skip_cert_verification: false,
            ca_certs: Vec::new(),
            setup_parameters: Vec::new(),
        };
        assert_eq!(config.alpn(), vec![DraftVersion::Draft09.quic_alpn().to_vec()]);
    }

    #[test]
    fn moqt_alpn_value() {
        assert_eq!(MOQT_ALPN, b"moq-00");
    }
}
