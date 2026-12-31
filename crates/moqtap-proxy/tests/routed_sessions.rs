//! `TransparentProxy` with a router: the WebTransport request is answered
//! only after the relay is dialled, protocols and certificate pins travel
//! with it, and both legs keep an idle session alive.

#![cfg(feature = "webtransport")]

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use moqtap_codec::version::DraftVersion;
use moqtap_proxy::listener::{ListenerConfig, Rejection};
use moqtap_proxy::observer::{NoOpProxyObserver, ProxyObserver};
use moqtap_proxy::proxy::{ProxyConfig, RouteClient, RouteRequest, TransparentProxy};
use moqtap_proxy::session::{ProxySessionConfig, UpstreamTransportType};
use moqtap_proxy::transport::TransportProfile;
use tokio::task::JoinHandle;

const TIMEOUT: Duration = Duration::from_secs(10);
const PAYLOAD: &[u8] = b"through the routed session";

// ── the relay ──────────────────────────────────────────────────────────

/// What the relay saw of the request it was sent.
#[derive(Debug, Clone, Default)]
struct Seen {
    server_name: Option<String>,
    authority: String,
    path: String,
    offer: Option<String>,
    origin: Option<String>,
}

/// A WebTransport relay that answers every request, optionally naming a
/// protocol, and hands over each session.
struct Relay {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    sessions: tokio::sync::mpsc::UnboundedReceiver<wtransport::Connection>,
    _task: JoinHandle<()>,
}

fn identity(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> wtransport::Identity {
    let cert = chain.into_iter().next().expect("one cert");
    wtransport::Identity::new(
        wtransport::tls::CertificateChain::single(
            wtransport::tls::Certificate::from_der(cert.to_vec()).expect("DER"),
        ),
        wtransport::tls::PrivateKey::from_der_pkcs8(key.secret_der().to_vec()),
    )
}

fn relay(
    identity: wtransport::Identity,
    answer: Option<&'static str>,
    idle: Option<Duration>,
) -> Relay {
    common::init_crypto();
    relay_at("127.0.0.1:0".parse().expect("literal"), identity, answer, idle)
}

fn relay_at(
    bind: SocketAddr,
    identity: wtransport::Identity,
    answer: Option<&'static str>,
    idle: Option<Duration>,
) -> Relay {
    let mut builder =
        wtransport::ServerConfig::builder().with_bind_address(bind).with_identity(identity);
    if idle.is_some() {
        builder = builder.max_idle_timeout(idle).expect("a valid idle timeout");
    }
    let config = builder.build();
    let endpoint = wtransport::Endpoint::server(config).expect("bind the relay");
    let addr = endpoint.local_addr().expect("local_addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (tx, sessions) = tokio::sync::mpsc::unbounded_channel();
    let record = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        loop {
            let incoming = endpoint.accept().await;
            let Ok(request) = incoming.await else { continue };
            let seen = Seen {
                server_name: None,
                authority: request.authority().to_string(),
                path: request.path().to_string(),
                offer: request.headers().get("wt-available-protocols").cloned(),
                origin: request.headers().get("origin").cloned(),
            };
            record.lock().expect("uncontended").push(seen);
            let accepted = match answer {
                Some(p) => request.accept_with_headers([("wt-protocol", p)]).await,
                None => request.accept().await,
            };
            if let Ok(conn) = accepted {
                if let Some(seen) = record.lock().expect("uncontended").last_mut() {
                    seen.server_name = common::server_name(conn.quic_connection());
                }
                let _ = tx.send(conn);
            }
        }
    });
    Relay { addr, seen, sessions, _task: task }
}

// ── the proxy ──────────────────────────────────────────────────────────

/// Serves `/to/<port>` by routing to `https://127.0.0.1:<port>/moq`, and
/// refuses every other path.
fn route_by_path(
    request: &RouteRequest<'_>,
    mut config: ProxySessionConfig,
) -> Result<ProxySessionConfig, Rejection> {
    let RouteClient::WebTransport { path, .. } = request.client else {
        return Err(Rejection::Forbidden);
    };
    let port: u16 =
        path.strip_prefix("/to/").and_then(|p| p.parse().ok()).ok_or(Rejection::Forbidden)?;
    config.upstream_transport =
        UpstreamTransportType::WebTransport { url: format!("https://127.0.0.1:{port}/moq") };
    Ok(config)
}

struct Proxy {
    addr: SocketAddr,
    proxy: Arc<TransparentProxy>,
    _task: JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.proxy.cancel_token().cancel();
    }
}

async fn start_proxy(
    session: ProxySessionConfig,
    client_profile: Option<TransportProfile>,
    router: Arc<dyn moqtap_proxy::proxy::Router>,
    observer: Arc<dyn ProxyObserver>,
) -> Proxy {
    common::init_crypto();
    let (cert_chain, key_der) = common::self_signed_localhost();
    let config = ProxyConfig {
        listener: ListenerConfig {
            bind_addr: "127.0.0.1:0".parse().expect("literal"),
            cert_chain,
            key_der,
            transport_config: None,
            transport_profile: client_profile,
            installer: None,
            #[cfg(feature = "qlog")]
            qlog: None,
        },
        session,
    };
    let mut proxy = TransparentProxy::new(config, observer);
    proxy.set_router(router);
    let proxy = Arc::new(proxy);
    let control = proxy.control();
    let running = Arc::clone(&proxy);
    let task = tokio::spawn(async move {
        let _ = running.run().await;
    });
    let start = tokio::time::Instant::now();
    let addr = loop {
        if let Ok(addr) = control.local_addr() {
            break addr;
        }
        assert!(start.elapsed() < TIMEOUT, "the proxy never bound");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    Proxy { addr, proxy, _task: task }
}

fn session_template() -> ProxySessionConfig {
    ProxySessionConfig {
        draft: DraftVersion::Draft14,
        upstream_transport: UpstreamTransportType::WebTransport {
            url: "https://127.0.0.1:1/unset".to_string(),
        },
        skip_upstream_cert_verify: true,
        upstream_connect_timeout_secs: 3,
        ..Default::default()
    }
}

// ── the client ─────────────────────────────────────────────────────────

fn client(
    idle: Option<Duration>,
) -> wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client> {
    let mut builder =
        wtransport::ClientConfig::builder().with_bind_default().with_no_cert_validation();
    if idle.is_some() {
        builder = builder.max_idle_timeout(idle).expect("a valid idle timeout");
    }
    let config = builder.build();
    wtransport::Endpoint::client(config).expect("client endpoint")
}

async fn connect(
    endpoint: &wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
    url: String,
    offer: Option<&str>,
) -> Result<wtransport::Connection, wtransport::error::ConnectingError> {
    let fields: Vec<_> = offer.map(|o| ("wt-available-protocols", o)).into_iter().collect();
    connect_with(endpoint, url, &fields).await
}

async fn connect_with(
    endpoint: &wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
    url: String,
    fields: &[(&str, &str)],
) -> Result<wtransport::Connection, wtransport::error::ConnectingError> {
    let mut request = wtransport::endpoint::ConnectOptions::builder(url);
    for (name, value) in fields {
        request = request.add_header(name, value);
    }
    tokio::time::timeout(TIMEOUT, endpoint.connect(request.build()))
        .await
        .expect("the client's connect finished")
}

fn rejected_with(
    result: Result<wtransport::Connection, wtransport::error::ConnectingError>,
) -> Option<u16> {
    match result {
        Err(wtransport::error::ConnectingError::SessionRejected { status, .. }) => status,
        Err(e) => panic!("refused some other way: {e}"),
        Ok(_) => panic!("the session was accepted"),
    }
}

async fn send_uni(conn: &wtransport::Connection, payload: &[u8]) {
    let mut send = conn.open_uni().await.expect("open_uni").await.expect("opened");
    send.write_all(payload).await.expect("write_all");
    send.finish().await.expect("finish");
}

async fn read_uni(conn: &wtransport::Connection) -> Vec<u8> {
    let mut recv = tokio::time::timeout(TIMEOUT, conn.accept_uni())
        .await
        .expect("a stream arrived")
        .expect("accept_uni");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while let Some(n) = recv.read(&mut buf).await.expect("read") {
        got.extend_from_slice(&buf[..n]);
    }
    got
}

async fn next_session(relay: &mut Relay) -> wtransport::Connection {
    tokio::time::timeout(TIMEOUT, relay.sessions.recv())
        .await
        .expect("the relay got a session")
        .expect("relay task alive")
}

// ── routing ────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_router_picks_the_upstream_from_the_path_and_refuses_the_rest() {
    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), None, None);

    let asked: Arc<Mutex<Vec<(String, String, SocketAddr)>>> = Arc::default();
    let record = Arc::clone(&asked);
    let router = move |request: &RouteRequest<'_>, config: ProxySessionConfig| {
        if let RouteClient::WebTransport { authority, path, .. } = request.client {
            record.lock().expect("uncontended").push((
                authority.to_string(),
                path.to_string(),
                request.remote_address,
            ));
        }
        route_by_path(request, config)
    };
    let proxy =
        start_proxy(session_template(), None, Arc::new(router), Arc::new(NoOpProxyObserver)).await;
    let endpoint = client(None);

    let conn = connect(&endpoint, format!("https://{}/to/{}", proxy.addr, relay.addr.port()), None)
        .await
        .expect("a routed path is served");
    let upstream = next_session(&mut relay).await;
    send_uni(&conn, PAYLOAD).await;
    assert_eq!(read_uni(&upstream).await, PAYLOAD);
    assert_eq!(relay.seen.lock().expect("uncontended")[0].path, "/moq", "the router's URL");

    let refused = connect(&endpoint, format!("https://{}/elsewhere", proxy.addr), None).await;
    assert_eq!(rejected_with(refused), Some(403));

    let asked = asked.lock().expect("uncontended").clone();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].0, proxy.addr.to_string());
    assert_eq!(asked[0].1, format!("/to/{}", relay.addr.port()));
    assert_eq!(asked[1].1, "/elsewhere");
}

#[tokio::test]
async fn a_client_refused_at_its_first_packet_leaves_the_proxy_accepting() {
    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), None, None);
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver))
            .await;

    let stray = common::client_endpoint(&[b"not-a-protocol"]);
    let refused = tokio::time::timeout(
        TIMEOUT,
        stray.connect(proxy.addr, "localhost").expect("connect starts"),
    )
    .await
    .expect("the stray client finished");
    assert!(refused.is_err(), "an unknown ALPN is refused");

    let conn =
        connect(&client(None), format!("https://{}/to/{}", proxy.addr, relay.addr.port()), None)
            .await
            .expect("the next client is served");
    let upstream = next_session(&mut relay).await;
    send_uni(&conn, PAYLOAD).await;
    assert_eq!(read_uni(&upstream).await, PAYLOAD);
}

#[tokio::test]
async fn an_unreachable_relay_refuses_the_client_with_404() {
    let closed = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let port = closed.local_addr().expect("addr").port();
    drop(closed);
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver))
            .await;

    let refused = connect(&client(None), format!("https://{}/to/{port}", proxy.addr), None).await;
    assert_eq!(rejected_with(refused), Some(404));
}

// ── refusals ───────────────────────────────────────────────────────────

/// Waits for the observer to report both ends of one session.
async fn started_and_ended(observer: &common::RecordingObserver) -> String {
    use moqtap_proxy::event::ProxyEvent;
    let start = tokio::time::Instant::now();
    loop {
        let events = observer.events();
        let started = events.iter().any(|e| matches!(e, ProxyEvent::SessionStarted { .. }));
        let ended = events.iter().find_map(|e| match e {
            ProxyEvent::SessionEnded { reason, .. } => Some(reason.clone()),
            _ => None,
        });
        if let (true, Some(reason)) = (started, ended) {
            return reason;
        }
        assert!(start.elapsed() < TIMEOUT, "no start and end reported: {events:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A rule no draft can match: fetch objects carry no track alias.
fn dead_shaping_profile() -> moqtap_proxy::shape::ShapeProfile {
    use moqtap_proxy::shape::{
        BucketConfig, ClassRule, Discipline, MatchKind, Matcher, QueueConfig, RangeSet,
        ShapeProfile,
    };
    let mut bucket = BucketConfig::default();
    bucket.name = "b".to_string();
    bucket.rate_bps = Some(64_000);
    bucket.burst_bytes = 16_000;
    let mut matcher = Matcher::default();
    matcher.stream_kind = Some(MatchKind::Fetch);
    matcher.track_alias = Some(RangeSet::single(1));
    let mut class = ClassRule::default();
    class.name = "video".to_string();
    class.bucket = "b".to_string();
    class.weight = 1;
    class.matcher = matcher;
    ShapeProfile::try_new(vec![bucket], vec![class], QueueConfig::default(), Discipline::Fifo)
        .expect("valid without a draft")
}

#[tokio::test]
async fn a_session_refused_before_the_dial_answers_the_client_with_404() {
    let (chain, key) = common::self_signed_localhost();
    let relay = relay(identity(chain, key), None, None);
    let observer = Arc::new(common::RecordingObserver::new());
    let mut template = session_template();
    template.shape = Some(dead_shaping_profile());
    let proxy = start_proxy(template, None, Arc::new(route_by_path), observer.clone()).await;

    let refused =
        connect(&client(None), format!("https://{}/to/{}", proxy.addr, relay.addr.port()), None)
            .await;
    assert_eq!(rejected_with(refused), Some(404));
    assert!(relay.seen.lock().expect("uncontended").is_empty(), "the relay was not dialled");
    let reason = started_and_ended(&observer).await;
    assert!(reason.contains("track_alias"), "{reason}");
}

#[tokio::test]
async fn a_session_closed_while_dialling_answers_the_client_with_404() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let port = silent.local_addr().expect("addr").port();
    let observer = Arc::new(common::RecordingObserver::new());
    let mut template = session_template();
    template.upstream_connect_timeout_secs = 0;
    let proxy = start_proxy(template, None, Arc::new(route_by_path), observer.clone()).await;
    let control = proxy.proxy.control();

    let url = format!("https://{}/to/{port}", proxy.addr);
    let pending = tokio::spawn(async move { connect(&client(None), url, None).await });
    let start = tokio::time::Instant::now();
    let id = loop {
        if let Some(id) = control.sessions().first() {
            break *id;
        }
        assert!(start.elapsed() < TIMEOUT, "the session never registered");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    control.close_session(id, 0, b"stop").expect("the session is live");

    let refused = pending.await.expect("the client task");
    assert_eq!(rejected_with(refused), Some(404));
    let reason = started_and_ended(&observer).await;
    assert!(reason.contains("control plane"), "{reason}");
}

/// The relay picks a draft this build cannot frame: the client is refused, not
/// answered and then closed.
#[cfg(all(feature = "wt-protocol", feature = "draft14", not(feature = "draft16")))]
#[tokio::test]
async fn a_relay_choosing_an_uncompiled_draft_answers_the_client_with_404() {
    let (chain, key) = common::self_signed_localhost();
    let relay = relay(identity(chain, key), Some("\"moqt-16\""), None);
    let observer = Arc::new(common::RecordingObserver::new());
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), observer.clone()).await;

    let offer = "\"moqt-16\", \"moqt-14\"";
    let refused = connect(
        &client(None),
        format!("https://{}/to/{}", proxy.addr, relay.addr.port()),
        Some(offer),
    )
    .await;
    assert_eq!(rejected_with(refused), Some(404));
    assert_eq!(relay.seen.lock().expect("uncontended")[0].offer.as_deref(), Some(offer));
    let reason = started_and_ended(&observer).await;
    assert!(reason.contains("16"), "{reason}");
}

// ── protocols ──────────────────────────────────────────────────────────

/// The client's offer reaches the relay byte for byte, the relay's answer
/// reaches the client, and the session frames with the draft it names.
#[cfg(all(feature = "wt-protocol", feature = "draft16"))]
#[tokio::test]
async fn protocols_are_copied_both_ways_and_name_the_draft() {
    use moqtap_proxy::event::ImpairmentKind;

    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), Some("\"moqt-16\""), None);
    let observer = Arc::new(common::RecordingObserver::new());
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), observer.clone()).await;

    let offer = "\"moqt-16\", \"moqt-15\"";
    let conn = connect(
        &client(None),
        format!("https://{}/to/{}", proxy.addr, relay.addr.port()),
        Some(offer),
    )
    .await
    .expect("accepted");
    let _upstream = next_session(&mut relay).await;

    assert_eq!(relay.seen.lock().expect("uncontended")[0].offer.as_deref(), Some(offer));
    let answer = conn.connect_response().and_then(|r| r.get("wt-protocol")).map(str::to_owned);
    assert_eq!(answer.as_deref(), Some("\"moqt-16\""));

    // A stream the framer cannot read is reported with the draft it was read
    // as: the relay's choice, not the template's draft-14.
    send_uni(&conn, &[0x3f, 0x3f, 0x3f, 0x3f]).await;
    let start = tokio::time::Instant::now();
    let draft = loop {
        let found = observer.impairments().into_iter().find_map(|k| match k {
            ImpairmentKind::FramerBypass { draft, .. } => Some(draft),
            _ => None,
        });
        if let Some(draft) = found {
            break draft;
        }
        assert!(start.elapsed() < TIMEOUT, "no bypass reported: {:?}", observer.events());
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(draft, DraftVersion::Draft16);
}

/// A session on a protocol that is not MoQT is forwarded byte for byte, with
/// nothing read into it.
#[cfg(feature = "wt-protocol")]
#[tokio::test]
async fn a_protocol_that_is_not_moqt_is_reported_once_and_forwarded_unread() {
    use moqtap_proxy::event::ProxyEvent;

    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), Some("\"moq-lite-07\""), None);
    let observer = Arc::new(common::RecordingObserver::new());
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), observer.clone()).await;
    let conn = connect(
        &client(None),
        format!("https://{}/to/{}", proxy.addr, relay.addr.port()),
        Some("\"moq-lite-07\", \"moqt-22\""),
    )
    .await
    .expect("accepted");
    let upstream = next_session(&mut relay).await;

    for (from, to) in [(&conn, &upstream), (&upstream, &conn)] {
        send_uni(from, PAYLOAD).await;
        assert_eq!(read_uni(to).await, PAYLOAD);
        for _ in 0..2 {
            let (mut send, mut back) =
                from.open_bi().await.expect("open_bi").await.expect("opened");
            send.write_all(PAYLOAD).await.expect("write");
            let (mut reply, mut recv) = tokio::time::timeout(TIMEOUT, to.accept_bi())
                .await
                .expect("a stream arrived")
                .expect("accept_bi");
            reply.write_all(PAYLOAD).await.expect("write");
            let mut got = vec![0; PAYLOAD.len()];
            for recv in [&mut recv, &mut back] {
                recv.read_exact(&mut got).await.expect("read");
                assert_eq!(got, PAYLOAD);
            }
        }
        from.send_datagram(PAYLOAD).expect("sent");
        let datagram = tokio::time::timeout(TIMEOUT, to.receive_datagram())
            .await
            .expect("a datagram arrived")
            .expect("received");
        assert_eq!(&datagram[..], PAYLOAD);
    }

    conn.close(0u32.into(), b"");
    started_and_ended(&observer).await;
    let events = observer.events();
    let [ProxyEvent::SessionStarted { .. }, ProxyEvent::ProtocolNotDecodable { protocol, .. }, ProxyEvent::SessionEnded { .. }] =
        &events[..]
    else {
        panic!("{events:?}");
    };
    assert_eq!(protocol.as_deref(), Some("moq-lite-07"));
}

/// SETUP as the first bytes of a draft-22 control stream.
const SETUP_22: &[u8] = &[0xaf, 0x00, 0x00, 0x00];
/// CLIENT_SETUP offering draft-14.
const CLIENT_SETUP_14: &[u8] = &[
    0x20, 0x00, 0x0d, 0x01, 0xc0, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x0e, 0x01, 0x02, 0x40, 0x64,
];
/// CLIENT_SETUP of draft-15, which offers no versions.
const CLIENT_SETUP_15: &[u8] = &[0x20, 0x00, 0x04, 0x01, 0x02, 0x40, 0x64];
/// A draft-14 SUBGROUP_HEADER and one object.
const SUBGROUP_14: &[u8] = &[0x10, 0x01, 0x00, 0x80, 0x00, 0x01, b'x'];

/// A session between a client that names no protocol and a relay that names
/// none either.
async fn unnamed_session() -> (
    wtransport::Connection,
    wtransport::Connection,
    Arc<common::RecordingObserver>,
    (Relay, Proxy, wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>),
) {
    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), None, None);
    let observer = Arc::new(common::RecordingObserver::new());
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), observer.clone()).await;
    let endpoint = client(None);
    let url = format!("https://{}/to/{}", proxy.addr, relay.addr.port());
    let conn = connect(&endpoint, url, None).await.expect("accepted");
    let upstream = next_session(&mut relay).await;
    (conn, upstream, observer, (relay, proxy, endpoint))
}

async fn send_bi(
    conn: &wtransport::Connection,
    payload: &[u8],
) -> (wtransport::SendStream, wtransport::RecvStream) {
    let (mut send, recv) = conn.open_bi().await.expect("open_bi").await.expect("opened");
    send.write_all(payload).await.expect("write");
    (send, recv)
}

/// Takes the next bidirectional stream, which must start with `want`.
async fn expect_bi(
    conn: &wtransport::Connection,
    want: &[u8],
) -> (wtransport::SendStream, wtransport::RecvStream) {
    let (send, mut recv) = tokio::time::timeout(TIMEOUT, conn.accept_bi())
        .await
        .expect("a stream arrived")
        .expect("accept_bi");
    let mut got = vec![0; want.len()];
    recv.read_exact(&mut got).await.expect("read");
    assert_eq!(got, want);
    (send, recv)
}

/// Runs `case` for each of `cases`, past those that fail, and names them.
async fn every_case<C, F>(cases: impl IntoIterator<Item = C>, case: impl Fn(C) -> F)
where
    C: std::fmt::Debug + Copy,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let mut failed = Vec::new();
    for this in cases {
        if tokio::spawn(case(this)).await.is_err() {
            failed.push(this);
        }
    }
    assert!(failed.is_empty(), "failed: {failed:?}");
}

/// First bytes no draft from 07 to 14 allows: the session is never decoded as
/// one, and both sides get every byte.
#[tokio::test]
async fn a_client_whose_first_bytes_rule_out_drafts_07_to_14_is_forwarded_unread() {
    use moqtap_proxy::event::ProxyEvent;

    let openings = ["SETUP", "a request", "CLIENT_SETUP without versions", "the relay"];
    every_case(openings, |opening| async move {
        let (conn, upstream, observer, _running) = unnamed_session().await;
        match opening {
            "SETUP" => {
                send_uni(&conn, SETUP_22).await;
                assert_eq!(read_uni(&upstream).await, SETUP_22);
            }
            "a request" => {
                let _client = send_bi(&conn, &[0x03, 0x00, 0x00]).await;
                let _relay = expect_bi(&upstream, &[0x03, 0x00, 0x00]).await;
            }
            "CLIENT_SETUP without versions" => {
                let _client = send_bi(&conn, CLIENT_SETUP_15).await;
                let _relay = expect_bi(&upstream, CLIENT_SETUP_15).await;
            }
            _ => {
                send_uni(&upstream, SETUP_22).await;
                assert_eq!(read_uni(&conn).await, SETUP_22);
            }
        }
        send_uni(&upstream, PAYLOAD).await;
        assert_eq!(read_uni(&conn).await, PAYLOAD, "{opening}");
        let _client = send_bi(&conn, PAYLOAD).await;
        let _relay = expect_bi(&upstream, PAYLOAD).await;

        conn.close(0u32.into(), b"");
        started_and_ended(&observer).await;
        let events = observer.events();
        assert!(
            matches!(
                &events[..],
                [
                    ProxyEvent::SessionStarted { .. },
                    ProxyEvent::ProtocolNotDecodable { protocol: None, .. },
                    ProxyEvent::SessionEnded { .. }
                ]
            ),
            "{opening}: {events:?}"
        );
    })
    .await;
}

/// The next stream, if it arrives, ends with a reset and its code. A reset may
/// overtake the first bytes, and then nothing tells the peer of the stream.
async fn expect_reset(accepted: impl std::future::Future<Output = wtransport::RecvStream>) {
    let Ok(mut recv) = tokio::time::timeout(Duration::from_millis(500), accepted).await else {
        return;
    };
    loop {
        match recv.read(&mut [0; 8]).await {
            Ok(Some(_)) => {}
            Ok(None) => panic!("the reset became a FIN"),
            Err(wtransport::error::StreamReadError::Reset(code)) => {
                return assert_eq!(code, 7u32.into());
            }
            Err(e) => panic!("{e}"),
        }
    }
}

async fn expect_datagrams(conn: &wtransport::Connection, want: &[&[u8]]) {
    for want in want {
        let got = tokio::time::timeout(TIMEOUT, conn.receive_datagram())
            .await
            .expect("a datagram arrived")
            .expect("received");
        assert_eq!(&got[..], *want);
    }
}

/// A page that is not MoQT gets everything across, in order and with its ends:
/// at once if what it sends cannot be drafts 07-14, within 2 s if it could be.
#[tokio::test]
async fn a_page_that_is_not_moqt_waits_2_s_at_most_and_loses_nothing() {
    use moqtap_proxy::event::ProxyEvent;

    /// Between the limit and nothing at all, with room for a loaded machine.
    const AT_ONCE: Duration = Duration::from_millis(1500);
    const LIMIT: Duration = Duration::from_millis(3500);

    let openings = [
        ("client datagrams", AT_ONCE),
        ("relay datagrams", AT_ONCE),
        ("a finished stream", AT_ONCE),
        ("an empty stream", AT_ONCE),
        ("a reset stream", AT_ONCE),
        ("a finished unidirectional stream", AT_ONCE),
        ("a stream like a CLIENT_SETUP, and datagrams", LIMIT),
        ("a unidirectional stream like a subgroup, then more", LIMIT),
    ];
    every_case(openings, |(opening, within)| async move {
        let (conn, upstream, observer, _running) = unnamed_session().await;
        let started = std::time::Instant::now();
        let three: [&[u8]; 3] = [b"one", b"two", b"three"];
        match opening {
            "client datagrams" | "relay datagrams" => {
                let (from, to) = match opening {
                    "client datagrams" => (&conn, &upstream),
                    _ => (&upstream, &conn),
                };
                for payload in three {
                    from.send_datagram(payload).expect("sent");
                }
                expect_datagrams(to, &three).await;
            }
            // 0x20 is the type of CLIENT_SETUP, and a space.
            "a finished stream" | "an empty stream" => {
                let payload: &[u8] = if opening == "an empty stream" { b"" } else { b" h" };
                let (mut send, mut back) = send_bi(&conn, payload).await;
                send.finish().await.expect("finish");
                let (mut reply, mut recv) = expect_bi(&upstream, payload).await;
                assert_eq!(recv.read(&mut [0; 8]).await.expect("a FIN"), None);
                reply.write_all(PAYLOAD).await.expect("write");
                reply.finish().await.expect("finish");
                let mut got = vec![0; PAYLOAD.len()];
                back.read_exact(&mut got).await.expect("read");
                assert_eq!(got, PAYLOAD);
                assert_eq!(back.read(&mut [0; 8]).await.expect("a FIN"), None);
            }
            "a reset stream" => {
                let (mut send, _back) = send_bi(&conn, b" h").await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                send.reset(7u32.into()).expect("reset");
                expect_reset(async { upstream.accept_bi().await.expect("accept_bi").1 }).await;
            }
            "a finished unidirectional stream" => {
                // 0x40 opens a two-byte type.
                send_uni(&conn, b"@").await;
                assert_eq!(read_uni(&upstream).await, b"@");
            }
            "a stream like a CLIENT_SETUP, and datagrams" => {
                let (mut first, _back) = send_bi(&conn, b" ").await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                for payload in three {
                    conn.send_datagram(payload).expect("sent");
                }
                let _second = send_bi(&conn, b"second").await;
                let (_reply, mut recv) = expect_bi(&upstream, b" ").await;
                let _relay = expect_bi(&upstream, b"second").await;
                expect_datagrams(&upstream, &three).await;
                first.write_all(b"later").await.expect("write");
                let mut got = [0; 5];
                recv.read_exact(&mut got).await.expect("read");
                assert_eq!(&got, b"later");
            }
            _ => {
                for payload in [&[0x10][..], &[0x11, 2], &[0x12, 3]] {
                    send_uni(&conn, payload).await;
                }
                for want in [&[0x10][..], &[0x11, 2], &[0x12, 3]] {
                    assert_eq!(read_uni(&upstream).await, want);
                }
            }
        }
        let took = started.elapsed();
        assert!(took < within, "{opening} took {took:?}");

        // The session goes on, both ways.
        for (from, to) in [(&conn, &upstream), (&upstream, &conn)] {
            from.send_datagram(PAYLOAD).expect("sent");
            expect_datagrams(to, &[PAYLOAD]).await;
            let _from = send_bi(from, PAYLOAD).await;
            let _to = expect_bi(to, PAYLOAD).await;
        }
        conn.close(0u32.into(), b"");
        started_and_ended(&observer).await;
        let events = observer.events();
        assert!(
            matches!(
                &events[..],
                [
                    ProxyEvent::SessionStarted { .. },
                    ProxyEvent::ProtocolNotDecodable { protocol: None, .. },
                    ProxyEvent::SessionEnded { .. }
                ]
            ),
            "{opening}: {events:?}"
        );
    })
    .await;
}

/// A draft the relay settled leaves nothing to find out, so a CLIENT_SETUP that
/// takes longer than the 2 s limit is decoded.
#[tokio::test]
async fn a_slow_client_setup_is_decoded_on_a_known_draft() {
    use moqtap_proxy::event::ProxyEvent;

    let relays: &[&str] = if cfg!(feature = "wt-protocol") {
        &["raw QUIC", "WebTransport on moq-00"]
    } else {
        &["raw QUIC"]
    };
    every_case(relays.iter().copied(), |kind| async move {
        let (chain, key) = common::self_signed_localhost();
        let (quic, quic_addr) = common::spawn_quic_server(&[b"moq-00"]);
        let relay = relay(identity(chain, key), Some("\"moq-00\""), None);
        let observer = Arc::new(common::RecordingObserver::new());
        let (template, port, offer) = match kind {
            "raw QUIC" => (UpstreamTransportType::Quic, quic_addr.port(), None),
            _ => (session_template().upstream_transport, relay.addr.port(), Some("\"moq-00\"")),
        };
        let template = ProxySessionConfig {
            upstream_transport: template,
            upstream_addr: quic_addr.to_string(),
            ..session_template()
        };
        let router = move |request: &RouteRequest<'_>, config: ProxySessionConfig| match kind {
            "raw QUIC" => Ok(config),
            _ => route_by_path(request, config),
        };
        let held = tokio::spawn(async move {
            let conn = quic.accept().await?.await.ok()?;
            conn.closed().await;
            Some(())
        });
        let proxy = start_proxy(template, None, Arc::new(router), observer.clone()).await;
        let url = format!("https://{}/to/{port}", proxy.addr);
        let conn = connect(&client(None), url, offer).await.expect("accepted");

        let (mut send, _recv) = send_bi(&conn, &CLIENT_SETUP_14[..1]).await;
        tokio::time::sleep(Duration::from_millis(2500)).await;
        send.write_all(&CLIENT_SETUP_14[1..]).await.expect("write");
        let started = std::time::Instant::now();
        let decoded = |events: &[ProxyEvent]| {
            events.iter().any(|e| matches!(e, ProxyEvent::SetupMessage { .. }))
        };
        while !decoded(&observer.events()) {
            assert!(started.elapsed() < Duration::from_secs(3), "{:?}", observer.events());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        held.abort();
    })
    .await;
}

/// Datagrams that arrive while the draft is open are bounded, and the newest
/// are kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_datagram_flood_while_the_draft_is_open_is_bounded() {
    const SENT: u32 = 8000;
    /// QUIC's receive buffer is 1.25 MB.
    const BOUND: usize = 1_500_000;

    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), None, None);
    // Room for all of it, so only what the proxy holds is measured.
    let mut upstream = quinn::TransportConfig::default();
    upstream.datagram_send_buffer_size(64 << 20);
    let template = ProxySessionConfig {
        upstream_transport_config: Some(Arc::new(upstream)),
        ..session_template()
    };
    let proxy =
        start_proxy(template, None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver)).await;
    let endpoint = client(None);
    let url = format!("https://{}/to/{}", proxy.addr, relay.addr.port());
    let conn = connect(&endpoint, url, None).await.expect("accepted");
    let upstream = next_session(&mut relay).await;

    let _stream = send_bi(&conn, b" ").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut payload = [0u8; 1000];
    for n in 0..SENT {
        payload[..4].copy_from_slice(&n.to_be_bytes());
        conn.send_datagram(payload).expect("sent");
        if n % 200 == 199 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    let (mut bytes, mut last) = (0, 0);
    while let Ok(got) =
        tokio::time::timeout(Duration::from_secs(3), upstream.receive_datagram()).await
    {
        let got = got.expect("received");
        bytes += got.len();
        last = u32::from_be_bytes(got[..4].try_into().expect("4 bytes"));
    }
    assert!(bytes < BOUND, "{bytes} bytes were held");
    assert!(last >= SENT - 100, "the newest datagram through was {last}");
}

/// Gone right after its first bytes, a client still settles its draft.
#[tokio::test]
async fn a_client_gone_after_its_first_bytes_is_not_misread() {
    use moqtap_proxy::event::ProxyEvent;

    for lifetime in [0, 1, 5, 20] {
        let (conn, _upstream, observer, _running) = unnamed_session().await;
        send_uni(&conn, SETUP_22).await;
        tokio::time::sleep(Duration::from_millis(lifetime)).await;
        conn.close(0u32.into(), b"");
        started_and_ended(&observer).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let events = observer.events();
        let misread = events.iter().any(|e| matches!(e, ProxyEvent::ParseError { .. }));
        assert!(!misread, "after {lifetime} ms: {events:?}");
    }
}

/// CLIENT_SETUP with a version of drafts 07-14 is decoded, even when a data
/// stream overtakes it.
#[tokio::test]
async fn a_draft_14_client_without_protocols_is_decoded() {
    use moqtap_proxy::event::ProxyEvent;

    let (conn, upstream, observer, _running) = unnamed_session().await;
    send_uni(&conn, SUBGROUP_14).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _client = send_bi(&conn, CLIENT_SETUP_14).await;
    let _relay = expect_bi(&upstream, CLIENT_SETUP_14).await;
    assert_eq!(read_uni(&upstream).await, SUBGROUP_14);

    conn.close(0u32.into(), b"");
    started_and_ended(&observer).await;
    let events = observer.events();
    let has = |what: &dyn Fn(&ProxyEvent) -> bool| events.iter().any(what);
    assert!(has(&|e| matches!(e, ProxyEvent::SetupMessage { .. })), "{events:?}");
    assert!(has(&|e| matches!(e, ProxyEvent::Object { .. })), "{events:?}");
    assert!(!has(&|e| matches!(e, ProxyEvent::ProtocolNotDecodable { .. })), "{events:?}");
    assert!(!has(&|e| matches!(e, ProxyEvent::ParseError { .. })), "{events:?}");
}

/// A stream reset before its type is whole does not reach the relay as a
/// finished one.
#[cfg(feature = "wt-protocol")]
#[tokio::test]
async fn a_stream_reset_before_its_type_is_not_finished() {
    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), Some("\"moqt-22\""), None);
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver))
            .await;
    let url = format!("https://{}/to/{}", proxy.addr, relay.addr.port());
    let conn = connect(&client(None), url, Some("\"moqt-22\"")).await.expect("accepted");
    let upstream = next_session(&mut relay).await;

    let mut send = conn.open_uni().await.expect("open_uni").await.expect("opened");
    send.write_all(&SETUP_22[..1]).await.expect("write");
    tokio::time::sleep(Duration::from_millis(200)).await;
    send.reset(7u32.into()).expect("reset");
    expect_reset(async { upstream.accept_uni().await.expect("accept_uni") }).await;
}

/// A client closing its session cuts every open stream off, which is the end
/// of the session and no failure of theirs.
#[cfg(feature = "wt-protocol")]
#[tokio::test]
async fn streams_open_when_a_session_ends_are_not_errors() {
    use moqtap_proxy::event::ProxyEvent;

    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), Some("\"moqt-22\""), None);
    for closer in ["client", "relay"] {
        let observer = Arc::new(common::RecordingObserver::new());
        let proxy =
            start_proxy(session_template(), None, Arc::new(route_by_path), observer.clone()).await;
        let endpoint = client(None);
        let url = format!("https://{}/to/{}", proxy.addr, relay.addr.port());
        let conn = connect(&endpoint, url, Some("\"moqt-22\"")).await.expect("accepted");
        let upstream = next_session(&mut relay).await;

        let mut open = Vec::new();
        for (from, to) in [(&conn, &upstream), (&upstream, &conn)] {
            for head in [SETUP_22, &[0x10, 0x01, 0x00, 0x80]] {
                let mut send = from.open_uni().await.expect("open_uni").await.expect("opened");
                send.write_all(head).await.expect("write");
                let mut recv = to.accept_uni().await.expect("accept_uni");
                let mut got = vec![0; head.len()];
                recv.read_exact(&mut got).await.expect("read");
                open.push((send, recv));
            }
        }
        let _client = send_bi(&conn, &[0x03]).await;
        let _relay = expect_bi(&upstream, &[0x03]).await;

        match closer {
            "client" => conn.close(0u32.into(), b""),
            _ => upstream.close(0u32.into(), b""),
        }
        started_and_ended(&observer).await;
        // The streams end on their own tasks, after the session's.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let events = observer.events();
        let errors: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, ProxyEvent::ParseError { .. } | ProxyEvent::Impairment { .. }))
            .collect();
        assert!(errors.is_empty(), "closed by the {closer}: {errors:?}");
    }
}

/// A raw-QUIC relay runs the session on the configured draft, and the client
/// is told so if it offered that draft.
#[cfg(feature = "wt-protocol")]
#[tokio::test]
async fn a_client_of_a_raw_quic_relay_is_told_the_draft_it_offered() {
    let (server, addr) = common::spawn_quic_server(&[b"moqt-22"]);
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Some(incoming) = server.accept().await {
            open.extend(incoming.await);
        }
    });
    let template = ProxySessionConfig {
        draft: DraftVersion::Draft22,
        upstream_transport: UpstreamTransportType::Quic,
        upstream_addr: addr.to_string(),
        ..session_template()
    };
    let router = |_: &RouteRequest<'_>, config: ProxySessionConfig| Ok(config);
    let proxy = start_proxy(template, None, Arc::new(router), Arc::new(NoOpProxyObserver)).await;
    let endpoint = client(None);
    for (offer, told) in [
        (Some("\"moqt-22\""), true),
        (Some("\"a, \\\"b\", \"moqt-18\";q=1 , \"moqt-22\";q=2"), true),
        (Some("\"moqt-18\", \"moq-00\""), false),
        (Some("\"x\\\"moqt-22\""), false),
        (Some("moqt-22"), false),
        (None, false),
    ] {
        let conn =
            connect(&endpoint, format!("https://{}/", proxy.addr), offer).await.expect("accepted");
        let answer = conn.connect_response().and_then(|r| r.get("wt-protocol")).map(str::to_owned);
        assert_eq!(answer.as_deref(), told.then_some("\"moqt-22\""), "{offer:?}");
    }
}

/// Without the protocol feature nothing is offered upstream and nothing is
/// answered.
#[cfg(not(feature = "wt-protocol"))]
#[tokio::test]
async fn without_the_protocol_feature_no_offer_is_passed_on() {
    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), None, None);
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver))
            .await;
    let _conn = connect(
        &client(None),
        format!("https://{}/to/{}", proxy.addr, relay.addr.port()),
        Some("\"moqt-16\""),
    )
    .await
    .expect("accepted");
    let _upstream = next_session(&mut relay).await;
    assert_eq!(relay.seen.lock().expect("uncontended")[0].offer, None);
}

// ── what identifies the client and the relay ───────────────────────────

/// The client's `Origin` reaches the relay as sent, `null` included, and a
/// client without one leaves the relay without one.
#[tokio::test]
async fn the_clients_origin_reaches_the_relay_and_none_is_invented() {
    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), None, None);
    let proxy =
        start_proxy(session_template(), None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver))
            .await;
    let url = format!("https://{}/to/{}", proxy.addr, relay.addr.port());

    for origin in [Some("https://player.example:8443"), Some("null"), None] {
        let fields: Vec<_> = origin.map(|o| ("origin", o)).into_iter().collect();
        let _conn = connect_with(&client(None), url.clone(), &fields).await.expect("accepted");
        let _upstream = next_session(&mut relay).await;
        let seen = relay.seen.lock().expect("uncontended").last().cloned().expect("recorded");
        assert_eq!(seen.origin.as_deref(), origin);
    }
}

/// A relay named by hostname gets it as the TLS server name and `:authority`,
/// with the query kept. One named by address gets no server name.
#[tokio::test]
async fn the_relay_gets_its_hostname_and_the_whole_path() {
    let bind = tokio::net::lookup_host("localhost:0")
        .await
        .expect("localhost resolves")
        .next()
        .expect("an address");
    for host in ["localhost".to_string(), SocketAddr::new(bind.ip(), 1).to_string()] {
        let host = host.strip_suffix(":1").unwrap_or(&host).to_string();
        let (chain, key) = common::self_signed_localhost();
        let mut relay = relay_at(bind, identity(chain, key), None, None);
        let authority = format!("{host}:{}", relay.addr.port());
        let url = format!("https://{authority}/moq/a%20b?token=x%2Fy&n=1");
        let router = move |_: &RouteRequest<'_>, mut config: ProxySessionConfig| {
            config.upstream_transport = UpstreamTransportType::WebTransport { url: url.clone() };
            Ok(config)
        };
        let proxy =
            start_proxy(session_template(), None, Arc::new(router), Arc::new(NoOpProxyObserver))
                .await;
        let _conn =
            connect(&client(None), format!("https://{}/", proxy.addr), None).await.expect("served");
        let _upstream = next_session(&mut relay).await;

        let seen = relay.seen.lock().expect("uncontended")[0].clone();
        assert_eq!(seen.server_name.as_deref(), (host == "localhost").then_some("localhost"));
        assert_eq!(seen.authority, authority);
        assert_eq!(seen.path, "/moq/a%20b?token=x%2Fy&n=1");
    }
}

// ── certificate pins ───────────────────────────────────────────────────

/// A certificate a browser would accept by hash: ECDSA P-256, valid for
/// under two weeks.
fn short_lived() -> (wtransport::Identity, [u8; 32]) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).expect("params");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(10);
    let cert = params.self_signed(&key).expect("self-sign");
    let der = cert.der().to_vec();
    let hash: [u8; 32] =
        ring::digest::digest(&ring::digest::SHA256, &der).as_ref().try_into().expect("32 bytes");
    let identity = identity(
        vec![rustls::pki_types::CertificateDer::from(der)],
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )),
    );
    (identity, hash)
}

#[tokio::test]
async fn a_pinned_relay_is_reached_with_verification_on() {
    let (identity, hash) = short_lived();
    let mut relay = relay(identity, None, None);
    let mut template = session_template();
    template.skip_upstream_cert_verify = false;
    template.upstream_server_certificate_hashes = vec![hash];
    let proxy =
        start_proxy(template, None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver)).await;

    let conn =
        connect(&client(None), format!("https://{}/to/{}", proxy.addr, relay.addr.port()), None)
            .await
            .expect("the pin matches");
    let upstream = next_session(&mut relay).await;
    send_uni(&conn, PAYLOAD).await;
    assert_eq!(read_uni(&upstream).await, PAYLOAD);
}

#[tokio::test]
async fn a_relay_that_does_not_match_its_pin_is_refused() {
    let (identity, mut hash) = short_lived();
    hash[0] ^= 1;
    let relay = relay(identity, None, None);
    let mut template = session_template();
    template.skip_upstream_cert_verify = false;
    template.upstream_server_certificate_hashes = vec![hash];
    let proxy =
        start_proxy(template, None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver)).await;

    let refused =
        connect(&client(None), format!("https://{}/to/{}", proxy.addr, relay.addr.port()), None)
            .await;
    assert_eq!(rejected_with(refused), Some(404));
    assert!(relay.seen.lock().expect("uncontended").is_empty(), "no request reached the relay");
}

// ── keep-alive ─────────────────────────────────────────────────────────

/// The default keep-alive is half of this: 3 s of slack for a loaded runner.
const IDLE: Duration = Duration::from_secs(6);

/// Whether a session left silent for `quiet` still carries a stream from the
/// relay to the client. Neither the client nor the relay sends keep-alives;
/// `relay_idle` and `client_idle` are their idle timeouts, and `profile` is
/// set on both proxy legs.
async fn survives_idle(
    relay_idle: Option<Duration>,
    client_idle: Option<Duration>,
    profile: Option<TransportProfile>,
    quiet: Duration,
) -> bool {
    let (chain, key) = common::self_signed_localhost();
    let mut relay = relay(identity(chain, key), None, relay_idle);
    let mut template = session_template();
    template.upstream_transport_profile = profile.clone();
    let proxy =
        start_proxy(template, profile, Arc::new(route_by_path), Arc::new(NoOpProxyObserver)).await;

    let conn = connect(
        &client(client_idle),
        format!("https://{}/to/{}", proxy.addr, relay.addr.port()),
        None,
    )
    .await
    .expect("accepted");
    let upstream = next_session(&mut relay).await;

    tokio::time::sleep(quiet).await;

    let Ok(send) = upstream.open_uni().await else { return false };
    let Ok(mut send) = send.await else { return false };
    if send.write_all(PAYLOAD).await.is_err() || send.finish().await.is_err() {
        return false;
    }
    let received = tokio::time::timeout(Duration::from_secs(3), conn.accept_uni()).await;
    let Ok(Ok(mut recv)) = received else { return false };
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while let Ok(Some(n)) = recv.read(&mut buf).await {
        got.extend_from_slice(&buf[..n]);
    }
    got == PAYLOAD
}

/// Every endpoint times out after [`IDLE`]; the session stays up across three
/// idle timeouts. `keep_alive` overrides both proxy legs.
async fn idle_session(keep_alive: Option<Duration>) -> bool {
    let mut profile = TransportProfile::default();
    profile.max_idle_timeout = Some(IDLE);
    profile.keep_alive_interval = keep_alive;
    survives_idle(Some(IDLE), Some(IDLE), Some(profile), IDLE * 3).await
}

/// No transport profile on either leg, and a relay that times out after 8 s.
#[tokio::test]
async fn a_minute_long_silence_survives_on_unconfigured_legs() {
    let quiet = Duration::from_secs(60);
    assert!(
        survives_idle(Some(Duration::from_secs(8)), None, None, quiet).await,
        "the session died while idle"
    );
}

#[tokio::test]
async fn an_idle_session_survives_on_the_default_keep_alives() {
    assert!(idle_session(None).await, "the session died while idle");
}

#[tokio::test]
async fn without_keep_alives_the_same_idle_session_dies() {
    assert!(!idle_session(Some(Duration::ZERO)).await, "the control survived; it proves nothing");
}

// ── how a WebTransport relay is dialled ────────────────────────────────

/// A relay whose certificate only a caller's CA vouches for is reached with
/// that CA and refused without it.
#[tokio::test]
async fn a_relay_under_the_callers_own_ca_is_reached_with_it_alone() {
    let ca_key = rcgen::KeyPair::generate().expect("key");
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).expect("self-sign");
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
        .expect("params")
        .signed_by(&key, &rcgen::Issuer::from_params(&ca, &ca_key))
        .expect("sign");
    let mut relay = relay(
        identity(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key.serialize_der(),
            )),
        ),
        None,
        None,
    );

    for trusted in [false, true] {
        let mut template = session_template();
        template.skip_upstream_cert_verify = false;
        template.upstream_ca_certs = trusted.then(|| ca_cert.der().to_vec()).into_iter().collect();
        let proxy =
            start_proxy(template, None, Arc::new(route_by_path), Arc::new(NoOpProxyObserver)).await;
        let url = format!("https://{}/to/{}", proxy.addr, relay.addr.port());
        let opened = connect(&client(None), url, None).await;
        if trusted {
            opened.expect("the CA vouches for the relay");
            next_session(&mut relay).await;
        } else {
            assert_eq!(rejected_with(opened), Some(404));
        }
    }
}

/// Localhost's two addresses, in the order they are dialled.
async fn two_addresses() -> Option<[SocketAddr; 2]> {
    let mut addrs: Vec<_> =
        tokio::net::lookup_host("localhost:0").await.expect("localhost resolves").collect();
    addrs.sort_by_key(SocketAddr::is_ipv6);
    addrs.dedup();
    let both = <[SocketAddr; 2]>::try_from(addrs).ok();
    if both.is_none() {
        eprintln!("skipped: localhost does not have two addresses here");
    }
    both
}

/// An address that never answers costs its share of the connect timeout, and
/// one that turns the connection away costs nothing; the relay's other address
/// is then used.
#[tokio::test]
async fn a_relay_is_reached_at_its_second_address() {
    let Some([first, second]) = two_addresses().await else { return };

    for turned_away in [false, true] {
        let (chain, key) = common::self_signed_localhost();
        let mut relay = relay_at(second, identity(chain, key), None, None);
        let port = relay.addr.port();
        let first = SocketAddr::new(first.ip(), port);
        // Either an endpoint that takes nobody, or a socket nobody reads.
        let (quic, _) = common::spawn_quic_server(&[b"h3"]);
        let silent = std::net::UdpSocket::bind(first).expect("the port is free there too");
        let _silent = match turned_away {
            true => {
                quic.rebind(silent).expect("rebind");
                let accepting = quic.clone();
                tokio::spawn(async move {
                    while let Some(incoming) = accepting.accept().await {
                        incoming.refuse();
                    }
                });
                None
            }
            false => Some(silent),
        };
        let proxy = to_localhost(port, false).await.0;
        let started = std::time::Instant::now();
        connect(&client(None), format!("https://{}/wt", proxy.addr), None).await.expect("served");
        next_session(&mut relay).await;
        let took = started.elapsed();
        let share = Duration::from_secs(2);
        assert_eq!(took >= share, !turned_away, "took {took:?}, turned away: {turned_away}");
    }
}

/// A proxy to `localhost:port`: over WebTransport for `/wt`, else over raw
/// QUIC, giving up after 4 s.
async fn to_localhost(port: u16, verify: bool) -> (Proxy, Arc<common::RecordingObserver>) {
    to_localhost_trusting(port, verify, Vec::new()).await
}

async fn to_localhost_trusting(
    port: u16,
    verify: bool,
    cas: Vec<Vec<u8>>,
) -> (Proxy, Arc<common::RecordingObserver>) {
    let router = move |request: &RouteRequest<'_>, mut config: ProxySessionConfig| {
        let RouteClient::WebTransport { path, .. } = request.client else {
            return Err(Rejection::Forbidden);
        };
        config.upstream_addr = format!("localhost:{port}");
        config.upstream_transport = match path {
            "/wt" => {
                UpstreamTransportType::WebTransport { url: format!("https://localhost:{port}/") }
            }
            _ => UpstreamTransportType::Quic,
        };
        config.skip_upstream_cert_verify = !verify;
        config.upstream_ca_certs = cas.clone();
        config.upstream_connect_timeout_secs = 4;
        Ok(config)
    };
    let observer = Arc::new(common::RecordingObserver::new());
    let proxy = start_proxy(session_template(), None, Arc::new(router), observer.clone()).await;
    (proxy, observer)
}

/// Accepts connections on `addr` with a certificate nobody vouches for.
fn untrusted_relay(addr: SocketAddr, alpns: &[&[u8]]) -> quinn::Endpoint {
    let (quic, _) = common::spawn_quic_server(alpns);
    quic.rebind(std::net::UdpSocket::bind(addr).expect("bind")).expect("rebind");
    let accepting = quic.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            let _ = incoming.await;
        }
    });
    quic
}

/// A relay that refuses every protocol offered has answered: that is reported
/// at once. One whose certificate fails is reported once its silent other
/// address has had its time.
#[tokio::test]
async fn a_failure_is_not_lost_to_a_silent_second_address() {
    let Some([first, second]) = two_addresses().await else { return };

    // Neither dial offers `moqt-16`.
    for (alpns, verify, reason) in [
        (&[&b"moqt-16"[..]][..], false, "error 120"),
        (&[&b"h3"[..], &b"moq-00"[..]][..], true, "certificate"),
    ] {
        let relay = untrusted_relay(first, alpns);
        let port = relay.local_addr().expect("addr").port();
        let _silent = std::net::UdpSocket::bind(SocketAddr::new(second.ip(), port)).expect("bind");
        for path in ["wt", "raw"] {
            let (proxy, observer) = to_localhost(port, verify).await;
            let started = std::time::Instant::now();
            let url = format!("https://{}/{path}", proxy.addr);
            assert_eq!(rejected_with(connect(&client(None), url, None).await), Some(404));
            let took = started.elapsed();
            let said = started_and_ended(&observer).await;
            assert!(said.contains(reason), "{path}: {said}");
            assert_eq!(took < Duration::from_secs(2), !verify, "{path}: took {took:?}");
        }
    }
}

/// One server with a bad certificate does not cost the relay's others.
#[tokio::test]
async fn a_bad_certificate_moves_on_to_the_next_address() {
    let Some([first, second]) = two_addresses().await else { return };

    let ca_key = rcgen::KeyPair::generate().expect("key");
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).expect("self-sign").der().to_vec();
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .expect("params")
        .signed_by(&key, &rcgen::Issuer::from_params(&ca, &ca_key))
        .expect("sign");
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());

    // WebTransport.
    let mut relay =
        relay_at(second, identity(vec![cert.der().clone()], key.clone_key()), None, None);
    let port = relay.addr.port();
    let bad = untrusted_relay(SocketAddr::new(first.ip(), port), &[b"h3"]);
    let (proxy, _) = to_localhost_trusting(port, true, vec![ca_cert.clone()]).await;
    let url = format!("https://{}/wt", proxy.addr);
    connect(&client(None), url, None).await.expect("the second address serves");
    next_session(&mut relay).await;
    drop(bad);

    // Raw QUIC.
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .expect("server cert");
    tls.alpn_protocols = vec![b"moq-00".to_vec()];
    let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC TLS");
    let config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    let good = quinn::Endpoint::server(config, second).expect("bind");
    let port = good.local_addr().expect("addr").port();
    let _bad = untrusted_relay(SocketAddr::new(first.ip(), port), &[b"moq-00"]);
    let (proxy, _) = to_localhost_trusting(port, true, vec![ca_cert]).await;
    let page = client(None);
    let url = format!("https://{}/raw", proxy.addr);
    let (opened, served) = tokio::join!(connect(&page, url, None), async {
        good.accept().await.expect("dialled").await
    });
    served.expect("the second address serves");
    opened.expect("the page is answered");
}

/// A dial that is cancelled closes the socket it was made on.
#[tokio::test]
async fn a_cancelled_dial_leaves_no_socket_open() {
    for path in ["wt", "raw"] {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let port = silent.local_addr().expect("addr").port();
        let router = move |request: &RouteRequest<'_>, mut config: ProxySessionConfig| {
            let RouteClient::WebTransport { path, .. } = request.client else {
                return Err(Rejection::Forbidden);
            };
            config.upstream_addr = format!("127.0.0.1:{port}");
            config.upstream_transport = match path {
                "/wt" => UpstreamTransportType::WebTransport {
                    url: format!("https://127.0.0.1:{port}/"),
                },
                _ => UpstreamTransportType::Quic,
            };
            config.upstream_connect_timeout_secs = 0;
            Ok(config)
        };
        let observer = Arc::new(common::RecordingObserver::new());
        let proxy = start_proxy(session_template(), None, Arc::new(router), observer.clone()).await;
        let url = format!("https://{}/{path}", proxy.addr);
        let pending = tokio::spawn(async move { connect(&client(None), url, None).await });
        let mut buf = [0; 2048];
        let (_, from) = tokio::time::timeout(TIMEOUT, silent.recv_from(&mut buf))
            .await
            .expect("the relay was dialled")
            .expect("received");
        let bind = SocketAddr::from(([0, 0, 0, 0], from.port()));
        assert!(std::net::UdpSocket::bind(bind).is_err(), "{path}: the dial's socket is open");

        let control = proxy.proxy.control();
        let id = control.sessions()[0];
        control.close_session(id, 0, b"stop").expect("the session is live");
        assert_eq!(rejected_with(pending.await.expect("the client task")), Some(404));
        let start = tokio::time::Instant::now();
        while std::net::UdpSocket::bind(bind).is_err() {
            assert!(start.elapsed() < TIMEOUT, "{path}: the socket is still open");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
