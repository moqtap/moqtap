//! What a raw-QUIC relay is dialled at and what TLS server name it is sent.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

/// Dial `host` at a relay bound to `bind`, over a socket of the session's own
/// or over a supplied IPv4 one; the server name the relay was sent.
async fn server_name_for(host: &str, bind: SocketAddr, supplied: bool) -> Option<String> {
    common::init_crypto();
    let (relay, _) = common::spawn_quic_server(&[b"moq-00"]);
    relay.rebind(std::net::UdpSocket::bind(bind).expect("bind")).expect("rebind");
    let port = relay.local_addr().expect("local_addr").port();

    let mut config = common::session_config(
        moqtap_proxy::capability::DEFAULT_DRAFT,
        SocketAddr::new(bind.ip(), port),
    );
    config.upstream_addr = format!("{host}:{port}");
    if supplied {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let runtime = quinn::default_runtime().expect("under tokio");
        config.upstream_socket = Some(runtime.wrap_udp_socket(socket).expect("wrap"));
    }
    let proxy = common::spawn_proxy_with(
        config,
        b"moq-00",
        std::sync::Arc::new(moqtap_proxy::observer::NoOpProxyObserver),
        std::sync::Arc::new(moqtap_proxy::hook::NoOpHook),
    );
    let _client = common::connect_client(proxy.addr, b"moq-00").await;
    let conn = tokio::time::timeout(Duration::from_secs(10), relay.accept())
        .await
        .expect("the relay was dialled")
        .expect("the relay is live")
        .await
        .expect("handshake");
    let name = common::server_name(&conn);
    proxy.shutdown().await;
    name
}

#[tokio::test]
async fn a_hostname_is_resolved_and_sent_as_the_server_name() {
    let bind = "127.0.0.1:0".parse().expect("literal");
    for supplied in [false, true] {
        let name = server_name_for("localhost", bind, supplied).await;
        assert_eq!(name.as_deref(), Some("localhost"), "supplied socket: {supplied}");
    }
}

#[tokio::test]
async fn an_ip_address_sends_no_server_name() {
    for (host, bind) in [("127.0.0.1", "127.0.0.1:0"), ("[::1]", "[::1]:0")] {
        assert_eq!(server_name_for(host, bind.parse().expect("literal"), false).await, None);
    }
}
