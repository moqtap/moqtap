//! Over WebTransport, `poll_write` writes what it says it took and reports the
//! peer's STOP_SENDING code, and `finish` needs no runtime.

#![cfg(feature = "webtransport")]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use moqtap_client::transport::webtransport::WebTransportTransport;
use moqtap_client::transport::{RecvStream, SendStream, TransportError};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

const PATIENCE: Duration = Duration::from_secs(10);

/// A client session and the server's end of it.
async fn session() -> (WebTransportTransport, WebTransportTransport) {
    common::init_crypto();
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keypair");
    let cert = CertificateParams::new(vec!["localhost".into()])
        .expect("params")
        .self_signed(&key_pair)
        .expect("self-sign");
    let identity = wtransport::Identity::new(
        wtransport::tls::CertificateChain::single(
            wtransport::tls::Certificate::from_der(cert.der().to_vec()).expect("DER"),
        ),
        wtransport::tls::PrivateKey::from_der_pkcs8(key_pair.serialize_der()),
    );
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = wtransport::Endpoint::server(
        wtransport::ServerConfig::builder().with_bind_address(bind).with_identity(identity).build(),
    )
    .expect("server");
    let addr = server.local_addr().expect("local_addr");
    let accepting = tokio::spawn(async move {
        let request = server.accept().await.await.expect("session request");
        let conn = WebTransportTransport::new(request.accept().await.expect("accept"));
        (conn, server)
    });
    let client = wtransport::Endpoint::client(
        wtransport::ClientConfig::builder().with_bind_default().with_no_cert_validation().build(),
    )
    .expect("client");
    let conn = WebTransportTransport::new(
        client.connect(format!("https://{addr}/")).await.expect("connect"),
    );
    let (server_conn, server) = accepting.await.expect("server task");
    std::mem::forget((server, client));
    (conn, server_conn)
}

/// Write all of `buf` through `poll_write` alone.
async fn poll_write_all(send: &mut SendStream, mut buf: &[u8]) -> Result<(), TransportError> {
    while !buf.is_empty() {
        let n = std::future::poll_fn(|cx| send.poll_write(cx, buf)).await?;
        buf = &buf[n..];
    }
    Ok(())
}

async fn read_to_end(recv: &mut RecvStream) -> Vec<u8> {
    let mut all = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Some(n) = recv.read(&mut chunk).await.expect("read") {
        all.extend_from_slice(&chunk[..n]);
    }
    all
}

#[tokio::test]
async fn poll_write_delivers_every_byte_it_took() {
    let (client, server) = session().await;
    let mut send = client.open_uni().await.expect("open_uni");
    let payload: Vec<u8> = (0..20_000u32).map(|n| n as u8).collect();
    poll_write_all(&mut send, &payload).await.expect("poll_write");
    send.finish().expect("finish");
    let mut recv = server.accept_uni().await.expect("accept_uni");
    let got = tokio::time::timeout(PATIENCE, read_to_end(&mut recv)).await.expect("never ended");
    assert_eq!(got, payload);
}

#[tokio::test]
async fn poll_write_reports_the_peers_stop_sending_code() {
    let (client, server) = session().await;
    let (mut send, _recv) = client.open_bi().await.expect("open_bi");
    poll_write_all(&mut send, &[0]).await.expect("open the stream at the peer");
    let (_server_send, mut server_recv) = server.accept_bi().await.expect("accept_bi");
    server_recv.stop(9).expect("stop");
    let failed = tokio::time::timeout(PATIENCE, async {
        loop {
            if let Err(e) = poll_write_all(&mut send, &[0; 1024]).await {
                return e;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("STOP_SENDING never reached the writer");
    assert!(matches!(failed, TransportError::Stopped(9)), "got {failed:?}");
}

#[tokio::test]
async fn finish_on_a_thread_with_no_runtime_ends_the_stream() {
    let (client, server) = session().await;
    let mut send = client.open_uni().await.expect("open_uni");
    poll_write_all(&mut send, b"last").await.expect("poll_write");
    std::thread::spawn(move || send.finish())
        .join()
        .expect("finish needed a runtime")
        .expect("finish");
    let mut recv = server.accept_uni().await.expect("accept_uni");
    let got = tokio::time::timeout(PATIENCE, read_to_end(&mut recv)).await.expect("never ended");
    assert_eq!(got, b"last");
}
