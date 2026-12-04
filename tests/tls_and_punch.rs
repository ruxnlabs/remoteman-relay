use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

use remoteman_relay::auth::{AuthConfig, cert_fingerprint};
use remoteman_relay::server::{ServerConfig, run_with_sockets};
use remoteman_relay::tls::{RELAY_ALPN, generate_self_signed_tls};
use remoteman_relay::wire::{
    Packet, auth_transcript, encode_auth, encode_data, encode_hello, encode_peer_addrs,
};

#[derive(Debug)]
struct PinVerifier {
    expected_fp: String,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = hex::encode(Sha256::digest(cert.as_ref()));
        if got == self.expected_fp {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("pinned cert mismatch".into()))
        }
    }

    #[allow(deprecated)]
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    #[allow(deprecated)]
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct IdentityParts {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    fp: [u8; 32],
}

impl IdentityParts {
    fn generate() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["remoteman".to_owned()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.key_pair.serialize_der();
        let fp = cert_fingerprint(&cert_der);
        Self {
            cert_der,
            key_der,
            fp,
        }
    }

    #[allow(deprecated)]
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let provider = rustls::crypto::ring::default_provider();
        let signing = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                self.key_der.clone(),
            )))
            .unwrap();
        let signer = signing
            .choose_scheme(&[
                SignatureScheme::ED25519,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
            ])
            .unwrap();
        signer.sign(msg).unwrap()
    }
}

async fn send_tls_frame(s: &mut tokio_rustls::client::TlsStream<TcpStream>, pkt: &[u8]) {
    s.write_all(&(pkt.len() as u16).to_le_bytes())
        .await
        .unwrap();
    s.write_all(pkt).await.unwrap();
    s.flush().await.unwrap();
}

async fn recv_tls_frame(s: &mut tokio_rustls::client::TlsStream<TcpStream>) -> Vec<u8> {
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut len_buf))
        .await
        .unwrap()
        .unwrap();
    let len = u16::from_le_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await.unwrap();
    buf
}

#[allow(deprecated)]
async fn connect_and_auth_tls(
    tls_addr: SocketAddr,
    tls_fp: &str,
    id: &IdentityParts,
    token: &[u8],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier {
            expected_fp: tls_fp.to_owned(),
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(tls_addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();

    send_tls_frame(&mut tls, &encode_hello(&id.cert_der, token).unwrap()).await;
    let ch = recv_tls_frame(&mut tls).await;
    let Packet::Challenge { nonce, .. } = Packet::parse(&ch).unwrap() else {
        panic!("expected CHALLENGE");
    };
    let sig = id.sign(&auth_transcript(&nonce, tls_addr));
    send_tls_frame(&mut tls, &encode_auth(&nonce, &sig).unwrap()).await;
    let ok = recv_tls_frame(&mut tls).await;
    assert!(matches!(Packet::parse(&ok).unwrap(), Packet::AuthOk { .. }));
    tls
}

async fn spawn_dual_relay(secret: &str) -> (SocketAddr, SocketAddr, String, watch::Sender<bool>) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tcp.local_addr().unwrap();
    let (tls_cfg, tls_fp) = generate_self_signed_tls().unwrap();
    let cfg = ServerConfig {
        listen: udp_addr,
        max_peers: 32,
        max_bps_per_peer: None,
        idle_secs: 60,
        stats_interval_secs: 60,
        auth: AuthConfig {
            token_secret: Some(secret.as_bytes().to_vec()),
            ..AuthConfig::default()
        },
    };
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = run_with_sockets(udp, Some((tcp, tls_cfg)), cfg, rx).await;
    });
    (udp_addr, tls_addr, tls_fp, tx)
}

#[tokio::test]
async fn peer_addrs_pushes_simultaneously_to_both_udp_peers() {
    let (udp_addr, _, _, stop) = spawn_dual_relay("sec").await;
    let a = IdentityParts::generate();
    let b = IdentityParts::generate();
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    for (sock, id) in [(&sock_a, &a), (&sock_b, &b)] {
        sock.send_to(&encode_hello(&id.cert_der, b"sec").unwrap(), udp_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        let Packet::Challenge { nonce, .. } = Packet::parse(&buf[..n]).unwrap() else {
            panic!("expected CHALLENGE");
        };
        let sig = id.sign(&auth_transcript(&nonce, udp_addr));
        sock.send_to(&encode_auth(&nonce, &sig).unwrap(), udp_addr)
            .await
            .unwrap();
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        assert!(matches!(
            Packet::parse(&buf[..n]).unwrap(),
            Packet::AuthOk { .. }
        ));
    }

    // A queries PEER_ADDRS for B; relay replies to A AND pushes A's addr to B.
    sock_a
        .send_to(&encode_peer_addrs(&b.fp, &[]), udp_addr)
        .await
        .unwrap();
    let mut buf_a = [0u8; 256];
    let mut buf_b = [0u8; 256];
    let (na, _) = tokio::time::timeout(Duration::from_secs(2), sock_a.recv_from(&mut buf_a))
        .await
        .unwrap()
        .unwrap();
    let (nb, _) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut buf_b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        Packet::parse(&buf_a[..na]).unwrap(),
        Packet::PeerAddrs {
            peer_fp: b.fp,
            addrs: vec![sock_b.local_addr().unwrap()]
        }
    );
    assert_eq!(
        Packet::parse(&buf_b[..nb]).unwrap(),
        Packet::PeerAddrs {
            peer_fp: a.fp,
            addrs: vec![sock_a.local_addr().unwrap()]
        }
    );

    let _ = stop.send(true);
}

#[tokio::test]
async fn tls_to_tls_and_mixed_tls_to_udp_forwarding() {
    let (udp_addr, tls_addr, tls_fp, stop) = spawn_dual_relay("sec").await;
    let tls_peer_1 = IdentityParts::generate();
    let tls_peer_2 = IdentityParts::generate();
    let udp_peer = IdentityParts::generate();

    let mut s1 = connect_and_auth_tls(tls_addr, &tls_fp, &tls_peer_1, b"sec").await;
    let mut s2 = connect_and_auth_tls(tls_addr, &tls_fp, &tls_peer_2, b"sec").await;

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_sock
        .send_to(&encode_hello(&udp_peer.cert_der, b"sec").unwrap(), udp_addr)
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = udp_sock.recv_from(&mut buf).await.unwrap();
    let Packet::Challenge { nonce, .. } = Packet::parse(&buf[..n]).unwrap() else {
        panic!("expected CHALLENGE");
    };
    let sig = udp_peer.sign(&auth_transcript(&nonce, udp_addr));
    udp_sock
        .send_to(&encode_auth(&nonce, &sig).unwrap(), udp_addr)
        .await
        .unwrap();
    let (n, _) = udp_sock.recv_from(&mut buf).await.unwrap();
    assert!(matches!(
        Packet::parse(&buf[..n]).unwrap(),
        Packet::AuthOk { .. }
    ));

    // 1. TLS <-> TLS
    send_tls_frame(&mut s1, &encode_data(&tls_peer_2.fp, b"hello-tls").unwrap()).await;
    let got_tls = recv_tls_frame(&mut s2).await;
    assert_eq!(
        Packet::parse(&got_tls).unwrap(),
        Packet::Data {
            peer_fp: tls_peer_1.fp,
            payload: b"hello-tls"
        }
    );

    // 2. TLS -> UDP
    send_tls_frame(&mut s1, &encode_data(&udp_peer.fp, b"tls-to-udp").unwrap()).await;
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        Packet::parse(&buf[..n]).unwrap(),
        Packet::Data {
            peer_fp: tls_peer_1.fp,
            payload: b"tls-to-udp"
        }
    );

    // 3. UDP -> TLS
    udp_sock
        .send_to(
            &encode_data(&tls_peer_1.fp, b"udp-to-tls").unwrap(),
            udp_addr,
        )
        .await
        .unwrap();
    let got_back = recv_tls_frame(&mut s1).await;
    assert_eq!(
        Packet::parse(&got_back).unwrap(),
        Packet::Data {
            peer_fp: udp_peer.fp,
            payload: b"udp-to-tls"
        }
    );

    let _ = stop.send(true);
}
