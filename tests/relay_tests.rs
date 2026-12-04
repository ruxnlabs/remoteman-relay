use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use remoteman_relay::auth::{
    AuthConfig, BearerClaims, cert_fingerprint, now_unix_secs, sign_bearer_token,
};
use remoteman_relay::server::{ServerConfig, run_with_socket};
use remoteman_relay::wire::{
    ERR_BAD_SIG, ERR_BAD_TOKEN, ERR_EXPIRED, ERR_NOT_ALLOWED, MSG_DATA, Packet, auth_transcript,
    encode_auth, encode_data, encode_hello, encode_peer_addrs,
};

struct TestPeer {
    sock: UdpSocket,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    fp: [u8; 32],
}

impl TestPeer {
    async fn new() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["remoteman".to_owned()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.key_pair.serialize_der();
        let fp = cert_fingerprint(&cert_der);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Self {
            sock,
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
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ])
            .unwrap();
        signer.sign(msg).unwrap()
    }

    async fn recv_packet(&self) -> Vec<u8> {
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), self.sock.recv_from(&mut buf))
            .await
            .expect("timed out waiting for relay packet")
            .unwrap();
        buf[..n].to_vec()
    }

    async fn auth_handshake(&self, relay: SocketAddr, token: &[u8]) -> Result<u32, (u8, String)> {
        let hello = encode_hello(&self.cert_der, token).unwrap();
        self.sock.send_to(&hello, relay).await.unwrap();
        let raw = self.recv_packet().await;
        let nonce = match Packet::parse(&raw).unwrap() {
            Packet::Challenge { nonce, .. } => nonce,
            Packet::AuthErr { code, message } => return Err((code, message.to_owned())),
            other => panic!("unexpected packet: {other:?}"),
        };
        let sig = self.sign(&auth_transcript(&nonce, relay));
        let auth = encode_auth(&nonce, &sig).unwrap();
        self.sock.send_to(&auth, relay).await.unwrap();
        let raw2 = self.recv_packet().await;
        match Packet::parse(&raw2).unwrap() {
            Packet::AuthOk { ttl_secs } => Ok(ttl_secs),
            Packet::AuthErr { code, message } => Err((code, message.to_owned())),
            other => panic!("unexpected packet: {other:?}"),
        }
    }
}

async fn spawn_relay(
    cfg_fn: impl FnOnce(SocketAddr) -> ServerConfig,
) -> (SocketAddr, watch::Sender<bool>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let cfg = cfg_fn(addr);
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = run_with_socket(sock, cfg, rx).await;
    });
    (addr, tx)
}

fn base_cfg(listen: SocketAddr) -> ServerConfig {
    ServerConfig {
        listen,
        max_peers: 16,
        max_bps_per_peer: None,
        idle_secs: 60,
        stats_interval_secs: 60,
        auth: AuthConfig::default(),
    }
}

#[tokio::test]
async fn unauthenticated_data_dropped_and_relay_forwards_between_auth_peers() {
    let (relay, stop) = spawn_relay(|listen| {
        let mut cfg = base_cfg(listen);
        cfg.auth.token_secret = Some(b"topsecret".to_vec());
        cfg
    })
    .await;

    let host = TestPeer::new().await;
    let client = TestPeer::new().await;
    let rogue = TestPeer::new().await;

    assert!(host.auth_handshake(relay, b"topsecret").await.is_ok());
    assert_eq!(
        client.auth_handshake(relay, b"wrong").await.unwrap_err().0,
        ERR_BAD_TOKEN
    );
    assert!(client.auth_handshake(relay, b"topsecret").await.is_ok());

    // Unauthenticated DATA from rogue must be silently dropped and never reach host.
    let rogue_data = encode_data(&host.fp, b"rogue-injection").unwrap();
    rogue.sock.send_to(&rogue_data, relay).await.unwrap();
    let mut buf = [0u8; 256];
    assert!(
        tokio::time::timeout(Duration::from_millis(80), host.sock.recv_from(&mut buf))
            .await
            .is_err()
    );

    // Authenticated DATA swaps dst_fp -> src_fp.
    let c2h = encode_data(&host.fp, b"quic-client-hello").unwrap();
    client.sock.send_to(&c2h, relay).await.unwrap();
    let got = host.recv_packet().await;
    assert_eq!(got[4], MSG_DATA);
    assert_eq!(
        Packet::parse(&got).unwrap(),
        Packet::Data {
            peer_fp: client.fp,
            payload: b"quic-client-hello"
        }
    );

    // PEER_ADDRS returns host's observed addr to authenticated client.
    let query = encode_peer_addrs(&host.fp, &[]);
    client.sock.send_to(&query, relay).await.unwrap();
    let resp = client.recv_packet().await;
    assert_eq!(
        Packet::parse(&resp).unwrap(),
        Packet::PeerAddrs {
            peer_fp: host.fp,
            addrs: vec![host.sock.local_addr().unwrap()]
        }
    );

    let _ = stop.send(true);
}

#[tokio::test]
async fn challenge_replay_and_bad_sig_rejected() {
    let (relay, stop) = spawn_relay(base_cfg).await;
    let peer = TestPeer::new().await;

    let hello = encode_hello(&peer.cert_der, b"").unwrap();
    peer.sock.send_to(&hello, relay).await.unwrap();
    let raw = peer.recv_packet().await;
    let Packet::Challenge { nonce, .. } = Packet::parse(&raw).unwrap() else {
        panic!("expected challenge");
    };

    // Wrong signature rejected (and consumes the single-use challenge).
    let mut bad_sig = peer.sign(&auth_transcript(&nonce, relay));
    bad_sig[0] ^= 0x55;
    let bad_auth = encode_auth(&nonce, &bad_sig).unwrap();
    peer.sock.send_to(&bad_auth, relay).await.unwrap();
    let r1 = peer.recv_packet().await;
    assert!(matches!(
        Packet::parse(&r1).unwrap(),
        Packet::AuthErr {
            code: ERR_BAD_SIG,
            ..
        }
    ));

    // Fresh challenge, valid auth, then replay of the same AUTH packet must fail.
    peer.sock.send_to(&hello, relay).await.unwrap();
    let raw2 = peer.recv_packet().await;
    let Packet::Challenge { nonce: n2, .. } = Packet::parse(&raw2).unwrap() else {
        panic!("expected challenge");
    };
    let good_auth = encode_auth(&n2, &peer.sign(&auth_transcript(&n2, relay))).unwrap();
    peer.sock.send_to(&good_auth, relay).await.unwrap();
    assert!(matches!(
        Packet::parse(&peer.recv_packet().await).unwrap(),
        Packet::AuthOk { .. }
    ));
    peer.sock.send_to(&good_auth, relay).await.unwrap();
    assert!(matches!(
        Packet::parse(&peer.recv_packet().await).unwrap(),
        Packet::AuthErr {
            code: ERR_EXPIRED,
            ..
        }
    ));

    let _ = stop.send(true);
}

#[tokio::test]
async fn allowlist_and_rate_limit_enforced() {
    let allowed = TestPeer::new().await;
    let denied = TestPeer::new().await;
    let receiver = TestPeer::new().await;

    let (relay, stop) = spawn_relay(|listen| {
        let mut cfg = base_cfg(listen);
        cfg.max_bps_per_peer = Some(10_000);
        let mut set = HashSet::new();
        set.insert(allowed.fp);
        set.insert(receiver.fp);
        cfg.auth.allow_hosts = Some(set);
        cfg
    })
    .await;

    assert_eq!(
        denied.auth_handshake(relay, b"").await.unwrap_err().0,
        ERR_NOT_ALLOWED
    );
    assert!(allowed.auth_handshake(relay, b"").await.is_ok());
    assert!(receiver.auth_handshake(relay, b"").await.is_ok());

    // Initial burst capacity is 65,536 B; sending 100 x 1000 B payloads must drop the tail.
    let pkt = encode_data(&receiver.fp, &[0x99u8; 1000]).unwrap();
    for _ in 0..100 {
        allowed.sock.send_to(&pkt, relay).await.unwrap();
    }
    let mut forwarded = 0usize;
    let deadline = Instant::now() + Duration::from_millis(250);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(50), receiver.sock.recv_from(&mut buf))
            .await
        {
            Ok(Ok(_)) => forwarded += 1,
            _ => break,
        }
    }
    assert!(forwarded > 10 && forwarded <= 68, "forwarded={forwarded}");

    let _ = stop.send(true);
}

#[tokio::test]
async fn ed25519_bearer_token_expiry_and_host_scope() {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(kp.public_key().as_ref());

    let (relay, stop) = spawn_relay(|listen| {
        let mut cfg = base_cfg(listen);
        cfg.auth.token_pubkey = Some(pubkey);
        cfg
    })
    .await;

    let host_a = TestPeer::new().await;
    let host_b = TestPeer::new().await;
    let client = TestPeer::new().await;
    let now = now_unix_secs();

    let host_tok = sign_bearer_token(
        &kp,
        &BearerClaims {
            exp: now + 300,
            allowed_host_fp: None,
            peer_fp: None,
        },
    )
    .unwrap();
    assert!(
        host_a
            .auth_handshake(relay, host_tok.as_bytes())
            .await
            .is_ok()
    );
    assert!(
        host_b
            .auth_handshake(relay, host_tok.as_bytes())
            .await
            .is_ok()
    );

    let expired_tok = sign_bearer_token(
        &kp,
        &BearerClaims {
            exp: now.saturating_sub(10),
            allowed_host_fp: None,
            peer_fp: None,
        },
    )
    .unwrap();
    assert_eq!(
        client
            .auth_handshake(relay, expired_tok.as_bytes())
            .await
            .unwrap_err()
            .0,
        ERR_EXPIRED
    );

    let scoped_tok = sign_bearer_token(
        &kp,
        &BearerClaims {
            exp: now + 300,
            allowed_host_fp: Some(hex::encode(host_a.fp)),
            peer_fp: None,
        },
    )
    .unwrap();
    assert!(
        client
            .auth_handshake(relay, scoped_tok.as_bytes())
            .await
            .is_ok()
    );

    // Allowed host_a receives DATA; non-scoped host_b does not.
    client
        .sock
        .send_to(&encode_data(&host_b.fp, b"nope").unwrap(), relay)
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    assert!(
        tokio::time::timeout(Duration::from_millis(60), host_b.sock.recv_from(&mut buf))
            .await
            .is_err()
    );
    client
        .sock
        .send_to(&encode_data(&host_a.fp, b"yes").unwrap(), relay)
        .await
        .unwrap();
    assert_eq!(
        Packet::parse(&host_a.recv_packet().await).unwrap(),
        Packet::Data {
            peer_fp: client.fp,
            payload: b"yes"
        }
    );

    let _ = stop.send(true);
}
