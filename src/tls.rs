//! TLS 1.3 over TCP listener and length-prefixed RMR0 framing.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::core::{Ingress, OutboundAction, RelayCore};
use crate::queue::{DEFAULT_QUEUE_CAPACITY, DropOldestQueue, PushOutcome};
use crate::server::ServerConfig;
use crate::wire::{HEADER_LEN, MAX_PACKET_SIZE};

pub const RELAY_ALPN: &[u8] = b"rm-relay-v0";
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[allow(deprecated)]
fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<(Arc<rustls::ServerConfig>, String)> {
    let leaf = certs.first().context("empty certificate chain")?;
    let fp = hex::encode(Sha256::digest(leaf.as_ref()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("select TLS 1.3")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("load TLS certificate and key")?;
    cfg.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    Ok((Arc::new(cfg), fp))
}

pub fn load_tls_from_pem(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Arc<rustls::ServerConfig>, String)> {
    let cert_raw = std::fs::read_to_string(cert_path)
        .with_context(|| format!("read TLS cert {}", cert_path.display()))?;
    let certs: Vec<CertificateDer<'static>> = pem::parse_many(cert_raw)
        .context("parse PEM certificates")?
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| CertificateDer::from(p.into_contents()))
        .collect();
    if certs.is_empty() {
        bail!("no CERTIFICATE block in {}", cert_path.display());
    }

    let key_raw = std::fs::read_to_string(key_path)
        .with_context(|| format!("read TLS key {}", key_path.display()))?;
    let parsed = pem::parse_many(key_raw).context("parse PEM private key")?;
    let key = parsed
        .into_iter()
        .find_map(|p| match p.tag() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                p.into_contents(),
            ))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                p.into_contents(),
            ))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
                p.into_contents(),
            ))),
            _ => None,
        })
        .with_context(|| format!("no supported private key in {}", key_path.display()))?;

    build_server_config(certs, key)
}

pub fn generate_self_signed_tls() -> Result<(Arc<rustls::ServerConfig>, String)> {
    let made = rcgen::generate_simple_self_signed(vec![
        "remoteman-relay".to_owned(),
        "localhost".to_owned(),
    ])
    .context("generate self-signed relay cert")?;
    let certs = vec![CertificateDer::from(made.cert.der().to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.key_pair.serialize_der()));
    build_server_config(certs, key)
}

pub async fn run_tls_accept_loop(
    listener: TcpListener,
    tls_cfg: Arc<rustls::ServerConfig>,
    udp_sock: Arc<UdpSocket>,
    core: Arc<Mutex<RelayCore>>,
    cfg: Arc<ServerConfig>,
    mut shutdown: watch::Receiver<bool>,
) {
    let local_addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = %e, "tls listener local_addr failed");
            return;
        }
    };
    let acceptor = TlsAcceptor::from(tls_cfg);
    let max_conns = (cfg.max_peers * 2).max(16);
    let permits = Arc::new(Semaphore::new(max_conns));
    let next_id = AtomicU64::new(1);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, remote) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!(error = %e, "tls accept error");
                        continue;
                    }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let peer_id = next_id.fetch_add(1, Ordering::Relaxed);
                let acceptor = acceptor.clone();
                let udp_sock = udp_sock.clone();
                let core = core.clone();
                let cfg = cfg.clone();
                let stop = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_tls_conn(stream, remote, local_addr, peer_id, acceptor, udp_sock, core, cfg, stop).await;
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tls_conn(
    stream: TcpStream,
    remote: SocketAddr,
    local_addr: SocketAddr,
    peer_id: u64,
    acceptor: TlsAcceptor,
    udp_sock: Arc<UdpSocket>,
    core: Arc<Mutex<RelayCore>>,
    cfg: Arc<ServerConfig>,
    mut shutdown: watch::Receiver<bool>,
) {
    let tls_stream =
        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                tracing::debug!(%remote, error = %e, "tls handshake failed");
                return;
            }
            Err(_) => {
                tracing::debug!(%remote, "tls handshake timed out");
                return;
            }
        };

    let (mut reader, mut writer) = tokio::io::split(tls_stream);
    let out_queue = DropOldestQueue::new(DEFAULT_QUEUE_CAPACITY);
    let out_reader = out_queue.clone();

    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = out_reader.pop().await {
            if pkt.len() > MAX_PACKET_SIZE {
                continue;
            }
            let frame_hdr = (pkt.len() as u16).to_le_bytes();
            if writer.write_all(&frame_hdr).await.is_err() || writer.write_all(&pkt).await.is_err()
            {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let public_addr = cfg.auth.tls_public_addr.or(cfg.auth.public_addr);
    let mut len_buf = [0u8; 2];
    let mut buf = [0u8; MAX_PACKET_SIZE + 64];

    loop {
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            res = reader.read_exact(&mut len_buf) => {
                if res.is_err() {
                    break;
                }
                let len = u16::from_le_bytes(len_buf) as usize;
                if !(HEADER_LEN..=MAX_PACKET_SIZE).contains(&len) {
                    break;
                }
                if reader.read_exact(&mut buf[..len]).await.is_err() {
                    break;
                }
                let actions = {
                    let mut guard = core.lock().unwrap();
                    guard.handle_packet(
                        Ingress::Tls {
                            peer_id,
                            remote,
                            tx: out_queue.clone(),
                        },
                        &mut buf[..len],
                        local_addr,
                        public_addr,
                        &cfg,
                        Instant::now(),
                    )
                };
                dispatch_actions(actions, &udp_sock, &core).await;
            }
        }
    }

    core.lock().unwrap().remove_tls_peer(peer_id);
    out_queue.close();
    let _ = writer_task.await;
}

pub async fn dispatch_actions(
    actions: Vec<OutboundAction>,
    udp_sock: &UdpSocket,
    core: &Mutex<RelayCore>,
) {
    for action in actions {
        match action {
            OutboundAction::SendUdp(addr, pkt) => {
                let _ = udp_sock.send_to(&pkt, addr).await;
            }
            OutboundAction::SendTls(queue, pkt) => {
                if queue.push(pkt) == PushOutcome::DroppedOldest {
                    core.lock().unwrap().stats.dropped_queue_full += 1;
                }
            }
        }
    }
}
