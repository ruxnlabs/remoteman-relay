//! Single-process UDP + optional TLS/TCP blind packet relay server loop.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

use crate::auth::AuthConfig;
use crate::core::{Ingress, RelayCore};
use crate::tls::{dispatch_actions, run_tls_accept_loop};
use crate::wire::MAX_PACKET_SIZE;

pub use crate::core::{OutboundAction, PeerTransport, RelayStats};

const SOCKET_BUFFER: usize = 8 << 20;
const REAP_TICK: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub max_peers: usize,
    pub max_bps_per_peer: Option<u64>,
    pub idle_secs: u64,
    pub stats_interval_secs: u64,
    pub auth: AuthConfig,
}

pub fn bind_udp_socket(addr: SocketAddr) -> Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
        .with_context(|| format!("create UDP socket for {addr}"))?;
    for size in [
        SOCKET_BUFFER,
        SOCKET_BUFFER / 2,
        SOCKET_BUFFER / 4,
        SOCKET_BUFFER / 8,
    ] {
        if socket.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [
        SOCKET_BUFFER,
        SOCKET_BUFFER / 2,
        SOCKET_BUFFER / 4,
        SOCKET_BUFFER / 8,
    ] {
        if socket.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    socket.set_nonblocking(true)?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("bind {addr}"))?;
    let std_sock: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_sock).context("wrap UdpSocket in tokio")
}

pub async fn run(
    cfg: ServerConfig,
    tls_listener: Option<(TcpListener, Arc<rustls::ServerConfig>)>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let socket = bind_udp_socket(cfg.listen)?;
    run_with_sockets(socket, tls_listener, cfg, shutdown).await
}

pub async fn run_with_socket(
    socket: UdpSocket,
    cfg: ServerConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    run_with_sockets(socket, None, cfg, shutdown).await
}

pub async fn run_with_sockets(
    socket: UdpSocket,
    tls_listener: Option<(TcpListener, Arc<rustls::ServerConfig>)>,
    cfg: ServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let local_addr = socket.local_addr().context("socket local_addr")?;
    tracing::info!(%local_addr, max_peers = cfg.max_peers, idle_secs = cfg.idle_secs, "remoteman-relay listening");

    let udp_sock = Arc::new(socket);
    let core = Arc::new(Mutex::new(RelayCore::new()));
    let cfg = Arc::new(cfg);

    let tls_task = tls_listener.map(|(listener, tls_cfg)| {
        tokio::spawn(run_tls_accept_loop(
            listener,
            tls_cfg,
            udp_sock.clone(),
            core.clone(),
            cfg.clone(),
            shutdown.clone(),
        ))
    });

    let mut buf = [0u8; MAX_PACKET_SIZE + 64];
    let mut tick = tokio::time::interval(REAP_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let stats_every = Duration::from_secs(cfg.stats_interval_secs.max(1));
    let idle_timeout = Duration::from_secs(cfg.idle_secs.max(1));
    let mut last_stats = Instant::now();
    let mut prev_pkts = 0u64;
    let mut prev_bytes = 0u64;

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
            _ = tick.tick() => {
                let now = Instant::now();
                let mut guard = core.lock().unwrap();
                guard.reap_idle(idle_timeout, now);
                let elapsed = now.saturating_duration_since(last_stats);
                if elapsed >= stats_every {
                    let secs = elapsed.as_secs_f64().max(0.001);
                    let dp = guard.stats.forwarded_packets - prev_pkts;
                    let db = guard.stats.forwarded_bytes - prev_bytes;
                    prev_pkts = guard.stats.forwarded_packets;
                    prev_bytes = guard.stats.forwarded_bytes;
                    last_stats = now;
                    tracing::info!(
                        active_peers = guard.active_peers(),
                        pps = (dp as f64 / secs).round() as u64,
                        bps = (db as f64 / secs).round() as u64,
                        total_forwarded_packets = guard.stats.forwarded_packets,
                        total_forwarded_bytes = guard.stats.forwarded_bytes,
                        dropped_unauth = guard.stats.dropped_unauth,
                        dropped_rate_limit = guard.stats.dropped_rate_limit,
                        dropped_queue_full = guard.stats.dropped_queue_full,
                        "relay stats"
                    );
                }
            }
            recv = udp_sock.recv_from(&mut buf) => {
                let (n, from) = match recv {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => {
                        tracing::warn!(error = %e, "udp recv_from error");
                        continue;
                    }
                };
                if n > MAX_PACKET_SIZE {
                    continue;
                }
                let actions = {
                    let mut guard = core.lock().unwrap();
                    guard.handle_packet(
                        Ingress::Udp(from),
                        &mut buf[..n],
                        local_addr,
                        cfg.auth.public_addr,
                        &cfg,
                        Instant::now(),
                    )
                };
                dispatch_actions(actions, &udp_sock, &core).await;
            }
        }
    }

    if let Some(t) = tls_task {
        let _ = t.await;
    }
    Ok(())
}
