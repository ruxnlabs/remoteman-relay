//! Single-process UDP blind packet relay server.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::auth::{
    AuthConfig, ChallengeTable, cert_fingerprint, check_allowlist, check_cert_spki, now_unix_secs,
    validate_token, verify_auth_for_socket,
};
use crate::wire::{
    DATA_HEADER_LEN, ERR_BAD_SIG, ERR_CAPACITY, ERR_EXPIRED, MAGIC, MAX_PACKET_SIZE, MSG_DATA,
    Packet, encode_auth_err, encode_auth_ok, encode_challenge, encode_peer_addrs,
};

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

#[derive(Debug, Clone)]
struct TokenBucket {
    rate_bps: u64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_bps: u64, now: Instant) -> Self {
        let capacity = (rate_bps / 2).max(65_536) as f64;
        Self {
            rate_bps,
            capacity,
            tokens: capacity,
            last_refill: now,
        }
    }

    fn allow(&mut self, bytes: usize, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate_bps as f64).min(self.capacity);
        let cost = bytes as f64;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct PeerEntry {
    addr: SocketAddr,
    last_seen: Instant,
    allowed_host_fp: Option<[u8; 32]>,
    bucket: Option<TokenBucket>,
}

#[derive(Debug, Default)]
pub struct RelayStats {
    pub forwarded_packets: u64,
    pub forwarded_bytes: u64,
    pub dropped_unauth: u64,
    pub dropped_rate_limit: u64,
    pub auth_ok: u64,
    pub auth_err: u64,
}

struct RelayState {
    peers_by_fp: HashMap<[u8; 32], PeerEntry>,
    fp_by_addr: HashMap<SocketAddr, [u8; 32]>,
    challenges: ChallengeTable,
    stats: RelayStats,
}

impl RelayState {
    fn new() -> Self {
        Self {
            peers_by_fp: HashMap::new(),
            fp_by_addr: HashMap::new(),
            challenges: ChallengeTable::default(),
            stats: RelayStats::default(),
        }
    }

    fn register_peer(
        &mut self,
        fp: [u8; 32],
        addr: SocketAddr,
        allowed_host_fp: Option<[u8; 32]>,
        max_bps: Option<u64>,
        now: Instant,
    ) {
        if let Some(prev) = self.peers_by_fp.remove(&fp) {
            self.fp_by_addr.remove(&prev.addr);
        }
        if let Some(old_fp) = self.fp_by_addr.remove(&addr)
            && old_fp != fp
        {
            self.peers_by_fp.remove(&old_fp);
        }
        self.fp_by_addr.insert(addr, fp);
        self.peers_by_fp.insert(
            fp,
            PeerEntry {
                addr,
                last_seen: now,
                allowed_host_fp,
                bucket: max_bps.map(|bps| TokenBucket::new(bps, now)),
            },
        );
    }

    fn reap_idle(&mut self, idle_timeout: Duration, now: Instant) {
        let expired_fps: Vec<[u8; 32]> = self
            .peers_by_fp
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.last_seen) > idle_timeout)
            .map(|(fp, _)| *fp)
            .collect();
        for fp in expired_fps {
            if let Some(entry) = self.peers_by_fp.remove(&fp) {
                self.fp_by_addr.remove(&entry.addr);
            }
        }
        self.challenges.prune(now);
    }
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

pub async fn run(cfg: ServerConfig, shutdown: watch::Receiver<bool>) -> Result<()> {
    let socket = bind_udp_socket(cfg.listen)?;
    run_with_socket(socket, cfg, shutdown).await
}

pub async fn run_with_socket(
    socket: UdpSocket,
    cfg: ServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let local_addr = socket.local_addr().context("socket local_addr")?;
    tracing::info!(%local_addr, max_peers = cfg.max_peers, idle_secs = cfg.idle_secs, "remoteman-relay listening");

    let mut state = RelayState::new();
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
                state.reap_idle(idle_timeout, now);
                let elapsed = now.saturating_duration_since(last_stats);
                if elapsed >= stats_every {
                    let secs = elapsed.as_secs_f64().max(0.001);
                    let dp = state.stats.forwarded_packets - prev_pkts;
                    let db = state.stats.forwarded_bytes - prev_bytes;
                    prev_pkts = state.stats.forwarded_packets;
                    prev_bytes = state.stats.forwarded_bytes;
                    last_stats = now;
                    tracing::info!(
                        active_peers = state.peers_by_fp.len(),
                        pps = (dp as f64 / secs).round() as u64,
                        bps = (db as f64 / secs).round() as u64,
                        total_forwarded_packets = state.stats.forwarded_packets,
                        total_forwarded_bytes = state.stats.forwarded_bytes,
                        dropped_unauth = state.stats.dropped_unauth,
                        dropped_rate_limit = state.stats.dropped_rate_limit,
                        "relay stats"
                    );
                }
            }
            recv = socket.recv_from(&mut buf) => {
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
                let now = Instant::now();
                handle_datagram(&socket, &mut buf[..n], from, local_addr, &cfg, &mut state, now).await;
            }
        }
    }
    Ok(())
}

async fn handle_datagram(
    socket: &UdpSocket,
    raw: &mut [u8],
    from: SocketAddr,
    local_addr: SocketAddr,
    cfg: &ServerConfig,
    state: &mut RelayState,
    now: Instant,
) {
    // Fast path for authenticated DATA packets (single map lookup + in-place fp swap).
    if raw.len() >= DATA_HEADER_LEN && raw[..4] == MAGIC && raw[4] == MSG_DATA {
        let mut dst_fp = [0u8; 32];
        dst_fp.copy_from_slice(&raw[5..DATA_HEADER_LEN]);
        let payload_len = raw.len() - DATA_HEADER_LEN;
        let Some(&src_fp) = state.fp_by_addr.get(&from) else {
            state.stats.dropped_unauth += 1;
            return;
        };
        let allowed = match state.peers_by_fp.get_mut(&src_fp) {
            Some(sender) => {
                sender.last_seen = now;
                if sender.allowed_host_fp.is_some_and(|req| req != dst_fp) {
                    false
                } else if let Some(bucket) = sender.bucket.as_mut() {
                    bucket.allow(payload_len, now)
                } else {
                    true
                }
            }
            None => false,
        };
        if !allowed {
            state.stats.dropped_rate_limit += 1;
            return;
        }
        let Some(dst_addr) = state.peers_by_fp.get(&dst_fp).map(|p| p.addr) else {
            return;
        };
        raw[5..DATA_HEADER_LEN].copy_from_slice(&src_fp);
        if socket.send_to(raw, dst_addr).await.is_ok() {
            state.stats.forwarded_packets += 1;
            state.stats.forwarded_bytes += payload_len as u64;
        }
        return;
    }

    let pkt = match Packet::parse(raw) {
        Ok(p) => p,
        Err(_) => return,
    };

    match pkt {
        Packet::Hello { cert_der, token } => {
            let fp = cert_fingerprint(cert_der);
            if let Err((code, msg)) = check_allowlist(&fp, &cfg.auth) {
                state.stats.auth_err += 1;
                let _ = socket.send_to(&encode_auth_err(code, msg), from).await;
                return;
            }
            let allowed_host_fp = match validate_token(token, &fp, &cfg.auth, now_unix_secs()) {
                Ok(v) => v,
                Err((code, msg)) => {
                    state.stats.auth_err += 1;
                    let _ = socket.send_to(&encode_auth_err(code, msg), from).await;
                    return;
                }
            };
            if let Err((code, msg)) = check_cert_spki(cert_der) {
                state.stats.auth_err += 1;
                let _ = socket.send_to(&encode_auth_err(code, msg), from).await;
                return;
            }
            let Some(nonce) =
                state
                    .challenges
                    .issue(now, from, cert_der.to_vec(), fp, allowed_host_fp)
            else {
                state.stats.auth_err += 1;
                let _ = socket
                    .send_to(&encode_auth_err(ERR_CAPACITY, "relay busy"), from)
                    .await;
                return;
            };
            let reply = encode_challenge(&nonce, from);
            let _ = socket.send_to(&reply, from).await;
        }
        Packet::Auth { nonce, sig } => {
            let Some(pending) = state.challenges.take(&nonce, now) else {
                state.stats.auth_err += 1;
                let _ = socket
                    .send_to(
                        &encode_auth_err(ERR_EXPIRED, "unknown or expired challenge"),
                        from,
                    )
                    .await;
                return;
            };
            if pending.from != from {
                state.stats.auth_err += 1;
                let _ = socket
                    .send_to(
                        &encode_auth_err(ERR_BAD_SIG, "source address mismatch"),
                        from,
                    )
                    .await;
                return;
            }
            let fp = match verify_auth_for_socket(
                &pending.cert_der,
                &nonce,
                sig,
                from,
                local_addr,
                cfg.auth.public_addr,
            ) {
                Ok(fp) if fp == pending.fp => fp,
                Ok(_) => {
                    state.stats.auth_err += 1;
                    let _ = socket
                        .send_to(&encode_auth_err(ERR_BAD_SIG, "fingerprint mismatch"), from)
                        .await;
                    return;
                }
                Err((code, msg)) => {
                    state.stats.auth_err += 1;
                    let _ = socket.send_to(&encode_auth_err(code, msg), from).await;
                    return;
                }
            };
            if !state.peers_by_fp.contains_key(&fp) && state.peers_by_fp.len() >= cfg.max_peers {
                state.stats.auth_err += 1;
                let _ = socket
                    .send_to(&encode_auth_err(ERR_CAPACITY, "peer table full"), from)
                    .await;
                return;
            }
            state.register_peer(fp, from, pending.allowed_host_fp, cfg.max_bps_per_peer, now);
            state.stats.auth_ok += 1;
            let reply = encode_auth_ok(cfg.idle_secs as u32);
            let _ = socket.send_to(&reply, from).await;
        }
        Packet::PeerAddrs { peer_fp, .. } => {
            let Some(&src_fp) = state.fp_by_addr.get(&from) else {
                state.stats.dropped_unauth += 1;
                return;
            };
            let allowed = state
                .peers_by_fp
                .get_mut(&src_fp)
                .map(|sender| {
                    sender.last_seen = now;
                    sender.allowed_host_fp.is_none_or(|req| req == peer_fp)
                })
                .unwrap_or(false);
            if !allowed {
                return;
            }
            let addrs: Vec<SocketAddr> = state
                .peers_by_fp
                .get(&peer_fp)
                .map(|p| vec![p.addr])
                .unwrap_or_default();
            let reply = encode_peer_addrs(&peer_fp, &addrs);
            let _ = socket.send_to(&reply, from).await;
        }
        Packet::Keepalive => {
            if let Some(&src_fp) = state.fp_by_addr.get(&from)
                && let Some(peer) = state.peers_by_fp.get_mut(&src_fp)
            {
                peer.last_seen = now;
            }
        }
        Packet::Data { .. }
        | Packet::Challenge { .. }
        | Packet::AuthOk { .. }
        | Packet::AuthErr { .. } => {}
    }
}
