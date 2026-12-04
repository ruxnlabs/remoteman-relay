//! Transport-agnostic RMR0 relay state machine, rate limiter, and peer routing.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::auth::{
    ChallengeTable, cert_fingerprint, check_allowlist, check_cert_spki, now_unix_secs,
    validate_token, verify_auth_for_socket,
};
use crate::queue::DropOldestQueue;
use crate::server::ServerConfig;
use crate::wire::{
    DATA_HEADER_LEN, ERR_BAD_SIG, ERR_CAPACITY, ERR_EXPIRED, MAGIC, MSG_DATA, Packet,
    encode_auth_err, encode_auth_ok, encode_challenge, encode_peer_addrs,
};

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

#[derive(Debug, Clone)]
pub enum PeerTransport {
    Udp(SocketAddr),
    Tls {
        peer_id: u64,
        tx: DropOldestQueue,
        remote: SocketAddr,
    },
}

impl PeerTransport {
    fn udp_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Udp(addr) => Some(*addr),
            Self::Tls { .. } => None,
        }
    }

    fn reply(&self, pkt: Vec<u8>) -> OutboundAction {
        match self {
            Self::Udp(addr) => OutboundAction::SendUdp(*addr, pkt),
            Self::Tls { tx, .. } => OutboundAction::SendTls(tx.clone(), pkt),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Ingress {
    Udp(SocketAddr),
    Tls {
        peer_id: u64,
        remote: SocketAddr,
        tx: DropOldestQueue,
    },
}

impl Ingress {
    fn remote_addr(&self) -> SocketAddr {
        match self {
            Self::Udp(addr) => *addr,
            Self::Tls { remote, .. } => *remote,
        }
    }

    fn into_transport(self) -> PeerTransport {
        match self {
            Self::Udp(addr) => PeerTransport::Udp(addr),
            Self::Tls {
                peer_id,
                remote,
                tx,
            } => PeerTransport::Tls {
                peer_id,
                tx,
                remote,
            },
        }
    }

    fn reply(&self, pkt: Vec<u8>) -> OutboundAction {
        match self {
            Self::Udp(addr) => OutboundAction::SendUdp(*addr, pkt),
            Self::Tls { tx, .. } => OutboundAction::SendTls(tx.clone(), pkt),
        }
    }
}

#[derive(Debug)]
pub enum OutboundAction {
    SendUdp(SocketAddr, Vec<u8>),
    SendTls(DropOldestQueue, Vec<u8>),
}

#[derive(Debug)]
struct PeerEntry {
    transport: PeerTransport,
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
    pub dropped_queue_full: u64,
    pub auth_ok: u64,
    pub auth_err: u64,
}

pub struct RelayCore {
    peers_by_fp: HashMap<[u8; 32], PeerEntry>,
    fp_by_udp_addr: HashMap<SocketAddr, [u8; 32]>,
    fp_by_tls_id: HashMap<u64, [u8; 32]>,
    challenges: ChallengeTable,
    pub stats: RelayStats,
}

impl Default for RelayCore {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayCore {
    pub fn new() -> Self {
        Self {
            peers_by_fp: HashMap::new(),
            fp_by_udp_addr: HashMap::new(),
            fp_by_tls_id: HashMap::new(),
            challenges: ChallengeTable::default(),
            stats: RelayStats::default(),
        }
    }

    pub fn active_peers(&self) -> usize {
        self.peers_by_fp.len()
    }

    fn lookup_sender_fp(&self, ingress: &Ingress) -> Option<[u8; 32]> {
        match ingress {
            Ingress::Udp(addr) => self.fp_by_udp_addr.get(addr).copied(),
            Ingress::Tls { peer_id, .. } => self.fp_by_tls_id.get(peer_id).copied(),
        }
    }

    fn register_peer(
        &mut self,
        fp: [u8; 32],
        transport: PeerTransport,
        allowed_host_fp: Option<[u8; 32]>,
        max_bps: Option<u64>,
        now: Instant,
    ) {
        if let Some(prev) = self.peers_by_fp.remove(&fp) {
            self.remove_reverse_mapping(&prev.transport);
        }
        match &transport {
            PeerTransport::Udp(addr) => {
                if let Some(old_fp) = self.fp_by_udp_addr.remove(addr)
                    && old_fp != fp
                {
                    self.peers_by_fp.remove(&old_fp);
                }
                self.fp_by_udp_addr.insert(*addr, fp);
            }
            PeerTransport::Tls { peer_id, .. } => {
                if let Some(old_fp) = self.fp_by_tls_id.remove(peer_id)
                    && old_fp != fp
                {
                    self.peers_by_fp.remove(&old_fp);
                }
                self.fp_by_tls_id.insert(*peer_id, fp);
            }
        }
        self.peers_by_fp.insert(
            fp,
            PeerEntry {
                transport,
                last_seen: now,
                allowed_host_fp,
                bucket: max_bps.map(|bps| TokenBucket::new(bps, now)),
            },
        );
    }

    fn remove_reverse_mapping(&mut self, transport: &PeerTransport) {
        match transport {
            PeerTransport::Udp(addr) => {
                self.fp_by_udp_addr.remove(addr);
            }
            PeerTransport::Tls { peer_id, .. } => {
                self.fp_by_tls_id.remove(peer_id);
            }
        }
    }

    pub fn remove_tls_peer(&mut self, peer_id: u64) {
        if let Some(fp) = self.fp_by_tls_id.remove(&peer_id)
            && let Some(entry) = self.peers_by_fp.get(&fp)
            && matches!(entry.transport, PeerTransport::Tls { peer_id: id, .. } if id == peer_id)
        {
            self.peers_by_fp.remove(&fp);
        }
    }

    pub fn reap_idle(&mut self, idle_timeout: Duration, now: Instant) {
        let expired_fps: Vec<[u8; 32]> = self
            .peers_by_fp
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.last_seen) > idle_timeout)
            .map(|(fp, _)| *fp)
            .collect();
        for fp in expired_fps {
            if let Some(entry) = self.peers_by_fp.remove(&fp) {
                self.remove_reverse_mapping(&entry.transport);
                if let PeerTransport::Tls { tx, .. } = entry.transport {
                    tx.close();
                }
            }
        }
        self.challenges.prune(now);
    }

    pub fn handle_packet(
        &mut self,
        ingress: Ingress,
        raw: &mut [u8],
        local_addr: SocketAddr,
        public_addr: Option<SocketAddr>,
        cfg: &ServerConfig,
        now: Instant,
    ) -> Vec<OutboundAction> {
        if raw.len() >= DATA_HEADER_LEN && raw[..4] == MAGIC && raw[4] == MSG_DATA {
            return self.handle_data(&ingress, raw, now);
        }
        let Ok(pkt) = Packet::parse(raw) else {
            return Vec::new();
        };
        let from = ingress.remote_addr();
        match pkt {
            Packet::Hello { cert_der, token } => {
                self.handle_hello(&ingress, from, cert_der, token, cfg, now)
            }
            Packet::Auth { nonce, sig } => {
                self.handle_auth(ingress, from, nonce, sig, local_addr, public_addr, cfg, now)
            }
            Packet::PeerAddrs { peer_fp, .. } => self.handle_peer_addrs(&ingress, peer_fp, now),
            Packet::Keepalive => {
                if let Some(src_fp) = self.lookup_sender_fp(&ingress)
                    && let Some(peer) = self.peers_by_fp.get_mut(&src_fp)
                {
                    peer.last_seen = now;
                }
                Vec::new()
            }
            Packet::Data { .. }
            | Packet::Challenge { .. }
            | Packet::AuthOk { .. }
            | Packet::AuthErr { .. } => Vec::new(),
        }
    }

    fn handle_data(
        &mut self,
        ingress: &Ingress,
        raw: &mut [u8],
        now: Instant,
    ) -> Vec<OutboundAction> {
        let mut dst_fp = [0u8; 32];
        dst_fp.copy_from_slice(&raw[5..DATA_HEADER_LEN]);
        let payload_len = raw.len() - DATA_HEADER_LEN;
        let Some(src_fp) = self.lookup_sender_fp(ingress) else {
            self.stats.dropped_unauth += 1;
            return Vec::new();
        };
        let allowed = match self.peers_by_fp.get_mut(&src_fp) {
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
            self.stats.dropped_rate_limit += 1;
            return Vec::new();
        }
        let Some(dst_transport) = self.peers_by_fp.get(&dst_fp).map(|p| p.transport.clone()) else {
            return Vec::new();
        };
        raw[5..DATA_HEADER_LEN].copy_from_slice(&src_fp);
        self.stats.forwarded_packets += 1;
        self.stats.forwarded_bytes += payload_len as u64;
        vec![dst_transport.reply(raw.to_vec())]
    }

    fn handle_hello(
        &mut self,
        ingress: &Ingress,
        from: SocketAddr,
        cert_der: &[u8],
        token: &[u8],
        cfg: &ServerConfig,
        now: Instant,
    ) -> Vec<OutboundAction> {
        let fp = cert_fingerprint(cert_der);
        if let Err((code, msg)) = check_allowlist(&fp, &cfg.auth) {
            self.stats.auth_err += 1;
            return vec![ingress.reply(encode_auth_err(code, msg))];
        }
        let allowed_host_fp = match validate_token(token, &fp, &cfg.auth, now_unix_secs()) {
            Ok(v) => v,
            Err((code, msg)) => {
                self.stats.auth_err += 1;
                return vec![ingress.reply(encode_auth_err(code, msg))];
            }
        };
        if let Err((code, msg)) = check_cert_spki(cert_der) {
            self.stats.auth_err += 1;
            return vec![ingress.reply(encode_auth_err(code, msg))];
        }
        let Some(nonce) = self
            .challenges
            .issue(now, from, cert_der.to_vec(), fp, allowed_host_fp)
        else {
            self.stats.auth_err += 1;
            return vec![ingress.reply(encode_auth_err(ERR_CAPACITY, "relay busy"))];
        };
        vec![ingress.reply(encode_challenge(&nonce, from))]
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_auth(
        &mut self,
        ingress: Ingress,
        from: SocketAddr,
        nonce: [u8; 32],
        sig: &[u8],
        local_addr: SocketAddr,
        public_addr: Option<SocketAddr>,
        cfg: &ServerConfig,
        now: Instant,
    ) -> Vec<OutboundAction> {
        let Some(pending) = self.challenges.take(&nonce, now) else {
            self.stats.auth_err += 1;
            return vec![
                ingress.reply(encode_auth_err(ERR_EXPIRED, "unknown or expired challenge")),
            ];
        };
        if pending.from != from {
            self.stats.auth_err += 1;
            return vec![ingress.reply(encode_auth_err(ERR_BAD_SIG, "source address mismatch"))];
        }
        let fp = match verify_auth_for_socket(
            &pending.cert_der,
            &nonce,
            sig,
            from,
            local_addr,
            public_addr,
        ) {
            Ok(fp) if fp == pending.fp => fp,
            Ok(_) => {
                self.stats.auth_err += 1;
                return vec![ingress.reply(encode_auth_err(ERR_BAD_SIG, "fingerprint mismatch"))];
            }
            Err((code, msg)) => {
                self.stats.auth_err += 1;
                return vec![ingress.reply(encode_auth_err(code, msg))];
            }
        };
        if !self.peers_by_fp.contains_key(&fp) && self.peers_by_fp.len() >= cfg.max_peers {
            self.stats.auth_err += 1;
            return vec![ingress.reply(encode_auth_err(ERR_CAPACITY, "peer table full"))];
        }
        self.register_peer(
            fp,
            ingress.clone().into_transport(),
            pending.allowed_host_fp,
            cfg.max_bps_per_peer,
            now,
        );
        self.stats.auth_ok += 1;
        vec![ingress.reply(encode_auth_ok(cfg.idle_secs as u32).to_vec())]
    }

    fn handle_peer_addrs(
        &mut self,
        ingress: &Ingress,
        peer_fp: [u8; 32],
        now: Instant,
    ) -> Vec<OutboundAction> {
        let Some(src_fp) = self.lookup_sender_fp(ingress) else {
            self.stats.dropped_unauth += 1;
            return Vec::new();
        };
        let sender_udp = match self.peers_by_fp.get_mut(&src_fp) {
            Some(sender) => {
                sender.last_seen = now;
                if sender.allowed_host_fp.is_some_and(|req| req != peer_fp) {
                    return Vec::new();
                }
                sender.transport.udp_addr()
            }
            None => return Vec::new(),
        };
        let (target_udp, target_allows_src) = match self.peers_by_fp.get(&peer_fp) {
            Some(target) => (
                target.transport.udp_addr(),
                target.allowed_host_fp.is_none_or(|req| req == src_fp),
            ),
            None => (None, false),
        };
        let addrs: Vec<SocketAddr> = target_udp.into_iter().collect();
        let mut actions = vec![ingress.reply(encode_peer_addrs(&peer_fp, &addrs))];
        if let (Some(src_addr), Some(dst_addr)) = (sender_udp, target_udp)
            && target_allows_src
            && src_fp != peer_fp
        {
            actions.push(OutboundAction::SendUdp(
                dst_addr,
                encode_peer_addrs(&src_fp, &[src_addr]),
            ));
        }
        actions
    }
}
