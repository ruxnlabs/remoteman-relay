//! RMR0 wire protocol parser and serializer.
//!
//! Every datagram starts with `[0x00, b'R', b'M', b'R']` (`\0RMR`) followed by a 1-byte
//! message type. All integer fields are little-endian.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const MAGIC: [u8; 4] = [0x00, b'R', b'M', b'R'];
pub const MAX_PACKET_SIZE: usize = 1500;
pub const HEADER_LEN: usize = 5;
pub const DATA_HEADER_LEN: usize = 37;
/// Anti-amplification floor: HELLO must be at least as large as the largest CHALLENGE (56B).
pub const MIN_HELLO_LEN: usize = 64;

pub const MSG_HELLO: u8 = 0x01;
pub const MSG_CHALLENGE: u8 = 0x02;
pub const MSG_AUTH: u8 = 0x03;
pub const MSG_AUTH_OK: u8 = 0x04;
pub const MSG_AUTH_ERR: u8 = 0x05;
pub const MSG_DATA: u8 = 0x10;
pub const MSG_PEER_ADDRS: u8 = 0x11;
pub const MSG_KEEPALIVE: u8 = 0x12;

pub const ERR_BAD_TOKEN: u8 = 1;
pub const ERR_NOT_ALLOWED: u8 = 2;
pub const ERR_BAD_SIG: u8 = 3;
pub const ERR_BAD_CERT: u8 = 4;
pub const ERR_EXPIRED: u8 = 5;
pub const ERR_CAPACITY: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    TooLarge,
    BadMagic,
    UnknownType(u8),
    Malformed(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "packet too short"),
            Self::TooLarge => write!(f, "packet exceeds {MAX_PACKET_SIZE} bytes"),
            Self::BadMagic => write!(f, "invalid RMR0 magic"),
            Self::UnknownType(t) => write!(f, "unknown message type {t:#04x}"),
            Self::Malformed(msg) => write!(f, "malformed packet: {msg}"),
        }
    }
}

impl std::error::Error for WireError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet<'a> {
    Hello {
        cert_der: &'a [u8],
        token: &'a [u8],
    },
    Challenge {
        nonce: [u8; 32],
        observed: SocketAddr,
    },
    Auth {
        nonce: [u8; 32],
        sig: &'a [u8],
    },
    AuthOk {
        ttl_secs: u32,
    },
    AuthErr {
        code: u8,
        message: &'a str,
    },
    Data {
        peer_fp: [u8; 32],
        payload: &'a [u8],
    },
    PeerAddrs {
        peer_fp: [u8; 32],
        addrs: Vec<SocketAddr>,
    },
    Keepalive,
}

impl<'a> Packet<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, WireError> {
        if buf.len() > MAX_PACKET_SIZE {
            return Err(WireError::TooLarge);
        }
        if buf.len() < HEADER_LEN {
            return Err(WireError::TooShort);
        }
        if buf[..4] != MAGIC {
            return Err(WireError::BadMagic);
        }
        let msg_type = buf[4];
        let body = &buf[HEADER_LEN..];
        match msg_type {
            MSG_HELLO => {
                if buf.len() < MIN_HELLO_LEN {
                    return Err(WireError::TooShort);
                }
                let (cert_der, rest) = take_len_prefixed(body, "cert_der")?;
                if cert_der.is_empty() {
                    return Err(WireError::Malformed("empty cert_der"));
                }
                let (token, rest) = take_len_prefixed(rest, "token")?;
                if !rest.is_empty() {
                    return Err(WireError::Malformed("trailing bytes in HELLO"));
                }
                Ok(Self::Hello { cert_der, token })
            }
            MSG_CHALLENGE => {
                let (nonce, rest) = take_array::<32>(body, "nonce")?;
                let (observed, rest) = take_addr(rest)?;
                if !rest.is_empty() {
                    return Err(WireError::Malformed("trailing bytes in CHALLENGE"));
                }
                Ok(Self::Challenge { nonce, observed })
            }
            MSG_AUTH => {
                let (nonce, rest) = take_array::<32>(body, "nonce")?;
                let (sig, rest) = take_len_prefixed(rest, "sig")?;
                if sig.is_empty() {
                    return Err(WireError::Malformed("empty signature"));
                }
                if !rest.is_empty() {
                    return Err(WireError::Malformed("trailing bytes in AUTH"));
                }
                Ok(Self::Auth { nonce, sig })
            }
            MSG_AUTH_OK => {
                let (ttl, rest) = take_array::<4>(body, "ttl_secs")?;
                if !rest.is_empty() {
                    return Err(WireError::Malformed("trailing bytes in AUTH_OK"));
                }
                Ok(Self::AuthOk {
                    ttl_secs: u32::from_le_bytes(ttl),
                })
            }
            MSG_AUTH_ERR => {
                if body.is_empty() {
                    return Err(WireError::TooShort);
                }
                let code = body[0];
                let (msg_bytes, rest) = take_len_prefixed(&body[1..], "auth_err msg")?;
                if !rest.is_empty() {
                    return Err(WireError::Malformed("trailing bytes in AUTH_ERR"));
                }
                let message = std::str::from_utf8(msg_bytes)
                    .map_err(|_| WireError::Malformed("invalid utf-8 in AUTH_ERR"))?;
                Ok(Self::AuthErr { code, message })
            }
            MSG_DATA => {
                let (peer_fp, payload) = take_array::<32>(body, "peer_fp")?;
                Ok(Self::Data { peer_fp, payload })
            }
            MSG_PEER_ADDRS => {
                let (peer_fp, rest) = take_array::<32>(body, "peer_fp")?;
                if rest.is_empty() {
                    return Err(WireError::TooShort);
                }
                let count = rest[0] as usize;
                let mut rest = &rest[1..];
                let mut addrs = Vec::with_capacity(count.min(16));
                for _ in 0..count {
                    let (addr, next) = take_addr(rest)?;
                    addrs.push(addr);
                    rest = next;
                }
                if !rest.is_empty() {
                    return Err(WireError::Malformed("trailing bytes in PEER_ADDRS"));
                }
                Ok(Self::PeerAddrs { peer_fp, addrs })
            }
            MSG_KEEPALIVE => {
                if !body.is_empty() {
                    return Err(WireError::Malformed("non-empty KEEPALIVE"));
                }
                Ok(Self::Keepalive)
            }
            other => Err(WireError::UnknownType(other)),
        }
    }
}

pub fn auth_transcript(nonce: &[u8; 32], relay_addr: SocketAddr) -> Vec<u8> {
    let addr_str = relay_addr.to_string();
    let mut out = Vec::with_capacity(12 + 32 + addr_str.len());
    out.extend_from_slice(b"rm-relay-v0\n");
    out.extend_from_slice(nonce);
    out.extend_from_slice(addr_str.as_bytes());
    out
}

pub fn encode_challenge(nonce: &[u8; 32], observed: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + 32 + 19);
    out.extend_from_slice(&MAGIC);
    out.push(MSG_CHALLENGE);
    out.extend_from_slice(nonce);
    push_addr(&mut out, observed);
    out
}

pub fn encode_auth_ok(ttl_secs: u32) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[..4].copy_from_slice(&MAGIC);
    out[4] = MSG_AUTH_OK;
    out[5..9].copy_from_slice(&ttl_secs.to_le_bytes());
    out
}

pub fn encode_auth_err(code: u8, msg: &str) -> Vec<u8> {
    let max_msg = MAX_PACKET_SIZE - (HEADER_LEN + 1 + 2);
    let mut end = msg.len().min(max_msg);
    while !msg.is_char_boundary(end) {
        end -= 1;
    }
    let trimmed = &msg.as_bytes()[..end];
    let mut out = Vec::with_capacity(HEADER_LEN + 3 + trimmed.len());
    out.extend_from_slice(&MAGIC);
    out.push(MSG_AUTH_ERR);
    out.push(code);
    out.extend_from_slice(&(trimmed.len() as u16).to_le_bytes());
    out.extend_from_slice(trimmed);
    out
}

pub fn encode_peer_addrs(peer_fp: &[u8; 32], addrs: &[SocketAddr]) -> Vec<u8> {
    let count = addrs.len().min(u8::MAX as usize);
    let mut out = Vec::with_capacity(HEADER_LEN + 33 + count * 19);
    out.extend_from_slice(&MAGIC);
    out.push(MSG_PEER_ADDRS);
    out.extend_from_slice(peer_fp);
    let count_idx = out.len();
    out.push(0);
    let mut written = 0u8;
    for &addr in addrs.iter().take(count) {
        let addr_len = if addr.is_ipv4() { 7 } else { 19 };
        if out.len() + addr_len > MAX_PACKET_SIZE {
            break;
        }
        push_addr(&mut out, addr);
        written += 1;
    }
    out[count_idx] = written;
    out
}

pub fn encode_hello(cert_der: &[u8], token: &[u8]) -> Result<Vec<u8>, WireError> {
    let total = HEADER_LEN + 2 + cert_der.len() + 2 + token.len();
    if total > MAX_PACKET_SIZE {
        return Err(WireError::TooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MAGIC);
    out.push(MSG_HELLO);
    out.extend_from_slice(&(cert_der.len() as u16).to_le_bytes());
    out.extend_from_slice(cert_der);
    out.extend_from_slice(&(token.len() as u16).to_le_bytes());
    out.extend_from_slice(token);
    Ok(out)
}

pub fn encode_auth(nonce: &[u8; 32], sig: &[u8]) -> Result<Vec<u8>, WireError> {
    let total = HEADER_LEN + 32 + 2 + sig.len();
    if total > MAX_PACKET_SIZE {
        return Err(WireError::TooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MAGIC);
    out.push(MSG_AUTH);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(sig.len() as u16).to_le_bytes());
    out.extend_from_slice(sig);
    Ok(out)
}

pub fn encode_data(peer_fp: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, WireError> {
    let total = DATA_HEADER_LEN + payload.len();
    if total > MAX_PACKET_SIZE {
        return Err(WireError::TooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MAGIC);
    out.push(MSG_DATA);
    out.extend_from_slice(peer_fp);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn encode_keepalive() -> [u8; HEADER_LEN] {
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], MSG_KEEPALIVE]
}

fn take_array<'a, const N: usize>(
    buf: &'a [u8],
    label: &'static str,
) -> Result<([u8; N], &'a [u8]), WireError> {
    if buf.len() < N {
        return Err(WireError::Malformed(label));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&buf[..N]);
    Ok((arr, &buf[N..]))
}

fn take_len_prefixed<'a>(
    buf: &'a [u8],
    label: &'static str,
) -> Result<(&'a [u8], &'a [u8]), WireError> {
    let (len_bytes, rest) = take_array::<2>(buf, label)?;
    let len = u16::from_le_bytes(len_bytes) as usize;
    if rest.len() < len {
        return Err(WireError::Malformed(label));
    }
    Ok((&rest[..len], &rest[len..]))
}

fn take_addr(buf: &[u8]) -> Result<(SocketAddr, &[u8]), WireError> {
    if buf.is_empty() {
        return Err(WireError::TooShort);
    }
    match buf[0] {
        4 => {
            let (ip, rest) = take_array::<4>(&buf[1..], "ipv4")?;
            let (port, rest) = take_array::<2>(rest, "port")?;
            Ok((
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), u16::from_le_bytes(port)),
                rest,
            ))
        }
        6 => {
            let (ip, rest) = take_array::<16>(&buf[1..], "ipv6")?;
            let (port, rest) = take_array::<2>(rest, "port")?;
            Ok((
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), u16::from_le_bytes(port)),
                rest,
            ))
        }
        _ => Err(WireError::Malformed("unknown ip version")),
    }
}

fn push_addr(out: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_packet_types() {
        let cert = vec![0x30u8; 80];
        let raw = encode_hello(&cert, b"secret").unwrap();
        assert!(raw.len() >= MIN_HELLO_LEN);
        assert_eq!(
            Packet::parse(&raw).unwrap(),
            Packet::Hello {
                cert_der: &cert,
                token: b"secret"
            }
        );

        let nonce = [0x42u8; 32];
        let observed: SocketAddr = "203.0.113.5:51234".parse().unwrap();
        let ch = encode_challenge(&nonce, observed);
        assert!(ch.len() < MIN_HELLO_LEN);
        assert_eq!(
            Packet::parse(&ch).unwrap(),
            Packet::Challenge { nonce, observed }
        );

        let auth = encode_auth(&nonce, b"sigbytes").unwrap();
        assert_eq!(
            Packet::parse(&auth).unwrap(),
            Packet::Auth {
                nonce,
                sig: b"sigbytes"
            }
        );

        let ok = encode_auth_ok(60);
        assert_eq!(Packet::parse(&ok).unwrap(), Packet::AuthOk { ttl_secs: 60 });

        let err = encode_auth_err(ERR_BAD_TOKEN, "bad token");
        assert_eq!(
            Packet::parse(&err).unwrap(),
            Packet::AuthErr {
                code: ERR_BAD_TOKEN,
                message: "bad token"
            }
        );

        let fp = [0xabu8; 32];
        let data = encode_data(&fp, b"quic-payload").unwrap();
        assert_eq!(
            Packet::parse(&data).unwrap(),
            Packet::Data {
                peer_fp: fp,
                payload: b"quic-payload"
            }
        );

        let v6: SocketAddr = "[2001:db8::1]:7791".parse().unwrap();
        let pa = encode_peer_addrs(&fp, &[observed, v6]);
        assert_eq!(
            Packet::parse(&pa).unwrap(),
            Packet::PeerAddrs {
                peer_fp: fp,
                addrs: vec![observed, v6]
            }
        );

        let ka = encode_keepalive();
        assert_eq!(Packet::parse(&ka).unwrap(), Packet::Keepalive);
    }

    #[test]
    fn rejects_malformed_and_oversized() {
        assert_eq!(Packet::parse(&[]), Err(WireError::TooShort));
        assert_eq!(
            Packet::parse(&[0, b'R', b'M', b'R']),
            Err(WireError::TooShort)
        );
        assert_eq!(
            Packet::parse(&[0x40, b'R', b'M', b'R', MSG_KEEPALIVE]),
            Err(WireError::BadMagic)
        );
        assert_eq!(
            Packet::parse(&[0, b'R', b'M', b'R', 0xfe]),
            Err(WireError::UnknownType(0xfe))
        );
        let huge = vec![0u8; MAX_PACKET_SIZE + 1];
        assert_eq!(Packet::parse(&huge), Err(WireError::TooLarge));

        // Short HELLO < MIN_HELLO_LEN rejected (anti-amplification)
        let mut short_hello = Vec::new();
        short_hello.extend_from_slice(&MAGIC);
        short_hello.push(MSG_HELLO);
        short_hello.extend_from_slice(&4u16.to_le_bytes());
        short_hello.extend_from_slice(&[1, 2, 3, 4]);
        short_hello.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(Packet::parse(&short_hello), Err(WireError::TooShort));

        // Trailing bytes on KEEPALIVE rejected
        let mut bad_ka = encode_keepalive().to_vec();
        bad_ka.push(1);
        assert!(matches!(
            Packet::parse(&bad_ka),
            Err(WireError::Malformed(_))
        ));
    }
}
