//! CLI entrypoint for `remoteman-relay`.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use remoteman_relay::auth::{AuthConfig, decode_fp_hex, load_allow_hosts};
use remoteman_relay::server::{ServerConfig, run};

#[derive(Debug, Parser)]
#[command(
    name = "remoteman-relay",
    about = "Blind, zero-knowledge RMR0 UDP packet relay for remoteman"
)]
struct Args {
    /// UDP listen address.
    #[arg(long, default_value = "0.0.0.0:3478")]
    listen: SocketAddr,

    /// Public socket address peers sign in AUTH transcripts (optional if listen is reachable directly).
    #[arg(long)]
    public_addr: Option<SocketAddr>,

    /// Shared secret token required in HELLO packets.
    #[arg(long)]
    token_secret: Option<String>,

    /// Ed25519 public key (64 hex chars) used to verify stateless rmt1 bearer tokens.
    #[arg(long)]
    token_pubkey: Option<String>,

    /// File containing allowed peer SHA-256 certificate fingerprints (one 64-hex per line).
    #[arg(long)]
    allow_hosts: Option<PathBuf>,

    /// Maximum simultaneously registered peers.
    #[arg(long, default_value_t = 1024)]
    max_peers: usize,

    /// Optional per-peer payload bandwidth cap in bytes/sec.
    #[arg(long)]
    max_bps_per_peer: Option<u64>,

    /// Peer idle timeout in seconds.
    #[arg(long, default_value_t = 60)]
    idle_secs: u64,

    /// Stats logging interval in seconds.
    #[arg(long, default_value_t = 10)]
    stats_secs: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    let token_pubkey = match &args.token_pubkey {
        Some(hex_key) => Some(decode_fp_hex(hex_key).context("invalid --token-pubkey")?),
        None => None,
    };
    let allow_hosts = match &args.allow_hosts {
        Some(path) => Some(load_allow_hosts(path)?),
        None => None,
    };

    let cfg = ServerConfig {
        listen: args.listen,
        max_peers: args.max_peers,
        max_bps_per_peer: args.max_bps_per_peer,
        idle_secs: args.idle_secs,
        stats_interval_secs: args.stats_secs,
        auth: AuthConfig {
            token_secret: args.token_secret.map(|s| s.into_bytes()),
            token_pubkey,
            allow_hosts,
            public_addr: args.public_addr,
        },
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    run(cfg, shutdown_rx).await
}
