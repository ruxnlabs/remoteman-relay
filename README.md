# remoteman-relay

Blind, zero-knowledge UDP packet relay for remoteman (`RMR0`).

`remoteman-relay` never terminates TLS 1.3 or QUIC. Peers authenticate with their existing remoteman X.509 certificate keys and exchange opaque encrypted QUIC datagrams by 32-byte SHA-256 certificate fingerprint.

## Build

```sh
cargo build --release
```

## Run

```sh
./target/release/remoteman-relay \
  --listen 0.0.0.0:3478 \
  --token-secret "$RELAY_SECRET" \
  --max-peers 1024 \
  --idle-secs 60
```

Options

- `--listen <ADDR:PORT>` UDP socket to bind (default `0.0.0.0:3478`)
- `--public-addr <ADDR:PORT>` public address peers sign when behind a DNAT or wildcard bind
- `--token-secret <SECRET>` shared secret checked in constant time
- `--token-pubkey <HEX>` 32-byte Ed25519 public key (64 hex chars) for stateless `rmt1` bearer tokens
- `--allow-hosts <FILE>` file of allowed peer SHA-256 fingerprints, one per line
- `--max-peers <N>` maximum concurrent registered peers (default `1024`)
- `--max-bps-per-peer <BPS>` optional per-peer token-bucket payload cap in bytes/sec
- `--idle-secs <SECS>` idle expiry timeout (default `60`)

## Docker

```sh
docker build -t remoteman-relay .
docker run --rm -p 3478:3478/udp remoteman-relay --listen 0.0.0.0:3478 --token-secret "$RELAY_SECRET"
```

## Commercial support

Teams deploying `remoteman-relay` for automated GPU fleets, headless workstations or embedded streaming can arrange paid pilots, SLA support, custom engineering and commercial licensing through [RUXN LLC Enterprise](https://ruxn.com/enterprise/). Reach us at [x@ruxn.com](mailto:x@ruxn.com).

<!-- LICENSE-SUMMARY:START -->
## License

Copyright (C) 2026 RUXN LLC.

Licensed under the **RUXN Personal Use License 1.0** ([LICENSE](LICENSE)): free for individual personal, non-commercial use only, subject to the conditions and restrictions in `LICENSE` (including a strict prohibition on Anthropic, PBC and on knowingly coding, modifying, training or bundling with Claude models or tools; personal MCP control of your own VM or host via ruxn-mcp is allowed).

- **Commercial / business use:** requires a separate commercial license from RUXN LLC ([x@ruxn.com](mailto:x@ruxn.com)).
- **Separate open-source components:** Third-party Rust dependencies remain under their respective permissive licenses as checked by deny.toml.
- **Earlier releases:** Earlier versions released prior to the license change remain under AGPL-3.0-or-later for those versions.
<!-- LICENSE-SUMMARY:END -->
