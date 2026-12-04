FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12
COPY --from=builder /src/target/release/remoteman-relay /usr/local/bin/remoteman-relay
EXPOSE 3478/udp
ENTRYPOINT ["/usr/local/bin/remoteman-relay"]
