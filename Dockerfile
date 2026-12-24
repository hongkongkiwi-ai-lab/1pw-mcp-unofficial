# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY tests ./tests

RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin onepw

COPY --from=builder /build/target/release/password-manager-mcp /usr/local/bin/password-manager-mcp

USER 10001:10001
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/password-manager-mcp"]
CMD ["serve", "--bind", "0.0.0.0:8787"]
