FROM rust:1-slim-trixie AS builder

WORKDIR /src
ENV CARGO_PROFILE_RELEASE_LTO=thin

COPY Cargo.toml Cargo.lock README.md ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git z3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 proofvouch \
    && mkdir -p /workspace /home/proofvouch/.cache/proofvouch \
    && chown -R proofvouch:proofvouch /workspace /home/proofvouch/.cache

COPY --from=builder /src/target/release/proofvouch /usr/local/bin/proofvouch
USER proofvouch
WORKDIR /workspace

ENTRYPOINT ["proofvouch"]
CMD ["mcp"]
