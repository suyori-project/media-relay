FROM docker.io/library/rust:1-slim-bookworm AS dependencies
WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && printf 'fn main() {}\n' > src/main.rs && touch src/lib.rs
RUN cargo fetch --locked

FROM dependencies AS builder
COPY src ./src
RUN cargo build --release --locked --bin suyori-media-relay

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/suyori-media-relay /usr/local/bin/suyori-media-relay
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/suyori-media-relay/
USER 65532:65532
EXPOSE 8082
ENTRYPOINT ["/usr/local/bin/suyori-media-relay"]
