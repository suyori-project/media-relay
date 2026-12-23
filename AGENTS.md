# Repository Instructions (`media-relay`)

## Scope
Standalone public Suyori stateless HTTP media streaming relay (`AGPL-3.0-or-later`) serving same-origin `/media/` streams and playback assets for all Suyori clients, bridges, and transform workers.

## Architectural Rules
- Strictly provider-agnostic: zero hardcoded provider names, plugin IDs, CDN domains, commercial integrations, or provider-specific URL patterns. Enforce this with a static CI test.
- Contract-only integration: communicate with Core exclusively via versioned `suyori.relay.v1.RelayControlService` Protobuf/ConnectRPC contracts (`suyori-contracts`). Never depend on Core internal crates or access Core's database directly.
- Stateless across replicas: validate short-lived signed tickets locally; resolve grants once into a bounded in-memory LRU cache (avoid per-byte-range Core RPCs on the hot path); subscribe to active revocation events (`WatchRevocations`); transparently renew expired upstream URLs (`RenewRelayGrant`) without dropping playback.
- Bounded-memory streaming: stream upstream responses directly with backpressure, cancellation propagation, and HTTP byte-range / seeking support without full-file buffering.
- Security: never expose upstream URLs, credentials, or upstream headers in responses, errors, redirects, or logs; never act as an arbitrary URL proxy; enforce generic destination, redirect, and header-stripping safeguards (`Cookie`, `Authorization`, `Set-Cookie`).
- Observability & limits: expose independent `/healthz` and Prometheus `/metrics` (bandwidth, active streams, revocation latency, renewal counts, upstream error rates) and declarative concurrency/bandwidth limits.
- Keep `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` on `src/lib.rs`, with zero `.unwrap()` or `.expect()` in production paths.

## Validation
Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, and `cargo-deny check`. Sign commits with `git commit -S`.
