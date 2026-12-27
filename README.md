# Suyori Media Relay

Stateless, provider-agnostic HTTP media streaming relay for [Suyori](https://github.com/suyori-project).

`suyori-media-relay` handles same-origin `/media/` byte transport for Web, Desktop, Android, compatibility bridges, and transform workers. Suyori Core remains authoritative over authorization, release ranking, delivery negotiation, and session lifecycle; the relay validates short-lived signed tickets locally, resolves upstream grants via `suyori.relay.v1.RelayControlService`, caches grants in a bounded LRU cache, subscribes to active cross-replica revocations, and renews expired upstream URLs transparently.

## Endpoints

| Route | Methods | Purpose |
|---|---|---|
| `/media/streams/{ticket}` | `GET`, `HEAD` | Primary or transformed media streams with byte-range seeking |
| `/media/streams/{ticket}/{filename}` | `GET`, `HEAD` | Prefix-scoped HLS playlist and sibling segment delivery (`.m3u8`, `video.m3u8`, `audio_<0..15>.m3u8`, `init[_v\|_a<0..15>].mp4`, `seg_[v_\|a<0..15>_]<5..10 digits>.m4s`, `seg_<5..10 digits>.ts`) |
| `/media/assets/{ticket}` | `GET`, `HEAD` | Auxiliary playback assets (subtitles, embedded fonts, chapters, trickplay) |
| `/healthz` | `GET` | Process liveness probe |
| `/readyz` | `GET` | Readiness probe (reflects `WatchRevocations` freshness in fail-closed mode) |
| `/metrics` | `GET` | Prometheus / OpenMetrics telemetry (isolatable via `SUYORI_MEDIA_RELAY_METRICS_LISTEN`) |

## Configuration

All operational settings are declarative environment variables with secrets mounted via `file://` URIs:

| Variable | Required | Default | Description |
|---|---|---|---|
| `SUYORI_MEDIA_RELAY_CONTROL_ENDPOINT` | Yes | — | Core `RelayControlService` HTTP(S) ConnectRPC endpoint |
| `SUYORI_MEDIA_RELAY_TICKET_SIGNING_KEY_FILE` | Yes | — | `file://` URI to the shared HMAC-SHA256 ticket signing key (≥ 16 bytes) |
| `SUYORI_MEDIA_RELAY_CONTROL_AUTH_TOKEN_FILE` | No | — | Optional `file://` URI for `Authorization: Bearer` on `RelayControlService` |
| `SUYORI_MEDIA_RELAY_LISTEN` | No | `0.0.0.0:8082` | Public/internal HTTP bind address |
| `SUYORI_MEDIA_RELAY_METRICS_LISTEN` | No | — | Optional separate bind address for `/metrics` and probes |
| `SUYORI_MEDIA_RELAY_INSTANCE_ID` | No | `relay-$HOSTNAME` | Replica identifier sent in control-plane telemetry |
| `SUYORI_MEDIA_RELAY_CACHE_CAPACITY` | No | `4096` | Bounded in-memory LRU grant cache capacity |
| `SUYORI_MEDIA_RELAY_MAX_CONCURRENT_STREAMS` | No | `256` | Global concurrent active stream ceiling |
| `SUYORI_MEDIA_RELAY_DEFAULT_GRANT_CONCURRENCY` | No | `8` | Default per-grant concurrency cap when Core specifies `0` |
| `SUYORI_MEDIA_RELAY_MAX_BYTES_PER_SECOND` | No | — | Optional default per-stream bandwidth limit in bytes/sec |
| `SUYORI_MEDIA_RELAY_REVOCATION_STALENESS_SECS` | No | `60` | Max duration without a `WatchRevocations` heartbeat before failing closed |
| `SUYORI_MEDIA_RELAY_REVOCATION_FAIL_CLOSED` | No | `true` | Flush cache and reject requests when revocation stream is stale |
| `SUYORI_MEDIA_RELAY_UPSTREAM_TIMEOUT_MS` | No | `15000` | Default upstream connect and response-header timeout |
| `SUYORI_MEDIA_RELAY_UPSTREAM_READ_TIMEOUT_MS` | No | `30000` | Idle read timeout while streaming upstream chunks |
| `SUYORI_MEDIA_RELAY_CONTROL_TIMEOUT_MS` | No | `10000` | Unary timeout for `ResolveRelayGrant` and `RenewRelayGrant` |
| `SUYORI_MEDIA_RELAY_CORS_ALLOW_ORIGINS` | No | — | Optional comma-separated explicit CORS origins (empty keeps same-origin mode) |

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo-deny check
docker build -t suyori-media-relay:test .
SUYORI_MEDIA_RELAY_TEST_IMAGE=suyori-media-relay:test cargo test --locked --test container_e2e -- --ignored --nocapture
```

## License

Licensed under [AGPL-3.0-or-later](./LICENSE). See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
