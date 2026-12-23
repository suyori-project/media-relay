# Third-Party Notices

`suyori-project/media-relay` is licensed under `AGPL-3.0-or-later`.

Direct Rust dependencies are audited in CI via `deny.toml` and `cargo-deny`. Notable direct dependencies:

- `axum` (MIT)
- `base64` (MIT OR Apache-2.0)
- `bytes` (MIT)
- `futures-core` / `futures-util` (MIT OR Apache-2.0)
- `hmac` / `sha2` (MIT OR Apache-2.0)
- `http` (MIT OR Apache-2.0)
- `prometheus-client` (Apache-2.0 OR MIT)
- `rand` (MIT OR Apache-2.0)
- `reqwest` (MIT OR Apache-2.0)
- `rustls` (Apache-2.0 OR ISC OR MIT) and `aws-lc-rs` (ISC AND (Apache-2.0 OR ISC))
- `serde` / `serde_json` (MIT OR Apache-2.0)
- `subtle` (BSD-3-Clause)
- `suyori-contracts` (`suyori-project/sdk-rust`, MIT OR Apache-2.0)
- `thiserror` (MIT OR Apache-2.0)
- `time` (MIT OR Apache-2.0)
- `tokio` / `tokio-util` (MIT)
- `tracing` / `tracing-subscriber` (MIT)
- `url` (MIT OR Apache-2.0)
- `uuid` (Apache-2.0 OR MIT)
- `webpki-roots` (CDLA-Permissive-2.0)
- `zeroize` (Apache-2.0 OR MIT)

Container runtime base image: `gcr.io/distroless/cc-debian12:nonroot`.
