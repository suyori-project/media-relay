# Suyori Media Relay

Stateless, provider-agnostic HTTP media streaming relay for [Suyori](https://github.com/suyori-project).

`media-relay` owns byte transport for same-origin `/media/` playback across Web, Desktop, Android, compatibility bridges, and transform workers. Suyori Core remains authoritative over authorization, playback negotiation, and session lifecycle; the relay validates signed short-lived tickets over versioned contracts and streams media with bounded memory, HTTP byte-range support, backpressure, active session revocation, and transparent upstream URL renewal.

## Status

Initial repository setup. Implementation is tracked under Milestone 11 issues in this repository.

## License

Licensed under [AGPL-3.0-or-later](./LICENSE). See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
