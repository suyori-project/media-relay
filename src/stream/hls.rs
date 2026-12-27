//! Strict prefix-scoped HLS sibling subpath validation and origin/directory confinement.

use url::Url;

use crate::error::RelayHttpError;
use crate::policy::{ValidatedGrant, same_http_origin, validate_hop_url};
use crate::stream::headers::ResponseResourceKind;
use crate::ticket::TicketKind;

/// Maximum byte length permitted for an HLS subpath filename segment.
pub(crate) const MAX_HLS_FILENAME_LEN: usize = 64;
const MIN_HLS_SEGMENT_DIGITS: usize = 5;
const MAX_HLS_SEGMENT_DIGITS: usize = 10;
const MAX_HLS_AUDIO_TRACK_INDEX: u8 = 15;

/// Validated HLS subpath classification determining per-resource header fidelity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HlsSubpathKind {
    /// Playlist matching the grant's `.m3u8` basename or a demuxed multi-audio variant
    /// (`video.m3u8`, `audio_<0..=15>.m3u8`).
    Playlist,
    /// CMAF/fMP4 video or muxed initialization segment (`init.mp4`, `init_v.mp4`).
    InitSegment,
    /// CMAF/fMP4 demuxed audio initialization segment (`init_a<0..=15>.mp4`).
    AudioInitSegment,
    /// CMAF/fMP4 video or muxed media segment (`seg_<5..10 digits>.m4s`,
    /// `seg_v_<5..10 digits>.m4s`).
    MediaSegmentM4s,
    /// CMAF/fMP4 demuxed audio media segment (`seg_a<0..=15>_<5..10 digits>.m4s`).
    AudioSegmentM4s,
    /// MPEG-TS media segment (`seg_<5..10 digits>.ts`).
    MediaSegmentTs,
}

impl HlsSubpathKind {
    /// Convert into the response header classification for `populate_response_headers`.
    pub(crate) const fn resource_kind(self) -> ResponseResourceKind {
        match self {
            Self::Playlist => ResponseResourceKind::HlsPlaylist,
            Self::InitSegment => ResponseResourceKind::HlsSegment("video/mp4"),
            Self::AudioInitSegment => ResponseResourceKind::HlsSegment("audio/mp4"),
            Self::MediaSegmentM4s => ResponseResourceKind::HlsSegment("video/iso.segment"),
            Self::AudioSegmentM4s => ResponseResourceKind::HlsSegment("audio/iso.segment"),
            Self::MediaSegmentTs => ResponseResourceKind::HlsSegment("video/mp2t"),
        }
    }
}

/// Validated, origin- and directory-confined upstream target for an HLS subpath request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedHlsTarget {
    /// Resolved upstream URL confined to the grant's exact origin and parent directory.
    pub(crate) url: Url,
    /// Resource kind controlling `Content-Type` and `Content-Length` fidelity.
    pub(crate) kind: HlsSubpathKind,
}

/// Pre-grant validation of an HLS subpath filename before any Core RPC.
///
/// Rejects oversized names, traversal sequences, separators, percent-encoding,
/// query/fragment delimiters, whitespace, control chars, and any filename outside
/// the strict HLS allowlist (`*.m3u8`, `init.mp4`, `init_v.mp4`, `init_a<0..=15>.mp4`,
/// `seg_<5..10 digits>.(m4s|ts)`, `seg_v_<5..10 digits>.m4s`,
/// `seg_a<0..=15>_<5..10 digits>.m4s`).
pub(crate) fn validate_hls_filename(filename: &str) -> Result<HlsSubpathKind, RelayHttpError> {
    if !is_safe_flat_filename(filename) {
        return Err(RelayHttpError::BadRequest);
    }
    if filename == "init.mp4" || filename == "init_v.mp4" {
        return Ok(HlsSubpathKind::InitSegment);
    }
    if let Some(audio_idx) = filename
        .strip_prefix("init_a")
        .and_then(|rest| rest.strip_suffix(".mp4"))
    {
        return if is_valid_audio_track_index(audio_idx) {
            Ok(HlsSubpathKind::AudioInitSegment)
        } else {
            Err(RelayHttpError::BadRequest)
        };
    }
    if let Some(rest) = filename.strip_prefix("seg_") {
        if let Some(m4s_body) = rest.strip_suffix(".m4s") {
            if is_valid_segment_digits(m4s_body) {
                return Ok(HlsSubpathKind::MediaSegmentM4s);
            }
            if let Some(digits) = m4s_body.strip_prefix("v_")
                && is_valid_segment_digits(digits)
            {
                return Ok(HlsSubpathKind::MediaSegmentM4s);
            }
            if let Some(audio_rest) = m4s_body.strip_prefix('a')
                && let Some((audio_idx, digits)) = audio_rest.split_once('_')
                && is_valid_audio_track_index(audio_idx)
                && is_valid_segment_digits(digits)
            {
                return Ok(HlsSubpathKind::AudioSegmentM4s);
            }
            return Err(RelayHttpError::BadRequest);
        }
        if let Some(digits) = rest.strip_suffix(".ts")
            && is_valid_segment_digits(digits)
        {
            return Ok(HlsSubpathKind::MediaSegmentTs);
        }
        return Err(RelayHttpError::BadRequest);
    }
    if filename.ends_with(".m3u8") && filename.len() > ".m3u8".len() {
        return Ok(HlsSubpathKind::Playlist);
    }
    Err(RelayHttpError::BadRequest)
}

/// Enforce the HLS-only grant gate and resolve `{filename}` against `grant.upstream_url`,
/// asserting exact origin and parent-directory confinement.
pub(crate) fn resolve_hls_subpath(
    grant: &ValidatedGrant,
    filename: &str,
) -> Result<ResolvedHlsTarget, RelayHttpError> {
    let kind = validate_hls_filename(filename)?;

    let (grant_parent, grant_basename) =
        split_parent_and_basename(grant.upstream_url.path()).ok_or(RelayHttpError::Forbidden)?;
    if grant.kind != TicketKind::Stream
        || !grant_basename.ends_with(".m3u8")
        || grant_basename.len() <= ".m3u8".len()
    {
        return Err(RelayHttpError::Forbidden);
    }

    if kind == HlsSubpathKind::Playlist
        && filename != grant_basename
        && !is_multi_audio_variant_playlist(filename)
    {
        return Err(RelayHttpError::BadRequest);
    }

    let mut resolved = grant
        .upstream_url
        .join(filename)
        .map_err(|_| RelayHttpError::BadRequest)?;
    resolved.set_query(None);
    resolved.set_fragment(None);

    let validated = validate_hop_url(resolved.as_str(), grant.destination_policy)
        .map_err(|_| RelayHttpError::BadGateway)?;
    let (resolved_parent, resolved_basename) =
        split_parent_and_basename(validated.path()).ok_or(RelayHttpError::BadRequest)?;
    if !same_http_origin(&grant.upstream_url, &validated)
        || resolved_parent != grant_parent
        || resolved_basename != filename
        || validated.query().is_some()
        || validated.fragment().is_some()
    {
        return Err(RelayHttpError::BadRequest);
    }

    Ok(ResolvedHlsTarget {
        url: validated,
        kind,
    })
}

fn is_safe_flat_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HLS_FILENAME_LEN || name.contains("..") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_segment_digits(digits: &str) -> bool {
    (MIN_HLS_SEGMENT_DIGITS..=MAX_HLS_SEGMENT_DIGITS).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_audio_track_index(raw: &str) -> bool {
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return false;
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    raw.parse::<u8>()
        .is_ok_and(|idx| idx <= MAX_HLS_AUDIO_TRACK_INDEX)
}

fn is_multi_audio_variant_playlist(filename: &str) -> bool {
    if filename == "video.m3u8" {
        return true;
    }
    filename
        .strip_prefix("audio_")
        .and_then(|rest| rest.strip_suffix(".m3u8"))
        .is_some_and(is_valid_audio_track_index)
}

fn split_parent_and_basename(path: &str) -> Option<(&str, &str)> {
    let slash = path.rfind('/')?;
    let parent = &path[..=slash];
    let basename = &path[slash + 1..];
    if basename.is_empty() {
        return None;
    }
    Some((parent, basename))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{DestinationPolicy, GrantLimits};
    use http::{HeaderMap, HeaderValue};
    use time::OffsetDateTime;

    fn sample_grant(url: &str, kind: TicketKind) -> ValidatedGrant {
        ValidatedGrant {
            grant_id: "g-hls".into(),
            session_id: "s-hls".into(),
            kind,
            revision: 1,
            upstream_url: Url::parse(url).expect("url"),
            upstream_headers: HeaderMap::new(),
            content_type: Some(HeaderValue::from_static("application/vnd.apple.mpegurl")),
            content_length: Some(128),
            supports_byte_range: true,
            expires_at: OffsetDateTime::now_utc() + time::Duration::seconds(300),
            renewable: false,
            limits: GrantLimits {
                max_concurrent_streams: 4,
                max_response_bytes: None,
                max_bytes_per_second: None,
            },
            destination_policy: DestinationPolicy {
                allow_private_networks: false,
                max_redirects: 0,
                allow_cross_host_redirects: false,
                require_tls: true,
                upstream_timeout: None,
            },
        }
    }

    #[test]
    fn hls_filename_allowlist_accepts_valid_and_rejects_unsafe() {
        assert_eq!(
            validate_hls_filename("index.m3u8"),
            Ok(HlsSubpathKind::Playlist)
        );
        assert_eq!(
            validate_hls_filename("master-1.m3u8"),
            Ok(HlsSubpathKind::Playlist)
        );
        assert_eq!(
            validate_hls_filename("init.mp4"),
            Ok(HlsSubpathKind::InitSegment)
        );
        assert_eq!(
            validate_hls_filename("init_v.mp4"),
            Ok(HlsSubpathKind::InitSegment)
        );
        assert_eq!(
            validate_hls_filename("video.m3u8"),
            Ok(HlsSubpathKind::Playlist)
        );
        for idx in 0..=15u8 {
            assert_eq!(
                validate_hls_filename(&format!("audio_{idx}.m3u8")),
                Ok(HlsSubpathKind::Playlist),
                "expected audio_{idx}.m3u8 to be accepted"
            );
            assert_eq!(
                validate_hls_filename(&format!("init_a{idx}.mp4")),
                Ok(HlsSubpathKind::AudioInitSegment),
                "expected init_a{idx}.mp4 to be accepted"
            );
            assert_eq!(
                validate_hls_filename(&format!("seg_a{idx}_00000.m4s")),
                Ok(HlsSubpathKind::AudioSegmentM4s),
                "expected seg_a{idx}_00000.m4s to be accepted"
            );
        }
        assert_eq!(
            validate_hls_filename("seg_00000.m4s"),
            Ok(HlsSubpathKind::MediaSegmentM4s)
        );
        assert_eq!(
            validate_hls_filename("seg_0123456789.m4s"),
            Ok(HlsSubpathKind::MediaSegmentM4s)
        );
        assert_eq!(
            validate_hls_filename("seg_v_00000.m4s"),
            Ok(HlsSubpathKind::MediaSegmentM4s)
        );
        assert_eq!(
            validate_hls_filename("seg_v_0123456789.m4s"),
            Ok(HlsSubpathKind::MediaSegmentM4s)
        );
        assert_eq!(
            validate_hls_filename("seg_a15_0123456789.m4s"),
            Ok(HlsSubpathKind::AudioSegmentM4s)
        );
        assert_eq!(
            validate_hls_filename("seg_00123.ts"),
            Ok(HlsSubpathKind::MediaSegmentTs)
        );

        let oversized = format!("{}.m3u8", "a".repeat(60));
        assert!(oversized.len() > MAX_HLS_FILENAME_LEN);
        for bad in [
            "",
            ".m3u8",
            "..",
            "../secret",
            "../video.m3u8",
            "../audio_0.m3u8",
            "a/b.m4s",
            "a\\b.m4s",
            "foo%2fbar",
            "init%2emp4",
            "other.mp4",
            "init_v0.mp4",
            "init_a.mp4",
            "init_a_0.mp4",
            "init_a00.mp4",
            "init_a01.mp4",
            "init_a16.mp4",
            "init_a-1.mp4",
            "init_a+1.mp4",
            "seg_1.m4s",
            "seg_0123.m4s",
            "seg_01234567890.m4s",
            "seg_0000a.m4s",
            "seg_00000.mp4",
            "seg_v_1234.m4s",
            "seg_v_01234567890.m4s",
            "seg_v_00000.ts",
            "seg_a_00000.m4s",
            "seg_a00_00000.m4s",
            "seg_a01_00000.m4s",
            "seg_a16_00000.m4s",
            "seg_a-1_00000.m4s",
            "seg_a+1_00000.m4s",
            "seg_a0_1234.m4s",
            "seg_a0_01234567890.m4s",
            "seg_a0_00000.ts",
            "index.m3u8?x=1",
            "video.m3u8?x=1",
            "index.m3u8#frag",
            "audio_0.m3u8#frag",
            "init.mp4 ",
            "init.mp4\n",
            "http:index.m3u8",
            oversized.as_str(),
        ] {
            assert_eq!(
                validate_hls_filename(bad),
                Err(RelayHttpError::BadRequest),
                "expected rejection for `{bad}`"
            );
        }
    }

    #[test]
    fn resolve_hls_subpath_enforces_hls_gate_and_parent_confinement() {
        let hls = sample_grant(
            "https://origin.example/hls/job-7/index.m3u8?sig=ephemeral",
            TicketKind::Stream,
        );
        let playlist = resolve_hls_subpath(&hls, "index.m3u8").expect("playlist");
        assert_eq!(
            playlist.url.as_str(),
            "https://origin.example/hls/job-7/index.m3u8"
        );
        assert_eq!(playlist.kind, HlsSubpathKind::Playlist);
        assert_eq!(
            playlist.kind.resource_kind(),
            ResponseResourceKind::HlsPlaylist
        );
        let init = resolve_hls_subpath(&hls, "init.mp4").expect("init");
        assert_eq!(
            init.url.as_str(),
            "https://origin.example/hls/job-7/init.mp4"
        );
        assert_eq!(
            init.kind.resource_kind(),
            ResponseResourceKind::HlsSegment("video/mp4")
        );
        let seg = resolve_hls_subpath(&hls, "seg_00000.m4s").expect("seg");
        assert_eq!(
            seg.url.as_str(),
            "https://origin.example/hls/job-7/seg_00000.m4s"
        );
        assert_eq!(
            seg.kind.resource_kind(),
            ResponseResourceKind::HlsSegment("video/iso.segment")
        );
        let ts = resolve_hls_subpath(&hls, "seg_00001.ts").expect("ts");
        assert_eq!(
            ts.url.as_str(),
            "https://origin.example/hls/job-7/seg_00001.ts"
        );
        assert_eq!(
            ts.kind.resource_kind(),
            ResponseResourceKind::HlsSegment("video/mp2t")
        );
        assert_eq!(
            resolve_hls_subpath(&hls, "other.m3u8"),
            Err(RelayHttpError::BadRequest)
        );

        let root_hls = sample_grant("https://origin.example/index.m3u8", TicketKind::Stream);
        assert_eq!(
            resolve_hls_subpath(&root_hls, "init.mp4")
                .expect("root init")
                .url
                .as_str(),
            "https://origin.example/init.mp4"
        );

        let non_hls = sample_grant("https://origin.example/media/video.mkv", TicketKind::Stream);
        assert_eq!(
            resolve_hls_subpath(&non_hls, "index.m3u8"),
            Err(RelayHttpError::Forbidden)
        );
        assert_eq!(
            resolve_hls_subpath(&non_hls, "init.mp4"),
            Err(RelayHttpError::Forbidden)
        );

        let asset = sample_grant("https://origin.example/hls/index.m3u8", TicketKind::Asset);
        assert_eq!(
            resolve_hls_subpath(&asset, "index.m3u8"),
            Err(RelayHttpError::Forbidden)
        );
    }

    #[test]
    fn resolve_hls_subpath_supports_multi_audio_vod_hls_and_rejects_invalid() {
        let hls = sample_grant(
            "https://origin.example/hls/job-24/master-1.m3u8?sig=ephemeral",
            TicketKind::Stream,
        );

        // Grant's own basename + fixed multi-audio variant playlists.
        for name in [
            "master-1.m3u8",
            "video.m3u8",
            "audio_0.m3u8",
            "audio_15.m3u8",
        ] {
            let target = resolve_hls_subpath(&hls, name).expect("valid playlist");
            assert_eq!(
                target.url.as_str(),
                format!("https://origin.example/hls/job-24/{name}")
            );
            assert_eq!(target.kind, HlsSubpathKind::Playlist);
            assert_eq!(
                target.kind.resource_kind(),
                ResponseResourceKind::HlsPlaylist
            );
        }

        // Demuxed video and audio init segments with exact MIME types.
        for (name, expected_kind, expected_mime) in [
            ("init_v.mp4", HlsSubpathKind::InitSegment, "video/mp4"),
            ("init_a0.mp4", HlsSubpathKind::AudioInitSegment, "audio/mp4"),
            (
                "init_a15.mp4",
                HlsSubpathKind::AudioInitSegment,
                "audio/mp4",
            ),
            (
                "seg_v_00000.m4s",
                HlsSubpathKind::MediaSegmentM4s,
                "video/iso.segment",
            ),
            (
                "seg_a0_00000.m4s",
                HlsSubpathKind::AudioSegmentM4s,
                "audio/iso.segment",
            ),
            (
                "seg_a15_0123456789.m4s",
                HlsSubpathKind::AudioSegmentM4s,
                "audio/iso.segment",
            ),
        ] {
            let target = resolve_hls_subpath(&hls, name).expect("valid multi-audio segment");
            assert_eq!(
                target.url.as_str(),
                format!("https://origin.example/hls/job-24/{name}")
            );
            assert_eq!(target.kind, expected_kind);
            assert_eq!(
                target.kind.resource_kind(),
                ResponseResourceKind::HlsSegment(expected_mime)
            );
        }

        // Strict negative rejections under an HLS Stream grant.
        for bad in [
            "other.m3u8",
            "index.m3u8",
            "video_0.m3u8",
            "audio_.m3u8",
            "audio_-1.m3u8",
            "audio_+1.m3u8",
            "audio_00.m3u8",
            "audio_01.m3u8",
            "audio_16.m3u8",
            "init_a16.mp4",
            "init_a00.mp4",
            "init_a01.mp4",
            "seg_a16_00000.m4s",
            "seg_a00_00000.m4s",
            "seg_a01_00000.m4s",
            "seg_v_1234.m4s",
            "seg_a0_00000.ts",
            "seg_v_00000.ts",
            "video.m3u8?x=1",
            "../video.m3u8",
        ] {
            assert_eq!(
                resolve_hls_subpath(&hls, bad),
                Err(RelayHttpError::BadRequest),
                "expected BadRequest for `{bad}`"
            );
        }

        // Non-HLS Stream grant and Asset grant reject all multi-audio subpaths with Forbidden.
        let non_hls = sample_grant("https://origin.example/media/video.mkv", TicketKind::Stream);
        let asset = sample_grant("https://origin.example/hls/index.m3u8", TicketKind::Asset);
        for valid_name in [
            "video.m3u8",
            "audio_0.m3u8",
            "init_v.mp4",
            "init_a0.mp4",
            "seg_v_00000.m4s",
            "seg_a0_00000.m4s",
        ] {
            assert_eq!(
                resolve_hls_subpath(&non_hls, valid_name),
                Err(RelayHttpError::Forbidden),
                "expected Forbidden on non-HLS grant for `{valid_name}`"
            );
            assert_eq!(
                resolve_hls_subpath(&asset, valid_name),
                Err(RelayHttpError::Forbidden),
                "expected Forbidden on Asset grant for `{valid_name}`"
            );
        }
    }
}
