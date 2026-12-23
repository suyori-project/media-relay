//! Static provider-agnosticism and architectural boundary CI gate.
//!
//! Enforces that `suyori-project/media-relay` contains:
//! - Zero hardcoded provider names, concrete plugin IDs, or `/plugins/` routes.
//! - Zero Core internal crate or PostgreSQL database dependencies.
//! - Zero hardcoded upstream/CDN HTTP(S) URLs in production code.

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN_PROVIDER_NAMES: &[&str] = &[
    "anilist",
    "myanimelist",
    "simkl",
    "trakt",
    "tmdb",
    "themoviedb",
    "tvdb",
    "thetvdb",
    "anidb",
    "newznab",
    "torznab",
    "prowlarr",
    "opensubtitles",
    "aniskip",
    "discord",
    "kitsu",
    "imdb",
    "fanart",
    "jellyfin",
    "plex",
    "webdav",
];

const PLUGIN_ID_PREFIXES: &[&str] = &[
    "library_",
    "metadata_",
    "catalog_",
    "recommendation_",
    "source_",
    "indexer_",
    "intel_",
    "enrichment_",
    "subtitles_",
    "presence_",
    "notify_",
    "identity_",
    "mapping_",
    "storage_",
];

const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "suyori-core",
    "suyori-domain",
    "suyori-infra",
    "suyori-server",
    "suyori-config",
    "sqlx",
    "tokio-postgres",
    "postgres",
    "diesel",
];

#[test]
fn production_sources_and_manifests_are_strictly_provider_agnostic() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect_files(&root.join("src"), &mut files);
    collect_files(&root.join(".github"), &mut files);
    for single in ["Cargo.toml", "Dockerfile", "README.md", "deny.toml"] {
        let p = root.join(single);
        if p.is_file() {
            files.push(p);
        }
    }
    assert!(!files.is_empty(), "expected repository files to scan");

    let mut violations = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let content = fs::read_to_string(&path).expect("read repo file");
        let scan_text = if rel.starts_with("src/") {
            strip_cfg_test_tail(&content)
        } else {
            content.as_str()
        };

        for (idx, line) in scan_text.lines().enumerate() {
            let line_no = idx + 1;
            let lower = line.to_ascii_lowercase();

            for name in FORBIDDEN_PROVIDER_NAMES {
                if contains_word(&lower, name) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden hardcoded provider name `{name}`"
                    ));
                }
            }

            for prefix in PLUGIN_ID_PREFIXES {
                if contains_prefixed_identifier(&lower, prefix) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden hardcoded plugin identifier prefix `{prefix}`"
                    ));
                }
            }

            if lower.contains("/plugins/") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden hardcoded `/plugins/` route"
                ));
            }

            if rel.starts_with("src/") && contains_hardcoded_origin_url(&lower) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden hardcoded external URL in production code"
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "provider-agnosticism violations detected:\n{}",
        violations.join("\n")
    );
}

#[test]
fn cargo_manifest_has_zero_core_or_database_dependencies() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(manifest_path).expect("read Cargo.toml");
    let lower = manifest.to_ascii_lowercase();
    for forbidden in FORBIDDEN_DEPENDENCIES {
        assert!(
            !contains_word(&lower, forbidden),
            "Cargo.toml must not depend on `{forbidden}`"
        );
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn strip_cfg_test_tail(src: &str) -> &str {
    src.find("#[cfg(test)]").map_or(src, |idx| &src[..idx])
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_char(bytes[abs - 1]);
        let after_idx = abs + nlen;
        let after_ok = after_idx >= bytes.len() || !is_ident_char(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + nlen;
    }
    false
}

fn contains_prefixed_identifier(haystack: &str, prefix: &str) -> bool {
    let bytes = haystack.as_bytes();
    let plen = prefix.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(prefix) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_char(bytes[abs - 1]);
        let after_idx = abs + plen;
        let after_ok = after_idx < bytes.len() && bytes[after_idx].is_ascii_lowercase();
        if before_ok && after_ok {
            return true;
        }
        start = abs + plen;
    }
    false
}

fn contains_hardcoded_origin_url(lower_line: &str) -> bool {
    for scheme in ["http://", "https://"] {
        let mut rest = lower_line;
        while let Some(pos) = rest.find(scheme) {
            let after = &rest[pos + scheme.len()..];
            let host_char = after.chars().next();
            // Reject concrete hostnames like `https://cdn.example/...`, while permitting
            // scheme documentation strings like `"http://"` or `http:// or https://`.
            if let Some(ch) = host_char
                && (ch.is_ascii_alphanumeric() || ch == '[')
            {
                return true;
            }
            rest = after;
        }
    }
    false
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
