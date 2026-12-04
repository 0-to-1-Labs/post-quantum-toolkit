//! One TLS connection from a log line, with canonical names and classes.

use pqtk_profiles::{GroupClass, Profiles};
use serde::Deserialize;

use crate::time;

/// The class label for a connection with no proof of its group.
pub const UNKNOWN: &str = "unknown";
/// Reason: the line has a TLS version and no group (MON-R15).
pub const NO_GROUP: &str = "no_group";
/// Reason: the group name is not in `profiles.toml` (MON-R10).
pub const UNKNOWN_GROUP: &str = "unknown_group";
/// The value for a certificate signature that the input does not carry.
pub const NOT_AVAILABLE: &str = "not_available";

/// One connection, ready to count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Seconds since 1970-01-01 UTC, or `None` when the line has no usable time.
    pub time: Option<i64>,
    pub service: String,
    /// The address as the proxy wrote it. Empty when the line has none.
    pub client_addr: String,
    /// `1.3`, `1.2`, or the text of the line for another version.
    pub tls_version: String,
    /// `hybrid`, `pq`, `classical`, or `unknown`.
    pub class: &'static str,
    /// The canonical group name, or `unknown`.
    pub group: String,
    /// Empty, `no_group`, or `unknown_group`.
    pub reason: &'static str,
    /// The group name of the line when the profile data does not know it.
    pub raw_group: Option<String>,
    pub cipher: String,
    /// `classical`, `pq`, `unknown`, or `not_available`.
    pub cert_class: &'static str,
}

/// The spec 01 access log line. Every other field of the line is ignored.
#[derive(Deserialize)]
struct Line<'a> {
    #[serde(borrow, default)]
    time: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    service: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    client_addr: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    tls_version: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    tls_group: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    tls_cipher: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    tls_cert_sig: Option<std::borrow::Cow<'a, str>>,
}

/// Maps the proxy spellings of a TLS version to one name.
pub fn tls_version(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let digits: String = lower
        .trim_start_matches("tlsv")
        .trim_start_matches("tls")
        .chars()
        .filter(|c| !matches!(c, ' ' | '_'))
        .collect();
    match digits.as_str() {
        "1.3" | "13" => "1.3".to_string(),
        "1.2" | "12" => "1.2".to_string(),
        "1.1" | "11" => "1.1".to_string(),
        "1" | "1.0" | "10" => "1.0".to_string(),
        _ => text.chars().take(16).collect(),
    }
}

/// The class of a certificate signature algorithm name.
///
/// The names are the ones that `pqtk-probe` prints (OpenSSL names): `ML-DSA-65`,
/// `ecdsa-with-SHA384`, `sha256WithRSAEncryption`, `ED25519`. A class name
/// (`pq`, `classical`) is accepted as it is.
pub fn cert_class(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower == "pq"
        || lower.contains("ml-dsa")
        || lower.contains("mldsa")
        || lower.contains("slh-dsa")
    {
        "pq"
    } else if lower == "classical"
        || lower.contains("rsa")
        || lower.contains("ecdsa")
        || lower.contains("ed25519")
        || lower.contains("ed448")
    {
        "classical"
    } else {
        UNKNOWN
    }
}

fn group_class(class: GroupClass) -> &'static str {
    match class {
        GroupClass::Hybrid => "hybrid",
        GroupClass::Pq => "pq",
        GroupClass::Classical => "classical",
    }
}

/// Gives the class and the canonical name of a group as a proxy spelled it.
pub fn classify(
    profiles: &Profiles,
    group: Option<&str>,
) -> (&'static str, String, &'static str, Option<String>) {
    match group.map(str::trim) {
        // HAProxy and Envoy write "-" or an empty value when they have no group.
        None | Some("" | "-") => (UNKNOWN, UNKNOWN.to_string(), NO_GROUP, None),
        Some(name) => match profiles
            .canonical(name)
            .and_then(|c| Some((c, profiles.class_of(c)?)))
        {
            Some((canonical, class)) => (group_class(class), canonical.to_string(), "", None),
            None => (
                UNKNOWN,
                UNKNOWN.to_string(),
                UNKNOWN_GROUP,
                Some(name.chars().take(64).collect()),
            ),
        },
    }
}

/// Parses one spec 01 line. Returns `None` for a malformed line: not a JSON
/// object, or no `tls_version`. It never panics.
pub fn parse_line(profiles: &Profiles, line: &str) -> Option<Event> {
    let parsed: Line<'_> = serde_json::from_str(line).ok()?;
    let version = parsed.tls_version.as_deref().map(str::trim)?;
    if version.is_empty() || version == "-" {
        return None;
    }
    let (class, group, reason, raw_group) = classify(profiles, parsed.tls_group.as_deref());
    Some(Event {
        time: parsed.time.as_deref().and_then(time::parse_timestamp),
        service: parsed
            .service
            .as_deref()
            .unwrap_or(UNKNOWN)
            .chars()
            .take(128)
            .collect(),
        client_addr: parsed
            .client_addr
            .as_deref()
            .unwrap_or("")
            .chars()
            .take(64)
            .collect(),
        tls_version: tls_version(version),
        class,
        group,
        reason,
        raw_group,
        cipher: parsed
            .tls_cipher
            .as_deref()
            .unwrap_or(UNKNOWN)
            .chars()
            .take(64)
            .collect(),
        cert_class: match parsed.tls_cert_sig.as_deref().map(str::trim) {
            None | Some("" | "-") => NOT_AVAILABLE,
            Some(name) => cert_class(name),
        },
    })
}

/// The strength rank of a cipher suite name: a lower number is weaker.
///
/// 128-bit before 256-bit; CBC before AEAD; TLS 1.2 before TLS 1.3.
pub fn cipher_rank(cipher: &str, tls_version: &str) -> u32 {
    let upper = cipher.to_ascii_uppercase();
    let unknown = upper == "UNKNOWN" || upper.is_empty();
    let bits128 = upper.contains("128") || upper.contains("3DES") || upper.contains("RC4");
    let aead = upper.contains("GCM") || upper.contains("CHACHA20") || upper.contains("CCM");
    let size = if unknown {
        0
    } else if bits128 {
        1
    } else {
        2
    };
    size * 100 + u32::from(aead) * 10 + u32::from(tls_version == "1.3")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profiles() -> Profiles {
        Profiles::embedded().unwrap()
    }

    fn fixture(name: &str) -> Vec<Event> {
        let path = format!(
            "{}/../../tests/fixtures/logs/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let p = profiles();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| parse_line(&p, l).unwrap_or_else(|| panic!("malformed fixture line: {l}")))
            .collect()
    }

    #[test]
    fn real_lines_of_each_image_parse() {
        // Each file: three hybrid requests, two classical ones, one classical with TLS 1.2.
        // The classical group has three spellings: secp384r1, SECP384R1, P-384.
        for name in ["pqtk-nginx.log", "pqtk-haproxy.log", "pqtk-envoy.log"] {
            let events = fixture(name);
            let summary: Vec<_> = events
                .iter()
                .map(|e| (e.class, e.group.as_str(), e.tls_version.as_str()))
                .collect();
            assert_eq!(
                summary,
                [
                    ("hybrid", "X25519MLKEM768", "1.3"),
                    ("hybrid", "X25519MLKEM768", "1.3"),
                    ("hybrid", "X25519MLKEM768", "1.3"),
                    ("classical", "secp384r1", "1.3"),
                    ("classical", "secp384r1", "1.3"),
                    ("classical", "secp384r1", "1.2"),
                ],
                "{name}"
            );
            for event in &events {
                assert_eq!(event.reason, "", "{name}");
                assert_eq!(event.cert_class, "classical");
                assert!(event.time.is_some());
                assert!(event.client_addr.starts_with("172."));
                assert!(event.service.ends_with("-service"));
            }
            assert_eq!(events[0].cipher, "TLS_AES_256_GCM_SHA384");
        }
    }

    #[test]
    fn a_caddy_line_has_no_group_and_never_counts_as_hybrid() {
        let events = fixture("pqtk-caddy.log");
        assert_eq!(events.len(), 6);
        for event in &events {
            assert_eq!(event.class, UNKNOWN);
            assert_eq!(event.reason, NO_GROUP);
            assert_eq!(event.group, UNKNOWN);
        }
        // Caddy spells the version in its own way.
        assert_eq!(events[0].tls_version, "1.3");
        assert_eq!(events[5].tls_version, "1.2");
    }

    fn line(group: &str) -> String {
        format!(
            r#"{{"time":"2026-12-04T04:43:20Z","service":"s","client_addr":"10.1.2.3","tls_version":"TLSv1.3","tls_group":{group},"tls_cipher":"TLS_AES_256_GCM_SHA384"}}"#
        )
    }

    #[test]
    fn every_spelling_of_a_group_gives_one_canonical_name() {
        let p = profiles();
        for spelling in ["secp384r1", "SECP384R1", "P-384", "p-384", "SecP384r1"] {
            let event = parse_line(&p, &line(&format!("\"{spelling}\""))).unwrap();
            assert_eq!(
                (event.class, event.group.as_str()),
                ("classical", "secp384r1")
            );
        }
        for spelling in ["prime256v1", "P-256", "secp256r1"] {
            let event = parse_line(&p, &line(&format!("\"{spelling}\""))).unwrap();
            assert_eq!(event.group, "secp256r1");
        }
        let hybrid = parse_line(&p, &line("\"SECP256R1MLKEM768\"")).unwrap();
        assert_eq!(
            (hybrid.class, hybrid.group.as_str()),
            ("hybrid", "SecP256r1MLKEM768")
        );
        let pq = parse_line(&p, &line("\"MLKEM1024\"")).unwrap();
        assert_eq!(pq.class, "pq");
    }

    #[test]
    fn an_unknown_group_is_counted_as_unknown_with_its_name() {
        let p = profiles();
        let event = parse_line(&p, &line("\"brainpoolP384r1\"")).unwrap();
        assert_eq!(event.class, UNKNOWN);
        assert_eq!(event.reason, UNKNOWN_GROUP);
        assert_eq!(event.raw_group.as_deref(), Some("brainpoolP384r1"));
        for empty in ["null", "\"\"", "\"-\""] {
            let event = parse_line(&p, &line(empty)).unwrap();
            assert_eq!((event.class, event.reason), (UNKNOWN, NO_GROUP), "{empty}");
        }
    }

    #[test]
    fn malformed_lines_give_none() {
        let p = profiles();
        for bad in [
            "",
            "not json",
            "[]",
            "42",
            "{}",
            r#"{"tls_group":"X25519MLKEM768"}"#,
            r#"{"tls_version":""}"#,
            r#"{"tls_version":13}"#,
            r#"{"tls_version":"TLSv1.3""#,
            "{\"tls_version\":\"TLSv1.3\"}\u{0}",
        ] {
            assert!(parse_line(&p, bad).is_none(), "{bad:?}");
        }
        // A line with only a version is valid: unknown, no group.
        assert!(parse_line(&p, r#"{"tls_version":"TLSv1.3"}"#).is_some());
    }

    #[test]
    fn no_input_makes_the_parser_panic() {
        // Every cut and many changed copies of a valid line (the fuzz stand-in).
        let p = profiles();
        let valid = line("\"X25519MLKEM768\"");
        for end in 0..valid.len() {
            let _ = parse_line(&p, &valid[..end]);
        }
        let mut seed: u32 = 0x9E37_79B9;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for _ in 0..20_000 {
            let mut bytes = valid.clone().into_bytes();
            for _ in 0..=(next() % 4) {
                let at = next() as usize % bytes.len();
                bytes[at] = (next() % 256) as u8;
            }
            let _ = parse_line(&p, &String::from_utf8_lossy(&bytes));
        }
    }

    #[test]
    fn long_values_are_cut() {
        let p = profiles();
        let long = "x".repeat(10_000);
        let text = format!(
            r#"{{"tls_version":"TLSv1.3","service":"{long}","client_addr":"{long}","tls_group":"{long}","tls_cipher":"{long}"}}"#
        );
        let event = parse_line(&p, &text).unwrap();
        assert_eq!(event.service.len(), 128);
        assert_eq!(event.client_addr.len(), 64);
        assert_eq!(event.cipher.len(), 64);
        assert_eq!(event.raw_group.unwrap().len(), 64);
    }

    #[test]
    fn version_and_certificate_names() {
        for (text, expected) in [
            ("TLSv1.3", "1.3"),
            ("tls1.3", "1.3"),
            ("TLSv13", "1.3"),
            ("TLSv1.2", "1.2"),
            ("tls1.2", "1.2"),
            ("TLSv1", "1.0"),
            ("TLSv1.1", "1.1"),
            ("SSLv3", "SSLv3"),
        ] {
            assert_eq!(tls_version(text), expected, "{text}");
        }
        for (name, expected) in [
            ("ML-DSA-65", "pq"),
            ("id-ml-dsa-87", "pq"),
            ("SLH-DSA-SHA2-128s", "pq"),
            ("pq", "pq"),
            ("ecdsa-with-SHA384", "classical"),
            ("sha256WithRSAEncryption", "classical"),
            ("ED25519", "classical"),
            ("classical", "classical"),
            ("mystery", UNKNOWN),
        ] {
            assert_eq!(cert_class(name), expected, "{name}");
        }
    }

    #[test]
    fn cipher_ranks_order_weak_before_strong() {
        let order = [
            ("unknown", "1.2"),
            ("ECDHE-RSA-AES128-SHA", "1.2"),
            ("ECDHE-RSA-AES128-GCM-SHA256", "1.2"),
            ("TLS_AES_128_GCM_SHA256", "1.3"),
            ("ECDHE-RSA-AES256-SHA384", "1.2"),
            ("ECDHE-RSA-AES256-GCM-SHA384", "1.2"),
            ("TLS_AES_256_GCM_SHA384", "1.3"),
        ];
        for pair in order.windows(2) {
            assert!(
                cipher_rank(pair[0].0, pair[0].1) < cipher_rank(pair[1].0, pair[1].1),
                "{pair:?}"
            );
        }
        assert_eq!(
            cipher_rank("TLS_CHACHA20_POLY1305_SHA256", "1.3"),
            cipher_rank("TLS_AES_256_GCM_SHA384", "1.3")
        );
    }
}
