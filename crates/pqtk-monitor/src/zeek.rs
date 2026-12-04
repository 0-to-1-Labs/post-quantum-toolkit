//! Zeek `ssl.log`, in JSON and in TSV (MON-R17).
//!
//! Tested with Zeek 9.0.2 on 2026-12-04: the field `curve` holds the
//! negotiated group, also for TLS 1.3 and for hybrid groups
//! (`X25519MLKEM768`). `version` is `TLSv13` or `TLSv12`. A handshake that
//! failed has `established` false and no version; it is not a connection.
//! The monitor reads the log. It captures no packet and decrypts nothing.

use pqtk_profiles::Profiles;
use serde_json::Value;

use crate::event::{self, Event, NOT_AVAILABLE};

/// The result for one line.
pub enum Parsed {
    Event(Box<Event>),
    /// A header line, or a handshake that did not complete.
    Skip,
    Malformed,
}

/// The parser. The TSV form needs the `#fields` header line first.
#[derive(Default)]
pub struct Parser {
    fields: Vec<String>,
    unset: Option<String>,
}

struct Raw<'a> {
    ts: Option<f64>,
    orig_h: Option<&'a str>,
    resp_h: Option<&'a str>,
    resp_p: Option<String>,
    version: Option<&'a str>,
    cipher: Option<&'a str>,
    curve: Option<&'a str>,
    server_name: Option<&'a str>,
    established: Option<bool>,
}

fn build(profiles: &Profiles, raw: Raw<'_>) -> Parsed {
    if raw.established == Some(false) {
        return Parsed::Skip;
    }
    let Some(version) = raw.version.filter(|v| !v.is_empty()) else {
        // No version and not marked as failed: the line is of no use.
        return if raw.established.is_some() {
            Parsed::Skip
        } else {
            Parsed::Malformed
        };
    };
    let (class, group, reason, raw_group) = event::classify(profiles, raw.curve);
    let service = match (
        raw.server_name.filter(|n| !n.is_empty()),
        raw.resp_h,
        raw.resp_p,
    ) {
        (Some(name), _, _) => name.to_string(),
        (None, Some(host), Some(port)) => format!("{host}:{port}"),
        (None, Some(host), None) => host.to_string(),
        _ => event::UNKNOWN.to_string(),
    };
    Parsed::Event(Box::new(Event {
        #[allow(clippy::cast_possible_truncation)]
        time: raw
            .ts
            .filter(|t| t.is_finite() && *t >= 0.0 && *t < 4e12)
            .map(|t| t as i64),
        service: service.chars().take(128).collect(),
        client_addr: raw.orig_h.unwrap_or("").chars().take(64).collect(),
        tls_version: event::tls_version(version),
        class,
        group,
        reason,
        raw_group,
        cipher: raw
            .cipher
            .unwrap_or(event::UNKNOWN)
            .chars()
            .take(64)
            .collect(),
        // Zeek's ssl.log has no signature algorithm of the server certificate.
        cert_class: NOT_AVAILABLE,
    }))
}

impl Parser {
    /// Parses one line of either form. It never panics.
    pub fn parse(&mut self, profiles: &Profiles, line: &str) -> Parsed {
        if line.starts_with('{') {
            return Self::json(profiles, line);
        }
        if let Some(header) = line.strip_prefix('#') {
            if let Some(fields) = header.strip_prefix("fields\t") {
                self.fields = fields.split('\t').map(str::to_string).collect();
            } else if let Some(unset) = header.strip_prefix("unset_field\t") {
                self.unset = Some(unset.to_string());
            }
            return Parsed::Skip;
        }
        if self.fields.is_empty() {
            return Parsed::Malformed;
        }
        let values: Vec<&str> = line.split('\t').collect();
        if values.len() != self.fields.len() {
            return Parsed::Malformed;
        }
        let unset = self.unset.as_deref().unwrap_or("-");
        let get = |name: &str| {
            self.fields
                .iter()
                .position(|f| f == name)
                .map(|i| values[i])
                .filter(|v| *v != unset && *v != "(empty)")
        };
        build(
            profiles,
            Raw {
                ts: get("ts").and_then(|t| t.parse().ok()),
                orig_h: get("id.orig_h"),
                resp_h: get("id.resp_h"),
                resp_p: get("id.resp_p").map(str::to_string),
                version: get("version"),
                cipher: get("cipher"),
                curve: get("curve"),
                server_name: get("server_name"),
                established: get("established").and_then(|v| match v {
                    "T" => Some(true),
                    "F" => Some(false),
                    _ => None,
                }),
            },
        )
    }

    fn json(profiles: &Profiles, line: &str) -> Parsed {
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line) else {
            return Parsed::Malformed;
        };
        let text = |name: &str| map.get(name).and_then(Value::as_str);
        build(
            profiles,
            Raw {
                ts: map.get("ts").and_then(Value::as_f64),
                orig_h: text("id.orig_h"),
                resp_h: text("id.resp_h"),
                resp_p: map
                    .get("id.resp_p")
                    .and_then(Value::as_u64)
                    .map(|p| p.to_string()),
                version: text("version"),
                cipher: text("cipher"),
                curve: text("curve"),
                server_name: text("server_name"),
                established: map.get("established").and_then(Value::as_bool),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(name: &str) -> (Vec<Event>, usize, usize) {
        let path = format!(
            "{}/../../tests/fixtures/logs/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let profiles = Profiles::embedded().unwrap();
        let mut parser = Parser::default();
        let (mut found, mut skipped, mut malformed) = (Vec::new(), 0, 0);
        for line in text.lines() {
            match parser.parse(&profiles, line) {
                Parsed::Event(event) => found.push(*event),
                Parsed::Skip => skipped += 1,
                Parsed::Malformed => malformed += 1,
            }
        }
        (found, skipped, malformed)
    }

    #[test]
    fn a_real_json_log_gives_the_groups_of_the_handshakes() {
        // The capture: hybrid, classical, TLS 1.2, a second hybrid, and one refused handshake.
        let (found, skipped, malformed) = events("zeek-ssl.json.log");
        assert_eq!(malformed, 0);
        assert_eq!(skipped, 1);
        let summary: Vec<_> = found
            .iter()
            .map(|e| (e.class, e.group.as_str(), e.tls_version.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                ("hybrid", "X25519MLKEM768", "1.3"),
                ("classical", "secp384r1", "1.3"),
                ("classical", "secp384r1", "1.2"),
                ("hybrid", "SecP256r1MLKEM768", "1.3"),
            ]
        );
        assert_eq!(found[0].client_addr, "172.18.0.4");
        assert_eq!(found[0].service, "172.18.0.3:8443");
        assert_eq!(found[0].cert_class, NOT_AVAILABLE);
        assert_eq!(found[0].time, Some(1_796_370_140));
    }

    #[test]
    fn a_real_tsv_log_gives_the_same_fields() {
        let (found, skipped, malformed) = events("zeek-ssl.tsv.log");
        assert_eq!(malformed, 0);
        assert_eq!(found.len(), 2);
        assert_eq!(skipped, 10); // nine header lines and one refused handshake
        assert_eq!(
            (found[0].class, found[0].group.as_str()),
            ("hybrid", "X25519MLKEM768")
        );
        assert_eq!(found[0].service, "www.example.test");
        assert_eq!(
            (found[1].class, found[1].group.as_str()),
            ("classical", "secp384r1")
        );
        assert_eq!(found[1].service, "172.18.0.3:8443");
        assert_eq!(found[1].cipher, "TLS_AES_256_GCM_SHA384");
    }

    #[test]
    fn bad_lines_are_malformed_and_never_panic() {
        let profiles = Profiles::embedded().unwrap();
        let mut parser = Parser::default();
        // A TSV data line before the header.
        assert!(matches!(
            parser.parse(&profiles, "1.0\tx\ty"),
            Parsed::Malformed
        ));
        assert!(matches!(
            parser.parse(&profiles, "{\"ts\":1}"),
            Parsed::Malformed
        ));
        assert!(matches!(
            parser.parse(&profiles, "{not json"),
            Parsed::Malformed
        ));
        assert!(matches!(
            parser.parse(&profiles, "#fields\tts\tversion\tcurve"),
            Parsed::Skip
        ));
        assert!(matches!(
            parser.parse(&profiles, "1.0\tTLSv13"),
            Parsed::Malformed
        ));
        assert!(matches!(
            parser.parse(&profiles, "nan\tTLSv13\tX25519MLKEM768"),
            Parsed::Event(_)
        ));
        let valid = r#"{"ts":1796370140.5,"id.orig_h":"10.0.0.1","version":"TLSv13","curve":"X25519MLKEM768","established":true}"#;
        for end in 0..valid.len() {
            let _ = parser.parse(&profiles, &valid[..end]);
        }
        // A TLS 1.2 line with no curve (RSA key exchange) has no proof of a group.
        let line = r#"{"ts":1,"version":"TLSv12","cipher":"TLS_RSA_WITH_AES_256_GCM_SHA384","established":true}"#;
        let Parsed::Event(event) = parser.parse(&profiles, line) else {
            panic!()
        };
        assert_eq!(
            (event.class, event.reason),
            (event::UNKNOWN, event::NO_GROUP)
        );
    }
}
