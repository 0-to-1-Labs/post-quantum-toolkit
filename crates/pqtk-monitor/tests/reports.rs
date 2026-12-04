//! The store and the reports, with fixed data sets (plan M5.3, M5.6, M5.11, M5.13).

use pqtk_monitor::event::parse_line;
use pqtk_monitor::privacy::ClientAddr;
use pqtk_monitor::report::{self, EXPOSURE_LIMIT, Verdict};
use pqtk_monitor::store::{Batch, Store};
use pqtk_monitor::time::{DAY, days_from_civil, format_day};
use pqtk_profiles::Profiles;

/// 2026-12-20, 12:00 UTC: "now" for every test.
fn now() -> i64 {
    days_from_civil(2026, 12, 20) * DAY + 12 * 3600
}

struct Data {
    store: Store,
    batch: Batch,
    profiles: Profiles,
    mode: ClientAddr,
}

impl Data {
    fn new(mode: ClientAddr) -> Self {
        Data {
            store: Store::in_memory().unwrap(),
            batch: Batch::default(),
            profiles: Profiles::embedded().unwrap(),
            mode,
        }
    }

    /// Adds `count` connections on the day `days_ago` days before "now".
    fn add(&mut self, days_ago: i64, count: usize, group: &str, extra: &str) {
        let day = format_day(now().div_euclid(DAY) - days_ago);
        let group = if group == "null" {
            "null".to_string()
        } else {
            format!("\"{group}\"")
        };
        for i in 0..count {
            let line = format!(
                r#"{{"time":"{day}T10:00:{:02}Z","service":"web","client_addr":"203.0.113.{}","tls_version":"TLSv1.3","tls_group":{group},"tls_cipher":"TLS_AES_256_GCM_SHA384"{extra}}}"#,
                i % 60,
                i % 200 + 1
            );
            let event = parse_line(&self.profiles, &line).unwrap_or_else(|| panic!("{line}"));
            self.batch.add(event, &self.mode, now());
        }
    }

    fn raw(&mut self, line: &str) {
        let event = parse_line(&self.profiles, line).unwrap_or_else(|| panic!("{line}"));
        self.batch.add(event, &self.mode, now());
    }

    fn done(mut self) -> Store {
        self.store.commit(&mut self.batch, None).unwrap();
        self.store
    }
}

fn verdict() -> Verdict {
    Verdict {
        threshold_percent: 0.1,
        window_days: 14,
    }
}

fn quiet_window(data: &mut Data) {
    for days_ago in 0..14 {
        data.add(days_ago, 2000, "X25519MLKEM768", "");
    }
}

#[test]
fn shares_per_class_and_the_top_classical_clients() {
    let mut data = Data::new(ClientAddr::Truncated);
    data.add(0, 70, "X25519MLKEM768", "");
    data.add(0, 20, "SECP384R1", "");
    data.add(0, 5, "P-384", "");
    data.add(1, 3, "MLKEM1024", "");
    data.add(1, 1, "null", "");
    data.add(1, 1, "brainpoolP384r1", "");
    let store = data.done();
    let result = report::report(&store, now() - 7 * DAY, now(), verdict(), 10).unwrap();
    assert_eq!(result.total, 100);
    let classes: Vec<_> = result
        .classes
        .iter()
        .map(|c| (c.class.as_str(), c.count, c.percent))
        .collect();
    assert_eq!(
        classes,
        [
            ("hybrid", 70, 70.0),
            ("pq", 3, 3.0),
            ("classical", 25, 25.0),
            ("unknown", 2, 2.0)
        ]
    );
    // MON-R14: three spellings of one group are one row.
    let p384: Vec<_> = result
        .groups
        .iter()
        .filter(|g| g.group == "secp384r1")
        .collect();
    assert_eq!(p384.len(), 1);
    assert_eq!(p384[0].count, 25);
    // MON-R10 and MON-R15: both kinds of unknown are counted, with their reason.
    assert_eq!(result.unknown_reasons["no_group"], 1);
    assert_eq!(result.unknown_reasons["unknown_group"], 1);
    assert_eq!(result.unknown_group_names["brainpoolP384r1"], 1);
    // All test clients are in one /24.
    assert_eq!(result.top_classical_clients.len(), 1);
    assert_eq!(result.top_classical_clients[0].client, "203.0.113.0/24");
    assert_eq!(result.top_classical_clients[0].count, 25);
    assert_eq!(result.daily.len(), 2);
    assert_eq!(result.daily[1].classical, 25);
    assert!(!result.readiness.ready);
    let table = result.table();
    assert!(table.contains("classical          25   25.000%"), "{table}");
    assert!(table.contains("certificate signatures: not available"));
    assert!(
        result
            .csv()
            .starts_with("day,total,hybrid,pq,classical,unknown,classical_percent\n")
    );
    assert!(result.csv().contains("2026-12-20,95,70,0,25,0,26.316\n"));
}

#[test]
fn the_store_never_holds_a_full_address_in_the_default_mode() {
    let mut data = Data::new(ClientAddr::Truncated);
    data.add(0, 300, "secp384r1", "");
    data.add(0, 50, "null", "");
    data.raw(r#"{"tls_version":"TLSv1.2","tls_group":"secp384r1","client_addr":"2001:db8:aa:bb:1:2:3:4","service":"web"}"#);
    data.raw(r#"{"tls_version":"TLSv1.2","tls_group":"secp384r1","client_addr":"client.example.com","service":"web"}"#);
    let store = data.done();
    let clients = store
        .rows(
            "SELECT DISTINCT client FROM clients ORDER BY client",
            &[],
            |r| r.get::<_, String>(0),
        )
        .unwrap();
    assert_eq!(clients, ["2001:db8:aa::/48", "203.0.113.0/24", "invalid"]);
    // No table holds the text of a full address.
    for table in [
        "handshakes",
        "clients",
        "classical_times",
        "unknown_groups",
        "meta",
        "files",
    ] {
        let dump = store
            .rows(&format!("SELECT * FROM {table}"), &[], |row| {
                let mut text = String::new();
                for index in 0..row.as_ref().column_count() {
                    text.push_str(&format!("{:?} ", row.get_ref(index)?));
                }
                Ok(text)
            })
            .unwrap()
            .join("\n");
        for secret in [
            "203.0.113.1\"",
            "203.0.113.77",
            "aa:bb:1",
            "client.example.com",
        ] {
            assert!(!dump.contains(secret), "{table} holds {secret}");
        }
    }
}

#[test]
fn hybrid_clients_are_not_stored_at_all() {
    let mut data = Data::new(ClientAddr::Full);
    data.add(0, 100, "X25519MLKEM768", "");
    data.add(0, 2, "secp384r1", "");
    let store = data.done();
    let rows = store
        .rows("SELECT client, class FROM clients", &[], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|(_, class)| class == "classical"));
    // Full mode keeps the address.
    assert!(rows.iter().any(|(client, _)| client == "203.0.113.1"));
}

#[test]
fn the_verdict_flips_at_the_threshold() {
    // 2000 connections on each day. Two classical connections are 0.0999% of 2002: under 0.1%.
    let mut under = Data::new(ClientAddr::Truncated);
    quiet_window(&mut under);
    under.add(3, 1, "secp384r1", "");
    let ready = report::report(&under.done(), now() - 7 * DAY, now(), verdict(), 10)
        .unwrap()
        .readiness;
    assert!(ready.ready, "{}", ready.reason);
    assert!(ready.reason.starts_with("ready for pq-required"));

    // Two of 2002 is 0.0999%: still under. Three of 2003 is 0.1498%: not ready.
    let mut at = Data::new(ClientAddr::Truncated);
    quiet_window(&mut at);
    at.add(3, 2, "secp384r1", "");
    assert!(
        report::report(&at.done(), now() - DAY, now(), verdict(), 10)
            .unwrap()
            .readiness
            .ready
    );

    let mut over = Data::new(ClientAddr::Truncated);
    quiet_window(&mut over);
    over.add(3, 3, "secp384r1", "");
    let not_ready = report::report(&over.done(), now() - DAY, now(), verdict(), 10)
        .unwrap()
        .readiness;
    assert!(!not_ready.ready);
    assert!(
        not_ready
            .reason
            .contains("on 2026-12-17 the classical share was 0.15% (3 of 2003)"),
        "{}",
        not_ready.reason
    );

    // A higher threshold accepts the same data.
    let mut over = Data::new(ClientAddr::Truncated);
    quiet_window(&mut over);
    over.add(3, 3, "secp384r1", "");
    let loose = Verdict {
        threshold_percent: 0.2,
        window_days: 14,
    };
    assert!(
        report::report(&over.done(), now() - DAY, now(), loose, 10)
            .unwrap()
            .readiness
            .ready
    );
}

#[test]
fn the_verdict_flips_at_the_window_edge() {
    // Many classical connections 14 days ago: just outside a 14-day window.
    let mut outside = Data::new(ClientAddr::Truncated);
    quiet_window(&mut outside);
    outside.add(14, 500, "secp384r1", "");
    assert!(
        report::report(&outside.done(), now() - DAY, now(), verdict(), 10)
            .unwrap()
            .readiness
            .ready
    );

    // The same connections 13 days ago: the first day of the window.
    let mut inside = Data::new(ClientAddr::Truncated);
    quiet_window(&mut inside);
    inside.add(13, 500, "secp384r1", "");
    let result = report::report(&inside.done(), now() - DAY, now(), verdict(), 10)
        .unwrap()
        .readiness;
    assert!(!result.ready);
    assert!(result.reason.contains("2026-12-07"), "{}", result.reason);

    // A longer window sees the connections of 14 days ago. The data starts there, so it covers 15 days.
    let mut longer = Data::new(ClientAddr::Truncated);
    quiet_window(&mut longer);
    longer.add(14, 500, "secp384r1", "");
    let wide = Verdict {
        threshold_percent: 0.1,
        window_days: 15,
    };
    assert!(
        !report::report(&longer.done(), now() - DAY, now(), wide, 10)
            .unwrap()
            .readiness
            .ready
    );
}

#[test]
fn too_little_data_is_never_ready() {
    let empty = Store::in_memory().unwrap();
    let result = report::report(&empty, now() - DAY, now(), verdict(), 10)
        .unwrap()
        .readiness;
    assert_eq!(result.reason, "not ready: the store has no data");

    // Three days of perfect data do not cover a 14-day window.
    let mut short = Data::new(ClientAddr::Truncated);
    for days_ago in 0..3 {
        short.add(days_ago, 1000, "X25519MLKEM768", "");
    }
    let result = report::report(&short.done(), now() - DAY, now(), verdict(), 10)
        .unwrap()
        .readiness;
    assert!(!result.ready);
    assert!(
        result.reason.contains("the data covers 3 of the 14 days"),
        "{}",
        result.reason
    );
}

#[test]
fn unknown_connections_are_not_proof_and_block_the_verdict() {
    // A proxy that cannot log the group: every line is unknown.
    let mut caddy = Data::new(ClientAddr::Truncated);
    for days_ago in 0..14 {
        caddy.add(days_ago, 1000, "null", "");
    }
    let result = report::report(&caddy.done(), now() - DAY, now(), verdict(), 10).unwrap();
    assert!(!result.readiness.ready);
    assert!(
        result
            .readiness
            .reason
            .contains("the unknown share was 100%"),
        "{}",
        result.readiness.reason
    );
    assert_eq!(result.classes[0].count, 0); // hybrid: never counted from an unknown line
}

#[test]
fn certificate_signature_classes() {
    // No line has the field: "not available", never a zero.
    let mut none = Data::new(ClientAddr::Truncated);
    none.add(0, 10, "X25519MLKEM768", "");
    let result = report::report(&none.done(), now() - DAY, now(), verdict(), 10).unwrap();
    assert!(result.certificate_signatures.is_none());
    assert!(
        serde_json::to_string(&result)
            .unwrap()
            .contains("\"certificate_signatures\":null")
    );

    let mut some = Data::new(ClientAddr::Truncated);
    some.add(
        0,
        30,
        "X25519MLKEM768",
        r#","tls_cert_sig":"ecdsa-with-SHA384""#,
    );
    some.add(0, 10, "X25519MLKEM768", r#","tls_cert_sig":"ML-DSA-65""#);
    let result = report::report(&some.done(), now() - DAY, now(), verdict(), 10).unwrap();
    let shares: Vec<_> = result
        .certificate_signatures
        .as_ref()
        .unwrap()
        .iter()
        .map(|s| (s.class.as_str(), s.count, s.percent))
        .collect();
    assert_eq!(&shares[..2], [("pq", 10, 25.0), ("classical", 30, 75.0)]);
    assert!(
        result
            .table()
            .contains("  classical              30   75.000%"),
        "{}",
        result.table()
    );
}

#[test]
fn exposure_lists_each_service_with_a_classical_handshake() {
    let mut data = Data::new(ClientAddr::Truncated);
    let line = |time: &str, service: &str, group: &str, version: &str, cipher: &str| {
        format!(
            r#"{{"time":"{time}","service":"{service}","client_addr":"10.0.0.1","tls_version":"{version}","tls_group":"{group}","tls_cipher":"{cipher}"}}"#
        )
    };
    // shop: classical on two days; one TLS 1.2 connection with AES-128.
    data.raw(&line(
        "2026-12-10T08:00:00Z",
        "shop",
        "secp384r1",
        "TLSv1.3",
        "TLS_AES_256_GCM_SHA384",
    ));
    data.raw(&line(
        "2026-12-18T09:30:00Z",
        "shop",
        "P-384",
        "TLSv1.2",
        "ECDHE-RSA-AES128-GCM-SHA256",
    ));
    data.raw(&line(
        "2026-12-18T23:59:59Z",
        "shop",
        "SECP384R1",
        "TLSv1.2",
        "ECDHE-RSA-AES256-GCM-SHA384",
    ));
    for _ in 0..7 {
        data.raw(&line(
            "2026-12-18T10:00:00Z",
            "shop",
            "X25519MLKEM768",
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384",
        ));
    }
    // api: hybrid only.
    data.raw(&line(
        "2026-12-18T10:00:00Z",
        "api",
        "X25519MLKEM768",
        "TLSv1.3",
        "TLS_AES_256_GCM_SHA384",
    ));
    // admin: one classical connection.
    data.raw(&line(
        "2026-12-19T11:00:00Z",
        "admin",
        "X25519",
        "TLSv1.3",
        "TLS_CHACHA20_POLY1305_SHA256",
    ));
    let store = data.done();

    let result = report::exposure(&store, days_from_civil(2026, 12, 1) * DAY).unwrap();
    assert_eq!(result.limit, EXPOSURE_LIMIT);
    assert_eq!(result.data_start.as_deref(), Some("2026-12-10T08:00:00Z"));
    let names: Vec<_> = result.services.iter().map(|s| s.service.as_str()).collect();
    assert_eq!(names, ["shop", "admin"]);
    assert_eq!(result.services_with_no_classical_handshake, ["api"]);
    let shop = &result.services[0];
    assert_eq!(shop.first_classical, "2026-12-10T08:00:00Z");
    assert_eq!(shop.last_classical, "2026-12-18T23:59:59Z");
    assert_eq!(
        (
            shop.classical_count,
            shop.total_count,
            shop.classical_percent
        ),
        (3, 10, 30.0)
    );
    assert_eq!(shop.weakest_cipher, "ECDHE-RSA-AES128-GCM-SHA256 (TLS 1.2)");
    assert_eq!(
        result.services[1].weakest_cipher,
        "TLS_CHACHA20_POLY1305_SHA256 (TLS 1.3)"
    );

    // The limit line and the data start are in every output form.
    for text in [
        result.table(),
        result.csv(),
        serde_json::to_string(&result).unwrap(),
    ] {
        assert!(
            text.contains("Traffic before the data start is unknown"),
            "{text}"
        );
        assert!(text.contains("2026-12-10T08:00:00Z"), "{text}");
    }
    assert!(result.csv().contains("shop,2026-12-10T08:00:00Z,2026-12-18T23:59:59Z,3,10,30,ECDHE-RSA-AES128-GCM-SHA256 (TLS 1.2)\n"));

    // A later start cuts the first date to the range, and leaves out the old connection's count.
    let later = report::exposure(&store, days_from_civil(2026, 12, 15) * DAY).unwrap();
    assert_eq!(later.services[0].classical_count, 2);
    assert_eq!(later.services[0].first_classical, "2026-12-15T00:00:00Z");
}

#[test]
fn a_service_name_cannot_inject_a_formula_into_the_csv() {
    let mut data = Data::new(ClientAddr::Truncated);
    data.raw(r#"{"time":"2026-12-19T11:00:00Z","service":"=cmd|' /C calc'!A0","tls_version":"TLSv1.3","tls_group":"X25519"}"#);
    data.raw(r#"{"time":"2026-12-19T11:00:00Z","service":"a,b\"c","tls_version":"TLSv1.3","tls_group":"X25519"}"#);
    let csv = report::exposure(&data.done(), 0).unwrap().csv();
    assert!(csv.contains("\n'=cmd|' /C calc'!A0,"), "{csv}");
    assert!(csv.contains("\n\"a,b\"\"c\","), "{csv}");
}
