//! The Prometheus endpoint (MON-R3, MON-R4).
//!
//! Every label has a bounded set of values. A client is never a label of a
//! counter; the top-N gauge shows at most N client networks.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pqtk_profiles::names::METRIC_PREFIX;

use crate::event::{Event, NOT_AVAILABLE, UNKNOWN};
use crate::privacy::ClientAddr;

/// The most client networks that the process keeps in memory for the top-N gauge.
pub const MAX_TRACKED_CLIENTS: usize = 100_000;

/// The counts since the process started.
pub struct Live {
    handshakes: HashMap<(&'static str, String, String), u64>,
    unknown: HashMap<&'static str, u64>,
    certs: HashMap<&'static str, u64>,
    clients: HashMap<String, u64>,
    clients_not_tracked: u64,
    pub parsed: u64,
    pub malformed: u64,
    top: usize,
    mode: ClientAddr,
}

fn version_label(version: &str) -> &'static str {
    match version {
        "1.3" => "1.3",
        "1.2" => "1.2",
        "1.1" => "1.1",
        "1.0" => "1.0",
        _ => "other",
    }
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl Live {
    pub fn new(top: usize, mode: ClientAddr) -> Self {
        Live {
            handshakes: HashMap::new(),
            unknown: HashMap::new(),
            certs: HashMap::new(),
            clients: HashMap::new(),
            clients_not_tracked: 0,
            parsed: 0,
            malformed: 0,
            top,
            mode,
        }
    }

    pub fn observe(&mut self, event: &Event) {
        self.parsed += 1;
        // `group` is a canonical name from profiles.toml or "unknown": a bounded set.
        *self
            .handshakes
            .entry((
                event.class,
                event.group.clone(),
                version_label(&event.tls_version).to_string(),
            ))
            .or_default() += 1;
        if event.class == UNKNOWN {
            *self.unknown.entry(event.reason).or_default() += 1;
        }
        if event.cert_class != NOT_AVAILABLE {
            *self.certs.entry(event.cert_class).or_default() += 1;
        }
        if event.class == "classical" {
            let client = self.mode.apply(&event.client_addr);
            if self.clients.len() < MAX_TRACKED_CLIENTS || self.clients.contains_key(&client) {
                *self.clients.entry(client).or_default() += 1;
            } else {
                self.clients_not_tracked += 1;
            }
        }
    }

    /// The text of the `/metrics` page.
    pub fn render(&self) -> String {
        let p = METRIC_PREFIX;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP {p}_tls_handshakes_total TLS connections by key exchange class, group, and TLS version, since the monitor started."
        );
        let _ = writeln!(out, "# TYPE {p}_tls_handshakes_total counter");
        let mut rows: Vec<_> = self.handshakes.iter().collect();
        rows.sort();
        for ((class, group, version), count) in rows {
            let _ = writeln!(
                out,
                "{p}_tls_handshakes_total{{class=\"{class}\",group=\"{}\",tls_version=\"{version}\"}} {count}",
                escape(group)
            );
        }
        let _ = writeln!(
            out,
            "# HELP {p}_tls_unknown_total TLS connections with no proof of the group, by reason."
        );
        let _ = writeln!(out, "# TYPE {p}_tls_unknown_total counter");
        let mut rows: Vec<_> = self.unknown.iter().collect();
        rows.sort();
        for (reason, count) in rows {
            let _ = writeln!(out, "{p}_tls_unknown_total{{reason=\"{reason}\"}} {count}");
        }
        let _ = writeln!(
            out,
            "# HELP {p}_tls_cert_signatures_total TLS connections by class of the server certificate signature. No series: the input has no such field."
        );
        let _ = writeln!(out, "# TYPE {p}_tls_cert_signatures_total counter");
        let mut rows: Vec<_> = self.certs.iter().collect();
        rows.sort();
        for (class, count) in rows {
            let _ = writeln!(
                out,
                "{p}_tls_cert_signatures_total{{class=\"{class}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP {p}_tls_classical_clients Classical connections of the top client networks, since the monitor started. At most {} series.",
            self.top
        );
        let _ = writeln!(out, "# TYPE {p}_tls_classical_clients gauge");
        let mut clients: Vec<_> = self.clients.iter().collect();
        clients.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        for (client, count) in clients.into_iter().take(self.top) {
            let _ = writeln!(
                out,
                "{p}_tls_classical_clients{{client=\"{}\"}} {count}",
                escape(client)
            );
        }
        let _ = writeln!(
            out,
            "# HELP {p}_monitor_lines_total Log lines that the monitor read."
        );
        let _ = writeln!(out, "# TYPE {p}_monitor_lines_total counter");
        let _ = writeln!(
            out,
            "{p}_monitor_lines_total{{result=\"parsed\"}} {}",
            self.parsed
        );
        let _ = writeln!(
            out,
            "{p}_monitor_lines_total{{result=\"malformed\"}} {}",
            self.malformed
        );
        let _ = writeln!(
            out,
            "# HELP {p}_monitor_clients_not_tracked_total Classical connections of clients beyond the memory limit of the top-N gauge."
        );
        let _ = writeln!(out, "# TYPE {p}_monitor_clients_not_tracked_total counter");
        let _ = writeln!(
            out,
            "{p}_monitor_clients_not_tracked_total {}",
            self.clients_not_tracked
        );
        out
    }
}

fn answer(mut stream: TcpStream, live: &Mutex<Live>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut request = String::new();
    let mut reader = BufReader::new(&stream);
    // Read the request line only, and at most 4 KiB of it.
    let mut limited = std::io::Read::take(&mut reader, 4096);
    if limited.read_line(&mut request).is_err() {
        return;
    }
    let mut parts = request.split_whitespace();
    let (status, body) = match (parts.next(), parts.next()) {
        (Some("GET"), Some("/metrics")) => match live.lock() {
            Ok(live) => ("200 OK", live.render()),
            Err(_) => (
                "500 Internal Server Error",
                "the monitor state is not available\n".to_string(),
            ),
        },
        (Some("GET"), _) => ("404 Not Found", "use /metrics\n".to_string()),
        _ => ("405 Method Not Allowed", "use GET\n".to_string()),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

/// Binds the address and serves `/metrics` on a new thread.
pub fn serve(address: &str, live: Arc<Mutex<Live>>) -> Result<std::net::SocketAddr, String> {
    let listener =
        TcpListener::bind(address).map_err(|e| format!("cannot listen on {address}: {e}"))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            answer(stream, &live);
        }
    });
    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtk_profiles::Profiles;

    fn event(profiles: &Profiles, group: &str, client: &str) -> Event {
        crate::event::parse_line(
            profiles,
            &format!(
                r#"{{"tls_version":"TLSv1.3","tls_group":"{group}","client_addr":"{client}","tls_cipher":"TLS_AES_256_GCM_SHA384","service":"s"}}"#
            ),
        )
        .unwrap()
    }

    #[test]
    fn one_million_clients_give_at_most_n_series() {
        let profiles = Profiles::embedded().unwrap();
        let mut live = Live::new(10, ClientAddr::Full);
        let template = event(&profiles, "secp384r1", "10.0.0.1");
        for i in 0..1_000_000u32 {
            let mut e = template.clone();
            e.client_addr = format!("10.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255);
            live.observe(&e);
        }
        let page = live.render();
        let series = page
            .lines()
            .filter(|l| l.starts_with("pqtk_tls_classical_clients{"))
            .count();
        assert_eq!(series, 10);
        assert!(live.clients.len() <= MAX_TRACKED_CLIENTS);
        assert!(page.contains(&format!(
            "pqtk_monitor_clients_not_tracked_total {}",
            1_000_000 - MAX_TRACKED_CLIENTS
        )));
        // The whole page stays small: no line per client.
        assert!(page.lines().count() < 40, "{}", page.lines().count());
        assert!(page.contains(
            "pqtk_tls_handshakes_total{class=\"classical\",group=\"secp384r1\",tls_version=\"1.3\"} 1000000"
        ));
    }

    #[test]
    fn labels_come_from_a_bounded_set() {
        let profiles = Profiles::embedded().unwrap();
        let mut live = Live::new(3, ClientAddr::Truncated);
        for i in 0..5000 {
            // Group names and versions that no data file knows.
            let mut e = event(&profiles, &format!("made-up-group-{i}"), "10.0.0.1");
            e.tls_version = format!("9.{i}");
            live.observe(&e);
        }
        live.observe(&event(&profiles, "X25519MLKEM768", "10.0.0.1"));
        let page = live.render();
        let handshake_series: Vec<_> = page
            .lines()
            .filter(|l| l.starts_with("pqtk_tls_handshakes_total{"))
            .collect();
        assert_eq!(
            handshake_series,
            [
                "pqtk_tls_handshakes_total{class=\"hybrid\",group=\"X25519MLKEM768\",tls_version=\"1.3\"} 1",
                "pqtk_tls_handshakes_total{class=\"unknown\",group=\"unknown\",tls_version=\"other\"} 5000",
            ]
        );
        assert!(page.contains("pqtk_tls_unknown_total{reason=\"unknown_group\"} 5000"));
        assert!(!page.contains("pqtk_tls_cert_signatures_total{"));
    }

    #[test]
    fn the_top_gauge_shows_networks_in_the_default_mode() {
        let profiles = Profiles::embedded().unwrap();
        let mut live = Live::new(2, ClientAddr::Truncated);
        for client in ["203.0.113.5", "203.0.113.99", "198.51.100.7"] {
            live.observe(&event(&profiles, "secp384r1", client));
        }
        let page = live.render();
        assert!(page.contains("pqtk_tls_classical_clients{client=\"203.0.113.0/24\"} 2"));
        assert!(page.contains("pqtk_tls_classical_clients{client=\"198.51.100.0/24\"} 1"));
        assert!(!page.contains("203.0.113.5"));
    }

    #[test]
    fn the_endpoint_answers_metrics_only() {
        let live = Arc::new(Mutex::new(Live::new(5, ClientAddr::Truncated)));
        let address = serve("127.0.0.1:0", Arc::clone(&live)).unwrap();
        assert!(address.ip().is_loopback());
        let get = |request: &str| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut text = String::new();
            std::io::Read::read_to_string(&mut stream, &mut text).unwrap();
            text
        };
        let ok = get("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("# TYPE pqtk_tls_handshakes_total counter"));
        assert!(get("GET / HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
        assert!(get("POST /metrics HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 405"));
        assert!(get("\r\n").starts_with("HTTP/1.1 405"));
    }
}
