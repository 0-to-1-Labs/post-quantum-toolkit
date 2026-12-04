//! The throughput gate (MON-R9, plan M5.8).
//!
//! Run it in release mode; a debug build is slow and proves nothing:
//!   cargo test --release -p pqtk-monitor --test throughput -- --ignored --nocapture
//! The requirement is 50,000 lines per second on one core. The gate fails
//! under 40,000, so that a slow CI runner does not fail a good build.

use std::fs;
use std::io::Write;
use std::process::Command;
use std::time::Instant;

const LINES: usize = 500_000;
const GATE: f64 = 40_000.0;

#[test]
#[ignore = "a benchmark: run it in release mode"]
fn the_monitor_reads_more_than_forty_thousand_lines_per_second() {
    let dir = std::env::temp_dir().join(format!("pqtk-monitor-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let log = dir.join("access.log");
    {
        let mut file = std::io::BufWriter::new(fs::File::create(&log).unwrap());
        // A realistic mix: four proxies' spellings, many clients, some classical.
        let groups = [
            "X25519MLKEM768",
            "X25519MLKEM768",
            "X25519MLKEM768",
            "SECP384R1",
            "P-384",
        ];
        for i in 0..LINES {
            writeln!(
                file,
                "{{\"time\":\"2026-12-04T10:{:02}:{:02}+00:00\",\"service\":\"web-{}\",\"client_addr\":\"10.{}.{}.{}\",\"tls_version\":\"TLSv1.3\",\"tls_group\":\"{}\",\"tls_cipher\":\"TLS_AES_256_GCM_SHA384\",\"tls_cert_sig\":\"ecdsa-with-SHA384\",\"method\":\"GET\",\"path\":\"/api/v1/items/{}\",\"status\":200}}",
                i / 60 % 60,
                i % 60,
                i % 4,
                i >> 16 & 255,
                i >> 8 & 255,
                i & 255,
                groups[i % groups.len()],
                i
            )
            .unwrap();
        }
    }
    let db = dir.join("monitor.db");
    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_pqtk-monitor"))
        .args([
            "ingest",
            "--input",
            log.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let seconds = start.elapsed().as_secs_f64();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains(&format!("{LINES} lines counted, 0 malformed")),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    #[allow(clippy::cast_precision_loss)]
    let rate = LINES as f64 / seconds;
    println!(
        "throughput: {rate:.0} lines per second ({LINES} lines in {seconds:.2} s, one process, one thread)"
    );
    let _ = fs::remove_dir_all(&dir);
    assert!(
        rate >= GATE,
        "{rate:.0} lines per second is under the gate of {GATE}"
    );
}
