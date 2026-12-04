//! The `pqtk-monitor` program: batch mode, rotation, and exit codes (plan M5.4, M5.9).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_pqtk-monitor");

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqtk-monitor-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn monitor(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn line(index: usize, group: &str) -> String {
    format!(
        "{{\"time\":\"2026-12-04T10:00:00Z\",\"service\":\"web\",\"client_addr\":\"10.{}.{}.{}\",\"tls_version\":\"TLSv1.3\",\"tls_group\":\"{group}\",\"tls_cipher\":\"TLS_AES_256_GCM_SHA384\"}}\n",
        index >> 16 & 255,
        index >> 8 & 255,
        index & 255
    )
}

const NOW: &str = "1796472000"; // 2026-12-05T12:00:00Z

fn total(db: &Path) -> (i64, i64) {
    let out = monitor(&[
        "report",
        "--db",
        db.to_str().unwrap(),
        "--since",
        "2026-12-01",
        "--now",
        NOW,
        "--format",
        "json",
    ]);
    if !out.status.success() {
        return (-1, -1);
    }
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    (
        json["total"].as_i64().unwrap(),
        json["classes"][2]["count"].as_i64().unwrap(),
    )
}

struct Killed(Child);
impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_past(db: &Path, count: i64) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while total(db).0 <= count {
        assert!(
            Instant::now() < deadline,
            "the store did not pass {count} lines in 60 s"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for(db: &Path, expected: i64) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (count, _) = total(db);
        if count == expected {
            return;
        }
        assert!(
            count <= expected,
            "the store counts {count}; only {expected} lines exist: double count"
        );
        assert!(
            Instant::now() < deadline,
            "the store has {count} of {expected} lines after 60 s"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn one_hundred_thousand_lines_across_three_rotations_are_counted_exactly() {
    let dir = temp("rotation");
    let log = dir.join("access.log");
    let db = dir.join("monitor.db");
    File::create(&log).unwrap();
    let child = Command::new(BIN)
        .args([
            "run",
            "--input",
            log.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
            "--listen",
            "off",
        ])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut child = Killed(child);

    let mut written = 0usize;
    // Each tenth line is classical.
    let classical = 10_000i64;
    let write = |path: &Path, count: usize, written: &mut usize| {
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap();
        let mut text = String::new();
        for _ in 0..count {
            let group = if (*written).is_multiple_of(10) {
                "secp384r1"
            } else {
                "X25519MLKEM768"
            };
            text.push_str(&line(*written, group));
            *written += 1;
        }
        // Several writes, so that the reader sees parts of lines.
        for chunk in text.as_bytes().chunks(7919) {
            file.write_all(chunk).unwrap();
        }
    };

    // Wait for the monitor to open the file. Without that, the first rename
    // can come before the monitor starts, and it never sees the first file.
    write(&log, 1_000, &mut written);
    wait_for(&db, 1_000);
    // Part 1, then rotation by rename. The writer goes on in the new file at once.
    write(&log, 24_000, &mut written);
    fs::rename(&log, dir.join("access.log.1")).unwrap();
    write(&log, 25_000, &mut written);
    // Rotation by rename again, as soon as the reader is in the second file.
    // That file can still have unread lines: the reader ends it first.
    wait_past(&db, 25_000);
    fs::rename(&log, dir.join("access.log.2")).unwrap();
    write(&log, 25_000, &mut written);
    // Rotation by copy and truncate. This method needs the reader at the end
    // of the file first; the lines after the copy would be lost by the method itself.
    wait_for(&db, 75_000);
    fs::copy(&log, dir.join("access.log.3")).unwrap();
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&log)
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    write(&log, 25_000, &mut written);

    wait_for(&db, 100_000);
    // The count stays exact: nothing is read twice.
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(total(&db), (100_000, classical));
    assert_eq!(classical, 10_000);

    // A restart continues at the saved position: no loss and no double count.
    drop(child);
    write(&log, 500, &mut written);
    child = Killed(
        Command::new(BIN)
            .args([
                "run",
                "--input",
                log.to_str().unwrap(),
                "--db",
                db.to_str().unwrap(),
                "--listen",
                "off",
            ])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(&db, 100_500);
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(total(&db).0, 100_500);
    drop(child);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn batch_mode_reads_a_file_and_prints_a_report() {
    let dir = temp("batch");
    let log = dir.join("access.log");
    let mut text = String::new();
    for i in 0..70 {
        text.push_str(&line(i, "X25519MLKEM768"));
    }
    for i in 0..30 {
        text.push_str(&line(i, "P-384"));
    }
    text.push_str("this line is not JSON\n");
    text.push_str("{\"tls_group\":\"X25519MLKEM768\"}\n");
    // The last line has no newline.
    text.push_str(line(999, "MLKEM1024").trim_end());
    fs::write(&log, text).unwrap();

    let out = monitor(&[
        "report",
        "--input",
        log.to_str().unwrap(),
        "--since",
        "2026-12-01",
        "--now",
        NOW,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let table = String::from_utf8(out.stdout).unwrap();
    assert!(table.contains("total: 101"), "{table}");
    assert!(table.contains("hybrid             70   69.307%"), "{table}");
    assert!(table.contains("classical          30   29.703%"), "{table}");
    assert!(
        table.contains("malformed lines since the store began: 2"),
        "{table}"
    );
    assert!(table.contains("verdict: not ready"), "{table}");

    // The same from standard input, as JSON.
    let mut child = Command::new(BIN)
        .args([
            "report",
            "--input",
            "-",
            "--since",
            "2026-12-01",
            "--now",
            NOW,
            "--format",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&fs::read(&log).unwrap())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["total"], 101);
    assert_eq!(json["lines_malformed"], 2);
    assert_eq!(json["top_classical_clients"][0]["client"], "10.0.0.0/24");

    // `ingest` twice does not count a file twice: the position is in the store.
    let db = dir.join("monitor.db");
    for _ in 0..2 {
        let out = monitor(&[
            "ingest",
            "--input",
            log.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
        ]);
        assert!(out.status.success());
    }
    assert_eq!(total(&db).0, 101);

    let out = monitor(&[
        "exposure",
        "--db",
        db.to_str().unwrap(),
        "--since",
        "2026-12-01",
        "--now",
        NOW,
        "--format",
        "csv",
    ]);
    let csv = String::from_utf8(out.stdout).unwrap();
    assert!(csv.contains("# limit,"), "{csv}");
    assert!(csv.contains("\nweb,2026-12-04T10:00:00Z,2026-12-04T10:00:00Z,30,101,29.703,TLS_AES_256_GCM_SHA384 (TLS 1.3)\n"), "{csv}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exit_codes() {
    let dir = temp("codes");
    let log = dir.join("a.log");
    fs::write(&log, line(1, "secp384r1")).unwrap();
    let input = log.to_str().unwrap();
    let code = |args: &[&str]| monitor(args).status.code();
    assert_eq!(code(&["report", "--input", input, "--now", NOW]), Some(0));
    assert_eq!(
        code(&["report", "--input", input, "--now", NOW, "--fail-not-ready"]),
        Some(1)
    );
    assert_eq!(
        code(&["report", "--db", dir.join("none.db").to_str().unwrap()]),
        Some(2)
    );
    assert_eq!(
        code(&["report", "--input", dir.join("none.log").to_str().unwrap()]),
        Some(2)
    );
    for usage in [
        vec!["report"],
        vec!["report", "--input", input, "--since", "soon"],
        vec!["report", "--input", input, "--threshold", "0"],
        vec!["report", "--input", input, "--client-addr", "hashed"],
        vec!["report", "--input", input, "--db", "x.db"],
        vec!["frobnicate"],
        vec![],
    ] {
        assert_eq!(code(&usage), Some(64), "{usage:?}");
    }
    assert_eq!(code(&["--version"]), Some(0));
    // The keyed hash: no address in the output.
    let key = dir.join("key");
    fs::write(&key, b"0123456789abcdef0123456789abcdef").unwrap();
    let out = monitor(&[
        "report",
        "--input",
        input,
        "--now",
        NOW,
        "--since",
        "2026-12-01",
        "--client-addr",
        "hashed",
        "--hash-key-file",
        key.to_str().unwrap(),
    ]);
    let table = String::from_utf8(out.stdout).unwrap();
    assert!(table.contains("  h:"), "{table}");
    assert!(!table.contains("10.0.0"), "{table}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_metrics_endpoint_binds_localhost_by_default() {
    let dir = temp("listen");
    let log = dir.join("a.log");
    fs::write(&log, line(1, "X25519MLKEM768")).unwrap();
    let mut child = Command::new(BIN)
        .args([
            "run",
            "--input",
            log.to_str().unwrap(),
            "--db",
            dir.join("m.db").to_str().unwrap(),
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut first = String::new();
    std::io::BufRead::read_line(&mut stderr, &mut first).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    // A port that is in use gives an error line; both forms name the address.
    assert!(first.contains("127.0.0.1:9145"), "{first}");
    let _ = fs::remove_dir_all(&dir);
}
