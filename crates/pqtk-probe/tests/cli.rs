//! CLI tests that need no TLS server: the timeout (PRB-R10) and the exit codes.

use std::io::Read;
use std::net::TcpListener;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn probe(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqtk-probe"))
        .args(args)
        .output()
        .expect("the probe binary runs")
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("stdout is JSON")
}

/// A server that accepts the connection and never answers: a black hole.
fn black_hole() -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
            let mut sink = [0u8; 4096];
            // Read the ClientHello and send nothing, until the client closes.
            while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
        }
    });
    (target, handle)
}

#[test]
fn a_black_hole_target_gives_exit_2_within_the_timeout() {
    let (target, handle) = black_hole();
    let start = Instant::now();
    let output = probe(&["tls", &target, "--json", "--timeout", "2"]);
    let elapsed = start.elapsed();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        elapsed >= Duration::from_millis(1900),
        "returned early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "took {elapsed:?} with a 2 s timeout"
    );
    let result = json(&output);
    assert_eq!(result["ok"], false);
    assert!(result["negotiated_group"].is_null());
    assert!(result["error"].as_str().unwrap().contains("timeout"));
    handle.join().unwrap();
}

#[test]
fn check_on_a_black_hole_gives_exit_2_and_never_passes() {
    let (target, handle) = black_hole();
    let output = probe(&[
        "check",
        &target,
        "--profile",
        "compat",
        "--json",
        "--timeout",
        "1",
    ]);
    assert_eq!(output.status.code(), Some(2));
    let result = json(&output);
    assert_eq!(result["pass"], false);
    assert!(result["error"].as_str().unwrap().contains("timeout"));
    handle.join().unwrap();
}

#[test]
fn a_server_that_is_not_tls_gives_exit_2() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = std::thread::spawn(move || {
        use std::io::Write;
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }
    });
    let output = probe(&["tls", &target, "--json", "--timeout", "3"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(json(&output)["ok"], false);
    handle.join().unwrap();
}

#[test]
fn a_refused_connection_gives_exit_2() {
    // Bind and drop: the port is closed.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let output = probe(&[
        "tls",
        &format!("127.0.0.1:{port}"),
        "--json",
        "--timeout",
        "3",
    ]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn usage_errors_give_exit_64() {
    for args in [
        vec!["tls"],
        vec!["tls", "no-port"],
        vec!["tls", "host:0"],
        vec!["tls", "h:1", "--timeout", "0"],
        vec!["tls", "h:1", "--mode", "classical-key-share"],
        vec!["check", "h:1"],
        vec!["tls", "h:1", "--starttls", "smtp"],
        vec!["tls", "h:1", "--ca-file", "/tmp/x.pem"],
        vec!["tls", "h:1", "--sni", "not a name"],
        vec!["tls", "h:1", "--starttls", "imap"],
        vec![
            "check",
            "h:1",
            "--profile",
            "compat",
            "--starttls",
            "postgres",
        ],
        vec!["check", "h:1", "--profile", "no-such-profile"],
        vec!["profile", "nope"],
        vec!["ssh"],
        vec!["ssh", "no-port"],
        vec![
            "check",
            "h:1",
            "--profile",
            "compat",
            "--openssl",
            "/usr/bin/openssl",
        ],
        vec![
            "check",
            "h:1",
            "--profile",
            "compat",
            "--require-cert",
            "weak",
        ],
        vec!["profile", "nope", "--syntax", "openssl-ciphers"],
        vec![
            "profile",
            "compat",
            "--syntax",
            "openssl-ciphers",
            "--fallback-groups",
            "secp384r1",
        ],
        vec!["profile", "compat", "--fallback-groups", "X25519MLKEM768"],
        vec!["bogus"],
        vec![],
    ] {
        let output = probe(&args);
        assert_eq!(output.status.code(), Some(64), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn help_and_version_give_exit_0() {
    assert_eq!(probe(&["--help"]).status.code(), Some(0));
    assert_eq!(probe(&["--version"]).status.code(), Some(0));
}

#[test]
fn profile_prints_the_compat_group_list_with_the_tuple_separator() {
    let output = probe(&["profile", "compat"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "X25519MLKEM768:SecP256r1MLKEM768/secp384r1"
    );
}

/// A stand-in for `openssl` that prints one version line. It makes no handshake.
#[cfg(unix)]
fn fake_openssl(name: &str, version_line: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pqtk-probe-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("openssl");
    std::fs::write(&path, format!("#!/bin/sh\necho '{version_line}'\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// PRB-R15: `--cross-check` with no usable `openssl` gives exit code 2 and a
/// reason. It never skips in silence. The tool check comes before any handshake.
#[cfg(unix)]
#[test]
fn cross_check_needs_openssl_3_5() {
    let cases = [
        (
            "old",
            "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)",
            "too old",
        ),
        ("libre", "LibreSSL 3.3.6", "is not OpenSSL"),
    ];
    for (name, line, reason) in cases {
        let path = fake_openssl(name, line);
        let output = probe(&[
            "check",
            "127.0.0.1:1",
            "--profile",
            "compat",
            "--json",
            "--cross-check",
            "--openssl",
            path.to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(2), "{name}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--cross-check"), "{name}: {stderr}");
        assert!(stderr.contains(reason), "{name}: {stderr}");
        assert!(output.stdout.is_empty(), "{name}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    let missing = probe(&[
        "check",
        "127.0.0.1:1",
        "--profile",
        "compat",
        "--cross-check",
        "--openssl",
        "/no/such/openssl",
    ]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cannot start"));
}

/// A good version passes the tool check. The target has no listener, so the
/// check then stops with exit code 2 and a JSON result.
#[cfg(unix)]
#[test]
fn cross_check_takes_openssl_3_5_and_later() {
    for (name, line) in [
        ("ok35", "OpenSSL 3.5.9 7 Oct 2026"),
        ("ok41", "OpenSSL 4.1.0 1 Oct 2026"),
    ] {
        let path = fake_openssl(name, line);
        let output = probe(&[
            "check",
            "127.0.0.1:1",
            "--profile",
            "compat",
            "--json",
            "--timeout",
            "2",
            "--cross-check",
            "--openssl",
            path.to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(2), "{name}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!("\"tool\": \"{}\"", &line[..13])),
            "{name}: {stdout}"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
