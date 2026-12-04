//! `--cross-check`: test the groups that rustls cannot offer with a local
//! `openssl s_client` (PRB-R15).
//!
//! This is the one place where the probe starts another program. The rules:
//! an argument vector and no shell; one program only; a time limit; and a
//! missing or old `openssl` is an error, never a silent skip.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pqtk_profiles::Profiles;
use serde::Serialize;

use crate::target::Target;

/// The lowest OpenSSL version with the hybrid and PQ groups.
const MIN_VERSION: (u32, u32) = (3, 5);

/// The result of the cross-check.
#[derive(Clone, Debug, Serialize)]
pub struct CrossCheck {
    /// The tool and its version, for example `OpenSSL 3.5.9`.
    pub tool: String,
    /// One handshake per group that the probe cannot offer.
    pub handshakes: Vec<CrossHandshake>,
}

/// One `openssl s_client` handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CrossHandshake {
    /// The group under test.
    pub group: String,
    /// The groups that the client offered, in order. It sends a key share for the first.
    pub offered_groups: Vec<String>,
    /// True when the handshake completed.
    pub ok: bool,
    /// The negotiated group, by canonical name.
    pub negotiated_group: Option<String>,
    /// True when the server refused the handshake with a TLS alert.
    pub refused: bool,
    /// The reason, when the handshake gave no proof.
    pub error: Option<String>,
}

/// Reads `major.minor` from the output of `openssl version`.
/// Only the name `OpenSSL` counts: LibreSSL and BoringSSL have other options and output.
fn parse_version(text: &str) -> Option<(String, (u32, u32))> {
    let mut words = text.split_whitespace();
    if words.next()? != "OpenSSL" {
        return None;
    }
    let version = words.next()?;
    let mut numbers = version.split('.');
    let major = numbers.next()?.parse().ok()?;
    let minor = numbers.next()?.parse().ok()?;
    Some((format!("OpenSSL {version}"), (major, minor)))
}

/// Runs a program with an argument vector and a time limit. Returns stdout and stderr.
fn run(program: &Path, args: &[String], timeout: Duration) -> Result<String, String> {
    let name = program.display();
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {name}: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "timeout: {name} did not finish in {} s",
                    timeout.as_secs_f32()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(format!("cannot wait for {name}: {e}")),
        }
    }
    // `s_client -brief` prints a few lines, far below the pipe size.
    let mut output = String::new();
    for mut pipe in [
        child.stdout.take().map(|p| Box::new(p) as Box<dyn Read>),
        child.stderr.take().map(|p| Box::new(p) as Box<dyn Read>),
    ]
    .into_iter()
    .flatten()
    {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        output.push_str(&String::from_utf8_lossy(&bytes));
    }
    Ok(output)
}

/// Checks that the program is OpenSSL 3.5 or later. Returns its name and version.
pub fn openssl_version(program: &Path, timeout: Duration) -> Result<String, String> {
    let output = run(program, &["version".to_string()], timeout)?;
    let (tool, version) = parse_version(&output).ok_or_else(|| {
        format!(
            "{} is not OpenSSL: its version output is {:?}",
            program.display(),
            output.trim()
        )
    })?;
    if version < MIN_VERSION {
        return Err(format!(
            "{tool} is too old for --cross-check; it needs OpenSSL {}.{} or later",
            MIN_VERSION.0, MIN_VERSION.1
        ));
    }
    Ok(tool)
}

/// The arguments of one `s_client` handshake. Each value is one argument; no shell reads them.
fn s_client_args(target: &Target, sni: Option<&str>, groups: &[String]) -> Vec<String> {
    let mut args = vec![
        "s_client".to_string(),
        "-connect".to_string(),
        target.to_string(),
        "-brief".to_string(),
        "-groups".to_string(),
        groups.join(":"),
    ];
    if let Some(name) = sni {
        args.push("-servername".to_string());
        args.push(name.to_string());
    }
    args
}

/// What one `s_client -brief` output shows: the negotiated group, or a refusal.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The handshake completed with this group, in the spelling of OpenSSL.
    Group(String),
    /// The server sent a TLS alert.
    Refused,
    /// Neither.
    Unknown,
}

/// Reads the output. OpenSSL prints the group in two formats
/// (`specs/00-context.md` section 4.2.3).
fn parse_s_client(output: &str) -> Outcome {
    let value = |prefix: &str| {
        output
            .lines()
            .find_map(|line| line.trim().strip_prefix(prefix))
            .map(str::trim)
    };
    if value("Protocol version:").is_some() {
        if let Some(group) = value("Negotiated TLS1.3 group:") {
            return Outcome::Group(group.to_string());
        }
        if let Some(key) = value("Peer Temp Key:") {
            let parts: Vec<&str> = key.split(',').map(str::trim).collect();
            let group = match parts.as_slice() {
                // "ECDH, secp521r1, 521 bits"
                ["ECDH", curve, _] => (*curve).to_string(),
                // "DH, 2048 bits": a finite-field group, named by its size.
                ["DH", bits] => format!("ffdhe{}", bits.trim_end_matches(" bits")),
                // "X448, 448 bits"
                [name, _] => (*name).to_string(),
                _ => return Outcome::Unknown,
            };
            return Outcome::Group(group);
        }
        return Outcome::Unknown;
    }
    if output.contains("SSL alert number") {
        return Outcome::Refused;
    }
    Outcome::Unknown
}

/// Makes one handshake with `openssl s_client`.
///
/// `groups` is the client list; `groups[0]` is the group under test.
pub fn handshake(
    program: &Path,
    target: &Target,
    sni: Option<&str>,
    groups: &[String],
    timeout: Duration,
    profiles: &Profiles,
) -> CrossHandshake {
    let mut result = CrossHandshake {
        group: groups.first().cloned().unwrap_or_default(),
        offered_groups: groups.to_vec(),
        ok: false,
        negotiated_group: None,
        refused: false,
        error: None,
    };
    match run(program, &s_client_args(target, sni, groups), timeout) {
        Err(reason) => result.error = Some(reason),
        Ok(output) => match parse_s_client(&output) {
            Outcome::Group(spelling) => {
                result.ok = true;
                // An unknown spelling stays as it is; it then has no class.
                result.negotiated_group = Some(
                    profiles
                        .canonical(&spelling)
                        .unwrap_or(&spelling)
                        .to_string(),
                );
            }
            Outcome::Refused => result.refused = true,
            Outcome::Unknown => {
                let last = output.lines().last().unwrap_or("no output").trim();
                result.error = Some(format!("openssl gave no result: {last}"));
            }
        },
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(
            parse_version("OpenSSL 3.5.9 7 Oct 2026 (Library: OpenSSL 3.5.9 7 Oct 2026)"),
            Some(("OpenSSL 3.5.9".to_string(), (3, 5)))
        );
        assert_eq!(
            parse_version("OpenSSL 3.0.13 30 Jan 2024").unwrap().1,
            (3, 0)
        );
        assert_eq!(parse_version("OpenSSL 4.1.0 1 Oct 2026").unwrap().1, (4, 1));
        assert!((4, 1) >= MIN_VERSION && (3, 0) < MIN_VERSION && (3, 5) >= MIN_VERSION);
        assert_eq!(parse_version("LibreSSL 3.3.6"), None);
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("OpenSSL"), None);
        assert_eq!(parse_version("OpenSSL x.y"), None);
    }

    #[test]
    fn the_target_is_one_argument() {
        // The target type refuses white space. Other shell characters stay in one argument.
        let target = Target::parse("a;touch$(x)`y`|z:443").unwrap();
        let args = s_client_args(&target, Some("site.test"), &["secp521r1".to_string()]);
        assert_eq!(
            args,
            [
                "s_client",
                "-connect",
                "a;touch$(x)`y`|z:443",
                "-brief",
                "-groups",
                "secp521r1",
                "-servername",
                "site.test"
            ]
        );
        // A host cannot start with `-`, so it cannot be an option.
        assert!(Target::parse("-proxy:443").is_err());
    }

    #[test]
    fn s_client_output() {
        let done = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\n";
        let group = |tail: &str| parse_s_client(&format!("{done}{tail}\n"));
        assert_eq!(
            group("Negotiated TLS1.3 group: SecP384r1MLKEM1024"),
            Outcome::Group("SecP384r1MLKEM1024".into())
        );
        assert_eq!(
            group("Peer Temp Key: ECDH, secp521r1, 521 bits"),
            Outcome::Group("secp521r1".into())
        );
        assert_eq!(
            group("Peer Temp Key: X448, 448 bits"),
            Outcome::Group("X448".into())
        );
        assert_eq!(
            group("Peer Temp Key: DH, 2048 bits"),
            Outcome::Group("ffdhe2048".into())
        );
        assert_eq!(group("no group line"), Outcome::Unknown);
        assert_eq!(
            parse_s_client(
                "20C0:error:0A000410:SSL routines::tls alert handshake failure:x.c:918:SSL alert number 40\n"
            ),
            Outcome::Refused
        );
        assert_eq!(
            parse_s_client("connect: Connection refused\n"),
            Outcome::Unknown
        );
        assert_eq!(parse_s_client(""), Outcome::Unknown);
        // A group line with no protocol line is not a completed handshake.
        assert_eq!(
            parse_s_client("Peer Temp Key: X448, 448 bits\n"),
            Outcome::Unknown
        );
    }

    #[test]
    fn a_missing_program_is_an_error() {
        let error = openssl_version(Path::new("/no/such/openssl"), Duration::from_secs(2));
        assert!(error.unwrap_err().contains("cannot start"));
    }
}
