//! The SSH probe: read the server `KEXINIT` packet and predict the key exchange.
//!
//! The probe sends its identification line and reads. It sends no `KEXINIT`,
//! completes no key exchange, and does not authenticate (spec 11). The parse
//! is read-only and has no cryptography. Packet format: RFC 4253, sections
//! 4.2, 6, and 7.1.

use std::io::Read;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use pqtk_profiles::names::PROBE_BIN;
use pqtk_profiles::{GroupClass, Profiles};
use serde::Serialize;

use crate::RESULT_SCHEMA;
use crate::target::Target;
use crate::tls::{connect, io_error, resolve, timed_out};

/// The longest identification line that the probe reads (RFC 4253: 255 with CR LF).
const MAX_LINE: usize = 255;
/// The most lines that a server can send before its identification line.
const MAX_BANNER_LINES: usize = 64;
/// The largest packet that the probe reads (RFC 4253 section 6.1: 35000).
const MAX_PACKET: usize = 35_000;
const SSH_MSG_KEXINIT: u8 = 20;

/// The result of one SSH probe. The field names are the JSON contract.
#[derive(Clone, Debug, Serialize)]
pub struct SshResult {
    /// The result format version.
    pub schema: u32,
    /// The target, as `host:port`.
    pub target: String,
    /// Always `ssh`.
    pub protocol: &'static str,
    /// True when the probe read the server `KEXINIT` packet.
    pub ok: bool,
    /// The identification line of the server, for example `SSH-2.0-OpenSSH_10.3`.
    pub server_version: Option<String>,
    /// The key exchange list of the server, in its order.
    pub kex_algorithms: Vec<String>,
    /// The host key algorithm list of the server, in its order.
    pub host_key_algorithms: Vec<String>,
    /// The class of each host key algorithm, in the same order: `hybrid`,
    /// `classical`, or `unknown`. A host key is a signature key.
    pub host_key_classes: Vec<&'static str>,
    /// True when the server offers a host key algorithm of the class `hybrid`.
    /// It says what the server offers, not which key a client uses.
    pub host_key_pq_offered: bool,
    /// The client whose negotiation the probe predicts, from `profiles.toml`.
    pub client: String,
    /// The key exchange algorithm that this client negotiates with the
    /// server. A prediction from the two lists, not a completed key exchange.
    /// `None` when the lists have no common algorithm.
    pub predicted_kex: Option<String>,
    /// The class of the predicted algorithm: `hybrid` or `classical`.
    pub predicted_kex_class: Option<GroupClass>,
    /// The reason, when `ok` is false.
    pub error: Option<String>,
    /// The time the probe took.
    pub duration_ms: u64,
}

/// The two lists of a `KEXINIT` packet that the probe reports.
#[derive(Debug, PartialEq, Eq)]
pub struct KexInit {
    /// `kex_algorithms`.
    pub kex_algorithms: Vec<String>,
    /// `server_host_key_algorithms`.
    pub host_key_algorithms: Vec<String>,
}

/// Reads one name-list: a 32-bit length and comma-separated ASCII names.
fn name_list(data: &[u8], offset: &mut usize) -> Result<Vec<String>, String> {
    let short = || "the KEXINIT packet is too short".to_string();
    let length_end = offset.checked_add(4).ok_or_else(short)?;
    let length_bytes: [u8; 4] = data
        .get(*offset..length_end)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(short)?;
    let length = usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_| short())?;
    let end = length_end.checked_add(length).ok_or_else(short)?;
    let bytes = data.get(length_end..end).ok_or_else(short)?;
    *offset = end;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    // A name is printable US-ASCII with no comma (RFC 4251 section 6).
    if !bytes.iter().all(|b| b.is_ascii_graphic()) {
        return Err("a name-list in the KEXINIT packet is not printable ASCII".to_string());
    }
    Ok(String::from_utf8_lossy(bytes)
        .split(',')
        .map(str::to_string)
        .collect())
}

/// Parses the payload of a `KEXINIT` packet: the message number, a 16-byte
/// cookie, and ten name-lists. The probe reads the first two lists.
pub fn parse_kexinit(payload: &[u8]) -> Result<KexInit, String> {
    match payload.first() {
        Some(&SSH_MSG_KEXINIT) => {}
        Some(other) => {
            return Err(format!(
                "the first packet is message {other}, not KEXINIT (20)"
            ));
        }
        None => return Err("the first packet is empty".to_string()),
    }
    let mut offset = 1 + 16;
    let kex_algorithms = name_list(payload, &mut offset)?;
    let host_key_algorithms = name_list(payload, &mut offset)?;
    Ok(KexInit {
        kex_algorithms,
        host_key_algorithms,
    })
}

/// The payload of an unencrypted binary packet: a 32-bit packet length, a
/// padding length, the payload, and the padding.
pub fn packet_payload(packet: &[u8]) -> Result<&[u8], String> {
    let padding = usize::from(*packet.first().ok_or("the packet is empty")?);
    let payload_end = packet
        .len()
        .checked_sub(padding)
        .filter(|end| *end >= 1)
        .ok_or("the packet padding is longer than the packet")?;
    Ok(&packet[1..payload_end])
}

/// Checks an identification line. The probe reads SSH protocol 2 only.
fn check_identification(line: &str) -> Result<(), String> {
    if line.starts_with("SSH-2.0-") || line.starts_with("SSH-1.99-") {
        Ok(())
    } else {
        Err(format!("the server speaks {line:?}, not SSH protocol 2"))
    }
}

/// A TCP stream with one deadline for all reads.
struct Timed<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
    timeout: Duration,
}

impl Timed<'_> {
    fn read_exact(&mut self, buffer: &mut [u8], step: &str) -> Result<(), String> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| timed_out(step, self.timeout))?;
        self.stream
            .set_read_timeout(Some(remaining))
            .and_then(|()| self.stream.read_exact(buffer))
            .map_err(|e| io_error(step, &e, self.timeout))
    }

    /// Reads one line, without its CR LF. The limit stops a server that never ends the line.
    fn read_line(&mut self, step: &str) -> Result<String, String> {
        let mut line = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            self.read_exact(&mut byte, step)?;
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
            if line.len() > MAX_LINE {
                return Err(format!("{step}: a line is longer than {MAX_LINE} bytes"));
            }
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }
}

/// The identification line and the lists of the server.
struct Facts {
    server_version: String,
    kexinit: KexInit,
}

fn run(target: &Target, timeout: Duration) -> Result<Facts, String> {
    use std::io::Write;
    let addrs = resolve(target, timeout)?;
    let mut stream = connect(&addrs, timeout)?;
    let mut timed = Timed {
        stream: &mut stream,
        deadline: Instant::now() + timeout,
        timeout,
    };

    // A server can send other lines before its identification line (RFC 4253 section 4.2).
    let step = "the SSH version exchange";
    let mut server_version = None;
    for _ in 0..MAX_BANNER_LINES {
        let line = timed.read_line(step)?;
        if line.starts_with("SSH-") {
            server_version = Some(line);
            break;
        }
    }
    let server_version =
        server_version.ok_or_else(|| format!("{step}: no SSH identification line"))?;
    check_identification(&server_version)?;

    let ours = format!("SSH-2.0-{PROBE_BIN}_{}\r\n", env!("CARGO_PKG_VERSION"));
    timed
        .stream
        .set_write_timeout(Some(timeout))
        .and_then(|()| timed.stream.write_all(ours.as_bytes()))
        .map_err(|e| io_error(step, &e, timeout))?;

    let step = "the read of the SSH KEXINIT packet";
    let mut length = [0u8; 4];
    timed.read_exact(&mut length, step)?;
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if !(2..=MAX_PACKET).contains(&length) {
        return Err(format!("{step}: the packet length {length} is not valid"));
    }
    let mut packet = vec![0u8; length];
    timed.read_exact(&mut packet, step)?;
    let kexinit = parse_kexinit(packet_payload(&packet)?)?;
    Ok(Facts {
        server_version,
        kexinit,
    })
}

/// Reads the server lists and predicts the key exchange.
///
/// The function does not return an error. A failure gives `ok: false` and a
/// reason in `error`, with no prediction.
pub fn probe_ssh(target: &Target, timeout: Duration, profiles: &Profiles) -> SshResult {
    let start = Instant::now();
    let outcome = run(target, timeout);
    let rules = profiles.ssh();
    let mut result = SshResult {
        schema: RESULT_SCHEMA,
        target: target.to_string(),
        protocol: "ssh",
        ok: false,
        server_version: None,
        kex_algorithms: Vec::new(),
        host_key_algorithms: Vec::new(),
        host_key_classes: Vec::new(),
        host_key_pq_offered: false,
        client: rules.client.clone(),
        predicted_kex: None,
        predicted_kex_class: None,
        error: None,
        duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    };
    match outcome {
        Ok(facts) => {
            result.ok = true;
            result.server_version = Some(facts.server_version);
            if let Some(kex) = rules.predict(&facts.kexinit.kex_algorithms) {
                result.predicted_kex = Some(kex.to_string());
                result.predicted_kex_class = rules.kex_class(kex);
            }
            result.kex_algorithms = facts.kexinit.kex_algorithms;
            result.host_key_classes = facts
                .kexinit
                .host_key_algorithms
                .iter()
                .map(|a| rules.host_key_class(a))
                .collect();
            result.host_key_pq_offered = result.host_key_classes.contains(&"hybrid");
            result.host_key_algorithms = facts.kexinit.host_key_algorithms;
        }
        Err(reason) => result.error = Some(reason),
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a KEXINIT payload with the given lists first, and empty lists after.
    fn kexinit_payload(kex: &str, host_keys: &str) -> Vec<u8> {
        let mut payload = vec![SSH_MSG_KEXINIT];
        payload.extend([7u8; 16]);
        for list in [kex, host_keys, "", "", "", "", "", "", "", ""] {
            payload.extend(u32::try_from(list.len()).unwrap().to_be_bytes());
            payload.extend(list.as_bytes());
        }
        payload.extend([0u8; 5]); // first_kex_packet_follows and the reserved field
        payload
    }

    #[test]
    fn a_kexinit_payload_gives_the_two_lists() {
        let payload = kexinit_payload(
            "mlkem768x25519-sha256,curve25519-sha256",
            "ssh-ed25519,rsa-sha2-512",
        );
        let parsed = parse_kexinit(&payload).unwrap();
        assert_eq!(
            parsed.kex_algorithms,
            ["mlkem768x25519-sha256", "curve25519-sha256"]
        );
        assert_eq!(parsed.host_key_algorithms, ["ssh-ed25519", "rsa-sha2-512"]);
    }

    #[test]
    fn an_empty_list_is_an_empty_list() {
        let parsed = parse_kexinit(&kexinit_payload("", "ssh-ed25519")).unwrap();
        assert!(parsed.kex_algorithms.is_empty());
    }

    #[test]
    fn another_message_is_not_kexinit() {
        let mut payload = kexinit_payload("a", "b");
        payload[0] = 1; // SSH_MSG_DISCONNECT
        assert!(parse_kexinit(&payload).unwrap_err().contains("not KEXINIT"));
        assert!(parse_kexinit(&[]).is_err());
    }

    #[test]
    fn a_list_length_past_the_end_is_an_error() {
        let mut payload = kexinit_payload("curve25519-sha256", "ssh-ed25519");
        payload[17..21].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_kexinit(&payload).is_err());
        payload[17..21].copy_from_slice(&1000u32.to_be_bytes());
        assert!(parse_kexinit(&payload).is_err());
    }

    #[test]
    fn a_name_that_is_not_printable_ascii_is_an_error() {
        assert!(parse_kexinit(&kexinit_payload("curve\n25519", "x")).is_err());
        assert!(parse_kexinit(&kexinit_payload("curve 25519", "x")).is_err());
        assert!(parse_kexinit(&kexinit_payload("curv\u{e9}", "x")).is_err());
    }

    #[test]
    fn the_padding_is_not_part_of_the_payload() {
        let mut packet = vec![4u8];
        packet.extend(b"PAYLOAD");
        packet.extend([0u8; 4]);
        assert_eq!(packet_payload(&packet).unwrap(), b"PAYLOAD");
        assert!(packet_payload(&[200, 1, 2]).is_err());
        assert!(packet_payload(&[]).is_err());
        assert_eq!(packet_payload(&[0]).unwrap(), b"");
    }

    #[test]
    fn identification_lines() {
        assert!(check_identification("SSH-2.0-OpenSSH_10.3").is_ok());
        assert!(check_identification("SSH-1.99-OpenSSH_3.9").is_ok());
        assert!(check_identification("SSH-1.5-old").is_err());
    }

    /// Every cut and many changes of a valid packet: the parser returns a
    /// result or an error. It never panics and never reads past the input.
    #[test]
    fn the_parser_never_panics_on_bad_input() {
        let mut packet = vec![6u8];
        packet.extend(kexinit_payload(
            "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
            "ecdsa-sha2-nistp256,ssh-ed25519",
        ));
        packet.extend([0u8; 6]);
        for cut in 0..=packet.len() {
            if let Ok(payload) = packet_payload(&packet[..cut]) {
                let _ = parse_kexinit(payload);
            }
        }
        // A small fixed pseudo-random sequence (xorshift), so the test is repeatable.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let mut changed = packet.clone();
            for _ in 0..(next() % 4 + 1) {
                let index = usize::try_from(next()).unwrap_or(0) % changed.len();
                changed[index] = next().to_le_bytes()[0];
            }
            let keep = usize::try_from(next()).unwrap_or(0) % (changed.len() + 1);
            changed.truncate(keep);
            if let Ok(payload) = packet_payload(&changed) {
                let _ = parse_kexinit(payload);
            }
        }
    }
}
