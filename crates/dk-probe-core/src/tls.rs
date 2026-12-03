//! One TLS handshake with rustls, and the facts it proves.

use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use dk_profiles::{GroupClass, Profiles};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, NamedGroup, ProtocolVersion,
    SignatureScheme,
};
use serde::Serialize;

use crate::RESULT_SCHEMA;
use crate::target::Target;

/// The default timeout for each network step (PRB-R10).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// What the client offers. M2.2 adds `pq-only` and `classical-only`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Hybrid groups first, then PQ groups, then classical groups.
    Default,
}

impl Mode {
    /// The mode name, as in the CLI and the JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Default => "default",
        }
    }
}

/// Options for one probe.
#[derive(Clone, Debug)]
pub struct TlsOptions {
    /// The client offer.
    pub mode: Mode,
    /// The limit for each network step, and for the handshake as a whole.
    pub timeout: Duration,
}

impl Default for TlsOptions {
    fn default() -> Self {
        TlsOptions {
            mode: Mode::Default,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// The result of one TLS probe. The field names are the JSON contract.
#[derive(Clone, Debug, Serialize)]
pub struct TlsResult {
    /// The result format version.
    pub schema: u32,
    /// The target, as `host:port`.
    pub target: String,
    /// Always `tls`.
    pub protocol: &'static str,
    /// The probe mode.
    pub mode: &'static str,
    /// True when the handshake completed.
    pub ok: bool,
    /// `1.3` or `1.2`.
    pub tls_version: Option<String>,
    /// The group that the completed handshake selected, by canonical name.
    pub negotiated_group: Option<String>,
    /// The class of the group, from `profiles.toml`. `None` for an unknown group.
    pub group_class: Option<GroupClass>,
    /// The cipher suite, by IANA name.
    pub cipher_suite: Option<String>,
    /// The reason, when `ok` is false.
    pub error: Option<String>,
    /// The time the probe took.
    pub duration_ms: u64,
}

/// The groups that the probe can offer: canonical name and rustls group.
///
/// rustls 0.23 with aws-lc-rs has no `SecP384r1MLKEM1024`, no `secp521r1`,
/// and no finite-field group.
const OFFERABLE: &[(&str, &dyn SupportedKxGroup)] = &[
    ("X25519MLKEM768", kx_group::X25519MLKEM768),
    ("SecP256r1MLKEM768", kx_group::SECP256R1MLKEM768),
    ("MLKEM768", kx_group::MLKEM768),
    ("MLKEM1024", kx_group::MLKEM1024),
    ("X25519", kx_group::X25519),
    ("secp256r1", kx_group::SECP256R1),
    ("secp384r1", kx_group::SECP384R1),
];

/// The canonical names of the groups that the probe can offer.
pub fn offerable_groups() -> Vec<&'static str> {
    OFFERABLE.iter().map(|(name, _)| *name).collect()
}

/// The canonical name of a negotiated group.
fn group_name(group: NamedGroup) -> String {
    for (name, supported) in OFFERABLE {
        if supported.name() == group {
            return (*name).to_string();
        }
    }
    // A group that the probe did not offer cannot be negotiated. Report it by codepoint.
    format!("0x{:04x}", u16::from(group))
}

/// The groups to offer for a mode, in order. The class comes from `profiles.toml`.
fn offer_for(
    mode: Mode,
    profiles: &Profiles,
) -> Result<Vec<&'static dyn SupportedKxGroup>, String> {
    let mut classed = Vec::new();
    for (name, group) in OFFERABLE {
        let class = profiles
            .class_of(name)
            .ok_or_else(|| format!("profiles.toml has no class for the group {name}"))?;
        classed.push((class, *group));
    }
    let order = match mode {
        Mode::Default => [GroupClass::Hybrid, GroupClass::Pq, GroupClass::Classical],
    };
    let mut offer = Vec::new();
    for wanted in order {
        offer.extend(
            classed
                .iter()
                .filter(|(c, _)| *c == wanted)
                .map(|(_, g)| *g),
        );
    }
    Ok(offer)
}

/// Accepts every certificate chain, and still checks the handshake signature.
///
/// The probe's purpose is the key exchange, so it does not validate the chain
/// by default (spec 11). The signature check stays: it proves that the server
/// holds the key of the certificate it sent. rustls and aws-lc-rs do the check.
#[derive(Debug)]
struct NoChainValidation {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoChainValidation {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn client_config(mode: Mode, profiles: &Profiles) -> Result<ClientConfig, String> {
    // Set the offered groups through a copy of the default provider (spec 11).
    let mut provider = default_provider();
    provider.kx_groups = offer_for(mode, profiles)?;
    let algorithms = provider.signature_verification_algorithms;
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS client setup failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoChainValidation { algorithms }))
        .with_no_client_auth();
    Ok(config)
}

fn timed_out(step: &str, timeout: Duration) -> String {
    format!(
        "timeout: {step} did not finish in {} s",
        timeout.as_secs_f32()
    )
}

/// Resolves the host with a time limit. The system resolver has none of its own.
fn resolve(target: &Target, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
    let host = target.host().to_string();
    let port = target.port();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let result = (host.as_str(), port)
            .to_socket_addrs()
            .map(|addrs| addrs.collect::<Vec<_>>());
        let _ = sender.send(result);
    });
    match receiver.recv_timeout(timeout) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => Err(format!("name lookup for {} gave no address", target.host())),
        Ok(Err(e)) => Err(format!("name lookup for {} failed: {e}", target.host())),
        Err(_) => Err(timed_out("the name lookup", timeout)),
    }
}

fn connect(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, String> {
    let mut last = String::from("no address");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                last = timed_out(&format!("the TCP connection to {addr}"), timeout);
            }
            Err(e) => last = format!("TCP connection to {addr} failed: {e}"),
        }
    }
    Err(last)
}

fn io_error(step: &str, error: &io::Error, timeout: Duration) -> String {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => timed_out(step, timeout),
        io::ErrorKind::UnexpectedEof => format!("{step}: the server closed the connection"),
        _ => format!("{step} failed: {error}"),
    }
}

/// Runs the handshake to its end. The deadline covers the whole handshake.
fn handshake(
    conn: &mut ClientConnection,
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(), String> {
    let step = "the TLS handshake";
    let deadline = Instant::now() + timeout;
    while conn.is_handshaking() || conn.wants_write() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| timed_out(step, timeout))?;
        stream
            .set_read_timeout(Some(remaining))
            .and_then(|()| stream.set_write_timeout(Some(remaining)))
            .map_err(|e| io_error(step, &e, timeout))?;
        if conn.wants_write() {
            conn.write_tls(stream)
                .map_err(|e| io_error(step, &e, timeout))?;
            continue;
        }
        let read = conn
            .read_tls(stream)
            .map_err(|e| io_error(step, &e, timeout))?;
        if read == 0 {
            return Err(format!("{step}: the server closed the connection"));
        }
        if let Err(e) = conn.process_new_packets() {
            // Send the alert, if rustls queued one. Ignore a write failure.
            let _ = conn.write_tls(stream);
            return Err(format!("{step} failed: {e}"));
        }
    }
    stream.flush().map_err(|e| io_error(step, &e, timeout))
}

fn version_name(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_3 => "1.3".to_string(),
        ProtocolVersion::TLSv1_2 => "1.2".to_string(),
        other => format!("{other:?}"),
    }
}

/// The facts of a completed handshake.
struct Facts {
    tls_version: String,
    negotiated_group: String,
    cipher_suite: String,
}

fn run(target: &Target, options: &TlsOptions, profiles: &Profiles) -> Result<Facts, String> {
    let config = client_config(options.mode, profiles)?;
    let server_name = ServerName::try_from(target.host().to_string())
        .map_err(|e| format!("{} is not a valid server name: {e}", target.host()))?;
    let addrs = resolve(target, options.timeout)?;
    let mut stream = connect(&addrs, options.timeout)?;
    let _ = stream.set_nodelay(true);
    let mut conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS client setup failed: {e}"))?;
    handshake(&mut conn, &mut stream, options.timeout)?;

    // Read the facts from the completed handshake. A missing fact is an error:
    // the probe never guesses a group.
    let group = conn
        .negotiated_key_exchange_group()
        .ok_or("the handshake completed, but rustls reports no negotiated group")?;
    let version = conn
        .protocol_version()
        .ok_or("the handshake completed, but rustls reports no protocol version")?;
    let suite = conn
        .negotiated_cipher_suite()
        .ok_or("the handshake completed, but rustls reports no cipher suite")?;
    let facts = Facts {
        tls_version: version_name(version),
        negotiated_group: group_name(group.name()),
        // rustls prints TLS 1.3 suites as `TLS13_…`. The IANA name is `TLS_…`.
        cipher_suite: format!("{:?}", suite.suite()).replacen("TLS13_", "TLS_", 1),
    };

    conn.send_close_notify();
    let _ = conn.write_tls(&mut stream);
    Ok(facts)
}

/// Makes one handshake and reports what it proves.
///
/// The function does not return an error. A failure gives `ok: false` and a
/// reason in `error`, with no group.
pub fn probe_tls(target: &Target, options: &TlsOptions, profiles: &Profiles) -> TlsResult {
    let start = Instant::now();
    let outcome = run(target, options, profiles);
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut result = TlsResult {
        schema: RESULT_SCHEMA,
        target: target.to_string(),
        protocol: "tls",
        mode: options.mode.as_str(),
        ok: false,
        tls_version: None,
        negotiated_group: None,
        group_class: None,
        cipher_suite: None,
        error: None,
        duration_ms,
    };
    match outcome {
        Ok(facts) => {
            result.ok = true;
            result.group_class = profiles.class_of(&facts.negotiated_group);
            result.tls_version = Some(facts.tls_version);
            result.negotiated_group = Some(facts.negotiated_group);
            result.cipher_suite = Some(facts.cipher_suite);
        }
        Err(reason) => result.error = Some(reason),
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_offers_hybrid_first_and_classical_last() {
        let profiles = Profiles::embedded().unwrap();
        let offer = offer_for(Mode::Default, &profiles).unwrap();
        let names: Vec<String> = offer.iter().map(|g| group_name(g.name())).collect();
        assert_eq!(
            names,
            [
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "MLKEM768",
                "MLKEM1024",
                "X25519",
                "secp256r1",
                "secp384r1"
            ]
        );
        let classes: Vec<GroupClass> = names
            .iter()
            .map(|n| profiles.class_of(n).unwrap())
            .collect();
        let mut sorted = classes.clone();
        sorted.sort();
        assert_eq!(
            classes, sorted,
            "a classical group comes before a hybrid group"
        );
    }

    #[test]
    fn every_offerable_group_has_a_class() {
        let profiles = Profiles::embedded().unwrap();
        for name in offerable_groups() {
            assert!(profiles.class_of(name).is_some(), "{name}");
        }
    }

    #[test]
    fn an_unknown_group_is_reported_by_codepoint() {
        assert_eq!(group_name(NamedGroup::secp521r1), "0x0019");
        assert_eq!(group_name(NamedGroup::X25519MLKEM768), "X25519MLKEM768");
        assert_eq!(
            group_name(NamedGroup::secp256r1MLKEM768),
            "SecP256r1MLKEM768"
        );
    }
}
