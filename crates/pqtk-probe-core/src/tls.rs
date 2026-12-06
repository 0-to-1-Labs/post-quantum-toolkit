//! One TLS handshake with rustls, and the facts it proves.

use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use pqtk_profiles::{GroupClass, Profiles};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{ALL_CIPHER_SUITES, default_provider, kx_group};
use rustls::crypto::{SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind, NamedGroup,
    ProtocolVersion, RootCertStore, SignatureScheme, SupportedCipherSuite,
    SupportedProtocolVersion,
};
use serde::Serialize;

use crate::RESULT_SCHEMA;
use crate::cert::{CertClass, CertFacts, CertStrength, chain_signature_class, read_chain};
use crate::target::Target;

/// The default timeout for each network step (PRB-R10).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// What the client offers (PRB-R2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Hybrid groups first, then PQ groups, then classical groups.
    Default,
    /// Hybrid and PQ groups only.
    PqOnly,
    /// Classical groups only.
    ClassicalOnly,
}

impl Mode {
    /// The mode name, as in the CLI and the JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Default => "default",
            Mode::PqOnly => "pq-only",
            Mode::ClassicalOnly => "classical-only",
        }
    }
}

/// The mode name of a preference test handshake. `--mode` does not accept it.
const KEY_SHARE_MODE: &str = "classical-key-share";

/// The mode name of a `check` handshake that offers only the groups of a profile.
pub(crate) const PROFILE_GROUPS_MODE: &str = "profile-groups";
/// The mode name of a `check` handshake that offers only groups outside a profile.
pub(crate) const OUTSIDE_PROFILE_MODE: &str = "outside-profile";

/// The group list of one handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    /// The list of a mode.
    Mode(Mode),
    /// One classical group first, then the hybrid and PQ groups. rustls sends
    /// a key share for the first group only (PRB-R13).
    ClassicalKeyShare(&'static str),
    /// A fixed list for `check`, by canonical name, with its mode name.
    Groups(&'static str, Vec<String>),
}

impl Offer {
    fn mode_name(&self) -> &'static str {
        match self {
            Offer::Mode(mode) => mode.as_str(),
            Offer::ClassicalKeyShare(_) => KEY_SHARE_MODE,
            Offer::Groups(name, _) => name,
        }
    }

    fn key_share(&self) -> Option<&'static str> {
        match self {
            Offer::ClassicalKeyShare(group) => Some(group),
            Offer::Mode(_) | Offer::Groups(..) => None,
        }
    }
}

/// Why a handshake did not complete.
struct Failure {
    reason: String,
    /// The fatal alert that the server sent, by rustls name. It is the proof
    /// that the server refused the handshake.
    alert: Option<String>,
}

impl From<String> for Failure {
    fn from(reason: String) -> Self {
        Failure {
            reason,
            alert: None,
        }
    }
}

impl From<&str> for Failure {
    fn from(reason: &str) -> Self {
        Failure::from(reason.to_string())
    }
}

/// How the probe treats the certificate chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CertCheck {
    /// Accept every chain. The handshake signature is still checked.
    #[default]
    Off,
    /// Validate the chain and the name against the trust roots of the system.
    SystemRoots,
    /// Validate the chain and the name against the certificates in a PEM file.
    CaFile(PathBuf),
}

/// The TLS versions that the client offers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsVersions {
    /// TLS 1.3 and TLS 1.2.
    #[default]
    Both,
    /// TLS 1.3 only.
    Tls13Only,
    /// TLS 1.2 only.
    Tls12Only,
}

/// The IANA name of a rustls cipher suite. rustls prints TLS 1.3 suites as `TLS13_…`.
fn cipher_name(suite: SupportedCipherSuite) -> String {
    format!("{:?}", suite.suite()).replacen("TLS13_", "TLS_", 1)
}

/// The cipher suites that the probe can offer, by IANA name.
pub fn offerable_ciphers() -> Vec<String> {
    ALL_CIPHER_SUITES.iter().map(|s| cipher_name(*s)).collect()
}

/// The cipher suites and protocol versions of one handshake.
///
/// `names` keeps its order. `None` means every suite that rustls has. A name
/// that rustls does not have is an error. A version with no suite is dropped;
/// no version left is an error.
fn suites_and_versions(
    names: Option<&[String]>,
    versions: TlsVersions,
) -> Result<
    (
        Vec<SupportedCipherSuite>,
        Vec<&'static SupportedProtocolVersion>,
    ),
    String,
> {
    let wanted_13 = versions != TlsVersions::Tls12Only;
    let wanted_12 = versions != TlsVersions::Tls13Only;
    let all: Vec<SupportedCipherSuite> = match names {
        None => ALL_CIPHER_SUITES.to_vec(),
        Some(names) => {
            let mut list = Vec::new();
            for name in names {
                let suite = ALL_CIPHER_SUITES
                    .iter()
                    .find(|s| cipher_name(**s) == *name)
                    .ok_or_else(|| format!("the probe cannot offer the cipher suite {name}"))?;
                list.push(*suite);
            }
            list
        }
    };
    let suites: Vec<SupportedCipherSuite> = all
        .into_iter()
        .filter(|s| match s {
            SupportedCipherSuite::Tls13(_) => wanted_13,
            SupportedCipherSuite::Tls12(_) => wanted_12,
        })
        .collect();
    let mut protocol_versions = Vec::new();
    if suites
        .iter()
        .any(|s| matches!(s, SupportedCipherSuite::Tls13(_)))
    {
        protocol_versions.push(&rustls::version::TLS13);
    }
    if suites
        .iter()
        .any(|s| matches!(s, SupportedCipherSuite::Tls12(_)))
    {
        protocol_versions.push(&rustls::version::TLS12);
    }
    if suites.is_empty() {
        return Err("the cipher suite list of this handshake is empty".to_string());
    }
    Ok((suites, protocol_versions))
}

/// Options for one probe.
#[derive(Clone, Debug)]
pub struct TlsOptions {
    /// The client offer.
    pub mode: Mode,
    /// The limit for each network step, and for the handshake as a whole.
    pub timeout: Duration,
    /// The server name to send and to check, in place of the target host.
    pub sni: Option<String>,
    /// Certificate chain validation (`--verify-cert`).
    pub cert_check: CertCheck,
    /// The cipher suites to offer, by IANA name, in order. `None`: every
    /// suite that rustls has.
    pub ciphers: Option<Vec<String>>,
    /// The TLS versions to offer.
    pub tls_versions: TlsVersions,
    /// Offer the signature algorithms of one class only (`--signature-class`).
    /// `None`: every algorithm that rustls has.
    pub signature_class: Option<SignatureClass>,
}

/// A class of handshake signature algorithms (spec 11, PRB-R24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureClass {
    /// ML-DSA only.
    Pq,
    /// RSA, ECDSA, and EdDSA only.
    Classical,
}

fn is_pq_scheme(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::ML_DSA_44 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
    )
}

impl Default for TlsOptions {
    fn default() -> Self {
        TlsOptions {
            mode: Mode::Default,
            timeout: DEFAULT_TIMEOUT,
            sni: None,
            cert_check: CertCheck::Off,
            ciphers: None,
            tls_versions: TlsVersions::Both,
            signature_class: None,
        }
    }
}

/// True when rustls takes the text as a server name: a DNS name or an IP address.
pub fn valid_server_name(name: &str) -> bool {
    ServerName::try_from(name.to_string()).is_ok()
}

/// Loads the trust roots for chain validation. An empty set is an error:
/// the probe never validates against nothing.
fn trust_roots(cert_check: &CertCheck) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    match cert_check {
        CertCheck::Off => return Err("certificate validation is off".to_string()),
        CertCheck::SystemRoots => {
            let loaded = rustls_native_certs::load_native_certs();
            roots.add_parsable_certificates(loaded.certs);
            if roots.is_empty() {
                return Err("certificate validation: this system has no trust roots. \
                     Give a PEM file with --ca-file"
                    .to_string());
            }
        }
        CertCheck::CaFile(path) => {
            let certs = CertificateDer::pem_file_iter(path)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|e| format!("cannot read the CA file {}: {e}", path.display()))?;
            roots.add_parsable_certificates(certs);
            if roots.is_empty() {
                return Err(format!(
                    "the CA file {} holds no certificate that the probe can use",
                    path.display()
                ));
            }
        }
    }
    Ok(roots)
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
    /// True when the server sent a HelloRetryRequest.
    pub hello_retry: Option<bool>,
    /// The fatal TLS alert that the server sent, when it refused the handshake.
    pub alert: Option<String>,
    /// The groups that the client offered, in order.
    pub offered_groups: Vec<String>,
    /// The cipher suites that the client offered, in order.
    pub offered_ciphers: Vec<String>,
    /// The algorithm of the signature on the leaf certificate (PRB-R3).
    pub cert_signature_algorithm: Option<String>,
    /// The class of that algorithm: `classical` or `pq`.
    pub cert_signature_class: Option<CertClass>,
    /// The algorithm of the leaf certificate key.
    pub cert_key_algorithm: Option<String>,
    /// The size of the leaf certificate key in bits, for RSA and ECDSA.
    pub cert_key_bits: Option<u32>,
    /// The class of the leaf certificate key: `classical` or `pq`.
    pub cert_key_class: Option<CertClass>,
    /// `weak`, `classical`, or `pq`: the weaker of the leaf key and the leaf
    /// signature (PRB-R18). `None` when the probe read no certificate.
    pub cert_strength: Option<CertStrength>,
    /// Every certificate that the server sent, leaf first (PRB-R23).
    pub cert_chain: Vec<CertFacts>,
    /// The weakest signature class of that chain: `classical` when one or more
    /// signatures are classical. It describes what the server sent.
    pub cert_chain_signature_class: Option<CertClass>,
    /// The classical group of the one key share, in a preference test handshake.
    pub key_share: Option<String>,
    /// The preference test. `default` mode only, after a hybrid or PQ handshake.
    pub preference: Option<Preference>,
    /// The reason, when `ok` is false.
    pub error: Option<String>,
    /// The time this handshake took.
    pub duration_ms: u64,
}

/// The result of the preference test (PRB-R13).
///
/// Does the server select a hybrid or PQ group when the client offers one
/// and sends a key share for a classical group only?
#[derive(Clone, Debug, Serialize)]
pub struct Preference {
    /// True when every handshake negotiated a hybrid or PQ group. False when
    /// one or more negotiated a classical group. `None` when a handshake did
    /// not complete: the test proves nothing then.
    pub server_prefers_hybrid: Option<bool>,
    /// The classical groups that the server selected.
    pub classical_groups: Vec<String>,
    /// The reason, when a handshake did not complete.
    pub error: Option<String>,
    /// One handshake per classical group that the probe can offer.
    pub handshakes: Vec<TlsResult>,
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

/// The group names of an offer, in order.
pub(crate) fn offer_names(offer: &Offer, profiles: &Profiles) -> Result<Vec<String>, String> {
    Ok(offer_for(offer, profiles)?
        .iter()
        .map(|g| group_name(g.name()))
        .collect())
}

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

/// The offerable groups with their class from `profiles.toml`.
fn classed(
    profiles: &Profiles,
) -> Result<Vec<(GroupClass, &'static str, &'static dyn SupportedKxGroup)>, String> {
    OFFERABLE
        .iter()
        .map(|(name, group)| {
            profiles
                .class_of(name)
                .map(|class| (class, *name, *group))
                .ok_or_else(|| format!("profiles.toml has no class for the group {name}"))
        })
        .collect()
}

/// The classical groups that the probe can offer.
fn offerable_classical(profiles: &Profiles) -> Result<Vec<&'static str>, String> {
    Ok(classed(profiles)?
        .into_iter()
        .filter(|(class, _, _)| *class == GroupClass::Classical)
        .map(|(_, name, _)| name)
        .collect())
}

/// The groups of one handshake, in order. The class comes from `profiles.toml`.
fn offer_for(
    offer: &Offer,
    profiles: &Profiles,
) -> Result<Vec<&'static dyn SupportedKxGroup>, String> {
    let classed = classed(profiles)?;
    let of_class = |wanted: GroupClass| {
        classed
            .iter()
            .filter(move |(class, _, _)| *class == wanted)
            .map(|(_, _, group)| *group)
    };
    let mut groups: Vec<&'static dyn SupportedKxGroup> = Vec::new();
    match offer {
        Offer::Mode(Mode::Default) => {
            groups.extend(of_class(GroupClass::Hybrid));
            groups.extend(of_class(GroupClass::Pq));
            groups.extend(of_class(GroupClass::Classical));
        }
        Offer::Mode(Mode::PqOnly) => {
            groups.extend(of_class(GroupClass::Hybrid));
            groups.extend(of_class(GroupClass::Pq));
        }
        Offer::Mode(Mode::ClassicalOnly) => groups.extend(of_class(GroupClass::Classical)),
        Offer::ClassicalKeyShare(first) => {
            let (_, _, group) = classed
                .iter()
                .find(|(class, name, _)| name == first && *class == GroupClass::Classical)
                .ok_or_else(|| format!("{first} is not a classical group that the probe offers"))?;
            groups.push(*group);
            groups.extend(of_class(GroupClass::Hybrid));
            groups.extend(of_class(GroupClass::Pq));
        }
        Offer::Groups(_, names) => {
            for wanted in names {
                let (_, _, group) = classed
                    .iter()
                    .find(|(_, name, _)| name == wanted)
                    .ok_or_else(|| format!("the probe cannot offer the group {wanted}"))?;
                groups.push(*group);
            }
        }
    }
    if groups.is_empty() {
        return Err("the group list of this handshake is empty".to_string());
    }
    Ok(groups)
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

fn client_config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    options: &TlsOptions,
) -> Result<ClientConfig, String> {
    let cert_check = &options.cert_check;
    let (suites, versions) = suites_and_versions(options.ciphers.as_deref(), options.tls_versions)?;
    // Set the offered groups and cipher suites through a copy of the default
    // provider (spec 11).
    let mut provider = default_provider();
    provider.kx_groups = groups;
    provider.cipher_suites = suites;
    if let Some(class) = options.signature_class {
        // The offer is the key list of `mapping`. The full list `all` stays, so that
        // chain validation can still check a CA signature of the other class.
        let current = provider.signature_verification_algorithms;
        let mapping: Vec<_> = current
            .mapping
            .iter()
            .copied()
            .filter(|(scheme, _)| is_pq_scheme(*scheme) == (class == SignatureClass::Pq))
            .collect();
        if mapping.is_empty() {
            return Err("the probe has no signature algorithm of that class".to_string());
        }
        // The list must live as long as the process. A probe run makes a few of them.
        provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
            all: current.all,
            mapping: Box::leak(mapping.into_boxed_slice()),
        };
    }
    let algorithms = provider.signature_verification_algorithms;
    let provider = Arc::new(provider);
    let verifier: Arc<dyn ServerCertVerifier> = match cert_check {
        CertCheck::Off => Arc::new(NoChainValidation { algorithms }),
        // rustls and webpki validate the chain and the name.
        _ => WebPkiServerVerifier::builder_with_provider(
            Arc::new(trust_roots(cert_check)?),
            provider.clone(),
        )
        .build()
        .map_err(|e| format!("certificate validation setup failed: {e}"))?,
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| format!("TLS client setup failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

pub(crate) fn timed_out(step: &str, timeout: Duration) -> String {
    format!(
        "timeout: {step} did not finish in {} s",
        timeout.as_secs_f32()
    )
}

/// Resolves the host with a time limit. The system resolver has none of its own.
pub(crate) fn resolve(target: &Target, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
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

pub(crate) fn connect(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, String> {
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

pub(crate) fn io_error(step: &str, error: &io::Error, timeout: Duration) -> String {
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
) -> Result<(), Failure> {
    let step = "the TLS handshake";
    let deadline = Instant::now() + timeout;
    while conn.is_handshaking() || conn.wants_write() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| Failure::from(timed_out(step, timeout)))?;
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
            return Err(format!("{step}: the server closed the connection").into());
        }
        if let Err(e) = conn.process_new_packets() {
            // Send the alert, if rustls queued one. Ignore a write failure.
            let _ = conn.write_tls(stream);
            let alert = match &e {
                rustls::Error::AlertReceived(alert) => Some(format!("{alert:?}")),
                _ => None,
            };
            return Err(Failure {
                reason: format!("{step} failed: {e}"),
                alert,
            });
        }
    }
    Ok(stream.flush().map_err(|e| io_error(step, &e, timeout))?)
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
    hello_retry: bool,
    /// `None` when the server sent no certificate that the parser can read.
    cert: Option<CertFacts>,
    /// Every certificate that the server sent, leaf first.
    chain: Vec<CertFacts>,
}

fn run(
    target: &Target,
    groups: Vec<&'static dyn SupportedKxGroup>,
    options: &TlsOptions,
) -> Result<Facts, Failure> {
    let timeout = options.timeout;
    let config = client_config(groups, options)?;
    let name = options.sni.as_deref().unwrap_or(target.host());
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|e| format!("{name} is not a valid server name: {e}"))?;
    let addrs = resolve(target, timeout)?;
    let mut stream = connect(&addrs, timeout)?;
    let _ = stream.set_nodelay(true);
    let mut conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS client setup failed: {e}"))?;
    handshake(&mut conn, &mut stream, timeout)?;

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
    let kind = conn
        .handshake_kind()
        .ok_or("the handshake completed, but rustls reports no handshake kind")?;
    let chain = read_chain(
        conn.peer_certificates()
            .unwrap_or_default()
            .iter()
            .map(AsRef::as_ref),
    );
    // The leaf fields stay empty for a leaf that does not parse.
    let cert = chain
        .first()
        .filter(|leaf| leaf.signature_algorithm != "unparsed")
        .cloned();
    let facts = Facts {
        tls_version: version_name(version),
        negotiated_group: group_name(group.name()),
        cipher_suite: cipher_name(suite),
        hello_retry: kind == HandshakeKind::FullWithHelloRetryRequest,
        cert,
        chain,
    };

    conn.send_close_notify();
    let _ = conn.write_tls(&mut stream);
    Ok(facts)
}

/// Makes one handshake with one group list. It runs no preference test.
/// `options.mode` has no effect here: `offer` sets the group list.
pub(crate) fn one_handshake(
    target: &Target,
    offer: &Offer,
    options: &TlsOptions,
    profiles: &Profiles,
) -> TlsResult {
    let start = Instant::now();
    let groups = offer_for(offer, profiles);
    let offered_groups = groups
        .as_ref()
        .map(|list| list.iter().map(|g| group_name(g.name())).collect())
        .unwrap_or_default();
    let outcome = groups
        .map_err(Failure::from)
        .and_then(|groups| run(target, groups, options));
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut result = TlsResult {
        schema: RESULT_SCHEMA,
        target: target.to_string(),
        protocol: "tls",
        mode: offer.mode_name(),
        ok: false,
        tls_version: None,
        negotiated_group: None,
        group_class: None,
        cipher_suite: None,
        hello_retry: None,
        alert: None,
        offered_groups,
        offered_ciphers: suites_and_versions(options.ciphers.as_deref(), options.tls_versions)
            .map(|(suites, _)| suites.into_iter().map(cipher_name).collect())
            .unwrap_or_default(),
        cert_signature_algorithm: None,
        cert_signature_class: None,
        cert_key_algorithm: None,
        cert_key_bits: None,
        cert_key_class: None,
        cert_strength: None,
        cert_chain: Vec::new(),
        cert_chain_signature_class: None,
        key_share: offer.key_share().map(str::to_string),
        preference: None,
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
            result.hello_retry = Some(facts.hello_retry);
            result.cert_chain_signature_class = chain_signature_class(&facts.chain);
            result.cert_chain = facts.chain;
            if let Some(cert) = facts.cert {
                result.cert_strength = Some(cert.strength(profiles.cert_strength()));
                result.cert_signature_algorithm = Some(cert.signature_algorithm);
                result.cert_signature_class = cert.signature_class;
                result.cert_key_algorithm = Some(cert.key_algorithm);
                result.cert_key_bits = cert.key_bits;
                result.cert_key_class = cert.key_class;
            }
        }
        Err(failure) => {
            result.error = Some(failure.reason);
            result.alert = failure.alert;
        }
    }
    result
}

/// The decision of the preference test, from its handshakes.
///
/// It fails closed: a handshake that did not complete, or a group with no
/// class, gives no `true`.
fn judge_preference(handshakes: Vec<TlsResult>) -> Preference {
    let mut classical_groups = Vec::new();
    let mut error = None;
    for handshake in &handshakes {
        let share = handshake.key_share.as_deref().unwrap_or("?");
        let group = handshake.negotiated_group.as_deref().unwrap_or("none");
        match (handshake.ok, handshake.group_class) {
            (true, Some(GroupClass::Hybrid | GroupClass::Pq)) => {}
            (true, Some(GroupClass::Classical)) => classical_groups.push(group.to_string()),
            (true, None) => {
                error.get_or_insert(format!(
                    "the handshake with a {share} key share negotiated the group {group}, \
                     which has no class in profiles.toml"
                ));
            }
            (false, _) => {
                error.get_or_insert(format!(
                    "the handshake with a {share} key share did not complete: {}",
                    handshake.error.as_deref().unwrap_or("no reason")
                ));
            }
        }
    }
    let server_prefers_hybrid = if !classical_groups.is_empty() {
        // One classical result is proof, even when another handshake failed.
        Some(false)
    } else if error.is_some() || handshakes.is_empty() {
        None
    } else {
        Some(true)
    };
    if handshakes.is_empty() {
        error.get_or_insert("the probe can offer no classical group".to_string());
    }
    Preference {
        server_prefers_hybrid,
        classical_groups,
        error,
        handshakes,
    }
}

/// Runs the preference test: one handshake per classical group (PRB-R13).
fn preference_test(target: &Target, options: &TlsOptions, profiles: &Profiles) -> Preference {
    let groups = match offerable_classical(profiles) {
        Ok(groups) => groups,
        Err(reason) => {
            return Preference {
                server_prefers_hybrid: None,
                classical_groups: Vec::new(),
                error: Some(reason),
                handshakes: Vec::new(),
            };
        }
    };
    judge_preference(
        groups
            .into_iter()
            .map(|group| one_handshake(target, &Offer::ClassicalKeyShare(group), options, profiles))
            .collect(),
    )
}

/// Makes the handshake of a mode and reports what it proves.
///
/// In `default` mode, after a hybrid or PQ handshake, it also runs the
/// preference test. The function does not return an error. A failure gives
/// `ok: false` and a reason in `error`, with no group.
pub fn probe_tls(target: &Target, options: &TlsOptions, profiles: &Profiles) -> TlsResult {
    let mut result = one_handshake(target, &Offer::Mode(options.mode), options, profiles);
    let pq = matches!(
        result.group_class,
        Some(GroupClass::Hybrid | GroupClass::Pq)
    );
    if options.mode == Mode::Default && result.ok && pq {
        result.preference = Some(preference_test(target, options, profiles));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offered(offer: Offer) -> Vec<String> {
        let profiles = Profiles::embedded().unwrap();
        offer_for(&offer, &profiles)
            .unwrap()
            .iter()
            .map(|g| group_name(g.name()))
            .collect()
    }

    fn key_share_result(share: &str, group: Option<&str>) -> TlsResult {
        let profiles = Profiles::embedded().unwrap();
        TlsResult {
            schema: RESULT_SCHEMA,
            target: "t:1".into(),
            protocol: "tls",
            mode: KEY_SHARE_MODE,
            ok: group.is_some(),
            tls_version: group.map(|_| "1.3".into()),
            negotiated_group: group.map(str::to_string),
            group_class: group.and_then(|g| profiles.class_of(g)),
            cipher_suite: None,
            hello_retry: group.map(|_| false),
            alert: None,
            offered_groups: Vec::new(),
            offered_ciphers: Vec::new(),
            cert_signature_algorithm: None,
            cert_signature_class: None,
            cert_key_algorithm: None,
            cert_key_bits: None,
            cert_key_class: None,
            cert_strength: None,
            cert_chain: Vec::new(),
            cert_chain_signature_class: None,
            key_share: Some(share.into()),
            preference: None,
            error: group.is_none().then(|| "timeout".to_string()),
            duration_ms: 1,
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn the_probe_can_offer_every_cipher_of_every_profile() {
        let profiles = Profiles::embedded().unwrap();
        let offerable = offerable_ciphers();
        for name in profiles.profile_names() {
            for cipher in &profiles.profile(name).unwrap().ciphers {
                assert!(offerable.contains(cipher), "{name}: {cipher}");
            }
        }
    }

    #[test]
    fn a_cipher_list_keeps_its_order_and_sets_the_versions() {
        let list = names(&[
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        ]);
        let (suites, versions) = suites_and_versions(Some(&list), TlsVersions::Both).unwrap();
        let got: Vec<String> = suites.into_iter().map(cipher_name).collect();
        assert_eq!(got, list);
        assert_eq!(versions.len(), 2);

        let (suites, versions) = suites_and_versions(Some(&list), TlsVersions::Tls13Only).unwrap();
        assert_eq!(suites.len(), 2);
        assert_eq!(versions.len(), 1);

        let (suites, versions) = suites_and_versions(Some(&list), TlsVersions::Tls12Only).unwrap();
        assert_eq!(
            cipher_name(suites[0]),
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        );
        assert_eq!(versions.len(), 1);

        // TLS 1.3 suites only: the client does not offer TLS 1.2.
        let tls13 = names(&["TLS_AES_256_GCM_SHA384"]);
        let (_, versions) = suites_and_versions(Some(&tls13), TlsVersions::Both).unwrap();
        assert_eq!(versions.len(), 1);
    }

    #[test]
    fn a_bad_cipher_list_is_an_error() {
        let unknown = names(&["TLS_RSA_WITH_NULL_MD5"]);
        assert!(suites_and_versions(Some(&unknown), TlsVersions::Both).is_err());
        assert!(suites_and_versions(Some(&[]), TlsVersions::Both).is_err());
        let tls13 = names(&["TLS_AES_256_GCM_SHA384"]);
        assert!(suites_and_versions(Some(&tls13), TlsVersions::Tls12Only).is_err());
    }

    #[test]
    fn pq_only_offers_no_classical_group() {
        assert_eq!(
            offered(Offer::Mode(Mode::PqOnly)),
            [
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "MLKEM768",
                "MLKEM1024"
            ]
        );
    }

    #[test]
    fn classical_only_offers_classical_groups_only() {
        assert_eq!(
            offered(Offer::Mode(Mode::ClassicalOnly)),
            ["X25519", "secp256r1", "secp384r1"]
        );
    }

    #[test]
    fn a_key_share_offer_puts_one_classical_group_first() {
        assert_eq!(
            offered(Offer::ClassicalKeyShare("secp384r1")),
            [
                "secp384r1",
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "MLKEM768",
                "MLKEM1024"
            ]
        );
        let profiles = Profiles::embedded().unwrap();
        assert!(offer_for(&Offer::ClassicalKeyShare("X25519MLKEM768"), &profiles).is_err());
        assert!(offer_for(&Offer::ClassicalKeyShare("secp521r1"), &profiles).is_err());
    }

    #[test]
    fn a_fixed_offer_keeps_its_order_and_refuses_a_group_the_probe_cannot_offer() {
        let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(
            offered(Offer::Groups("x", list(&["MLKEM1024", "X25519MLKEM768"]))),
            ["MLKEM1024", "X25519MLKEM768"]
        );
        let profiles = Profiles::embedded().unwrap();
        assert!(
            offer_for(
                &Offer::Groups("x", list(&["SecP384r1MLKEM1024"])),
                &profiles
            )
            .is_err()
        );
        assert!(offer_for(&Offer::Groups("x", Vec::new()), &profiles).is_err());
    }

    #[test]
    fn the_preference_test_covers_each_offerable_classical_group() {
        let profiles = Profiles::embedded().unwrap();
        assert_eq!(
            offerable_classical(&profiles).unwrap(),
            ["X25519", "secp256r1", "secp384r1"]
        );
    }

    #[test]
    fn preference_is_true_only_when_every_handshake_is_hybrid_or_pq() {
        let p = judge_preference(vec![
            key_share_result("X25519", Some("X25519MLKEM768")),
            key_share_result("secp384r1", Some("MLKEM1024")),
        ]);
        assert_eq!(p.server_prefers_hybrid, Some(true));
        assert!(p.classical_groups.is_empty());
        assert!(p.error.is_none());
    }

    #[test]
    fn one_classical_handshake_makes_the_preference_false() {
        let p = judge_preference(vec![
            key_share_result("X25519", Some("X25519MLKEM768")),
            key_share_result("secp384r1", Some("secp384r1")),
            key_share_result("secp256r1", None),
        ]);
        assert_eq!(p.server_prefers_hybrid, Some(false));
        assert_eq!(p.classical_groups, ["secp384r1"]);
    }

    #[test]
    fn a_failed_handshake_gives_no_preference_result() {
        let p = judge_preference(vec![
            key_share_result("X25519", Some("X25519MLKEM768")),
            key_share_result("secp384r1", None),
        ]);
        assert_eq!(p.server_prefers_hybrid, None);
        assert!(p.error.unwrap().contains("secp384r1"));
        let none = judge_preference(Vec::new());
        assert_eq!(none.server_prefers_hybrid, None);
        assert!(none.error.is_some());
    }

    #[test]
    fn a_group_with_no_class_gives_no_preference_result() {
        let p = judge_preference(vec![key_share_result("X25519", Some("0x9999"))]);
        assert_eq!(p.server_prefers_hybrid, None);
        assert!(p.error.is_some());
    }

    #[test]
    fn default_mode_offers_hybrid_first_and_classical_last() {
        let profiles = Profiles::embedded().unwrap();
        let names = offered(Offer::Mode(Mode::Default));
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
