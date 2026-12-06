//! The probe CLI. Exit codes: 0 pass, 1 policy failure, 2 connection or
//! protocol error, 64 usage error.

use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use pqtk_probe_core::{
    CertCheck, CertStrength, CheckError, CheckOptions, CheckResult, Mode, SignatureClass, StartTls,
    Target, TargetError, TlsOptions, TlsResult, check, probe_ssh, probe_tls, valid_server_name,
};
use pqtk_profiles::Profiles;
use pqtk_profiles::names::PROBE_BIN;

const EXIT_POLICY: u8 = 1;
const EXIT_CONNECTION: u8 = 2;
const EXIT_USAGE: u8 = 64;
/// `profile` with no `--server` prints OpenSSL syntax: the lists of this server.
const DEFAULT_SERVER: &str = "nginx";

#[derive(Parser)]
#[command(name = PROBE_BIN, version, about = "Prove the negotiated TLS group of an endpoint.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make one TLS handshake and report the negotiated group.
    Tls {
        /// The target, as host:port.
        target: String,
        /// What the client offers.
        #[arg(long, value_enum, default_value_t = ModeArg::Default)]
        mode: ModeArg,
        #[command(flatten)]
        common: Common,
    },
    /// Read a certificate file and print its algorithms and its strength.
    Cert {
        /// A PEM file. The first certificate is the leaf.
        file: std::path::PathBuf,
    },
    /// Read the SSH key exchange list of a server and predict the negotiated algorithm.
    Ssh {
        /// The target, as host:port.
        target: String,
        /// Print one JSON document.
        #[arg(long)]
        json: bool,
        /// The limit for each network step, in seconds.
        #[arg(long, value_name = "SECONDS", default_value_t = 10,
              value_parser = clap::value_parser!(u64).range(1..=600))]
        timeout: u64,
    },
    /// Compare an endpoint with a profile.
    Check {
        /// The target, as host:port.
        target: String,
        /// The profile name.
        #[arg(long)]
        profile: String,
        /// Report an AES-128 handshake in TLS 1.3 as a finding, not a failure.
        /// For servers that cannot refuse it. No effect under cnsa.
        #[arg(long)]
        allow_aes128_tls13: bool,
        /// Fail when the certificate is weaker than this. Without it, a weak
        /// certificate is a finding.
        #[arg(long, value_enum, value_name = "STRENGTH")]
        require_cert: Option<RequireCert>,
        /// Test the groups that this probe cannot offer with a local
        /// `openssl s_client` (OpenSSL 3.5 or later).
        #[arg(long)]
        cross_check: bool,
        /// The `openssl` program for --cross-check. Default: `openssl` on PATH.
        #[arg(long, value_name = "PATH", requires = "cross_check")]
        openssl: Option<std::path::PathBuf>,
        #[command(flatten)]
        common: Common,
    },
    /// Print the group list of a profile for a server config.
    Profile {
        /// The profile name.
        name: String,
        /// The output syntax.
        #[arg(long, value_enum, default_value_t = Syntax::Groups)]
        syntax: Syntax,
        /// Print the lists for this server, in its spelling: nginx, haproxy, caddy, or envoy.
        #[arg(long, value_name = "NAME")]
        server: Option<String>,
        /// Print the first tier of the group list only.
        #[arg(long)]
        first_tier: bool,
        /// Replace the classical fallback list. Groups separated by `:`. Empty removes the list.
        #[arg(long, value_name = "LIST")]
        fallback_groups: Option<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum SignatureClassArg {
    Pq,
    Classical,
}

#[derive(clap::Args)]
struct Common {
    /// Print one JSON document.
    #[arg(long)]
    json: bool,
    /// The server name to send and to check, in place of the target host.
    #[arg(long, value_name = "NAME")]
    sni: Option<String>,
    /// Validate the certificate chain and the name. Without it the probe accepts every chain.
    #[arg(long)]
    verify_cert: bool,
    /// A PEM file with the trust roots for --verify-cert, in place of the system roots.
    #[arg(long, value_name = "PATH", requires = "verify_cert")]
    ca_file: Option<std::path::PathBuf>,
    /// Offer the signature algorithms of one class only: `pq` (ML-DSA) or `classical`.
    /// Use it to see which certificate a server with two certificates sends.
    #[arg(long, value_enum, value_name = "CLASS")]
    signature_class: Option<SignatureClassArg>,
    /// The plain-text protocol before TLS. Only `none` works in this version.
    #[arg(long, value_name = "PROTOCOL", default_value = "none")]
    starttls: String,
    /// The limit for each network step, in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 10,
          value_parser = clap::value_parser!(u64).range(1..=600))]
    timeout: u64,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    /// Hybrid groups first, then PQ groups, then classical groups.
    Default,
    /// Hybrid and PQ groups only.
    PqOnly,
    /// Classical groups only.
    ClassicalOnly,
}

impl From<ModeArg> for Mode {
    fn from(mode: ModeArg) -> Self {
        match mode {
            ModeArg::Default => Mode::Default,
            ModeArg::PqOnly => Mode::PqOnly,
            ModeArg::ClassicalOnly => Mode::ClassicalOnly,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum RequireCert {
    /// A classical certificate with a current key size and hash: RSA 3072 or more,
    /// or ECDSA P-384 or P-521, with SHA-384 or SHA-512. Not a safe state.
    Classical,
    /// ML-DSA or SLH-DSA.
    Pq,
}

#[derive(Clone, Copy, ValueEnum)]
enum Syntax {
    /// The group list. OpenSSL 3.5 syntax: `:` between groups, `/` between tiers.
    #[value(alias = "openssl")]
    Groups,
    /// The TLS 1.3 cipher suite list (OpenSSL `Ciphersuites`).
    #[value(alias = "openssl-ciphersuites")]
    CiphersTls13,
    /// The TLS 1.2 cipher list. Empty for a profile that needs TLS 1.3.
    #[value(alias = "openssl-ciphers")]
    CiphersTls12,
    /// The minimum TLS version of the profile: `1.2` or `1.3`.
    MinTls,
    /// The classical groups in the list, by canonical name. Empty when there is none.
    Classical,
    /// The signature algorithms that the server offers to a backend. Empty for
    /// a server that needs no list.
    BackendSigalgs,
}

fn usage(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("{PROBE_BIN}: {message}");
    ExitCode::from(EXIT_USAGE)
}

/// Parses the target and the STARTTLS protocol of a command.
fn parse_target(target: &str, common: &Common) -> Result<Target, TargetError> {
    let starttls = StartTls::parse(&common.starttls)?;
    if let Some(name) = &common.sni
        && !valid_server_name(name)
    {
        return Err(TargetError::new(format!(
            "--sni {name:?} is not a DNS name or an IP address"
        )));
    }
    Ok(Target::parse(target)?.with_starttls(starttls))
}

/// The probe options of a command.
fn options(mode: Mode, common: &Common) -> TlsOptions {
    TlsOptions {
        mode,
        timeout: Duration::from_secs(common.timeout),
        sni: common.sni.clone(),
        cert_check: match (&common.ca_file, common.verify_cert) {
            (Some(path), _) => CertCheck::CaFile(path.clone()),
            (None, true) => CertCheck::SystemRoots,
            (None, false) => CertCheck::Off,
        },
        signature_class: common.signature_class.map(|class| match class {
            SignatureClassArg::Pq => SignatureClass::Pq,
            SignatureClassArg::Classical => SignatureClass::Classical,
        }),
        ..TlsOptions::default()
    }
}

fn show<T: std::fmt::Display>(value: &Option<T>) -> String {
    value
        .as_ref()
        .map_or_else(|| "-".to_string(), ToString::to_string)
}

fn print_json<T: serde::Serialize>(value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => println!("{text}"),
        Err(e) => eprintln!("{PROBE_BIN}: cannot write JSON: {e}"),
    }
}

fn print_tls_text(result: &TlsResult) {
    println!("target: {}", result.target);
    println!("mode: {}", result.mode);
    println!("ok: {}", result.ok);
    println!("tls_version: {}", show(&result.tls_version));
    println!("negotiated_group: {}", show(&result.negotiated_group));
    println!("group_class: {}", show(&result.group_class));
    println!("cipher_suite: {}", show(&result.cipher_suite));
    println!("hello_retry: {}", show(&result.hello_retry));
    if let Some(alert) = &result.alert {
        println!("alert: {alert}");
    }
    println!(
        "cert_signature_algorithm: {} ({})",
        show(&result.cert_signature_algorithm),
        show(&result.cert_signature_class)
    );
    println!(
        "cert_key_algorithm: {} ({})",
        show(&result.cert_key_algorithm),
        show(&result.cert_key_class)
    );
    println!("cert_key_bits: {}", show(&result.cert_key_bits));
    println!("cert_strength: {}", show(&result.cert_strength));
    for (index, cert) in result.cert_chain.iter().enumerate() {
        println!(
            "cert_chain[{index}]: signature {} ({}), key {} ({})",
            cert.signature_algorithm,
            show(&cert.signature_class),
            cert.key_algorithm,
            show(&cert.key_class)
        );
    }
    println!(
        "cert_chain_signature_class: {}",
        show(&result.cert_chain_signature_class)
    );
    if let Some(error) = &result.error {
        println!("error: {error}");
    }
    if let Some(preference) = &result.preference {
        println!(
            "server_prefers_hybrid: {}",
            show(&preference.server_prefers_hybrid)
        );
        for handshake in &preference.handshakes {
            println!(
                "  key share {}: {}",
                show(&handshake.key_share),
                handshake
                    .negotiated_group
                    .as_deref()
                    .or(handshake.error.as_deref())
                    .unwrap_or("-")
            );
        }
        if let Some(error) = &preference.error {
            println!("preference_error: {error}");
        }
    }
}

/// True when the probe did all its handshakes. A preference test with no
/// result is a connection error, not a success.
fn complete(result: &TlsResult) -> bool {
    result.ok
        && result
            .preference
            .as_ref()
            .is_none_or(|p| p.server_prefers_hybrid.is_some())
}

fn print_check_text(result: &CheckResult) {
    let verdict = if result.pass { "PASS" } else { "FAIL" };
    println!(
        "{verdict}: {} against the profile {}",
        result.target, result.profile
    );
    for handshake in &result.handshakes {
        print_tls_text(handshake);
    }
    for failure in &result.failures {
        println!("failure: {failure}");
    }
    for finding in &result.findings {
        println!("finding: {finding}");
    }
    println!("accepts_aes128: {}", show(&result.accepts_aes128));
    if let Some(cross) = &result.cross_check {
        println!("cross_check: {}", cross.tool);
        for handshake in &cross.handshakes {
            let outcome = match (&handshake.negotiated_group, handshake.refused) {
                (Some(group), _) => group.clone(),
                (None, true) => "refused".to_string(),
                (None, false) => handshake.error.clone().unwrap_or_else(|| "-".to_string()),
            };
            println!("  {}: {outcome}", handshake.offered_groups.join(":"));
        }
    }
    if let Some(error) = &result.error {
        println!("check_error: {error}");
    }
    if let Some(note) = &result.note {
        println!("note: {note}");
    }
    if !result.not_tested.is_empty() {
        println!("not_tested: {}", result.not_tested.join(", "));
    }
}

fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // `--help` and `--version` are not errors.
            let code = if e.use_stderr() { EXIT_USAGE } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    let profiles = match Profiles::embedded() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{PROBE_BIN}: {e}");
            return ExitCode::from(EXIT_CONNECTION);
        }
    };
    match cli.command {
        Command::Tls {
            target,
            mode,
            common,
        } => {
            let target = match parse_target(&target, &common) {
                Ok(t) => t,
                Err(e) => return usage(e),
            };
            let options = options(mode.into(), &common);
            let result = probe_tls(&target, &options, &profiles);
            if common.json {
                print_json(&result);
            } else {
                print_tls_text(&result);
            }
            ExitCode::from(if complete(&result) {
                0
            } else {
                EXIT_CONNECTION
            })
        }
        Command::Cert { file } => {
            let text = match std::fs::read_to_string(&file) {
                Ok(text) => text,
                Err(e) => {
                    eprintln!("{PROBE_BIN}: cannot read {}: {e}", file.display());
                    return ExitCode::from(EXIT_CONNECTION);
                }
            };
            let facts = match pqtk_probe_core::cert::read_pem(&text) {
                Ok(facts) => facts,
                Err(e) => {
                    eprintln!("{PROBE_BIN}: {}: {e}", file.display());
                    return ExitCode::from(EXIT_CONNECTION);
                }
            };
            let class = |c: Option<pqtk_probe_core::cert::CertClass>| c.map_or("-", |c| c.as_str());
            println!(
                "cert_signature_algorithm: {} ({})",
                facts.signature_algorithm,
                class(facts.signature_class)
            );
            println!(
                "cert_key_algorithm: {} ({})",
                facts.key_algorithm,
                class(facts.key_class)
            );
            println!(
                "cert_key_bits: {}",
                facts.key_bits.map_or("-".to_string(), |b| b.to_string())
            );
            println!(
                "cert_strength: {}",
                facts.strength(profiles.cert_strength()).as_str()
            );
            ExitCode::SUCCESS
        }
        Command::Ssh {
            target,
            json,
            timeout,
        } => {
            let target = match Target::parse(&target) {
                Ok(t) => t,
                Err(e) => return usage(e),
            };
            let result = probe_ssh(&target, Duration::from_secs(timeout), &profiles);
            if json {
                print_json(&result);
            } else {
                println!("target: {}", result.target);
                println!("ok: {}", result.ok);
                println!("server_version: {}", show(&result.server_version));
                println!("kex_algorithms: {}", result.kex_algorithms.join(","));
                println!(
                    "host_key_algorithms: {}",
                    result.host_key_algorithms.join(",")
                );
                println!("host_key_classes: {}", result.host_key_classes.join(","));
                println!("host_key_pq_offered: {}", result.host_key_pq_offered);
                println!(
                    "predicted_kex: {} ({}), for the client {}",
                    show(&result.predicted_kex),
                    show(&result.predicted_kex_class),
                    result.client
                );
                if let Some(error) = &result.error {
                    println!("error: {error}");
                }
            }
            ExitCode::from(if result.ok { 0 } else { EXIT_CONNECTION })
        }
        Command::Check {
            target,
            profile,
            allow_aes128_tls13,
            require_cert,
            cross_check,
            openssl,
            common,
        } => {
            let target = match parse_target(&target, &common) {
                Ok(t) => t,
                Err(e) => return usage(e),
            };
            let options = CheckOptions {
                tls: options(Mode::Default, &common),
                allow_aes128_tls13,
                require_cert: require_cert.map(|r| match r {
                    RequireCert::Classical => CertStrength::Classical,
                    RequireCert::Pq => CertStrength::Pq,
                }),
                cross_check: cross_check.then(|| openssl.unwrap_or_else(|| "openssl".into())),
            };
            let result = match check(&target, &profile, &options, &profiles) {
                Ok(r) => r,
                Err(CheckError::Profile(e)) => {
                    return usage(format!(
                        "{e}. Profiles in this build: {}",
                        profiles.profile_names().join(", ")
                    ));
                }
                Err(e @ CheckError::CrossCheck(_)) => {
                    eprintln!("{PROBE_BIN}: {e}");
                    return ExitCode::from(EXIT_CONNECTION);
                }
            };
            if common.json {
                print_json(&result);
            } else {
                print_check_text(&result);
            }
            debug_assert!(result.exit_code() != EXIT_POLICY || !result.failures.is_empty());
            ExitCode::from(result.exit_code())
        }
        Command::Profile {
            name,
            syntax,
            server,
            first_tier,
            fallback_groups,
        } => {
            let fallback: Option<Vec<String>> = fallback_groups.map(|list| {
                list.split(':')
                    .filter(|g| !g.is_empty())
                    .map(str::to_string)
                    .collect()
            });
            // With no server name the lists are in OpenSSL syntax, as for nginx.
            let server = server.as_deref().unwrap_or(DEFAULT_SERVER);
            let rendered = match syntax {
                Syntax::Groups => {
                    profiles.server_groups(&name, server, fallback.as_deref(), first_tier)
                }
                Syntax::Classical if !first_tier => profiles
                    .server_groups(&name, server, fallback.as_deref(), false)
                    .and_then(|_| profiles.classical_groups(&name, fallback.as_deref()))
                    .map(|groups| groups.join(":")),
                _ if fallback.is_some() || first_tier => {
                    return usage(
                        "--fallback-groups goes with --syntax groups or classical only; \
                         --first-tier goes with --syntax groups only",
                    );
                }
                Syntax::MinTls => profiles.profile(&name).map(|p| p.min_tls.clone()),
                Syntax::Classical => unreachable!("the arm above takes every other case"),
                Syntax::CiphersTls13 => profiles.server_ciphers(&name, server, "1.3"),
                Syntax::CiphersTls12 => profiles.server_ciphers(&name, server, "1.2"),
                Syntax::BackendSigalgs => profiles.server_backend_sigalgs(&name, server),
            };
            match rendered {
                Ok(list) => {
                    println!("{list}");
                    ExitCode::SUCCESS
                }
                Err(e) => usage(e),
            }
        }
    }
}

fn main() -> ExitCode {
    run()
}
