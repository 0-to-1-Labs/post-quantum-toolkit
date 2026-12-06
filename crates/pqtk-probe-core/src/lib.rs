//! Makes a real TLS handshake and reports the negotiated group.
//!
//! This crate writes no cryptography. rustls with the aws-lc-rs provider does
//! the handshake. The crate reads the negotiated group from the completed
//! handshake; it never infers it from a list of supported groups.

pub mod cert;
mod check;
mod cross;
mod ssh;
mod target;
mod tls;

pub use cert::{CertClass, CertStrength};
pub use check::{CheckError, CheckOptions, CheckResult, check};
pub use cross::{CrossCheck, CrossHandshake};
pub use ssh::{SshResult, probe_ssh};
pub use target::{StartTls, Target, TargetError};
pub use tls::{
    CertCheck, DEFAULT_TIMEOUT, Mode, Preference, SignatureClass, TlsOptions, TlsResult,
    offerable_groups, probe_tls, valid_server_name,
};

/// The version of the JSON result format.
pub const RESULT_SCHEMA: u32 = 1;
