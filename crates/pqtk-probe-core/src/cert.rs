//! Reads the leaf certificate: signature algorithm, key algorithm, and class.
//!
//! This module parses. It verifies nothing: rustls and aws-lc-rs check the
//! handshake signature. The parser is the `x509-cert` crate. The names come
//! from the tables below, because the parser crates do not name ML-DSA.
//!
//! OID source: `openssl list -signature-algorithms`, OpenSSL 3.5.9, read on
//! 2026-12-03, and RFC 5480, RFC 8410, and RFC 8017 for the classical OIDs.

use pqtk_profiles::CertStrengthRules;
use serde::Serialize;
use x509_cert::certificate::{CertificateInner, Raw};
use x509_cert::der::asn1::{ObjectIdentifier, UintRef};
use x509_cert::der::{Decode, Reader, SliceReader};

/// The class of a signature algorithm or of a certificate key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CertClass {
    /// RSA, ECDSA, or EdDSA.
    Classical,
    /// ML-DSA or SLH-DSA.
    Pq,
}

impl CertClass {
    /// The lower-case name, as in the JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            CertClass::Classical => "classical",
            CertClass::Pq => "pq",
        }
    }
}

impl std::fmt::Display for CertClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The strength of a certificate. The order is weak, classical, pq.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CertStrength {
    /// A classical key or hash that is weak against the attacks of today, or not known.
    Weak,
    /// A classical certificate with a current key size and hash: RSA 3072 or more,
    /// or ECDSA P-384 or P-521, with SHA-384 or SHA-512 (the CNSA 1.0 table).
    /// A compatibility class, not a safe state. The name was `interim` before 2026-12-04.
    Classical,
    /// An ML-DSA or SLH-DSA key and signature.
    Pq,
}

impl CertStrength {
    /// The lower-case name, as in the JSON and the CLI.
    pub fn as_str(self) -> &'static str {
        match self {
            CertStrength::Weak => "weak",
            CertStrength::Classical => "classical",
            CertStrength::Pq => "pq",
        }
    }
}

impl std::fmt::Display for CertStrength {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl CertFacts {
    /// The strength of the leaf key alone.
    fn key_strength(&self, rules: &CertStrengthRules) -> CertStrength {
        match self.key_class {
            Some(Pq) => CertStrength::Pq,
            Some(Classical) => {
                let rsa = self.key_algorithm == "RSA"
                    && self
                        .key_bits
                        .is_some_and(|bits| bits >= rules.rsa_classical_min_bits);
                let ecdsa = self
                    .key_algorithm
                    .strip_prefix("ECDSA ")
                    .is_some_and(|curve| rules.ecdsa_classical_curves.iter().any(|c| c == curve));
                if rsa || ecdsa {
                    CertStrength::Classical
                } else {
                    CertStrength::Weak
                }
            }
            // An algorithm that the table does not hold is not known to be strong.
            None => CertStrength::Weak,
        }
    }

    /// The strength of the signature on the leaf alone.
    fn signature_strength(&self, rules: &CertStrengthRules) -> CertStrength {
        match self.signature_class {
            Some(Pq) => CertStrength::Pq,
            Some(Classical)
                if rules
                    .classical_signatures
                    .contains(&self.signature_algorithm) =>
            {
                CertStrength::Classical
            }
            _ => CertStrength::Weak,
        }
    }

    /// The certificate strength: the weaker of the key and the signature.
    pub fn strength(&self, rules: &CertStrengthRules) -> CertStrength {
        self.key_strength(rules).min(self.signature_strength(rules))
    }
}

/// What one certificate shows. The JSON form is one entry of `cert_chain` (PRB-R23).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CertFacts {
    /// The algorithm of the signature on the certificate, by OpenSSL name.
    /// A dotted OID when the table does not hold it.
    pub signature_algorithm: String,
    /// The class of that algorithm. `None` for an OID that the table does not hold.
    pub signature_class: Option<CertClass>,
    /// The algorithm of the certificate key, for example `ECDSA P-384`.
    pub key_algorithm: String,
    /// The key size in bits, for RSA and ECDSA keys.
    pub key_bits: Option<u32>,
    /// The class of the key. `None` for an OID that the table does not hold.
    pub key_class: Option<CertClass>,
}

use CertClass::{Classical, Pq};

/// Signature algorithm OIDs. ML-DSA and SLH-DSA use one OID for the key and the signature.
const SIGNATURES: &[(&str, &str, CertClass)] = &[
    ("1.2.840.113549.1.1.5", "sha1WithRSAEncryption", Classical),
    ("1.2.840.113549.1.1.10", "RSASSA-PSS", Classical),
    (
        "1.2.840.113549.1.1.11",
        "sha256WithRSAEncryption",
        Classical,
    ),
    (
        "1.2.840.113549.1.1.12",
        "sha384WithRSAEncryption",
        Classical,
    ),
    (
        "1.2.840.113549.1.1.13",
        "sha512WithRSAEncryption",
        Classical,
    ),
    ("1.2.840.10045.4.1", "ecdsa-with-SHA1", Classical),
    ("1.2.840.10045.4.3.2", "ecdsa-with-SHA256", Classical),
    ("1.2.840.10045.4.3.3", "ecdsa-with-SHA384", Classical),
    ("1.2.840.10045.4.3.4", "ecdsa-with-SHA512", Classical),
    ("1.3.101.112", "ED25519", Classical),
    ("1.3.101.113", "ED448", Classical),
    ("2.16.840.1.101.3.4.3.17", "ML-DSA-44", Pq),
    ("2.16.840.1.101.3.4.3.18", "ML-DSA-65", Pq),
    ("2.16.840.1.101.3.4.3.19", "ML-DSA-87", Pq),
    ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s", Pq),
    ("2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f", Pq),
    ("2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s", Pq),
    ("2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f", Pq),
    ("2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s", Pq),
    ("2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f", Pq),
    ("2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s", Pq),
    ("2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f", Pq),
    ("2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s", Pq),
    ("2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f", Pq),
    ("2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s", Pq),
    ("2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f", Pq),
];

const RSA_KEY: &str = "1.2.840.113549.1.1.1";
const RSA_PSS_KEY: &str = "1.2.840.113549.1.1.10";
const EC_KEY: &str = "1.2.840.10045.2.1";

/// Named curves of an `id-ecPublicKey` key: OID, NIST name, size in bits.
const CURVES: &[(&str, &str, u32)] = &[
    ("1.2.840.10045.3.1.7", "P-256", 256),
    ("1.3.132.0.34", "P-384", 384),
    ("1.3.132.0.35", "P-521", 521),
];

/// The name and class of a signature algorithm OID.
fn signature_name(oid: &str) -> (String, Option<CertClass>) {
    SIGNATURES
        .iter()
        .find(|(known, _, _)| *known == oid)
        .map_or_else(
            || (oid.to_string(), None),
            |(_, name, class)| ((*name).to_string(), Some(*class)),
        )
}

/// The size of an RSA modulus, from the `RSAPublicKey` structure.
fn rsa_bits(key: &[u8]) -> Option<u32> {
    let mut reader = SliceReader::new(key).ok()?;
    let bits = reader
        .sequence(|inner| -> x509_cert::der::Result<u64> {
            let modulus = UintRef::decode(inner)?;
            let _exponent = UintRef::decode(inner)?;
            // `as_bytes` has no leading zero octet.
            let bytes = modulus.as_bytes();
            let first = bytes.first().copied().unwrap_or(0);
            let total = bytes.len().saturating_mul(8) as u64;
            Ok(total.saturating_sub(u64::from(first.leading_zeros())))
        })
        .ok()?;
    u32::try_from(bits).ok().filter(|b| *b > 0)
}

/// The name, size, and class of a certificate key.
fn key_facts(
    oid: &str,
    curve: Option<&str>,
    key: Option<&[u8]>,
) -> (String, Option<u32>, Option<CertClass>) {
    match oid {
        RSA_KEY | RSA_PSS_KEY => ("RSA".to_string(), key.and_then(rsa_bits), Some(Classical)),
        EC_KEY => match CURVES.iter().find(|(known, _, _)| Some(*known) == curve) {
            Some((_, name, bits)) => (format!("ECDSA {name}"), Some(*bits), Some(Classical)),
            // An elliptic curve key is classical, whatever the curve.
            None => (
                format!("ECDSA {}", curve.unwrap_or("unknown curve")),
                None,
                Some(Classical),
            ),
        },
        _ => {
            // EdDSA, ML-DSA, and SLH-DSA use one OID for the key and the signature.
            let (name, class) = signature_name(oid);
            let known_key = matches!(oid, "1.3.101.112" | "1.3.101.113") || class == Some(Pq);
            if known_key {
                (name, None, class)
            } else {
                (oid.to_string(), None, None)
            }
        }
    }
}

/// Reads the facts of one DER certificate. `None` when it does not parse.
/// Reads the first certificate of a PEM text: the leaf of a certificate file.
///
/// The probe reads the file and reports. It does not validate the chain.
pub fn read_pem(text: &str) -> Result<CertFacts, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = text
        .find(BEGIN)
        .ok_or_else(|| "the file holds no PEM certificate".to_string())?;
    // A file can hold a chain. The decoder takes one block, so cut the text
    // after the first certificate.
    let end = text[start..]
        .find(END)
        .map(|at| start + at + END.len())
        .ok_or_else(|| "the first PEM certificate has no end line".to_string())?;
    let (label, der) = x509_cert::der::pem::decode_vec(&text.as_bytes()[start..end])
        .map_err(|e| format!("the PEM text is not valid: {e}"))?;
    if label != "CERTIFICATE" {
        return Err(format!("the first PEM block is {label}, not CERTIFICATE"));
    }
    read_leaf(&der).ok_or_else(|| "the certificate does not parse".to_string())
}

/// The facts of each certificate that a server sent, leaf first (PRB-R23).
/// A certificate that does not parse gives an entry with no class: the probe
/// reports it and does not guess.
pub fn read_chain<'a>(ders: impl IntoIterator<Item = &'a [u8]>) -> Vec<CertFacts> {
    ders.into_iter()
        .map(|der| {
            read_leaf(der).unwrap_or_else(|| CertFacts {
                signature_algorithm: "unparsed".to_string(),
                signature_class: None,
                key_algorithm: "unparsed".to_string(),
                key_bits: None,
                key_class: None,
            })
        })
        .collect()
}

/// The weakest signature class of a chain: `classical` when one or more
/// signatures are classical, `pq` when every signature is PQ, and `None` for
/// an empty chain or when a signature has no class and none is classical.
/// One classical signature makes the chain forgeable, so the weakest link decides.
pub fn chain_signature_class(chain: &[CertFacts]) -> Option<CertClass> {
    if chain
        .iter()
        .any(|cert| cert.signature_class == Some(CertClass::Classical))
    {
        Some(CertClass::Classical)
    } else if !chain.is_empty()
        && chain
            .iter()
            .all(|cert| cert.signature_class == Some(CertClass::Pq))
    {
        Some(CertClass::Pq)
    } else {
        None
    }
}

pub fn read_leaf(der: &[u8]) -> Option<CertFacts> {
    // The `Raw` profile reads a certificate as it is. The probe reports; it does not validate.
    let cert = CertificateInner::<Raw>::from_der(der).ok()?;
    let (signature_algorithm, signature_class) =
        signature_name(&cert.signature_algorithm().oid.to_string());
    let spki = cert.tbs_certificate().subject_public_key_info();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
        .map(|oid| oid.to_string());
    let (key_algorithm, key_bits, key_class) = key_facts(
        &spki.algorithm.oid.to_string(),
        curve.as_deref(),
        spki.subject_public_key.as_bytes(),
    );
    Some(CertFacts {
        signature_algorithm,
        signature_class,
        key_algorithm,
        key_bits,
        key_class,
    })
}

#[cfg(test)]
mod pem_tests {
    use super::*;

    /// A self-signed test certificate (ECDSA P-384, SHA-384). A certificate is public data.
    const LEAF: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBiTCCAQ+gAwIBAgIUdMyVaYvqsq+0g6Akc6VBWotFEswwCgYIKoZIzj0EAwMw\n\
DDEKMAgGA1UEAwwBeDAeFw0yNjEyMDQwNzUzMzBaFw0yNjEyMDUwNzUzMzBaMAwx\n\
CjAIBgNVBAMMAXgwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAATrrLzINRE83F2zWKGX\n\
vxOMUYBChgqcITbMfnqmoKqsxh3x7II248XSGk3n67JrbdAR0iSd6nlHCKNJGLHt\n\
9Rtk6aa9ydFvvQYOqE2r15ZFx4/mGqux3LALn2ErGcPj+2ijMjAwMB0GA1UdDgQW\n\
BBSg6bD+09RDKYTFf2FzhfNQ9r/66DAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49\n\
BAMDA2gAMGUCMEqBVHnseKa0R/UyQzM1sWEM5ukTiEkptclq+a71DurkdvoPALo5\n\
/SmeOYcbxnEG+wIxAKFoH7JX+j+uiDDdA9PZjPZrak8S/nIdWJeNc6hKgP20dxMY\n\
yxvzUF3IIv++ZuMl1A==\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn the_first_certificate_of_a_file_is_read() {
        let facts = read_pem(LEAF).unwrap();
        assert_eq!(facts.signature_algorithm, "ecdsa-with-SHA384");
        assert_eq!(facts.key_algorithm, "ECDSA P-384");
        assert_eq!(facts.key_bits, Some(384));
    }

    #[test]
    fn a_chain_file_gives_its_first_certificate() {
        // A leaf and then a second block, as an ACME client writes it.
        let chain = format!("{LEAF}\n{LEAF}");
        assert_eq!(read_pem(&chain).unwrap(), read_pem(LEAF).unwrap());
        let with_text = format!("subject=CN=x\n{LEAF}trailing text\n");
        assert_eq!(read_pem(&with_text).unwrap(), read_pem(LEAF).unwrap());
        let windows = LEAF.replace('\n', "\r\n");
        assert_eq!(read_pem(&windows).unwrap(), read_pem(LEAF).unwrap());
    }

    #[test]
    fn a_file_with_no_certificate_is_an_error() {
        for text in [
            "",
            "not a certificate",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            "-----BEGIN CERTIFICATE-----\nAAAA\n",
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ] {
            assert!(read_pem(text).is_err(), "{text:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_names() {
        assert_eq!(
            signature_name("1.2.840.10045.4.3.3"),
            ("ecdsa-with-SHA384".to_string(), Some(Classical))
        );
        assert_eq!(
            signature_name("2.16.840.1.101.3.4.3.18"),
            ("ML-DSA-65".to_string(), Some(Pq))
        );
        assert_eq!(
            signature_name("2.16.840.1.101.3.4.3.31"),
            ("SLH-DSA-SHAKE-256f".to_string(), Some(Pq))
        );
    }

    #[test]
    fn an_unknown_signature_oid_has_no_class() {
        assert_eq!(signature_name("1.2.3.4"), ("1.2.3.4".to_string(), None));
    }

    #[test]
    fn every_oid_in_the_tables_parses_and_is_there_once() {
        let mut seen = std::collections::BTreeSet::new();
        for (oid, name, _) in SIGNATURES {
            assert!(ObjectIdentifier::new(oid).is_ok(), "{oid}");
            assert!(seen.insert(*oid), "{oid} is there twice");
            assert!(seen.insert(*name), "{name} is there twice");
        }
        for (oid, _, _) in CURVES {
            assert!(ObjectIdentifier::new(oid).is_ok(), "{oid}");
        }
    }

    #[test]
    fn every_ml_dsa_and_slh_dsa_name_is_pq_and_nothing_else_is() {
        for (_, name, class) in SIGNATURES {
            let pq_name = name.starts_with("ML-DSA") || name.starts_with("SLH-DSA");
            assert_eq!(*class == Pq, pq_name, "{name}");
        }
    }

    #[test]
    fn key_names() {
        assert_eq!(
            key_facts(EC_KEY, Some("1.3.132.0.34"), None),
            ("ECDSA P-384".to_string(), Some(384), Some(Classical))
        );
        assert_eq!(
            key_facts(EC_KEY, Some("1.2.840.10045.3.1.7"), None),
            ("ECDSA P-256".to_string(), Some(256), Some(Classical))
        );
        assert_eq!(
            key_facts(EC_KEY, Some("1.3.36.3.3.2.8.1.1.7"), None).2,
            Some(Classical)
        );
        assert_eq!(
            key_facts("2.16.840.1.101.3.4.3.19", None, None),
            ("ML-DSA-87".to_string(), None, Some(Pq))
        );
        assert_eq!(
            key_facts("1.3.101.112", None, None),
            ("ED25519".to_string(), None, Some(Classical))
        );
        // A signature-only OID is not a key algorithm.
        assert_eq!(
            key_facts("1.2.840.10045.4.3.3", None, None),
            ("1.2.840.10045.4.3.3".to_string(), None, None)
        );
    }

    #[test]
    fn rsa_modulus_size() {
        // SEQUENCE { INTEGER 0x00C1 (8 bits, with the sign octet), INTEGER 3 }
        assert_eq!(
            rsa_bits(&[0x30, 0x07, 0x02, 0x02, 0x00, 0xC1, 0x02, 0x01, 0x03]),
            Some(8)
        );
        // SEQUENCE { INTEGER 0x01FF (9 bits), INTEGER 3 }
        assert_eq!(
            rsa_bits(&[0x30, 0x07, 0x02, 0x02, 0x01, 0xFF, 0x02, 0x01, 0x03]),
            Some(9)
        );
        assert_eq!(rsa_bits(&[0x30, 0x00]), None);
        assert_eq!(rsa_bits(b"not DER"), None);
        assert_eq!(key_facts(RSA_KEY, None, Some(b"junk")).1, None);
    }

    fn facts(signature: &str, key: &str, bits: Option<u32>) -> CertFacts {
        let class = |name: &str| {
            if name.starts_with("ML-DSA") || name.starts_with("SLH-DSA") {
                Some(Pq)
            } else if name.starts_with("1.") {
                None
            } else {
                Some(Classical)
            }
        };
        CertFacts {
            signature_algorithm: signature.to_string(),
            signature_class: class(signature),
            key_algorithm: key.to_string(),
            key_bits: bits,
            key_class: class(key),
        }
    }

    #[test]
    fn certificate_strength() {
        let profiles = pqtk_profiles::Profiles::embedded().unwrap();
        let rules = profiles.cert_strength();
        use CertStrength::Weak;
        let cases = [
            ("sha256WithRSAEncryption", "RSA", Some(2048), Weak),
            ("sha384WithRSAEncryption", "RSA", Some(3071), Weak),
            (
                "sha384WithRSAEncryption",
                "RSA",
                Some(3072),
                CertStrength::Classical,
            ),
            (
                "sha512WithRSAEncryption",
                "RSA",
                Some(4096),
                CertStrength::Classical,
            ),
            // A strong key with a SHA-256 signature is weak: the weaker part decides.
            ("sha256WithRSAEncryption", "RSA", Some(4096), Weak),
            ("sha384WithRSAEncryption", "RSA", None, Weak),
            ("ecdsa-with-SHA256", "ECDSA P-256", Some(256), Weak),
            ("ecdsa-with-SHA384", "ECDSA P-256", Some(256), Weak),
            (
                "ecdsa-with-SHA384",
                "ECDSA P-384",
                Some(384),
                CertStrength::Classical,
            ),
            (
                "ecdsa-with-SHA512",
                "ECDSA P-521",
                Some(521),
                CertStrength::Classical,
            ),
            ("ecdsa-with-SHA256", "ECDSA P-384", Some(384), Weak),
            ("ED25519", "ED25519", None, Weak),
            ("RSASSA-PSS", "RSA", Some(4096), Weak),
            ("sha1WithRSAEncryption", "RSA", Some(4096), Weak),
            ("ML-DSA-65", "ML-DSA-65", None, CertStrength::Pq),
            ("SLH-DSA-SHA2-128s", "ML-DSA-87", None, CertStrength::Pq),
            // A PQ signature on a classical key: the key decides.
            (
                "ML-DSA-65",
                "ECDSA P-384",
                Some(384),
                CertStrength::Classical,
            ),
            ("ML-DSA-65", "ECDSA P-256", Some(256), Weak),
            // A classical signature on a PQ key: the signature decides.
            (
                "ecdsa-with-SHA384",
                "ML-DSA-65",
                None,
                CertStrength::Classical,
            ),
            ("ecdsa-with-SHA256", "ML-DSA-65", None, Weak),
            // An algorithm that the table does not hold is weak, not strong.
            ("1.2.3.4", "ML-DSA-65", None, Weak),
            ("ML-DSA-65", "1.2.3.4", None, Weak),
        ];
        for (signature, key, bits, expected) in cases {
            assert_eq!(
                facts(signature, key, bits).strength(rules),
                expected,
                "{signature} on {key} {bits:?}"
            );
        }
    }

    #[test]
    fn the_weakest_signature_decides_the_class_of_a_chain() {
        let pq = facts("ML-DSA-65", "ML-DSA-65", None);
        let slh = facts("SLH-DSA-SHA2-256s", "ML-DSA-65", None);
        let classical = facts("ecdsa-with-SHA384", "ECDSA P-384", Some(384));
        let mut unknown = facts("1.2.3.4", "ML-DSA-65", None);
        unknown.signature_class = None;
        assert_eq!(chain_signature_class(&[]), None);
        assert_eq!(
            chain_signature_class(&[pq.clone(), slh.clone()]),
            Some(CertClass::Pq)
        );
        // A PQ leaf under a classical issuing CA is a classical chain.
        assert_eq!(
            chain_signature_class(&[pq.clone(), classical.clone()]),
            Some(CertClass::Classical)
        );
        assert_eq!(
            chain_signature_class(&[classical.clone(), pq.clone()]),
            Some(CertClass::Classical)
        );
        // An unknown signature is not proof of PQ, and it does not hide a classical one.
        assert_eq!(chain_signature_class(&[pq.clone(), unknown.clone()]), None);
        assert_eq!(
            chain_signature_class(&[unknown, classical]),
            Some(CertClass::Classical)
        );
        let junk = read_chain([&b"junk"[..]]);
        assert_eq!(junk.len(), 1);
        assert_eq!(junk[0].signature_class, None);
        assert_eq!(chain_signature_class(&junk), None);
    }

    #[test]
    fn strength_order() {
        assert!(CertStrength::Weak < CertStrength::Classical);
        assert!(CertStrength::Classical < CertStrength::Pq);
    }

    #[test]
    fn junk_is_not_a_certificate() {
        assert_eq!(read_leaf(b""), None);
        assert_eq!(read_leaf(b"-----BEGIN CERTIFICATE-----"), None);
    }
}
