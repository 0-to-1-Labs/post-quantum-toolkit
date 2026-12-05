//! `check`: compare handshake results with a profile.
//!
//! The rules come from the profile data in `profiles.toml`, not from the
//! profile name (spec 11, "CLI"). Every rule fails closed: a result that the
//! code does not know is a failure or an error, never a pass.

use std::path::PathBuf;

use pqtk_profiles::{GroupClass, Profile, ProfileError, Profiles};
use serde::Serialize;

use crate::RESULT_SCHEMA;
use crate::cert::CertStrength;
use crate::cross::{self, CrossCheck, CrossHandshake};
use crate::target::Target;
use crate::tls::{
    Mode, OUTSIDE_PROFILE_MODE, Offer, PROFILE_GROUPS_MODE, TlsOptions, TlsResult, TlsVersions,
    offer_names, offerable_ciphers, offerable_groups, one_handshake, probe_tls,
};

/// The result of a profile check. The field names are the JSON contract.
#[derive(Clone, Debug, Serialize)]
pub struct CheckResult {
    /// The result format version.
    pub schema: u32,
    /// The target, as `host:port`.
    pub target: String,
    /// Always `tls`.
    pub protocol: &'static str,
    /// The profile name.
    pub profile: String,
    /// True only when every handshake gave its proof and none broke the profile.
    pub pass: bool,
    /// One plain sentence per policy failure.
    pub failures: Vec<String>,
    /// One plain sentence per fact that breaks the profile and that the user
    /// accepted with a flag. A finding does not change `pass`.
    pub findings: Vec<String>,
    /// The reason, when a handshake gave no proof.
    pub error: Option<String>,
    /// True when the server completed a handshake with a client that offers
    /// AES-128 suites only (PRB-R17). `None` when the check has no proof.
    pub accepts_aes128: Option<bool>,
    /// The groups that the decision needs and that the probe cannot offer (PRB-R16).
    pub not_tested: Vec<String>,
    /// A limit of the profile, from `profiles.toml`.
    pub note: Option<String>,
    /// The `--cross-check` handshakes. `None` without the flag.
    pub cross_check: Option<CrossCheck>,
    /// The handshakes that the check made.
    pub handshakes: Vec<TlsResult>,
}

impl CheckResult {
    /// The process exit code: 0 pass, 1 policy failure, 2 connection or protocol error.
    ///
    /// A policy failure takes priority over an error: it is proven.
    pub fn exit_code(&self) -> u8 {
        if self.pass {
            0
        } else if !self.failures.is_empty() {
            1
        } else {
            2
        }
    }
}

/// The handshakes that a profile needs.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    /// The groups of the main handshake. `None` means `default` mode.
    main_groups: Option<Vec<String>>,
    /// True when a `classical-only` handshake must be refused (PRB-R6).
    refuse_classical: bool,
    /// The hybrid and PQ groups outside the profile. A handshake with them
    /// must be refused (PRB-R20). Empty when the profile is not exclusive.
    outside_groups: Vec<String>,
    /// The groups that the probe cannot offer (PRB-R16).
    not_tested: Vec<String>,
    /// The groups of the profile that the probe cannot offer.
    profile_not_tested: Vec<String>,
}

fn plan(profile: &Profile, profiles: &Profiles) -> Plan {
    let offerable = offerable_groups();
    let in_profile: Vec<&String> = profile.tiers.iter().flat_map(|t| &t.groups).collect();
    let can_offer = |group: &str| offerable.contains(&group);

    let profile_not_tested: Vec<String> = in_profile
        .iter()
        .filter(|g| !can_offer(g))
        .map(|g| (*g).clone())
        .collect();
    let mut not_tested = profile_not_tested.clone();
    for group in profiles.groups_of(GroupClass::Classical) {
        if !can_offer(group) && !not_tested.iter().any(|g| g == group) {
            not_tested.push(group.to_string());
        }
    }

    let (main_groups, outside_groups) = if profile.exclusive {
        let main = in_profile
            .iter()
            .filter(|g| can_offer(g))
            .map(|g| (*g).clone())
            .collect();
        let outside = offerable
            .iter()
            .filter(|g| !in_profile.iter().any(|p| p == *g))
            .filter(|g| profiles.class_of(g) != Some(GroupClass::Classical))
            .map(|g| (*g).to_string())
            .collect();
        (Some(main), outside)
    } else {
        (None, Vec::new())
    };

    Plan {
        main_groups,
        refuse_classical: !profiles.allows_classical(profile),
        outside_groups,
        not_tested,
        profile_not_tested,
    }
}

/// A policy failure or a missing proof.
#[derive(Debug, PartialEq, Eq)]
enum Finding {
    /// The handshake proves that the server breaks the profile.
    Failure(String),
    /// The handshake proves nothing.
    Error(String),
}

fn describe(handshake: &TlsResult) -> String {
    format!("the {} handshake", handshake.mode)
}

/// The findings of the main handshake.
fn judge_main(name: &str, profile: &Profile, plan: &Plan, handshake: &TlsResult) -> Vec<Finding> {
    let what = describe(handshake);
    if !handshake.ok {
        let reason = handshake.error.as_deref().unwrap_or("no reason");
        return vec![match &handshake.alert {
            Some(alert) => {
                let mut text = format!(
                    "the server refused {what}, which offers {} (alert {alert})",
                    handshake.offered_groups.join(", ")
                );
                if !plan.profile_not_tested.is_empty() {
                    text.push_str(&format!(
                        ". The probe cannot offer {}, so it cannot prove that the server \
                         meets the profile {name} with it",
                        plan.profile_not_tested.join(" or ")
                    ));
                }
                Finding::Failure(text)
            }
            None => Finding::Error(reason.to_string()),
        }];
    }

    let group = handshake.negotiated_group.as_deref().unwrap_or("none");
    let mut findings = Vec::new();
    match handshake.group_class {
        Some(GroupClass::Hybrid | GroupClass::Pq) => {}
        Some(GroupClass::Classical) => {
            return vec![Finding::Failure(format!(
                "{what} negotiated the classical group {group}; \
                 the profile {name} needs a hybrid or PQ group for a client that offers one"
            ))];
        }
        None => {
            return vec![Finding::Failure(format!(
                "{what} negotiated the group {group}, which has no class in profiles.toml"
            ))];
        }
    }
    if profile.exclusive
        && !profile
            .tiers
            .iter()
            .any(|t| t.groups.iter().any(|g| g == group))
    {
        findings.push(Finding::Failure(format!(
            "{what} negotiated the group {group}, which is not in the profile {name}"
        )));
    }
    let version = handshake.tls_version.as_deref().unwrap_or("none");
    if profile.min_tls == "1.3" && version != "1.3" {
        findings.push(Finding::Failure(format!(
            "{what} used TLS {version}; the profile {name} needs TLS 1.3"
        )));
    }

    // The preference test belongs to `default` mode. A fixed profile list
    // holds no classical group, so there is nothing to prefer over.
    if plan.main_groups.is_none() {
        match &handshake.preference {
            Some(p) if p.server_prefers_hybrid == Some(true) => {}
            Some(p) if p.server_prefers_hybrid == Some(false) => {
                findings.push(Finding::Failure(format!(
                    "the server does not prefer the hybrid groups: a client that offers them and \
                     sends a key share for {} only gets that classical group. \
                     On an OpenSSL server, put `/` between the hybrid tier and the fallback tier",
                    p.classical_groups.join(" or ")
                )));
            }
            Some(p) => findings.push(Finding::Error(format!(
                "the preference test gave no result: {}",
                p.error.as_deref().unwrap_or("no reason")
            ))),
            None => findings.push(Finding::Error(
                "the preference test did not run".to_string(),
            )),
        }
    }
    findings
}

/// The finding of a handshake that the server must refuse. `None` when the
/// server refused it with an alert: that is the proof.
fn judge_refusal(name: &str, handshake: &TlsResult, rule: &str) -> Option<Finding> {
    let what = describe(handshake);
    if handshake.ok {
        return Some(Finding::Failure(format!(
            "the server completed {what} with the group {} (TLS {}); {rule} {name}",
            handshake.negotiated_group.as_deref().unwrap_or("none"),
            handshake.tls_version.as_deref().unwrap_or("none"),
        )));
    }
    if handshake.alert.is_some() {
        return None;
    }
    Some(Finding::Error(format!(
        "{what} gave no proof that the server refuses it: {}",
        handshake.error.as_deref().unwrap_or("no reason")
    )))
}

/// The mode name of the handshake that offers only AES-128 in TLS 1.3.
pub(crate) const AES128_TLS13_MODE: &str = "aes128-tls13";
/// The mode name of the handshake that offers only AES-128 in TLS 1.2.
pub(crate) const AES128_TLS12_MODE: &str = "aes128-tls12";
/// The mode name of the handshake that offers the other cipher suites outside an exclusive profile.
pub(crate) const OUTSIDE_CIPHERS_MODE: &str = "outside-ciphers";

/// The AES-128 suites that rustls has. No profile permits them (PRB-R17).
const AES128_TLS13: &[&str] = &["TLS_AES_128_GCM_SHA256"];
const AES128_TLS12: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
];

/// Options for a profile check.
#[derive(Clone, Debug, Default)]
pub struct CheckOptions {
    /// The connection options. The check sets the mode, the cipher suites,
    /// and the TLS versions itself.
    pub tls: TlsOptions,
    /// Report an AES-128 handshake in TLS 1.3 as a finding, not a failure
    /// (`--allow-aes128-tls13`). No effect when the profile has no waiver.
    pub allow_aes128_tls13: bool,
    /// The lowest certificate strength that passes (`--require-cert`).
    /// `None`: a weak certificate is a finding, not a failure.
    pub require_cert: Option<CertStrength>,
    /// The `openssl` program for `--cross-check`. `None`: no cross-check.
    pub cross_check: Option<PathBuf>,
}

/// Why a check did not start.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckError {
    /// The profile is not in `profiles.toml`. A usage error.
    Profile(ProfileError),
    /// `--cross-check` has no usable `openssl`. The check never skips the
    /// cross-check in silence (PRB-R15).
    CrossCheck(String),
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckError::Profile(e) => e.fmt(f),
            CheckError::CrossCheck(reason) => write!(f, "--cross-check: {reason}"),
        }
    }
}

impl std::error::Error for CheckError {}

impl From<ProfileError> for CheckError {
    fn from(e: ProfileError) -> Self {
        CheckError::Profile(e)
    }
}

/// The client group list of one cross-check handshake, and what it must show.
#[derive(Debug, PartialEq, Eq)]
enum CrossRule {
    /// A classical group alone. The profile has no classical group, so the
    /// server must refuse it.
    MustRefuse,
    /// A classical key share, with the hybrid groups of the profile in the
    /// list. The server must select a hybrid or PQ group (the preference test).
    MustPreferHybrid,
    /// A group of the profile alone. Each result is fine: the server has the
    /// group, or it does not.
    Report,
}

fn cross_rule(group: &str, plan: &Plan, profiles: &Profiles) -> CrossRule {
    match profiles.class_of(group) {
        Some(GroupClass::Classical) if plan.refuse_classical => CrossRule::MustRefuse,
        Some(GroupClass::Classical) => CrossRule::MustPreferHybrid,
        _ => CrossRule::Report,
    }
}

/// Judges one cross-check handshake. `None`: the handshake gave its proof and
/// breaks nothing.
fn judge_cross(
    name: &str,
    rule: &CrossRule,
    handshake: &CrossHandshake,
    profiles: &Profiles,
) -> Option<Finding> {
    let group = &handshake.group;
    let negotiated = handshake.negotiated_group.as_deref().unwrap_or("none");
    let no_proof = || {
        Finding::Error(format!(
            "the cross-check for {group} gave no proof: {}",
            handshake.error.as_deref().unwrap_or("no reason")
        ))
    };
    match rule {
        CrossRule::MustRefuse if handshake.ok => Some(Finding::Failure(format!(
            "cross-check: the server completed a handshake with the classical group \
             {negotiated}; a classical handshake is not permitted by the profile {name}"
        ))),
        CrossRule::MustRefuse if handshake.refused => None,
        CrossRule::MustRefuse => Some(no_proof()),
        CrossRule::MustPreferHybrid if handshake.ok => match profiles.class_of(negotiated) {
            Some(GroupClass::Hybrid | GroupClass::Pq) => None,
            _ => Some(Finding::Failure(format!(
                "cross-check: the server does not prefer the hybrid groups: a client that \
                 offers them and sends a key share for {group} only gets the group {negotiated}"
            ))),
        },
        // The client offers hybrid groups also, so a refusal is not a result.
        CrossRule::MustPreferHybrid => Some(no_proof()),
        CrossRule::Report if handshake.ok || handshake.refused => None,
        CrossRule::Report => Some(no_proof()),
    }
}

/// Judges the leaf certificate of the main handshake (PRB-R18).
///
/// A certificate below `required` is a failure. With no requirement, a weak
/// certificate is a finding: public CAs issue such certificates by default.
/// It fails closed: a certificate that the probe did not read has no strength.
fn judge_cert(handshake: &TlsResult, required: Option<CertStrength>) -> Verdict {
    let describe_cert = || {
        format!(
            "key {}, signature {}",
            handshake.cert_key_algorithm.as_deref().unwrap_or("unknown"),
            handshake
                .cert_signature_algorithm
                .as_deref()
                .unwrap_or("unknown"),
        )
    };
    match (handshake.cert_strength, required) {
        (None, Some(required)) => Verdict::Failure(format!(
            "the probe read no leaf certificate, so it cannot prove the strength {required} \
             that --require-cert needs"
        )),
        (None, None) => Verdict::Refused,
        (Some(strength), Some(required)) if strength < required => Verdict::Failure(format!(
            "the certificate strength is {strength} ({}); --require-cert needs {required}",
            describe_cert()
        )),
        (Some(CertStrength::Weak), None) => Verdict::Finding(format!(
            "the certificate strength is weak ({}): the key or the hash is weak against the attacks of today (below RSA 3072 or P-384 with SHA-384)",
            describe_cert()
        )),
        (Some(_), _) => Verdict::Refused,
    }
}

/// The verdict on one fact that the profile does not permit: a handshake with
/// cipher suites outside the profile, or a certificate below the requirement.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// The fact is absent: the server refused the handshake with an alert, or
    /// the certificate is strong enough.
    Refused,
    /// The server completed it, and the profile or the user does not permit that.
    Failure(String),
    /// The server completed it, and the user accepts that (`--allow-aes128-tls13`).
    Finding(String),
    /// No proof.
    Error(String),
}

/// Judges a handshake that offers only cipher suites outside the profile.
/// `waiver` is true when the user and the profile accept a completed handshake.
fn judge_ciphers(name: &str, handshake: &TlsResult, waiver: bool) -> Verdict {
    let what = describe(handshake);
    if handshake.ok {
        let text = format!(
            "the server completed {what} with the cipher suite {} (TLS {}); \
             the profile {name} does not permit that suite",
            handshake.cipher_suite.as_deref().unwrap_or("none"),
            handshake.tls_version.as_deref().unwrap_or("none"),
        );
        return if waiver {
            Verdict::Finding(format!("{text}. Accepted by --allow-aes128-tls13"))
        } else {
            Verdict::Failure(text)
        };
    }
    if handshake.alert.is_some() {
        return Verdict::Refused;
    }
    Verdict::Error(format!(
        "{what} gave no proof that the server refuses it: {}",
        handshake.error.as_deref().unwrap_or("no reason")
    ))
}

fn owned(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_string()).collect()
}

/// Runs the handshakes that a profile needs and compares them with the profile.
///
/// An unknown profile is an error for the caller (a usage error in the CLI).
/// The check sets the modes, the cipher suites, and the TLS versions. The
/// normal handshakes offer only the cipher suites of the profile.
pub fn check(
    target: &Target,
    profile_name: &str,
    check_options: &CheckOptions,
    profiles: &Profiles,
) -> Result<CheckResult, CheckError> {
    let profile = profiles.profile(profile_name)?;
    let mut plan = plan(profile, profiles);
    // Check the tool first. A missing or old `openssl` stops the check.
    let cross_tool = match &check_options.cross_check {
        None => None,
        Some(program) => Some((
            program,
            cross::openssl_version(program, check_options.tls.timeout)
                .map_err(CheckError::CrossCheck)?,
        )),
    };
    let mut findings = Vec::new();
    let mut handshakes = Vec::new();
    let options = &TlsOptions {
        mode: Mode::Default,
        ciphers: Some(profile.ciphers.clone()),
        tls_versions: TlsVersions::Both,
        ..check_options.tls.clone()
    };

    let main_offer = match &plan.main_groups {
        None => Offer::Mode(Mode::Default),
        Some(groups) => Offer::Groups(PROFILE_GROUPS_MODE, groups.clone()),
    };
    let main = match &plan.main_groups {
        None => probe_tls(target, options, profiles),
        Some(_) => one_handshake(target, &main_offer, options, profiles),
    };
    findings.extend(judge_main(profile_name, profile, &plan, &main));
    // When the main handshake did not reach a TLS server, stop here.
    let reached = main.ok || main.alert.is_some();
    handshakes.push(main);

    if reached && plan.refuse_classical {
        let handshake = one_handshake(target, &Offer::Mode(Mode::ClassicalOnly), options, profiles);
        findings.extend(judge_refusal(
            profile_name,
            &handshake,
            "a classical handshake is not permitted by the profile",
        ));
        handshakes.push(handshake);
    }
    if reached && !plan.outside_groups.is_empty() {
        let handshake = one_handshake(
            target,
            &Offer::Groups(OUTSIDE_PROFILE_MODE, plan.outside_groups.clone()),
            options,
            profiles,
        );
        findings.extend(judge_refusal(
            profile_name,
            &handshake,
            "that group is not in the profile",
        ));
        handshakes.push(handshake);
    }

    let mut notes = Vec::new();
    if let Some(main) = handshakes.first().filter(|h| h.ok) {
        match judge_cert(main, check_options.require_cert) {
            Verdict::Failure(text) => findings.push(Finding::Failure(text)),
            Verdict::Finding(text) => notes.push(text),
            Verdict::Refused | Verdict::Error(_) => {}
        }
    }

    // Cipher policy (PRB-R17). Each handshake offers the groups of the main
    // handshake, and only cipher suites that the profile does not permit.
    let mut accepts_aes128 = None;
    if reached {
        // (mode, suites, versions, is it an AES-128 test, can the flag waive it)
        let mut tests: Vec<(&'static str, Vec<String>, TlsVersions, bool, bool)> = vec![(
            AES128_TLS13_MODE,
            owned(AES128_TLS13),
            TlsVersions::Tls13Only,
            true,
            check_options.allow_aes128_tls13 && profile.aes128_waiver,
        )];
        if profile.min_tls == "1.2" {
            tests.push((
                AES128_TLS12_MODE,
                owned(AES128_TLS12),
                TlsVersions::Tls12Only,
                true,
                false,
            ));
        }
        if profile.exclusive {
            // The suites of the probe that are not in the profile and not AES-128.
            let others: Vec<String> = offerable_ciphers()
                .into_iter()
                .filter(|c| !profile.ciphers.contains(c) && !c.contains("AES_128"))
                .collect();
            if !others.is_empty() {
                tests.push((
                    OUTSIDE_CIPHERS_MODE,
                    others,
                    TlsVersions::Both,
                    false,
                    false,
                ));
            }
        }
        let mut aes128 = Some(false);
        for (mode, suites, versions, is_aes128, waiver) in tests {
            let groups = match offer_names(&main_offer, profiles) {
                Ok(groups) => groups,
                Err(reason) => {
                    findings.push(Finding::Error(reason));
                    aes128 = None;
                    continue;
                }
            };
            let handshake = one_handshake(
                target,
                &Offer::Groups(mode, groups),
                &TlsOptions {
                    ciphers: Some(suites),
                    tls_versions: versions,
                    ..options.clone()
                },
                profiles,
            );
            match judge_ciphers(profile_name, &handshake, waiver) {
                Verdict::Refused => {}
                Verdict::Failure(text) => {
                    findings.push(Finding::Failure(text));
                    if is_aes128 {
                        aes128 = Some(true);
                    }
                }
                Verdict::Finding(text) => {
                    notes.push(text);
                    aes128 = Some(true);
                }
                Verdict::Error(text) => {
                    findings.push(Finding::Error(text));
                    if is_aes128 && aes128 == Some(false) {
                        aes128 = None;
                    }
                }
            }
            handshakes.push(handshake);
        }
        accepts_aes128 = aes128;
    }

    // Cross-check (PRB-R15): one `openssl s_client` handshake per group that
    // the probe cannot offer. A group leaves `not_tested` when its handshake
    // gave a proof.
    let mut cross_check = None;
    if let Some((program, tool)) = cross_tool {
        let mut results = Vec::new();
        if reached {
            let hybrids: Vec<String> = profile
                .tiers
                .iter()
                .flat_map(|t| &t.groups)
                .filter(|g| profiles.class_of(g) != Some(GroupClass::Classical))
                .cloned()
                .collect();
            let mut still_not_tested = Vec::new();
            for group in &plan.not_tested {
                let rule = cross_rule(group, &plan, profiles);
                let mut offer = vec![group.clone()];
                if rule == CrossRule::MustPreferHybrid {
                    offer.extend(hybrids.iter().cloned());
                }
                let handshake = cross::handshake(
                    program,
                    target,
                    options.sni.as_deref(),
                    &offer,
                    options.timeout,
                    profiles,
                );
                match judge_cross(profile_name, &rule, &handshake, profiles) {
                    None => {}
                    Some(Finding::Error(text)) => {
                        still_not_tested.push(group.clone());
                        findings.push(Finding::Error(text));
                    }
                    Some(failure) => findings.push(failure),
                }
                results.push(handshake);
            }
            plan.not_tested = still_not_tested;
        }
        cross_check = Some(CrossCheck {
            tool,
            handshakes: results,
        });
    }

    let mut failures = Vec::new();
    let mut error = None;
    for finding in findings {
        match finding {
            Finding::Failure(text) => failures.push(text),
            Finding::Error(text) => {
                error.get_or_insert(text);
            }
        }
    }
    Ok(CheckResult {
        schema: RESULT_SCHEMA,
        target: target.to_string(),
        protocol: "tls",
        profile: profile_name.to_string(),
        pass: failures.is_empty() && error.is_none(),
        failures,
        findings: notes,
        error,
        accepts_aes128,
        not_tested: plan.not_tested,
        note: profile.note.clone(),
        cross_check,
        handshakes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::Preference;

    fn profiles() -> Profiles {
        Profiles::embedded().unwrap()
    }

    fn preference(prefers: Option<bool>, classical: &[&str]) -> Preference {
        Preference {
            server_prefers_hybrid: prefers,
            classical_groups: classical.iter().map(|g| g.to_string()).collect(),
            error: prefers.is_none().then(|| "timeout".to_string()),
            handshakes: Vec::new(),
        }
    }

    fn handshake(mode: &'static str, group: &str) -> TlsResult {
        TlsResult {
            schema: RESULT_SCHEMA,
            target: "t:1".into(),
            protocol: "tls",
            mode,
            ok: true,
            tls_version: Some("1.3".into()),
            negotiated_group: Some(group.into()),
            group_class: profiles().class_of(group),
            cipher_suite: Some("TLS_AES_256_GCM_SHA384".into()),
            hello_retry: Some(false),
            alert: None,
            offered_groups: vec![group.into()],
            offered_ciphers: vec![],
            cert_signature_algorithm: None,
            cert_signature_class: None,
            cert_key_algorithm: None,
            cert_key_bits: None,
            cert_key_class: None,
            cert_strength: Some(CertStrength::Classical),
            cert_chain: Vec::new(),
            cert_chain_signature_class: None,
            key_share: None,
            preference: (mode == "default").then(|| preference(Some(true), &[])),
            error: None,
            duration_ms: 1,
        }
    }

    fn failed(mode: &'static str, alert: Option<&str>) -> TlsResult {
        let mut h = handshake(mode, "X25519");
        h.ok = false;
        h.tls_version = None;
        h.negotiated_group = None;
        h.group_class = None;
        h.preference = None;
        h.alert = alert.map(str::to_string);
        h.error = Some("it failed".into());
        h
    }

    fn main_findings(name: &str, handshake: &TlsResult) -> Vec<Finding> {
        let p = profiles();
        let profile = p.profile(name).unwrap();
        judge_main(name, profile, &plan(profile, &p), handshake)
    }

    fn is_failure(findings: &[Finding], text: &str) -> bool {
        matches!(findings, [Finding::Failure(f)] if f.contains(text))
    }

    #[test]
    fn the_plan_of_each_profile() {
        let p = profiles();
        let compat = plan(p.profile("compat").unwrap(), &p);
        assert_eq!(compat.main_groups, None);
        assert!(!compat.refuse_classical);
        assert!(compat.outside_groups.is_empty());
        assert!(compat.not_tested.contains(&"secp521r1".to_string()));
        assert!(
            !compat
                .not_tested
                .contains(&"SecP384r1MLKEM1024".to_string())
        );

        let pq = plan(p.profile("pq-required").unwrap(), &p);
        assert_eq!(pq.main_groups, None);
        assert!(pq.refuse_classical);
        assert!(pq.outside_groups.is_empty());
        assert_eq!(pq.profile_not_tested, ["SecP384r1MLKEM1024"]);

        let cnsa = plan(p.profile("cnsa").unwrap(), &p);
        assert_eq!(cnsa.main_groups, Some(vec!["MLKEM1024".to_string()]));
        assert!(cnsa.refuse_classical);
        assert_eq!(
            cnsa.outside_groups,
            ["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"]
        );
        assert_eq!(cnsa.not_tested[0], "SecP384r1MLKEM1024");
    }

    #[test]
    fn not_tested_never_holds_a_group_that_the_probe_offers() {
        let p = profiles();
        for name in p.profile_names() {
            for group in plan(p.profile(name).unwrap(), &p).not_tested {
                assert!(
                    !offerable_groups().contains(&group.as_str()),
                    "{name}: {group}"
                );
            }
        }
    }

    #[test]
    fn a_hybrid_or_pq_main_handshake_passes() {
        assert!(main_findings("compat", &handshake("default", "X25519MLKEM768")).is_empty());
        assert!(main_findings("pq-required", &handshake("default", "X25519MLKEM768")).is_empty());
        assert!(main_findings("cnsa", &handshake(PROFILE_GROUPS_MODE, "MLKEM1024")).is_empty());
    }

    #[test]
    fn a_classical_main_handshake_fails_every_profile() {
        for name in ["compat", "pq-required"] {
            let findings = main_findings(name, &handshake("default", "secp384r1"));
            assert!(is_failure(&findings, "classical group secp384r1"), "{name}");
        }
    }

    #[test]
    fn a_group_with_no_class_fails() {
        let findings = main_findings("compat", &handshake("default", "0x9999"));
        assert!(is_failure(&findings, "no class"));
    }

    #[test]
    fn an_exclusive_profile_fails_a_group_outside_it() {
        let findings = main_findings("cnsa", &handshake(PROFILE_GROUPS_MODE, "X25519MLKEM768"));
        assert!(is_failure(&findings, "not in the profile"));
    }

    #[test]
    fn tls12_fails_a_profile_that_needs_tls13() {
        let mut h = handshake("default", "X25519MLKEM768");
        h.tls_version = Some("1.2".into());
        assert!(is_failure(&main_findings("pq-required", &h), "TLS 1.3"));
        assert!(main_findings("compat", &h).is_empty());
    }

    #[test]
    fn a_server_that_does_not_prefer_hybrid_fails() {
        let mut h = handshake("default", "X25519MLKEM768");
        h.preference = Some(preference(Some(false), &["secp384r1"]));
        assert!(is_failure(&main_findings("compat", &h), "secp384r1"));
    }

    #[test]
    fn a_preference_test_with_no_result_is_an_error_not_a_pass() {
        let mut h = handshake("default", "X25519MLKEM768");
        h.preference = Some(preference(None, &[]));
        assert!(matches!(
            main_findings("compat", &h)[..],
            [Finding::Error(_)]
        ));
        h.preference = None;
        assert!(matches!(
            main_findings("compat", &h)[..],
            [Finding::Error(_)]
        ));
    }

    #[test]
    fn a_refused_main_handshake_is_a_failure_and_names_the_limit() {
        let h = failed(PROFILE_GROUPS_MODE, Some("HandshakeFailure"));
        let findings = main_findings("cnsa", &h);
        assert!(is_failure(&findings, "cannot offer SecP384r1MLKEM1024"));
        let findings = main_findings("compat", &failed("default", Some("HandshakeFailure")));
        assert!(is_failure(&findings, "refused"));
    }

    #[test]
    fn a_main_handshake_with_no_answer_is_an_error() {
        let findings = main_findings("compat", &failed("default", None));
        assert!(matches!(findings[..], [Finding::Error(_)]));
    }

    #[test]
    fn a_refusal_needs_an_alert() {
        let refused = failed("classical-only", Some("HandshakeFailure"));
        assert_eq!(judge_refusal("pq-required", &refused, "rule"), None);
        // A timeout is not a refusal.
        let silent = failed("classical-only", None);
        assert!(matches!(
            judge_refusal("pq-required", &silent, "rule"),
            Some(Finding::Error(_))
        ));
        let completed = handshake("classical-only", "secp384r1");
        assert!(matches!(
            judge_refusal("pq-required", &completed, "rule"),
            Some(Finding::Failure(f)) if f.contains("secp384r1")
        ));
    }

    #[test]
    fn a_completed_handshake_with_a_cipher_outside_the_profile_fails() {
        let mut h = handshake(AES128_TLS13_MODE, "X25519MLKEM768");
        h.cipher_suite = Some("TLS_AES_128_GCM_SHA256".into());
        assert!(matches!(
            judge_ciphers("compat", &h, false),
            Verdict::Failure(f) if f.contains("TLS_AES_128_GCM_SHA256")
        ));
        // With the waiver it is a finding.
        assert!(matches!(
            judge_ciphers("compat", &h, true),
            Verdict::Finding(f) if f.contains("--allow-aes128-tls13")
        ));
    }

    #[test]
    fn a_cipher_refusal_needs_an_alert() {
        let refused = failed(AES128_TLS13_MODE, Some("HandshakeFailure"));
        assert_eq!(judge_ciphers("compat", &refused, false), Verdict::Refused);
        let silent = failed(AES128_TLS13_MODE, None);
        assert!(matches!(
            judge_ciphers("compat", &silent, true),
            Verdict::Error(_)
        ));
    }

    #[test]
    fn the_aes128_lists_hold_aes128_suites_that_the_probe_can_offer() {
        let offerable = offerable_ciphers();
        for name in AES128_TLS13.iter().chain(AES128_TLS12) {
            assert!(name.contains("AES_128"), "{name}");
            assert!(offerable.iter().any(|c| c == name), "{name}");
        }
        // Every AES-128 suite of the probe is in one of the two lists.
        for cipher in offerable.iter().filter(|c| c.contains("AES_128")) {
            assert!(
                AES128_TLS13.iter().chain(AES128_TLS12).any(|n| n == cipher),
                "{cipher}"
            );
        }
    }

    #[test]
    fn a_weak_certificate_is_a_finding_and_a_failure_with_require_cert() {
        use CertStrength::{Pq, Weak};
        let cert = |strength: Option<CertStrength>| {
            let mut h = handshake("default", "X25519MLKEM768");
            h.cert_strength = strength;
            h
        };
        assert!(matches!(
            judge_cert(&cert(Some(Weak)), None),
            Verdict::Finding(_)
        ));
        assert_eq!(
            judge_cert(&cert(Some(CertStrength::Classical)), None),
            Verdict::Refused
        );
        assert_eq!(judge_cert(&cert(Some(Pq)), None), Verdict::Refused);
        assert!(matches!(
            judge_cert(&cert(Some(Weak)), Some(CertStrength::Classical)),
            Verdict::Failure(f) if f.contains("weak") && f.contains("classical")
        ));
        assert_eq!(
            judge_cert(
                &cert(Some(CertStrength::Classical)),
                Some(CertStrength::Classical)
            ),
            Verdict::Refused
        );
        assert_eq!(
            judge_cert(&cert(Some(Pq)), Some(CertStrength::Classical)),
            Verdict::Refused
        );
        assert!(matches!(
            judge_cert(&cert(Some(CertStrength::Classical)), Some(Pq)),
            Verdict::Failure(_)
        ));
        assert_eq!(judge_cert(&cert(Some(Pq)), Some(Pq)), Verdict::Refused);
        // No certificate: a requirement cannot pass.
        assert!(matches!(
            judge_cert(&cert(None), Some(CertStrength::Classical)),
            Verdict::Failure(_)
        ));
        assert_eq!(judge_cert(&cert(None), None), Verdict::Refused);
    }

    fn cross(group: &str, negotiated: Option<&str>, refused: bool) -> CrossHandshake {
        CrossHandshake {
            group: group.into(),
            offered_groups: vec![group.into()],
            ok: negotiated.is_some(),
            negotiated_group: negotiated.map(str::to_string),
            refused,
            error: (negotiated.is_none() && !refused).then(|| "timeout".to_string()),
        }
    }

    #[test]
    fn cross_check_rules_per_profile() {
        let p = profiles();
        let rule =
            |name: &str, group: &str| cross_rule(group, &plan(p.profile(name).unwrap(), &p), &p);
        assert_eq!(rule("pq-required", "secp521r1"), CrossRule::MustRefuse);
        assert_eq!(rule("cnsa", "ffdhe2048"), CrossRule::MustRefuse);
        assert_eq!(rule("compat", "secp521r1"), CrossRule::MustPreferHybrid);
        assert_eq!(rule("cnsa", "SecP384r1MLKEM1024"), CrossRule::Report);
        assert_eq!(rule("pq-required", "SecP384r1MLKEM1024"), CrossRule::Report);
    }

    #[test]
    fn a_classical_group_from_the_cross_check_fails_pq_required() {
        let p = profiles();
        let judge = |rule: CrossRule, h: CrossHandshake| judge_cross("pq-required", &rule, &h, &p);
        assert!(matches!(
            judge(CrossRule::MustRefuse, cross("secp521r1", Some("secp521r1"), false)),
            Some(Finding::Failure(f)) if f.contains("secp521r1")
        ));
        assert_eq!(
            judge(CrossRule::MustRefuse, cross("secp521r1", None, true)),
            None
        );
        // No answer is not a refusal.
        assert!(matches!(
            judge(CrossRule::MustRefuse, cross("secp521r1", None, false)),
            Some(Finding::Error(_))
        ));
    }

    #[test]
    fn the_cross_check_preference_rule() {
        let p = profiles();
        let judge = |h: CrossHandshake| judge_cross("compat", &CrossRule::MustPreferHybrid, &h, &p);
        assert_eq!(
            judge(cross("secp521r1", Some("X25519MLKEM768"), false)),
            None
        );
        assert!(matches!(
            judge(cross("secp521r1", Some("secp521r1"), false)),
            Some(Finding::Failure(_))
        ));
        // A group with no class is not a pass.
        assert!(matches!(
            judge(cross("secp521r1", Some("brainpoolP256r1"), false)),
            Some(Finding::Failure(_))
        ));
        assert!(matches!(
            judge(cross("secp521r1", None, true)),
            Some(Finding::Error(_))
        ));
    }

    #[test]
    fn a_profile_group_from_the_cross_check_is_reported_only() {
        let p = profiles();
        let judge = |h: CrossHandshake| judge_cross("cnsa", &CrossRule::Report, &h, &p);
        assert_eq!(
            judge(cross(
                "SecP384r1MLKEM1024",
                Some("SecP384r1MLKEM1024"),
                false
            )),
            None
        );
        assert_eq!(judge(cross("SecP384r1MLKEM1024", None, true)), None);
        assert!(matches!(
            judge(cross("SecP384r1MLKEM1024", None, false)),
            Some(Finding::Error(_))
        ));
    }

    #[test]
    fn exit_codes() {
        let mut r = CheckResult {
            schema: 1,
            target: "t:1".into(),
            protocol: "tls",
            profile: "compat".into(),
            pass: true,
            failures: vec![],
            findings: vec![],
            error: None,
            accepts_aes128: None,
            not_tested: vec![],
            note: None,
            cross_check: None,
            handshakes: vec![],
        };
        assert_eq!(r.exit_code(), 0);
        r.pass = false;
        r.error = Some("timeout".into());
        assert_eq!(r.exit_code(), 2);
        // A proven failure takes priority over an error.
        r.failures.push("x".into());
        assert_eq!(r.exit_code(), 1);
        // No pass, no failure, no error: still not a success.
        r.failures.clear();
        r.error = None;
        assert_eq!(r.exit_code(), 2);
    }

    /// The field names of a serialized value, in order.
    fn keys(value: &serde_json::Value) -> Vec<String> {
        value.as_object().unwrap().keys().cloned().collect()
    }

    /// PRB-R5: the result types and the published schema hold the same fields.
    #[test]
    fn the_result_types_match_the_published_schema() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../schemas/probe-result-v1.schema.json"))
                .unwrap();
        let fields = |name: &str| {
            let def = &schema["$defs"][name];
            assert_eq!(def["additionalProperties"], false, "{name}");
            let mut required: Vec<String> = def["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            let mut properties = keys(&def["properties"]);
            required.sort();
            properties.sort();
            assert_eq!(required, properties, "{name}: every field is required");
            properties
        };
        let sorted = |value: &serde_json::Value| {
            let mut list = keys(value);
            list.sort();
            list
        };

        let tls = handshake("default", "X25519MLKEM768");
        let tls_json = serde_json::to_value(&tls).unwrap();
        assert_eq!(sorted(&tls_json), fields("tls"));
        assert_eq!(sorted(&tls_json["preference"]), fields("preference"));
        assert_eq!(
            schema["$defs"]["tls"]["properties"]["schema"]["const"],
            RESULT_SCHEMA
        );

        let check = CheckResult {
            schema: RESULT_SCHEMA,
            target: "t:1".into(),
            protocol: "tls",
            profile: "compat".into(),
            pass: true,
            failures: vec![],
            findings: vec![],
            error: None,
            accepts_aes128: Some(false),
            not_tested: vec![],
            note: None,
            cross_check: Some(CrossCheck {
                tool: "OpenSSL 3.5.9".into(),
                handshakes: vec![cross("secp521r1", None, true)],
            }),
            handshakes: vec![tls],
        };
        let check_json = serde_json::to_value(&check).unwrap();
        assert_eq!(sorted(&check_json), fields("check"));
        assert_eq!(sorted(&check_json["cross_check"]), fields("cross_check"));
        assert_eq!(
            sorted(&check_json["cross_check"]["handshakes"][0]),
            fields("cross_handshake")
        );
        assert_eq!(
            schema["$defs"]["check"]["properties"]["schema"]["const"],
            RESULT_SCHEMA
        );
    }

    #[test]
    fn an_unknown_profile_is_an_error() {
        let target = Target::parse("127.0.0.1:1").unwrap();
        assert!(
            check(
                &target,
                "no-such-profile",
                &CheckOptions::default(),
                &profiles()
            )
            .is_err()
        );
    }
}
