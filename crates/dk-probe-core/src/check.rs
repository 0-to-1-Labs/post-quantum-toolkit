//! `check`: compare handshake results with a profile.
//!
//! M1 holds the minimal `compat` check (PRB-R7). M2.5 adds the other profiles,
//! the other modes, and the `not_tested` list.

use dk_profiles::{GroupClass, ProfileError, Profiles};
use serde::Serialize;

use crate::RESULT_SCHEMA;
use crate::target::Target;
#[cfg(test)]
use crate::tls::Preference;
use crate::tls::{Mode, TlsOptions, TlsResult, probe_tls};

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
    /// True only when every handshake completed and none broke the profile.
    pub pass: bool,
    /// One plain sentence per policy failure.
    pub failures: Vec<String>,
    /// The reason, when a handshake did not complete.
    pub error: Option<String>,
    /// The handshakes that the check made.
    pub handshakes: Vec<TlsResult>,
}

impl CheckResult {
    /// The process exit code: 0 pass, 1 policy failure, 2 connection or protocol error.
    pub fn exit_code(&self) -> u8 {
        if self.pass {
            0
        } else if self.error.is_some() {
            2
        } else {
            1
        }
    }
}

/// The policy decision for one `default` mode handshake under `compat`.
///
/// The check fails closed: only a hybrid or PQ class passes. A classical
/// group fails (PRB-R7), and so does a group with no class. A server that
/// takes a classical key share from a client that offers a hybrid group
/// fails also (PRB-R13).
fn compat_failures(handshake: &TlsResult) -> Vec<String> {
    let group = handshake.negotiated_group.as_deref().unwrap_or("none");
    match handshake.group_class {
        Some(GroupClass::Hybrid | GroupClass::Pq) => {}
        Some(GroupClass::Classical) => {
            return vec![format!(
                "the default handshake negotiated the classical group {group}; \
                 the compat profile needs a hybrid group for a client that offers one"
            )];
        }
        None => {
            return vec![format!(
                "the default handshake negotiated the group {group}, which has no class in profiles.toml"
            )];
        }
    }
    match &handshake.preference {
        Some(preference) if preference.server_prefers_hybrid == Some(false) => vec![format!(
            "the server does not prefer the hybrid groups: a client that offers them and sends \
             a key share for {} only gets that classical group. \
             On an OpenSSL server, put `/` between the hybrid tier and the fallback tier",
            preference.classical_groups.join(" or ")
        )],
        _ => Vec::new(),
    }
}

/// The reason why the preference test of a hybrid or PQ handshake proved nothing.
///
/// `None` when the test gave a result. The check fails closed: a missing test
/// is an error, not a pass.
fn preference_error(handshake: &TlsResult) -> Option<String> {
    if !matches!(
        handshake.group_class,
        Some(GroupClass::Hybrid | GroupClass::Pq)
    ) {
        return None;
    }
    match &handshake.preference {
        None => Some("the preference test did not run".to_string()),
        Some(preference) if preference.server_prefers_hybrid.is_none() => Some(format!(
            "the preference test gave no result: {}",
            preference.error.as_deref().unwrap_or("no reason")
        )),
        Some(_) => None,
    }
}

/// Runs the handshakes that a profile needs and compares them with the profile.
///
/// An unknown profile is an error for the caller (a usage error in the CLI).
pub fn check(
    target: &Target,
    profile: &str,
    options: &TlsOptions,
    profiles: &Profiles,
) -> Result<CheckResult, ProfileError> {
    profiles.profile(profile)?;
    if profile != "compat" {
        // Fail closed: a profile in the data file with no check logic never passes.
        return Err(ProfileError::Refused(format!(
            "this build has no check for the profile {profile}"
        )));
    }
    // The check sets the mode. The caller sets the timeout only.
    let options = TlsOptions {
        mode: Mode::Default,
        timeout: options.timeout,
    };
    let handshake = probe_tls(target, &options, profiles);
    let mut result = CheckResult {
        schema: RESULT_SCHEMA,
        target: target.to_string(),
        protocol: "tls",
        profile: profile.to_string(),
        pass: false,
        failures: Vec::new(),
        error: None,
        handshakes: Vec::new(),
    };
    if handshake.ok {
        result.failures = compat_failures(&handshake);
        if result.failures.is_empty() {
            result.error = preference_error(&handshake);
        }
        result.pass = result.failures.is_empty() && result.error.is_none();
    } else {
        result.error = handshake.error.clone();
    }
    result.handshakes.push(handshake);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preference(prefers: Option<bool>, classical: &[&str]) -> Preference {
        Preference {
            server_prefers_hybrid: prefers,
            classical_groups: classical.iter().map(|g| g.to_string()).collect(),
            error: prefers.is_none().then(|| "timeout".to_string()),
            handshakes: Vec::new(),
        }
    }

    fn handshake(group: &str, class: Option<GroupClass>) -> TlsResult {
        TlsResult {
            schema: RESULT_SCHEMA,
            target: "t:1".into(),
            protocol: "tls",
            mode: "default",
            ok: true,
            tls_version: Some("1.3".into()),
            negotiated_group: Some(group.into()),
            group_class: class,
            cipher_suite: Some("TLS_AES_256_GCM_SHA384".into()),
            hello_retry: Some(false),
            cert_signature_algorithm: None,
            cert_signature_class: None,
            cert_key_algorithm: None,
            cert_key_bits: None,
            cert_key_class: None,
            key_share: None,
            preference: Some(preference(Some(true), &[])),
            error: None,
            duration_ms: 1,
        }
    }

    #[test]
    fn compat_passes_hybrid_and_pq() {
        assert!(compat_failures(&handshake("X25519MLKEM768", Some(GroupClass::Hybrid))).is_empty());
        assert!(compat_failures(&handshake("MLKEM1024", Some(GroupClass::Pq))).is_empty());
    }

    #[test]
    fn compat_fails_classical() {
        let failures = compat_failures(&handshake("secp384r1", Some(GroupClass::Classical)));
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("secp384r1"));
    }

    #[test]
    fn compat_fails_a_server_that_does_not_prefer_hybrid() {
        let mut h = handshake("X25519MLKEM768", Some(GroupClass::Hybrid));
        h.preference = Some(preference(Some(false), &["secp384r1"]));
        let failures = compat_failures(&h);
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("secp384r1"));
        assert!(preference_error(&h).is_none());
    }

    #[test]
    fn a_preference_test_with_no_result_is_an_error_not_a_pass() {
        let mut h = handshake("X25519MLKEM768", Some(GroupClass::Hybrid));
        assert!(preference_error(&h).is_none());
        h.preference = Some(preference(None, &[]));
        assert!(compat_failures(&h).is_empty());
        assert!(preference_error(&h).unwrap().contains("timeout"));
        h.preference = None;
        assert!(preference_error(&h).is_some());
    }

    #[test]
    fn compat_fails_a_group_with_no_class() {
        assert_eq!(compat_failures(&handshake("0x9999", None)).len(), 1);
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
            error: None,
            handshakes: vec![],
        };
        assert_eq!(r.exit_code(), 0);
        r.pass = false;
        r.failures.push("x".into());
        assert_eq!(r.exit_code(), 1);
        r.failures.clear();
        r.error = Some("timeout".into());
        assert_eq!(r.exit_code(), 2);
    }

    #[test]
    fn an_unknown_profile_is_an_error() {
        let profiles = Profiles::embedded().unwrap();
        let target = Target::parse("127.0.0.1:1").unwrap();
        assert!(
            check(
                &target,
                "no-such-profile",
                &TlsOptions::default(),
                &profiles
            )
            .is_err()
        );
    }
}
