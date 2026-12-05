//! Reads `profiles.toml`: profiles, tiers, and group classes.
//!
//! The file is the one source for group lists (`specs/00-context.md` section 6).
//! This crate does no cryptography.

pub mod names;

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

/// The copy of `profiles.toml` that the build embeds.
const EMBEDDED: &str = include_str!("../../../profiles.toml");

/// The schema version of `profiles.toml` that this crate reads.
pub const SCHEMA: u32 = 1;

/// The class of a TLS group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupClass {
    /// A classical and a PQ algorithm together.
    Hybrid,
    /// A PQ algorithm alone.
    Pq,
    /// An elliptic curve or finite-field group.
    Classical,
}

impl GroupClass {
    /// The lower-case name, as in `profiles.toml` and in the probe JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            GroupClass::Hybrid => "hybrid",
            GroupClass::Pq => "pq",
            GroupClass::Classical => "classical",
        }
    }
}

impl fmt::Display for GroupClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupInfo {
    class: GroupClass,
    /// Other spellings of the group name, as proxies log them.
    #[serde(default)]
    aliases: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CipherInfo {
    /// The protocol version: `"1.2"` or `"1.3"`.
    tls: String,
    /// The OpenSSL name, when it differs from the IANA name.
    openssl: Option<String>,
}

/// The spelling of a TLS 1.2 cipher suite in a server config.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CipherNames {
    /// OpenSSL names, for example `ECDHE-RSA-AES256-GCM-SHA384`.
    Openssl,
    /// IANA names, for example `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`.
    Iana,
}

/// What one proxy supports, and how it spells a group.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// True when the group list takes the OpenSSL `/` tuple separator.
    #[serde(default)]
    pub tiers: bool,
    /// False when no setting changes the TLS 1.3 cipher suites.
    #[serde(default = "yes")]
    pub tls13_ciphers: bool,
    /// The spelling of a TLS 1.2 cipher suite.
    pub cipher_names: CipherNames,
    /// Canonical group name to the server's spelling. `None`: the server
    /// supports every group and uses the canonical spelling.
    #[serde(default)]
    pub groups: Option<BTreeMap<String, String>>,
    /// The signature algorithms that the server offers to a backend, by its own
    /// names (IMG-R39). Empty: the server needs no list.
    #[serde(default)]
    pub backend_signature_algorithms: Vec<String>,
}

impl Server {
    /// The server's spelling of a group, or `None` when the server does not support it.
    pub fn spell<'a>(&'a self, canonical: &'a str) -> Option<&'a str> {
        match &self.groups {
            None => Some(canonical),
            Some(table) => table.get(canonical).map(String::as_str),
        }
    }
}

/// The thresholds for the `classical` certificate strength.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertStrengthRules {
    /// The smallest RSA modulus, in bits, that counts as `classical`.
    pub rsa_classical_min_bits: u32,
    /// The ECDSA curves that count as `classical`, by NIST name.
    pub ecdsa_classical_curves: Vec<String>,
    /// The classical signature algorithms that count as `classical`, by OpenSSL name.
    pub classical_signatures: Vec<String>,
}

/// The SSH client whose negotiation the probe predicts.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshRules {
    /// The client name and version, for example `OpenSSH 10.3`.
    pub client: String,
    /// The default key exchange list of that client, in preference order.
    pub client_kex: Vec<String>,
    /// The key exchange algorithms that are hybrid.
    pub hybrid_kex: Vec<String>,
    /// The host key algorithms that combine a PQ and a classical signature.
    pub hybrid_host_keys: Vec<String>,
    /// The host key algorithms that are classical signatures.
    pub classical_host_keys: Vec<String>,
}

impl SshRules {
    /// The class of a key exchange algorithm. `None` for an algorithm that
    /// the client list does not hold: the probe does not guess.
    pub fn kex_class(&self, algorithm: &str) -> Option<GroupClass> {
        if self.hybrid_kex.iter().any(|a| a == algorithm) {
            Some(GroupClass::Hybrid)
        } else if self.client_kex.iter().any(|a| a == algorithm) {
            Some(GroupClass::Classical)
        } else {
            None
        }
    }

    /// The class of a host key algorithm: `hybrid`, `classical`, or `unknown`
    /// for a name that the table does not hold. The probe does not guess.
    pub fn host_key_class(&self, algorithm: &str) -> &'static str {
        if self.hybrid_host_keys.iter().any(|a| a == algorithm) {
            "hybrid"
        } else if self.classical_host_keys.iter().any(|a| a == algorithm) {
            "classical"
        } else {
            "unknown"
        }
    }

    /// The algorithm that the client negotiates with a server: the first
    /// client algorithm that the server lists also (RFC 4253, section 7.1).
    pub fn predict<'a>(&'a self, server_kex: &[String]) -> Option<&'a str> {
        self.client_kex
            .iter()
            .find(|a| server_kex.contains(a))
            .map(String::as_str)
    }
}

fn yes() -> bool {
    true
}

/// One tier of a profile: an ordered group list.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier {
    /// The tier name, for messages.
    pub name: String,
    /// The groups, in preference order.
    pub groups: Vec<String>,
    /// True when a user can replace this tier (the classical fallback list).
    #[serde(default)]
    pub setting: bool,
}

/// A named policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The minimum TLS version: `"1.2"` or `"1.3"`.
    pub min_tls: String,
    /// True when a server must refuse every group that is not in the profile.
    #[serde(default)]
    pub exclusive: bool,
    /// A limit that every tool prints with a result for this profile.
    #[serde(default)]
    pub note: Option<String>,
    /// The cipher suites, by IANA name, in preference order.
    pub ciphers: Vec<String>,
    /// True when a user can accept an AES-128 handshake in TLS 1.3 as a
    /// finding (`--allow-aes128-tls13`). False makes it a failure always.
    #[serde(default = "yes")]
    pub aes128_waiver: bool,
    /// The tiers, in preference order. Tier 1 never holds a classical group.
    pub tiers: Vec<Tier>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schema: u32,
    data_date: String,
    groups: BTreeMap<String, GroupInfo>,
    ciphers: BTreeMap<String, CipherInfo>,
    cert_strength: CertStrengthRules,
    ssh: SshRules,
    #[serde(default)]
    servers: BTreeMap<String, Server>,
    profiles: BTreeMap<String, Profile>,
}

/// An error in `profiles.toml` or in a request against it.
#[derive(Debug, PartialEq, Eq)]
pub enum ProfileError {
    /// The file does not parse, or it breaks a rule.
    Invalid(String),
    /// The profile name is not in the file.
    UnknownProfile(String),
    /// A group name is not in the class table.
    UnknownGroup(String),
    /// The request breaks a policy rule.
    Refused(String),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProfileError::Invalid(m) => write!(f, "profiles.toml is not valid: {m}"),
            ProfileError::UnknownProfile(p) => write!(f, "unknown profile: {p}"),
            ProfileError::UnknownGroup(g) => write!(f, "unknown group: {g}"),
            ProfileError::Refused(m) => write!(f, "refused: {m}"),
        }
    }
}

impl std::error::Error for ProfileError {}

/// The loaded and validated data.
#[derive(Clone, Debug)]
pub struct Profiles {
    data_date: String,
    groups: BTreeMap<String, GroupInfo>,
    ciphers: BTreeMap<String, CipherInfo>,
    cert_strength: CertStrengthRules,
    ssh: SshRules,
    servers: BTreeMap<String, Server>,
    profiles: BTreeMap<String, Profile>,
    /// Lower-case spelling to canonical name, for every name and alias.
    spellings: BTreeMap<String, String>,
}

impl Profiles {
    /// Loads the embedded `profiles.toml`.
    pub fn embedded() -> Result<Self, ProfileError> {
        Self::from_toml_str(EMBEDDED)
    }

    /// Loads and validates a `profiles.toml` text.
    pub fn from_toml_str(text: &str) -> Result<Self, ProfileError> {
        let file: File = toml::from_str(text).map_err(|e| ProfileError::Invalid(e.to_string()))?;
        if file.schema != SCHEMA {
            return Err(ProfileError::Invalid(format!(
                "schema {} is not supported; this build reads schema {SCHEMA}",
                file.schema
            )));
        }
        let spellings = spellings(&file.groups)?;
        let loaded = Profiles {
            data_date: file.data_date,
            groups: file.groups,
            ciphers: file.ciphers,
            cert_strength: file.cert_strength,
            ssh: file.ssh,
            servers: file.servers,
            profiles: file.profiles,
            spellings,
        };
        if loaded.ssh.client_kex.is_empty() {
            return Err(ProfileError::Invalid(
                "ssh: client_kex is empty".to_string(),
            ));
        }
        if let Some(stray) = loaded
            .ssh
            .hybrid_kex
            .iter()
            .find(|a| !loaded.ssh.client_kex.contains(a))
        {
            return Err(ProfileError::Invalid(format!(
                "ssh: the hybrid algorithm {stray} is not in client_kex"
            )));
        }
        for (name, info) in &loaded.ciphers {
            if info.tls != "1.2" && info.tls != "1.3" {
                return Err(ProfileError::Invalid(format!(
                    "cipher {name}: tls must be \"1.2\" or \"1.3\""
                )));
            }
            // A weak suite never enters the table, whatever a profile says.
            let weak = ["AES_128", "_CBC_", "_SHA\0", "RC4", "3DES", "NULL"];
            let padded = format!("{name}\0");
            if weak.iter().any(|w| padded.contains(w)) {
                return Err(ProfileError::Invalid(format!(
                    "cipher {name} is AES-128, CBC, SHA-1, or weaker; no profile permits it"
                )));
            }
        }
        for (name, server) in &loaded.servers {
            for group in server.groups.iter().flat_map(BTreeMap::keys) {
                if !loaded.groups.contains_key(group) {
                    return Err(ProfileError::Invalid(format!(
                        "server {name}: {group} is not a canonical group name"
                    )));
                }
            }
        }
        for (name, profile) in &loaded.profiles {
            loaded.validate_profile(name, profile)?;
        }
        Ok(loaded)
    }

    fn validate_profile(&self, name: &str, profile: &Profile) -> Result<(), ProfileError> {
        if profile.min_tls != "1.2" && profile.min_tls != "1.3" {
            return Err(ProfileError::Invalid(format!(
                "profile {name}: min_tls must be \"1.2\" or \"1.3\""
            )));
        }
        let first = profile
            .tiers
            .first()
            .ok_or_else(|| ProfileError::Invalid(format!("profile {name}: no tiers")))?;
        if first.groups.is_empty() {
            return Err(ProfileError::Invalid(format!(
                "profile {name}: tier 1 is empty"
            )));
        }
        if first.setting {
            return Err(ProfileError::Invalid(format!(
                "profile {name}: tier 1 cannot be a setting"
            )));
        }
        if !profile
            .ciphers
            .iter()
            .any(|c| self.ciphers.get(c).is_some_and(|info| info.tls == "1.3"))
        {
            return Err(ProfileError::Invalid(format!(
                "profile {name}: no TLS 1.3 cipher suite"
            )));
        }
        for cipher in &profile.ciphers {
            let info = self.ciphers.get(cipher).ok_or_else(|| {
                ProfileError::Invalid(format!(
                    "profile {name}: cipher {cipher} is not in the cipher table"
                ))
            })?;
            if profile.min_tls == "1.3" && info.tls != "1.3" {
                return Err(ProfileError::Invalid(format!(
                    "profile {name}: {cipher} is a TLS 1.2 suite, and the profile needs TLS 1.3"
                )));
            }
        }
        if profile.exclusive && self.allows_classical(profile) {
            return Err(ProfileError::Invalid(format!(
                "profile {name}: an exclusive profile cannot hold a classical group or a setting tier"
            )));
        }
        for (index, tier) in profile.tiers.iter().enumerate() {
            for group in &tier.groups {
                let class = self.class_of(group).ok_or_else(|| {
                    ProfileError::Invalid(format!("profile {name}: group {group} has no class"))
                })?;
                if index == 0 && class == GroupClass::Classical {
                    return Err(ProfileError::Invalid(format!(
                        "profile {name}: tier 1 holds the classical group {group}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// The data date of the file.
    pub fn data_date(&self) -> &str {
        &self.data_date
    }

    /// The class of a group, by canonical name. `None` for an unknown name.
    pub fn class_of(&self, group: &str) -> Option<GroupClass> {
        self.groups.get(group).map(|g| g.class)
    }

    /// The canonical name of a group, from any spelling in the alias table.
    ///
    /// The match ignores case: `P-384`, `SECP384R1`, and `secp384r1` give
    /// `secp384r1`. `None` for a spelling that is not in the table.
    pub fn canonical(&self, spelling: &str) -> Option<&str> {
        self.spellings
            .get(&spelling.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// The canonical names of all groups of one class, in name order.
    pub fn groups_of(&self, class: GroupClass) -> Vec<&str> {
        self.groups
            .iter()
            .filter(|(_, info)| info.class == class)
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// True when the profile permits a classical handshake: it holds a
    /// classical group, or a tier that a user can replace with classical groups.
    pub fn allows_classical(&self, profile: &Profile) -> bool {
        profile.tiers.iter().any(|tier| {
            tier.setting
                || tier
                    .groups
                    .iter()
                    .any(|g| self.class_of(g) == Some(GroupClass::Classical))
        })
    }

    /// The cipher suites of a profile for one protocol version, in OpenSSL
    /// syntax: names joined with `:`. `version` is `"1.3"` or `"1.2"`.
    ///
    /// The TLS 1.3 list is for `Ciphersuites`; the TLS 1.2 list is for the
    /// cipher string. The TLS 1.2 list is empty for a profile that needs TLS 1.3.
    pub fn openssl_ciphers(&self, profile: &str, version: &str) -> Result<String, ProfileError> {
        let mut names = Vec::new();
        for cipher in &self.profile(profile)?.ciphers {
            // `validate_profile` proved that the table holds every cipher.
            if let Some(info) = self.ciphers.get(cipher)
                && info.tls == version
            {
                names.push(info.openssl.as_deref().unwrap_or(cipher));
            }
        }
        Ok(names.join(":"))
    }

    /// The SSH client data.
    pub fn ssh(&self) -> &SshRules {
        &self.ssh
    }

    /// The thresholds for the `classical` certificate strength.
    pub fn cert_strength(&self) -> &CertStrengthRules {
        &self.cert_strength
    }

    /// A profile by name.
    pub fn profile(&self, name: &str) -> Result<&Profile, ProfileError> {
        self.profiles
            .get(name)
            .ok_or_else(|| ProfileError::UnknownProfile(name.to_string()))
    }

    /// One server by name.
    pub fn server(&self, name: &str) -> Result<&Server, ProfileError> {
        self.servers.get(name).ok_or_else(|| {
            let known: Vec<&str> = self.servers.keys().map(String::as_str).collect();
            ProfileError::Refused(format!(
                "unknown server: {name}. The servers are: {}",
                known.join(", ")
            ))
        })
    }

    /// Refuses a profile that the server cannot enforce.
    fn check_server(&self, profile: &str, server: &str) -> Result<&Server, ProfileError> {
        let data = self.server(server)?;
        if !data.tls13_ciphers && !self.profile(profile)?.aes128_waiver {
            return Err(ProfileError::Refused(format!(
                "the server {server} cannot limit the TLS 1.3 cipher suites, \
                 and the profile {profile} permits no AES-128 suite"
            )));
        }
        Ok(data)
    }

    /// The classical groups in the resolved list of a profile, by canonical name.
    pub fn classical_groups(
        &self,
        profile: &str,
        fallback: Option<&[String]>,
    ) -> Result<Vec<String>, ProfileError> {
        Ok(self
            .resolved_tiers(profile, fallback)?
            .into_iter()
            .flatten()
            .filter(|g| self.class_of(g) == Some(GroupClass::Classical))
            .filter_map(|g| self.canonical(&g).map(str::to_string))
            .collect())
    }

    /// The group list of a profile in the spelling of one server.
    ///
    /// A group that the server does not support is omitted. The first tier
    /// must keep one group or more. `first_tier` prints that tier only.
    /// A server with no tuple syntax gets `:` between all groups.
    pub fn server_groups(
        &self,
        profile: &str,
        server: &str,
        fallback: Option<&[String]>,
        first_tier: bool,
    ) -> Result<String, ProfileError> {
        let data = self.check_server(profile, server)?;
        let spell = |group: &str| self.canonical(group).and_then(|c| data.spell(c));
        // An unknown name goes to `resolved_tiers`, which names it.
        if let Some(group) = fallback
            .unwrap_or_default()
            .iter()
            .find(|g| self.canonical(g).is_some() && spell(g).is_none())
        {
            return Err(ProfileError::Refused(format!(
                "the server {server} does not support the group {group}"
            )));
        }
        let tiers = self.resolved_tiers(profile, fallback)?;
        let mut spelled: Vec<String> = Vec::new();
        for (index, tier) in tiers.iter().enumerate() {
            let names: Vec<&str> = tier.iter().filter_map(|g| spell(g)).collect();
            if index == 0 && names.is_empty() {
                return Err(ProfileError::Refused(format!(
                    "the server {server} supports no group of the first tier of the profile \
                     {profile} ({})",
                    tier.join(", ")
                )));
            }
            if !names.is_empty() {
                spelled.push(names.join(":"));
            }
            if first_tier {
                break;
            }
        }
        Ok(spelled.join(if data.tiers { "/" } else { ":" }))
    }

    /// The cipher suites of a profile for one TLS version, in the spelling of one server.
    pub fn server_ciphers(
        &self,
        profile: &str,
        server: &str,
        version: &str,
    ) -> Result<String, ProfileError> {
        let data = self.check_server(profile, server)?;
        if data.cipher_names == CipherNames::Openssl {
            return self.openssl_ciphers(profile, version);
        }
        let names: Vec<&str> = self
            .profile(profile)?
            .ciphers
            .iter()
            .filter(|c| self.ciphers.get(*c).is_some_and(|info| info.tls == version))
            .map(String::as_str)
            .collect();
        Ok(names.join(":"))
    }

    /// The signature algorithms that a server offers to a backend, in its own
    /// spelling, with `:` between them (IMG-R39). Empty for a server that
    /// needs no list. The profile must be one that the server can apply.
    pub fn server_backend_sigalgs(
        &self,
        profile: &str,
        server: &str,
    ) -> Result<String, ProfileError> {
        let data = self.check_server(profile, server)?;
        Ok(data.backend_signature_algorithms.join(":"))
    }

    /// The profile names in the file.
    pub fn profile_names(&self) -> Vec<&str> {
        self.profiles.keys().map(String::as_str).collect()
    }

    /// The tiers of a profile after the fallback override.
    ///
    /// `fallback` replaces each tier that is a setting. An empty list removes
    /// the tier. Each name must be a known classical group. Tier 1 never
    /// changes, so an override cannot remove the hybrid groups.
    pub fn resolved_tiers(
        &self,
        profile: &str,
        fallback: Option<&[String]>,
    ) -> Result<Vec<Vec<String>>, ProfileError> {
        let profile_data = self.profile(profile)?;
        if let Some(list) = fallback {
            if !profile_data.tiers.iter().any(|t| t.setting) {
                return Err(ProfileError::Refused(format!(
                    "profile {profile} has no fallback tier to override"
                )));
            }
            for group in list {
                match self.class_of(group) {
                    None => return Err(ProfileError::UnknownGroup(group.clone())),
                    Some(GroupClass::Classical) => {}
                    Some(class) => {
                        return Err(ProfileError::Refused(format!(
                            "the fallback list takes classical groups only; {group} is {class}"
                        )));
                    }
                }
            }
        }
        let mut tiers = Vec::new();
        for tier in &profile_data.tiers {
            let groups = match (tier.setting, fallback) {
                (true, Some(list)) => list.to_vec(),
                _ => tier.groups.clone(),
            };
            if !groups.is_empty() {
                tiers.push(groups);
            }
        }
        Ok(tiers)
    }

    /// The group list of a profile in OpenSSL 3.5 syntax.
    ///
    /// `:` separates groups in one tier. `/` separates tiers. The `/` makes an
    /// OpenSSL server prefer the first tier even when the client sends a key
    /// share for a later tier only (`specs/00-context.md` section 4.2.1).
    pub fn openssl_groups(
        &self,
        profile: &str,
        fallback: Option<&[String]>,
    ) -> Result<String, ProfileError> {
        let tiers = self.resolved_tiers(profile, fallback)?;
        Ok(tiers
            .iter()
            .map(|tier| tier.join(":"))
            .collect::<Vec<_>>()
            .join("/"))
    }
}

/// Builds the spelling table. Two groups must never share a spelling.
fn spellings(
    groups: &BTreeMap<String, GroupInfo>,
) -> Result<BTreeMap<String, String>, ProfileError> {
    let mut table: BTreeMap<String, String> = BTreeMap::new();
    for (name, info) in groups {
        for spelling in std::iter::once(name).chain(&info.aliases) {
            let key = spelling.to_ascii_lowercase();
            if let Some(other) = table.insert(key, name.clone())
                && other != *name
            {
                return Err(ProfileError::Invalid(format!(
                    "the spelling {spelling} names two groups: {other} and {name}"
                )));
            }
        }
    }
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn embedded_file_loads() {
        let p = Profiles::embedded().unwrap();
        assert!(p.profile_names().contains(&"compat"));
        assert!(!p.data_date().is_empty());
    }

    #[test]
    fn every_group_in_every_profile_has_a_class() {
        let p = Profiles::embedded().unwrap();
        for name in p.profile_names() {
            for tier in &p.profile(name).unwrap().tiers {
                for group in &tier.groups {
                    assert!(p.class_of(group).is_some(), "{group} has no class");
                }
            }
        }
    }

    #[test]
    fn classes() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(p.class_of("X25519MLKEM768"), Some(GroupClass::Hybrid));
        assert_eq!(p.class_of("MLKEM1024"), Some(GroupClass::Pq));
        assert_eq!(p.class_of("secp384r1"), Some(GroupClass::Classical));
        assert_eq!(p.class_of("X25519"), Some(GroupClass::Classical));
        assert_eq!(p.class_of("no-such-group"), None);
    }

    #[test]
    fn compat_renders_with_the_tuple_separator() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(
            p.openssl_groups("compat", None).unwrap(),
            "X25519MLKEM768:SecP256r1MLKEM768/secp384r1"
        );
    }

    #[test]
    fn compat_default_fallback_excludes_256_bit_curves() {
        let p = Profiles::embedded().unwrap();
        let tiers = p.resolved_tiers("compat", None).unwrap();
        for group in tiers.iter().skip(1).flatten() {
            assert_ne!(group, "X25519");
            assert_ne!(group, "secp256r1");
        }
    }

    #[test]
    fn fallback_override_replaces_the_fallback_tier_only() {
        let p = Profiles::embedded().unwrap();
        let list = names(&["secp521r1", "secp384r1"]);
        assert_eq!(
            p.openssl_groups("compat", Some(&list)).unwrap(),
            "X25519MLKEM768:SecP256r1MLKEM768/secp521r1:secp384r1"
        );
    }

    #[test]
    fn empty_fallback_override_removes_the_fallback_tier() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(
            p.openssl_groups("compat", Some(&[])).unwrap(),
            "X25519MLKEM768:SecP256r1MLKEM768"
        );
    }

    #[test]
    fn fallback_override_refuses_unknown_and_non_classical_groups() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(
            p.openssl_groups("compat", Some(&names(&["bogus"]))),
            Err(ProfileError::UnknownGroup("bogus".into()))
        );
        assert!(matches!(
            p.openssl_groups("compat", Some(&names(&["X25519MLKEM768"]))),
            Err(ProfileError::Refused(_))
        ));
        assert!(matches!(
            p.openssl_groups("compat", Some(&names(&["secp384r1;evil"]))),
            Err(ProfileError::UnknownGroup(_))
        ));
    }

    #[test]
    fn unknown_profile() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(
            p.openssl_groups("no-such-profile", None),
            Err(ProfileError::UnknownProfile("no-such-profile".into()))
        );
    }

    #[test]
    fn the_file_holds_the_three_profiles() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(p.profile_names(), ["cnsa", "compat", "pq-required"]);
    }

    #[test]
    fn pq_required_and_cnsa_hold_no_classical_group_and_need_tls13() {
        let p = Profiles::embedded().unwrap();
        for name in ["pq-required", "cnsa"] {
            let profile = p.profile(name).unwrap();
            assert_eq!(profile.min_tls, "1.3", "{name}");
            for group in profile.tiers.iter().flat_map(|t| &t.groups) {
                assert_ne!(
                    p.class_of(group),
                    Some(GroupClass::Classical),
                    "{name}: {group}"
                );
            }
            assert!(!profile.tiers.iter().any(|t| t.setting), "{name}");
        }
    }

    #[test]
    fn only_compat_allows_classical_and_only_cnsa_is_exclusive() {
        let p = Profiles::embedded().unwrap();
        for (name, classical, exclusive) in [
            ("compat", true, false),
            ("pq-required", false, false),
            ("cnsa", false, true),
        ] {
            let profile = p.profile(name).unwrap();
            assert_eq!(p.allows_classical(profile), classical, "{name}");
            assert_eq!(profile.exclusive, exclusive, "{name}");
        }
    }

    #[test]
    fn cnsa_carries_a_note_that_it_makes_no_compliance_claim() {
        let p = Profiles::embedded().unwrap();
        let note = p.profile("cnsa").unwrap().note.clone().unwrap();
        assert!(note.contains("not a CNSA 2.0 compliance claim"));
    }

    #[test]
    fn cipher_lists_per_profile() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(
            p.openssl_ciphers("compat", "1.3").unwrap(),
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
        );
        assert_eq!(
            p.openssl_ciphers("compat", "1.2").unwrap(),
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
             ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
        );
        assert_eq!(
            p.openssl_ciphers("pq-required", "1.3").unwrap(),
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
        );
        assert_eq!(p.openssl_ciphers("pq-required", "1.2").unwrap(), "");
        assert_eq!(
            p.openssl_ciphers("cnsa", "1.3").unwrap(),
            "TLS_AES_256_GCM_SHA384"
        );
        assert_eq!(p.openssl_ciphers("cnsa", "1.2").unwrap(), "");
    }

    #[test]
    fn no_profile_permits_aes128_cbc_or_sha1() {
        let p = Profiles::embedded().unwrap();
        for name in p.profile_names() {
            for cipher in &p.profile(name).unwrap().ciphers {
                assert!(!cipher.contains("AES_128"), "{name}: {cipher}");
                assert!(!cipher.contains("CBC"), "{name}: {cipher}");
                assert!(!cipher.ends_with("_SHA"), "{name}: {cipher}");
            }
        }
    }

    #[test]
    fn only_cnsa_has_no_aes128_waiver() {
        let p = Profiles::embedded().unwrap();
        assert!(p.profile("compat").unwrap().aes128_waiver);
        assert!(p.profile("pq-required").unwrap().aes128_waiver);
        assert!(!p.profile("cnsa").unwrap().aes128_waiver);
    }

    #[test]
    fn envoy_offers_ml_dsa_and_no_sha1_to_a_backend() {
        let p = Profiles::embedded().unwrap();
        let list = p.server_backend_sigalgs("pq-required", "envoy").unwrap();
        let names: Vec<&str> = list.split(':').collect();
        // The ML-DSA algorithms come first, and ML-DSA-65 is the first of them.
        assert_eq!(&names[..3], ["mldsa65", "mldsa87", "mldsa44"]);
        assert!(names.contains(&"ecdsa_secp384r1_sha384"));
        assert!(names.iter().all(|n| !n.contains("sha1")));
        assert!(names.iter().all(|n| !n.contains("md5")));
        // The other servers offer ML-DSA with no setting: they have no list.
        for server in ["nginx", "haproxy", "caddy"] {
            assert_eq!(p.server_backend_sigalgs("pq-required", server).unwrap(), "");
        }
        // A profile that the server cannot apply is refused here also.
        assert!(p.server_backend_sigalgs("cnsa", "envoy").is_err());
    }

    #[test]
    fn a_host_key_algorithm_has_a_class() {
        let p = Profiles::embedded().unwrap();
        let ssh = p.ssh();
        assert_eq!(ssh.host_key_class("ssh-mldsa44-ed25519"), "hybrid");
        assert_eq!(ssh.host_key_class("ssh-mldsa44-ed25519-cert"), "hybrid");
        for name in [
            "ssh-ed25519",
            "rsa-sha2-512",
            "ecdsa-sha2-nistp384",
            "ssh-ed25519-cert-v01@openssh.com",
        ] {
            assert_eq!(ssh.host_key_class(name), "classical", "{name}");
        }
        // Every classical type has the same class: no size ranks above another.
        assert_eq!(
            ssh.host_key_class("ecdsa-sha2-nistp521"),
            ssh.host_key_class("ecdsa-sha2-nistp256")
        );
        assert_eq!(ssh.host_key_class("ssh-mldsa87-p384"), "unknown");
        assert_eq!(ssh.host_key_class(""), "unknown");
        assert!(
            ssh.hybrid_host_keys
                .iter()
                .all(|a| !ssh.classical_host_keys.contains(a))
        );
    }

    #[test]
    fn the_classical_thresholds_are_the_cnsa_1_0_choice() {
        let p = Profiles::embedded().unwrap();
        let rules = p.cert_strength();
        assert_eq!(rules.rsa_classical_min_bits, 3072);
        assert_eq!(rules.ecdsa_classical_curves, ["P-384", "P-521"]);
        assert!(!rules.classical_signatures.iter().any(|s| s.contains("256")));
        assert!(
            !rules
                .classical_signatures
                .iter()
                .any(|s| s.contains("sha1"))
        );
    }

    #[test]
    fn ssh_prediction_and_classes() {
        let p = Profiles::embedded().unwrap();
        let ssh = p.ssh();
        let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        // The client order decides, not the server order.
        assert_eq!(
            ssh.predict(&list(&["curve25519-sha256", "mlkem768x25519-sha256"])),
            Some("mlkem768x25519-sha256")
        );
        assert_eq!(
            ssh.predict(&list(&["ecdh-sha2-nistp256", "curve25519-sha256"])),
            Some("curve25519-sha256")
        );
        assert_eq!(ssh.predict(&list(&["diffie-hellman-group1-sha1"])), None);
        assert_eq!(ssh.predict(&[]), None);
        assert_eq!(
            ssh.kex_class("mlkem768x25519-sha256"),
            Some(GroupClass::Hybrid)
        );
        assert_eq!(
            ssh.kex_class("sntrup761x25519-sha512@openssh.com"),
            Some(GroupClass::Hybrid)
        );
        assert_eq!(
            ssh.kex_class("curve25519-sha256"),
            Some(GroupClass::Classical)
        );
        assert_eq!(ssh.kex_class("kex-strict-s-v00@openssh.com"), None);
        assert_eq!(ssh.client_kex[0], "mlkem768x25519-sha256");
    }

    #[test]
    fn a_hybrid_ssh_algorithm_that_the_client_does_not_have_is_refused() {
        let text = one_profile("", &["[\"H\"]"])
            .replace("hybrid_kex = [\"hy\"]", "hybrid_kex = [\"other\"]");
        assert!(invalid(&text).contains("not in client_kex"));
    }

    fn groups(profile: &str, server: &str) -> Result<String, ProfileError> {
        Profiles::embedded()
            .unwrap()
            .server_groups(profile, server, None, false)
    }

    fn refusal(result: Result<String, ProfileError>) -> String {
        match result {
            Err(ProfileError::Refused(reason)) => reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_openssl_server_gets_the_same_list_as_the_plain_command() {
        let p = Profiles::embedded().unwrap();
        for server in ["nginx", "haproxy"] {
            for profile in p.profile_names() {
                assert_eq!(
                    groups(profile, server).unwrap(),
                    p.openssl_groups(profile, None).unwrap()
                );
            }
        }
        assert_eq!(
            groups("cnsa", "nginx").unwrap(),
            "MLKEM1024/SecP384r1MLKEM1024"
        );
    }

    #[test]
    fn caddy_and_envoy_get_their_spelling_and_no_group_that_they_do_not_support() {
        assert_eq!(
            groups("compat", "caddy").unwrap(),
            "x25519mlkem768:secp384r1"
        );
        assert_eq!(groups("compat", "envoy").unwrap(), "X25519MLKEM768:P-384");
        assert_eq!(groups("pq-required", "caddy").unwrap(), "x25519mlkem768");
        assert_eq!(groups("pq-required", "envoy").unwrap(), "X25519MLKEM768");
    }

    #[test]
    fn the_first_tier_alone() {
        let p = Profiles::embedded().unwrap();
        let first = |profile, server| p.server_groups(profile, server, None, true).unwrap();
        assert_eq!(first("compat", "nginx"), "X25519MLKEM768:SecP256r1MLKEM768");
        assert_eq!(first("compat", "envoy"), "X25519MLKEM768");
        assert_eq!(first("cnsa", "haproxy"), "MLKEM1024");
    }

    #[test]
    fn cnsa_is_refused_on_a_server_that_cannot_limit_tls13_ciphers() {
        let p = Profiles::embedded().unwrap();
        for server in ["caddy", "envoy"] {
            let reason = refusal(groups("cnsa", server));
            assert!(
                reason.contains("cannot limit the TLS 1.3 cipher suites"),
                "{reason}"
            );
            let reason = refusal(p.server_ciphers("cnsa", server, "1.3"));
            assert!(
                reason.contains("cannot limit the TLS 1.3 cipher suites"),
                "{reason}"
            );
        }
    }

    #[test]
    fn a_first_tier_that_the_server_cannot_serve_is_refused() {
        // A server with no hybrid group at all.
        let text = EMBEDDED.replace(
            "[servers.caddy]\ntls13_ciphers = false",
            "[servers.old]\ncipher_names = \"openssl\"\ngroups = { secp384r1 = \"secp384r1\" }\n\n\
             [servers.caddy]\ntls13_ciphers = false",
        );
        let p = Profiles::from_toml_str(&text).unwrap();
        let reason = refusal(p.server_groups("compat", "old", None, false));
        assert!(
            reason.contains("supports no group of the first tier"),
            "{reason}"
        );
    }

    #[test]
    fn a_fallback_group_that_the_server_does_not_support_is_refused() {
        let p = Profiles::embedded().unwrap();
        let x448 = ["X448".to_string()];
        let reason = refusal(p.server_groups("compat", "caddy", Some(&x448), false));
        assert!(
            reason.contains("does not support the group X448"),
            "{reason}"
        );
        let p521 = ["secp521r1".to_string()];
        assert_eq!(
            p.server_groups("compat", "envoy", Some(&p521), false)
                .unwrap(),
            "X25519MLKEM768:P-521"
        );
        let bogus = ["bogus".to_string()];
        assert_eq!(
            p.server_groups("compat", "caddy", Some(&bogus), false),
            Err(ProfileError::UnknownGroup("bogus".to_string()))
        );
    }

    #[test]
    fn the_classical_groups_of_a_profile() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(p.classical_groups("compat", None).unwrap(), ["secp384r1"]);
        let list = ["secp521r1".to_string(), "X25519".to_string()];
        assert_eq!(
            p.classical_groups("compat", Some(&list)).unwrap(),
            ["secp521r1", "X25519"]
        );
        assert!(p.classical_groups("compat", Some(&[])).unwrap().is_empty());
        assert!(p.classical_groups("pq-required", None).unwrap().is_empty());
        assert!(p.classical_groups("cnsa", None).unwrap().is_empty());
    }

    #[test]
    fn server_cipher_names() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(
            p.server_ciphers("compat", "caddy", "1.2").unwrap(),
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:\
             TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        );
        assert_eq!(
            p.server_ciphers("compat", "envoy", "1.2").unwrap(),
            p.openssl_ciphers("compat", "1.2").unwrap()
        );
        assert_eq!(p.server_ciphers("pq-required", "caddy", "1.2").unwrap(), "");
    }

    #[test]
    fn an_unknown_server_and_a_server_with_an_unknown_group_are_refused() {
        let reason = refusal(groups("compat", "apache"));
        assert!(reason.contains("unknown server: apache"), "{reason}");
        let text = EMBEDDED.replace("secp521r1 = \"P-521\" }", "nope = \"nope\" }");
        assert_ne!(text, EMBEDDED);
        match Profiles::from_toml_str(&text) {
            Err(ProfileError::Invalid(reason)) => {
                assert!(
                    reason.contains("nope is not a canonical group name"),
                    "{reason}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn pq_required_renders_as_one_tier() {
        let p = Profiles::embedded().unwrap();
        assert_eq!(
            p.openssl_groups("pq-required", None).unwrap(),
            "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
        );
    }

    #[test]
    fn a_fallback_override_is_refused_for_a_profile_with_no_fallback_tier() {
        let p = Profiles::embedded().unwrap();
        for name in ["pq-required", "cnsa"] {
            assert!(matches!(
                p.openssl_groups(name, Some(&names(&["secp384r1"]))),
                Err(ProfileError::Refused(_))
            ));
        }
    }

    #[test]
    fn aliases_map_to_one_canonical_name() {
        let p = Profiles::embedded().unwrap();
        for spelling in ["P-384", "SECP384R1", "secp384r1", "p-384"] {
            assert_eq!(p.canonical(spelling), Some("secp384r1"), "{spelling}");
        }
        assert_eq!(p.canonical("prime256v1"), Some("secp256r1"));
        assert_eq!(p.canonical("P-256"), Some("secp256r1"));
        assert_eq!(p.canonical("P-521"), Some("secp521r1"));
        assert_eq!(p.canonical("SECP256R1MLKEM768"), Some("SecP256r1MLKEM768"));
        assert_eq!(p.canonical("x25519mlkem768"), Some("X25519MLKEM768"));
        assert_eq!(p.canonical("x25519"), Some("X25519"));
        assert_eq!(p.canonical("P-999"), None);
        assert_eq!(p.canonical(""), None);
    }

    #[test]
    fn every_canonical_name_maps_to_itself() {
        let p = Profiles::embedded().unwrap();
        for class in [GroupClass::Hybrid, GroupClass::Pq, GroupClass::Classical] {
            for name in p.groups_of(class) {
                assert_eq!(p.canonical(name), Some(name));
            }
        }
    }

    const BASE: &str = r#"
schema = 1
data_date = "2026-01-01"
[groups]
H = { class = "hybrid" }
C = { class = "classical" }
[ciphers]
S13 = { tls = "1.3" }
S12 = { tls = "1.2" }
[cert_strength]
rsa_classical_min_bits = 3072
ecdsa_classical_curves = ["P-384"]
classical_signatures = ["ecdsa-with-SHA384"]
[ssh]
client = "test"
client_kex = ["hy", "cl"]
hybrid_kex = ["hy"]
hybrid_host_keys = ["hk-hy"]
classical_host_keys = ["hk-cl"]
"#;

    /// A file with one profile `p`. Only the fault under test makes it invalid.
    fn one_profile(settings: &str, tiers: &[&str]) -> String {
        let mut text = format!("{BASE}[profiles.p]\nmin_tls = \"1.3\"\n");
        if !settings.contains("ciphers") {
            text.push_str("ciphers = [\"S13\"]\n");
        }
        text.push_str(settings);
        for (index, groups) in tiers.iter().enumerate() {
            text.push_str(&format!(
                "[[profiles.p.tiers]]\nname = \"t{index}\"\ngroups = {groups}\n"
            ));
        }
        text
    }

    /// The reason why a file is not valid.
    fn invalid(text: &str) -> String {
        match Profiles::from_toml_str(text) {
            Err(ProfileError::Invalid(reason)) => reason,
            other => panic!("the file must be invalid, but: {other:?}"),
        }
    }

    #[test]
    fn the_test_fixture_is_valid_with_no_fault() {
        assert!(Profiles::from_toml_str(&one_profile("", &["[\"H\"]"])).is_ok());
    }

    #[test]
    fn a_classical_group_in_tier_one_is_refused() {
        let reason = invalid(&one_profile("", &["[\"C\"]"]));
        assert!(
            reason.contains("tier 1 holds the classical group"),
            "{reason}"
        );
    }

    #[test]
    fn an_empty_tier_one_is_refused() {
        let reason = invalid(&one_profile("", &["[]"]));
        assert!(reason.contains("tier 1 is empty"), "{reason}");
        let reason = invalid(&one_profile("", &[]));
        assert!(reason.contains("tiers"), "{reason}");
    }

    #[test]
    fn a_group_with_no_class_is_refused() {
        let reason = invalid(&one_profile("", &["[\"H\", \"X\"]"]));
        assert!(reason.contains("X has no class"), "{reason}");
    }

    #[test]
    fn a_wrong_schema_is_refused() {
        let text = one_profile("", &["[\"H\"]"]).replace("schema = 1", "schema = 2");
        assert!(invalid(&text).contains("schema 2"));
    }

    #[test]
    fn one_spelling_for_two_groups_is_refused() {
        let text = one_profile("", &["[\"H\"]"]).replace(
            "C = { class = \"classical\" }",
            "C = { class = \"classical\" }\nD = { class = \"classical\", aliases = [\"c\"] }",
        );
        assert!(invalid(&text).contains("names two groups"));
    }

    #[test]
    fn an_exclusive_profile_with_a_classical_tier_is_refused() {
        let reason = invalid(&one_profile("exclusive = true\n", &["[\"H\"]", "[\"C\"]"]));
        assert!(reason.contains("exclusive"), "{reason}");
        assert!(Profiles::from_toml_str(&one_profile("exclusive = true\n", &["[\"H\"]"])).is_ok());
    }

    #[test]
    fn a_weak_cipher_in_the_table_is_refused() {
        for weak in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_256_GCM_SHA",
        ] {
            let text = one_profile("", &["[\"H\"]"]).replace(
                "S12 = { tls = \"1.2\" }",
                &format!("{weak} = {{ tls = \"1.2\" }}"),
            );
            let reason = invalid(&text);
            assert!(reason.contains("no profile permits it"), "{weak}: {reason}");
        }
    }

    #[test]
    fn a_bad_cipher_list_in_a_profile_is_refused() {
        let tier = ["[\"H\"]"];
        let reason = invalid(&one_profile("ciphers = [\"S13\", \"NOPE\"]\n", &tier));
        assert!(reason.contains("not in the cipher table"), "{reason}");
        // A TLS 1.2 suite in a profile that needs TLS 1.3.
        let reason = invalid(&one_profile("ciphers = [\"S13\", \"S12\"]\n", &tier));
        assert!(reason.contains("needs TLS 1.3"), "{reason}");
        let reason = invalid(&one_profile("ciphers = []\n", &tier));
        assert!(reason.contains("no TLS 1.3 cipher suite"), "{reason}");
    }
}
