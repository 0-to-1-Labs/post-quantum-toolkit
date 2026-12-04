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
    /// The tiers, in preference order. Tier 1 never holds a classical group.
    pub tiers: Vec<Tier>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schema: u32,
    data_date: String,
    groups: BTreeMap<String, GroupInfo>,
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
            profiles: file.profiles,
            spellings,
        };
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

    /// A profile by name.
    pub fn profile(&self, name: &str) -> Result<&Profile, ProfileError> {
        self.profiles
            .get(name)
            .ok_or_else(|| ProfileError::UnknownProfile(name.to_string()))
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
    fn an_exclusive_profile_with_a_fallback_tier_is_refused() {
        let text = format!(
            "{BASE}[profiles.p]\nmin_tls = \"1.3\"\nexclusive = true\n\
             [[profiles.p.tiers]]\nname = \"a\"\ngroups = [\"H\"]\n\
             [[profiles.p.tiers]]\nname = \"b\"\ngroups = [\"C\"]\n"
        );
        assert!(matches!(
            Profiles::from_toml_str(&text),
            Err(ProfileError::Invalid(_))
        ));
    }

    #[test]
    fn cnsa_carries_a_note_that_it_makes_no_compliance_claim() {
        let p = Profiles::embedded().unwrap();
        let note = p.profile("cnsa").unwrap().note.clone().unwrap();
        assert!(note.contains("not a CNSA 2.0 compliance claim"));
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

    #[test]
    fn one_spelling_for_two_groups_is_refused() {
        let text =
            format!("{BASE}D = {{ class = \"classical\", aliases = [\"c\"] }}\n[profiles]\n");
        assert!(matches!(
            Profiles::from_toml_str(&text),
            Err(ProfileError::Invalid(_))
        ));
    }

    const BASE: &str = r#"
schema = 1
data_date = "2026-01-01"
[groups]
H = { class = "hybrid" }
C = { class = "classical" }
"#;

    #[test]
    fn a_classical_group_in_tier_one_is_refused() {
        let text = format!(
            "{BASE}[profiles.p]\nmin_tls = \"1.3\"\n[[profiles.p.tiers]]\nname = \"a\"\ngroups = [\"C\"]\n"
        );
        assert!(matches!(
            Profiles::from_toml_str(&text),
            Err(ProfileError::Invalid(_))
        ));
    }

    #[test]
    fn an_empty_tier_one_is_refused() {
        let text = format!(
            "{BASE}[profiles.p]\nmin_tls = \"1.3\"\n[[profiles.p.tiers]]\nname = \"a\"\ngroups = []\n"
        );
        assert!(matches!(
            Profiles::from_toml_str(&text),
            Err(ProfileError::Invalid(_))
        ));
    }

    #[test]
    fn a_group_with_no_class_is_refused() {
        let text = format!(
            "{BASE}[profiles.p]\nmin_tls = \"1.3\"\n[[profiles.p.tiers]]\nname = \"a\"\ngroups = [\"H\", \"X\"]\n"
        );
        assert!(matches!(
            Profiles::from_toml_str(&text),
            Err(ProfileError::Invalid(_))
        ));
    }

    #[test]
    fn a_wrong_schema_is_refused() {
        let text = BASE.replace("schema = 1", "schema = 2") + "[profiles]\n";
        assert!(matches!(
            Profiles::from_toml_str(&text),
            Err(ProfileError::Invalid(_))
        ));
    }
}
