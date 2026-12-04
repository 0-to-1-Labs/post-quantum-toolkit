//! How the store keeps a client address (MON-R7).
//!
//! The default keeps the network only: /24 for IPv4 and /48 for IPv6.
//! The keyed hash is HMAC-SHA-256 from aws-lc-rs; this module holds no
//! cryptographic code of its own.

use std::net::IpAddr;

use aws_lc_rs::hmac;

/// The form of a client address in the store.
pub enum ClientAddr {
    /// The network: `10.1.2.0/24` or `2001:db8:1::/48`.
    Truncated,
    /// The address as the proxy wrote it.
    Full,
    /// The first 16 hex characters of HMAC-SHA-256 over the address.
    Hashed(Box<hmac::Key>),
}

impl ClientAddr {
    /// Makes the keyed-hash mode. The key must have 16 bytes or more.
    pub fn hashed(key: &[u8]) -> Result<Self, String> {
        if key.len() < 16 {
            return Err("the hash key must have 16 bytes or more".to_string());
        }
        Ok(ClientAddr::Hashed(Box::new(hmac::Key::new(
            hmac::HMAC_SHA256,
            key,
        ))))
    }

    /// The text that the store keeps for one address.
    ///
    /// In the default mode, a value that is not an IP address gives
    /// `invalid`: the store never holds a text that it cannot truncate.
    pub fn apply(&self, address: &str) -> String {
        let address = address.trim();
        if address.is_empty() || address == "-" {
            return "none".to_string();
        }
        match self {
            ClientAddr::Full => address.to_string(),
            ClientAddr::Truncated => match address.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => {
                    let o = v4.octets();
                    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
                }
                Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                    Some(v4) => {
                        let o = v4.octets();
                        format!("{}.{}.{}.0/24", o[0], o[1], o[2])
                    }
                    None => {
                        let s = v6.segments();
                        let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0);
                        format!("{net}/48")
                    }
                },
                Err(_) => "invalid".to_string(),
            },
            ClientAddr::Hashed(key) => {
                let tag = hmac::sign(key, address.as_bytes());
                let mut text = String::from("h:");
                for byte in &tag.as_ref()[..8] {
                    text.push_str(&format!("{byte:02x}"));
                }
                text
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_keeps_the_network_only() {
        let mode = ClientAddr::Truncated;
        assert_eq!(mode.apply("203.0.113.77"), "203.0.113.0/24");
        assert_eq!(mode.apply(" 10.1.2.3 "), "10.1.2.0/24");
        assert_eq!(mode.apply("2001:db8:1:2:3:4:5:6"), "2001:db8:1::/48");
        assert_eq!(mode.apply("::ffff:203.0.113.77"), "203.0.113.0/24");
        assert_eq!(mode.apply("::1"), "::/48");
        assert_eq!(mode.apply(""), "none");
        assert_eq!(mode.apply("-"), "none");
        // A value that is not an address never enters the store as it is.
        for text in ["host.example.com", "10.1.2.3:443", "10.1.2", "x"] {
            assert_eq!(mode.apply(text), "invalid");
        }
    }

    #[test]
    fn full_mode_keeps_the_address() {
        assert_eq!(ClientAddr::Full.apply("203.0.113.77"), "203.0.113.77");
    }

    #[test]
    fn the_keyed_hash_is_stable_and_depends_on_the_key() {
        let a = ClientAddr::hashed(b"0123456789abcdef").unwrap();
        let b = ClientAddr::hashed(b"another-key-0123456789").unwrap();
        let first = a.apply("203.0.113.77");
        assert_eq!(first, a.apply("203.0.113.77"));
        assert_ne!(first, a.apply("203.0.113.78"));
        assert_ne!(first, b.apply("203.0.113.77"));
        assert_eq!(first.len(), 18);
        assert!(first.starts_with("h:"));
        assert!(!first.contains("203"));
        assert!(ClientAddr::hashed(b"short").is_err());
    }
}
