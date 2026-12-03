//! The probe target: a host and a port.
//!
//! The fields are private so that M2.7 can add a `starttls` field with no
//! change for callers.

use std::fmt;

/// A `host:port` target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    host: String,
    port: u16,
}

/// A target string that does not parse.
#[derive(Debug, PartialEq, Eq)]
pub struct TargetError(String);

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bad target: {}", self.0)
    }
}

impl std::error::Error for TargetError {}

impl Target {
    /// Parses `host:port` or `[ipv6]:port`.
    pub fn parse(text: &str) -> Result<Self, TargetError> {
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| TargetError(format!("{text:?} has no port; use host:port")))?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if host.is_empty() {
            return Err(TargetError(format!("{text:?} has no host")));
        }
        if host.starts_with('-') || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(TargetError(format!(
                "{text:?} has a host that is not valid"
            )));
        }
        let port: u16 =
            port.parse().ok().filter(|p| *p != 0).ok_or_else(|| {
                TargetError(format!("{text:?} has a port that is not 1 to 65535"))
            })?;
        Ok(Target {
            host: host.to_string(),
            port,
        })
    }

    /// The host name or address.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_and_port() {
        let t = Target::parse("example.com:443").unwrap();
        assert_eq!(t.host(), "example.com");
        assert_eq!(t.port(), 443);
        assert_eq!(t.to_string(), "example.com:443");
    }

    #[test]
    fn parses_ipv6() {
        let t = Target::parse("[::1]:8443").unwrap();
        assert_eq!(t.host(), "::1");
        assert_eq!(t.to_string(), "[::1]:8443");
    }

    #[test]
    fn refuses_bad_targets() {
        for bad in [
            "",
            "host",
            "host:",
            ":443",
            "host:0",
            "host:99999",
            "host:abc",
            "-host:443",
            "ho st:443",
            "[]:443",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad:?} parsed");
        }
    }
}
