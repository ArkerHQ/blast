//! `hosts` entries, read as a [`MatchReading`] says. Exactly, a name takes in
//! only itself; otherwise it also takes in every name under it. `*.name` takes
//! in every name under `name`, at any depth, where the region reads wildcards
//! so, and otherwise the names exactly one label under it; never `name`
//! itself.
//!
//! `**.name` takes in every name under it, at any depth. A write may not give
//! one: enforcement keeps reading the entries policies already store.

use crate::MatchReading;

/// A `hosts` entry, or a single name: the literal labels every name it takes
/// in ends with, and how many labels may stand in front of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern {
    fewest: usize,
    /// `None`: any number.
    most: Option<usize>,
    literal: Vec<String>,
}

impl HostPattern {
    /// The entry as enforcement reads it. A malformed one never reaches here
    /// past [`readable`]; whatever it spells is compared as written, so an
    /// entry never matches less than it says.
    #[must_use]
    pub fn of(entry: &str, reading: MatchReading) -> Self {
        let (fewest, most, name) = match entry.split_once('.') {
            Some(("**", name)) => (1, None, name),
            Some(("*", name)) if reading.any_depth_wildcards => (1, None, name),
            Some(("*", name)) => (1, Some(1), name),
            _ if reading.exact => (0, Some(0), entry),
            _ => (0, None, entry),
        };
        let name = canonical_name(name);
        Self {
            fewest,
            most,
            literal: if name.is_empty() {
                Vec::new()
            } else {
                name.split('.').map(str::to_string).collect()
            },
        }
    }

    /// Exactly the name `labels` spell.
    #[must_use]
    pub fn name<L: AsRef<[u8]>>(labels: impl IntoIterator<Item = L>) -> Self {
        Self {
            fewest: 0,
            most: Some(0),
            literal: labels
                .into_iter()
                .map(|label| String::from_utf8_lossy(label.as_ref()).to_ascii_lowercase())
                .collect(),
        }
    }

    /// The single name `host` (a `Host`, SNI or DNS name) is, in its
    /// [`canonical_name`] form.
    #[must_use]
    pub fn host(host: &str) -> Self {
        Self::name(canonical_name(host).split('.'))
    }

    /// Whether this takes in every name `other` does.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        let Some(extra) = other.literal.len().checked_sub(self.literal.len()) else {
            return false;
        };
        if self.literal.is_empty() || other.literal[extra..] != self.literal[..] {
            return false;
        }
        let within_most = match (self.most, other.most) {
            (None, _) => true,
            (Some(most), Some(other_most)) => other_most + extra <= most,
            (Some(_), None) => false,
        };
        other.fewest + extra >= self.fewest && within_most
    }
}

/// `entry` as a write stores it, or `None` when a write may not give it.
///
/// A write gives a domain name, optionally led by `*.`: never an address in any
/// spelling a resolver reads as one (`127.1`, `0x7f000001`), a port or a URL.
/// It is stored lowercased, without one trailing dot, and an IDN in its
/// punycode form.
#[must_use]
pub fn written(entry: &str) -> Option<String> {
    let (wildcard, name) = entry
        .strip_prefix("*.")
        .map_or(("", entry), |name| ("*.", name));
    let name = name.strip_suffix('.').unwrap_or(name);
    // What `canonical_host` would otherwise drop or decode: another trailing
    // dot, a port, an escape.
    let unsupported = |c: char| matches!(c, ':' | '[' | ']' | '%') || c.is_whitespace();
    if name.ends_with('.') || name.contains(unsupported) {
        return None;
    }
    let name = canonical_host(name)?;
    let address = name.parse::<std::net::IpAddr>().is_ok();
    (!address && valid_domain(&name)).then(|| format!("{wildcard}{name}"))
}

/// Whether `entry` is one a stored policy may hold: what [`written`] stores,
/// and what an earlier release accepted (`**.`, an address).
#[must_use]
pub fn readable(entry: &str) -> bool {
    let name = entry
        .strip_prefix("**.")
        .or_else(|| entry.strip_prefix("*."))
        .unwrap_or(entry);
    valid_domain(name)
}

#[must_use]
pub fn is_wildcard(entry: &str) -> bool {
    entry.starts_with("*.") || entry.starts_with("**.")
}

/// Whether `entry` is led by `**.`, which only a stored rule may hold.
#[must_use]
pub fn is_any_depth(entry: &str) -> bool {
    entry.starts_with("**.")
}

/// A wildcard over a whole top-level domain, such as `*.com`.
#[must_use]
pub fn spans_a_top_level_domain(entry: &str) -> bool {
    entry
        .strip_prefix("*.")
        .or_else(|| entry.strip_prefix("**."))
        .is_some_and(|name| !name.contains('.'))
}

/// Case, a trailing dot and an IDN's Unicode or punycode spelling make no
/// difference to a name.
fn canonical_name(name: &str) -> String {
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if plain {
        return name.trim_end_matches('.').to_string();
    }
    canonical_host(name).unwrap_or_else(|| name.trim().trim_end_matches('.').to_ascii_lowercase())
}

/// Syntactic domain check: no wildcards, leading or trailing dots, empty or
/// over-long labels, or bad characters.
fn valid_domain(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 {
        return false;
    }
    if d.starts_with('.') || d.ends_with('.') || d.contains("..") {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// `raw`, a `Host` or `:authority` with an optional port, as the name a
/// client dials for it.
///
/// It is lowercased, IDNA-mapped to its ASCII (punycode) form,
/// percent-decoded, without a trailing dot, an IPv4 address in dotted form
/// (`0x7f.1` is `127.0.0.1`) and an IPv6 one bracketed. `None` when it is not
/// a host, or carries anything but one and a port.
#[must_use]
pub fn canonical_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains(['@', '/', '\\', '?', '#']) {
        return None;
    }
    let url = url::Url::parse(&format!("http://{raw}/")).ok()?;
    let host = url.host_str()?.trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_entry_form_takes_in_its_names() {
        let takes_in = |entry: &str, host: &str| {
            HostPattern::of(entry, MatchReading::EXACT).covers(&HostPattern::host(host))
        };
        for (entry, host, expected) in [
            ("github.com", "github.com", true),
            ("github.com", "GITHUB.com.", true),
            ("github.com", "api.github.com", false),
            ("github.com", "a.b.github.com", false),
            ("github.com", "evilgithub.com", false),
            ("github.com", "github.com.evil.com", false),
            ("*.github.com", "api.github.com", true),
            ("*.github.com", "a.b.github.com", true),
            ("*.github.com", "API.GitHub.com.", true),
            ("*.github.com", "github.com", false),
            ("*.github.com", "evilgithub.com", false),
            ("*.github.com", "api.evilgithub.com", false),
            ("*.com", "github.com", true),
            ("*.com", "com", false),
            // Stored by an earlier release.
            ("**.github.com", "api.github.com", true),
            ("**.github.com", "a.b.github.com", true),
            ("**.github.com", "github.com", false),
        ] {
            assert_eq!(takes_in(entry, host), expected, "{entry} / {host}");
        }
    }

    #[test]
    fn until_exact_matching_and_wildcards_reach_it_an_entry_reads_as_before() {
        let takes_in = |entry: &str, host: &str, exact: bool, any_depth_wildcards: bool| {
            let reading = MatchReading {
                exact,
                any_depth_wildcards,
            };
            HostPattern::of(entry, reading).covers(&HostPattern::host(host))
        };
        for (entry, host, prefix, exact_one_label) in [
            ("github.com", "github.com", true, true),
            ("github.com", "api.github.com", true, false),
            ("github.com", "a.b.github.com", true, false),
            ("github.com", "evilgithub.com", false, false),
            ("*.github.com", "api.github.com", true, true),
            ("*.github.com", "a.b.github.com", false, false),
            ("*.github.com", "github.com", false, false),
            ("**.github.com", "a.b.github.com", true, true),
        ] {
            assert_eq!(
                takes_in(entry, host, false, false),
                prefix,
                "{entry} / {host}"
            );
            assert_eq!(
                takes_in(entry, host, true, false),
                exact_one_label,
                "{entry} / {host}"
            );
        }
    }

    #[test]
    fn an_entry_covers_another_only_when_it_takes_in_all_its_names() {
        let covers = |a: &str, b: &str| {
            let of = |entry| HostPattern::of(entry, MatchReading::EXACT);
            of(a).covers(&of(b))
        };
        assert!(covers("github.com", "github.com"));
        assert!(covers("*.github.com", "api.github.com"));
        assert!(covers("*.github.com", "*.api.github.com"));
        assert!(covers("*.github.com", "*.github.com"));
        assert!(covers("*.github.com", "**.github.com"));
        assert!(!covers("github.com", "api.github.com"));
        assert!(!covers("github.com", "*.github.com"));
        assert!(!covers("*.github.com", "github.com"));
        assert!(!covers("*.api.github.com", "*.github.com"));
        assert!(!covers("api.github.com", "*.github.com"));
    }

    #[test]
    fn a_write_stores_a_name_or_a_leading_wildcard_normalised() {
        for (entry, stored) in [
            ("github.com", "github.com"),
            ("GitHub.COM", "github.com"),
            ("github.com.", "github.com"),
            ("*.GitHub.com.", "*.github.com"),
            ("bücher.de", "xn--bcher-kva.de"),
            ("*.xn--bcher-kva.de", "*.xn--bcher-kva.de"),
            ("*.com", "*.com"),
            ("localhost", "localhost"),
        ] {
            assert_eq!(written(entry).as_deref(), Some(stored), "{entry}");
        }
        for entry in [
            "",
            "*",
            "**",
            "*.",
            "**.github.com",
            "*.*.github.com",
            "*.**.github.com",
            "s3.*.github.com",
            "*github.com",
            "a*.github.com",
            "*a.github.com",
            "api.github.*",
            "github.com..",
            ".github.com",
            "github.com:443",
            "https://github.com",
            "github.com/x",
            "git hub.com",
            "github%2ecom",
            "1.2.3.4",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0x7f.1",
            "*.127.1",
            "[::1]",
            "::1",
        ] {
            assert_eq!(written(entry), None, "{entry}");
        }
    }

    #[test]
    fn a_stored_entry_an_earlier_release_accepted_stays_readable() {
        for entry in ["**.github.com", "1.2.3.4", "github.com", "*.github.com"] {
            assert!(readable(entry), "{entry}");
        }
        for entry in ["*", "api.*.github.com", "github.com:443"] {
            assert!(!readable(entry), "{entry}");
        }
    }
}
