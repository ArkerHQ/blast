//! A `paths` entry and the request path it takes in.

use std::borrow::Cow;

/// A request spelled so that servers may read it differently: refused with
/// 400 before any rule judges it, since no one reading of it can be judged
/// for all of them.
#[derive(Debug, PartialEq, Eq)]
pub struct Unreadable(pub &'static str);

/// `path_and_query` as every server reads its path the same way.
///
/// Its `.`, `..`
/// and empty segments resolved and dropped, each remaining segment as sent,
/// and the query untouched. A trailing `/` is kept. Refused when servers
/// disagree on what it names: a `\` or `;` (Windows and Java servers read
/// them as a separator and a parameter), a segment that does not decode to
/// UTF-8 or decodes to a control character (`%00`, overlong encodings), one
/// that still holds a percent-escape once decoded (`%2561`, which a server
/// decoding twice reads as `a`), and an encoded `/` or `\` that would make
/// a `.`, `..` or empty segment of its own.
///
/// Case is kept: like most servers, a path rule matches case-sensitively.
///
/// # Errors
///
/// [`Unreadable`] when servers may read the path differently.
pub fn canonical_path(path_and_query: &str) -> Result<String, Unreadable> {
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    if path == "*" {
        return Ok(path_and_query.to_string());
    }
    if !path.starts_with('/') {
        return Err(Unreadable("the request path is not absolute"));
    }
    if path.contains(['\\', ';']) {
        return Err(Unreadable(
            "the request path holds a backslash or semicolon",
        ));
    }
    let mut kept: Vec<&str> = Vec::new();
    let mut trailing_slash = false;
    for raw in path.split('/').skip(1) {
        let decoded = percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| Unreadable("the request path does not decode to UTF-8"))?;
        if decoded
            .chars()
            .any(|c| c.is_control() || c == '\\' || c == ';')
            || holds_percent_escape(&decoded)
        {
            return Err(Unreadable("the request path decodes ambiguously"));
        }
        trailing_slash = true;
        match decoded.as_ref() {
            "" | "." => {}
            ".." => {
                kept.pop();
            }
            _ if decoded.contains('/') => {
                if decoded
                    .split('/')
                    .any(|part| matches!(part, "" | "." | ".."))
                {
                    return Err(Unreadable("the request path hides a segment in an escape"));
                }
                kept.push(raw);
                trailing_slash = false;
            }
            _ => {
                kept.push(raw);
                trailing_slash = false;
            }
        }
    }
    let mut canonical = format!("/{}", kept.join("/"));
    if trailing_slash && !kept.is_empty() {
        canonical.push('/');
    }
    if let Some(query) = query {
        canonical.push('?');
        canonical.push_str(query);
    }
    Ok(canonical)
}

/// Whether `s` holds `%` and two hex digits.
fn holds_percent_escape(s: &str) -> bool {
    s.as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

/// Whether a rule path ends in `/*`, the whole of its last segment, and so
/// takes in every path below the rest of it.
#[must_use]
pub fn is_path_wildcard(rule: &str) -> bool {
    rule.ends_with("/*")
}

/// Whether rule path `rule` takes in request path `req` (its query ignored).
///
/// `/x/*` takes in every path that starts `/x/`; any other rule only itself
/// when `exact`, and otherwise itself and every path below it, by whole
/// segments. A `%2A` in either reads as the `*` it encodes.
///
/// Both are read raw and decoded ([`normalized_path`]), as servers route
/// either way: an `allow` matches only when both readings do, so it admits no
/// path it does not name; every other rule (a deny, a gate, a rewrite) when
/// either does, so no spelling slips past it.
#[must_use]
pub fn path_rule_matches(rule: &str, req: &str, any_reading: bool, exact: bool) -> bool {
    let req = req.split('?').next().unwrap_or(req);
    let (rule, below) = rule
        .strip_suffix('*')
        .filter(|_| is_path_wildcard(rule))
        .map_or((rule, false), |parent| (parent, true));
    let takes_in = |rule: &str, path: &str| {
        if below {
            path.starts_with(rule)
        } else if exact {
            path == rule
        } else {
            segment_prefix(rule, path)
        }
    };
    let rule_as_sent = canonical_path(rule).unwrap_or_else(|_| rule.to_string());
    let as_sent = takes_in(&decoded_stars(&rule_as_sent), &decoded_stars(req));
    let decoded = takes_in(&normalized_path(rule), &normalized_path(req));
    if any_reading {
        as_sent || decoded
    } else {
        as_sent && decoded
    }
}

/// `path` with each `%2A` as the `*` it encodes, which servers read alike.
fn decoded_stars(path: &str) -> Cow<'_, str> {
    if !path.contains("%2") {
        return Cow::Borrowed(path);
    }
    Cow::Owned(path.replace("%2A", "*").replace("%2a", "*"))
}

fn segment_prefix(rule: &str, path: &str) -> bool {
    let rule = rule.trim_end_matches('/');
    rule.is_empty() || path == rule || path.starts_with(&format!("{rule}/"))
}

/// `path` percent-decoded, without empty or `.` segments, and with each `..`
/// taking the segment before it: `/%61dmin`, `//admin` and `/x/../admin` all
/// read `/admin`, as common servers serve them. A path ending in an empty,
/// `.` or `..` segment keeps a trailing `/`, as [`canonical_path`] does.
fn normalized_path(path: &str) -> String {
    let decoded = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
    let mut segments = Vec::new();
    let mut trailing_slash = false;
    for segment in decoded.split('/') {
        trailing_slash = matches!(segment, "" | "." | "..");
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    let mut normalized = format!("/{}", segments.join("/"));
    if trailing_slash && !segments.is_empty() {
        normalized.push('/');
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_path_form_takes_in_its_paths() {
        const PREFIX: bool = false;
        const EXACT: bool = true;
        for (rule, path, exact, expected) in [
            ("/v1/messages", "/v1/messages", PREFIX, true),
            ("/v1/messages", "/v1/messages/123", PREFIX, true),
            ("/v1/messages", "/v1/messages?q=1", PREFIX, true),
            ("/v1/messages", "/v1/messages-internal", PREFIX, false),
            ("/v1/messages", "/v1/mess", PREFIX, false),
            ("/", "/anything/here", PREFIX, true),
            // A trailing `/` is trimmed while paths read as prefixes.
            ("/repo.git/", "/repo.git", PREFIX, true),
            ("/repo.git/", "/repo.git/", PREFIX, true),
            ("/repo.git/", "/repo.git/info/refs", PREFIX, true),
            ("/repo.git/", "/repo.gitx", PREFIX, false),
            ("/repo.git/", "/repo.git/info/refs", EXACT, false),
            ("/v1", "/v1", EXACT, true),
            ("/v1", "/v1?q=1", EXACT, true),
            ("/v1", "/v1/", EXACT, false),
            ("/v1", "/v1/messages", EXACT, false),
            ("/v1", "/v1beta", EXACT, false),
            ("/user/", "/user/", EXACT, true),
            ("/user/", "/user", EXACT, false),
            ("/", "/", EXACT, true),
            ("/", "/anything", EXACT, false),
            ("/a/%2A", "/a/*", EXACT, true),
            ("/a/%2a", "/a/%2A", EXACT, true),
            ("/a/%2A", "/a/b", EXACT, false),
        ] {
            for any_reading in [true, false] {
                assert_eq!(
                    path_rule_matches(rule, path, any_reading, exact),
                    expected,
                    "{rule} / {path} exact={exact} any_reading={any_reading}"
                );
            }
        }
        for exact in [PREFIX, EXACT] {
            for (rule, path, expected) in [
                ("/v1/*", "/v1/", true),
                ("/v1/*", "/v1/messages", true),
                ("/v1/*", "/v1/a/b?q=1", true),
                ("/v1/*", "/v1", false),
                ("/v1/*", "/v1beta", false),
                ("/v1/*", "/v1beta/x", false),
                ("/*", "/", true),
                ("/*", "/anything/here", true),
                ("/a/%2A/*", "/a/*/b", true),
                ("/a/%2A/*", "/a/x/b", false),
            ] {
                for any_reading in [true, false] {
                    assert_eq!(
                        path_rule_matches(rule, path, any_reading, exact),
                        expected,
                        "{rule} / {path} exact={exact} any_reading={any_reading}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_decoded_path_keeps_its_trailing_slash() {
        for (path, normalized) in [
            ("/x/", "/x/"),
            ("/x", "/x"),
            ("/x//", "/x/"),
            ("/x/.", "/x/"),
            ("/x/y/..", "/x/"),
            ("/%78/", "/x/"),
            ("/", "/"),
            ("//", "/"),
        ] {
            assert_eq!(normalized_path(path), normalized, "{path}");
        }
    }

    #[test]
    fn an_exact_deny_matches_its_path_as_any_server_reads_it() {
        for spelling in ["/admin", "//admin", "/%61dmin", "/./admin", "/x/../admin"] {
            assert!(
                path_rule_matches("/admin", spelling, true, true),
                "{spelling}"
            );
        }
        for other in ["/admin/", "/admin/x", "/admin%2Fx", "/admin-x"] {
            assert!(!path_rule_matches("/admin", other, true, true), "{other}");
        }
        for spelling in [
            "/admin/",
            "/admin/x",
            "//admin/x",
            "/%61dmin/x",
            "/admin%2Fx",
        ] {
            assert!(
                path_rule_matches("/admin/*", spelling, true, true),
                "{spelling}"
            );
        }
    }

    #[test]
    fn a_deny_matches_a_path_as_any_server_reads_it() {
        for spelling in [
            "/admin",
            "/admin/",
            "//admin",
            "/%61dmin/x",
            "/%61%64%6D%69%6E",
            "/admin%2Fx",
            "/./admin",
            "/x/../admin",
            "/%2e%2e/admin",
        ] {
            assert!(
                path_rule_matches("/admin", spelling, true, false),
                "{spelling}"
            );
        }
        // A server routing on the raw path serves this under `/public`.
        assert!(path_rule_matches(
            "/public",
            "/public/..%2Fadmin",
            true,
            false
        ));
        assert!(!path_rule_matches(
            "/public",
            "/public/..%2Fadmin",
            false,
            false
        ));
        assert!(!path_rule_matches("/admin", "/%2561dmin", true, false));
        assert!(!path_rule_matches("/admin", "/admin-x", true, false));
    }

    #[test]
    fn a_path_is_forwarded_in_the_spelling_it_was_judged_in() {
        for (sent, forwarded) in [
            ("/admin", "/admin"),
            ("/admin/", "/admin/"),
            ("//admin", "/admin"),
            ("/./admin", "/admin"),
            ("/x/../admin", "/admin"),
            ("/x/%2e%2E/admin", "/admin"),
            ("/x/..", "/"),
            ("/%61dmin?q=1;2", "/%61dmin?q=1;2"),
            ("/a%2Fb/c", "/a%2Fb/c"),
            ("/a%2fb/../c", "/c"),
            ("*", "*"),
        ] {
            assert_eq!(canonical_path(sent).as_deref(), Ok(forwarded), "{sent}");
        }
        for sent in [
            "/admin;x",
            "/admin;/",
            "/public/..;/admin",
            "/admin\\x",
            "\\admin",
            "/admin%5Cx",
            "/%2561dmin",
            "/%252F",
            "/public/..%2Fadmin",
            "/public/.%2F..%2Fadmin",
            "/a%2F%2Fb",
            "/admin%00",
            "/%C0%AE%C0%AE/admin",
            "/%ff",
            "/a%0Ab",
            "admin",
        ] {
            assert!(canonical_path(sent).is_err(), "{sent}");
        }
    }
}
