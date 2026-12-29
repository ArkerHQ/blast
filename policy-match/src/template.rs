//! A policy's templates: the `$`-tokens a header value, path or body may hold,
//! and the secrets a write may leave its rules naming.

use std::{borrow::Cow, collections::BTreeMap};

/// A `$`-token of a template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token<'t> {
    Domain,
    Method,
    VmId,
    Path,
    Body,
    /// An API key of the VM's organization; only a match value may name it.
    OrgApiKey,
    /// `${secret:NAME}`.
    Secret(&'t str),
    /// `${header:NAME}`.
    Header(&'t str),
}

/// The tokens written by name, bare (`$name`) or braced (`${name}`).
const NAMED_TOKENS: [(&str, Token<'static>); 6] = [
    ("domain", Token::Domain),
    ("method", Token::Method),
    ("vm_id", Token::VmId),
    ("path", Token::Path),
    ("body", Token::Body),
    ("arker_api_key", Token::OrgApiKey),
];

/// Scan `tmpl` for its tokens and splice in what
/// `resolve` returns for each. `None` leaves the token literal (the `$` is
/// kept and scanning resumes after it).
pub fn expand<'a>(
    tmpl: &str,
    mut resolve: impl FnMut(Token<'_>) -> Option<Cow<'a, str>>,
) -> String {
    let mut out = String::new();
    let result: Result<(), std::convert::Infallible> = scan_template(tmpl, |literal, token| {
        match token {
            Some(token) => match resolve(token) {
                Some(value) => out.push_str(&value),
                None => return Ok(false),
            },
            None => out.push_str(literal),
        }
        Ok(true)
    });
    match result {
        Ok(()) => out,
        Err(never) => match never {},
    }
}

/// One grammar for bounded expansion and policy-token discovery. An unresolved
/// token resumes after its dollar sign. `emit` takes the text between tokens,
/// or a token with the text that writes it.
///
/// # Errors
///
/// What `emit` fails with, which ends the scan.
#[allow(clippy::option_if_let_else)]
pub fn scan_template<E>(
    tmpl: &str,
    mut emit: impl FnMut(&str, Option<Token<'_>>) -> Result<bool, E>,
) -> Result<(), E> {
    let mut rest = tmpl;
    let mut next_brace = None;
    let mut exhausted_braces = false;
    while let Some(pos) = rest.find('$') {
        emit(&rest[..pos], None)?;
        let after = &rest[pos + 1..];
        if let Some(tail) = after.strip_prefix('$') {
            emit("$", None)?;
            rest = tail;
            continue;
        }
        let token = if let Some(inner) = after.strip_prefix('{') {
            let start = tmpl.len() - inner.len();
            if next_brace.is_some_and(|end| end < start) {
                next_brace = None;
            }
            if next_brace.is_none() && !exhausted_braces {
                next_brace = inner.find('}').map(|end| start + end);
                exhausted_braces = next_brace.is_none();
            }
            next_brace.map(|end| end - start).and_then(|end| {
                let name = &inner[..end];
                let token = if let Some(secret) = name.strip_prefix("secret:") {
                    Some(Token::Secret(secret))
                } else if let Some(header) = name.strip_prefix("header:") {
                    Some(Token::Header(header))
                } else {
                    NAMED_TOKENS
                        .iter()
                        .find(|(named, _)| *named == name)
                        .map(|(_, token)| *token)
                };
                token.map(|token| (end + 2, token))
            })
        } else {
            NAMED_TOKENS.iter().find_map(|(name, token)| {
                let tail = after.strip_prefix(*name)?;
                let boundary = tail
                    .chars()
                    .next()
                    .map_or(true, |c| !c.is_ascii_alphanumeric() && c != '_');
                boundary.then_some((name.len(), *token))
            })
        };
        if let Some((length, token)) = token {
            if emit(&rest[pos..=pos + length], Some(token))? {
                rest = &after[length..];
                continue;
            }
        }
        emit("$", None)?;
        rest = after;
    }
    emit(rest, None)?;
    Ok(())
}

/// The secret names `template` reads with `${secret:NAME}`.
#[must_use]
pub fn secret_names(template: &str) -> Vec<String> {
    let mut names = Vec::new();
    expand(template, |token| match token {
        // Read on past the name, which may hold a `$`.
        Token::Secret(name) => {
            names.push(name.to_string());
            Some(Cow::Borrowed(""))
        }
        _ => None,
    });
    names
}

/// A write to a policy's secrets: those it held, those the write names, and
/// those the policy holds after it.
pub struct SecretWrite<'a> {
    pub held: &'a BTreeMap<String, String>,
    pub named: &'a BTreeMap<String, Option<String>>,
    pub left: &'a BTreeMap<String, String>,
}

impl SecretWrite<'_> {
    /// Refuses rule `id` of the policy the write leaves when it names a secret
    /// the policy does not have. `matched` are its match values and token, and
    /// `sent` its rewrite's and gate's templates. A rule the write does not
    /// write (`written`) is left as it is unless the write removes the secret,
    /// and so is a rewrite and gate sent again as stored (`resent`). A match or
    /// token is not: without its secret it matches nothing, so a `deny` by it
    /// would refuse nothing.
    ///
    /// # Errors
    ///
    /// The refusal, naming the rule and the secret.
    pub fn check<M: AsRef<str>, S: AsRef<str>>(
        &self,
        id: &str,
        (written, resent): (bool, bool),
        matched: impl IntoIterator<Item = M>,
        sent: impl IntoIterator<Item = S>,
    ) -> Result<(), String> {
        let missing = |name: &String| !self.left.contains_key(name);
        let matched = (matched
            .into_iter()
            .flat_map(|value| secret_names(value.as_ref())))
        .find(|name| missing(name) && (written || self.named.contains_key(name)));
        if let Some(name) = matched {
            return Err(format!(
                "rule `{id}`: secret `{name}` is not in the VM's `secrets`; a match or token can \
                 only use a secret the policy holds"
            ));
        }
        let sent = (sent
            .into_iter()
            .flat_map(|value| secret_names(value.as_ref())))
        .find(|name| missing(name) && ((written && !resent) || self.held.contains_key(name)));
        sent.map_or(Ok(()), |name| {
            Err(format!(
                "rule `{id}`: secret `{name}` is not in the VM's `secrets`; a rewrite or gate \
                 would send `${{secret:{name}}}` as written"
            ))
        })
    }
}
