//! A VM's network policy rules, in the control plane API's own types (`PolicyRule` in
//! its public `openapi.json`), generated from `policy.schema.json`, which
//! `scripts/policy-schema.py` writes from that contract. BLAST enforces a
//! subset: outbound and inbound rules on ports, addresses, hosts, methods,
//! paths and headers, request header rewrites, and the secrets they name.
//! A rule using anything else is refused by the field's name, never kept
//! without being enforced. Here: what a rule is refused for, how the API's
//! changes to a policy are read, and how a read shows one.

use std::{collections::BTreeMap, sync::LazyLock};

use serde_json::{json, Value};

use super::spec::{Cidr, Network, INTERCEPTED_PORTS};

// The generated types derive what their fields allow; `Eq` is not
// among it for every one.
#[allow(clippy::derive_partial_eq_without_eq)]
mod generated {
    typify::import_types!(
        schema = "src/network/policy.schema.json",
        map_type = ::std::collections::BTreeMap,
        derives = [PartialEq],
    );
}
pub use generated::*;

/// The highest priority a rule may have.
const MAX_PRIORITY: u32 = 1_000_000;

/// How a credential reads once it leaves the worker.
const REDACTED: &str = "***";

/// Why a write is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// It cannot be applied as written.
    Invalid(String),
    /// It is valid, but uses `field`, which BLAST does not enforce.
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, Refusal>;

pub fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::Invalid(message.into())
}

fn unsupported(field: &str) -> Refusal {
    Refusal::Unsupported(field.to_owned())
}

static NO_MATCH: LazyLock<PolicyMatch> = LazyLock::new(PolicyMatch::default);

impl PolicyMatchPortsItem {
    pub const fn bounds(&self) -> (u16, u16) {
        match self {
            Self::Uint16(port) => (port.get(), port.get()),
            Self::Array([start, end]) => (start.get(), end.get()),
        }
    }
}

impl PolicyRule {
    pub fn criteria(&self) -> &PolicyMatch {
        self.match_.as_ref().unwrap_or(&NO_MATCH)
    }

    pub fn outbound(&self) -> bool {
        self.type_ == PolicyRuleType::Outbound
    }

    pub fn allows(&self) -> bool {
        self.action == PolicyAction::String(PolicyActionString::Allow)
    }

    pub const fn rewrite(&self) -> Option<&Rewrite> {
        match &self.action {
            PolicyAction::Object { rewrite, .. } => rewrite.as_ref(),
            PolicyAction::String(_) => None,
        }
    }

    /// An inbound `allow`: the rules that open the ports they name.
    pub fn opens_ports(&self) -> bool {
        !self.outbound() && self.allows()
    }

    /// Admits only the VM's owner, before its `match` decides.
    pub fn owner_only(&self) -> bool {
        self.auth == Some(PolicyRuleAuth::Arker)
    }

    /// Whether it decides each request rather than the connection.
    pub fn reads_requests(&self) -> bool {
        let m = self.criteria();
        m.methods.is_some()
            || m.paths.is_some()
            || !m.headers.is_empty()
            || self.rewrite().is_some()
    }
}

/// What one rule is refused for.
pub fn check_rule(id: &str, rule: &PolicyRule) -> Result<()> {
    let bytes = id.as_bytes();
    let valid_id = (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes.iter())
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(b));
    if !valid_id {
        return Err(invalid(format!(
            "rule id `{id}` must be 1 to 64 lowercase letters, digits, `.`, `_` or `-`, \
             starting with a letter or digit"
        )));
    }
    let at = |message: String| invalid(format!("rule `{id}`: {message}"));
    let m = rule.criteria();
    let unenforced = [
        ("query_params", !m.query_params.is_empty()),
        ("body_contains", m.body_contains.is_some()),
        ("connection_state", m.connection_state.is_some()),
        ("ssh_keys", m.ssh_keys.is_some()),
        ("via", m.via.is_some()),
        ("org_ids", m.org_ids.is_some()),
        ("expires_at", rule.expires_at.is_some()),
        ("auth", matches!(rule.auth, Some(PolicyRuleAuth::Token(_)))),
    ];
    if let Some((field, _)) = unenforced.iter().find(|(_, used)| *used) {
        return Err(unsupported(field));
    }
    check_action(&rule.action, &at)?;
    if rule.priority > MAX_PRIORITY {
        return Err(at(format!("`priority` must be at most {MAX_PRIORITY}")));
    }
    let lists = [
        ("ports", m.ports.as_ref().map(Vec::len)),
        ("ips", m.ips.as_ref().map(Vec::len)),
        ("hosts", m.hosts.as_ref().map(Vec::len)),
        ("methods", m.methods.as_ref().map(Vec::len)),
        ("paths", m.paths.as_ref().map(Vec::len)),
    ];
    if let Some((field, _)) = lists.iter().find(|(_, len)| *len == Some(0)) {
        return Err(at(format!("`match.{field}` must not be empty")));
    }
    if m.ips.is_some() && m.hosts.is_some() {
        return Err(at("`ips` and `hosts` are mutually exclusive".to_owned()));
    }
    if let Some(ip) = m.ips.iter().flatten().find(|ip| Cidr::parse(ip).is_none()) {
        return Err(at(format!("`{ip}` is not an address or CIDR")));
    }
    if let Some(port) = m.ports.iter().flatten().find(|port| {
        let (start, end) = port.bounds();
        start > end
    }) {
        return Err(at(format!("{port:?} is not a port range")));
    }
    if let Some(host) = m
        .hosts
        .iter()
        .flatten()
        .find(|host| policy_match::written(host).is_none())
    {
        return Err(at(format!("`{host}` is not a host or `*.` host")));
    }
    for path in m.paths.iter().flatten() {
        if !path.starts_with('/') {
            return Err(at(format!("path `{path}` must start with `/`")));
        }
        if path.trim_end_matches("/*").contains('*') {
            return Err(unsupported("*"));
        }
    }
    for (name, values) in &m.headers {
        check_header_name(name, &at)?;
        if values.is_empty() {
            return Err(at(format!("header `{name}` must list a value")));
        }
        check_written_values(values, &at)?;
    }
    if rule.auth.is_some() && !rule.opens_ports() {
        return Err(at(
            "`auth` is only for an inbound `allow` rule, which exposes its ports".to_owned(),
        ));
    }
    if rule.outbound() {
        check_outbound(rule, &at)
    } else {
        check_inbound(rule, &at)
    }
}

fn check_action(action: &PolicyAction, at: &dyn Fn(String) -> Refusal) -> Result<()> {
    match action {
        PolicyAction::String(PolicyActionString::Suspend) => Err(unsupported("suspend")),
        PolicyAction::String(PolicyActionString::Delete) => {
            Err(at("`delete` is only for schedule rules".to_owned()))
        }
        PolicyAction::String(_) => Ok(()),
        PolicyAction::Object {
            gate,
            rewrite,
            scaling,
            suspend,
        } => {
            let unenforced = [
                ("gate", gate.is_some()),
                ("scaling", scaling.is_some()),
                ("suspend", suspend.unwrap_or(false)),
            ];
            if let Some((field, _)) = unenforced.iter().find(|(_, used)| *used) {
                return Err(unsupported(field));
            }
            let rewrite = rewrite
                .as_ref()
                .ok_or_else(|| at("an object action needs `rewrite`".to_owned()))?;
            let unenforced = [
                ("rewrite.host", rewrite.host.is_some()),
                ("rewrite.path", rewrite.path.is_some()),
                ("rewrite.body", rewrite.body.is_some()),
                (
                    "rewrite.remove_query_params",
                    !rewrite.remove_query_params.is_empty(),
                ),
            ];
            if let Some((field, _)) = unenforced.iter().find(|(_, used)| *used) {
                return Err(unsupported(field));
            }
            for name in rewrite.headers.keys().chain(&rewrite.remove_headers) {
                check_header_name(name, at)?;
            }
            if let Some(name) = rewrite
                .headers
                .iter()
                .find(|(_, value)| hyper::header::HeaderValue::from_str(value).is_err())
                .map(|(name, _)| name)
            {
                return Err(at(format!(
                    "the value set for `{name}` is not a header value"
                )));
            }
            check_written_values(rewrite.headers.values(), at)
        }
    }
}

fn check_inbound(rule: &PolicyRule, at: &dyn Fn(String) -> Refusal) -> Result<()> {
    let m = rule.criteria();
    if m.hosts.is_some() {
        return Err(at("inbound rules cannot use `hosts`".to_owned()));
    }
    for (field, used) in [
        ("methods", m.methods.is_some()),
        ("paths", m.paths.is_some()),
    ] {
        if used {
            return Err(unsupported(field));
        }
    }
    if rule.rewrite().is_some() {
        return Err(unsupported("rewrite"));
    }
    if (m.ports.iter().flatten()).any(|port| matches!(port, PolicyMatchPortsItem::Array(_))) {
        return Err(at("inbound rules take single ports, not ranges".to_owned()));
    }
    if rule.opens_ports() && m.ports.is_none() {
        return Err(at(
            "an inbound `allow` must name the ports it opens".to_owned()
        ));
    }
    Ok(())
}

fn check_outbound(rule: &PolicyRule, at: &dyn Fn(String) -> Refusal) -> Result<()> {
    let m = rule.criteria();
    if m.vm_state.is_some() {
        return Err(at("`vm_state` is only for inbound rules".to_owned()));
    }
    // A rule on requests reads them only where they can be read.
    let unread = |port: &PolicyMatchPortsItem| {
        let (start, end) = port.bounds();
        start != end || !INTERCEPTED_PORTS.contains(&start)
    };
    if rule.reads_requests() && m.ports.iter().flatten().any(unread) {
        return Err(unsupported("ports"));
    }
    Ok(())
}

fn check_header_name(name: &str, at: &dyn Fn(String) -> Refusal) -> Result<()> {
    hyper::header::HeaderName::from_bytes(name.as_bytes())
        .map(drop)
        .map_err(|_| at(format!("`{name}` is not a header name")))
}

/// What a header value a rule matches or sets is refused for: the mask a
/// read shows in place of a credential, or a token the API fills in from
/// the request or the VM's organization, which BLAST does not.
fn check_written_values<'v>(
    values: impl IntoIterator<Item = &'v String>,
    at: &dyn Fn(String) -> Refusal,
) -> Result<()> {
    for value in values {
        if value == REDACTED {
            return Err(at(format!(
                "a header value is `{REDACTED}`, the mask a read shows in place of a \
                 credential; send the real value"
            )));
        }
        let mut filled = None;
        expand(value, |token| {
            let request_filled = matches!(
                token,
                "domain" | "path" | "method" | "vm_id" | "body" | "arker_api_key"
            ) || token.starts_with("header:");
            if request_filled && filled.is_none() {
                filled = Some(format!("${token}"));
            }
            None
        });
        if let Some(token) = filled {
            return Err(unsupported(&token));
        }
    }
    Ok(())
}

/// What a set of rules is refused for together: two of a type sharing a
/// priority, which leaves their order unsaid.
pub fn check_ranks(rules: &BTreeMap<String, PolicyRule>) -> Result<()> {
    let mut ranked = BTreeMap::new();
    for (id, rule) in rules {
        if let Some(other) = ranked.insert((rule.outbound(), rule.priority), id) {
            return Err(invalid(format!(
                "rules `{other}` and `{id}` have the same type and priority {}",
                rule.priority
            )));
        }
    }
    Ok(())
}

/// `text` with each `$` token replaced by what `value` gives for its name, or
/// kept as written when it gives nothing, and `$$` read as `$`.
pub fn expand(text: &str, mut value: impl FnMut(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        if let Some(after) = after.strip_prefix('$') {
            out.push('$');
            rest = after;
            continue;
        }
        let (name, written_len) = after.strip_prefix('{').map_or_else(
            || {
                let end = after
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after.len());
                (&after[..end], end)
            },
            |braced| {
                braced
                    .find('}')
                    .map_or(("", 0), |end| (&braced[..end], end + 2))
            },
        );
        if name.is_empty() {
            out.push('$');
            rest = after;
            continue;
        }
        out.push_str(&value(name).unwrap_or_else(|| rest[at..=at + written_len].to_owned()));
        rest = &after[written_len..];
    }
    out.push_str(rest);
    out
}

/// A change to a VM's policy, as the API's `PolicyUpdate`: each rule or
/// secret it names is written, or removed when null, and the rest are kept.
/// The deprecated ordered list, and a `PolicyWriteRequest`, replace the
/// whole policy instead.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Change {
    rules: BTreeMap<String, Option<PolicyRule>>,
    secrets: BTreeMap<String, Option<String>>,
    replacing: bool,
}

impl Change {
    /// Reads an API `PolicyUpdate`.
    pub fn parse(value: &Value) -> Result<Self> {
        let fields = value
            .as_object()
            .ok_or_else(|| invalid("`policies` must be an object"))?;
        let mut change = Self::default();
        for (name, field) in fields {
            match name.as_str() {
                "rules" => {
                    let rules = field
                        .as_object()
                        .ok_or_else(|| invalid("`policies.rules` must be an object"))?;
                    for (id, rule) in rules {
                        let rule = (!rule.is_null()).then(|| parse_rule(id, rule.clone()));
                        change.rules.insert(id.clone(), rule.transpose()?);
                    }
                }
                "secrets" => change.secrets = parse_secrets(field, true)?,
                "policies" if field.is_null() => {}
                "policies" => change.replace_with(field)?,
                other => return Err(invalid(format!("`policies.{other}` is not a field"))),
            }
        }
        if change.replacing && fields.contains_key("rules") {
            return Err(invalid(
                "`policies.policies` cannot be combined with `rules`",
            ));
        }
        Ok(change)
    }

    /// Reads an API `PolicyWriteRequest`: a whole policy, as an ordered list.
    pub fn parse_replacement(value: &Value) -> Result<Self> {
        let fields = value
            .as_object()
            .ok_or_else(|| invalid("the policy must be an object"))?;
        let mut change = Self::whole();
        for (name, field) in fields {
            match name.as_str() {
                "policies" => change.replace_with(field)?,
                "secrets" => change.secrets = parse_secrets(field, false)?,
                // Read-only fields a client may send back as it read them.
                "hostname" | "mitm_domains" | "warnings" => {}
                other => return Err(invalid(format!("`{other}` is not a field"))),
            }
        }
        Ok(change)
    }

    /// The deprecated ordered list: rules `rule-0`, `rule-1`, … ranked by
    /// position, spaced so one can later be put between any two. An inbound
    /// `allow` in it admits the VM's owner unless it says otherwise.
    fn replace_with(&mut self, list: &Value) -> Result<()> {
        let entries = list
            .as_array()
            .ok_or_else(|| invalid("`policies` must be a list"))?;
        let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let step = (MAX_PRIORITY / count.max(1)).min(100);
        self.replacing = true;
        for (position, (entry, rank)) in entries.iter().zip((1..=count).rev()).enumerate() {
            let mut entry = entry.clone();
            if let Some(fields) = entry.as_object_mut() {
                fields.insert("priority".into(), json!(rank * step));
                let opens = fields.get("type") == Some(&json!("inbound"))
                    && fields.get("action") == Some(&json!("allow"));
                if opens {
                    fields.entry("auth").or_insert(json!("arker"));
                }
            }
            let id = format!("rule-{position}");
            let rule = parse_rule(&id, entry)?;
            self.rules.insert(id, Some(rule));
        }
        Ok(())
    }

    /// The change that writes a whole policy, whatever the one before held.
    pub fn whole() -> Self {
        Self {
            replacing: true,
            ..Self::default()
        }
    }

    /// `network` with this change written over its rules and secrets, or why
    /// the secrets its rules name refuse it.
    pub fn apply(&self, network: &Network) -> Result<Network> {
        let mut changed = network.clone();
        if self.replacing {
            changed.rules.clear();
            changed.secrets.clear();
        }
        merge(&mut changed.rules, &self.rules);
        merge(&mut changed.secrets, &self.secrets);
        self.check_secrets(network, &changed)?;
        Ok(changed)
    }

    /// Refuses `changed`, this change written over `held`, when a rule names a
    /// secret it does not have. A rule held before the check stays as it is:
    /// a write to anything else passes, and so does its rewrite sent again as
    /// held, under its id or anywhere in a list, which renumbers every rule.
    pub fn check_secrets(&self, held: &Network, changed: &Network) -> Result<()> {
        for (id, rule) in &changed.rules {
            let written = self.replacing || self.rules.contains_key(id);
            let missing = |values: Vec<&String>, refused: &dyn Fn(&String) -> bool| {
                (values.into_iter().flat_map(|value| secret_names(value)))
                    .find(|name| !changed.secrets.contains_key(name) && refused(name))
            };
            let matched = rule.criteria().headers.values().flatten().collect();
            if let Some(name) = missing(matched, &|name| written || self.secrets.contains_key(name))
            {
                return Err(invalid(format!(
                    "rule `{id}`: secret `{name}` is not in the VM's `secrets`; a match or token \
                     can only use a secret the policy holds"
                )));
            }
            let resent = held.rules.iter().any(|(held_id, stored)| {
                stored.rewrite() == rule.rewrite() && (self.replacing || held_id == id)
            });
            let set = rule.rewrite().map(|rewrite| rewrite.headers.values());
            if let Some(name) = missing(set.into_iter().flatten().collect(), &|name| {
                (written && !resent) || held.secrets.contains_key(name)
            }) {
                return Err(invalid(format!(
                    "rule `{id}`: secret `{name}` is not in the VM's `secrets`; a rewrite or gate \
                     would send `${{secret:{name}}}` as written"
                )));
            }
        }
        Ok(())
    }
}

/// The secrets `text` names with `${secret:NAME}`.
fn secret_names(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    expand(text, |token| {
        names.extend(token.strip_prefix("secret:").map(str::to_owned));
        None
    });
    names
}

fn merge<V: Clone>(map: &mut BTreeMap<String, V>, changes: &BTreeMap<String, Option<V>>) {
    for (key, change) in changes {
        match change {
            Some(value) => map.insert(key.clone(), value.clone()),
            None => map.remove(key),
        };
    }
}

fn parse_rule(id: &str, value: Value) -> Result<PolicyRule> {
    if let Some(kind @ ("schedule" | "lifecycle" | "resources")) =
        value.get("type").and_then(Value::as_str)
    {
        return Err(unsupported(kind));
    }
    serde_json::from_value(value).map_err(|error| invalid(format!("rule `{id}`: {error}")))
}

fn parse_secrets(value: &Value, nullable: bool) -> Result<BTreeMap<String, Option<String>>> {
    let secrets = value
        .as_object()
        .ok_or_else(|| invalid("`secrets` must be an object"))?;
    secrets
        .iter()
        .map(|(name, value)| match value {
            Value::String(text) => Ok((name.clone(), Some(text.clone()))),
            Value::Null if nullable => Ok((name.clone(), None)),
            _ => Err(invalid(format!("secret `{name}` must be a string"))),
        })
        .collect()
}

/// `rule` as a read shows it: header values it matches or sets masked.
fn shown(rule: &PolicyRule) -> Value {
    let mut shown = serde_json::to_value(rule).expect("a rule serializes");
    let masked = |values: Option<&mut Value>| {
        for value in values
            .and_then(Value::as_object_mut)
            .into_iter()
            .flat_map(|map| map.values_mut())
        {
            match value {
                Value::Array(values) => values.fill(json!(REDACTED)),
                value => *value = json!(REDACTED),
            }
        }
    };
    masked(shown.pointer_mut("/match/headers"));
    masked(shown.pointer_mut("/action/rewrite/headers"));
    shown
        .as_object_mut()
        .expect("a rule is an object")
        .entry("match")
        .or_insert(json!({}));
    shown
}

impl Network {
    /// The `policies` of a VM object (the API's `VmPolicies`), credentials
    /// masked.
    pub fn vm_policies(&self) -> Value {
        let rules: serde_json::Map<String, Value> = self
            .rules
            .iter()
            .map(|(id, rule)| (id.clone(), shown(rule)))
            .collect();
        self.with_derived(json!({ "rules": rules }))
    }

    /// The policy as the deprecated `GET /vms/{id}/policies` reads it (the
    /// API's `PolicyDoc`), credentials masked, without its `hostname`, which
    /// the control plane knows.
    pub fn policy_doc(&self) -> Value {
        let entries: Vec<Value> = self
            .ranked()
            .map(|(_, rule)| {
                let mut entry = shown(rule);
                entry
                    .as_object_mut()
                    .map(|fields| fields.remove("priority"));
                entry
            })
            .collect();
        self.with_derived(json!({ "policies": entries }))
    }

    fn with_derived(&self, mut shown: Value) -> Value {
        if !self.secrets.is_empty() {
            shown["secrets"] = self
                .secrets
                .keys()
                .map(|name| (name.clone(), json!(REDACTED)))
                .collect();
        }
        // The hosts whose connections are terminated to read their requests.
        let mut domains: Vec<&String> = Vec::new();
        for (_, rule) in self
            .ranked()
            .filter(|(_, rule)| rule.outbound() && rule.reads_requests())
        {
            for host in rule.criteria().hosts.iter().flatten() {
                if !domains.contains(&host) {
                    domains.push(host);
                }
            }
        }
        if !domains.is_empty() {
            shown["mitm_domains"] = json!(domains);
        }
        shown
    }
}

#[cfg(test)]
#[allow(clippy::literal_string_with_formatting_args)]
mod tests {
    use super::*;

    fn written(change: &Value) -> Result<Network> {
        let network = Change::parse(change)?.apply(&Network::default())?;
        super::super::spec::validate(&network)?;
        Ok(network)
    }

    #[test]
    fn what_blast_does_not_enforce_is_refused_by_name() {
        let refused = |rule: Value| written(&json!({"rules": {"r": rule}})).unwrap_err();
        let cases = [
            (
                json!({"type": "outbound", "priority": 1, "action": {"gate": {"host": "x", "allow_on_status": [200]}}}),
                "gate",
            ),
            (
                json!({"type": "outbound", "priority": 1, "action": "suspend"}),
                "suspend",
            ),
            (
                json!({"type": "outbound", "priority": 1, "action": {"rewrite": {"host": "x"}}}),
                "rewrite.host",
            ),
            (
                json!({"type": "outbound", "priority": 1, "match": {"query_params": {"a": ["b"]}}, "action": "allow"}),
                "query_params",
            ),
            (
                json!({"type": "inbound", "priority": 1, "match": {"ports": [80]}, "auth": {"token": "t"}, "action": "allow"}),
                "auth",
            ),
            (
                json!({"type": "inbound", "priority": 1, "match": {"ports": [80]}, "expires_at": "2999-01-01T00:00:00Z", "action": "allow"}),
                "expires_at",
            ),
            (
                json!({"type": "schedule", "at": "2999-01-01T00:00:00Z", "action": "delete"}),
                "schedule",
            ),
            (
                json!({"type": "outbound", "priority": 1, "action": {"rewrite": {"headers": {"x": "$path"}}}}),
                "$path",
            ),
            (
                json!({"type": "inbound", "priority": 1, "match": {"ports": [80], "headers": {"x": ["$vm_id"]}}, "action": "allow"}),
                "$vm_id",
            ),
            (
                json!({"type": "outbound", "priority": 1, "match": {"ports": [8080], "paths": ["/"]}, "action": "allow"}),
                "ports",
            ),
            (
                json!({"type": "outbound", "priority": 1, "match": {"paths": ["/a*"]}, "action": "deny"}),
                "*",
            ),
        ];
        for (rule, field) in cases {
            assert_eq!(
                refused(rule),
                Refusal::Unsupported(field.to_owned()),
                "{field}"
            );
        }
    }

    #[test]
    fn what_cannot_be_applied_as_written_is_invalid() {
        for rules in [
            json!({"r": {"type": "inbound", "priority": 1, "match": {"ports": [[3000, 4000]]}, "action": "deny"}}),
            json!({"r": {"type": "outbound", "priority": 1, "match": {"hosts": []}, "action": "allow"}}),
            json!({"r": {"type": "inbound", "priority": 1, "match": {"ports": [80], "headers": {"x": ["***"]}}, "action": "allow"}}),
            json!({"R": {"type": "outbound", "priority": 1, "action": "allow"}}),
            json!({"r": {"type": "outbound", "priority": 1, "action": "allow", "extra": 1}}),
            json!({"a": {"type": "outbound", "priority": 1, "action": "allow"},
                   "b": {"type": "outbound", "priority": 1, "action": "deny"}}),
        ] {
            assert!(
                matches!(written(&json!({"rules": rules})), Err(Refusal::Invalid(_))),
                "{rules}"
            );
        }
    }

    #[test]
    fn a_change_merges_and_null_removes() {
        let current = written(&json!({
            "rules": {"a": {"type": "outbound", "priority": 1, "action": "allow"}},
            "secrets": {"S": "s"},
        }))
        .unwrap();

        let changed = Change::parse(&json!({
            "rules": {"a": null, "b": {"type": "outbound", "priority": 2, "action": "deny"}},
            "secrets": {"S": null, "T": "t"},
        }))
        .unwrap()
        .apply(&current)
        .unwrap();

        assert_eq!(changed.rules.keys().collect::<Vec<_>>(), ["b"]);
        assert_eq!(changed.secrets.keys().collect::<Vec<_>>(), ["T"]);
    }

    #[test]
    fn the_ordered_list_replaces_the_policy_ranked_by_position() {
        let current = written(&json!({"secrets": {"S": "s"}})).unwrap();

        let replaced = Change::parse_replacement(&json!({"policies": [
            {"type": "inbound", "match": {"ports": [8080]}, "action": "allow"},
            {"type": "outbound", "action": "deny"},
        ]}))
        .unwrap()
        .apply(&current)
        .unwrap();

        assert_eq!(replaced.rules["rule-0"].priority, 200);
        assert!(replaced.rules["rule-0"].owner_only());
        assert_eq!(replaced.rules["rule-1"].priority, 100);
        assert!(replaced.secrets.is_empty());
    }

    #[test]
    fn a_rule_may_not_name_a_secret_the_policy_lacks() {
        let rewrite = |value: &str, priority: u32| {
            json!({"type": "outbound", "priority": priority, "match": {"hosts": ["a.com"]},
                "action": {"rewrite": {"headers": {"x": value}}}})
        };
        let matched = json!({"type": "outbound", "priority": 1,
            "match": {"hosts": ["a.com"], "headers": {"x": ["${secret:S}"]}}, "action": "deny"});
        let change = |body: Value, held: &Network| Change::parse(&body).unwrap().apply(held);
        let refused = |body: Value, held: &Network| match change(body, held) {
            Err(Refusal::Invalid(message)) => message,
            other => panic!("not refused: {other:?}"),
        };
        let sent = "rule `r`: secret `S` is not in the VM's `secrets`; a rewrite or gate would \
                    send `${secret:S}` as written";
        let used = "rule `r`: secret `S` is not in the VM's `secrets`; a match or token can only \
                    use a secret the policy holds";
        let empty = Network::default();

        for (rule, message) in [(rewrite("Bearer ${secret:S}", 1), sent), (matched, used)] {
            assert_eq!(refused(json!({"rules": {"r": rule}}), &empty), message);
            let held =
                change(json!({"rules": {"r": rule}, "secrets": {"S": "s"}}), &empty).unwrap();
            assert_eq!(refused(json!({"secrets": {"S": null}}), &held), message);
            assert_eq!(
                refused(json!({"policies": [rule]}), &held),
                message.replace("`r`", "`rule-0`")
            );
            for passes in [
                json!({"secrets": {"S": "new"}}),
                json!({"rules": {"r": null}, "secrets": {"S": null}}),
            ] {
                assert!(change(passes, &held).is_ok());
            }
        }

        // A policy held since before the check, whose rewrite names a secret
        // it lacks.
        let mut held = empty.clone();
        held.rules = change(
            json!({"rules": {"r": rewrite("${secret:S}", 1)}, "secrets": {"S": "s"}}),
            &empty,
        )
        .unwrap()
        .rules;
        for passes in [
            json!({"rules": {"other": rewrite("plain", 2)}}),
            json!({"rules": {"r": rewrite("${secret:S}", 3)}}),
            json!({"secrets": {"S": null, "T": "t"}}),
            json!({"policies": [rewrite("plain", 1), rewrite("${secret:S}", 1)]}),
        ] {
            assert!(change(passes.clone(), &held).is_ok(), "{passes}");
        }
        assert_eq!(
            refused(json!({"rules": {"r": rewrite("a ${secret:S}", 1)}}), &held),
            sent
        );
        assert_eq!(
            refused(json!({"rules": {"copy": rewrite("${secret:S}", 2)}}), &held),
            sent.replace("`r`", "`copy`")
        );
    }

    #[test]
    fn a_read_masks_every_credential() {
        let network = written(&json!({
            "rules": {"gateway": {"type": "outbound", "priority": 1,
                "match": {"hosts": ["api.example.com"], "headers": {"authorization": ["Bearer x"]}},
                "action": {"rewrite": {"headers": {"authorization": "Bearer ${secret:K}"}}}}},
            "secrets": {"K": "k"},
        }))
        .unwrap();

        for shown in [network.vm_policies(), network.policy_doc()] {
            let text = shown.to_string();
            assert!(
                !text.contains("Bearer") && !text.contains("\"k\""),
                "{text}"
            );
            assert_eq!(shown["mitm_domains"], json!(["api.example.com"]));
        }
    }
}
