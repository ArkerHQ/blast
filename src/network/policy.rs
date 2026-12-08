//! A VM's network policy as the Arker API writes and reads it (`PolicyUpdate`,
//! `PolicyWriteRequest`, `VmPolicies` and `PolicyDoc` in its `openapi.json`),
//! for the part of it BLAST enforces: outbound and inbound rules on ports,
//! addresses, hosts, methods, paths and headers, request header rewrites, and
//! the secrets they name. A policy using anything else is refused, never
//! kept without being enforced.
//!
//! The policy is kept as written, in its VM's [`Network::document`], and
//! compiled into the rules BLAST applies ([`Policy::network`]). Rules are
//! evaluated highest priority first, ties by id, and the first that matches
//! decides. A bare host or path takes in only itself; `*.x` takes in every
//! name under `x`, and a path ending `/*` every path below it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::spec::{
    self, Action, Egress, EgressRule, Exposure, HostName, HttpRule, Inbound, InboundRule, Network,
    PathMatch, VmStateMatch, INTERCEPTED_PORTS,
};

/// The highest priority a rule may have.
const MAX_PRIORITY: u32 = 1_000_000;

/// How a credential reads once it leaves the worker.
const REDACTED: &str = "***";

/// Why a policy is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// It is not a valid policy.
    Invalid(String),
    /// It is valid, but uses `field`, which BLAST does not enforce.
    Unsupported(String),
}

impl Refusal {
    /// The message of an [`Refusal::Unsupported`] refusal.
    pub fn unsupported_message(field: &str) -> String {
        format!(
            "Network policy rules that use `{field}` are not available for VMs on BLAST workers"
        )
    }
}

type Result<T> = std::result::Result<T, Refusal>;

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::Invalid(message.into())
}

fn unsupported(field: &str) -> Refusal {
    Refusal::Unsupported(field.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
}

/// Who an inbound `allow` lets in before its `match` decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Auth {
    Open,
    /// The VM's owner.
    Arker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Port {
    Single(u16),
    Range([u16; 2]),
}

impl Port {
    fn bounds(self) -> (u16, u16) {
        match self {
            Self::Single(port) => (port, port),
            Self::Range(range) => range.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<Port>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ips: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_state: Option<VmStateMatch>,
}

impl Match {
    /// Whether it reads requests rather than connections.
    fn reads_requests(&self) -> bool {
        self.methods.is_some() || self.paths.is_some() || !self.headers.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_headers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuleAction {
    Simple(Action),
    Rewrite { rewrite: Rewrite },
}

/// One rule, as kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(rename = "type")]
    pub direction: Direction,
    pub priority: u32,
    #[serde(rename = "match", default)]
    pub matches: Match,
    pub action: RuleAction,
    /// Set on an inbound `allow`, and only there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
}

impl Rule {
    /// An inbound `allow`: the rules that open the ports they name.
    fn opens_ports(&self) -> bool {
        self.direction == Direction::Inbound && self.action == RuleAction::Simple(Action::Allow)
    }

    /// Whether it needs its connections terminated to be applied.
    fn reads_requests(&self) -> bool {
        self.matches.reads_requests() || matches!(self.action, RuleAction::Rewrite { .. })
    }
}

/// A VM's whole policy, as kept in its [`Network::document`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub rules: BTreeMap<String, Rule>,
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
}

/// A change to a policy, as the API's `PolicyUpdate`: each rule or secret it
/// names is written, or removed when null, and the rest are kept; the
/// deprecated `policies` list instead replaces the whole policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Change {
    rules: BTreeMap<String, Option<Rule>>,
    secrets: BTreeMap<String, Option<String>>,
    replacing: Option<BTreeMap<String, Rule>>,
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
                        check_rule_id(id)?;
                        let rule = match rule {
                            Value::Null => None,
                            rule => Some(parse_rule(id, rule, Form::Keyed)?),
                        };
                        change.rules.insert(id.clone(), rule);
                    }
                }
                "secrets" => change.secrets = parse_secrets(field, true)?,
                "policies" if field.is_null() => {}
                "policies" => change.replacing = Some(parse_ordered(field)?),
                other => return Err(invalid(format!("`policies.{other}` is not a field"))),
            }
        }
        if change.replacing.is_some() && !change.rules.is_empty() {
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
        let mut change = Self {
            replacing: Some(BTreeMap::new()),
            ..Self::default()
        };
        for (name, field) in fields {
            match name.as_str() {
                "policies" => change.replacing = Some(parse_ordered(field)?),
                "secrets" => change.secrets = parse_secrets(field, false)?,
                // Read-only fields a client may send back as it read them.
                "hostname" | "mitm_domains" | "warnings" => {}
                other => return Err(invalid(format!("`{other}` is not a field"))),
            }
        }
        Ok(change)
    }

    /// The policy that results from this change over `current`, checked.
    pub fn apply(&self, current: &Policy) -> Result<Policy> {
        let mut policy = self.replacing.as_ref().map_or_else(
            || current.clone(),
            |rules| Policy {
                rules: rules.clone(),
                secrets: BTreeMap::new(),
            },
        );
        merge(&mut policy.rules, &self.rules);
        merge(&mut policy.secrets, &self.secrets);
        policy.check()?;
        Ok(policy)
    }
}

fn merge<V: Clone>(map: &mut BTreeMap<String, V>, changes: &BTreeMap<String, Option<V>>) {
    for (key, change) in changes {
        match change {
            Some(value) => map.insert(key.clone(), value.clone()),
            None => map.remove(key),
        };
    }
}

fn check_rule_id(id: &str) -> Result<()> {
    let bytes = id.as_bytes();
    let valid = (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase() | bytes[0].is_ascii_digit()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(b));
    if valid {
        Ok(())
    } else {
        Err(invalid(format!(
            "rule id `{id}` must be 1 to 64 lowercase letters, digits, `.`, `_` or `-`, \
             starting with a letter or digit"
        )))
    }
}

fn parse_secrets(value: &Value, nullable: bool) -> Result<BTreeMap<String, Option<String>>> {
    let secrets = value
        .as_object()
        .ok_or_else(|| invalid("`secrets` must be an object"))?;
    secrets
        .iter()
        .map(|(name, value)| match value {
            Value::String(text) if text == REDACTED => Err(invalid(format!(
                "secret `{name}`: `{REDACTED}` is not a value; send the secret itself"
            ))),
            Value::String(text) => Ok((name.clone(), Some(text.clone()))),
            Value::Null if nullable => Ok((name.clone(), None)),
            _ => Err(invalid(format!("secret `{name}` must be a string"))),
        })
        .collect()
}

/// The deprecated ordered list: rules `rule-0`, `rule-1`, … ranked by
/// position, spaced so one can later be put between any two.
fn parse_ordered(value: &Value) -> Result<BTreeMap<String, Rule>> {
    let entries = value
        .as_array()
        .ok_or_else(|| invalid("`policies` must be a list"))?;
    let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
    let step = (MAX_PRIORITY / count.max(1)).min(100);
    entries
        .iter()
        .zip((1..=count).rev())
        .enumerate()
        .map(|(position, (entry, rank))| {
            let id = format!("rule-{position}");
            let mut rule = parse_rule(&id, entry, Form::Ordered)?;
            rule.priority = rank * step;
            Ok((id, rule))
        })
        .collect()
}

/// How a rule was written: in a `rules` map, keyed and ranked by its own
/// `priority`, or in the deprecated ordered list.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Keyed,
    Ordered,
}

/// A rule as written, with every field the API defines, so a field BLAST
/// does not enforce is refused by name rather than as unknown.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenRule {
    #[serde(rename = "type")]
    direction: Direction,
    priority: Option<u32>,
    #[serde(rename = "match", default)]
    matches: Option<WrittenMatch>,
    action: Value,
    auth: Option<Value>,
    expires_at: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenMatch {
    ports: Option<Vec<Port>>,
    ips: Option<Vec<String>>,
    hosts: Option<Vec<String>>,
    methods: Option<Vec<String>>,
    paths: Option<Vec<String>>,
    headers: Option<BTreeMap<String, Vec<String>>>,
    vm_state: Option<VmStateMatch>,
    query_params: Option<Value>,
    body_contains: Option<Value>,
    connection_state: Option<Value>,
    via: Option<Value>,
    org_ids: Option<Value>,
    ssh_keys: Option<Value>,
}

fn parse_rule(id: &str, value: &Value, form: Form) -> Result<Rule> {
    let at = |message: String| invalid(format!("rule `{id}`: {message}"));
    // Schedule and lifecycle rules have their own shape.
    if let Some(kind) = value.get("type").and_then(Value::as_str) {
        if !matches!(kind, "outbound" | "inbound") {
            return match kind {
                "schedule" | "lifecycle" | "resources" => Err(unsupported(kind)),
                _ => Err(at(format!("`{kind}` is not a rule type"))),
            };
        }
    }
    let written: WrittenRule =
        serde_json::from_value(value.clone()).map_err(|error| at(error.to_string()))?;
    let priority = match (form, written.priority) {
        (_, Some(priority)) if priority > MAX_PRIORITY => {
            return Err(at(format!("`priority` must be at most {MAX_PRIORITY}")))
        }
        (_, Some(priority)) => priority,
        (Form::Keyed, None) => return Err(at("`priority` is required".to_owned())),
        (Form::Ordered, None) => 0,
    };
    let written_match = written.matches.unwrap_or(WrittenMatch {
        ports: None,
        ips: None,
        hosts: None,
        methods: None,
        paths: None,
        headers: None,
        vm_state: None,
        query_params: None,
        body_contains: None,
        connection_state: None,
        via: None,
        org_ids: None,
        ssh_keys: None,
    });
    let unenforced = [
        ("query_params", written_match.query_params.is_some()),
        ("body_contains", written_match.body_contains.is_some()),
        ("connection_state", written_match.connection_state.is_some()),
        ("ssh_keys", written_match.ssh_keys.is_some()),
        ("via", written_match.via.is_some()),
        ("org_ids", written_match.org_ids.is_some()),
    ];
    if let Some((field, _)) = unenforced.iter().find(|(_, used)| *used) {
        return Err(unsupported(field));
    }
    let matches = Match {
        ports: written_match.ports,
        ips: written_match.ips,
        hosts: written_match.hosts,
        methods: written_match.methods,
        paths: written_match.paths,
        headers: written_match.headers.unwrap_or_default(),
        vm_state: written_match.vm_state,
    };
    let action = parse_action(&written.action, &at)?;
    if written.expires_at.is_some() {
        return Err(unsupported("expires_at"));
    }
    let auth = match written.auth {
        None | Some(Value::Null) => None,
        Some(Value::String(auth)) if auth == "open" => Some(Auth::Open),
        Some(Value::String(auth)) if auth == "arker" => Some(Auth::Arker),
        Some(Value::Object(_)) => return Err(unsupported("auth")),
        Some(_) => return Err(at("`auth` must be `open` or `arker`".to_owned())),
    };
    let mut rule = Rule {
        direction: written.direction,
        priority,
        matches,
        action,
        auth: None,
    };
    if rule.opens_ports() {
        // A keyed rule without `auth` lets its `match` alone decide; an
        // ordered one admits the VM's owner.
        rule.auth = Some(auth.unwrap_or(match form {
            Form::Keyed => Auth::Open,
            Form::Ordered => Auth::Arker,
        }));
    } else if auth.is_some() {
        return Err(at(
            "`auth` is only for an inbound `allow` rule, which exposes its ports".to_owned(),
        ));
    }
    check_rule(&rule, &at)?;
    Ok(rule)
}

fn parse_action(value: &Value, at: &dyn Fn(String) -> Refusal) -> Result<RuleAction> {
    match value {
        Value::String(action) => match action.as_str() {
            "allow" => Ok(RuleAction::Simple(Action::Allow)),
            "deny" => Ok(RuleAction::Simple(Action::Deny)),
            "suspend" => Err(unsupported("suspend")),
            "delete" => Err(at("`delete` is only for schedule rules".to_owned())),
            other => Err(at(format!("`{other}` is not an action"))),
        },
        Value::Object(fields) => {
            for field in ["gate", "scaling", "webhook"] {
                if fields.contains_key(field) {
                    return Err(unsupported(field));
                }
            }
            if fields
                .get("suspend")
                .is_some_and(|value| value != &json!(false))
            {
                return Err(unsupported("suspend"));
            }
            if let Some(name) = fields
                .keys()
                .find(|name| !["rewrite", "suspend"].contains(&name.as_str()))
            {
                return Err(at(format!("`action.{name}` is not a field")));
            }
            let rewrite = fields
                .get("rewrite")
                .ok_or_else(|| at("an object action needs `rewrite`".to_owned()))?;
            let rewrite = rewrite
                .as_object()
                .ok_or_else(|| at("`rewrite` must be an object".to_owned()))?;
            for field in ["host", "path", "body", "remove_query_params"] {
                if rewrite.contains_key(field) {
                    return Err(unsupported(&format!("rewrite.{field}")));
                }
            }
            serde_json::from_value(Value::Object(rewrite.clone()))
                .map(|rewrite| RuleAction::Rewrite { rewrite })
                .map_err(|error| at(format!("`rewrite`: {error}")))
        }
        _ => Err(at("`action` must be a string or an object".to_owned())),
    }
}

/// What a rule is refused for on its own.
fn check_rule(rule: &Rule, at: &dyn Fn(String) -> Refusal) -> Result<()> {
    let m = &rule.matches;
    let lists: [(&str, Option<usize>); 5] = [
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
        return Err(at(
            "`ips` and `hosts` are mutually exclusive in a single rule".to_owned(),
        ));
    }
    if let Some(ip) = m
        .ips
        .iter()
        .flatten()
        .find(|ip| spec::Cidr::parse(ip).is_none())
    {
        return Err(at(format!("invalid ip/cidr '{ip}'")));
    }
    for port in m.ports.iter().flatten() {
        let (start, end) = port.bounds();
        if start == 0 || end == 0 || start > end {
            return Err(at(format!("{port:?} is not a port or port range")));
        }
    }
    if let Some(host) = m
        .hosts
        .iter()
        .flatten()
        .find(|host| host_name(host).is_none())
    {
        return Err(at(format!("'{host}' is not a host or `*.` host")));
    }
    for path in m.paths.iter().flatten() {
        if !path.starts_with('/') {
            return Err(at(format!("path '{path}' must start with '/'")));
        }
        if path_match(path).is_none() {
            return Err(unsupported("*"));
        }
    }
    for (name, values) in &m.headers {
        if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(at(format!("`{name}` is not a header name")));
        }
        if values.is_empty() {
            return Err(at(format!("header `{name}` must list a value")));
        }
        check_written_values(values, at)?;
    }
    match rule.direction {
        Direction::Inbound => check_inbound(rule, at),
        Direction::Outbound => check_outbound(rule, at),
    }
}

fn check_inbound(rule: &Rule, at: &dyn Fn(String) -> Refusal) -> Result<()> {
    let m = &rule.matches;
    for (field, used) in [
        ("hosts", m.hosts.is_some()),
        ("methods", m.methods.is_some()),
        ("paths", m.paths.is_some()),
    ] {
        if used && field == "hosts" {
            return Err(at("inbound rules cannot use `hosts`".to_owned()));
        }
        if used {
            return Err(unsupported(field));
        }
    }
    if matches!(rule.action, RuleAction::Rewrite { .. }) {
        return Err(unsupported("rewrite"));
    }
    if (m.ports.iter().flatten()).any(|port| matches!(port, Port::Range(_))) {
        return Err(at("inbound rules take single ports, not ranges".to_owned()));
    }
    if rule.opens_ports() && m.ports.is_none() {
        return Err(at(
            "an inbound `allow` must name the ports it opens".to_owned()
        ));
    }
    Ok(())
}

fn check_outbound(rule: &Rule, at: &dyn Fn(String) -> Refusal) -> Result<()> {
    let m = &rule.matches;
    if m.vm_state.is_some() {
        return Err(at("`vm_state` is only for inbound rules".to_owned()));
    }
    if rule.reads_requests()
        && m.ports.iter().flatten().any(|port| {
            let (start, end) = port.bounds();
            !INTERCEPTED_PORTS
                .iter()
                .any(|read| start == *read && end == *read)
        })
    {
        return Err(unsupported("ports"));
    }
    if let RuleAction::Rewrite { rewrite } = &rule.action {
        let names = rewrite.headers.keys().chain(&rewrite.remove_headers);
        if let Some(name) = names
            .into_iter()
            .find(|name| hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err())
        {
            return Err(at(format!("`{name}` is not a header name")));
        }
        check_written_values(rewrite.headers.values(), at)?;
    }
    Ok(())
}

impl Policy {
    /// The policy kept in `document`, or none when it holds none.
    pub fn from_document(document: &Value) -> Result<Self> {
        if document.is_null() {
            return Ok(Self::default());
        }
        serde_json::from_value(document.clone())
            .map_err(|error| invalid(format!("the VM's kept policy cannot be read: {error}")))
    }

    pub fn to_document(&self) -> Value {
        if self.rules.is_empty() && self.secrets.is_empty() {
            Value::Null
        } else {
            serde_json::to_value(self).expect("a policy serializes")
        }
    }

    /// What a policy is refused for as a whole.
    fn check(&self) -> Result<()> {
        let mut ranked = BTreeMap::new();
        for (id, rule) in &self.rules {
            if let Some(other) = ranked.insert((rule.direction, rule.priority), id) {
                return Err(invalid(format!(
                    "rules `{other}` and `{id}` have the same type and priority {}",
                    rule.priority
                )));
            }
        }
        Ok(())
    }

    /// The rules in evaluation order: highest priority first, ties by id.
    fn ordered(&self) -> Vec<(&String, &Rule)> {
        let mut rules: Vec<_> = self.rules.iter().collect();
        rules.sort_by_key(|(_, rule)| std::cmp::Reverse(rule.priority));
        rules
    }

    /// The network rules that enforce this policy. `held` gives the parts of
    /// the network a policy says nothing about.
    pub fn network(&self, held: &Network) -> Network {
        Network {
            egress: self.egress(),
            inbound: self.inbound(),
            schedule: held.schedule.clone(),
            document: self.to_document(),
            revision: 0,
        }
    }

    fn egress(&self) -> Egress {
        let outbound = || {
            self.ordered()
                .into_iter()
                .filter(|(_, rule)| rule.direction == Direction::Outbound)
        };
        // Once a rule allows, the rest is denied: the rules are an allowlist.
        let default =
            if outbound().any(|(_, rule)| rule.action == RuleAction::Simple(Action::Allow)) {
                Action::Deny
            } else {
                Action::Allow
            };
        let rules = outbound()
            .filter_map(|(_, rule)| self.egress_rule(rule))
            .collect();
        Egress {
            default,
            rules,
            resolvable: None,
        }
    }

    /// `rule` as BLAST applies it; `None` when it can never match, because a
    /// header value it lists names a secret the policy does not have.
    fn egress_rule(&self, rule: &Rule) -> Option<EgressRule> {
        let m = &rule.matches;
        let headers = self.filled_headers(&m.headers)?;
        let (action, rewrite) = match &rule.action {
            RuleAction::Simple(action) => (*action, None),
            RuleAction::Rewrite { rewrite } => (Action::Allow, Some(rewrite)),
        };
        let http = rule.reads_requests().then(|| HttpRule {
            methods: m.methods.clone(),
            paths: m
                .paths
                .as_ref()
                .map(|paths| paths.iter().filter_map(|path| path_match(path)).collect()),
            headers,
            set_headers: rewrite
                .map(|rewrite| {
                    (rewrite.headers.iter())
                        .map(|(name, value)| (name.clone(), self.fill(value)))
                        .collect()
                })
                .unwrap_or_default(),
            remove_headers: rewrite
                .map(|rewrite| rewrite.remove_headers.clone())
                .unwrap_or_default(),
        });
        // A rule on requests acts on the ports they can be read on.
        let ports = match &m.ports {
            Some(ports) => Some(
                ports
                    .iter()
                    .map(|port| <[u16; 2]>::from(port.bounds()))
                    .collect(),
            ),
            None if http.is_some() => Some(INTERCEPTED_PORTS.map(|port| [port, port]).to_vec()),
            None => None,
        };
        Some(EgressRule {
            action,
            hosts: m
                .hosts
                .as_ref()
                .map(|hosts| hosts.iter().filter_map(|host| host_name(host)).collect()),
            cidrs: m.ips.clone(),
            ports,
            http,
        })
    }

    fn inbound(&self) -> Inbound {
        let inbound: Vec<_> = self
            .ordered()
            .into_iter()
            .filter(|(_, rule)| rule.direction == Direction::Inbound)
            .map(|(_, rule)| rule)
            .collect();
        let mut exposed: Option<BTreeMap<u16, Exposure>> = None;
        for rule in inbound.iter().filter(|rule| rule.opens_ports()) {
            let ports = exposed.get_or_insert_with(BTreeMap::new);
            let exposure = match rule.auth {
                Some(Auth::Open) => Exposure::Open,
                _ => Exposure::Owner,
            };
            for port in rule.matches.ports.iter().flatten() {
                let (port, _) = port.bounds();
                let held = ports.entry(port).or_insert(exposure);
                if exposure == Exposure::Open {
                    *held = Exposure::Open;
                }
            }
        }
        // A port's `allow` with nothing else to match lets in whoever the
        // port is open to, so only rules that refine that are evaluated.
        let refines = inbound.iter().any(|rule| {
            rule.matches.ips.is_some()
                || !rule.matches.headers.is_empty()
                || rule.matches.vm_state.is_some()
                || !rule.opens_ports()
        });
        let rules = if refines {
            inbound
                .iter()
                .filter_map(|rule| {
                    let action = match rule.action {
                        RuleAction::Simple(action) => action,
                        RuleAction::Rewrite { .. } => return None,
                    };
                    Some(InboundRule {
                        action,
                        ports: rule
                            .matches
                            .ports
                            .as_ref()
                            .map(|ports| ports.iter().map(|port| port.bounds().0).collect()),
                        cidrs: rule.matches.ips.clone(),
                        vm_state: rule.matches.vm_state,
                        headers: self.filled_headers(&rule.matches.headers)?,
                        owner: rule.opens_ports() && rule.auth == Some(Auth::Arker),
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        Inbound {
            rules,
            restricted: refines,
            exposed,
        }
    }

    /// `headers` with their secrets filled in. A value naming a secret the
    /// policy does not have matches nothing; `None` when a header is left
    /// with no value that can match.
    fn filled_headers(
        &self,
        headers: &BTreeMap<String, Vec<String>>,
    ) -> Option<BTreeMap<String, Vec<String>>> {
        headers
            .iter()
            .map(|(name, values)| {
                let filled: Vec<String> = values
                    .iter()
                    .filter_map(|value| fill_secrets(value, &self.secrets))
                    .collect();
                (!filled.is_empty()).then(|| (name.to_ascii_lowercase(), filled))
            })
            .collect()
    }

    /// A rewrite value with its secrets filled in; a secret the policy does
    /// not have stays as written.
    fn fill(&self, value: &str) -> String {
        expand(value, |token| match token {
            Token::Secret(name) => self.secrets.get(name).cloned(),
            Token::Other(_) => None,
        })
    }

    /// The `hosts` of the rules whose connections are terminated.
    fn mitm_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = Vec::new();
        for (_, rule) in self.ordered() {
            if rule.direction != Direction::Outbound || !rule.reads_requests() {
                continue;
            }
            for host in rule.matches.hosts.iter().flatten() {
                if !domains.contains(host) {
                    domains.push(host.clone());
                }
            }
        }
        domains
    }

    /// The `policies` of a VM object (the API's `VmPolicies`), credentials
    /// masked.
    pub fn vm_policies(&self) -> Value {
        let rules: Map<String, Value> = self
            .rules
            .iter()
            .map(|(id, rule)| {
                let mut shown = shown_rule(rule);
                if rule.auth == Some(Auth::Arker) {
                    shown["auth"] = json!("arker");
                }
                shown["priority"] = json!(rule.priority);
                (id.clone(), shown)
            })
            .collect();
        let mut policies = json!({ "rules": rules });
        self.add_derived(&mut policies);
        policies
    }

    /// The policy as the deprecated `GET /vms/{id}/policies` reads it (the
    /// API's `PolicyDoc`), credentials masked, without its `hostname`, which
    /// the control plane knows.
    pub fn policy_doc(&self) -> Value {
        let entries: Vec<Value> = self
            .ordered()
            .into_iter()
            .map(|(_, rule)| {
                let mut shown = shown_rule(rule);
                if let Some(auth) = rule.auth {
                    shown["auth"] = json!(auth);
                }
                shown
            })
            .collect();
        let mut doc = json!({ "policies": entries });
        self.add_derived(&mut doc);
        doc
    }

    fn add_derived(&self, shown: &mut Value) {
        if !self.secrets.is_empty() {
            shown["secrets"] = self
                .secrets
                .keys()
                .map(|name| (name.clone(), json!(REDACTED)))
                .collect();
        }
        let domains = self.mitm_domains();
        if !domains.is_empty() {
            shown["mitm_domains"] = json!(domains);
        }
    }
}

/// A rule's `type`, `match` and `action`, credentials masked.
fn shown_rule(rule: &Rule) -> Value {
    let mut matches = rule.matches.clone();
    matches
        .headers
        .values_mut()
        .flatten()
        .for_each(|value| REDACTED.clone_into(value));
    let mut action = rule.action.clone();
    if let RuleAction::Rewrite { rewrite } = &mut action {
        rewrite
            .headers
            .values_mut()
            .for_each(|value| REDACTED.clone_into(value));
    }
    json!({ "type": rule.direction, "match": matches, "action": action })
}

/// `*.x` as every name under `x`; any other host as itself.
fn host_name(host: &str) -> Option<HostName> {
    let (name, subdomains) = host
        .strip_prefix("*.")
        .map_or((host, false), |name| (name, true));
    if name.contains('*') {
        return None;
    }
    spec::canonical_name(name).map(|name| HostName {
        name,
        subdomains,
        depth: None,
    })
}

/// A path ending `/*` as every path below it; any other path as itself.
/// `None` for a path with any other `*`.
fn path_match(path: &str) -> Option<PathMatch> {
    let (path, below) = path
        .strip_suffix('*')
        .filter(|parent| parent.ends_with('/'))
        .map_or((path, false), |parent| (parent, true));
    (!path.contains('*')).then(|| PathMatch {
        path: path.to_owned(),
        below,
    })
}

enum Token<'a> {
    Secret(&'a str),
    Other(&'a str),
}

/// `text` with each `$` token replaced by what `value` gives for it, or kept
/// as written when it gives nothing, and `$$` read as `$`.
fn expand(text: &str, value: impl Fn(Token<'_>) -> Option<String>) -> String {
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
        let (name, written_len) = token_at(after);
        if name.is_empty() {
            out.push('$');
            rest = after;
            continue;
        }
        let token = name
            .strip_prefix("secret:")
            .map_or(Token::Other(name), Token::Secret);
        let written = &rest[at..=at + written_len];
        out.push_str(&value(token).unwrap_or_else(|| written.to_owned()));
        rest = &after[written_len..];
    }
    out.push_str(rest);
    out
}

/// The name of the token `after` a `$` starts with, braced or not, and how
/// long it is as written; an empty name when it starts none.
fn token_at(after: &str) -> (&str, usize) {
    if let Some(braced) = after.strip_prefix('{') {
        return braced
            .find('}')
            .map_or(("", 0), |end| (&braced[..end], end + 2));
    }
    let end = after
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(after.len());
    (&after[..end], end)
}

/// A match value with its secrets filled in; `None` when it names a secret
/// `secrets` does not have, which matches nothing.
fn fill_secrets(value: &str, secrets: &BTreeMap<String, String>) -> Option<String> {
    let missing = std::cell::Cell::new(false);
    let filled = expand(value, |token| match token {
        Token::Secret(name) => {
            let found = secrets.get(name).cloned();
            missing.set(missing.get() || found.is_none());
            found
        }
        Token::Other(_) => None,
    });
    (!missing.get()).then_some(filled)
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
        if let Some(token) = filled_token(value) {
            return Err(unsupported(&token));
        }
    }
    Ok(())
}

/// The first token of `value` that the API fills in from the request or the
/// VM's organization (`$domain`, `${header:NAME}`, `$arker_api_key`, …).
fn filled_token(value: &str) -> Option<String> {
    let found = std::cell::RefCell::new(None);
    expand(value, |token| {
        if let Token::Other(name) = token {
            let filled = matches!(
                name,
                "domain" | "path" | "method" | "vm_id" | "body" | "arker_api_key"
            ) || name.starts_with("header:");
            if filled && found.borrow().is_none() {
                *found.borrow_mut() = Some(format!("${name}"));
            }
        }
        None
    });
    found.into_inner()
}

#[cfg(test)]
#[allow(clippy::literal_string_with_formatting_args)]
mod tests {
    use super::*;

    fn policy(change: &Value) -> Result<Policy> {
        Change::parse(change)?.apply(&Policy::default())
    }

    #[test]
    fn an_agent_platforms_policy_compiles_to_the_rules_blast_applies() {
        let written = policy(&json!({
            "rules": {
                "egress": {"type": "outbound", "priority": 0, "match": {}, "action": "allow"},
                "reject-idle": {"type": "inbound", "priority": 1_000_000,
                    "match": {"vm_state": "idle"}, "action": "deny"},
                "preview": {"type": "inbound", "priority": 100,
                    "match": {"ports": [8080], "headers": {"X-Preview-Token": ["${secret:PREVIEW}"]}},
                    "action": "allow"},
                "gateway": {"type": "outbound", "priority": 200,
                    "match": {"hosts": ["api.example.com"], "paths": ["/v1", "/v1/*"],
                        "headers": {"authorization": ["Bearer placeholder"]}},
                    "action": {"rewrite": {"headers": {"authorization": "Bearer ${secret:KEY}"}}}},
            },
            "secrets": {"PREVIEW": "p", "KEY": "k"},
        }))
        .unwrap();

        let network = written.network(&Network::default());

        assert_eq!(network.egress.default, Action::Deny);
        let gateway = &network.egress.rules[0];
        let http = gateway.http.as_ref().unwrap();
        assert_eq!(gateway.ports, Some(vec![[80, 80], [443, 443]]));
        assert_eq!(http.set_headers["authorization"], "Bearer k");
        assert_eq!(
            http.paths,
            Some(vec![
                PathMatch {
                    path: "/v1".into(),
                    below: false
                },
                PathMatch {
                    path: "/v1/".into(),
                    below: true
                },
            ])
        );
        assert_eq!(network.egress.rules[1].action, Action::Allow);
        assert_eq!(
            network.inbound.exposed,
            Some(BTreeMap::from([(8080, Exposure::Open)]))
        );
        assert!(network.inbound.restricted);
        assert_eq!(network.inbound.rules[0].vm_state, Some(VmStateMatch::Idle));
        assert_eq!(
            network.inbound.rules[1].headers["x-preview-token"],
            vec!["p".to_owned()]
        );
        spec::validate(&network).unwrap();
    }

    #[test]
    fn a_match_on_a_missing_secret_can_never_match() {
        let written = policy(
            &json!({"rules": {"preview": {"type": "inbound", "priority": 1,
            "match": {"ports": [8080], "headers": {"x-token": ["${secret:GONE}"]}},
            "action": "allow"}}}),
        )
        .unwrap();

        let inbound = written.network(&Network::default()).inbound;

        assert!(inbound.rules.is_empty());
        assert!(inbound.restricted);
    }

    #[test]
    fn a_rewrite_keeps_a_missing_secret_as_written() {
        let written = policy(&json!({"rules": {"key": {"type": "outbound", "priority": 1,
            "match": {"hosts": ["*.example.com"]},
            "action": {"rewrite": {"headers": {"x-key": "${secret:GONE} $$5"}}}}}}))
        .unwrap();

        let egress = written.network(&Network::default()).egress;

        assert_eq!(egress.default, Action::Allow);
        let http = egress.rules[0].http.as_ref().unwrap();
        assert_eq!(http.set_headers["x-key"], "${secret:GONE} $5");
        assert!(egress.rules[0].hosts.as_ref().unwrap()[0].subdomains);
    }

    #[test]
    fn what_blast_does_not_enforce_is_refused_by_name() {
        let refused = |rule: Value| policy(&json!({"rules": {"r": rule}})).unwrap_err();
        let cases = [
            (
                json!({"type": "outbound", "priority": 1, "action": {"gate": {"host": "x"}}}),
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
                json!({"type": "inbound", "priority": 1, "match": {"ports": [80], "headers": {"authorization": ["Bearer $arker_api_key"]}}, "action": "allow"}),
                "$arker_api_key",
            ),
            (
                json!({"type": "outbound", "priority": 1, "match": {"ports": [8080], "paths": ["/"]}, "action": "allow"}),
                "ports",
            ),
            (
                json!({"type": "outbound", "priority": 1, "action": {"rewrite": {"headers": {"x": "Bearer $arker_api_key"}}}}),
                "$arker_api_key",
            ),
            (
                json!({"type": "inbound", "priority": 1, "match": {"ports": [80], "headers": {"x": ["$vm_id"]}}, "action": "allow"}),
                "$vm_id",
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
        let invalid = |rule: Value| {
            matches!(
                policy(&json!({"rules": {"r": rule}})),
                Err(Refusal::Invalid(_))
            )
        };
        assert!(invalid(json!({"type": "inbound", "priority": 1,
            "match": {"ports": [[3000, 4000]]}, "action": "deny"})));
        assert!(invalid(json!({"type": "inbound", "priority": 1,
            "match": {"ports": [80], "headers": {"x-token": ["***"]}}, "action": "allow"})));
        assert!(invalid(json!({"type": "outbound", "priority": 1,
            "action": {"rewrite": {"headers": {"authorization": "***"}}}})));
    }

    #[test]
    fn two_rules_of_a_type_may_not_share_a_priority() {
        let refused = policy(&json!({"rules": {
            "a": {"type": "outbound", "priority": 1, "action": "allow"},
            "b": {"type": "outbound", "priority": 1, "action": "deny"},
        }}));

        assert!(matches!(refused, Err(Refusal::Invalid(_))));
    }

    #[test]
    fn a_change_merges_and_null_removes() {
        let current = policy(&json!({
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
    fn a_read_masks_every_credential() {
        let written = policy(&json!({
            "rules": {"gateway": {"type": "outbound", "priority": 1,
                "match": {"headers": {"authorization": ["Bearer x"]}},
                "action": {"rewrite": {"headers": {"authorization": "Bearer ${secret:K}"}}}}},
            "secrets": {"K": "k"},
        }))
        .unwrap();

        let shown = written.vm_policies().to_string();

        assert!(!shown.contains("Bearer"), "{shown}");
        assert!(!shown.contains("\"k\""), "{shown}");
    }

    #[test]
    fn the_ordered_list_is_ranked_by_position_and_admits_the_owner() {
        let written = Change::parse_replacement(&json!({"policies": [
            {"type": "inbound", "match": {"ports": [8080]}, "action": "allow"},
            {"type": "outbound", "action": "deny"},
        ]}))
        .unwrap()
        .apply(&Policy::default())
        .unwrap();

        assert_eq!(written.rules["rule-0"].priority, 200);
        assert_eq!(written.rules["rule-0"].auth, Some(Auth::Arker));
        assert_eq!(written.rules["rule-1"].priority, 100);
    }
}
