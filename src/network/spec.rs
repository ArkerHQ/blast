//! A VM's network, and what it decides. `rules` and `secrets` are its network
//! policy as the control plane's API writes one ([`super::policy`]): outbound rules
//! decide the VM's connections and, for a rule on requests, each request on
//! them; inbound rules decide the requests to its ports. `reading` is how
//! their hosts and paths match. `schedule` acts on the VM itself at set
//! times, and `resolvable`, when set, lists the only names its guest may look
//! up.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    net::IpAddr,
    time::{Duration, SystemTime},
};

use policy_match::{
    template::{expand, Token},
    HostPattern, MatchReading,
};
use serde::{Deserialize, Serialize};

use super::policy::{self, invalid, PolicyMatchVmState, PolicyRule, Refusal};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Keyed by rule id.
    #[serde(default)]
    pub rules: BTreeMap<String, PolicyRule>,
    /// Filled into the rules' `${secret:NAME}`.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    #[serde(default = "exact")]
    pub reading: MatchReading,
    #[serde(default)]
    pub schedule: Vec<ScheduleRule>,
    /// Host names, or `*.` names for every name below one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolvable: Option<Vec<String>>,
    /// Assigned by this worker on every write; ignored when written.
    #[serde(default)]
    pub revision: u64,
}

const fn exact() -> MatchReading {
    MatchReading::EXACT
}

impl Default for Network {
    fn default() -> Self {
        Self {
            rules: BTreeMap::new(),
            secrets: BTreeMap::new(),
            reading: exact(),
            schedule: Vec::new(),
            resolvable: None,
            revision: 0,
        }
    }
}

/// Who sent an inbound request, as the control plane says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// Someone who may act for the VM.
    Owner,
    /// Someone known not to act for the VM.
    Foreign,
    Anonymous,
}

impl Caller {
    /// The value of the control plane's `blast-caller` header.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "owner" => Some(Self::Owner),
            "foreign" => Some(Self::Foreign),
            "anonymous" => Some(Self::Anonymous),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRule {
    pub id: String,
    pub action: ScheduleAction,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_created: Option<u64>,
    /// Again each time the VM starts running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_last_running_start: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleAction {
    Suspend,
    Delete,
}

/// An address block: an address and how many of its leading bits a match
/// shares with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    address: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// `a.b.c.d/n`, `x::y/n`, or a bare address (all of its bits).
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().ok()?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.parse::<u8>().ok().filter(|p| *p <= bits)?,
            None => bits,
        };
        Some(Self { address, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = unmapped(ip);
        let shared = |a: u128, b: u128, bits: u8| {
            let prefix = u32::from(self.prefix);
            prefix == 0 || (a ^ b) >> (u32::from(bits) - prefix) == 0
        };
        match (self.address, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                shared(u128::from(u32::from(a)), u128::from(u32::from(b)), 32)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => shared(u128::from(a), u128::from(b), 128),
            _ => false,
        }
    }
}

/// An IPv4 address an IPv6 one carries is that IPv4 address.
pub fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// What a write is refused for: rules that cannot be applied as written, or
/// that use what BLAST does not enforce.
pub fn validate(network: &Network) -> Result<(), Refusal> {
    for (id, rule) in &network.rules {
        policy::check_rule(id, rule)?;
    }
    policy::check_ranks(&network.rules)?;
    for (id, rule) in &network.rules {
        let Some(rewrite) = rule.rewrite() else {
            continue;
        };
        for (name, value) in &rewrite.headers {
            if hyper::header::HeaderValue::from_str(&network.rewritten(value)).is_err() {
                return Err(invalid(format!(
                    "rule `{id}`: header `{name}` is not a header value once its secrets are filled in"
                )));
            }
        }
    }
    if let Some(name) = network
        .secrets
        .iter()
        .find(|(_, value)| *value == "***")
        .map(|(name, _)| name)
    {
        return Err(invalid(format!(
            "secret `{name}`: `***` is not a value; send the secret itself"
        )));
    }
    if let Some(name) =
        (network.resolvable.iter().flatten()).find(|name| policy_match::written(name).is_none())
    {
        return Err(invalid(format!("resolvable: `{name}` is not a host name")));
    }
    for (index, rule) in network.schedule.iter().enumerate() {
        let clocks = [
            rule.at.is_some(),
            rule.after_created.is_some(),
            rule.after_last_running_start.is_some(),
        ];
        if clocks.iter().filter(|set| **set).count() != 1 {
            return Err(invalid(format!(
                "schedule[{index}]: name exactly one of `at`, `after_created` and \
                 `after_last_running_start`"
            )));
        }
        if let Some(at) = &rule.at {
            humantime::parse_rfc3339_weak(at).map_err(|_| {
                invalid(format!(
                    "schedule[{index}].at: `{at}` is not an RFC 3339 time"
                ))
            })?;
        }
    }
    Ok(())
}

/// What is known of a connection when it is decided.
pub struct Connection<'a> {
    pub ip: IpAddr,
    pub port: u16,
    /// The name it is for, read from its TLS hello or HTTP request.
    pub name: Option<&'a str>,
    /// The addresses each host a rule names resolves to.
    pub resolved: &'a (dyn Fn(&str) -> Vec<IpAddr> + Sync),
}

/// One HTTP request on an intercepted connection.
pub struct Request<'a> {
    pub method: &'a str,
    /// Its [`policy_match::canonical_path`], without the query.
    pub path: &'a str,
    pub headers: &'a hyper::HeaderMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionVerdict {
    Allow,
    Deny,
    /// A rule on requests may apply: terminate the connection and decide
    /// each request.
    Intercept,
}

/// Ports whose traffic can be read: plaintext HTTP and TLS.
pub const INTERCEPTED_PORTS: [u16; 2] = [80, 443];

/// What the inbound rules make of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundVerdict {
    Allow,
    /// Refused by a rule on the VM's state.
    RefusedForState,
    Refused,
    /// The port is open only to the VM's owner, and the caller named none.
    Unauthenticated,
    /// The caller is known not to act for the VM, which is refused as if it
    /// did not exist.
    Hidden,
}

/// One inbound request, as the rules read it.
pub struct InboundRequest<'a> {
    pub port: u16,
    pub caller: Caller,
    /// The caller's address.
    pub ip: Option<IpAddr>,
    pub running: bool,
    pub headers: &'a hyper::HeaderMap,
}

impl Network {
    /// The rules in evaluation order: highest priority first, ties by id.
    pub fn ranked(&self) -> impl Iterator<Item = (&String, &PolicyRule)> {
        let mut rules: Vec<_> = self.rules.iter().collect();
        rules.sort_by_key(|(_, rule)| std::cmp::Reverse(rule.priority));
        rules.into_iter()
    }

    fn outbound(&self) -> impl Iterator<Item = &PolicyRule> {
        self.ranked()
            .map(|(_, rule)| rule)
            .filter(|rule| rule.outbound())
    }

    fn inbound(&self) -> impl Iterator<Item = &PolicyRule> {
        self.ranked()
            .map(|(_, rule)| rule)
            .filter(|rule| !rule.outbound())
    }

    /// Whether every connection goes out untouched.
    pub fn allows_every_connection(&self) -> bool {
        self.outbound().next().is_none() && self.resolvable.is_none()
    }

    /// What a connection or request no rule matches gets: once a rule
    /// allows, the rest is denied, as in an allow list.
    fn allows_unmatched(&self) -> bool {
        !self.outbound().any(PolicyRule::allows)
    }

    /// The first outbound rule whose scope takes in the connection decides
    /// it; a rule on requests is one to intercept it for.
    pub fn decide(&self, connection: &Connection<'_>) -> ConnectionVerdict {
        match self.deciding_rule(connection) {
            Some(rule) if rule.reads_requests() => ConnectionVerdict::Intercept,
            Some(rule) if rule.allows() => ConnectionVerdict::Allow,
            None if self.allows_unmatched() => ConnectionVerdict::Allow,
            _ => ConnectionVerdict::Deny,
        }
    }

    /// A rule on requests takes in only connections whose requests can be
    /// read.
    pub fn deciding_rule(&self, connection: &Connection<'_>) -> Option<&PolicyRule> {
        self.outbound().find(|rule| {
            self.in_scope(rule, connection)
                && (!rule.reads_requests() || INTERCEPTED_PORTS.contains(&connection.port))
        })
    }

    /// The rule that decides one request of an intercepted connection, or
    /// `None` when none matches.
    pub fn decide_request(
        &self,
        connection: &Connection<'_>,
        request: &Request<'_>,
    ) -> Option<&PolicyRule> {
        self.outbound().find(|rule| {
            self.in_scope(rule, connection)
                && (!rule.reads_requests() || self.request_matches(rule, request))
        })
    }

    /// Whether a request `decided` by that rule, or by none, goes on.
    pub fn forwards(&self, decided: Option<&PolicyRule>) -> bool {
        decided.map_or_else(|| self.allows_unmatched(), |rule| !denies(rule))
    }

    /// Whether the connection is in `rule`'s scope: its ports, addresses and
    /// hosts. A host is matched by name where the connection names one, by
    /// address otherwise; a deny also takes in every connection to its
    /// hosts' addresses, whatever name it carries.
    fn in_scope(&self, rule: &PolicyRule, connection: &Connection<'_>) -> bool {
        let m = rule.criteria();
        let ports = m.ports.as_ref().map_or(true, |ports| {
            ports.iter().any(|port| {
                let (start, end) = port.bounds();
                (start..=end).contains(&connection.port)
            })
        });
        let ips = m.ips.as_ref().map_or(true, |ips| {
            ips.iter()
                .filter_map(|ip| Cidr::parse(ip))
                .any(|cidr| cidr.contains(connection.ip))
        });
        let hosts = m.hosts.as_ref().map_or(true, |hosts| {
            let by_address = || {
                hosts
                    .iter()
                    .filter(|host| !policy_match::is_wildcard(host))
                    .any(|host| {
                        (connection.resolved)(host)
                            .iter()
                            .any(|ip| unmapped(*ip) == unmapped(connection.ip))
                    })
            };
            connection.name.map_or_else(by_address, |name| {
                let named = HostPattern::host(name);
                hosts
                    .iter()
                    .any(|host| HostPattern::of(host, self.reading).covers(&named))
                    || (denies(rule) && by_address())
            })
        });
        ports && ips && hosts
    }

    /// Methods, paths and headers. A server routes a path as sent or
    /// percent-decoded, so an `allow` takes in a path only when both
    /// readings match and any other rule when either does.
    fn request_matches(&self, rule: &PolicyRule, request: &Request<'_>) -> bool {
        let m = rule.criteria();
        let methods = m.methods.as_ref().map_or(true, |methods| {
            methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(request.method))
        });
        let paths = m.paths.as_ref().map_or(true, |paths| {
            paths.iter().any(|path| {
                policy_match::path_rule_matches(
                    path,
                    request.path,
                    !rule.allows(),
                    self.reading.exact,
                )
            })
        });
        methods && paths && self.headers_match(rule, request.headers)
    }

    /// Every header the rule names has a listed value: any of the values sent
    /// for a `deny`, each of them otherwise, since servers differ in which
    /// copy of a repeated header they read. A value naming a secret the
    /// policy does not have matches nothing.
    fn headers_match(&self, rule: &PolicyRule, sent: &hyper::HeaderMap) -> bool {
        rule.criteria().headers.iter().all(|(name, values)| {
            let mut sent = sent.get_all(name.as_str()).iter().peekable();
            let listed = |value: &hyper::header::HeaderValue| {
                value.to_str().is_ok_and(|value| {
                    values
                        .iter()
                        .any(|wanted| self.filled(wanted).is_some_and(|wanted| wanted == value))
                })
            };
            if denies(rule) {
                sent.any(listed)
            } else {
                sent.peek().is_some() && sent.all(listed)
            }
        })
    }

    /// `value` with its `${secret:NAME}` filled in; `None` when it names a
    /// secret the policy does not have.
    fn filled(&self, value: &str) -> Option<String> {
        let mut missing = false;
        let filled = expand(value, |token| {
            let Token::Secret(secret) = token else {
                return None;
            };
            let found = self.secret(secret);
            missing |= found.is_none();
            found
        });
        (!missing).then_some(filled)
    }

    /// A rewritten header's value: its secrets filled in, a secret the
    /// policy does not have left as written.
    pub fn rewritten(&self, value: &str) -> String {
        expand(value, |token| match token {
            Token::Secret(secret) => self.secret(secret),
            _ => None,
        })
    }

    fn secret(&self, name: &str) -> Option<Cow<'_, str>> {
        self.secrets.get(name).map(|value| value.as_str().into())
    }

    /// Every host a rule names that is not a wildcard, to be matched by
    /// address.
    pub fn exact_hosts(&self) -> impl Iterator<Item = &str> {
        self.outbound()
            .flat_map(|rule| rule.criteria().hosts.iter().flatten())
            .filter(|host| !policy_match::is_wildcard(host))
            .map(String::as_str)
    }

    /// Whether some rule reads requests, so the guest must trust the
    /// connections it terminates.
    pub fn intercepts(&self) -> bool {
        self.outbound().any(PolicyRule::reads_requests)
    }

    /// Who may reach the port is decided first: with no inbound `allow`, only
    /// the VM's owner reaches any port; otherwise only the ports an `allow`
    /// names, open to anyone unless every such rule admits only the owner.
    /// Then the first inbound rule that matches decides, and once a rule
    /// opens a port, a request none matches is refused.
    pub fn decide_inbound(&self, request: &InboundRequest<'_>) -> InboundVerdict {
        if let Some(refused) = self.gate(request.port, request.caller) {
            return refused;
        }
        let matched = self.inbound().find(|rule| {
            let m = rule.criteria();
            m.ports.as_ref().map_or(true, |ports| {
                ports.iter().any(|port| port.bounds().0 == request.port)
            }) && m.ips.as_ref().map_or(true, |ips| {
                request.ip.is_some_and(|ip| {
                    ips.iter()
                        .filter_map(|ip| Cidr::parse(ip))
                        .any(|cidr| cidr.contains(ip))
                })
            }) && m.vm_state.map_or(true, |state| {
                (state == PolicyMatchVmState::Running) == request.running
            }) && (!rule.owner_only() || request.caller == Caller::Owner)
                && self.headers_match(rule, request.headers)
        });
        match matched {
            Some(rule) if rule.allows() => InboundVerdict::Allow,
            Some(rule) if rule.criteria().vm_state.is_some() => InboundVerdict::RefusedForState,
            Some(_) => InboundVerdict::Refused,
            None if self.inbound().any(PolicyRule::opens_ports) => InboundVerdict::Refused,
            None => InboundVerdict::Allow,
        }
    }

    fn gate(&self, port: u16, caller: Caller) -> Option<InboundVerdict> {
        let mut openers = self.inbound().filter(|rule| rule.opens_ports()).peekable();
        let owner_only = if openers.peek().is_none() {
            true
        } else {
            let naming: Vec<_> = openers
                .filter(|rule| {
                    (rule.criteria().ports.iter().flatten()).any(|named| named.bounds().0 == port)
                })
                .collect();
            if naming.is_empty() {
                return Some(match caller {
                    Caller::Foreign => InboundVerdict::Hidden,
                    _ => InboundVerdict::Refused,
                });
            }
            naming.iter().all(|rule| rule.owner_only())
        };
        match (owner_only, caller) {
            (false, _) | (true, Caller::Owner) => None,
            (true, Caller::Foreign) => Some(InboundVerdict::Hidden),
            (true, Caller::Anonymous) => Some(InboundVerdict::Unauthenticated),
        }
    }
}

fn denies(rule: &PolicyRule) -> bool {
    rule.action == policy::PolicyAction::String(policy::PolicyActionString::Deny)
}

impl ScheduleRule {
    /// When the rule is next due, given when the VM was created and when it
    /// last started running.
    pub fn due(
        &self,
        created: SystemTime,
        running_since: Option<SystemTime>,
    ) -> Option<SystemTime> {
        if let Some(at) = &self.at {
            return humantime::parse_rfc3339_weak(at).ok();
        }
        if let Some(secs) = self.after_created {
            return Some(created + Duration::from_secs(secs));
        }
        self.after_last_running_start
            .map(|secs| running_since.unwrap_or(created) + Duration::from_secs(secs))
    }
}

/// Destinations no rule may open: link-local (cloud metadata), loopback,
/// unspecified and multicast addresses.
pub fn is_protected(ip: IpAddr) -> bool {
    match unmapped(ip) {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                // Alibaba Cloud's instance metadata.
                || v4 == std::net::Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xffc0) == 0xfe80
                // AWS's instance metadata over IPv6.
                || v6 == std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
                // The NAT64 prefix carries an IPv4 address too.
                || (v6.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
                    && is_protected(IpAddr::V4(std::net::Ipv4Addr::from(
                        (u32::from(v6.segments()[6]) << 16) | u32::from(v6.segments()[7]),
                    ))))
        }
    }
}

#[cfg(test)]
#[allow(clippy::literal_string_with_formatting_args)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn network(rules: &Value) -> Network {
        serde_json::from_value(json!({ "rules": rules, "secrets": {"K": "k"} })).unwrap()
    }

    fn connection<'a>(ip: &str, port: u16, name: Option<&'a str>) -> Connection<'a> {
        static RESOLVED: fn(&str) -> Vec<IpAddr> = |name| match name {
            "api.example.com" => vec!["192.0.2.10".parse().unwrap()],
            _ => Vec::new(),
        };
        Connection {
            ip: ip.parse().unwrap(),
            port,
            name,
            resolved: &RESOLVED,
        }
    }

    #[test]
    fn a_connection_falls_to_the_first_rule_that_takes_it_in() {
        let allow_list = network(&json!({
            "bad": {"type": "outbound", "priority": 3, "match": {"hosts": ["bad.example.com"]}, "action": "deny"},
            "api": {"type": "outbound", "priority": 2,
                "match": {"hosts": ["api.example.com", "*.example.org"], "ports": [443]}, "action": "allow"},
            "db": {"type": "outbound", "priority": 1,
                "match": {"ips": ["10.1.0.0/16"]}, "action": "allow"},
        }));
        let verdict = |ip, port, name| allow_list.decide(&connection(ip, port, name));
        assert_eq!(
            verdict("198.51.100.1", 443, Some("api.example.com")),
            ConnectionVerdict::Allow
        );
        assert_eq!(
            verdict("198.51.100.1", 80, Some("api.example.com")),
            ConnectionVerdict::Deny
        );
        assert_eq!(
            verdict("198.51.100.1", 443, Some("a.b.example.org")),
            ConnectionVerdict::Allow
        );
        assert_eq!(
            verdict("198.51.100.1", 443, Some("example.org")),
            ConnectionVerdict::Deny
        );
        assert_eq!(verdict("192.0.2.10", 443, None), ConnectionVerdict::Allow);
        assert_eq!(verdict("192.0.2.11", 443, None), ConnectionVerdict::Deny);
        assert_eq!(verdict("10.1.200.3", 5432, None), ConnectionVerdict::Allow);
        assert_eq!(verdict("10.2.0.1", 5432, None), ConnectionVerdict::Deny);
    }

    #[test]
    fn a_host_takes_in_the_names_its_reading_says() {
        let deny = |host: &str, reading| Network {
            reading,
            ..network(
                &json!({"d": {"type": "outbound", "priority": 1, "match": {"hosts": [host]}, "action": "deny"}}),
            )
        };
        let prefix = MatchReading::default();
        let denied = |network: &Network, name| {
            network.decide(&connection("198.51.100.1", 443, Some(name))) == ConnectionVerdict::Deny
        };
        assert!(denied(
            &deny("example.com", MatchReading::EXACT),
            "example.com"
        ));
        assert!(!denied(
            &deny("example.com", MatchReading::EXACT),
            "api.example.com"
        ));
        assert!(denied(&deny("example.com", prefix), "api.example.com"));
        assert!(denied(
            &deny("*.example.com", MatchReading::EXACT),
            "a.b.example.com"
        ));
        assert!(!denied(&deny("*.example.com", prefix), "a.b.example.com"));
        assert!(denied(&deny("*.example.com", prefix), "b.example.com"));
    }

    #[test]
    fn a_deny_takes_in_its_hosts_addresses_whatever_name_a_connection_carries() {
        let deny = network(&json!({"d": {"type": "outbound", "priority": 1,
            "match": {"hosts": ["api.example.com"]}, "action": "deny"}}));
        let verdict = |ip| deny.decide(&connection(ip, 443, Some("other.example.net")));
        assert_eq!(verdict("192.0.2.10"), ConnectionVerdict::Deny);
        assert_eq!(verdict("192.0.2.99"), ConnectionVerdict::Allow);
    }

    #[test]
    fn a_header_a_secret_makes_invalid_is_refused_on_write() {
        let mut rewrite = network(&json!({"r": {"type": "outbound", "priority": 1,
            "match": {"hosts": ["api.example.com"]},
            "action": {"rewrite": {"headers": {"authorization": "Bearer ${secret:K}"}}}}}));
        assert!(validate(&rewrite).is_ok());
        rewrite
            .secrets
            .insert("K".into(), "k\r\nx-injected: 1".into());
        assert!(validate(&rewrite).is_err());
    }

    #[test]
    fn a_request_rule_intercepts_only_what_it_can_read() {
        let rewrite = network(&json!({"r": {"type": "outbound", "priority": 1,
            "match": {"hosts": ["api.example.com"]},
            "action": {"rewrite": {"headers": {"authorization": "Bearer ${secret:K}"}}}}}));
        let verdict =
            |port| rewrite.decide(&connection("192.0.2.10", port, Some("api.example.com")));
        assert_eq!(verdict(443), ConnectionVerdict::Intercept);
        assert_eq!(verdict(80), ConnectionVerdict::Intercept);
        assert_eq!(verdict(22), ConnectionVerdict::Allow);
        assert_eq!(
            rewrite.rewritten("Bearer ${secret:K} ${secret:GONE} $$5"),
            "Bearer k ${secret:GONE} $5"
        );
    }

    #[test]
    fn a_secret_named_inside_other_braces_is_filled_in() {
        let network = network(&json!({}));
        assert_eq!(network.rewritten("${x ${secret:K}}"), "${x k}");
        assert_eq!(network.filled("${x ${secret:K}}").unwrap(), "${x k}");
        assert_eq!(network.filled("${x ${secret:GONE}}"), None);
    }

    #[test]
    fn a_request_falls_to_the_first_rule_its_method_path_and_headers_match() {
        let rules = network(&json!({
            "no-delete": {"type": "outbound", "priority": 2, "match": {"methods": ["DELETE"]}, "action": "deny"},
            "v1": {"type": "outbound", "priority": 1, "match": {"hosts": ["api.example.com"],
                "paths": ["/v1", "/v1/*"], "headers": {"x-team": ["a", "${secret:K}", "${secret:GONE}"]}},
                "action": "allow"},
        }));
        let conn = connection("192.0.2.10", 443, Some("api.example.com"));
        let headers = |values: &[&str]| {
            let mut headers = hyper::HeaderMap::new();
            for value in values {
                headers.append("x-team", value.parse().unwrap());
            }
            headers
        };
        let decided = |method, path, sent: &[&str]| {
            let headers = headers(sent);
            let request = Request {
                method,
                path,
                headers: &headers,
            };
            rules
                .decide_request(&conn, &request)
                .map(|rule| rule.priority)
        };
        assert_eq!(decided("POST", "/v1/chat", &["k"]), Some(1));
        assert_eq!(decided("POST", "/v1", &["a"]), Some(1));
        assert_eq!(decided("POST", "/v10", &["a"]), None);
        assert_eq!(decided("POST", "/%76%31", &["a"]), None);
        assert_eq!(decided("DELETE", "/v1/chat", &["a"]), Some(2));
        assert_eq!(decided("POST", "/v1/chat", &[]), None);
        assert_eq!(decided("POST", "/v1/chat", &["${secret:GONE}"]), None);
        // An allow takes a header only when every value it was sent is listed.
        assert_eq!(decided("POST", "/v1/chat", &["a", "c"]), None);
        assert!(!rules.forwards(None));
    }

    fn inbound(
        network: &Network,
        port: u16,
        caller: Caller,
        running: bool,
        headers: &hyper::HeaderMap,
    ) -> InboundVerdict {
        network.decide_inbound(&InboundRequest {
            port,
            caller,
            ip: Some("203.0.113.7".parse().unwrap()),
            running,
            headers,
        })
    }

    #[test]
    fn a_caller_reaches_only_the_ports_open_to_it() {
        let none = hyper::HeaderMap::new();
        let no_policy = Network::default();
        let decide = |network: &Network, port, caller| inbound(network, port, caller, true, &none);
        assert_eq!(
            decide(&no_policy, 8080, Caller::Owner),
            InboundVerdict::Allow
        );
        assert_eq!(
            decide(&no_policy, 8080, Caller::Anonymous),
            InboundVerdict::Unauthenticated
        );
        assert_eq!(
            decide(&no_policy, 8080, Caller::Foreign),
            InboundVerdict::Hidden
        );
        let exposed = network(&json!({
            "open": {"type": "inbound", "priority": 2, "match": {"ports": [8080]}, "action": "allow"},
            "owner": {"type": "inbound", "priority": 1, "match": {"ports": [9000]}, "auth": "arker", "action": "allow"},
        }));
        assert_eq!(
            decide(&exposed, 8080, Caller::Anonymous),
            InboundVerdict::Allow
        );
        assert_eq!(
            decide(&exposed, 9000, Caller::Anonymous),
            InboundVerdict::Unauthenticated
        );
        assert_eq!(decide(&exposed, 9000, Caller::Owner), InboundVerdict::Allow);
        assert_eq!(
            decide(&exposed, 3000, Caller::Owner),
            InboundVerdict::Refused
        );
        assert_eq!(
            decide(&exposed, 3000, Caller::Foreign),
            InboundVerdict::Hidden
        );
    }

    #[test]
    fn an_inbound_deny_keeps_the_owners_access_and_tells_a_state_refusal_apart() {
        let none = hyper::HeaderMap::new();
        let rules = network(&json!({
            "idle": {"type": "inbound", "priority": 2, "match": {"vm_state": "idle"}, "action": "deny"},
            "9000": {"type": "inbound", "priority": 1, "match": {"ports": [9000]}, "action": "deny"},
        }));
        assert_eq!(
            inbound(&rules, 8080, Caller::Owner, false, &none),
            InboundVerdict::RefusedForState
        );
        assert_eq!(
            inbound(&rules, 8080, Caller::Owner, true, &none),
            InboundVerdict::Allow
        );
        assert_eq!(
            inbound(&rules, 9000, Caller::Owner, true, &none),
            InboundVerdict::Refused
        );
    }

    #[test]
    fn an_inbound_rule_on_a_header_matches_only_its_secret() {
        let preview = network(&json!({"p": {"type": "inbound", "priority": 1,
            "match": {"ports": [8080], "headers": {"X-Token": ["${secret:K}"]}}, "action": "allow"}}));
        let decide = |values: &[&str]| {
            let mut headers = hyper::HeaderMap::new();
            for value in values {
                headers.append("x-token", value.parse().unwrap());
            }
            inbound(&preview, 8080, Caller::Anonymous, true, &headers)
        };
        assert_eq!(decide(&["k"]), InboundVerdict::Allow);
        assert_eq!(decide(&[]), InboundVerdict::Refused);
        assert_eq!(decide(&["${secret:K}"]), InboundVerdict::Refused);
        assert_eq!(decide(&["k", "u"]), InboundVerdict::Refused);
    }

    #[test]
    fn cidrs_and_protected_addresses() {
        let cidr = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(cidr.contains("10.255.0.1".parse().unwrap()));
        assert!(cidr.contains("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!cidr.contains("11.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0")
            .unwrap()
            .contains("8.8.8.8".parse().unwrap()));
        assert!(Cidr::parse("2001:db8::/32")
            .unwrap()
            .contains("2001:db8::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_none());
        for ip in [
            "169.254.169.254",
            "127.0.0.1",
            "::ffff:169.254.169.254",
            "fe80::1",
            "64:ff9b::a9fe:a9fe",
            "fd00:ec2::254",
            "100.100.100.200",
        ] {
            assert!(is_protected(ip.parse().unwrap()), "{ip}");
        }
        assert!(!is_protected("8.8.8.8".parse().unwrap()));
    }
}
