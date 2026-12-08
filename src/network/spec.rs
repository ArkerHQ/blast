//! A VM's network rules, as its owner writes them, and what they decide.
//!
//! The rules are plain data: whoever writes them has resolved every reading
//! (what a host or a path takes in) into the fields here, and BLAST only
//! applies them. `egress` decides the VM's outbound connections and, for a
//! rule with `http`, each request on them; `inbound` decides the requests
//! to its ports; `schedule` acts on the VM itself at set times. `document`
//! is kept and returned as written, for the writer's own use.

use std::{
    collections::BTreeMap,
    net::IpAddr,
    time::{Duration, SystemTime},
};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    #[serde(default)]
    pub egress: Egress,
    #[serde(default)]
    pub inbound: Inbound,
    #[serde(default)]
    pub schedule: Vec<ScheduleRule>,
    #[serde(default)]
    pub document: serde_json::Value,
    /// Assigned by this worker on every write; ignored when written.
    #[serde(default)]
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Allow,
    Deny,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    #[serde(default)]
    pub default: Action,
    #[serde(default)]
    pub rules: Vec<EgressRule>,
    /// The names the guest may resolve, when not every name: a lookup of any
    /// other is refused, to whichever resolver the guest sends it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolvable: Option<Vec<HostName>>,
}

/// Absent fields match anything; a list matches any of its items, and the
/// fields present must all match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRule {
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<HostName>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidrs: Option<Vec<String>>,
    /// Inclusive `[start, end]` ranges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<[u16; 2]>>,
    /// Makes this a rule about each HTTP request, not the connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostName {
    pub name: String,
    /// Every name below `name`, at any depth, and not `name` itself.
    #[serde(default)]
    pub subdomains: bool,
    /// With `subdomains`, only the names at most this many labels below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<PathMatch>>,
    /// Header name to the values any one of which it must have.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Vec<String>>,
    /// Set on the request an `allow` forwards, replacing what the guest sent.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_headers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathMatch {
    pub path: String,
    /// The path itself and every path under it.
    #[serde(default)]
    pub below: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    #[serde(default)]
    pub rules: Vec<InboundRule>,
    /// A request no rule matches is refused rather than let through.
    #[serde(default)]
    pub restricted: bool,
    /// Who may reach each port, for a request whose caller the control plane
    /// names ([`Caller`]); a port not listed is closed to every caller. Absent,
    /// only the VM's owner reaches any port. Requests that name no caller are
    /// decided by the rules alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposed: Option<BTreeMap<u16, Exposure>>,
}

/// Who a port is open to before the rules decide a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    /// Any caller.
    Open,
    /// Only the VM's owner.
    Owner,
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
pub struct InboundRule {
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<u16>>,
    /// The caller's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidrs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_state: Option<VmStateMatch>,
    /// Header name to the values any one of which it must have, read as
    /// [`HttpRule::headers`] reads them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Vec<String>>,
    /// Matches only a request from the VM's owner ([`Caller::Owner`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub owner: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmStateMatch {
    /// The API's `state` is `idle`: nothing uses the VM.
    Idle,
    Running,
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

/// Whether `name` is a host name as a resolver's allow list reads one
/// (RFC 1123): labels of letters, digits and inner hyphens, never an address.
fn is_dns_hostname(name: &str) -> bool {
    name.len() <= 253
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn check_resolvable(egress: &Egress) -> Result<(), String> {
    egress
        .resolvable
        .iter()
        .flatten()
        .find(|host| !is_dns_hostname(&host.name))
        .map_or(Ok(()), |host| {
            Err(format!(
                "egress.resolvable: `{}` is not a host name",
                host.name
            ))
        })
}

/// What a write is refused for: rules that cannot be applied as written.
pub fn validate(network: &Network) -> Result<(), String> {
    check_resolvable(&network.egress)?;
    for (index, rule) in network.egress.rules.iter().enumerate() {
        let at = |field: &str| format!("egress.rules[{index}].{field}");
        check_cidrs(rule.cidrs.as_deref(), &at("cidrs"))?;
        if let Some(range) = rule
            .ports
            .iter()
            .flatten()
            .find(|[start, end]| *start == 0 || start > end)
        {
            return Err(format!("{}: {range:?} is not a port range", at("ports")));
        }
        if let Some(host) = rule
            .hosts
            .iter()
            .flatten()
            .find(|host| canonical_name(&host.name).is_none())
        {
            return Err(format!(
                "{}: `{}` is not a host name",
                at("hosts"),
                host.name
            ));
        }
        if let Some(http) = &rule.http {
            if rule.action == Action::Deny
                && (!http.set_headers.is_empty() || !http.remove_headers.is_empty())
            {
                return Err(format!("{}: only an allow forwards a request", at("http")));
            }
            let names = http
                .headers
                .keys()
                .chain(http.set_headers.keys())
                .chain(&http.remove_headers);
            if let Some(name) = names
                .into_iter()
                .find(|name| hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err())
            {
                return Err(format!("{}: `{name}` is not a header name", at("http")));
            }
            if let Some((name, _)) = http
                .set_headers
                .iter()
                .find(|(_, value)| hyper::header::HeaderValue::from_str(value).is_err())
            {
                return Err(format!(
                    "{}: the value set for `{name}` is not a header value",
                    at("http.set_headers")
                ));
            }
            if let Some(path) = http
                .paths
                .iter()
                .flatten()
                .find(|path| !path.path.starts_with('/'))
            {
                return Err(format!(
                    "{}: `{}` is not a path",
                    at("http.paths"),
                    path.path
                ));
            }
        }
    }
    validate_inbound(&network.inbound)?;
    for (index, rule) in network.schedule.iter().enumerate() {
        let clocks = [
            rule.at.is_some(),
            rule.after_created.is_some(),
            rule.after_last_running_start.is_some(),
        ];
        if clocks.iter().filter(|set| **set).count() != 1 {
            return Err(format!(
                "schedule[{index}]: name exactly one of `at`, `after_created` and \
                 `after_last_running_start`"
            ));
        }
        if let Some(at) = &rule.at {
            humantime::parse_rfc3339_weak(at)
                .map_err(|_| format!("schedule[{index}].at: `{at}` is not an RFC 3339 time"))?;
        }
    }
    Ok(())
}

fn validate_inbound(inbound: &Inbound) -> Result<(), String> {
    for (index, rule) in inbound.rules.iter().enumerate() {
        check_cidrs(
            rule.cidrs.as_deref(),
            &format!("inbound.rules[{index}].cidrs"),
        )?;
        if rule.ports.iter().flatten().any(|port| *port == 0) {
            return Err(format!("inbound.rules[{index}].ports: 0 is not a port"));
        }
        if let Some(name) = rule
            .headers
            .keys()
            .find(|name| hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err())
        {
            return Err(format!(
                "inbound.rules[{index}].headers: `{name}` is not a header name"
            ));
        }
    }
    if inbound.exposed.iter().flatten().any(|(port, _)| *port == 0) {
        return Err("inbound.exposed: 0 is not a port".to_owned());
    }
    Ok(())
}

fn check_cidrs(cidrs: Option<&[String]>, at: &str) -> Result<(), String> {
    cidrs
        .into_iter()
        .flatten()
        .find(|cidr| Cidr::parse(cidr).is_none())
        .map_or(Ok(()), |cidr| {
            Err(format!("{at}: `{cidr}` is not an address or CIDR"))
        })
}

/// A host name as matched: lower case, without a trailing dot.
pub fn canonical_name(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    valid.then_some(name)
}

impl HostName {
    /// Whether `name` (canonical) is this host or, with `subdomains`, below it.
    pub fn matches(&self, name: &str) -> bool {
        let own = canonical_name(&self.name).unwrap_or_default();
        if self.subdomains {
            let Some(below) = name
                .strip_suffix(own.as_str())
                .and_then(|rest| rest.strip_suffix('.'))
                .filter(|below| !below.is_empty())
            else {
                return false;
            };
            self.depth
                .map_or(true, |depth| below.split('.').count() <= depth)
        } else {
            name == own
        }
    }
}

/// What is known of a connection when it is decided.
pub struct Connection<'a> {
    pub ip: IpAddr,
    pub port: u16,
    /// The name it is for, read from its TLS hello or HTTP request.
    pub name: Option<&'a str>,
    /// The addresses each exact host the rules name resolves to.
    pub resolved: &'a (dyn Fn(&str) -> Vec<IpAddr> + Sync),
}

/// One HTTP request on an intercepted connection.
pub struct Request<'a> {
    pub method: &'a str,
    /// Its [`canonical_path`], without the query.
    pub path: &'a str,
    pub headers: &'a hyper::HeaderMap,
}

/// `path_and_query` as every server reads its path: `.`, `..` and empty
/// segments resolved and dropped, each other segment as sent, the query
/// untouched, a trailing `/` kept. `None` when servers disagree on what it
/// names: a `\` or `;`, a segment that does not decode to UTF-8 or decodes to
/// a control character, one still holding a percent-escape once decoded
/// (`%2561`), or an encoded `/` that hides a `.`, `..` or empty segment.
pub fn canonical_path(path_and_query: &str) -> Option<String> {
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    if path == "*" {
        return Some(path_and_query.to_owned());
    }
    if !path.starts_with('/') || path.contains(['\\', ';']) {
        return None;
    }
    let mut kept: Vec<&str> = Vec::new();
    let mut trailing_slash = false;
    for raw in path.split('/').skip(1) {
        let decoded = urlencoding::decode(raw).ok()?;
        if decoded
            .chars()
            .any(|c| c.is_control() || c == '\\' || c == ';')
            || holds_percent_escape(&decoded)
        {
            return None;
        }
        trailing_slash = true;
        match decoded.as_ref() {
            "" | "." => {}
            ".." => {
                kept.pop();
            }
            _ if decoded
                .split('/')
                .any(|part| matches!(part, "" | "." | "..")) =>
            {
                return None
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
    Some(canonical)
}

fn holds_percent_escape(s: &str) -> bool {
    s.as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

impl PathMatch {
    fn takes_in(&self, path: &str, decoded: bool) -> bool {
        let read = |path: &str| {
            if decoded {
                urlencoding::decode(path)
                    .map_or_else(|_| path.to_owned(), std::borrow::Cow::into_owned)
            } else {
                path.to_owned()
            }
        };
        let (own, path) = (read(&self.path), read(path));
        let base = own.trim_end_matches('/');
        path == own
            || (self.below
                && path.len() > base.len()
                && path.starts_with(base)
                && path.as_bytes()[base.len()] == b'/')
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionVerdict {
    Allow,
    Deny,
    /// A request-layer rule may apply: terminate the connection and decide
    /// each request.
    Intercept,
}

/// Ports whose traffic can be read: plaintext HTTP and TLS.
pub const INTERCEPTED_PORTS: [u16; 2] = [80, 443];

impl EgressRule {
    /// Whether the connection is in this rule's scope: its hosts, addresses
    /// and ports. A host is matched by name where the connection names one,
    /// by address otherwise; a deny also takes in every connection to its
    /// hosts' addresses, whatever name it carries.
    fn in_scope(&self, connection: &Connection<'_>) -> bool {
        let ports = self.ports.as_ref().map_or(true, |ranges| {
            ranges
                .iter()
                .any(|[start, end]| (*start..=*end).contains(&connection.port))
        });
        let cidrs = self.cidrs.as_ref().map_or(true, |cidrs| {
            cidrs
                .iter()
                .filter_map(|cidr| Cidr::parse(cidr))
                .any(|cidr| cidr.contains(connection.ip))
        });
        let hosts = self.hosts.as_ref().map_or(true, |hosts| {
            let by_address = || {
                hosts.iter().filter(|host| !host.subdomains).any(|host| {
                    (connection.resolved)(&host.name)
                        .iter()
                        .any(|ip| unmapped(*ip) == unmapped(connection.ip))
                })
            };
            connection.name.map_or_else(by_address, |name| {
                hosts.iter().any(|host| host.matches(name))
                    || (self.action == Action::Deny && by_address())
            })
        });
        ports && cidrs && hosts
    }
}

impl HttpRule {
    /// A header is matched when one of its values is listed, or, for an
    /// `allow`, when it has values and every one of them is.
    fn matches(&self, request: &Request<'_>, action: Action) -> bool {
        let method = self.methods.as_ref().map_or(true, |methods| {
            methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(request.method))
        });
        // Servers route a path as sent or percent-decoded, so an `allow`
        // takes in a path only when both readings match and any other rule
        // when either does: no spelling slips past a deny or a rewrite.
        let path = self.paths.as_ref().map_or(true, |paths| {
            let reads = |decoded| paths.iter().any(|p| p.takes_in(request.path, decoded));
            if action == Action::Allow {
                reads(false) && reads(true)
            } else {
                reads(false) || reads(true)
            }
        });
        method && path && headers_match(&self.headers, request.headers, action)
    }
}

/// Every header named has a listed value: any of the values sent for a
/// `deny`, each of them otherwise, since servers differ in which copy of a
/// repeated header they read.
fn headers_match(
    wanted: &BTreeMap<String, Vec<String>>,
    sent: &hyper::HeaderMap,
    action: Action,
) -> bool {
    wanted.iter().all(|(name, values)| {
        let mut sent = sent.get_all(name.as_str()).iter().peekable();
        let listed = |value: &hyper::header::HeaderValue| {
            value
                .to_str()
                .is_ok_and(|value| values.iter().any(|wanted| wanted == value))
        };
        if action == Action::Deny {
            sent.any(listed)
        } else {
            sent.peek().is_some() && sent.all(listed)
        }
    })
}

impl Egress {
    /// Whether every connection goes out untouched.
    pub fn allows_everything(&self) -> bool {
        self.default == Action::Allow && self.rules.is_empty() && self.resolvable.is_none()
    }

    /// The first rule whose scope takes in the connection decides it; a rule
    /// about requests decides it only where its requests can be read.
    pub fn decide(&self, connection: &Connection<'_>) -> ConnectionVerdict {
        match self.deciding_rule(connection) {
            Some(rule) if rule.http.is_some() => {
                if INTERCEPTED_PORTS.contains(&connection.port) {
                    ConnectionVerdict::Intercept
                } else {
                    ConnectionVerdict::Deny
                }
            }
            Some(EgressRule {
                action: Action::Allow,
                ..
            }) => ConnectionVerdict::Allow,
            None if self.default == Action::Allow => ConnectionVerdict::Allow,
            _ => ConnectionVerdict::Deny,
        }
    }

    /// The first rule whose scope takes in the connection, if any.
    pub fn deciding_rule(&self, connection: &Connection<'_>) -> Option<&EgressRule> {
        self.rules.iter().find(|rule| rule.in_scope(connection))
    }

    /// The rule that decides one request of an intercepted connection, or
    /// `None` when none matches and the default does.
    pub fn decide_request<'r>(
        &'r self,
        connection: &Connection<'_>,
        request: &Request<'_>,
    ) -> Option<&'r EgressRule> {
        self.rules.iter().find(|rule| {
            rule.in_scope(connection)
                && rule
                    .http
                    .as_ref()
                    .map_or(true, |http| http.matches(request, rule.action))
        })
    }

    /// Every exact host name the rules match by address.
    pub fn exact_hosts(&self) -> impl Iterator<Item = &str> {
        self.rules
            .iter()
            .flat_map(|rule| rule.hosts.iter().flatten())
            .filter(|host| !host.subdomains)
            .map(|host| host.name.as_str())
    }

    /// Whether some rule reads requests, so the guest must trust the
    /// connections it terminates.
    pub fn intercepts(&self) -> bool {
        self.rules.iter().any(|rule| rule.http.is_some())
    }
}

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
    /// Who the control plane says sent it; `None` when it says nothing.
    pub caller: Option<Caller>,
    /// The caller's address.
    pub ip: Option<IpAddr>,
    pub running: bool,
    pub headers: &'a hyper::HeaderMap,
}

impl Inbound {
    pub fn decide(&self, request: &InboundRequest<'_>) -> InboundVerdict {
        if let Some(caller) = request.caller {
            if let Some(refused) = self.gate(request.port, caller) {
                return refused;
            }
        }
        let matched = self.rules.iter().find(|rule| {
            rule.ports
                .as_ref()
                .map_or(true, |ports| ports.contains(&request.port))
                && rule.cidrs.as_ref().map_or(true, |cidrs| {
                    request.ip.is_some_and(|ip| {
                        cidrs
                            .iter()
                            .filter_map(|cidr| Cidr::parse(cidr))
                            .any(|cidr| cidr.contains(ip))
                    })
                })
                && rule.vm_state.map_or(true, |state| {
                    (state == VmStateMatch::Running) == request.running
                })
                && (!rule.owner || request.caller == Some(Caller::Owner))
                && headers_match(&rule.headers, request.headers, rule.action)
        });
        match matched {
            Some(rule) if rule.action == Action::Allow => InboundVerdict::Allow,
            Some(rule) if rule.vm_state.is_some() => InboundVerdict::RefusedForState,
            Some(_) => InboundVerdict::Refused,
            None if self.restricted => InboundVerdict::Refused,
            None => InboundVerdict::Allow,
        }
    }

    /// Whether `caller` may reach `port` at all, before the rules decide.
    fn gate(&self, port: u16, caller: Caller) -> Option<InboundVerdict> {
        let exposure = match &self.exposed {
            None => Exposure::Owner,
            Some(ports) => match ports.get(&port) {
                Some(exposure) => *exposure,
                None if caller == Caller::Foreign => return Some(InboundVerdict::Hidden),
                None => return Some(InboundVerdict::Refused),
            },
        };
        match (exposure, caller) {
            (Exposure::Open, _) | (Exposure::Owner, Caller::Owner) => None,
            (Exposure::Owner, Caller::Foreign) => Some(InboundVerdict::Hidden),
            (Exposure::Owner, Caller::Anonymous) => Some(InboundVerdict::Unauthenticated),
        }
    }

    /// Whether every request is let through whoever sends it.
    pub fn allows_everything(&self) -> bool {
        self.rules.is_empty() && !self.restricted && self.exposed.is_none()
    }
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
mod tests {
    use super::*;

    #[test]
    fn a_name_the_guest_resolves_is_a_host_name_never_an_address() {
        assert!(is_dns_hostname("api.example.com"));
        assert!(!is_dns_hostname("10.0.0.1"));
        assert!(!is_dns_hostname("under_score.example.com"));
        assert!(!is_dns_hostname("-edge.example.com"));
    }

    fn host(name: &str, subdomains: bool) -> HostName {
        HostName {
            name: name.into(),
            subdomains,
            depth: None,
        }
    }

    #[test]
    fn a_host_with_a_depth_takes_in_only_the_names_that_many_labels_below() {
        let one = HostName {
            depth: Some(1),
            ..host("example.com", true)
        };
        assert!(one.matches("api.example.com"));
        assert!(!one.matches("a.api.example.com"));
        assert!(!one.matches("example.com"));
        assert!(!one.matches("badexample.com"));
        assert!(host("example.com", true).matches("a.api.example.com"));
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

    fn allow_list() -> Egress {
        Egress {
            default: Action::Deny,
            rules: vec![
                EgressRule {
                    action: Action::Deny,
                    hosts: Some(vec![host("bad.example.com", false)]),
                    ..EgressRule::default()
                },
                EgressRule {
                    action: Action::Allow,
                    hosts: Some(vec![
                        host("api.example.com", false),
                        host("example.org", true),
                    ]),
                    ports: Some(vec![[443, 443]]),
                    ..EgressRule::default()
                },
                EgressRule {
                    action: Action::Allow,
                    cidrs: Some(vec!["10.1.0.0/16".into()]),
                    ..EgressRule::default()
                },
            ],
            resolvable: None,
        }
    }

    #[test]
    fn a_connection_falls_to_the_first_rule_that_takes_it_in() {
        let egress = allow_list();
        let verdict = |ip, port, name| egress.decide(&connection(ip, port, name));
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
    fn a_deny_takes_in_its_hosts_addresses_whatever_name_a_connection_carries() {
        let egress = Egress {
            default: Action::Allow,
            rules: vec![EgressRule {
                action: Action::Deny,
                hosts: Some(vec![host("api.example.com", false)]),
                ..EgressRule::default()
            }],
            resolvable: None,
        };
        let verdict = |name| egress.decide(&connection("192.0.2.10", 443, name));
        assert_eq!(verdict(Some("other.example.net")), ConnectionVerdict::Deny);
        assert_eq!(
            egress.decide(&connection("192.0.2.99", 443, Some("other.example.net"))),
            ConnectionVerdict::Allow
        );
    }

    #[test]
    fn a_request_rule_intercepts_only_what_it_can_read() {
        let egress = Egress {
            default: Action::Allow,
            rules: vec![EgressRule {
                action: Action::Allow,
                hosts: Some(vec![host("api.example.com", false)]),
                http: Some(HttpRule {
                    set_headers: [("authorization".into(), "Bearer k".into())].into(),
                    ..HttpRule::default()
                }),
                ..EgressRule::default()
            }],
            resolvable: None,
        };
        let verdict =
            |port| egress.decide(&connection("192.0.2.10", port, Some("api.example.com")));
        assert_eq!(verdict(443), ConnectionVerdict::Intercept);
        assert_eq!(verdict(80), ConnectionVerdict::Intercept);
        assert_eq!(verdict(22), ConnectionVerdict::Deny);
        assert_eq!(
            egress.decide(&connection(
                "198.51.100.1",
                443,
                Some("elsewhere.example.net")
            )),
            ConnectionVerdict::Allow
        );
    }

    #[test]
    fn a_request_falls_to_the_first_rule_its_method_path_and_headers_match() {
        let egress = Egress {
            default: Action::Deny,
            rules: vec![
                EgressRule {
                    action: Action::Deny,
                    http: Some(HttpRule {
                        methods: Some(vec!["DELETE".into()]),
                        ..HttpRule::default()
                    }),
                    ..EgressRule::default()
                },
                EgressRule {
                    action: Action::Allow,
                    hosts: Some(vec![host("api.example.com", false)]),
                    http: Some(HttpRule {
                        paths: Some(vec![PathMatch {
                            path: "/v1".into(),
                            below: true,
                        }]),
                        headers: [("x-team".into(), vec!["a".into(), "b".into()])].into(),
                        ..HttpRule::default()
                    }),
                    ..EgressRule::default()
                },
            ],
            resolvable: None,
        };
        let conn = connection("192.0.2.10", 443, Some("api.example.com"));
        let mut headers = hyper::HeaderMap::new();
        headers.insert("x-team", "b".parse().unwrap());
        let none = hyper::HeaderMap::new();
        let mut mixed = headers.clone();
        mixed.append("x-team", "c".parse().unwrap());
        let decided = |method, path, headers| {
            egress
                .decide_request(
                    &conn,
                    &Request {
                        method,
                        path,
                        headers,
                    },
                )
                .map(|rule| rule.action)
        };
        assert_eq!(decided("POST", "/v1/chat", &headers), Some(Action::Allow));
        assert_eq!(decided("POST", "/v1", &headers), Some(Action::Allow));
        assert_eq!(decided("POST", "/v10", &headers), None);
        assert_eq!(decided("DELETE", "/v1/chat", &headers), Some(Action::Deny));
        assert_eq!(decided("POST", "/v1/chat", &none), None);
        // An allow takes a header only when every value it was sent is listed.
        assert_eq!(decided("POST", "/v1/chat", &mixed), None);
    }

    #[test]
    fn a_path_is_read_as_servers_read_it_or_refused() {
        for (sent, canonical) in [
            ("/admin", Some("/admin")),
            ("//admin", Some("/admin")),
            ("/./admin", Some("/admin")),
            ("/x/../admin?a=../b", Some("/admin?a=../b")),
            ("/../../admin", Some("/admin")),
            ("/%61dmin/", Some("/%61dmin/")),
            ("/a%2Fb", Some("/a%2Fb")),
            ("*", Some("*")),
            ("/a%2F..%2Fadmin", None),
            ("/%2e%2e%2Fadmin", None),
            ("/%2561dmin", None),
            ("/a;b", None),
            ("/a\\b", None),
            ("/%00", None),
            ("admin", None),
        ] {
            assert_eq!(canonical_path(sent).as_deref(), canonical, "{sent}");
        }
    }

    #[test]
    fn a_deny_takes_in_every_spelling_of_its_path_and_an_allow_only_its_own() {
        let rule = |action| EgressRule {
            action,
            hosts: None,
            cidrs: None,
            ports: None,
            http: Some(HttpRule {
                paths: Some(vec![PathMatch {
                    path: "/admin".into(),
                    below: true,
                }]),
                ..HttpRule::default()
            }),
        };
        let headers = hyper::HeaderMap::new();
        let request = |path| Request {
            method: "GET",
            path,
            headers: &headers,
        };
        let http = |action| rule(action).http.unwrap();
        for path in ["/admin", "/admin/x", "/%61dmin", "/%61dmin/x"] {
            assert!(
                http(Action::Deny).matches(&request(path), Action::Deny),
                "{path}"
            );
        }
        assert!(http(Action::Allow).matches(&request("/admin/x"), Action::Allow));
        assert!(!http(Action::Allow).matches(&request("/%61dmin"), Action::Allow));
        assert!(!http(Action::Deny).matches(&request("/administrator"), Action::Deny));
    }

    fn inbound_request(
        port: u16,
        caller: Option<Caller>,
        ip: Option<IpAddr>,
        running: bool,
        headers: &hyper::HeaderMap,
    ) -> InboundRequest<'_> {
        InboundRequest {
            port,
            caller,
            ip,
            running,
            headers,
        }
    }

    fn inbound_rule(action: Action) -> InboundRule {
        InboundRule {
            action,
            ports: None,
            cidrs: None,
            vm_state: None,
            headers: BTreeMap::new(),
            owner: false,
        }
    }

    #[test]
    fn an_inbound_deny_on_the_vm_state_is_told_apart() {
        let none = hyper::HeaderMap::new();
        let inbound = Inbound {
            rules: vec![
                InboundRule {
                    vm_state: Some(VmStateMatch::Idle),
                    ..inbound_rule(Action::Deny)
                },
                InboundRule {
                    ports: Some(vec![9000]),
                    ..inbound_rule(Action::Deny)
                },
            ],
            ..Inbound::default()
        };
        let decide =
            |port, running| inbound.decide(&inbound_request(port, None, None, running, &none));
        assert_eq!(decide(8080, false), InboundVerdict::RefusedForState);
        assert_eq!(decide(8080, true), InboundVerdict::Allow);
        assert_eq!(decide(9000, true), InboundVerdict::Refused);
        let only_8080 = Inbound {
            rules: vec![InboundRule {
                ports: Some(vec![8080]),
                cidrs: Some(vec!["203.0.113.0/24".into()]),
                ..inbound_rule(Action::Allow)
            }],
            restricted: true,
            exposed: None,
        };
        let ip = Some("203.0.113.7".parse().unwrap());
        let decide = |port, ip| only_8080.decide(&inbound_request(port, None, ip, true, &none));
        assert_eq!(decide(8080, ip), InboundVerdict::Allow);
        assert_eq!(decide(8081, ip), InboundVerdict::Refused);
        assert_eq!(decide(8080, None), InboundVerdict::Refused);
    }

    #[test]
    fn a_named_caller_reaches_only_the_ports_open_to_it() {
        let none = hyper::HeaderMap::new();
        let unexposed = Inbound::default();
        let decide = |inbound: &Inbound, port, caller| {
            inbound.decide(&inbound_request(port, Some(caller), None, true, &none))
        };
        assert_eq!(
            decide(&unexposed, 8080, Caller::Owner),
            InboundVerdict::Allow
        );
        assert_eq!(
            decide(&unexposed, 8080, Caller::Anonymous),
            InboundVerdict::Unauthenticated
        );
        assert_eq!(
            decide(&unexposed, 8080, Caller::Foreign),
            InboundVerdict::Hidden
        );
        let exposed = Inbound {
            exposed: Some(BTreeMap::from([
                (8080, Exposure::Open),
                (9000, Exposure::Owner),
            ])),
            ..Inbound::default()
        };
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
    fn an_inbound_rule_on_a_header_matches_only_its_values() {
        let inbound = Inbound {
            rules: vec![InboundRule {
                headers: BTreeMap::from([("x-token".to_owned(), vec!["t".to_owned()])]),
                ..inbound_rule(Action::Allow)
            }],
            restricted: true,
            exposed: None,
        };
        let decide = |values: &[&str]| {
            let mut headers = hyper::HeaderMap::new();
            for value in values {
                headers.append("x-token", value.parse().unwrap());
            }
            inbound.decide(&inbound_request(8080, None, None, true, &headers))
        };
        assert_eq!(decide(&["t"]), InboundVerdict::Allow);
        assert_eq!(decide(&[]), InboundVerdict::Refused);
        assert_eq!(decide(&["u"]), InboundVerdict::Refused);
        assert_eq!(decide(&["t", "u"]), InboundVerdict::Refused);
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
