//! The host decider every machine's outbound TCP flows are put to before
//! they are dialed (`SmolVM`'s mediated egress, protocol version 2).
//!
//! A machine is started with its own random token, which `SmolVM` presents
//! with each of its flows and never shows the guest: the token says which
//! machine, and so which VM, a flow is from. The decider answers each flow
//! with the VM's rules: dial it directly, refuse it, or take it over to read
//! its requests ([`super::intercept`]). The tokens of running machines
//! outlive a restart of this worker, so their flows keep being decided.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::spec::{self, Connection, ConnectionVerdict};
use crate::api::handlers::AppState;

const MAGIC: &[u8; 8] = b"SMOLMEG2";
const TOKEN_LEN: usize = 32;
const MACHINE_ID_LEN: usize = 16;
const MAX_INITIAL_BYTES: usize = 8 * 1024;

const ALLOW_DIRECT: u8 = 0;
const DENY: u8 = 1;
const REDIRECT: u8 = 2;

/// How long a flow from a machine whose VM is not yet recorded waits for it:
/// a fork's machine runs before the fork's record names it. `SmolVM` waits
/// 15 seconds for a decision.
const UNKNOWN_MACHINE_WAIT: Duration = Duration::from_secs(10);

/// The decider's address and the token of each machine started against it.
pub struct EgressBinding {
    address: SocketAddr,
    tokens: Mutex<HashMap<String, [u8; TOKEN_LEN]>>,
    path: PathBuf,
}

#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    port: u16,
    /// Machine name to its launch token, in hex.
    tokens: HashMap<String, String>,
}

impl EgressBinding {
    /// Binds the decider's loopback listener on the port it had before, so
    /// the machines still running reach it, or on a new one.
    pub fn bind(data_dir: &Path) -> Result<(Arc<Self>, TcpListener)> {
        let path = data_dir.join("egress-decider.json");
        let persisted: Persisted = match std::fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).context("read the egress decider's state")?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Persisted::default(),
            Err(error) => return Err(error.into()),
        };
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, persisted.port))
            .with_context(|| format!("bind the egress decider on 127.0.0.1:{}", persisted.port))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let tokens = persisted
            .tokens
            .into_iter()
            .filter_map(|(machine, token)| {
                let bytes = hex::decode(token).ok()?;
                Some((machine, bytes.try_into().ok()?))
            })
            .collect();
        let binding = Arc::new(Self {
            address,
            tokens: Mutex::new(tokens),
            path,
        });
        binding.persist()?;
        Ok((binding, TcpListener::from_std(listener)?))
    }

    /// The address and a fresh token for a start of `machine`.
    pub fn launch(&self, machine: &str) -> Result<(String, String)> {
        let token = random_token()?;
        self.tokens
            .lock()
            .expect("tokens lock")
            .insert(machine.to_owned(), token);
        self.persist()?;
        Ok((self.address.to_string(), hex::encode(token)))
    }

    pub fn forget(&self, machine: &str) {
        let removed = self
            .tokens
            .lock()
            .expect("tokens lock")
            .remove(machine)
            .is_some();
        if removed {
            if let Err(error) = self.persist() {
                tracing::warn!(machine, err = %error, "persisting the egress decider's state failed");
            }
        }
    }

    /// The machine whose token `token` is, compared in constant time.
    fn machine(&self, token: &[u8; TOKEN_LEN]) -> Option<String> {
        let mut found = None;
        for (machine, held) in self.tokens.lock().expect("tokens lock").iter() {
            let differs = held
                .iter()
                .zip(token)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b));
            if differs == 0 {
                found = Some(machine.clone());
            }
        }
        found
    }

    fn persist(&self) -> std::io::Result<()> {
        let persisted = Persisted {
            port: self.address.port(),
            tokens: self
                .tokens
                .lock()
                .expect("tokens lock")
                .iter()
                .map(|(machine, token)| (machine.clone(), hex::encode(token)))
                .collect(),
        };
        crate::durable::write_private_atomic(
            &self.path,
            &serde_json::to_vec(&persisted).map_err(std::io::Error::other)?,
        )
    }
}

fn random_token() -> Result<[u8; TOKEN_LEN]> {
    use ring::rand::SecureRandom;
    let mut token = [0u8; TOKEN_LEN];
    ring::rand::SystemRandom::new()
        .fill(&mut token)
        .map_err(|_| anyhow::anyhow!("no randomness for an egress token"))?;
    Ok(token)
}

/// One flow as `SmolVM` presents it.
struct Flow {
    machine: String,
    destination: SocketAddr,
    initial: Vec<u8>,
}

async fn read_flow(stream: &mut TcpStream, binding: &EgressBinding) -> Result<Flow> {
    let mut fixed = [0u8; 8 + TOKEN_LEN + MACHINE_ID_LEN * 2 + 1 + 2];
    stream.read_exact(&mut fixed).await?;
    anyhow::ensure!(&fixed[..8] == MAGIC, "not a flow prelude");
    let token: [u8; TOKEN_LEN] = fixed[8..8 + TOKEN_LEN].try_into().expect("token length");
    let machine = binding
        .machine(&token)
        .context("a flow with an unknown token")?;
    let port = u16::from_be_bytes([fixed[73], fixed[74]]);
    let ip = match fixed[72] {
        4 => {
            let mut bytes = [0u8; 4];
            stream.read_exact(&mut bytes).await?;
            IpAddr::V4(Ipv4Addr::from(bytes))
        }
        6 => {
            let mut bytes = [0u8; 16];
            stream.read_exact(&mut bytes).await?;
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        family => anyhow::bail!("address family {family}"),
    };
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let len = usize::from(u16::from_be_bytes(len));
    anyhow::ensure!(len <= MAX_INITIAL_BYTES, "initial payload too large");
    let mut initial = vec![0u8; len];
    stream.read_exact(&mut initial).await?;
    Ok(Flow {
        machine,
        destination: SocketAddr::new(ip, port),
        initial,
    })
}

/// Serves flows until the worker stops.
pub async fn serve(listener: TcpListener, app: AppState) {
    let Some(binding) = app.egress.clone() else {
        return;
    };
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(err = %error, "accepting an egress flow failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let (app, binding) = (app.clone(), binding.clone());
        tokio::spawn(async move {
            if let Err(error) = decide(stream, &app, &binding).await {
                tracing::debug!(err = %format!("{error:#}"), "an egress flow was refused");
            }
        });
    }
}

async fn decide(mut stream: TcpStream, app: &AppState, binding: &EgressBinding) -> Result<()> {
    let flow = read_flow(&mut stream, binding).await?;
    let Some(vm_id) = vm_of(app, &flow.machine).await else {
        stream.write_all(&[DENY]).await?;
        anyhow::bail!("a flow of machine {} no VM runs on", flow.machine);
    };
    if spec::is_protected(flow.destination.ip()) {
        stream.write_all(&[DENY]).await?;
        return Ok(());
    }
    let rules = app.networks.rules(&vm_id).await;
    if rules.allows_every_connection() {
        stream.write_all(&[ALLOW_DIRECT]).await?;
        return Ok(());
    }
    let name = flow_name(&flow.initial, flow.destination.port());
    let resolved = app.resolver.resolve(rules.exact_hosts()).await;
    let lookup = |host: &str| Resolver::addresses(&resolved, host);
    let connection = Connection {
        ip: flow.destination.ip(),
        port: flow.destination.port(),
        name: name.as_deref(),
        resolved: &lookup,
    };
    let mut verdict = rules.decide(&connection);
    if let (ConnectionVerdict::Allow, Some(name)) = (verdict, name.as_deref()) {
        let by_name = rules
            .deciding_rule(&connection)
            .is_some_and(|rule| rule.criteria().hosts.is_some());
        if by_name && !app.resolver.pins(name, flow.destination.ip()).await {
            verdict = ConnectionVerdict::Deny;
        }
    }
    match verdict {
        ConnectionVerdict::Allow => stream.write_all(&[ALLOW_DIRECT]).await?,
        ConnectionVerdict::Deny => stream.write_all(&[DENY]).await?,
        ConnectionVerdict::Intercept => {
            stream.write_all(&[REDIRECT]).await?;
            super::intercept::serve(
                app.clone(),
                vm_id,
                stream,
                flow.initial,
                flow.destination,
                (flow.destination.port() == 443, name),
            )
            .await;
        }
    }
    Ok(())
}

/// The VM a machine runs, waiting a little for a fork's to be recorded.
async fn vm_of(app: &AppState, machine: &str) -> Option<String> {
    let deadline = Instant::now() + UNKNOWN_MACHINE_WAIT;
    loop {
        if let Some(vm_id) = app.store.vm_running_on(machine).await {
            return Some(vm_id);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The name a flow is for: the server name of a TLS hello, or the host of a
/// plaintext HTTP request.
pub fn flow_name(initial: &[u8], port: u16) -> Option<String> {
    let name =
        tls_server_name(initial).or_else(|| (port != 443).then(|| http_host(initial)).flatten())?;
    policy_match::canonical_host(&name)
        .filter(|name| name.parse::<IpAddr>().is_err() && !name.starts_with('['))
}

/// The SNI of a TLS `ClientHello` that starts `bytes`.
pub fn tls_server_name(bytes: &[u8]) -> Option<String> {
    // Record header: type 22 (handshake), version, length.
    let record = bytes.get(5..)?;
    if bytes.first() != Some(&22) {
        return None;
    }
    let mut at = Reader(record);
    if at.u8()? != 1 {
        return None; // not a ClientHello
    }
    at.skip(3 + 2 + 32)?; // length, version, random
    let session = usize::from(at.u8()?);
    at.skip(session)?;
    let suites = usize::from(at.u16()?);
    at.skip(suites)?;
    let compressions = usize::from(at.u8()?);
    at.skip(compressions)?;
    let extensions = usize::from(at.u16()?);
    let mut extensions = Reader(at.take(extensions)?);
    while let (Some(kind), Some(len)) = (extensions.u16(), extensions.u16()) {
        let body = extensions.take(usize::from(len))?;
        if kind != 0 {
            continue;
        }
        let mut list = Reader(body);
        let total = usize::from(list.u16()?);
        let mut names = Reader(list.take(total)?);
        while let Some(name_type) = names.u8() {
            let len = usize::from(names.u16()?);
            let name = names.take(len)?;
            if name_type == 0 {
                return std::str::from_utf8(name).ok().map(str::to_owned);
            }
        }
    }
    None
}

/// The `Host` of a plaintext HTTP request whose head starts `bytes`, without
/// its port.
pub fn http_host(bytes: &[u8]) -> Option<String> {
    let head = std::str::from_utf8(bytes.split(|b| *b == 0).next()?).ok()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    if !request_line.ends_with(" HTTP/1.1") && !request_line.ends_with(" HTTP/1.0") {
        return None;
    }
    lines.take_while(|line| !line.is_empty()).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("host")
            .then(|| strip_port(value.trim()).to_owned())
    })
}

/// A host as an HTTP authority names it, without its port.
pub fn strip_port(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    authority
        .rsplit_once(':')
        .map_or(authority, |(host, port)| {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                host
            } else {
                authority
            }
        })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = (self.0.get(..len)?, self.0.get(len..)?);
        self.0 = rest;
        Some(taken)
    }
    fn skip(&mut self, len: usize) -> Option<()> {
        self.take(len).map(|_| ())
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

/// The addresses of the exact hosts rules name, looked up at most this often.
const RESOLVED_FOR: Duration = Duration::from_secs(30);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

type Resolved = HashMap<String, (Vec<IpAddr>, Instant)>;

#[derive(Clone, Default)]
pub struct Resolver {
    cache: Arc<tokio::sync::Mutex<Resolved>>,
}

impl Resolver {
    /// Whether `name` resolves to `ip`: a connection allowed for a name goes
    /// only to an address of that name, never to one the guest picked. A
    /// name whose answers rotate is looked up again before it is refused.
    pub async fn pins(&self, name: &str, ip: IpAddr) -> bool {
        let Some(name) = policy_match::canonical_host(name) else {
            return false;
        };
        let holds = |ips: &[IpAddr]| {
            ips.iter()
                .any(|resolved| spec::unmapped(*resolved) == spec::unmapped(ip))
        };
        if self.cached(&name).await.is_some_and(|ips| holds(&ips)) {
            return true;
        }
        holds(&self.look_up(&name).await)
    }

    /// The addresses `resolved` holds for `host`, as a rule names it.
    pub fn addresses(resolved: &HashMap<String, Vec<IpAddr>>, host: &str) -> Vec<IpAddr> {
        policy_match::canonical_host(host)
            .and_then(|host| resolved.get(&host).cloned())
            .unwrap_or_default()
    }

    /// The addresses of each of `hosts`, looked up together.
    pub async fn resolve<'a>(
        &self,
        hosts: impl Iterator<Item = &'a str>,
    ) -> HashMap<String, Vec<IpAddr>> {
        let names: std::collections::HashSet<String> =
            hosts.filter_map(policy_match::canonical_host).collect();
        futures::future::join_all(names.into_iter().map(|name| async move {
            let ips = match self.cached(&name).await {
                Some(ips) => ips,
                None => self.look_up(&name).await,
            };
            (name, ips)
        }))
        .await
        .into_iter()
        .collect()
    }

    async fn cached(&self, name: &str) -> Option<Vec<IpAddr>> {
        self.cache
            .lock()
            .await
            .get(name)
            .filter(|(_, at)| at.elapsed() < RESOLVED_FOR)
            .map(|(ips, _)| ips.clone())
    }

    /// `name`'s addresses now, kept for [`RESOLVED_FOR`] unless there were
    /// none: a failed lookup is tried again on the next flow.
    async fn look_up(&self, name: &str) -> Vec<IpAddr> {
        let looked_up =
            tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, 0))).await;
        let ips: Vec<IpAddr> = match looked_up {
            Ok(Ok(addresses)) => addresses.map(|address| address.ip()).collect(),
            _ => Vec::new(),
        };
        if !ips.is_empty() {
            self.cache
                .lock()
                .await
                .insert(name.to_owned(), (ips.clone(), Instant::now()));
        }
        ips
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `ClientHello` naming `name`, trimmed to what the parser reads.
    fn client_hello(name: &str) -> Vec<u8> {
        let mut sni = Vec::new();
        sni.extend_from_slice(&u16::try_from(name.len() + 3).unwrap().to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        sni.extend_from_slice(name.as_bytes());
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // ec_point_formats
        extensions.extend_from_slice(&[0, 0]);
        extensions.extend_from_slice(&u16::try_from(sni.len()).unwrap().to_be_bytes());
        extensions.extend_from_slice(&sni);
        let mut hello = vec![3, 3];
        hello.extend_from_slice(&[7; 32]);
        hello.push(0);
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]);
        hello.extend_from_slice(&[1, 0]);
        hello.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        hello.extend_from_slice(&extensions);
        let mut handshake = vec![1];
        handshake.extend_from_slice(&u32::try_from(hello.len()).unwrap().to_be_bytes()[1..]);
        handshake.extend_from_slice(&hello);
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn a_flow_is_named_by_its_tls_hello_or_its_http_host() {
        assert_eq!(
            flow_name(&client_hello("API.Example.com"), 443).as_deref(),
            Some("api.example.com")
        );
        let request = b"GET /v1 HTTP/1.1\r\nhost: example.org:8080\r\naccept: */*\r\n\r\n";
        assert_eq!(flow_name(request, 80).as_deref(), Some("example.org"));
        assert_eq!(flow_name(request, 443), None);
        assert_eq!(flow_name(b"SSH-2.0-OpenSSH_9.6\r\n", 22), None);
        assert_eq!(flow_name(&client_hello("x")[..20], 443), None);
    }

    #[tokio::test]
    async fn a_token_names_its_machine_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let (binding, listener) = EgressBinding::bind(dir.path()).unwrap();
        let (address, token) = binding.launch("m1").unwrap();
        assert_eq!(address, listener.local_addr().unwrap().to_string());
        drop((binding, listener));
        let (binding, listener) = EgressBinding::bind(dir.path()).unwrap();
        assert_eq!(address, listener.local_addr().unwrap().to_string());
        let token: [u8; TOKEN_LEN] = hex::decode(token).unwrap().try_into().unwrap();
        assert_eq!(binding.machine(&token).as_deref(), Some("m1"));
        binding.forget("m1");
        assert_eq!(binding.machine(&token), None);
    }
}
