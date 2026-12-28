use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use tokio::{process::Command, sync::Semaphore};

use super::{Captured, Ended, Exec, RegistryAuth, Resources, RunOutput, VmBackend, VmHandle};

/// Fields returned by `smolvm machine ls --json`.
#[derive(serde::Deserialize)]
struct MachineInfo {
    name: String,
    cpus: u32,
    memory_mib: u64,
    /// Absent from releases that did not report it.
    #[serde(default)]
    state: Option<String>,
    /// The machine's allow list as `SmolVM` stores it, absent while none is
    /// set.
    #[serde(default)]
    allowed_cidrs: Option<Vec<String>>,
    #[serde(default)]
    allowed_hosts: Option<Vec<String>>,
}

impl MachineInfo {
    fn is_running(&self) -> bool {
        self.state
            .as_deref()
            .map_or(true, |state| state == "running")
    }

    /// Whether the machine's allow list is the one `resolvable` sets, as
    /// `SmolVM` stores it: a name exactly as `=name`.
    fn allows(&self, resolvable: Option<&[String]>) -> bool {
        let hosts: Vec<String> = host_patterns(resolvable)
            .into_iter()
            .map(|pattern| {
                if pattern.starts_with("*.") {
                    pattern
                } else {
                    format!("={pattern}")
                }
            })
            .collect();
        self.allowed_cidrs
            .as_ref()
            .is_some_and(|cidrs| cidrs.iter().eq(REACHABLE_CIDRS.iter()))
            && self.allowed_hosts.clone().unwrap_or_default() == hosts
    }
}

pub struct SmolvmBackend {
    binary: std::path::PathBuf,
    /// Root for `SmolVM` images, checkpoints, and cache files.
    smolvm_data_dir: std::path::PathBuf,
    /// Each machine's share of its guest agent's connections; see [`EXEC_SLOTS`].
    exec_slots: Mutex<HashMap<String, Arc<Semaphore>>>,
    /// Held while the artifact cache is pruned; see [`Self::prune_artifacts`].
    pruning: Arc<tokio::sync::Mutex<()>>,
    /// The decider every machine's outbound TCP is put to; see
    /// [`crate::network::decider`].
    egress: Option<Arc<crate::network::decider::EgressBinding>>,
    /// The loopback host port each machine under mediated egress publishes
    /// its relay on, once it has one; see [`Self::connect_relayed`].
    relays: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<u16>>>>>,
}

/// The relay a VM under mediated egress is reached through (`relay/main.rs`,
/// built by `build.rs`), and where it goes in the VM.
#[cfg(unix)]
const RELAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/blast-relay"));
#[cfg(unix)]
const GUEST_RELAY: &str = "/tmp/.blast-relay";

/// `SmolVM`'s guest agent serves this many connections at once (its
/// `MAX_CONCURRENT_CONNECTIONS`) and accepts none while they are all in use:
/// one command too many, and the machine looks stopped to every command,
/// `SmolVM`'s own state probe among them.
const AGENT_CONNECTIONS: usize = 8;

/// Every address but the host's own, which a machine under mediated egress
/// is given to reach: an allow list of its own is what lets the names it
/// resolves be changed while it runs. It leaves out what `SmolVM` takes for
/// the host (loopback, link-local where cloud metadata answers) and
/// `0.0.0.0/8`, so the host's services stay out of the guest's reach and a
/// fork of the machine's checkpoint restores its list as it was.
const REACHABLE_CIDRS: [&str; 28] = [
    "1.0.0.0/8",
    "2.0.0.0/7",
    "4.0.0.0/6",
    "8.0.0.0/5",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/3",
    "96.0.0.0/4",
    "112.0.0.0/5",
    "120.0.0.0/6",
    "124.0.0.0/7",
    "126.0.0.0/8",
    "128.0.0.0/3",
    "160.0.0.0/5",
    "168.0.0.0/8",
    "169.0.0.0/9",
    "169.128.0.0/10",
    "169.192.0.0/11",
    "169.224.0.0/12",
    "169.240.0.0/13",
    "169.248.0.0/14",
    "169.252.0.0/15",
    "169.255.0.0/16",
    "170.0.0.0/7",
    "172.0.0.0/6",
    "176.0.0.0/4",
    "192.0.0.0/2",
    "2000::/3",
];

/// A name no resolver answers, the one an allow list that resolves nothing
/// lets through: `SmolVM` filters lookups only while it lists some name.
const NO_NAME: &str = "nothing.invalid";

/// The allow list a machine resolves `resolvable` under: every reachable
/// address, and the names as `SmolVM` reads a host pattern, a name exactly
/// or `*.` every name below it.
fn allow_list_args(resolvable: Option<&[String]>) -> Vec<String> {
    let mut args = Vec::new();
    for cidr in REACHABLE_CIDRS {
        args.extend(["--allow-cidr".to_owned(), cidr.to_owned()]);
    }
    for pattern in host_patterns(resolvable) {
        args.extend(["--allow-host-pattern".to_owned(), pattern]);
    }
    args
}

/// The host patterns `resolvable` is given to `SmolVM` as.
fn host_patterns(resolvable: Option<&[String]>) -> Vec<String> {
    match resolvable {
        None => Vec::new(),
        Some([]) => vec![NO_NAME.to_owned()],
        Some(names) => names.to_vec(),
    }
}

/// How many of a machine's agent connections commands run on. The rest stay
/// free for what else is sent to it while they run: state probes and
/// checkpoints.
const EXEC_SLOTS: usize = AGENT_CONNECTIONS - 2;

/// Runs its arguments with their terminal as their controlling terminal.
/// A freshly started machine starts the command as the leader of a session
/// its terminal belongs to, so it runs as it is; an exec into a machine
/// restored from a checkpoint starts it in no session of its own, and the
/// image's `setsid -c`, where it has one, makes the terminal its controlling
/// terminal. Not leading a group then, it does not fork.
const CONTROLLING_TERMINAL: &str = "if [ \"$(cut -d' ' -f6 /proc/$$/stat)\" = \"$$\" ] \
     || ! command -v setsid >/dev/null 2>&1; then exec \"$@\"; fi; \
     exec setsid -c \"$@\"";

/// How long a `SmolVM` command waits out a refusal that clears by itself.
const BUSY_RETRY: Duration = Duration::from_secs(30);

/// `SmolVM`'s refusals that end on their own and change nothing: its state
/// database is locked by a concurrent command, or the machine's previous
/// checkpoint is still being saved after the machine resumed.
const BUSY: [&str; 2] = [
    "database is locked",
    "another durable save is still pending",
];

/// Between half and all of `backoff`, so contending commands spread out.
fn jittered(backoff: Duration) -> Duration {
    let half = backoff / 2;
    let spread = u64::try_from(half.as_micros()).unwrap_or(u64::MAX).max(1);
    let random = u64::try_from(ulid::Ulid::new().random() % u128::from(spread)).unwrap_or(0);
    half + Duration::from_micros(random)
}

/// What a failed `SmolVM` command says went wrong: its `Error:` line, without
/// the progress it printed on the way there, which names its machines.
fn failure(stderr: &str) -> &str {
    let lines = || {
        stderr
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
    };
    lines()
        .rev()
        .find_map(|line| line.strip_prefix("Error: "))
        .or_else(|| lines().next_back())
        .unwrap_or_default()
}

fn flag_value<'a>(args: &[&'a str], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1])
}

/// Escape a string for embedding in a TOML basic string (`"..."`).
fn toml_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

impl SmolvmBackend {
    pub fn new(binary: std::path::PathBuf, data_dir: std::path::PathBuf) -> Self {
        Self {
            binary,
            smolvm_data_dir: data_dir,
            exec_slots: Mutex::default(),
            pruning: Arc::default(),
            egress: None,
            relays: Mutex::default(),
        }
    }

    /// Starts every machine with mediated egress, decided by `binding`.
    #[must_use]
    pub fn with_egress(mut self, binding: Arc<crate::network::decider::EgressBinding>) -> Self {
        self.egress = Some(binding);
        self
    }

    /// Starts `machine`, against the egress decider when there is one: with
    /// a token of its own for this launch, which the guest never sees.
    async fn start(
        &self,
        machine: &str,
        config_path: Option<&Path>,
    ) -> Result<std::process::Output> {
        let Some(egress) = &self.egress else {
            return self
                .smolvm_env(&["machine", "start", "--name", machine], config_path)
                .await;
        };
        let (address, token) = egress.launch(machine)?;
        self.smolvm_with(
            &[
                "machine",
                "start",
                "--name",
                machine,
                "--mediated-egress",
                "--egress-interceptor",
                &address,
            ],
            config_path,
            &[("SMOLVM_INTERCEPTOR_TOKEN", &token)],
        )
        .await
    }

    fn forget_egress(&self, machine: &str) {
        if let Some(egress) = &self.egress {
            egress.forget(machine);
        }
        self.relays.lock().unwrap().remove(machine);
    }

    fn exec_slots(&self, machine: &str) -> Arc<Semaphore> {
        self.exec_slots
            .lock()
            .expect("exec slots lock")
            .entry(machine.to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(EXEC_SLOTS)))
            .clone()
    }

    /// A machine restored from a checkpoint wakes with the clock the
    /// checkpoint was taken at, and on Linux nothing moves it on: each
    /// suspension would leave it that much further behind. A guest whose
    /// clock cannot be set keeps running on the old one.
    async fn set_clock(&self, machine: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let set = format!("date -u -s @{now} >/dev/null");
        let outcome = self
            .smolvm(&["machine", "exec", "--name", machine, "--", "sh", "-c", &set])
            .await;
        match outcome {
            Ok(out) if out.status.success() => {}
            Ok(out) => tracing::warn!(
                machine,
                err = %String::from_utf8_lossy(&out.stderr).trim(),
                "setting a restored machine's clock failed"
            ),
            Err(error) => {
                tracing::warn!(machine, err = %format!("{error:#}"), "setting a restored machine's clock failed");
            }
        }
    }

    /// `create --from` extracts its checkpoint into `SmolVM`'s shared
    /// artifact cache, and deleting the machine leaves the extraction there:
    /// without pruning, every resume and fork would keep a copy of its VM's
    /// memory and disk on this host for good. `SmolVM`'s prune removes only
    /// what no machine references, under its own cache lock, which machines
    /// being created share: it runs on its own task so that a delete does not
    /// wait for them. A prune already running covers this one.
    fn prune_artifacts(&self) {
        let Ok(pruning) = self.pruning.clone().try_lock_owned() else {
            return;
        };
        let mut prune = self.command();
        prune.args(["pack", "prune", "--all"]);
        tokio::spawn(async move {
            let _pruning = pruning;
            match prune.output().await {
                Ok(out) if out.status.success() => {}
                Ok(out) => tracing::warn!(
                    err = %failure(&String::from_utf8_lossy(&out.stderr)),
                    "pruning SmolVM's artifact cache failed"
                ),
                Err(error) => {
                    tracing::warn!(err = %error, "pruning SmolVM's artifact cache failed");
                }
            }
        });
    }

    /// Gives machine `id` the allow list it resolves `resolvable` under: a
    /// running machine follows it from its next lookup, a stopped one from
    /// its start.
    async fn set_allow_list(&self, id: &str, resolvable: Option<&[String]>) -> Result<()> {
        if self.egress.is_none() {
            return Ok(());
        }
        let allow_list = allow_list_args(resolvable);
        let mut args = vec!["machine", "update", "--name", id, "--reset-allow-list"];
        args.extend(allow_list.iter().map(String::as_str));
        Self::check(self.smolvm(&args).await?, "smolvm machine update")?;
        Ok(())
    }

    /// Starts a machine just created from a checkpoint.
    async fn start_restored(
        &self,
        id: &str,
        restored: &MachineInfo,
        resources: &Resources,
    ) -> Result<()> {
        // Confirm the caller's request actually matches what was inherited
        // before starting -- handlers.rs already resolves an omitted
        // `resources` to the source's own shape, so this only trips on a
        // caller that explicitly asked for something different, and fails
        // clearly here rather than with a cryptic EINVAL at boot.
        let (restored_vcpu, restored_memory_mib) = (restored.cpus, restored.memory_mib);
        if restored_vcpu != resources.vcpu || restored_memory_mib != resources.memory_mib {
            bail!(
                "cannot resize on fork from a running VM: source is {}vcpu/{}MiB, requested {}vcpu/{}MiB. SmolVM's live-checkpoint restore always inherits the source's exact topology; omit `resources` to inherit it, or fork from an image instead if a specific size is required.",
                restored.cpus, restored.memory_mib, resources.vcpu, resources.memory_mib
            );
        }
        Self::check(self.start(id, None).await?, "smolvm start")?;
        Ok(())
    }

    /// Removes a machine a fork registered and could not start, and what it
    /// extracted: left registered, it would hold its extraction for good.
    async fn discard(&self, id: &str) {
        self.forget_egress(id);
        if let Err(error) = self
            .smolvm(&["machine", "delete", "--name", id, "--force"])
            .await
            .and_then(|out| Self::check(out, "smolvm machine delete"))
        {
            tracing::warn!(machine = id, err = %format!("{error:#}"), "removing a machine that did not start failed");
        }
        self.prune_artifacts();
    }

    async fn smolvm(&self, args: &[&str]) -> Result<std::process::Output> {
        self.smolvm_env(args, None).await
    }

    /// Runs a `SmolVM` command, retrying while `SmolVM` refuses it as
    /// [`BUSY`]. A command refused this way has changed nothing (a failed
    /// `create` removes what it made), so it can simply run again.
    async fn smolvm_env(
        &self,
        args: &[&str],
        config_path: Option<&Path>,
    ) -> Result<std::process::Output> {
        self.smolvm_with(args, config_path, &[]).await
    }

    async fn smolvm_with(
        &self,
        args: &[&str],
        config_path: Option<&Path>,
        env: &[(&str, &str)],
    ) -> Result<std::process::Output> {
        let deadline = std::time::Instant::now() + BUSY_RETRY;
        let mut backoff = Duration::from_millis(50);
        loop {
            let out = self.smolvm_once(args, config_path, env).await?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            if out.status.success()
                || !BUSY.iter().any(|busy| stderr.contains(busy))
                || std::time::Instant::now() >= deadline
            {
                return Ok(out);
            }
            if let Some(output) = flag_value(args, "--output") {
                // A checkpoint that got as far as its output would refuse
                // to overwrite it.
                let _ = std::fs::remove_file(output);
            }
            tokio::time::sleep(jittered(backoff)).await;
            backoff = (backoff * 2).min(Duration::from_secs(2));
        }
    }

    async fn smolvm_once(
        &self,
        args: &[&str],
        config_path: Option<&Path>,
        env: &[(&str, &str)],
    ) -> Result<std::process::Output> {
        let mut cmd = self.command();
        if let Some(p) = config_path {
            cmd.env("SMOLVM_CONFIG", p);
        }
        cmd.envs(env.iter().copied());
        cmd.args(args).output().await.map_err(Into::into)
    }

    /// The socket `SmolVM` serves a machine's guest ports on: a connection
    /// names a port on one line and is relayed to it on the guest's loopback.
    /// It is in the machine's directory, which `SmolVM` names by a hash of the
    /// machine's name, under the cache directory [`Self::command`] gives it.
    #[cfg(unix)]
    fn port_forward_socket(&self, machine: &str) -> PathBuf {
        self.machine_dir(machine).join("port-forward.sock")
    }

    /// The directory `SmolVM` keeps `machine`'s sockets in, named by a hash of
    /// its name.
    #[cfg(unix)]
    fn machine_dir(&self, machine: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        let hash = hex::encode(&Sha256::digest(machine.as_bytes())[..8]);
        self.smolvm_data_dir.join("cache/smolvm/vms").join(hash)
    }

    /// A connection to guest `port` of `vm` under mediated egress, where
    /// `SmolVM` gives the machine no port forwarder: through the relay BLAST
    /// runs in the VM ([`RELAY`]), which reaches the port on the guest's
    /// loopback as the forwarder would. A relay that does not answer, killed
    /// or never started, is started again once.
    #[cfg(unix)]
    async fn connect_relayed(&self, vm: &VmHandle, port: u16) -> Result<super::GuestStream> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if RELAY.is_empty() {
            bail!("this BLAST build has no Linux guest relay");
        }
        let mut fresh = false;
        loop {
            let host = self.relay_port(vm, fresh).await?;
            let answered = async {
                let mut stream =
                    tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, host)).await?;
                stream.write_all(format!("{port}\n").as_bytes()).await?;
                let mut reply = Vec::new();
                while !reply.ends_with(b"\n") && reply.len() < 16 {
                    let byte = stream.read_u8().await?;
                    reply.push(byte);
                }
                anyhow::Ok((stream, reply))
            }
            .await;
            match answered {
                // Refused, the relay has closed the stream, which its reader
                // sees as nothing listening.
                Ok((stream, reply)) if reply == b"ok\n" || reply == b"refused\n" => {
                    return Ok(Box::new(stream));
                }
                _ if !fresh => fresh = true,
                Ok((_, reply)) => bail!(
                    "the VM's relay answered {:?}",
                    String::from_utf8_lossy(&reply)
                ),
                Err(error) => return Err(error.context("reach the VM's relay")),
            }
        }
    }

    /// The loopback host port `vm`'s relay is published on: the one known
    /// unless `fresh`, else that of the relay running in the VM, started first
    /// if none answers there, published again.
    #[cfg(unix)]
    async fn relay_port(&self, vm: &VmHandle, fresh: bool) -> Result<u16> {
        let slot = self
            .relays
            .lock()
            .unwrap()
            .entry(vm.id.clone())
            .or_default()
            .clone();
        let mut known = slot.lock().await;
        if let (Some(host), false) = (*known, fresh) {
            return Ok(host);
        }
        let guest = self.start_relay(vm).await?;
        let host = self.publish_port(&vm.id, guest).await?;
        *known = Some(host);
        drop(known);
        Ok(host)
    }

    /// The guest port of the relay running in `vm`, copying it in and starting
    /// it first when it is not there.
    #[cfg(unix)]
    async fn start_relay(&self, vm: &VmHandle) -> Result<u16> {
        let detach = format!("{GUEST_RELAY} --detach {GUEST_RELAY}.port");
        let mut out = self
            .run(vm, Exec::internal(&detach, super::Stdout::Capture))
            .await?;
        if matches!(out.ended, Ended::Exited(126 | 127)) {
            let local = self.smolvm_data_dir.join("blast-relay");
            if !local.is_file() {
                // Its own partial file, as another VM may be writing the
                // relay out at the same time.
                let partial = local.with_extension(format!("partial-{}", ulid::Ulid::new()));
                tokio::fs::write(&partial, RELAY).await?;
                tokio::fs::rename(&partial, &local).await?;
            }
            self.write_file(vm, GUEST_RELAY, &local, 0o755).await?;
            out = self
                .run(vm, Exec::internal(&detach, super::Stdout::Capture))
                .await?;
        }
        if out.ended != Ended::Exited(0) {
            bail!(
                "start the VM's relay: {:?}: {}",
                out.ended,
                String::from_utf8_lossy(&out.stderr.bytes).trim()
            );
        }
        String::from_utf8_lossy(&out.stdout.bytes)
            .trim()
            .parse()
            .context("the VM's relay port")
    }

    /// Publishes guest `port` of `machine` on a free loopback host port, through
    /// the machine's ports socket, and returns the host port.
    #[cfg(unix)]
    async fn publish_port(&self, machine: &str, port: u16) -> Result<u16> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = self.machine_dir(machine).join("ports.sock");
        let mut stream = tokio::net::UnixStream::connect(&socket)
            .await
            .with_context(|| format!("connect {}", socket.display()))?;
        stream
            .write_all(format!("allocate {port}\n").as_bytes())
            .await?;
        stream.shutdown().await?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await?;
        reply
            .trim()
            .strip_prefix("ok ")
            .and_then(|mapping| mapping.split_once(':'))
            .and_then(|(host, _)| host.parse().ok())
            .with_context(|| format!("publish guest port {port}: {}", reply.trim()))
    }

    /// The `SmolVM` binary, pointed at this worker's data directory.
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.binary);
        cmd.env("XDG_DATA_HOME", &self.smolvm_data_dir);
        cmd.env(
            "SMOLVM_PACK_STAGING",
            self.smolvm_data_dir.join("pack-staging"),
        );
        cmd.env("XDG_CACHE_HOME", self.smolvm_data_dir.join("cache"));
        cmd
    }

    fn check(out: std::process::Output, ctx: &str) -> Result<std::process::Output> {
        if out.status.success() {
            Ok(out)
        } else {
            bail!("{ctx}: {}", failure(&String::from_utf8_lossy(&out.stderr)))
        }
    }

    /// Writes registry credentials scoped to one image pull.
    fn write_scoped_registry_config(image: &str, auth: &RegistryAuth) -> Result<PathBuf> {
        let registry = super::extract_registry(image);
        let dir = std::env::temp_dir().join(format!("blast-smolvm-auth-{}", ulid::Ulid::new()));
        crate::durable::create_private_dir_all(&dir)?;
        let config_path = dir.join("config.toml");
        let contents = format!(
            "[images.registries.\"{}\"]\nusername = \"{}\"\npassword = \"{}\"\n",
            toml_escape(registry),
            toml_escape(&auth.username),
            toml_escape(&auth.password),
        );
        crate::durable::write_private_atomic(&config_path, contents.as_bytes())?;
        Ok(config_path)
    }

    /// Reads back a just-created machine's actual cpus/memory from
    /// `machine ls --json` -- the only way to know what a checkpoint
    /// restore actually produced, since `create --from` takes no sizing
    /// flags of its own to echo back.
    async fn machine_info(&self, name: &str) -> Result<MachineInfo> {
        self.listed(name)
            .await?
            .ok_or_else(|| anyhow::anyhow!("smolvm machine ls: {name} not found after create"))
    }

    async fn listed(&self, name: &str) -> Result<Option<MachineInfo>> {
        let out = Self::check(
            self.smolvm(&["machine", "ls", "--json"]).await?,
            "smolvm machine ls",
        )?;
        let list: Vec<MachineInfo> =
            serde_json::from_slice(&out.stdout).context("parse smolvm machine ls --json")?;
        Ok(list.into_iter().find(|m| m.name == name))
    }
}

#[async_trait]
impl VmBackend for SmolvmBackend {
    async fn fork_image(
        &self,
        image: &str,
        resources: &Resources,
        registry_auth: Option<&RegistryAuth>,
        resolvable: Option<&[String]>,
    ) -> Result<VmHandle> {
        let allow_list = allow_list_args(resolvable);
        let id = ulid::Ulid::new().to_string();
        let mem = resources.memory_mib.to_string();
        let storage_gib = resources.disk_mib.div_ceil(1024).max(1).to_string();

        let cred_file = match registry_auth {
            Some(auth) => Some(Self::write_scoped_registry_config(image, auth)?),
            None => None,
        };
        // `machine create` only registers the config; for an `--image`
        // machine the actual registry pull happens lazily on the first
        // `machine start`, so the scoped credential has to be in scope for
        // both calls, not just `create`.
        let (cpus, mut create) = (resources.vcpu.to_string(), Vec::new());
        create.extend([
            "machine",
            "create",
            "--name",
            &id,
            "--image",
            image,
            "--net",
            "--cpus",
            &cpus,
            "--mem",
            &mem,
            "--storage",
            &storage_gib,
        ]);
        if self.egress.is_some() {
            // Named, so the machine's checkpoints carry it: SmolVM records
            // the backend it resolved, and a fork of a checkpoint that names
            // TSI cannot start under mediated egress.
            create.extend(["--net-backend", "virtio-net"]);
            create.extend(allow_list.iter().map(String::as_str));
        }
        let run_result: Result<()> = async {
            Self::check(
                self.smolvm_env(&create, cred_file.as_deref()).await?,
                "smolvm create",
            )?;
            Self::check(self.start(&id, cred_file.as_deref()).await?, "smolvm start")?;
            Ok(())
        }
        .await;

        if let Some(path) = &cred_file {
            if let Some(dir) = path.parent() {
                // Never leave the scoped credential behind longer than the
                // create+start pair that needed it.
                let _ = tokio::fs::remove_dir_all(dir).await;
            }
        }
        if let Err(error) = run_result {
            // `create` registered the machine before `start` failed.
            self.discard(&id).await;
            return Err(error);
        }
        Ok(VmHandle { id })
    }

    async fn fork_snapshot(
        &self,
        snap_dir: &Path,
        resources: &Resources,
        resolvable: Option<&[String]>,
    ) -> Result<VmHandle> {
        let id = ulid::Ulid::new().to_string();
        let checkpoint_path = snap_dir.join("machine.smolcheckpoint");
        // A live checkpoint captures CPU/memory/disk/device topology as one
        // unit. `create --from` refuses ANY of --cpus/--mem/--storage/--net
        // on top of it outright, and `machine update` afterward is a false
        // hope: the CLI accepts the metadata change (exit 0, "cpus: 1 -> 2"),
        // but starting that machine then fails hard --
        // `krun_start_enter returned: -22 (EINVAL)` -- because the
        // checkpoint's own memory-mapped device layout was baked at its
        // original size and libkrun cannot boot a mismatch (confirmed
        // directly: even a cpu-only change with memory/disk untouched still
        // fails to start). A VM-fork on this backend is always exactly the
        // size of its source; there is no path to deliver anything else.
        Self::check(
            self.smolvm(&[
                "machine",
                "create",
                "--name",
                &id,
                "--from",
                &checkpoint_path.to_string_lossy(),
            ])
            .await?,
            "smolvm create --from",
        )?;
        // Before it starts, so its first lookup is judged by them: the
        // checkpoint carries its source's names, or none, and a fork that
        // keeps its source's names needs no change.
        let started = async {
            let restored = self.machine_info(&id).await?;
            if !restored.allows(resolvable) {
                self.set_allow_list(&id, resolvable).await?;
            }
            self.start_restored(&id, &restored, resources).await
        }
        .await;
        if let Err(error) = started {
            self.discard(&id).await;
            return Err(error);
        }
        self.set_clock(&id).await;
        Ok(VmHandle { id })
    }

    /// `--stream` relays output as the command prints it, with no size
    /// limit. Without `--workdir` the command starts in the image's working
    /// directory; the image's environment applies either way.
    async fn run(&self, vm: &VmHandle, exec: Exec<'_>) -> Result<RunOutput> {
        // A command past the machine's slots waits for one, as long as it
        // may run at all.
        let slots = self.exec_slots(&vm.id);
        let waited_out = |ended| RunOutput {
            stdout: Captured::default(),
            stderr: Captured::default(),
            ended,
        };
        let _slot = tokio::select! {
            slot = slots.acquire() => slot.context("exec slots closed")?,
            () = exec.cancel.cancelled() => return Ok(waited_out(Ended::Cancelled)),
            () = async {
                match exec.timeout {
                    Some(limit) => tokio::time::sleep(limit).await,
                    None => std::future::pending().await,
                }
            } => return Ok(waited_out(Ended::TimedOut)),
        };
        let mut command = self.command();
        command.args(["machine", "exec", "--name", &vm.id, "--stream"]);
        if let Some(cwd) = exec.cwd {
            command.args(["--workdir", cwd]);
        }
        for (key, value) in exec.env {
            command.args(["--env", &format!("{key}={value}")]);
        }
        command.args(["--", "sh", "-c", exec.command]);
        super::exec_client(command, &exec).await
    }

    /// `SmolVM`'s client relays its terminal, and the size it is given, to a
    /// terminal of the guest's own. It holds one of the machine's command
    /// slots for as long as it runs.
    fn terminal_command(
        &self,
        vm: &VmHandle,
        spec: &super::TerminalSpec<'_>,
    ) -> Result<Option<super::TerminalCommand>> {
        let held = self
            .exec_slots(&vm.id)
            .try_acquire_owned()
            .context("every command slot of the machine is in use")?;
        let mut command = self.command();
        command.args([
            "machine",
            "exec",
            "--name",
            &vm.id,
            "--interactive",
            "--tty",
        ]);
        if let Some(cwd) = spec.cwd {
            command.args(["--workdir", cwd]);
        }
        for (key, value) in spec.env {
            command.args(["--env", &format!("{key}={value}")]);
        }
        // SmolVM 1.37's exec into a machine restored from a checkpoint (every
        // fork of a VM) gives the command its terminal as stdio but not as
        // its controlling terminal, so the shell has no job control and an
        // interrupt reaches nothing. The image's own `setsid -c`, where it
        // has one, makes it the controlling terminal.
        command.args(["--", "sh", "-c", CONTROLLING_TERMINAL, "sh"]);
        command.args(spec.argv);
        Ok(Some(super::TerminalCommand {
            command,
            held: Some(held),
        }))
    }

    /// `SmolVM` lets each VMM's cgroup grow to this much past guest RAM
    /// (`VMM_MEM_OVERHEAD_MIB` in its src/process.rs).
    fn vm_memory_overhead_mib(&self) -> u64 {
        768
    }

    // smolvm has no distinct pause; lifecycle calls suspend directly.
    async fn pause(&self, _vm: &VmHandle) -> Result<()> {
        Ok(())
    }

    async fn unpause(&self, _vm: &VmHandle) -> Result<()> {
        Ok(())
    }

    async fn snapshot(&self, vm: &VmHandle, snap_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(snap_dir)?;
        // SmolVM refuses to overwrite its output, and a fork may still be
        // reading the previous checkpoint: write aside, then replace it.
        let partial = snap_dir.join("machine.partial.smolcheckpoint");
        match std::fs::remove_file(&partial) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        Self::check(
            self.smolvm(&[
                "machine",
                "checkpoint",
                "--name",
                &vm.id,
                "--output",
                &partial.to_string_lossy(),
            ])
            .await?,
            "smolvm checkpoint",
        )?;
        std::fs::rename(&partial, snap_dir.join("machine.smolcheckpoint"))?;
        Ok(())
    }

    async fn remove_stopped_leftovers(
        &self,
        kept: &std::collections::HashSet<String>,
    ) -> Result<usize> {
        let out = Self::check(
            self.smolvm(&["machine", "ls", "--json"]).await?,
            "smolvm machine ls",
        )?;
        let machines: Vec<MachineInfo> =
            serde_json::from_slice(&out.stdout).context("parse smolvm machine ls --json")?;
        let mut removed = 0;
        for machine in machines {
            if machine.is_running() || kept.contains(&machine.name) {
                continue;
            }
            self.forget_egress(&machine.name);
            Self::check(
                self.smolvm(&["machine", "delete", "--name", &machine.name, "--force"])
                    .await?,
                "smolvm machine delete",
            )?;
            removed += 1;
        }
        self.prune_artifacts();
        Ok(removed)
    }

    /// `SmolVM` saves the machine while it is paused, lets it run again, and
    /// only then packs what it saved into its output, starting with a
    /// temporary file beside it: the first new entry in `snap_dir` says the
    /// machine is running.
    async fn snapshot_while_running(
        &self,
        vm: &VmHandle,
        snap_dir: &Path,
        resumed: tokio::sync::oneshot::Sender<()>,
    ) -> Result<()> {
        std::fs::create_dir_all(snap_dir)?;
        let entries = || -> Result<std::collections::BTreeSet<std::ffi::OsString>> {
            std::fs::read_dir(snap_dir)?
                .map(|entry| Ok(entry?.file_name()))
                .collect()
        };
        match std::fs::remove_file(snap_dir.join("machine.partial.smolcheckpoint")) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        let before = entries()?;
        let written = self.snapshot(vm, snap_dir);
        tokio::pin!(written);
        let mut resumed = Some(resumed);
        let mut look = tokio::time::interval(Duration::from_millis(50));
        loop {
            tokio::select! {
                written = &mut written => {
                    if let Some(resumed) = resumed.take() {
                        let _ = resumed.send(());
                    }
                    return written;
                }
                _ = look.tick(), if resumed.is_some() => {
                    if entries()? != before {
                        let _ = resumed.take().expect("checked").send(());
                    }
                }
            }
        }
    }

    async fn suspend(&self, vm: &VmHandle, snap_dir: &Path) -> Result<()> {
        self.snapshot(vm, snap_dir).await?;
        self.delete(vm).await
    }

    async fn resume(
        &self,
        snap_dir: &Path,
        resources: &Resources,
        resolvable: Option<&[String]>,
    ) -> Result<VmHandle> {
        self.fork_snapshot(snap_dir, resources, resolvable).await
    }

    async fn delete(&self, vm: &VmHandle) -> Result<()> {
        self.exec_slots
            .lock()
            .expect("exec slots lock")
            .remove(&vm.id);
        self.forget_egress(&vm.id);
        if self.listed(&vm.id).await?.is_none() {
            return Ok(());
        }
        Self::check(
            self.smolvm(&["machine", "delete", "--name", &vm.id, "--force"])
                .await?,
            "smolvm machine delete",
        )?;
        self.prune_artifacts();
        Ok(())
    }

    async fn can_recover(&self, vm: &VmHandle) -> Result<bool> {
        Ok(self
            .listed(&vm.id)
            .await?
            .is_some_and(|machine| machine.is_running()))
    }

    async fn is_stopped(&self, vm: &VmHandle) -> Result<bool> {
        Ok(!self.can_recover(vm).await?)
    }

    #[cfg(unix)]
    async fn connect_port(&self, vm: &VmHandle, port: u16) -> Result<super::GuestStream> {
        use tokio::io::AsyncWriteExt;
        if self.egress.is_some() {
            return self.connect_relayed(vm, port).await;
        }
        let socket = self.port_forward_socket(&vm.id);
        let mut stream = tokio::net::UnixStream::connect(&socket)
            .await
            .with_context(|| format!("connect {}", socket.display()))?;
        stream.write_all(format!("{port}\n").as_bytes()).await?;
        Ok(Box::new(stream))
    }

    /// Through the machine's allow list, which its network runtime follows
    /// from its next lookup.
    async fn restrict_dns(&self, vm: &VmHandle, names: Option<&[String]>) -> Result<()> {
        if self.egress.is_none() {
            return match names {
                None => Ok(()),
                Some(_) => bail!("only a machine under mediated egress has its lookups restricted"),
            };
        }
        self.set_allow_list(&vm.id, names).await
    }

    fn kind(&self) -> &'static str {
        "smolvm"
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::backend::{Ended, Stdout};

    #[test]
    fn the_embedded_relay_runs_in_a_linux_guest_of_the_hosts_architecture() {
        assert_eq!(&super::RELAY[..4], b"\x7fELF");
        let machine = u16::from_le_bytes(super::RELAY[18..20].try_into().unwrap());
        let expected = match std::env::consts::ARCH {
            "x86_64" => 62,
            "aarch64" => 183,
            arch => panic!("unsupported guest architecture: {arch}"),
        };
        assert_eq!(machine, expected);
    }

    #[test]
    fn scoped_registry_credentials_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = SmolvmBackend::write_scoped_registry_config(
            "ubuntu:24.04",
            &RegistryAuth {
                username: "test".to_owned(),
                password: "secret".to_owned(),
            },
        )
        .unwrap();
        let directory = path.parent().unwrap();
        assert_eq!(
            std::fs::metadata(directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// The terminal wrapper under `session_leader` or not, with a `setsid`
    /// that says it ran: what the command printed. It runs in a Linux guest,
    /// where `/proc` says who leads a session.
    #[cfg(target_os = "linux")]
    fn wrapped(session_leader: bool) -> String {
        use std::os::unix::{fs::PermissionsExt, process::CommandExt};
        let dir = tempfile::tempdir().unwrap();
        let setsid = dir.path().join("setsid");
        std::fs::write(
            &setsid,
            "#!/bin/sh\nshift\nprintf via-setsid:\nexec \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&setsid, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap()
        );
        let mut command = std::process::Command::new("sh");
        command
            .args(["-c", super::CONTROLLING_TERMINAL, "sh", "echo", "ran"])
            .env("PATH", path)
            .stdin(std::process::Stdio::null());
        if session_leader {
            // SAFETY: setsid is async-signal-safe.
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        String::from_utf8(command.output().unwrap().stdout).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_session_leaders_terminal_command_runs_as_it_is() {
        assert_eq!(wrapped(true), "ran\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_terminal_command_in_no_session_of_its_own_takes_its_terminal_through_setsid() {
        assert_eq!(wrapped(false), "via-setsid:ran\n");
    }

    /// A `SmolVM` that refuses its first three commands with `refusal`.
    fn contended_smolvm(dir: &Path, refusal: &str) -> PathBuf {
        let script = dir.join("smolvm");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 count=$(cat \"$XDG_DATA_HOME/calls\" 2>/dev/null || echo 0)\n\
                 echo $((count + 1)) > \"$XDG_DATA_HOME/calls\"\n\
                 if [ \"$count\" -lt 3 ]; then\n\
                   echo \"Error: {refusal}\" >&2; exit 1\n\
                 fi\n\
                 if [ \"$2\" = exec ]; then exit 1; fi\n\
                 echo '[{{\"name\":\"m\",\"cpus\":1,\"memory_mib\":256,\"state\":\"stopped\"}}]'\n"
            ),
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&script).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        std::fs::set_permissions(&script, permissions).unwrap();
        script
    }

    /// A machine `SmolVM` lists with `hosts` stored, and every reachable
    /// address unless `cidrs` says otherwise.
    fn listed_with(hosts: Option<&[&str]>, cidrs: Option<&[&str]>) -> MachineInfo {
        let cidrs = cidrs.unwrap_or(&REACHABLE_CIDRS[..]);
        serde_json::from_value(serde_json::json!({
            "name": "m", "cpus": 1, "memory_mib": 256,
            "allowed_cidrs": cidrs, "allowed_hosts": hosts,
        }))
        .unwrap()
    }

    /// A fork that keeps its source's names needs its list set only when
    /// `SmolVM` stores another.
    #[test]
    fn a_machine_allows_what_it_stores_as_smolvm_stores_it() {
        let names = ["api.example.com".to_owned(), "*.example.org".to_owned()];
        let stored = listed_with(Some(&["=api.example.com", "*.example.org"]), None);
        assert!(stored.allows(Some(&names)));
        assert!(!stored.allows(Some(&names[..1])));
        assert!(!stored.allows(None));
        assert!(listed_with(None, None).allows(None));
        assert!(listed_with(Some(&["=nothing.invalid"]), None).allows(Some(&[])));
        assert!(!listed_with(None, Some(&["0.0.0.0/0"])).allows(None));
        let unlisted: MachineInfo =
            serde_json::from_value(serde_json::json!({"name": "m", "cpus": 1, "memory_mib": 256}))
                .unwrap();
        assert!(!unlisted.allows(None));
    }

    fn calls(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("calls")).unwrap()
    }

    #[test]
    fn a_failure_is_the_error_and_not_the_progress_before_it() {
        let stderr = "Starting machine '01M7R6ES6R96MBX6EWBYH6T6BV'...\n\
                      Pulling ubuntu:no-such-tag...\n\
                      Error: image operation failed: manifest unknown\n";
        assert_eq!(failure(stderr), "image operation failed: manifest unknown");
        assert_eq!(failure("something else\n\n"), "something else");
        assert_eq!(failure(""), "");
    }

    #[tokio::test]
    async fn commands_wait_out_a_locked_database() {
        commands_wait_out("database operation failed: database is locked").await;
    }

    #[tokio::test]
    async fn commands_wait_out_a_pending_checkpoint_save() {
        commands_wait_out(
            "agent operation failed: checkpoint machine: libkrun save failed: \
             ERR EBUSY another durable save is still pending",
        )
        .await;
    }

    async fn commands_wait_out(refusal: &str) {
        let dir = tempfile::tempdir().unwrap();
        let backend =
            SmolvmBackend::new(contended_smolvm(dir.path(), refusal), dir.path().to_owned());

        assert!(backend
            .is_stopped(&VmHandle { id: "m".into() })
            .await
            .unwrap());
        assert_eq!(calls(dir.path()).trim(), "4");
    }

    /// A `SmolVM` whose every command logs when it starts and ends.
    fn logging_smolvm(dir: &Path) -> PathBuf {
        let script = dir.join("smolvm");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             echo start >> \"$XDG_DATA_HOME/log\"\n\
             sleep 0.2\n\
             echo end >> \"$XDG_DATA_HOME/log\"\n",
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&script).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        std::fs::set_permissions(&script, permissions).unwrap();
        script
    }

    #[tokio::test]
    async fn a_machines_commands_never_outnumber_its_exec_slots() {
        let dir = tempfile::tempdir().unwrap();
        let backend = SmolvmBackend::new(logging_smolvm(dir.path()), dir.path().to_owned());
        let vm = VmHandle { id: "m".into() };

        let runs =
            (0..EXEC_SLOTS * 3).map(|_| backend.run(&vm, Exec::internal("true", Stdout::Capture)));
        for out in futures::future::join_all(runs).await {
            assert_eq!(out.unwrap().ended, Ended::Exited(0));
        }

        let (mut running, mut most) = (0, 0);
        for line in std::fs::read_to_string(dir.path().join("log"))
            .unwrap()
            .lines()
        {
            running = if line == "start" {
                running + 1
            } else {
                running - 1
            };
            most = most.max(running);
        }
        assert_eq!(most, EXEC_SLOTS);
    }

    /// A `SmolVM` whose checkpoint pauses, then packs beside its output as
    /// the real one does: a temporary file first, the output at the end.
    fn packing_smolvm(dir: &Path) -> PathBuf {
        let script = dir.join("smolvm");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             for last; do :; done\n\
             sleep 0.3\n\
             touch \"$(dirname \"$last\")/.tmpPACK\"\n\
             sleep 0.6\n\
             mv \"$(dirname \"$last\")/.tmpPACK\" \"$last\"\n",
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&script).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        std::fs::set_permissions(&script, permissions).unwrap();
        script
    }

    #[tokio::test]
    async fn a_snapshot_says_the_machine_runs_again_before_it_is_written_out() {
        let dir = tempfile::tempdir().unwrap();
        let backend = SmolvmBackend::new(packing_smolvm(dir.path()), dir.path().to_owned());
        let snap_dir = dir.path().join("snap");
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::write(snap_dir.join("manifest.json"), "{}").unwrap();
        let (resumed, machine_resumed) = tokio::sync::oneshot::channel();
        let started = std::time::Instant::now();

        let vm = VmHandle { id: "m".into() };
        let written = backend.snapshot_while_running(&vm, &snap_dir, resumed);
        tokio::pin!(written);
        tokio::select! {
            _ = &mut written => panic!("written out before the machine was said to run"),
            said = machine_resumed => said.unwrap(),
        }
        let resumed_after = started.elapsed();
        written.await.unwrap();

        assert!(
            resumed_after >= Duration::from_millis(300),
            "{resumed_after:?}"
        );
        assert!(started.elapsed() >= resumed_after + Duration::from_millis(400));
        assert!(snap_dir.join("machine.smolcheckpoint").exists());
    }

    #[tokio::test]
    async fn guest_commands_are_never_retried() {
        let dir = tempfile::tempdir().unwrap();
        let backend = SmolvmBackend::new(
            contended_smolvm(dir.path(), "database operation failed: database is locked"),
            dir.path().to_owned(),
        );
        let vm = VmHandle { id: "m".into() };

        let out = backend
            .run(&vm, Exec::internal("true", Stdout::Capture))
            .await
            .unwrap();

        assert_eq!(out.ended, Ended::Exited(1));
        assert_eq!(calls(dir.path()).trim(), "1");
    }

    /// `SmolVM` reads a host pattern as a name exactly or, after `*.`, every
    /// name below it, and encodes each itself (an exact name as `=name`); an
    /// empty list still filters.
    #[test]
    fn resolvable_names_become_the_host_patterns_smolvm_takes() {
        let patterns = |resolvable| {
            let args = allow_list_args(resolvable);
            let at: Vec<String> = args
                .chunks(2)
                .filter(|pair| pair[0] == "--allow-host-pattern")
                .map(|pair| pair[1].clone())
                .collect();
            assert!(args
                .chunks(2)
                .any(|pair| pair == ["--allow-cidr", "192.0.0.0/2"]));
            assert!(!args.iter().any(|arg| arg.starts_with("127.")
                || arg.starts_with("0.")
                || arg.starts_with("169.254.")));
            at
        };
        assert_eq!(patterns(None), Vec::<String>::new());
        assert_eq!(patterns(Some(&[])), vec!["nothing.invalid"]);
        assert_eq!(
            patterns(Some(&["api.example.com".into(), "*.example.net".into()])),
            vec!["api.example.com", "*.example.net"]
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod relay_tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;

    fn answers_ping(port: u16) -> bool {
        let Ok(mut stream) = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        else {
            return false;
        };
        let mut reply = [0; 5];
        stream.write_all(b"ping\n").is_ok()
            && stream.read_exact(&mut reply).is_ok()
            && &reply == b"pong\n"
    }

    /// Several first requests to a fresh VM each start the relay at once.
    #[test]
    fn relays_started_at_once_leave_a_port_file_naming_a_live_relay() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("blast-relay");
        std::fs::write(&exe, super::RELAY).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut failures = Vec::new();
        for round in 0..20 {
            let port_file = dir.path().join(format!("port-{round}"));
            let detaches: Vec<_> = (0..4)
                .map(|_| {
                    let (exe, port_file) = (exe.clone(), port_file.clone());
                    std::thread::spawn(move || {
                        std::process::Command::new(exe)
                            .arg("--detach")
                            .arg(port_file)
                            .output()
                    })
                })
                .collect();
            for detach in detaches {
                let output = detach.join().unwrap().unwrap();
                let printed = String::from_utf8_lossy(&output.stdout)
                    .trim()
                    .parse::<u16>();
                if !output.status.success() || !printed.is_ok_and(answers_ping) {
                    failures.push(format!("round {round}: {output:?}"));
                }
            }
            let named = std::fs::read_to_string(&port_file).unwrap_or_default();
            if !named.trim().parse::<u16>().is_ok_and(answers_ping) {
                failures.push(format!(
                    "round {round}: the port file names no live relay: {named:?}"
                ));
            }
        }
        let _ = std::process::Command::new("pkill")
            .arg("-f")
            .arg(&exe)
            .status();
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
