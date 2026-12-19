pub mod bootstrap;
pub mod docker;
pub mod hypeman;
mod platform;
pub mod smolvm;

pub use platform::worker_platform;

use std::{collections::HashMap, path::Path, process::Stdio, time::Duration};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncReadExt, process::Command};
use tokio_util::sync::CancellationToken;

pub use crate::api::types::RegistryAuth;

#[derive(Debug, Clone)]
pub struct VmHandle {
    pub id: String,
}

/// Extract the registry host from an OCI image reference, following the same
/// convention Docker and other OCI tooling use: the first path segment before
/// a `/` is a registry host only when it looks like one (contains `.` or `:`,
/// or is exactly `localhost`); otherwise the reference is an (optionally
/// namespaced) Docker Hub image, and `"docker.io"` is returned.
///
/// Examples: `"ghcr.io/org/image"` -> `"ghcr.io"`; `"ubuntu:24.04"` ->
/// `"docker.io"`; `"myuser/private-repo"` -> `"docker.io"`;
/// `"registry.example.com:5000/image"` -> `"registry.example.com:5000"`.
pub fn extract_registry(image: &str) -> &str {
    if let Some(slash) = image.find('/') {
        let candidate = &image[..slash];
        if candidate.contains('.') || candidate.contains(':') || candidate == "localhost" {
            return candidate;
        }
    }
    "docker.io"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resources {
    pub vcpu: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
}

impl Resources {
    /// Whether this much fits in `pool`; a dimension the pool sets to 0 is
    /// not limited.
    pub const fn fits_in(&self, pool: &Self) -> bool {
        (pool.vcpu == 0 || self.vcpu <= pool.vcpu)
            && (pool.memory_mib == 0 || self.memory_mib <= pool.memory_mib)
            && (pool.disk_mib == 0 || self.disk_mib <= pool.disk_mib)
    }
}

/// One command to run in a VM.
pub struct Exec<'a> {
    pub command: &'a str,
    /// Added to the image's environment.
    pub env: &'a HashMap<String, String>,
    /// `None` starts the command in the image's working directory.
    pub cwd: Option<&'a str>,
    /// `None` lets the command run without a limit.
    pub timeout: Option<Duration>,
    pub stdout: Stdout<'a>,
    /// Ends the command early; it then counts as cancelled.
    pub cancel: &'a CancellationToken,
}

/// Where a command's standard output goes.
pub enum Stdout<'a> {
    /// Kept in memory up to [`OUTPUT_LIMIT`], like standard error.
    Capture,
    /// Written whole to this host file.
    File(&'a Path),
}

/// How long one of BLAST's own guest commands (a file read or write) may take.
const INTERNAL_EXEC_TIMEOUT: Duration = Duration::from_secs(60);

static NO_ENV: std::sync::LazyLock<HashMap<String, String>> =
    std::sync::LazyLock::new(HashMap::new);
static NEVER_CANCELLED: std::sync::LazyLock<CancellationToken> =
    std::sync::LazyLock::new(CancellationToken::new);

impl<'a> Exec<'a> {
    /// One of BLAST's own guest commands, run from `/`.
    pub fn internal(command: &'a str, stdout: Stdout<'a>) -> Self {
        Self {
            command,
            env: &NO_ENV,
            cwd: Some("/"),
            timeout: Some(INTERNAL_EXEC_TIMEOUT),
            stdout,
            cancel: &NEVER_CANCELLED,
        }
    }
}

/// A command for a terminal: `argv` runs in the VM on the pseudo-terminal
/// the host command is started on. Only Unix hosts start one.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct TerminalSpec<'a> {
    pub argv: &'a [String],
    /// Added to the image's environment.
    pub env: &'a HashMap<String, String>,
    /// `None` starts it in the image's working directory.
    pub cwd: Option<&'a str>,
}

/// The host command that runs a terminal's command in a VM, and what it holds
/// of the VM's guest connections for as long as it runs.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct TerminalCommand {
    pub command: Command,
    pub held: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// Bytes of each output stream a run keeps: what one run record carries.
pub const OUTPUT_LIMIT: usize = 64 * 1024;

/// The start of an output stream, and whether there was more.
#[derive(Debug, Default)]
pub struct Captured {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Exited(i32),
    /// Killed at its timeout.
    TimedOut,
    Cancelled,
}

impl Ended {
    /// A command killed at its timeout reports `timeout(1)`'s exit code; a
    /// cancelled one has none.
    pub const fn exit_code(self) -> Option<i32> {
        match self {
            Self::Exited(code) => Some(code),
            Self::TimedOut => Some(124),
            Self::Cancelled => None,
        }
    }
}

/// What a command printed before it ended, however it ended.
#[derive(Debug)]
pub struct RunOutput {
    pub stdout: Captured,
    pub stderr: Captured,
    pub ended: Ended,
}

#[cfg(test)]
impl RunOutput {
    /// A command cancelled before it printed anything.
    pub fn cancelled() -> Self {
        Self {
            stdout: Captured::default(),
            stderr: Captured::default(),
            ended: Ended::Cancelled,
        }
    }
}

/// Runs `command` (a backend's exec client) for `exec`, collecting what it
/// prints as it prints it, so a command stopped at its timeout or cancelled
/// keeps its output so far. Stopping kills the client, which need not end
/// the guest command: [`run_supervised`] does.
pub async fn exec_client(mut command: Command, exec: &Exec<'_>) -> Result<RunOutput> {
    let stdout = match exec.stdout {
        Stdout::Capture => Stdio::piped(),
        Stdout::File(path) => std::fs::File::create(path)
            .with_context(|| format!("create {}", path.display()))?
            .into(),
    };
    // Its own process group, so stopping it stops whatever it started too
    // and the output pipes close.
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("start exec client")?;
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let output = async { tokio::join!(capture(stdout), capture(stderr)) };
    tokio::pin!(output);
    let deadline = async {
        match exec.timeout {
            Some(limit) => tokio::time::sleep(limit).await,
            None => std::future::pending().await,
        }
    };
    let finished = tokio::select! {
        // Both pipes close when the client exits.
        captured = &mut output => Ok(captured),
        () = deadline => Err(Ended::TimedOut),
        () = exec.cancel.cancelled() => Err(Ended::Cancelled),
    };
    let (stopped, (stdout, stderr)) = match finished {
        Ok(captured) => (None, captured),
        Err(stopped) => {
            kill_group(&mut child).context("stop exec client")?;
            (Some(stopped), output.await)
        }
    };
    let status = child.wait().await.context("wait for exec client")?;
    Ok(RunOutput {
        stdout: stdout?,
        stderr: stderr?,
        ended: stopped.unwrap_or_else(|| Ended::Exited(status.code().unwrap_or(-1))),
    })
}

fn kill_group(child: &mut tokio::process::Child) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(group) = child.id().and_then(|pid| libc::pid_t::try_from(pid).ok()) {
        // SAFETY: `killpg` only sends a signal; the group is the child's own.
        if unsafe { libc::killpg(group, libc::SIGKILL) } == 0 {
            return Ok(());
        }
    }
    child.start_kill()
}

/// Reads a stream to its end, keeping its first [`OUTPUT_LIMIT`] bytes.
async fn capture(stream: Option<impl tokio::io::AsyncRead + Unpin>) -> Result<Captured> {
    let mut captured = Captured::default();
    let Some(mut stream) = stream else {
        return Ok(captured);
    };
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut buf).await.context("read exec output")?;
        if n == 0 {
            return Ok(captured);
        }
        let kept = n.min(OUTPUT_LIMIT - captured.bytes.len());
        captured.bytes.extend_from_slice(&buf[..kept]);
        captured.truncated |= kept < n;
    }
}

/// A byte stream to one of a VM's ports.
pub trait GuestIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> GuestIo for T {}
pub type GuestStream = Box<dyn GuestIo>;

#[async_trait]
pub trait VmBackend: Send + Sync + 'static {
    /// Boot a fresh VM from an OCI image reference. `registry_auth`, when
    /// present, authenticates the pull against a private registry.
    /// `resolvable` is what its guest may look up from its first lookup on,
    /// as [`VmBackend::restrict_dns`] sets it.
    async fn fork_image(
        &self,
        image: &str,
        resources: &Resources,
        registry_auth: Option<&RegistryAuth>,
        resolvable: Option<&[String]>,
    ) -> Result<VmHandle>;

    /// Restore a VM from a snapshot directory, its guest resolving
    /// `resolvable` from its first lookup on.
    async fn fork_snapshot(
        &self,
        snap_dir: &Path,
        resources: &Resources,
        resolvable: Option<&[String]>,
    ) -> Result<VmHandle>;

    /// Run a command inside a running VM, in the image's environment.
    async fn run(&self, vm: &VmHandle, exec: Exec<'_>) -> Result<RunOutput>;

    /// Freeze the VM: stop CPU execution while keeping memory resident.
    /// Called only when [`VmBackend::supports_pause`] is true.
    async fn pause(&self, vm: &VmHandle) -> Result<()>;

    /// Resume a paused VM (CPU unfrozen; memory already resident).
    async fn unpause(&self, vm: &VmHandle) -> Result<()>;

    /// Whether `pause` really freezes CPU while retaining a live VM. A
    /// backend without that primitive is suspended directly; it must never
    /// be accounted as Paused while its CPU is still running.
    fn supports_pause(&self) -> bool {
        false
    }

    /// Host memory each live VM holds beyond its guest RAM, which pool
    /// admission must charge or the host runs out before the pool does.
    fn vm_memory_overhead_mib(&self) -> u64 {
        0
    }

    /// Write VM state to `snap_dir`, leaving the VM running (dirty-sync snapshot).
    /// Files already in `snap_dir` are replaced, never rewritten in place: a
    /// fork may still be reading them through hard links.
    async fn snapshot(&self, vm: &VmHandle, snap_dir: &Path) -> Result<()>;

    /// Removes what the backend still holds of machines that are stopped and
    /// that no VM in `kept` runs on, such as a fork that failed halfway.
    /// Returns how many it removed.
    async fn remove_stopped_leftovers(
        &self,
        _kept: &std::collections::HashSet<String>,
    ) -> Result<usize> {
        Ok(0)
    }

    /// [`Self::snapshot`], sending on `resumed` as soon as the VM runs again:
    /// a backend may pause it for a moment and go on writing the snapshot for
    /// much longer. One that cannot tell the two apart sends when it is done.
    async fn snapshot_while_running(
        &self,
        vm: &VmHandle,
        snap_dir: &Path,
        resumed: tokio::sync::oneshot::Sender<()>,
    ) -> Result<()> {
        let written = self.snapshot(vm, snap_dir).await;
        let _ = resumed.send(());
        written
    }

    /// Suspend: write state to `snap_dir` as `snapshot` does, and destroy the
    /// VM process.
    async fn suspend(&self, vm: &VmHandle, snap_dir: &Path) -> Result<()>;

    /// Restore a suspended VM from `snap_dir`.
    async fn resume(
        &self,
        snap_dir: &Path,
        resources: &Resources,
        resolvable: Option<&[String]>,
    ) -> Result<VmHandle>;

    /// Destroy the VM and release all resources.
    async fn delete(&self, vm: &VmHandle) -> Result<()>;

    /// Whether a backend handle recorded before a worker restart still names
    /// a running VM on this machine. Backends whose handles are process-local
    /// keep the conservative default; daemon-backed hypervisors can reattach.
    async fn can_recover(&self, _vm: &VmHandle) -> Result<bool> {
        Ok(false)
    }

    /// Whether a VM's machine is known to have stopped, so it cannot be
    /// checkpointed and only its last snapshot can bring it back. Backends
    /// that cannot tell say no.
    async fn is_stopped(&self, _vm: &VmHandle) -> Result<bool> {
        Ok(false)
    }

    /// Write the host file `src` to `guest_path` inside a running VM,
    /// creating parent directories and replacing the destination only once
    /// every byte has landed. The default goes through `run` in bounded
    /// chunks, so it works on any backend whatever the file size; backends
    /// that can stream stdin into an exec override it. A destination that
    /// is a directory fails with [`IS_A_DIRECTORY`] in the error.
    async fn write_file(
        &self,
        vm: &VmHandle,
        guest_path: &str,
        src: &Path,
        mode: u32,
    ) -> Result<()> {
        let mut file = tokio::fs::File::open(src).await?;
        write_in_chunks(self, vm, guest_path, &mut file, mode).await
    }

    /// A stream to `port` on the guest's own loopback, where its servers
    /// listen, for a request to that port. The guest drops a stream nothing
    /// in it accepted, which its reader sees as an end of stream before any
    /// reply.
    async fn connect_port(&self, _vm: &VmHandle, _port: u16) -> Result<GuestStream> {
        bail!("this backend does not reach a VM's ports")
    }

    /// The host command that runs `spec` in the VM attached to the terminal
    /// it is started on, resizing with it; `None` when this backend has none.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn terminal_command(
        &self,
        _vm: &VmHandle,
        _spec: &TerminalSpec<'_>,
    ) -> Result<Option<TerminalCommand>> {
        Ok(None)
    }

    /// Lets the running guest resolve `names` alone, or every name with
    /// `None`, whichever resolver it asks. A backend that cannot says so.
    async fn restrict_dns(&self, _vm: &VmHandle, names: Option<&[String]>) -> Result<()> {
        match names {
            None => Ok(()),
            Some(_) => bail!("this backend does not restrict the names a VM resolves"),
        }
    }

    /// e.g. "docker", "smolvm", "hypeman". This
    /// identifies the snapshot FORMAT: a Docker commit-based image, a
    /// `SmolVM` memory snapshot, and a Hypeman snapshot are mutually
    /// unreadable, so a snapshot written by one backend can never be
    /// resumed by another. See `SnapshotStore::{write,check}_backend_tag`.
    fn kind(&self) -> &'static str;

    /// Whether a snapshot directory holds the whole VM, so it can be stored
    /// and resumed by another worker. A backend whose snapshots point at
    /// state kept elsewhere says no, and its snapshots stay local.
    fn snapshots_are_portable(&self) -> bool {
        true
    }
}

/// Runs a caller's command under a supervisor in the guest, so that it runs
/// as the API's commands do whatever the backend's exec does:
///
/// - in bash where the image has it, and in `sh` where it does not;
/// - with no input to read;
/// - as the leader of its own process group, which a timeout or a cancel
///   kills whole, where the backend alone would leave it running;
/// - printing to the guest's memory, which keeps the start of each stream,
///   so a command may print more than the backend's exec can carry and
///   still be heard on a guest whose disk is full.
///
/// `id` names the run among those of its VM.
pub async fn run_supervised<B: VmBackend + ?Sized>(
    backend: &B,
    vm: &VmHandle,
    exec: Exec<'_>,
    id: &str,
) -> Result<RunOutput> {
    prepare_capture(backend, vm).await?;
    // One argument of an exec is bounded by the kernel, so a long command
    // goes into the guest as a file its shell reads.
    let staged;
    let command = if exec.command.len() > MAX_ARGUMENT_COMMAND {
        let script = format!("/tmp/.blast-run-{id}.cmd");
        write_in_chunks(backend, vm, &script, &mut exec.command.as_bytes(), 0o600).await?;
        staged = format!(". {}", shell_quote(&script));
        staged.as_str()
    } else {
        exec.command
    };
    let supervised = supervise_command(command, id);
    let out = backend
        .run(
            vm,
            Exec {
                command: &supervised,
                ..exec
            },
        )
        .await?;
    if matches!(out.ended, Ended::Exited(_)) {
        return Ok(out);
    }
    // The backend stopped waiting; the command is still running in the guest.
    let stopped = backend
        .run(vm, Exec::internal(&stop_command(id), Stdout::Capture))
        .await?;
    Ok(RunOutput {
        ended: out.ended,
        ..stopped
    })
}

/// The longest command passed as an exec argument: under the kernel's 128 KiB
/// for one argument, with room for its quoting.
const MAX_ARGUMENT_COMMAND: usize = 64 * 1024;

/// The name of the directory where run `id` keeps its process id and what it
/// printed, under the first of [`RUN_DIRS`] the guest can write.
fn run_dir(id: &str) -> String {
    shell_quote(&format!(".blast-run-{id}"))
}

/// Sets `$d` to the run directory named `$1`: on a memory-backed filesystem
/// where the guest has one, so that a full disk cannot silence a run.
const RUN_DIRS: &str = r#"for base in /dev/shm /run /tmp; do [ -d "$base" ] && [ -w "$base" ] && break; done
d="$base/$1""#;

/// One more byte than a run keeps tells a stream at the limit from a longer one.
const KEPT: usize = OUTPUT_LIMIT + 1;

fn supervise_command(command: &str, id: &str) -> String {
    supervise_with_reader(command, id, None)
}

fn supervise_with_reader(command: &str, id: &str, reader: Option<&str>) -> String {
    format!(
        "sh -c {} sh {} {} {KEPT}",
        shell_quote(&scripted(SUPERVISE, reader)),
        run_dir(id),
        shell_quote(command),
    )
}

fn stop_command(id: &str) -> String {
    format!(
        "sh -c {} sh {} {KEPT}",
        shell_quote(&scripted(STOP, None)),
        run_dir(id)
    )
}

/// `script` with the run directory in `$d`, the stream reader in `$keep`
/// and [`DRAIN`] defined.
fn scripted(script: &str, reader: Option<&str>) -> String {
    #[cfg(test)]
    let keep = concat!(env!("OUT_DIR"), "/host-capture");
    #[cfg(not(test))]
    let keep = GUEST_CAPTURE;
    format!(
        "helper={}\nkeep={}\n{RUN_DIRS}\n{DRAIN}\n{script}",
        shell_quote(keep),
        shell_quote(reader.unwrap_or(keep))
    )
}

const GUEST_CAPTURE: &str = "/tmp/.blast-capture-v1";
const CAPTURE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/blast-capture"));

async fn prepare_capture<B: VmBackend + ?Sized>(backend: &B, vm: &VmHandle) -> Result<()> {
    if CAPTURE.is_empty() {
        bail!("this build has no Linux guest output reader");
    }
    let check = format!("test -x {}", shell_quote(GUEST_CAPTURE));
    if backend
        .run(vm, Exec::internal(&check, Stdout::Capture))
        .await?
        .ended
        == Ended::Exited(0)
    {
        return Ok(());
    }
    // Concurrent first runs publish identical helpers from distinct temporary
    // files. Readers never execute a partially uploaded binary.
    let temporary = format!("{GUEST_CAPTURE}.{}", ulid::Ulid::new());
    let mut bytes = CAPTURE;
    write_in_chunks(backend, vm, &temporary, &mut bytes, 0o755).await?;
    let publish = format!(
        "mv -f {} {}",
        shell_quote(&temporary),
        shell_quote(GUEST_CAPTURE)
    );
    let out = backend
        .run(vm, Exec::internal(&publish, Stdout::Capture))
        .await?;
    if out.ended != Ended::Exited(0) {
        bail!("publish the guest output reader: {:?}", out.ended);
    }
    Ok(())
}

/// Signal command completion and wait for each reader to acknowledge an empty
/// FIFO or a full capture, or to exit at EOF. No scheduling deadline is assumed.
const DRAIN: &str = r#"drain() {
    directory=${1%/*}
    : > "$directory/drain" 2>/dev/null || return 0
    stream=out
    for reader in $(cat "$1" 2>/dev/null); do
        # STOP owns a directory it has moved. The original supervisor exits.
        while [ -d "$directory" ] && [ ! -f "$directory/$stream.drained" ] && kill -0 "$reader" 2>/dev/null; do
            sleep 0.01 2>/dev/null || return 0
        done
        stream=err
    done
}"#;

/// `$d` the run's directory, `$2` the command, `$3` the bytes of each stream
/// to keep and print. The run ends when the command does. Each stream reaches
/// a reader in a session of its own, holding none of the run's own output,
/// which keeps the stream's first `$3` bytes in memory and drains the rest
/// for as long as anything writes to it, so a write never fails and a
/// process the command left running may print on. Without the directory the
/// command runs unsupervised.
const SUPERVISE: &str = r#"shell=sh; command -v bash >/dev/null 2>&1 && shell=bash
mkdir -p "$d" 2>/dev/null && mkfifo "$d/o" "$d/e" 2>/dev/null || exec "$shell" -c "$2"
( cd "$d" && exec "$helper" --setsid --stdin o "$keep" "$3" out ) >/dev/null 2>&1 &
readers=$!
( cd "$d" && exec "$helper" --setsid --stdin e "$keep" "$3" err ) >/dev/null 2>&1 &
echo "$readers $!" >"$d/readers"
( exec "$helper" --setsid "$shell" -c "$2" ) </dev/null >"$d/o" 2>"$d/e" &
echo $! >"$d/pid"
wait $!
status=$?
drain "$d/readers"
head -c "$3" "$d/out" 2>/dev/null
head -c "$3" "$d/err" >&2 2>/dev/null
rm -rf "$d" "/tmp/$1.cmd"
exit "$status""#;

/// `$d` the run's directory, `$2` the bytes of each stream to print. Takes the
/// directory from the supervisor first, so what the command printed is still
/// there to read once it is killed.
const STOP: &str = r#"mv "$d" "$d.stopped" 2>/dev/null || exit 0
pid=$(cat "$d.stopped/pid" 2>/dev/null)
if [ -n "$pid" ]; then
    kill -KILL "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null
fi
drain "$d.stopped/readers"
head -c "$2" "$d.stopped/out" 2>/dev/null
head -c "$2" "$d.stopped/err" >&2 2>/dev/null
rm -rf "$d.stopped" "/tmp/$1.cmd""#;

/// Quotes `s` as one POSIX shell word.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Raw bytes per `run` call: base64 inflates this to 64 KiB, well under the
/// kernel's 128 KiB limit on a single exec argument.
const WRITE_CHUNK_BYTES: usize = 48 * 1024;

/// What a file write reports when its destination is a directory.
pub const IS_A_DIRECTORY: &str = "destination is a directory";

async fn write_in_chunks<B: VmBackend + ?Sized>(
    backend: &B,
    vm: &VmHandle,
    guest_path: &str,
    file: &mut (impl tokio::io::AsyncRead + Unpin + Send),
    mode: u32,
) -> Result<()> {
    let partial = shell_quote(&format!("{guest_path}.blast-partial"));
    let dest = shell_quote(guest_path);
    let sh = |command: String| async move {
        let out = backend
            .run(vm, Exec::internal(&command, Stdout::Capture))
            .await?;
        if out.ended != Ended::Exited(0) {
            bail!(
                "write {guest_path}: {:?}: {}",
                out.ended,
                String::from_utf8_lossy(&out.stderr.bytes).trim()
            );
        }
        Ok(())
    };
    let written = async {
        sh(format!(
            "if [ -d {dest} ]; then echo {} >&2; exit 21; fi; \
             mkdir -p \"$(dirname {dest})\" && : > {partial}",
            shell_quote(IS_A_DIRECTORY)
        ))
        .await?;
        let mut buf = vec![0u8; WRITE_CHUNK_BYTES];
        loop {
            let mut filled = 0;
            while filled < buf.len() {
                let n = file.read(&mut buf[filled..]).await?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let b64 = B64.encode(&buf[..filled]);
            sh(format!("printf %s {b64} | base64 -d >> {partial}")).await?;
            if filled < buf.len() {
                break;
            }
        }
        sh(format!(
            "chmod {mode:o} {partial} && mv -f {partial} {dest}"
        ))
        .await
    }
    .await;
    if written.is_err() {
        // A file that did not land leaves nothing beside its destination.
        let _ = sh(format!("rm -f {partial}")).await;
    }
    written
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    fn exec<'a>(
        timeout: Option<Duration>,
        stdout: Stdout<'a>,
        cancel: &'a CancellationToken,
    ) -> Exec<'a> {
        Exec {
            command: "",
            env: &NO_ENV,
            cwd: None,
            timeout,
            stdout,
            cancel,
        }
    }

    #[tokio::test]
    async fn a_command_killed_at_its_timeout_keeps_what_it_printed() {
        let cancel = CancellationToken::new();
        let out = exec_client(
            sh("echo STARTED; echo WARNED >&2; sleep 30"),
            &exec(Some(Duration::from_millis(500)), Stdout::Capture, &cancel),
        )
        .await
        .unwrap();

        assert_eq!(out.ended, Ended::TimedOut);
        assert_eq!(out.ended.exit_code(), Some(124));
        assert_eq!(out.stdout.bytes, b"STARTED\n");
        assert_eq!(out.stderr.bytes, b"WARNED\n");
    }

    #[tokio::test]
    async fn a_cancelled_command_keeps_what_it_printed_and_has_no_exit_code() {
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            stop.cancel();
        });
        let out = exec_client(
            sh("echo STARTED; sleep 30"),
            &exec(None, Stdout::Capture, &cancel),
        )
        .await
        .unwrap();

        assert_eq!(out.ended, Ended::Cancelled);
        assert_eq!(out.ended.exit_code(), None);
        assert_eq!(out.stdout.bytes, b"STARTED\n");
    }

    #[tokio::test]
    async fn output_past_the_limit_is_dropped_and_marked() {
        let cancel = CancellationToken::new();
        let out = exec_client(
            sh("head -c 200000 /dev/zero; echo short >&2; exit 3"),
            &exec(None, Stdout::Capture, &cancel),
        )
        .await
        .unwrap();

        assert_eq!(out.ended, Ended::Exited(3));
        assert_eq!(out.stdout.bytes.len(), OUTPUT_LIMIT);
        assert!(out.stdout.truncated);
        assert_eq!(out.stderr.bytes, b"short\n");
        assert!(!out.stderr.truncated);
    }

    #[tokio::test]
    async fn output_sent_to_a_file_is_whole() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("out");
        let cancel = CancellationToken::new();
        let out = exec_client(
            sh("head -c 200000 /dev/zero"),
            &exec(None, Stdout::File(&file), &cancel),
        )
        .await
        .unwrap();

        assert_eq!(out.ended, Ended::Exited(0));
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 200_000);
    }
    #[tokio::test]
    async fn a_supervised_command_stopped_at_its_timeout_is_killed_whole_and_keeps_what_it_printed()
    {
        let id = ulid::Ulid::new().to_string();
        let tag = format!("7{}", std::process::id());
        let cancel = CancellationToken::new();
        let command = format!("echo STARTED; sleep {tag}1 & sleep {tag}2");

        let out = exec_client(
            sh(&supervise_command(&command, &id)),
            &exec(Some(Duration::from_secs(1)), Stdout::Capture, &cancel),
        )
        .await
        .unwrap();
        assert_eq!(out.ended, Ended::TimedOut);
        let stopped = exec_client(
            sh(&stop_command(&id)),
            &exec(None, Stdout::Capture, &cancel),
        )
        .await
        .unwrap();

        assert_eq!(stopped.stdout.bytes, b"STARTED\n");
        let left = exec_client(
            sh(&format!("pgrep -f 'sleep {tag}[12]' | wc -l")),
            &exec(None, Stdout::Capture, &cancel),
        )
        .await
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&left.stdout.bytes).trim(), "0");
    }

    #[tokio::test]
    async fn a_command_that_leaves_a_process_on_its_output_ends_when_it_exits() {
        let id = ulid::Ulid::new().to_string();
        let tag = format!("9{}", std::process::id());
        let cancel = CancellationToken::new();
        let command = format!("sleep {tag} & echo STARTED");

        let started = std::time::Instant::now();
        let out = exec_client(
            sh(&supervise_command(&command, &id)),
            &exec(Some(Duration::from_secs(30)), Stdout::Capture, &cancel),
        )
        .await
        .unwrap();

        assert_eq!(out.ended, Ended::Exited(0));
        assert_eq!(out.stdout.bytes, b"STARTED\n");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        let left = exec_client(
            sh(&format!(
                "pgrep -f '[s]leep {tag}' | wc -l; pkill -f '[s]leep {tag}'"
            )),
            &exec(None, Stdout::Capture, &cancel),
        )
        .await
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&left.stdout.bytes).trim(), "1");
    }

    #[tokio::test]
    async fn a_delayed_reader_keeps_binary_output_before_returning() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let reader = dir.path().join("reader");
        let capture = concat!(env!("OUT_DIR"), "/host-capture");
        std::fs::write(
            &reader,
            format!(
                "#!/bin/sh\nsleep 0.25\nexec {} \"$@\"\n",
                shell_quote(capture)
            ),
        )
        .unwrap();
        std::fs::set_permissions(&reader, std::fs::Permissions::from_mode(0o755)).unwrap();
        let id = ulid::Ulid::new().to_string();
        let tag = format!("6{}", std::process::id());
        let cancel = CancellationToken::new();
        let supervised = supervise_with_reader(
            &format!("sleep {tag} & printf 'A\\000B'; printf 'C\\000D' >&2"),
            &id,
            Some(&reader.to_string_lossy()),
        );
        let out = exec_client(
            sh(&supervised),
            &exec(Some(Duration::from_secs(5)), Stdout::Capture, &cancel),
        )
        .await
        .unwrap();
        let _ = exec_client(
            sh(&format!("pkill -f '[s]leep {tag}'")),
            &exec(None, Stdout::Capture, &cancel),
        )
        .await;
        assert_eq!(out.ended, Ended::Exited(0));
        assert_eq!(out.stdout.bytes, b"A\0B");
        assert_eq!(out.stderr.bytes, b"C\0D");
    }

    #[tokio::test]
    async fn cancellation_keeps_output_when_a_reader_starts_after_the_directory_moves() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let reader = dir.path().join("reader");
        let ready = dir.path().join("ready");
        let gate = dir.path().join("gate");
        let capture = concat!(env!("OUT_DIR"), "/host-capture");
        std::fs::write(
            &reader,
            format!(
                "#!/bin/sh\nwhile [ ! -f {} ]; do sleep 0.01; done\nexec {} \"$@\"\n",
                shell_quote(&gate.to_string_lossy()),
                shell_quote(capture)
            ),
        )
        .unwrap();
        std::fs::set_permissions(&reader, std::fs::Permissions::from_mode(0o755)).unwrap();
        let id = ulid::Ulid::new().to_string();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let waiting = ready.clone();
        let controller = tokio::spawn(async move {
            while !waiting.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            stop.cancel();
        });
        let supervised = supervise_with_reader(
            &format!(
                "printf 'A\\000B'; printf 'C\\000D' >&2; touch {}; sleep 30",
                shell_quote(&ready.to_string_lossy())
            ),
            &id,
            Some(&reader.to_string_lossy()),
        );
        let out = exec_client(
            sh(&supervised),
            &exec(Some(Duration::from_secs(5)), Stdout::Capture, &cancel),
        )
        .await
        .unwrap();
        controller.abort();
        assert_eq!(out.ended, Ended::Cancelled);
        let stopped_dir = ["/dev/shm", "/run", "/tmp"]
            .into_iter()
            .map(|base| std::path::Path::new(base).join(format!(".blast-run-{id}.stopped")))
            .find(|path| path.with_file_name(format!(".blast-run-{id}")).exists())
            .unwrap();
        let stopping = tokio::spawn(async move {
            exec_client(sh(&stop_command(&id)), &Exec::internal("", Stdout::Capture))
                .await
                .unwrap()
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !stopped_dir.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        std::fs::write(gate, []).unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(5), stopping)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.stdout.bytes, b"A\0B");
        assert_eq!(stopped.stderr.bytes, b"C\0D");
    }

    #[tokio::test]
    async fn a_supervisor_relinquishes_readers_when_stop_takes_its_directory() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("run");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("readers"), std::process::id().to_string()).unwrap();
        let script = format!(
            "{DRAIN}\ndrain {}",
            shell_quote(&directory.join("readers").to_string_lossy())
        );
        let draining = tokio::spawn(async move {
            exec_client(sh(&script), &Exec::internal("", Stdout::Capture))
                .await
                .unwrap()
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !directory.join("drain").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        std::fs::rename(&directory, temp.path().join("stopped")).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), draining)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out.ended, Ended::Exited(0));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_supervised_command_keeps_its_output_in_memory() {
        let id = ulid::Ulid::new().to_string();
        let cancel = CancellationToken::new();
        let command = format!("test -p /dev/shm/.blast-run-{id}/o && echo IN_MEMORY");

        let out = exec_client(
            sh(&supervise_command(&command, &id)),
            &exec(None, Stdout::Capture, &cancel),
        )
        .await
        .unwrap();

        assert_eq!(out.ended, Ended::Exited(0));
        assert_eq!(out.stdout.bytes, b"IN_MEMORY\n");
    }

    #[tokio::test]
    async fn a_supervised_command_prints_past_the_limit_and_still_ends_as_it_exits() {
        let id = ulid::Ulid::new().to_string();
        let cancel = CancellationToken::new();
        let command = format!(
            "head -c {} /dev/zero; echo late >&2; exit 3",
            4 * OUTPUT_LIMIT
        );

        let out = exec_client(
            sh(&supervise_command(&command, &id)),
            &exec(None, Stdout::Capture, &cancel),
        )
        .await
        .unwrap();

        assert_eq!(out.ended, Ended::Exited(3));
        assert_eq!(
            (out.stdout.bytes.len(), out.stdout.truncated),
            (OUTPUT_LIMIT, true)
        );
        assert_eq!(
            (out.stderr.bytes.as_slice(), out.stderr.truncated),
            (&b"late\n"[..], false)
        );
    }
}
