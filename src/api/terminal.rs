//! Terminals: a session's interactive shell, attached over a WebSocket.
//!
//! The shell runs on a pseudo-terminal of this host through the backend's own
//! interactive client, which relays it, its size included, to a terminal in
//! the guest, so nothing is installed in the guest. Server frames are the
//! terminal's output; a client's binary frames are its input, control bytes
//! included (`0x03` interrupts, as typed); its text frames are JSON controls:
//! `{"type":"resize","cols":N,"rows":M}`, `{"type":"kill"}` and
//! `{"type":"ping"}`.
//!
//! A session has one shell at a time, and one client attached to it. A
//! persistent shell (the default) outlives its client: the next attach
//! reaches it and first receives what it printed most recently. It ends when
//! its command exits, on a `kill`, after `idle_timeout` seconds with no
//! input or output, after [`DETACHED_TTL`] detached, and with its VM's
//! machine: when the VM is suspended or deleted. An attached shell keeps its
//! VM running. The pseudo-terminal is Unix's: elsewhere every attach is
//! refused, and the shell's machinery below goes unused.
#![cfg_attr(not(unix), allow(dead_code, unused_imports, unused_variables))]

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    response::Response,
    Json,
};
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{
    error::ApiError,
    handlers::{begin_mutation, find_vm, lock_vm, AppState},
    runs::get_session,
};
use crate::backend::TerminalSpec;

/// The most recent output a reattached client receives first.
const REPLAY_BYTES: usize = 256 * 1024;
/// A client that sends and receives nothing for this long is detached.
const IDLE_DETACH: Duration = Duration::from_secs(600);
/// A detached shell with no output for this long ends.
const DETACHED_TTL: Duration = Duration::from_secs(3600);
/// Shells, attached or not, of one VM at once: fewer than its machine's
/// command slots, so runs always have some.
const SHELLS_PER_VM: usize = 4;
const MAX_INPUT_FRAME: usize = 64 * 1024;
const MAX_CONTROL_FRAME: usize = 4 * 1024;
const DEFAULT_SIZE: (u16, u16) = (80, 24);
const DEFAULT_COMMAND: &str = "/bin/bash";

type Key = (String, String);

/// The shells of this worker's sessions, and the sizes their sessions were
/// last given.
#[derive(Clone, Default)]
pub struct Terminals {
    inner: Arc<Mutex<Registry>>,
}

#[derive(Default)]
struct Registry {
    shells: HashMap<Key, Arc<Shell>>,
    /// Sessions a client is attaching to or attached to.
    attached: HashSet<Key>,
    sizes: HashMap<Key, (u16, u16)>,
}

/// Why a shell ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Exited,
    Killed,
    Suspended,
}

struct Shell {
    #[cfg(unix)]
    pty: pty::Pty,
    state: Mutex<ShellState>,
    ended: CancellationToken,
}

struct ShellState {
    recent: VecDeque<u8>,
    client: Option<mpsc::Sender<Vec<u8>>>,
    persist: bool,
    last_output: Instant,
    end: Option<End>,
}

impl Shell {
    fn end(&self, end: End) {
        let first = {
            let mut state = self.state.lock().expect("shell lock");
            let first = state.end.is_none();
            state.end.get_or_insert(end);
            first
        };
        if first {
            #[cfg(unix)]
            self.pty.kill();
            self.ended.cancel();
        }
    }

    fn ended_by(&self) -> End {
        self.state
            .lock()
            .expect("shell lock")
            .end
            .unwrap_or(End::Exited)
    }

    /// Keeps `bytes` for a later attach and hands them to the client.
    async fn output(&self, bytes: &[u8]) {
        let client = {
            let mut state = self.state.lock().expect("shell lock");
            state.recent.extend(bytes);
            let excess = state.recent.len().saturating_sub(REPLAY_BYTES);
            state.recent.drain(..excess);
            state.last_output = Instant::now();
            state.client.clone()
        };
        if let Some(client) = client {
            let _ = client.send(bytes.to_vec()).await;
        }
    }

    /// Attaches `client`, returning what it is to receive first.
    fn attach(&self, client: mpsc::Sender<Vec<u8>>, persist: bool) -> Vec<u8> {
        let mut state = self.state.lock().expect("shell lock");
        state.client = Some(client);
        state.persist = persist;
        state.recent.iter().copied().collect()
    }

    fn detach(&self) {
        let mut state = self.state.lock().expect("shell lock");
        state.client = None;
        state.last_output = Instant::now();
    }
}

impl Terminals {
    fn lock(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.inner.lock().expect("terminals lock")
    }

    /// The sessions of `vm_id` a client is attached to.
    pub fn attached_sessions(&self, vm_id: &str) -> HashSet<String> {
        self.lock()
            .attached
            .iter()
            .filter(|(vm, _)| vm == vm_id)
            .map(|(_, session)| session.clone())
            .collect()
    }

    /// Whether `vm_id` has a shell, attached or not.
    pub fn any_for(&self, vm_id: &str) -> bool {
        self.lock().shells.keys().any(|(vm, _)| vm == vm_id)
    }

    /// Ends `vm_id`'s shells as its machine goes: `suspended` when it is
    /// suspended, otherwise deleted.
    pub fn end_vm(&self, vm_id: &str, suspended: bool) {
        let shells: Vec<Arc<Shell>> = self
            .lock()
            .shells
            .iter()
            .filter(|((vm, _), _)| vm == vm_id)
            .map(|(_, shell)| shell.clone())
            .collect();
        let end = if suspended {
            End::Suspended
        } else {
            End::Killed
        };
        for shell in shells {
            shell.end(end);
        }
        if !suspended {
            self.lock().sizes.retain(|(vm, _), _| vm != vm_id);
        }
    }

    /// Ends the shell of a session being deleted.
    pub fn end_session(&self, vm_id: &str, session_id: &str) {
        let key = (vm_id.to_owned(), session_id.to_owned());
        let mut registry = self.lock();
        registry.sizes.remove(&key);
        let shell = registry.shells.get(&key).cloned();
        drop(registry);
        if let Some(shell) = shell {
            shell.end(End::Killed);
        }
    }

    /// Records the size a session was given, and resizes its shell.
    pub fn resize(&self, vm_id: &str, session_id: &str, cols: u16, rows: u16) {
        let key = (vm_id.to_owned(), session_id.to_owned());
        let size = (cols.clamp(1, 1000), rows.clamp(1, 1000));
        let mut registry = self.lock();
        registry.sizes.insert(key.clone(), size);
        let shell = registry.shells.get(&key).cloned();
        drop(registry);
        #[cfg(unix)]
        if let Some(shell) = shell {
            shell.pty.resize(size.0, size.1);
        }
        #[cfg(not(unix))]
        drop(shell);
    }

    /// Ends the shells detached longer than [`DETACHED_TTL`].
    pub async fn sweep_loop(self) {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        loop {
            ticker.tick().await;
            let expired: Vec<Arc<Shell>> = {
                let registry = self.lock();
                registry
                    .shells
                    .iter()
                    .filter(|(key, _)| !registry.attached.contains(*key))
                    .filter(|(_, shell)| {
                        shell
                            .state
                            .lock()
                            .expect("shell lock")
                            .last_output
                            .elapsed()
                            >= DETACHED_TTL
                    })
                    .map(|(_, shell)| shell.clone())
                    .collect()
            };
            for shell in expired {
                shell.end(End::Killed);
            }
        }
    }

    /// Reserves `key` for one client, refusing a second, or a new shell past
    /// the VM's cap.
    fn reserve(&self, key: &Key) -> Result<Attached, ApiError> {
        let mut registry = self.lock();
        if registry.attached.contains(key) {
            return Err(ApiError::resource_busy("session"));
        }
        // A detached shell still holds one of the machine's command slots.
        let on_vm: HashSet<&Key> = registry
            .attached
            .iter()
            .chain(registry.shells.keys())
            .filter(|(vm, _)| *vm == key.0)
            .collect();
        if !on_vm.contains(key) && on_vm.len() >= SHELLS_PER_VM {
            return Err(ApiError::pty_sessions_exceeded(
                &key.0,
                on_vm.len(),
                SHELLS_PER_VM,
            ));
        }
        registry.attached.insert(key.clone());
        drop(registry);
        Ok(Attached {
            terminals: self.clone(),
            key: key.clone(),
        })
    }
}

/// A session's claim to its one client, released when dropped.
struct Attached {
    terminals: Terminals,
    key: Key,
}

impl Drop for Attached {
    fn drop(&mut self) {
        self.terminals.lock().attached.remove(&self.key);
    }
}

#[derive(Deserialize)]
pub struct AttachQuery {
    cols: Option<u16>,
    rows: Option<u16>,
    command: Option<String>,
    #[serde(default = "persist_by_default")]
    persist: bool,
    idle_timeout: Option<u64>,
    /// The deprecated name of `idle_timeout`.
    cancel_ttl_secs: Option<u64>,
}

const fn persist_by_default() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Control {
    Resize { cols: u16, rows: u16 },
    Kill,
    Ping,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchSessionRequest {
    cols: Option<u16>,
    rows: Option<u16>,
    /// Deprecated and ignored.
    #[allow(dead_code)]
    timeout_secs: Option<u64>,
}

#[derive(serde::Serialize)]
pub struct PatchSessionResponse {
    ok: bool,
    session_id: String,
}

/// Not found unless `vm_id` has the session.
async fn require_session(s: &AppState, vm_id: &str, session_id: &str) -> Result<(), ApiError> {
    get_session(
        State(s.clone()),
        Path((vm_id.to_owned(), session_id.to_owned())),
    )
    .await
    .map(drop)
}

/// `PATCH /vms/{id}/sessions/{sid}`: the size the session's shell has now and
/// opens at next.
pub async fn patch_session(
    State(s): State<AppState>,
    Path((vm_id, session_id)): Path<(String, String)>,
    Json(req): Json<PatchSessionRequest>,
) -> Result<Json<PatchSessionResponse>, ApiError> {
    require_session(&s, &vm_id, &session_id).await?;
    if let (Some(cols), Some(rows)) = (req.cols, req.rows) {
        s.terminals.resize(&vm_id, &session_id, cols, rows);
    }
    Ok(Json(PatchSessionResponse {
        ok: true,
        session_id,
    }))
}

/// `POST /vms/{id}/sessions/{sid}/pty-ticket`: tickets are a control plane's
/// to mint; this worker's own clients attach with its token.
pub async fn ticket(
    State(s): State<AppState>,
    path: Path<(String, String)>,
) -> Result<Json<()>, ApiError> {
    require_session(&s, &path.0 .0, &path.0 .1).await?;
    Err(ApiError::unsupported(
        Some("persistent_pty"),
        "this worker mints no terminal tickets; attach with its API token",
    ))
}

/// `GET /vms/{id}/sessions/{sid}/pty`, a WebSocket upgrade.
pub async fn attach(
    State(s): State<AppState>,
    Path((vm_id, session_id)): Path<(String, String)>,
    Query(query): Query<AttachQuery>,
    ws: Option<WebSocketUpgrade>,
) -> Result<Response, ApiError> {
    let ws = ws.ok_or_else(|| ApiError::bad_request("The request must be a WebSocket upgrade"))?;
    if query.idle_timeout.is_some() && query.cancel_ttl_secs.is_some() {
        return Err(ApiError::bad_request_field(
            "request",
            "idle_timeout and cancel_ttl_secs cannot be used together; cancel_ttl_secs is the \
             deprecated name of idle_timeout",
        ));
    }
    require_session(&s, &vm_id, &session_id).await?;
    let key = (vm_id.clone(), session_id.clone());
    let attached = s.terminals.reserve(&key)?;
    let in_use = InUse::start(&s, &vm_id).await?;
    let shell = open_shell(&s, &key, &in_use.handle, &query).await?;
    let ws = ws
        .max_message_size(1 << 20)
        .max_frame_size(1 << 20)
        .write_buffer_size(0);
    Ok(ws.on_upgrade(move |socket| async move {
        bridge(socket, s, shell, query, attached, in_use).await;
    }))
}

/// The session's shell, sized as asked, else as the session was last told:
/// the one it has, or a new one.
async fn open_shell(
    s: &AppState,
    key: &Key,
    handle: &crate::backend::VmHandle,
    query: &AttachQuery,
) -> Result<Arc<Shell>, ApiError> {
    let (told_cols, told_rows) = s
        .terminals
        .lock()
        .sizes
        .get(key)
        .copied()
        .unwrap_or(DEFAULT_SIZE);
    let cols = query.cols.unwrap_or(told_cols).clamp(1, 1000);
    let rows = query.rows.unwrap_or(told_rows).clamp(1, 1000);
    let existing = s.terminals.lock().shells.get(key).cloned();
    if let Some(shell) = existing.filter(|shell| !shell.ended.is_cancelled()) {
        #[cfg(unix)]
        shell.pty.resize(cols, rows);
        return Ok(shell);
    }
    #[cfg(not(unix))]
    {
        let _ = (handle, cols, rows);
        Err(ApiError::unsupported(
            Some("persistent_pty"),
            "terminals are not supported on this platform",
        ))
    }
    #[cfg(unix)]
    {
        let argv = [query
            .command
            .clone()
            .filter(|command| !command.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_COMMAND.to_owned())];
        // Where and with what a run of the session starts.
        let vm = find_vm(s, &key.0).await?;
        let session = vm.sessions.get(&key.1);
        let mut env = s.networks.trust_env(&key.0).await;
        env.extend(
            session
                .map(|session| session.env.clone())
                .unwrap_or_default(),
        );
        env.entry("TERM".into())
            .or_insert_with(|| "xterm-256color".into());
        let cwd = session
            .and_then(|session| session.cwd.clone())
            .or_else(|| vm.workdir.clone());
        let spec = TerminalSpec {
            argv: &argv,
            env: &env,
            cwd: cwd.as_deref(),
        };
        let crate::backend::TerminalCommand { command, held } = s
            .backend
            .terminal_command(handle, &spec)
            .map_err(|error| {
                ApiError::unavailable(format!("the session's terminal could not start: {error:#}"))
            })?
            .ok_or_else(|| {
                ApiError::unsupported(
                    Some("persistent_pty"),
                    "terminals are not supported by this worker's backend",
                )
            })?;
        let (pty, exited) = pty::Pty::spawn(command, cols, rows).map_err(|error| {
            ApiError::unavailable(format!("the session's terminal could not start: {error}"))
        })?;
        let shell = Arc::new(Shell {
            pty,
            state: Mutex::new(ShellState {
                recent: VecDeque::new(),
                client: None,
                persist: query.persist,
                last_output: Instant::now(),
                end: None,
            }),
            ended: CancellationToken::new(),
        });
        s.terminals.lock().shells.insert(key.clone(), shell.clone());
        tokio::spawn(pump(
            s.terminals.clone(),
            key.clone(),
            shell.clone(),
            exited,
            held,
        ));
        Ok(shell)
    }
}

/// Reads the shell's output until its command exits, then forgets it and
/// lets go of what its command `held` of the VM.
#[cfg(unix)]
async fn pump(
    terminals: Terminals,
    key: Key,
    shell: Arc<Shell>,
    mut exited: tokio::sync::oneshot::Receiver<()>,
    held: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            read = shell.pty.read(&mut buf) => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => shell.output(&buf[..n]).await,
            },
            _ = &mut exited => {
                // What it printed last is in the terminal already.
                while let Some(n) = shell.pty.read_now(&mut buf) {
                    shell.output(&buf[..n]).await;
                }
                break;
            }
        }
    }
    shell.end(End::Exited);
    let mut registry = terminals.lock();
    if registry
        .shells
        .get(&key)
        .is_some_and(|current| Arc::ptr_eq(current, &shell))
    {
        registry.shells.remove(&key);
    }
    drop(registry);
    drop(held);
}

/// Keeps a VM running for as long as a client is attached to one of its
/// shells, or is upgrading to attach: dropped, it lets the VM idle.
struct InUse {
    s: AppState,
    vm_id: String,
    busy: String,
    handle: crate::backend::VmHandle,
}

impl InUse {
    async fn start(s: &AppState, vm_id: &str) -> Result<Self, ApiError> {
        let _mutation = begin_mutation(s).await?;
        let _vm = lock_vm(s, vm_id).await;
        let was_in_use = find_vm(s, vm_id).await?.in_use();
        let busy = s.store.mark_busy(vm_id).await;
        let started = match super::handlers::ensure_running_handle(s, vm_id).await {
            Ok(handle) => super::network::trust_before_command(s, vm_id, &handle)
                .await
                .map(|()| handle),
            Err(error) => Err(error),
        };
        match started {
            Ok(handle) => {
                if !was_in_use {
                    crate::lifecycle::publish(s, vm_id).await;
                }
                Ok(Self {
                    s: s.clone(),
                    vm_id: vm_id.to_owned(),
                    busy,
                    handle,
                })
            }
            Err(error) => {
                s.store.clear_busy(vm_id, &busy).await;
                Err(error)
            }
        }
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        let s = self.s.clone();
        let (vm_id, busy) = (
            std::mem::take(&mut self.vm_id),
            std::mem::take(&mut self.busy),
        );
        tokio::spawn(async move {
            s.store.clear_busy(&vm_id, &busy).await;
            if s.store.get(&vm_id).await.is_some_and(|vm| !vm.in_use()) {
                crate::lifecycle::publish(&s, &vm_id).await;
            }
        });
    }
}

/// A client's attachment, which the organization's activity counts as a run
/// of its own.
struct TerminalRun<'a> {
    s: &'a AppState,
    key: Key,
    run_id: String,
    started_at: std::time::SystemTime,
}

impl<'a> TerminalRun<'a> {
    fn start(s: &'a AppState, key: &Key) -> Self {
        let run = Self {
            s,
            key: key.clone(),
            run_id: crate::store::new_run_id(),
            started_at: std::time::SystemTime::now(),
        };
        run.record("started");
        run
    }

    fn end(self, state: &str) {
        self.record(state);
    }

    fn record(&self, state: &str) {
        let activity = crate::worker::records::Activity::terminal(
            &self.run_id,
            &self.key.0,
            &self.key.1,
            state,
            self.started_at,
        );
        if let Err(error) = self.s.records.activity(activity) {
            tracing::warn!(vm_id = %self.key.0, err = %error, "persist terminal activity failed");
        }
    }
}

/// How a client's attachment ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Detach {
    ClientGone,
    Kill,
    FrameTooLarge,
    Ended(End),
    Draining,
}

fn close_frame(detach: Detach) -> Option<CloseFrame<'static>> {
    let (code, reason) = match detach {
        Detach::FrameTooLarge => (
            1009,
            format!(
                "frame too large (stdin max {MAX_INPUT_FRAME} B, control max \
                 {MAX_CONTROL_FRAME} B); send it in smaller chunks"
            ),
        ),
        Detach::Ended(End::Exited) => (1000, "pty exited".to_owned()),
        Detach::Ended(End::Suspended) | Detach::Draining => {
            (1001, "the VM was suspended".to_owned())
        }
        Detach::ClientGone | Detach::Kill | Detach::Ended(End::Killed) => return None,
    };
    Some(CloseFrame {
        code,
        reason: reason.into(),
    })
}

async fn bridge(
    mut socket: WebSocket,
    s: AppState,
    shell: Arc<Shell>,
    query: AttachQuery,
    attached: Attached,
    in_use: InUse,
) {
    let (client, mut output) = mpsc::channel::<Vec<u8>>(64);
    let replay = shell.attach(client, query.persist);
    let run = TerminalRun::start(&s, &attached.key);
    let idle_cancel = query
        .idle_timeout
        .or(query.cancel_ttl_secs)
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs);
    let mut detach = if replay.is_empty() || socket.send(Message::Binary(replay)).await.is_ok() {
        None
    } else {
        Some(Detach::ClientGone)
    };
    while detach.is_none() {
        let idle = tokio::time::sleep(IDLE_DETACH);
        let cancel = tokio::time::sleep(idle_cancel.unwrap_or(IDLE_DETACH));
        tokio::select! {
            biased;
            () = shell.ended.cancelled() => {
                // Everything the command printed is queued before it ends.
                while let Ok(bytes) = output.try_recv() {
                    if socket.send(Message::Binary(bytes)).await.is_err() {
                        break;
                    }
                }
                detach = Some(Detach::Ended(shell.ended_by()));
            }
            () = s.serving_ends.cancelled() => detach = Some(Detach::Draining),
            out = output.recv() => match out {
                Some(bytes) => {
                    if socket.send(Message::Binary(bytes)).await.is_err() {
                        detach = Some(Detach::ClientGone);
                    }
                }
                None => detach = Some(Detach::Ended(shell.ended_by())),
            },
            message = socket.recv() => detach = input(&shell, &s, &attached.key, message).await,
            () = idle => detach = Some(Detach::ClientGone),
            () = cancel, if idle_cancel.is_some() => detach = Some(Detach::Kill),
        }
    }
    let detach = detach.unwrap_or(Detach::ClientGone);
    shell.detach();
    let persist = shell.state.lock().expect("shell lock").persist;
    let destroyed = detach == Detach::Kill || !persist;
    if destroyed {
        shell.end(End::Killed);
    }
    run.end(if destroyed { "cancelled" } else { "completed" });
    drop(attached);
    drop(in_use);
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        socket.send(Message::Close(close_frame(detach))),
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(message)) = socket.recv().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }
    })
    .await;
}

/// Applies one client frame; what ends the attachment, if it does.
async fn input(
    shell: &Shell,
    s: &AppState,
    key: &Key,
    message: Option<Result<Message, axum::Error>>,
) -> Option<Detach> {
    match message {
        Some(Ok(Message::Binary(bytes))) => {
            if bytes.len() > MAX_INPUT_FRAME {
                return Some(Detach::FrameTooLarge);
            }
            #[cfg(unix)]
            if shell.pty.write_all(&bytes).await.is_err() {
                return Some(Detach::Ended(shell.ended_by()));
            }
            None
        }
        Some(Ok(Message::Text(text))) => {
            if text.len() > MAX_CONTROL_FRAME {
                return Some(Detach::FrameTooLarge);
            }
            match serde_json::from_str::<Control>(&text) {
                Ok(Control::Resize { cols, rows }) => {
                    s.terminals.resize(&key.0, &key.1, cols, rows);
                    None
                }
                Ok(Control::Kill) => Some(Detach::Kill),
                Ok(Control::Ping) | Err(_) => None,
            }
        }
        Some(Ok(Message::Close(_)) | Err(_)) | None => Some(Detach::ClientGone),
        Some(Ok(_)) => None,
    }
}

#[cfg(unix)]
mod pty {
    //! A pseudo-terminal of this host and the process group running on it.

    use std::{
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        process::Stdio,
    };

    use tokio::{io::unix::AsyncFd, process::Command, sync::oneshot};

    pub struct Pty {
        master: AsyncFd<OwnedFd>,
        /// The leader of the command's process group.
        pid: libc::pid_t,
        /// The command has taken its terminal out of line mode.
        raw: std::sync::atomic::AtomicBool,
    }

    /// How long input waits for the command to take its terminal out of
    /// line mode before it is written anyway.
    const RAW_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

    fn check(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    const fn winsize(cols: u16, rows: u16) -> libc::winsize {
        libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }

    impl Pty {
        /// Starts `command` as the session leader of a new terminal of this
        /// size; the receiver hears when it has exited.
        pub fn spawn(
            mut command: Command,
            cols: u16,
            rows: u16,
        ) -> io::Result<(Self, oneshot::Receiver<()>)> {
            let (mut master, mut slave) = (-1, -1);
            let mut size = winsize(cols, rows);
            // SAFETY: openpty writes two descriptors it opened, which are
            // owned from here on. It only reads the size (macOS declares the
            // pointer mutable).
            check(unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::addr_of_mut!(size),
                )
            })?;
            // SAFETY: both were just opened and nothing else owns them.
            let (master, slave) =
                unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
            for fd in [&master, &slave] {
                // SAFETY: fcntl on a descriptor this function owns.
                check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
            }
            command
                .stdin(Stdio::from(slave.try_clone()?))
                .stdout(Stdio::from(slave.try_clone()?))
                .stderr(Stdio::from(slave.try_clone()?));
            // SAFETY: only async-signal-safe calls between fork and exec.
            unsafe {
                command.pre_exec(|| {
                    check(libc::setsid())?;
                    check(libc::ioctl(0, libc::TIOCSCTTY as _, 0))?;
                    Ok(())
                });
            }
            let mut child = command.spawn()?;
            drop(slave);
            let pid = child
                .id()
                .and_then(|pid| libc::pid_t::try_from(pid).ok())
                .ok_or_else(|| io::Error::other("the terminal's command has no process id"))?;
            // SAFETY: fcntl on the master this function owns.
            let flags = check(unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) })?;
            check(unsafe {
                libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
            })?;
            let (exited, on_exit) = oneshot::channel();
            tokio::spawn(async move {
                let _ = child.wait().await;
                let _ = exited.send(());
            });
            Ok((
                Self {
                    master: AsyncFd::new(master)?,
                    pid,
                    raw: std::sync::atomic::AtomicBool::new(false),
                },
                on_exit,
            ))
        }

        fn read_fd(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: reads into `buf`, which it may fill up to its length.
            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            usize::try_from(n).map_err(|_| io::Error::last_os_error())
        }

        /// The next output; 0 or an error once the terminal has closed.
        pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let mut ready = self.master.readable().await?;
                if let Ok(read) = ready.try_io(|fd| Self::read_fd(fd.get_ref(), buf)) {
                    return read;
                }
            }
        }

        /// Output already written, without waiting for more.
        pub fn read_now(&self, buf: &mut [u8]) -> Option<usize> {
            Self::read_fd(self.master.get_ref(), buf)
                .ok()
                .filter(|&n| n > 0)
        }

        /// Whether the terminal is out of line mode: the backend's
        /// interactive client has put it in raw mode, flushing what was
        /// typed before.
        fn is_raw(&self) -> bool {
            // SAFETY: an all-zero termios is a valid value for tcgetattr to fill.
            let mut termios: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: tcgetattr fills `termios` for the terminal of the master
            // this owns.
            let read = unsafe { libc::tcgetattr(self.master.as_raw_fd(), &mut termios) };
            read == 0 && termios.c_lflag & libc::ICANON == 0
        }

        /// Writes `bytes` once the command reads its terminal raw. Until then
        /// the terminal echoes input itself, and the client's switch to raw
        /// mode discards it (`SmolVM`'s sets it with `TCSAFLUSH`).
        pub async fn write_all(&self, mut bytes: &[u8]) -> io::Result<()> {
            use std::sync::atomic::Ordering;
            if !self.raw.load(Ordering::Relaxed) {
                let deadline = tokio::time::Instant::now() + RAW_WAIT;
                while !self.is_raw() && tokio::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                self.raw.store(true, Ordering::Relaxed);
            }
            while !bytes.is_empty() {
                let mut ready = self.master.writable().await?;
                let written = ready.try_io(|fd| {
                    // SAFETY: writes from `bytes`, within its length.
                    let n = unsafe {
                        libc::write(fd.get_ref().as_raw_fd(), bytes.as_ptr().cast(), bytes.len())
                    };
                    usize::try_from(n).map_err(|_| io::Error::last_os_error())
                });
                if let Ok(written) = written {
                    bytes = &bytes[written?..];
                }
            }
            Ok(())
        }

        /// Resizes the terminal; its command hears of it as `SIGWINCH`.
        pub fn resize(&self, cols: u16, rows: u16) {
            let size = winsize(cols, rows);
            // SAFETY: TIOCSWINSZ reads a winsize the call borrows.
            unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ as _, &size) };
        }

        /// Ends the command's process group.
        pub fn kill(&self) {
            // SAFETY: signals the group this terminal's command leads.
            unsafe { libc::killpg(self.pid, libc::SIGKILL) };
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> tokio::process::Command {
        let mut command = tokio::process::Command::new("sh");
        command.args(["-c", script]);
        command
    }

    async fn read_until(pty: &pty::Pty, expected: &[u8]) -> Vec<u8> {
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        tokio::time::timeout(Duration::from_secs(10), async {
            while !seen.windows(expected.len()).any(|w| w == expected) {
                let n = pty.read(&mut buf).await.expect("terminal output");
                assert!(n > 0, "the terminal closed before {expected:?}: {seen:?}");
                seen.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {expected:?} in {seen:?}"));
        seen
    }

    #[tokio::test]
    async fn a_command_sees_its_terminal_and_its_size() {
        let (pty, _exited) =
            pty::Pty::spawn(sh("stty size; tty -s && echo IS_A_TTY"), 120, 50).unwrap();
        let seen = read_until(&pty, b"IS_A_TTY").await;
        assert!(seen.starts_with(b"50 120"), "{seen:?}");
    }

    #[tokio::test]
    async fn a_resize_reaches_the_command_as_sigwinch() {
        let (pty, _exited) = pty::Pty::spawn(
            sh("trap 'stty size; exit 0' WINCH; echo READY; while :; do sleep 0.1; done"),
            80,
            24,
        )
        .unwrap();
        read_until(&pty, b"READY").await;
        pty.resize(90, 30);
        read_until(&pty, b"30 90").await;
    }

    #[tokio::test]
    async fn an_interrupt_typed_reaches_the_command_as_sigint() {
        let (pty, _exited) = pty::Pty::spawn(
            sh("stty -icanon; trap 'echo INTERRUPTED; exit 0' INT; echo READY; while :; do sleep 0.1; done"),
            80,
            24,
        )
        .unwrap();
        read_until(&pty, b"READY").await;
        pty.write_all(&[0x03]).await.unwrap();
        read_until(&pty, b"INTERRUPTED").await;
    }

    #[tokio::test]
    async fn input_reaches_the_command_and_a_kill_ends_its_group() {
        let (pty, exited) = pty::Pty::spawn(
            sh("stty -icanon; read line; echo \"GOT:$line\"; sleep 600"),
            80,
            24,
        )
        .unwrap();
        // Held until the command leaves line mode, as an interactive client does.
        pty.write_all("héllo\n".as_bytes()).await.unwrap();
        read_until(&pty, "GOT:héllo".as_bytes()).await;
        pty.kill();
        tokio::time::timeout(Duration::from_secs(10), exited)
            .await
            .expect("the killed command exited")
            .unwrap();
    }
}
