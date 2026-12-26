use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::Result;
use async_trait::async_trait;

use super::{error::ApiError, handlers::*, runs::handle_run, types::ForkRequest};
use crate::{
    backend::{Exec, RegistryAuth, Resources, RunOutput, VmBackend, VmHandle},
    snapshot::{SnapshotStore, Storage},
    store::{RunStore, Store, VmRecord, VmState},
    worker::{client::ControlPlane, records::Records},
};

const STATE_FILE: &str = "state";

/// Snapshots and forks take a while, and forks report how many overlapped.
/// A stopped machine cannot be checkpointed, as after a host restart.
#[derive(Default)]
struct SlowBackend {
    /// What a request to a port of a VM reaches: the guest end is the test's.
    guest_port: std::sync::Mutex<Option<tokio::io::DuplexStream>>,
    snapshots: AtomicUsize,
    forking: AtomicUsize,
    most_forking: AtomicUsize,
    stopped: AtomicBool,
    deleted: AtomicUsize,
}

#[async_trait]
impl VmBackend for SlowBackend {
    async fn fork_image(
        &self,
        _image: &str,
        _resources: &Resources,
        _registry_auth: Option<&RegistryAuth>,
        _resolvable: Option<&[String]>,
    ) -> Result<VmHandle> {
        Ok(VmHandle {
            id: ulid::Ulid::new().to_string(),
        })
    }

    async fn fork_snapshot(
        &self,
        snap_dir: &Path,
        _resources: &Resources,
        _resolvable: Option<&[String]>,
    ) -> Result<VmHandle> {
        let forking = self.forking.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_forking.fetch_max(forking, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let state = tokio::fs::read(snap_dir.join(STATE_FILE)).await;
        self.forking.fetch_sub(1, Ordering::SeqCst);
        state?;
        Ok(VmHandle {
            id: ulid::Ulid::new().to_string(),
        })
    }

    async fn run(&self, _vm: &VmHandle, exec: Exec<'_>) -> Result<RunOutput> {
        // A run arrives under its supervisor, and its stop as a command of
        // its own; neither is a shell this backend has.
        if exec.command.contains(".stopped") {
            let mut out = RunOutput::cancelled();
            out.ended = crate::backend::Ended::Exited(0);
            return Ok(out);
        }
        // An image VM's working directory, asked for once it boots.
        if exec.command.contains("pwd") {
            let mut out = RunOutput::cancelled();
            out.stdout.bytes = b"/root\n".to_vec();
            out.ended = crate::backend::Ended::Exited(0);
            return Ok(out);
        }
        let echoed = exec.command.split_once("'echo ").map(|(_, rest)| rest);
        if let Some(text) = echoed.and_then(|rest| rest.split('\'').next()) {
            let mut out = RunOutput::cancelled();
            out.stdout.bytes = format!("{text}\n").into_bytes();
            out.ended = crate::backend::Ended::Exited(0);
            return Ok(out);
        }
        // Any other command runs until it is cancelled or its machine is deleted.
        while self.deleted.load(Ordering::SeqCst) == 0 {
            if exec.cancel.is_cancelled() {
                return Ok(RunOutput::cancelled());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        anyhow::bail!("machine was deleted")
    }

    async fn pause(&self, _vm: &VmHandle) -> Result<()> {
        Ok(())
    }

    async fn unpause(&self, _vm: &VmHandle) -> Result<()> {
        Ok(())
    }

    async fn snapshot(&self, _vm: &VmHandle, snap_dir: &Path) -> Result<()> {
        if self.stopped.load(Ordering::SeqCst) {
            anyhow::bail!("machine must be running");
        }
        self.snapshots.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        tokio::fs::create_dir_all(snap_dir).await?;
        tokio::fs::write(snap_dir.join(STATE_FILE), b"memory").await?;
        Ok(())
    }

    async fn suspend(&self, vm: &VmHandle, snap_dir: &Path) -> Result<()> {
        self.snapshot(vm, snap_dir).await
    }

    async fn resume(
        &self,
        snap_dir: &Path,
        resources: &Resources,
        resolvable: Option<&[String]>,
    ) -> Result<VmHandle> {
        self.fork_snapshot(snap_dir, resources, resolvable).await
    }

    async fn delete(&self, _vm: &VmHandle) -> Result<()> {
        self.deleted.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn can_recover(&self, _vm: &VmHandle) -> Result<bool> {
        Ok(!self.stopped.load(Ordering::SeqCst))
    }

    async fn is_stopped(&self, _vm: &VmHandle) -> Result<bool> {
        Ok(self.stopped.load(Ordering::SeqCst))
    }

    async fn connect_port(
        &self,
        _vm: &VmHandle,
        _port: u16,
    ) -> Result<crate::backend::GuestStream> {
        let stream = self.guest_port.lock().unwrap().take();
        Ok(Box::new(stream.expect("the test set a guest port")))
    }

    fn kind(&self) -> &'static str {
        "slow"
    }
}

fn app(data: &Path, backend: Arc<SlowBackend>) -> AppState {
    let control_plane = ControlPlane::local(data).unwrap();
    let records = Records::new(data, control_plane.clone()).unwrap();
    tokio::spawn(records.clone().send_loop());
    let config: crate::config::Config =
        serde_json::from_value(serde_json::json!({ "data_dir": data })).unwrap();
    AppState {
        store: Store::durable(data, 0).unwrap(),
        networks: crate::network::Networks::durable(data).unwrap(),
        egress: None,
        resolver: crate::network::decider::Resolver::default(),
        runs: RunStore::durable(data).unwrap(),
        backend,
        snapshots: Arc::new(SnapshotStore::new(data, Storage::None)),
        config: Arc::new(config),
        total_resources: Resources {
            vcpu: 0,
            memory_mib: 0,
            disk_mib: 0,
        },
        platform: "test".into(),
        pool_id: None,
        draining: Arc::new(AtomicBool::new(false)),
        serving_ends: tokio_util::sync::CancellationToken::new(),
        lifecycle_gate: Arc::default(),
        vm_locks: Arc::default(),
        uploads: Arc::default(),
        run_cancels: Arc::default(),
        terminals: super::terminal::Terminals::default(),
        checkpoint_uploads: Arc::default(),
        records,
        control_plane,
        allow_local_snapshot_adoption: false,
    }
}

async fn add_source(s: &AppState, handle: Option<VmHandle>) -> String {
    let vm_id = ulid::Ulid::new().to_string();
    let state = if handle.is_some() {
        VmState::Running
    } else {
        VmState::Suspended
    };
    let mut record = VmRecord::new(
        vm_id.clone(),
        state,
        Resources {
            vcpu: 1,
            memory_mib: 256,
            disk_mib: 1024,
        },
    );
    record.handle = handle;
    s.store.insert(record).await;
    vm_id
}

async fn fork_from(s: &AppState, source: &str) -> Result<(), super::error::ApiError> {
    let request = ForkRequest {
        source_vm_id: Some(source.to_owned()),
        ..ForkRequest::default()
    };
    handle_fork(s, None, request).await.map(drop)
}

async fn fork_concurrently(s: &AppState, source: &str, count: usize) {
    let forks: Vec<_> = (0..count)
        .map(|_| {
            let (s, source) = (s.clone(), source.to_owned());
            tokio::spawn(async move { fork_from(&s, &source).await })
        })
        .collect();
    for fork in forks {
        fork.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_forks_of_a_running_vm_share_a_checkpoint() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(data.path(), backend.clone());
    let source = add_source(&s, Some(VmHandle { id: "src".into() })).await;

    fork_concurrently(&s, &source, 4).await;

    // The first fork's checkpoint may predate the others' arrival; every
    // later fork shares one taken after it arrived.
    assert!(backend.snapshots.load(Ordering::SeqCst) <= 2);
    assert!(backend.most_forking.load(Ordering::SeqCst) > 1);
    let long_ago = std::time::Instant::now()
        .checked_sub(Duration::from_secs(60))
        .unwrap();
    assert!(s
        .snapshots
        .fork_checkpoint_since(&source, long_ago)
        .is_none());
    assert!(!data
        .path()
        .join("transient-snapshots")
        .read_dir()
        .unwrap()
        .any(|_| true));
}

#[tokio::test]
async fn a_fork_shares_only_a_checkpoint_begun_after_it_arrived() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(data.path(), backend.clone());
    let source = add_source(&s, Some(VmHandle { id: "src".into() })).await;
    let checkpoint = Arc::new(s.snapshots.transient_snapshot(&source).await.unwrap());
    tokio::fs::write(checkpoint.path().join(STATE_FILE), b"memory")
        .await
        .unwrap();
    let share = |started| {
        s.snapshots
            .share_fork_checkpoint(&source, started, &checkpoint);
    };

    share(
        std::time::Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap(),
    );
    fork_from(&s, &source).await.unwrap();
    assert_eq!(backend.snapshots.load(Ordering::SeqCst), 1);

    share(std::time::Instant::now() + Duration::from_secs(1));
    fork_from(&s, &source).await.unwrap();
    assert_eq!(backend.snapshots.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_forks_of_a_suspended_vm_read_pinned_copies() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(data.path(), backend.clone());
    let source = add_source(&s, None).await;
    let snap_dir = s.snapshots.snap_dir(&source);
    tokio::fs::create_dir_all(&snap_dir).await.unwrap();
    tokio::fs::write(snap_dir.join(STATE_FILE), b"memory")
        .await
        .unwrap();
    s.snapshots
        .write_backend_tag(&source, "slow")
        .await
        .unwrap();

    let forks = {
        let (s, source) = (s.clone(), source.clone());
        tokio::spawn(async move { fork_concurrently(&s, &source, 4).await })
    };
    // Deleting the source while forks read its snapshot leaves their pins.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let source_lock = lock_vm(&s, &source).await;
    crate::lifecycle::destroy_vm(&s, &source).await.unwrap();
    drop(source_lock);
    forks.await.unwrap();

    assert_eq!(backend.snapshots.load(Ordering::SeqCst), 0);
    assert!(backend.most_forking.load(Ordering::SeqCst) > 1);
    assert!(!snap_dir.exists());
}

async fn write_local_snapshot(s: &AppState, vm_id: &str) {
    let snap_dir = s.snapshots.snap_dir(vm_id);
    tokio::fs::create_dir_all(&snap_dir).await.unwrap();
    tokio::fs::write(snap_dir.join(STATE_FILE), b"memory")
        .await
        .unwrap();
    s.snapshots.write_backend_tag(vm_id, "slow").await.unwrap();
}

/// What a worker recorded about a VM whose machine was running.
async fn running_manifest(s: &AppState, vm_id: &str) -> crate::snapshot::VmManifest {
    let mut record = VmRecord::new(
        vm_id.to_owned(),
        VmState::Running,
        Resources {
            vcpu: 1,
            memory_mib: 256,
            disk_mib: 1024,
        },
    );
    record.handle = Some(VmHandle {
        id: "machine".into(),
    });
    let manifest = crate::lifecycle::manifest(&record);
    s.snapshots.write_manifest(&manifest).await.unwrap();
    manifest
}

#[tokio::test]
async fn a_running_machine_is_reattached_after_a_restart() {
    let data = tempfile::tempdir().unwrap();
    let s = app(data.path(), Arc::default());
    let manifest = running_manifest(&s, "vm_a").await;

    let record = record_from_manifest(&s, manifest).await.unwrap().unwrap();

    assert_eq!(record.state, VmState::Running);
    assert_eq!(record.handle.unwrap().id, "machine");
}

#[tokio::test]
async fn a_stopped_machine_resumes_from_its_last_snapshot_after_a_restart() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    backend.stopped.store(true, Ordering::SeqCst);
    let s = app(data.path(), backend.clone());
    write_local_snapshot(&s, "vm_a").await;
    let manifest = running_manifest(&s, "vm_a").await;

    let record = record_from_manifest(&s, manifest).await.unwrap().unwrap();

    assert_eq!(record.state, VmState::Suspended);
    assert!(record.handle.is_none());
    assert_eq!(record.snapshot_dir, Some(s.snapshots.snap_dir("vm_a")));
    assert!(!record.snapshot_stored);
    assert_eq!(backend.deleted.load(Ordering::SeqCst), 1);
    let owned = s.snapshots.owned_manifests().await.unwrap();
    assert_eq!(owned[0].backend_handle, None);
}

#[tokio::test]
async fn a_stopped_machine_without_a_snapshot_is_forgotten_after_a_restart() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    backend.stopped.store(true, Ordering::SeqCst);
    let s = app(data.path(), backend);
    let manifest = running_manifest(&s, "vm_a").await;

    assert!(record_from_manifest(&s, manifest).await.unwrap().is_none());
    assert_eq!(s.snapshots.owned_manifests().await.unwrap().len(), 0);
    assert!(!s.snapshots.snap_dir("vm_a").exists());
}

#[tokio::test]
async fn forking_a_vm_whose_machine_stopped_uses_its_last_snapshot() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(data.path(), backend.clone());
    let source = add_source(&s, Some(VmHandle { id: "src".into() })).await;
    write_local_snapshot(&s, &source).await;
    backend.stopped.store(true, Ordering::SeqCst);

    fork_from(&s, &source).await.unwrap();

    let source = s.store.get(&source).await.unwrap();
    assert_eq!(source.state, VmState::Suspended);
    assert!(source.handle.is_none());
}

#[tokio::test]
async fn a_vm_whose_machine_stopped_without_a_snapshot_is_deleted() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(data.path(), backend.clone());
    let source = add_source(&s, Some(VmHandle { id: "src".into() })).await;
    backend.stopped.store(true, Ordering::SeqCst);

    crate::lifecycle::hand_back(&s, Duration::from_secs(1), false)
        .await
        .unwrap();

    assert!(s.store.get(&source).await.is_none());
    assert_eq!(
        fork_from(&s, &source).await.unwrap_err().status(),
        axum::http::StatusCode::NOT_FOUND
    );
}

fn run_request(time_to_background: u64) -> super::types::RunRequest {
    serde_json::from_value(serde_json::json!({
        "command": "sleep infinity",
        "time_to_background": time_to_background,
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_a_vm_ends_its_runs() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(data.path(), backend.clone());
    let vm_id = add_source(&s, Some(VmHandle { id: "m".into() })).await;
    let (_, background) = handle_run(&s, &vm_id, run_request(0), None).await.unwrap();
    let background = serde_json::to_value(&background.0).unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let waiting = {
        let (s, vm_id) = (s.clone(), vm_id.clone());
        tokio::spawn(async move { handle_run(&s, &vm_id, run_request(300), None).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;

    let deleted = delete_vm(
        axum::extract::State(s.clone()),
        axum::extract::Path(vm_id.clone()),
    )
    .await
    .unwrap();
    assert!(deleted.0.deleted);

    assert_eq!(
        waiting.await.unwrap().unwrap_err().status(),
        axum::http::StatusCode::NOT_FOUND
    );
    assert!(s.store.get(&vm_id).await.is_none());
    assert_eq!(s.runs.running_count().await, 0);
    assert!(s.records.flush(Duration::from_secs(5)).await);
    let events = std::fs::read_to_string(data.path().join("control-plane/events.jsonl")).unwrap();
    let failed: Vec<serde_json::Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|event: &serde_json::Value| event["state"] == "failed")
        .collect();
    assert_eq!(failed.len(), 2, "{events}");
    assert!(failed
        .iter()
        .any(|event| event["run_id"] == background.as_str()));
    assert!(failed.iter().all(|event| event["error_message"]
        .as_str()
        .unwrap()
        .contains("was deleted while this run was in flight")));

    let refused = handle_run(&s, &vm_id, run_request(0), None)
        .await
        .unwrap_err();
    assert_eq!(refused.status(), axum::http::StatusCode::NOT_FOUND);
}

fn run_body(body: serde_json::Value) -> super::types::RunRequest {
    serde_json::from_value(body).unwrap()
}

fn answer(
    response: Result<
        (
            axum::http::StatusCode,
            axum::Json<super::types::RunResponse>,
        ),
        ApiError,
    >,
) -> (u16, serde_json::Value) {
    let (status, body) = response.unwrap();
    (status.as_u16(), serde_json::to_value(&body.0).unwrap())
}

async fn running_vm(s: &AppState) -> String {
    add_source(s, Some(VmHandle { id: "m".into() })).await
}

#[tokio::test]
async fn a_repeated_key_answers_with_its_run_and_refuses_another_request() {
    let data = tempfile::tempdir().unwrap();
    let s = app(data.path(), Arc::new(SlowBackend::default()));
    let vm_id = running_vm(&s).await;
    let key = |digest: &str| Some(("retry-1".to_owned(), digest.to_owned()));
    let request = || run_body(serde_json::json!({"command": "echo once"}));

    let first = answer(handle_run(&s, &vm_id, request(), key("a")).await);
    let replay = answer(handle_run(&s, &vm_id, request(), key("a")).await);
    let other = handle_run(&s, &vm_id, request(), key("b"))
        .await
        .unwrap_err();

    assert_eq!(first.0, 200);
    assert_eq!(first.1["stdout"], "once\n");
    assert_eq!(replay, first);
    assert_eq!(other.status(), axum::http::StatusCode::CONFLICT);
    assert_eq!(s.runs.of_vm(&vm_id).await.len(), 1);
}

#[tokio::test]
async fn a_request_naming_nothing_wakes_the_vm_and_makes_no_run() {
    let data = tempfile::tempdir().unwrap();
    let s = app(data.path(), Arc::new(SlowBackend::default()));
    let vm_id = running_vm(&s).await;

    let woken = answer(handle_run(&s, &vm_id, run_body(serde_json::json!({})), None).await);
    let refused = handle_run(
        &s,
        &vm_id,
        run_body(serde_json::json!({"command": "", "timeout": 5})),
        None,
    )
    .await
    .unwrap_err();

    assert_eq!(
        woken,
        (
            200,
            serde_json::json!({
                "state": "completed", "exit_code": 0,
                "stdout": "", "stdout_encoding": "utf-8",
                "stderr": "", "stderr_encoding": "utf-8",
            })
        )
    );
    assert_eq!(refused.status(), axum::http::StatusCode::BAD_REQUEST);
    assert!(s.runs.of_vm(&vm_id).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_run_does_not_hold_up_its_session_and_is_cancelled_once() {
    let data = tempfile::tempdir().unwrap();
    let s = app(data.path(), Arc::new(SlowBackend::default()));
    let vm_id = running_vm(&s).await;

    let long = answer(
        handle_run(
            &s,
            &vm_id,
            run_body(serde_json::json!({"command": "sleep infinity", "time_to_background": 0})),
            None,
        )
        .await,
    );
    let quick = answer(
        handle_run(
            &s,
            &vm_id,
            run_body(serde_json::json!({"command": "echo quick"})),
            None,
        )
        .await,
    );

    assert_eq!((long.0, quick.0), (202, 200));
    assert_eq!(long.1["session_id"], quick.1["session_id"]);
    assert_eq!(quick.1["stdout"], "quick\n");

    let long_id = long.1["run_id"].as_str().unwrap().to_owned();
    let cancel = |run_id: String| {
        super::runs::cancel_run(
            axum::extract::State(s.clone()),
            axum::extract::Path((vm_id.clone(), run_id)),
        )
    };
    assert!(cancel(long_id.clone()).await.unwrap().0.cancelled);
    assert!(!cancel(long_id.clone()).await.unwrap().0.cancelled);

    let cancelled = s.runs.get(&long_id).await.unwrap();
    assert_eq!(cancelled.state, crate::store::RunState::Cancelled);
    assert_eq!(cancelled.exit_code, None);
}

#[test]
fn a_name_that_could_not_be_an_image_is_refused_as_one() {
    for image in [
        "ubuntu:24.04",
        "ghcr.io/owner/repo:tag",
        "registry.example:5000/a/b@sha256:0123abcd",
    ] {
        assert!(super::handlers::is_image_reference(image), "{image}");
    }
    for image in ["", "not a valid/image::ref", "ubuntu:24.04\n", "repo;rm"] {
        assert!(!super::handlers::is_image_reference(image), "{image:?}");
    }
}

#[test]
fn an_image_is_named_in_full() {
    for (image, full) in [
        ("alpine:3.20", "docker.io/library/alpine:3.20"),
        ("grafana/grafana", "docker.io/grafana/grafana"),
        ("quay.io/podman/stable:v5.6", "quay.io/podman/stable:v5.6"),
        ("localhost:5000/app", "localhost:5000/app"),
    ] {
        assert_eq!(super::handlers::canonical_image(image), full);
    }
}

#[test]
fn a_deletion_the_control_plane_did_not_take_can_be_retried() {
    use crate::worker::client::CallError;
    use axum::response::IntoResponse;

    let unreachable = anyhow::Error::new(CallError::Transient(anyhow::anyhow!("reset")));
    assert_eq!(
        super::handlers::deletion_error(unreachable)
            .into_response()
            .status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        super::handlers::deletion_error(anyhow::anyhow!("disk"))
            .into_response()
            .status(),
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_its_caller_stopped_waiting_for_still_makes_its_vm() {
    use tower::ServiceExt;

    let data = tempfile::tempdir().unwrap();
    let mut s = app(data.path(), Arc::new(SlowBackend::default()));
    // A declared pool: the fork reserves its VM before it starts it.
    s.total_resources = Resources {
        vcpu: 4,
        memory_mib: 4096,
        disk_mib: 8192,
    };
    let source = add_source(&s, Some(VmHandle { id: "src".into() })).await;
    let vm_id = ulid::Ulid::new().to_string();
    let request = axum::http::Request::post("/v1/fork")
        .header("content-type", "application/json")
        .header(VM_ID_HEADER, &vm_id)
        .body(axum::body::Body::from(
            serde_json::json!({ "source_vm_id": source }).to_string(),
        ))
        .unwrap();

    let fork = super::router(s.clone(), None).oneshot(request);
    assert!(tokio::time::timeout(Duration::from_millis(50), fork)
        .await
        .is_err());

    let started = async {
        while s.store.get(&vm_id).await.and_then(|vm| vm.handle).is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), started)
        .await
        .expect("the abandoned fork's VM never started");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_starts_its_command_once_as_a_background_run() {
    use tower::ServiceExt;

    let data = tempfile::tempdir().unwrap();
    let s = app(data.path(), Arc::new(SlowBackend::default()));
    let source = add_source(&s, Some(VmHandle { id: "src".into() })).await;
    let vm_id = ulid::Ulid::new().to_string();
    let fork = || {
        let request = axum::http::Request::post("/v1/fork")
            .header("content-type", "application/json")
            .header(VM_ID_HEADER, &vm_id)
            .body(axum::body::Body::from(
                serde_json::json!({ "source_vm_id": source, "command": "sleep infinity" })
                    .to_string(),
            ))
            .unwrap();
        super::router(s.clone(), None).oneshot(request)
    };

    // The command never ends, and the fork answers anyway.
    let forked = tokio::time::timeout(Duration::from_secs(5), fork())
        .await
        .expect("the fork waited on its command")
        .unwrap();
    assert_eq!(forked.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(forked.into_body(), usize::MAX)
        .await
        .unwrap();
    let vm: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(vm["state"], "running", "{vm}");
    // The same VM forked again is refused, and starts nothing.
    assert_eq!(
        fork().await.unwrap().status(),
        axum::http::StatusCode::CONFLICT
    );

    let runs = s.runs.of_vm(&vm_id).await;
    assert_eq!(runs.len(), 1, "{runs:?}");
    let run = &runs[0].1;
    assert_eq!(run.command, "sleep infinity");
    assert_eq!(run.state, crate::store::RunState::Running);
    let sessions = s.store.get(&vm_id).await.unwrap().sessions;
    let session = &sessions[run.session_id.as_deref().unwrap()];
    assert_eq!(session.session_idx, 0);
}

/// A running VM whose port 8080 answers the head of a response and then
/// stalls, so its answer never ends on its own.
async fn stalled_guest_port(s: &AppState, backend: &SlowBackend) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let vm_id = add_source(s, Some(VmHandle { id: "m".into() })).await;
    let (worker_end, mut guest_end) = tokio::io::duplex(64 * 1024);
    *backend.guest_port.lock().unwrap() = Some(worker_end);
    tokio::spawn(async move {
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let read = guest_end.read(&mut buffer).await.unwrap();
            request.extend_from_slice(&buffer[..read]);
        }
        guest_end
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhalf.")
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    vm_id
}

fn port_request(vm_id: &str) -> axum::extract::Request {
    axum::http::Request::builder()
        .uri(format!("/inbound/{vm_id}/8080/"))
        .header("blast-caller", "owner")
        .body(axum::body::Body::empty())
        .unwrap()
}

/// Whether the VM is held up for a request to one of its ports.
async fn serving(s: &AppState, vm_id: &str) -> bool {
    let vm = s.store.get(vm_id).await.unwrap();
    vm.sessions.len() > vm.client_sessions().count()
}

async fn released(s: &AppState, vm_id: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while serving(s, vm_id).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the VM is released");
}

#[tokio::test]
async fn a_vm_serving_a_port_is_held_up_and_idle_until_its_answer_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(dir.path(), backend.clone());
    let vm_id = stalled_guest_port(&s, &backend).await;

    let answer = super::inbound::relay(&s, port_request(&vm_id))
        .await
        .unwrap();

    assert_eq!(answer.status(), axum::http::StatusCode::OK);
    assert!(serving(&s, &vm_id).await);
    assert!(!s.store.get(&vm_id).await.unwrap().in_use());
    drop(answer);
    released(&s, &vm_id).await;
}

#[tokio::test]
async fn a_drain_releases_a_vm_whose_answer_nobody_reads() {
    let dir = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(dir.path(), backend.clone());
    let vm_id = stalled_guest_port(&s, &backend).await;
    let _unread = super::inbound::relay(&s, port_request(&vm_id))
        .await
        .unwrap();
    assert!(serving(&s, &vm_id).await);

    s.begin_draining();

    released(&s, &vm_id).await;
}

#[tokio::test]
async fn only_the_tunnel_serves_vm_ingress() {
    use tower::ServiceExt as _;
    let dir = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(dir.path(), backend.clone());
    let vm_id = stalled_guest_port(&s, &backend).await;
    let local = super::router(s.clone(), None)
        .oneshot(port_request(&vm_id))
        .await
        .unwrap();
    assert_eq!(local.status(), axum::http::StatusCode::NOT_FOUND);
    assert!(!serving(&s, &vm_id).await);
    let tunnel = super::tunnel_router(s)
        .oneshot(port_request(&vm_id))
        .await
        .unwrap();
    assert_eq!(tunnel.status(), axum::http::StatusCode::OK);
}

#[tokio::test]
async fn a_caller_no_control_plane_names_is_always_anonymous() {
    let dir = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app(dir.path(), backend.clone());
    let vm_id = stalled_guest_port(&s, &backend).await;
    let mut unnamed = port_request(&vm_id);
    unnamed.headers_mut().remove("blast-caller");
    let refused = super::inbound::relay(&s, unnamed).await.unwrap();
    assert_eq!(refused.status(), axum::http::StatusCode::UNAUTHORIZED);
    assert!(!serving(&s, &vm_id).await);
    let network = serde_json::from_value(serde_json::json!({"rules": {"r": {
        "type": "outbound", "priority": 1, "action": "deny"}}}))
    .unwrap();
    s.networks
        .adopt(
            &vm_id,
            crate::network::VmNetwork {
                network,
                ..crate::network::VmNetwork::default()
            },
        )
        .await
        .unwrap();

    let mut unnamed = port_request(&vm_id);
    unnamed.headers_mut().remove("blast-caller");
    let unnamed = super::inbound::relay(&s, unnamed).await.unwrap();
    let mut owner = port_request(&vm_id);
    owner
        .headers_mut()
        .insert("blast-caller", "owner".parse().unwrap());
    let named = super::inbound::relay(&s, owner).await.unwrap();

    assert_eq!(unnamed.status(), axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(named.status(), axum::http::StatusCode::OK);
}

/// What the decider answers a flow of the machine with `token` to `dst`.
async fn decided(address: &str, token: &str, dst: &str) -> u8 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dst: std::net::SocketAddrV4 = dst.parse().unwrap();
    let mut prelude = b"SMOLMEG2".to_vec();
    prelude.extend(hex::decode(token).unwrap());
    prelude.extend([1; 16]);
    prelude.extend([0; 16]);
    prelude.push(4);
    prelude.extend(dst.port().to_be_bytes());
    prelude.extend(dst.ip().octets());
    prelude.extend(0u16.to_be_bytes());
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(&prelude).await.unwrap();
    let mut decision = [0u8; 1];
    stream.read_exact(&mut decision).await.unwrap();
    decision[0]
}

#[tokio::test]
async fn a_vms_flows_are_decided_by_the_rules_it_has_when_they_open() {
    use axum::{
        extract::{Path as UrlPath, State},
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        Json,
    };
    let dir = tempfile::tempdir().unwrap();
    let mut s = app(dir.path(), Arc::default());
    let (binding, listener) = crate::network::decider::EgressBinding::bind(dir.path()).unwrap();
    s.egress = Some(binding.clone());
    tokio::spawn(crate::network::decider::serve(listener, s.clone()));
    let vm_id = add_source(&s, Some(VmHandle { id: "m1".into() })).await;
    let (address, token) = binding.launch("m1").unwrap();

    assert_eq!(decided(&address, &token, "198.51.100.1:443").await, 0);
    assert_eq!(decided(&address, &token, "169.254.169.254:80").await, 1);

    let rules = |revision| {
        serde_json::from_value::<crate::network::Network>(serde_json::json!({
            "rules": {"api": {"type": "outbound", "priority": 1,
                "match": {"ips": ["192.0.2.0/24"], "ports": [443]}, "action": "allow"}},
            "revision": revision
        }))
        .unwrap()
    };
    let written = super::network::put_network(
        State(s.clone()),
        UrlPath(vm_id.clone()),
        HeaderMap::new(),
        Json(rules(41)),
    )
    .await
    .unwrap();
    assert_eq!(written.revision, 1);
    assert_eq!(decided(&address, &token, "192.0.2.7:443").await, 0);
    assert_eq!(decided(&address, &token, "192.0.2.7:80").await, 1);
    assert_eq!(decided(&address, &token, "198.51.100.1:443").await, 1);

    let mut stale = HeaderMap::new();
    stale.insert("if-match", "0".parse().unwrap());
    let refused = super::network::put_network(
        State(s.clone()),
        UrlPath(vm_id.clone()),
        stale,
        Json(rules(0)),
    )
    .await
    .unwrap_err();
    assert_eq!(
        refused.into_response().status(),
        StatusCode::PRECONDITION_FAILED
    );

    let unknown = binding.launch("m2").unwrap().1;
    binding.forget("m2");
    let mut stream = tokio::net::TcpStream::connect(&address).await.unwrap();
    let mut prelude = b"SMOLMEG2".to_vec();
    prelude.extend(hex::decode(unknown).unwrap());
    prelude.extend([0u8; 35]);
    tokio::io::AsyncWriteExt::write_all(&mut stream, &prelude)
        .await
        .unwrap();
    let mut answer = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut answer)
        .await
        .unwrap();
    assert!(
        answer.is_empty(),
        "a flow with an unknown token is never answered"
    );
}

/// Reads one whole answer, which starts with `status` and ends with `body`.
async fn answered(client: &mut tokio::net::TcpStream, status: &str, body: &str) {
    use tokio::io::AsyncReadExt;
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&answer).ends_with(body) {
        let n = client.read(&mut buf).await.unwrap();
        assert_ne!(n, 0, "closed after {}", String::from_utf8_lossy(&answer));
        answer.extend_from_slice(&buf[..n]);
    }
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with(status), "{answer}");
}

#[tokio::test]
#[allow(clippy::literal_string_with_formatting_args)]
async fn an_intercepted_request_is_decided_and_rewritten_by_the_rules() {
    use tokio::io::AsyncWriteExt;
    // The upstream answers with the authorization it was sent, at an address
    // its name (`localhost`) resolves to.
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = upstream.accept().await.unwrap();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    |request: hyper::Request<hyper::body::Incoming>| async move {
                        let seen = request
                            .headers()
                            .get("authorization")
                            .map_or("none", |v| v.to_str().unwrap())
                            .to_owned();
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from(seen)),
                        ))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let s = app(dir.path(), Arc::default());
    let vm_id = add_source(&s, None).await;
    let network: crate::network::Network = serde_json::from_value(serde_json::json!({
        "rules": {
            "blocked": {"type": "outbound", "priority": 3,
                "match": {"paths": ["/blocked", "/blocked/*"]}, "action": "deny"},
            "key": {"type": "outbound", "priority": 2,
                "match": {"hosts": ["localhost"], "methods": ["POST"]},
                "action": {"rewrite": {"headers": {"authorization": "Bearer ${secret:KEY}"},
                    "remove_headers": ["x-drop"]}}},
            "localhost": {"type": "outbound", "priority": 1,
                "match": {"hosts": ["localhost"]}, "action": "allow"}
        },
        "secrets": {"KEY": "injected"}
    }))
    .unwrap();
    s.networks
        .adopt(
            &vm_id,
            crate::network::VmNetwork {
                network,
                ..crate::network::VmNetwork::default()
            },
        )
        .await
        .unwrap();

    let guest = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(guest.local_addr().unwrap())
        .await
        .unwrap();
    let (taken, _) = guest.accept().await.unwrap();
    let first = b"POST /v1/chat HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer guest\r\ncontent-length: 0\r\n\r\n";
    tokio::spawn(crate::network::intercept::serve(
        s.clone(),
        vm_id,
        taken,
        first.to_vec(),
        destination,
        (false, Some("localhost".into())),
    ));
    answered(&mut client, "HTTP/1.1 200", "Bearer injected").await;
    client
        .write_all(
            b"GET /v1/models HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer guest\r\n\r\n",
        )
        .await
        .unwrap();
    answered(&mut client, "HTTP/1.1 200", "Bearer guest").await;
    client
        .write_all(b"GET /blocked/x HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .unwrap();
    answered(
        &mut client,
        "HTTP/1.1 403",
        crate::network::intercept::REFUSED_BODY,
    )
    .await;
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: other.example.test\r\n\r\n")
        .await
        .unwrap();
    answered(
        &mut client,
        "HTTP/1.1 403",
        crate::network::intercept::REFUSED_BODY,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_is_recorded_with_what_it_was_forked_from() {
    let data = tempfile::tempdir().unwrap();
    let s = app(data.path(), Arc::new(SlowBackend::default()));
    let source = add_source(&s, Some(VmHandle { id: "src".into() })).await;
    let fork = |request: ForkRequest| {
        let s = s.clone();
        async move { handle_fork(&s, None, request).await.unwrap().vm_id }
    };

    let of_vm = fork(ForkRequest {
        source_vm_id: Some(source.clone()),
        ..ForkRequest::default()
    })
    .await;
    let of_image = fork(ForkRequest {
        image: Some("alpine:3.20".into()),
        ..ForkRequest::default()
    })
    .await;

    assert!(s.records.flush(Duration::from_secs(5)).await);
    let events = std::fs::read_to_string(data.path().join("control-plane/events.jsonl")).unwrap();
    let source_of = |vm_id: &str| {
        events
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["action"] == "fork" && event["vm_id"] == vm_id)
            .map(|event| event["source_vm_id"].clone())
    };
    assert_eq!(
        source_of(&of_vm),
        Some(serde_json::json!(source)),
        "{events}"
    );
    assert_eq!(
        source_of(&of_image),
        Some(serde_json::json!("alpine:3.20")),
        "{events}"
    );
}

#[tokio::test]
async fn a_session_refuses_a_variable_no_run_could_start_with() {
    let data = tempfile::tempdir().unwrap();
    let s = app(data.path(), Arc::default());
    let vm_id = add_source(&s, None).await;
    let open = |env: serde_json::Value| {
        super::runs::post_session(
            axum::extract::State(s.clone()),
            axum::extract::Path(vm_id.clone()),
            axum::Json(serde_json::from_value(serde_json::json!({ "env": env })).unwrap()),
        )
    };

    for env in [
        serde_json::json!({"A": "x\0y"}),
        serde_json::json!({"A\0B": "x"}),
    ] {
        let refused = open(env.clone()).await.unwrap_err();
        assert_eq!(
            refused.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "{env}"
        );
    }
    assert_eq!(
        s.store.get(&vm_id).await.unwrap().client_sessions().count(),
        0
    );
    assert!(open(serde_json::json!({"A-B": "x"})).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whole_network_may_not_name_a_secret_it_lacks() {
    let data = tempfile::tempdir().unwrap();
    let s = app(data.path(), Arc::new(SlowBackend::default()));
    let vm_id = add_source(&s, Some(VmHandle { id: "src".into() })).await;
    let network = |secrets: serde_json::Value| -> crate::network::Network {
        serde_json::from_value(serde_json::json!({
            "rules": {"r": {"type": "inbound", "priority": 1, "action": "allow",
                "match": {"ports": [80], "headers": {"x-token": ["${secret:S}"]}}}},
            "secrets": secrets,
        }))
        .unwrap()
    };
    let put = |network| {
        super::network::put_network(
            axum::extract::State(s.clone()),
            axum::extract::Path(vm_id.clone()),
            axum::http::HeaderMap::new(),
            axum::Json(network),
        )
    };
    let fork = |network| {
        let request = ForkRequest {
            source_vm_id: Some(vm_id.clone()),
            network: Some(network),
            ..ForkRequest::default()
        };
        handle_fork(&s, None, request)
    };

    let lacking = network(serde_json::json!({}));
    for refused in [
        put(lacking.clone()).await.unwrap_err(),
        fork(lacking).await.unwrap_err(),
    ] {
        assert_eq!(refused.status(), axum::http::StatusCode::BAD_REQUEST);
    }
    assert!(s.networks.rules(&vm_id).await.rules.is_empty());

    let holding = network(serde_json::json!({"S": "s"}));
    assert!(put(holding.clone()).await.is_ok());
    assert!(fork(holding).await.is_ok());
}

/// A worker whose pool holds `vms` of `add_source`'s VMs, reclaiming memory
/// when it runs short.
fn app_with_room_for(data: &Path, backend: Arc<SlowBackend>, vms: u64) -> AppState {
    let mut s = app(data, backend);
    s.total_resources.memory_mib = 256 * vms;
    crate::lifecycle::spawn(&s.config.lifecycle, &s);
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fork_waiting_for_room_can_be_given_its_sources() {
    let data = tempfile::tempdir().unwrap();
    let s = app_with_room_for(data.path(), Arc::new(SlowBackend::default()), 2);
    let source = running_vm(&s).await;
    let other = running_vm(&s).await;
    s.store.mark_busy(&other).await;

    // Only the source is idle, so only its room can become the fork's.
    tokio::time::timeout(Duration::from_secs(10), fork_from(&s, &source))
        .await
        .expect("the fork never got room")
        .unwrap();

    let source = s.store.get(&source).await.unwrap();
    assert_eq!(source.state, VmState::Suspended);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_vm_is_still_running_when_its_first_command_arrives() {
    let data = tempfile::tempdir().unwrap();
    let backend = Arc::new(SlowBackend::default());
    let s = app_with_room_for(data.path(), backend.clone(), 1);
    let first = running_vm(&s).await;
    // Other requests keep asking for room while these forks run.
    let store = s.store.clone();
    tokio::spawn(async move {
        loop {
            store.request_admission_pass();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    // The first VM's room goes to a fork, and then a second fork wants it.
    let forks: Vec<_> = (0..2)
        .map(|_| {
            let s = s.clone();
            tokio::spawn(async move {
                let request = ForkRequest {
                    image: Some("test".into()),
                    resources: serde_json::from_value(serde_json::json!({ "memory_mib": 256 }))
                        .unwrap(),
                    ..ForkRequest::default()
                };
                let vm = handle_fork(&s, None, request).await.unwrap();
                let forked = s.store.get(&vm.vm_id).await.unwrap().handle.unwrap();
                // What a request takes to arrive.
                tokio::time::sleep(Duration::from_millis(500)).await;
                let run = run_body(serde_json::json!({ "command": "echo hi" }));
                let _ = handle_run(&s, &vm.vm_id, run, None).await.unwrap();
                let ran = s.store.get(&vm.vm_id).await.unwrap().handle.unwrap();
                assert_eq!(forked.id, ran.id, "suspended before its first command");
            })
        })
        .collect();
    for fork in forks {
        tokio::time::timeout(Duration::from_secs(30), fork)
            .await
            .expect("a fork never got room")
            .unwrap();
    }
    assert_eq!(s.store.get(&first).await.unwrap().state, VmState::Suspended);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_vm_ends_its_wait_for_room() {
    let data = tempfile::tempdir().unwrap();
    let s = app_with_room_for(data.path(), Arc::new(SlowBackend::default()), 1);
    let other = running_vm(&s).await;
    s.store.mark_busy(&other).await;
    let vm_id = add_source(&s, None).await;
    write_local_snapshot(&s, &vm_id).await;
    let waiting = {
        let (s, vm_id) = (s.clone(), vm_id.clone());
        tokio::spawn(async move { handle_run(&s, &vm_id, run_request(300), None).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;

    let deleted = tokio::time::timeout(
        Duration::from_secs(5),
        delete_vm(
            axum::extract::State(s.clone()),
            axum::extract::Path(vm_id.clone()),
        ),
    )
    .await
    .expect("the delete waited for the run");

    assert!(deleted.unwrap().0.deleted);
    assert_eq!(
        waiting.await.unwrap().unwrap_err().status(),
        axum::http::StatusCode::NOT_FOUND
    );
}
