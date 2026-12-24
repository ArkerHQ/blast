//! `GET` and `PUT /vms/{vm_id}/network`: a VM's network rules
//! ([`crate::network::spec`]). A write replaces them whole and applies to the
//! running VM at once; `If-Match` with the revision last read refuses it if
//! another write came in between.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};

use super::{
    error::ApiError,
    handlers::{begin_mutation, ensure_running_handle, find_vm, lock_vm, AppState},
};
type ApiResult<T> = Result<Json<T>, ApiError>;

use crate::{
    backend::{Ended, Exec, Stdout},
    network::{
        self,
        policy::{Change, Refusal},
        spec, Conflict, Network, VmNetwork,
    },
};
use policy_match::MatchReading;

pub async fn get_network(
    State(s): State<AppState>,
    Path(vm_id): Path<String>,
) -> ApiResult<Network> {
    find_vm(&s, &vm_id).await?;
    Ok(Json(s.networks.rules(&vm_id).await))
}

pub async fn put_network(
    State(s): State<AppState>,
    Path(vm_id): Path<String>,
    headers: HeaderMap,
    Json(network): Json<Network>,
) -> ApiResult<Network> {
    let expected = headers
        .get(axum::http::header::IF_MATCH)
        .map(|value| {
            value
                .to_str()
                .ok()
                .map(|text| text.trim().trim_matches('"'))
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or_else(|| ApiError::bad_request("If-Match must be a revision"))
        })
        .transpose()?;
    let written = write_network(&s, &vm_id, expected, |held| {
        check_whole(&held.network, &network)?;
        Ok(network)
    })
    .await?;
    Ok(Json(written.network))
}

/// `GET /vms/{vm_id}/policies`: the VM's policy as the API's deprecated
/// `PolicyDoc`.
pub async fn get_policies(
    State(s): State<AppState>,
    Path(vm_id): Path<String>,
) -> ApiResult<serde_json::Value> {
    find_vm(&s, &vm_id).await?;
    Ok(Json(s.networks.rules(&vm_id).await.policy_doc()))
}

/// `PUT /vms/{vm_id}/policies`: replaces the VM's policy with the API's
/// deprecated `PolicyWriteRequest`.
pub async fn put_policies(
    State(s): State<AppState>,
    Path(vm_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<serde_json::Value> {
    let change = Change::parse_replacement(&body).map_err(policy_refusal)?;
    let written = change_policy(&s, &vm_id, &change, match_reading(&headers)?).await?;
    Ok(Json(written.network.policy_doc()))
}

/// How the control plane says a VM's hosts and paths match, sent as JSON
/// with each policy write and fork.
pub const READING_HEADER: &str = "blast-match-reading";

pub fn match_reading(headers: &HeaderMap) -> Result<Option<MatchReading>, ApiError> {
    headers
        .get(READING_HEADER)
        .map(|value| {
            serde_json::from_slice(value.as_bytes())
                .map_err(|_| ApiError::bad_request(format!("{READING_HEADER} is not a reading")))
        })
        .transpose()
}

/// Writes `change` over the VM's policy and applies the result at once.
pub async fn change_policy(
    s: &AppState,
    vm_id: &str,
    change: &Change,
    reading: Option<MatchReading>,
) -> Result<VmNetwork, ApiError> {
    write_network(s, vm_id, None, |held| {
        let mut network = change.apply(&held.network).map_err(policy_refusal)?;
        network.reading = reading.unwrap_or(network.reading);
        Ok(network)
    })
    .await
}

/// Refuses `network`, written whole over `held`, when one of its rules names a
/// secret it does not have.
fn check_whole(held: &Network, network: &Network) -> Result<(), ApiError> {
    Change::replacing_rules()
        .check_secrets(held, network)
        .map_err(policy_refusal)
}

/// [`check_whole`] for the network a fork brings in place of its source's.
pub async fn check_fork_network(
    s: &AppState,
    source_vm_id: Option<&str>,
    network: &Network,
) -> Result<(), ApiError> {
    let held = match source_vm_id {
        Some(source) => s.networks.rules(source).await,
        None => Network::default(),
    };
    check_whole(&held, network)
}

/// The network a fork asks for through the API: its source's, with the
/// policy change and reading it names. `None` when there is no change and
/// no network to read anew, so the fork keeps its source's as it is.
pub async fn fork_policy_network(
    s: &AppState,
    source_vm_id: Option<&str>,
    change: Option<Change>,
    reading: Option<MatchReading>,
) -> Result<Option<Network>, ApiError> {
    let held = match source_vm_id {
        Some(source) => s.networks.get(source).await.map(|held| held.network),
        None => None,
    };
    if change.is_none() && (held.is_none() || reading.is_none()) {
        return Ok(None);
    }
    let held = held.unwrap_or_default();
    let mut network = match change {
        Some(change) => change.apply(&held).map_err(policy_refusal)?,
        None => held,
    };
    network.reading = reading.unwrap_or(network.reading);
    Ok(Some(network))
}

pub fn policy_refusal(refusal: Refusal) -> ApiError {
    match refusal {
        Refusal::Invalid(message) => ApiError::bad_request_field("request", message),
        Refusal::Unsupported(field) => ApiError::unsupported(
            Some("network_policy"),
            format!("Network policy rules that use `{field}` are not available for VMs on BLAST workers"),
        ),
    }
}

/// Replaces a VM's network with what `make` makes of the one it holds, and
/// applies it to the running VM at once. `expected` is the revision the
/// write is for, when it names one.
async fn write_network(
    s: &AppState,
    vm_id: &str,
    expected: Option<u64>,
    make: impl FnOnce(&VmNetwork) -> Result<Network, ApiError>,
) -> Result<VmNetwork, ApiError> {
    let _mutation = begin_mutation(s).await?;
    let _vm = lock_vm(s, vm_id).await;
    find_vm(s, vm_id).await?;
    let held = s.networks.get(vm_id).await.unwrap_or_default();
    let network = make(&held)?;
    check(s, &network)?;
    // The names a running guest resolves change before the rules are kept,
    // so a machine that cannot take them refuses the write; a stopped one
    // takes them when it starts.
    let before = held.network.resolvable.clone();
    let after = network.resolvable.clone();
    let prepared = with_rules(held, network)?;
    let running = s.store.get(vm_id).await.and_then(|vm| vm.handle);
    if let Some(handle) = running.as_ref().filter(|_| before != after) {
        s.backend
            .restrict_dns(handle, after.as_deref())
            .await
            .map_err(|error| {
                ApiError::unsupported(
                    Some("network_policy"),
                    format!("the VM's lookups cannot be restricted while it runs: {error:#}"),
                )
            })?;
    }
    let written = match s.networks.put(vm_id, prepared, expected).await {
        Ok(written) => written,
        Err(refused) => {
            if let Some(handle) = running.as_ref().filter(|_| before != after) {
                if let Err(error) = s.backend.restrict_dns(handle, before.as_deref()).await {
                    tracing::warn!(
                        vm_id,
                        err = %format!("{error:#}"),
                        "restoring the VM's lookups after a refused write failed"
                    );
                }
            }
            return Err(conflict(refused));
        }
    };
    if untrusted_ca(&written).is_some() {
        tokio::spawn(trust_in_background(s.clone(), vm_id.to_owned()));
    }
    Ok(written)
}

/// Makes the guest trust the VM's CA once its rules read requests. A write
/// does not wait for it: the VM may have to start first, and until the guest
/// trusts the CA it refuses the connections the rules intercept, as it would
/// any server it does not trust. The VM is started as a run starts it, kept
/// from suspending while the guest is reached, and its lock is let go
/// meanwhile, so a write is not held up; the CA is noted trusted only if the
/// rules still name it. A VM that could not be started is tried again a few
/// times, as one waiting for capacity may be started later, and a command
/// started meanwhile has the guest trust it first ([`trust_before_command`]).
async fn trust_in_background(s: AppState, vm_id: String) {
    for wait in TRUST_RETRY_WAITS {
        match trust_once(&s, &vm_id).await {
            Ok(()) => return,
            Err(error) => {
                tracing::warn!(vm_id, err = ?error, "the guest could not be made to trust the VM's CA");
            }
        }
        tokio::time::sleep(wait).await;
    }
}

/// How long [`trust_in_background`] waits after each failed try.
const TRUST_RETRY_WAITS: [std::time::Duration; 3] = [
    std::time::Duration::from_secs(5),
    std::time::Duration::from_secs(30),
    std::time::Duration::from_secs(120),
];

async fn trust_once(s: &AppState, vm_id: &str) -> Result<(), ApiError> {
    let _mutation = begin_mutation(s).await?;
    let vm = lock_vm(s, vm_id).await;
    let Some(ca) = s
        .networks
        .get(vm_id)
        .await
        .as_ref()
        .and_then(untrusted_ca)
        .cloned()
    else {
        return Ok(());
    };
    let serving = s.store.mark_serving(vm_id).await;
    let handle = ensure_running_handle(s, vm_id).await;
    drop(vm);
    let trusted = match handle {
        Ok(handle) => run_trust(s, &handle, &ca).await,
        Err(error) => Err(error),
    };
    s.store.clear_busy(vm_id, &serving).await;
    trusted?;
    let _vm = lock_vm(s, vm_id).await;
    note_trusted(s, vm_id, &ca).await
}

/// Makes the guest trust the VM's CA, where its rules read requests and it
/// does not yet, before a command that may make such requests starts in it.
/// The caller holds the VM's lock and has it running.
pub async fn trust_before_command(
    s: &AppState,
    vm_id: &str,
    handle: &crate::backend::VmHandle,
) -> Result<(), ApiError> {
    let Some(ca) = s
        .networks
        .get(vm_id)
        .await
        .as_ref()
        .and_then(untrusted_ca)
        .cloned()
    else {
        return Ok(());
    };
    run_trust(s, handle, &ca).await?;
    note_trusted(s, vm_id, &ca).await
}

/// Notes that the guest trusts `ca`, if the VM's rules still name it. The
/// caller holds the VM's lock.
async fn note_trusted(s: &AppState, vm_id: &str, ca: &network::ca::CaPem) -> Result<(), ApiError> {
    let Some(mut held) = s.networks.get(vm_id).await else {
        return Ok(());
    };
    if held.ca.as_ref().is_some_and(|held| held.cert == ca.cert) && !held.ca_trusted {
        held.ca_trusted = true;
        s.networks
            .adopt(vm_id, held)
            .await
            .map_err(|error| ApiError::internal(format!("persist the VM's trusted CA: {error}")))?;
    }
    Ok(())
}

/// What a write or a fork is refused for: rules that cannot be applied as
/// written, or outbound rules on a backend that cannot apply them.
fn check(s: &AppState, network: &Network) -> Result<(), ApiError> {
    spec::validate(network).map_err(policy_refusal)?;
    if !network.allows_every_connection() && s.egress.is_none() {
        return Err(ApiError::unsupported(
            Some("network_policy"),
            "outbound rules need the smolvm backend with mediated_egress",
        ));
    }
    Ok(())
}

/// `held` with `network` for its rules, and a CA when they read requests.
fn with_rules(held: VmNetwork, network: Network) -> Result<VmNetwork, ApiError> {
    let mut prepared = VmNetwork { network, ..held };
    if prepared.network.intercepts() && prepared.ca.is_none() {
        prepared.ca = Some(network::ca::generate()?);
        prepared.ca_trusted = false;
    }
    Ok(prepared)
}

/// The CA a VM's guest must be made to trust before its rules apply.
fn untrusted_ca(network: &VmNetwork) -> Option<&network::ca::CaPem> {
    network
        .ca
        .as_ref()
        .filter(|_| network.network.intercepts() && !network.ca_trusted)
}

async fn run_trust(
    s: &AppState,
    handle: &crate::backend::VmHandle,
    ca: &network::ca::CaPem,
) -> Result<(), ApiError> {
    let command = network::ca::guest_trust_command(ca);
    let out = s
        .backend
        .run(handle, Exec::internal(&command, Stdout::Capture))
        .await?;
    if out.ended != Ended::Exited(0) {
        return Err(ApiError::internal(format!(
            "the guest could not be made to trust the VM's CA: {}",
            String::from_utf8_lossy(&out.stderr.bytes).trim()
        )));
    }
    Ok(())
}

fn conflict(conflict: Conflict) -> ApiError {
    match conflict {
        Conflict::Revision(current) => {
            ApiError::precondition_failed(format!("the VM's network is at revision {current}"))
        }
        Conflict::Storage(error) => {
            ApiError::internal(format!("persist the VM's network: {error}"))
        }
    }
}

/// An inbound request's answer when the VM's rules refuse it, marked so its
/// caller can tell it from the guest's own answers, which never carry
/// [`REFUSAL_HEADER`].
pub fn inbound_refusal(verdict: spec::InboundVerdict) -> Option<axum::response::Response> {
    use axum::response::IntoResponse;
    let (status, body) = match verdict {
        spec::InboundVerdict::Allow => return None,
        spec::InboundVerdict::RefusedForState => (
            StatusCode::CONFLICT,
            serde_json::json!({ "code": "invalid_state", "requirement": "running" }),
        ),
        spec::InboundVerdict::Refused => (
            StatusCode::FORBIDDEN,
            serde_json::json!({ "code": "forbidden" }),
        ),
        spec::InboundVerdict::Unauthenticated => (
            StatusCode::UNAUTHORIZED,
            serde_json::json!({ "code": "unauthorized" }),
        ),
        spec::InboundVerdict::Hidden => (
            StatusCode::NOT_FOUND,
            serde_json::json!({ "code": "not_found", "resource": "vm" }),
        ),
    };
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(REFUSAL_HEADER, axum::http::HeaderValue::from_static("1"));
    Some(response)
}

pub const REFUSAL_HEADER: &str = "blast-refusal";

/// A fork's network, kept before its machine starts so its first flow is
/// decided by it: the one the fork asks for, else its source's. Its guest is
/// made to trust its CA by [`after_fork`] where it does not already.
pub async fn before_fork(
    s: &AppState,
    vm_id: &str,
    source_vm_id: Option<&str>,
    requested: Option<Network>,
) -> Result<(), ApiError> {
    let inherited = match source_vm_id {
        Some(source) => s.networks.get(source).await.map(|held| held.inherited()),
        None => None,
    };
    let network = match requested {
        Some(mut network) => {
            check(s, &network)?;
            network.revision = 1;
            with_rules(inherited.unwrap_or_default(), network)?
        }
        None => match inherited {
            Some(held) => held,
            // The authenticated empty record distinguishes no rules from lost state.
            None if s.networks.encrypted() => VmNetwork::default(),
            None => return Ok(()),
        },
    };
    s.networks
        .adopt(vm_id, network)
        .await
        .map_err(|error| ApiError::internal(format!("persist the fork's network: {error}")))
}

/// Makes a new VM's guest trust its CA where its rules need it to.
pub async fn after_fork(
    s: &AppState,
    vm_id: &str,
    handle: &crate::backend::VmHandle,
) -> Result<(), ApiError> {
    trust_before_command(s, vm_id, handle).await
}
