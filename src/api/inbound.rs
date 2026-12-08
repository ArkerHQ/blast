//! Requests to a VM's ports.
//!
//! The control plane forwards each one over the tunnel to
//! `/inbound/{vm_id}/{port}` followed by the request's own path and query,
//! once it has decided that the caller may reach the VM and has removed the
//! caller's credentials. It sets `X-Forwarded-For` to the caller's address
//! alone, replacing whatever the caller sent, so inbound rules on addresses
//! read it as the caller's, and sets [`CALLER_HEADER`] to who the caller is,
//! so the VM's inbound rules can open a port to its owner alone. This worker
//! starts the VM if it is not running, keeps it from being paused or suspended
//! for as long as the request, or the connection it upgrades to, lasts, and
//! relays the request over HTTP/1.1 to the port on the guest's own loopback,
//! or under mediated egress to the port on the guest's own address.
//! A VM serving requests and running nothing stays idle to the control plane. The guest's answer goes back as
//! the guest gave it, errors included: only a request that nothing in the
//! guest accepted is answered here, as `port_not_listening`. A drain ends
//! every such request, an open WebSocket included.
//!
//! They are served on the tunnel alone, ahead of the API and outside its error
//! envelope, which would otherwise rewrite a guest's own error responses.

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri, Version},
    middleware::Next,
    response::Response,
};
use futures::StreamExt;
use http_body_util::{BodyStream, StreamBody};
use hyper_util::rt::TokioIo;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::{
    error::ApiError,
    handlers::{begin_mutation, ensure_running_handle, find_vm, lock_vm, AppState},
};
use crate::{
    backend::VmHandle,
    network::spec::{Caller, InboundRequest},
    store::Store,
};

const PREFIX: &str = "/inbound/";

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Serves the requests under [`PREFIX`] and passes every other one on.
pub async fn route(State(s): State<AppState>, req: Request, next: Next) -> Response {
    if !req.uri().path().starts_with(PREFIX) {
        return next.run(req).await;
    }
    let method = req.method().clone();
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .map_or_else(|| format!("req_{}", ulid::Ulid::new()), str::to_owned);
    match relay(&s, req).await {
        Ok(response) => response,
        Err(error) => error.render(&method, &request_id),
    }
}

/// The VM, the port and the guest's request target of an inbound request.
fn target(uri: &Uri) -> Option<(String, u16, String)> {
    let rest = uri.path().strip_prefix(PREFIX)?;
    let (vm_id, rest) = rest.split_once('/')?;
    let (port, path) = rest
        .split_once('/')
        .map_or((rest, ""), |(port, path)| (port, path));
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    let target = uri
        .query()
        .map_or_else(|| format!("/{path}"), |query| format!("/{path}?{query}"));
    Some((vm_id.to_owned(), port, target))
}

pub(super) async fn relay(s: &AppState, mut req: Request) -> Result<Response, ApiError> {
    let (vm_id, port, guest_target) =
        target(req.uri()).ok_or_else(|| ApiError::not_found("route"))?;
    if let Some(refused) = refusal(s, &vm_id, port, req.headers()).await? {
        return Ok(refused);
    }
    req.headers_mut().remove(CALLER_HEADER);
    // Starting a VM runs to its end even if the caller goes away meanwhile,
    // or the VM would be left half started and marked serving for good.
    let started = tokio::spawn(Serving::start(s.clone(), vm_id.clone()));
    let serving = started
        .await
        .unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()))?;
    let stream = s
        .backend
        .connect_port(&serving.handle, port)
        .await
        .map_err(|error| {
            tracing::warn!(vm_id, port, err = %format!("{error:#}"), "reaching a guest port failed");
            ApiError::unavailable(format!("the VM's port {port} could not be reached"))
        })?;

    *req.uri_mut() = guest_target
        .parse()
        .map_err(|_| ApiError::bad_request("invalid request target"))?;
    // The guest hop is HTTP/1.1 whatever the caller spoke.
    *req.version_mut() = Version::HTTP_11;
    set_guest_host(req.headers_mut(), port);
    let upgrade = is_upgrade(req.headers());
    let caller_upgraded = upgrade.then(|| hyper::upgrade::on(&mut req));

    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| ApiError::unavailable(format!("the VM's port {port}: {error}")))?;
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(err = %error, "guest connection ended");
        }
    });
    let mut response = sender.send_request(req).await.map_err(|error| {
        if error.is_incomplete_message() || error.is_closed() || error.is_canceled() {
            port_not_listening(&vm_id, port)
        } else {
            ApiError::unavailable(format!(
                "the request to the VM's port {port} failed: {error}"
            ))
        }
    })?;

    // Only this worker's own refusals carry it.
    response
        .headers_mut()
        .remove(super::network::REFUSAL_HEADER);
    let ends = s.serving_ends.clone();
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(caller_upgraded) = caller_upgraded {
            let guest_upgraded = hyper::upgrade::on(&mut response);
            tokio::spawn(splice(caller_upgraded, guest_upgraded, ends, serving));
            return Ok(response.map(|_| Body::empty()));
        }
    }
    // The VM is held up until the guest's whole answer is sent or dropped,
    // or a drain, which a caller that stopped reading cannot hold back; a
    // drain cuts the answer short as an error so the caller sees it was cut.
    let (sent, body_ended) = oneshot::channel::<()>();
    tokio::spawn(hold(serving, ends.clone(), sent));
    Ok(response.map(|body| {
        let cut = ends.clone();
        let frames = BodyStream::new(body)
            .map(move |frame| {
                let _body_ended = &body_ended;
                frame.map_err(BoxError::from)
            })
            .take_until(ends.cancelled_owned())
            .chain(
                futures::stream::once(async move { cut.is_cancelled() }).filter_map(
                    |cut| async move { cut.then(|| Err(BoxError::from("the worker is draining"))) },
                ),
            );
        Body::new(StreamBody::new(frames))
    }))
}

/// The VM's inbound rules' answer to a request to `port`, when they refuse
/// it: decided on the VM's state as the request finds it, before anything
/// starts the VM.
async fn refusal(
    s: &AppState,
    vm_id: &str,
    port: u16,
    headers: &HeaderMap,
) -> Result<Option<Response>, ApiError> {
    let rules = s.networks.rules(vm_id).await;
    let caller =
        match headers.get(CALLER_HEADER) {
            None => None,
            Some(value) => Some(value.to_str().ok().and_then(Caller::parse).ok_or_else(|| {
                ApiError::bad_request(format!("{CALLER_HEADER} is not a caller"))
            })?),
        };
    if caller.is_none() && rules.rules.is_empty() {
        return Ok(None);
    }
    // `vm_state` is the VM's API state.
    let running = super::handlers::api_state_str(&find_vm(s, vm_id).await?) == "running";
    let ip = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .and_then(|ip| ip.trim().parse().ok());
    Ok(super::network::inbound_refusal(rules.decide_inbound(
        &InboundRequest {
            port,
            // A caller no control plane names reaches only what anyone may.
            caller: caller.unwrap_or(Caller::Anonymous),
            ip,
            running,
            headers,
        },
    )))
}

/// Who the control plane says sent a request ([`Caller`]): `owner`,
/// `foreign` or `anonymous`. It removes any copy the caller sent.
pub const CALLER_HEADER: &str = "blast-caller";

/// Keeps `serving` until a drain begins or the answer it holds the VM up
/// for is gone.
async fn hold(serving: Serving, ends: CancellationToken, mut sent: oneshot::Sender<()>) {
    tokio::select! {
        () = ends.cancelled() => {}
        () = sent.closed() => {}
    }
    drop(serving);
}

/// The guest's `Host` is the public host the caller asked for, so its
/// redirects and virtual hosts name it; without one, the guest's own address.
fn set_guest_host(headers: &mut HeaderMap, port: u16) {
    let host = headers
        .get("x-forwarded-host")
        .cloned()
        .or_else(|| HeaderValue::from_str(&format!("127.0.0.1:{port}")).ok());
    if let Some(host) = host {
        headers.insert(header::HOST, host);
    }
}

fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && headers.get_all(header::CONNECTION).iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            })
        })
}

async fn splice(
    caller: hyper::upgrade::OnUpgrade,
    guest: hyper::upgrade::OnUpgrade,
    ends: CancellationToken,
    _serving: Serving,
) {
    let (caller, guest) = match tokio::try_join!(caller, guest) {
        Ok(pair) => pair,
        Err(error) => {
            tracing::debug!(err = %error, "an upgrade to a guest port did not complete");
            return;
        }
    };
    let (mut caller, mut guest) = (TokioIo::new(caller), TokioIo::new(guest));
    tokio::select! {
        copied = tokio::io::copy_bidirectional(&mut caller, &mut guest) => {
            if let Err(error) = copied {
                tracing::debug!(err = %error, "an upgraded guest connection ended");
            }
        }
        () = ends.cancelled() => {}
    }
}

fn port_not_listening(vm_id: &str, port: u16) -> ApiError {
    ApiError::port_not_listening(
        vm_id,
        format!(
            "Nothing accepted a connection on port {port} inside VM {vm_id} (the guest closed \
             the connection before answering). The VM is running; start a server listening \
             on 127.0.0.1:{port} or 0.0.0.0:{port}."
        ),
    )
}

/// Holds a VM up while it serves a request: it is not paused or suspended
/// until this is dropped.
struct Serving {
    store: Store,
    vm_id: String,
    id: String,
    handle: VmHandle,
}

impl Serving {
    async fn start(s: AppState, vm_id: String) -> Result<Self, ApiError> {
        let _mutation = begin_mutation(&s).await?;
        let _vm = lock_vm(&s, &vm_id).await;
        find_vm(&s, &vm_id).await?;
        let id = s.store.mark_serving(&vm_id).await;
        match ensure_running_handle(&s, &vm_id).await {
            Ok(handle) => Ok(Self {
                store: s.store.clone(),
                vm_id,
                id,
                handle,
            }),
            Err(error) => {
                s.store.clear_busy(&vm_id, &id).await;
                Err(error)
            }
        }
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let store = self.store.clone();
        let (vm_id, id) = (
            std::mem::take(&mut self.vm_id),
            std::mem::take(&mut self.id),
        );
        tokio::spawn(async move { store.clear_busy(&vm_id, &id).await });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_target_is_the_path_after_the_vm_and_port_with_its_query() {
        let uri = |s: &str| s.parse::<Uri>().unwrap();
        assert_eq!(
            target(&uri("/inbound/vm1/8080/a/b?x=1&y")),
            Some(("vm1".into(), 8080, "/a/b?x=1&y".into()))
        );
        assert_eq!(
            target(&uri("/inbound/vm1/3000")),
            Some(("vm1".into(), 3000, "/".into()))
        );
        assert_eq!(
            target(&uri("/inbound/vm1/3000/")),
            Some(("vm1".into(), 3000, "/".into()))
        );
        assert_eq!(
            target(&uri("/inbound/vm1/3000?q")),
            Some(("vm1".into(), 3000, "/?q".into()))
        );
        for refused in [
            "/inbound/vm1/0/",
            "/inbound/vm1/x/",
            "/inbound/vm1",
            "/v1/vms",
        ] {
            assert_eq!(target(&uri(refused)), None, "{refused}");
        }
    }
}
