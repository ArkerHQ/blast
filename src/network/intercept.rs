//! Connections whose requests the VM's rules read: TLS is terminated with a
//! certificate the VM's CA signs (plaintext HTTP is read as it is), each
//! request is decided by the rules as they are when it arrives, and the
//! requests they allow go on to the destination the guest dialed, over TLS
//! verified for the name it asked for. The guest side speaks HTTP/1.1.

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use http_body_util::{Either, Full};
use hyper::{body::Incoming, header, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::Mutex,
};

use super::{
    decider::strip_port,
    spec::{self, Action, Connection},
};
use crate::api::handlers::AppState;

type GuestBody = Either<Incoming, Full<Bytes>>;

/// What a refused request is answered with.
pub const REFUSED_BODY: &str = "blocked by network policy\n";

/// The guest's connection, its first bytes (already read by the decider)
/// served before the rest.
struct Replayed {
    first: Bytes,
    stream: TcpStream,
}

impl AsyncRead for Replayed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.first.is_empty() {
            let n = self.first.len().min(buf.remaining());
            buf.put_slice(&self.first.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Replayed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Signs the name each TLS hello asks for.
#[derive(Debug)]
struct ByName(Arc<super::ca::Signer>);

impl rustls::server::ResolvesServerCert for ByName {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let name = hello.server_name()?;
        self.0
            .leaf(name)
            .inspect_err(|error| tracing::warn!(err = %format!("{error:#}"), "signing an intercepted name failed"))
            .ok()
    }
}

/// One intercepted connection of `vm_id`'s, to `destination`.
struct Upstream {
    vm_id: String,
    destination: SocketAddr,
    tls: bool,
    /// The name of the TLS hello, which every request on it must be for.
    hello_name: Option<String>,
    /// The connection the last request went out on, and the name it is for.
    sender: Mutex<Option<(String, hyper::client::conn::http1::SendRequest<Incoming>)>>,
}

/// Serves one taken-over connection: its TLS terminated when `tls`, read as
/// plaintext HTTP otherwise.
pub async fn serve(
    app: AppState,
    vm_id: String,
    stream: TcpStream,
    first: Vec<u8>,
    destination: SocketAddr,
    (tls, hello_name): (bool, Option<String>),
) {
    let guest = Replayed {
        first: Bytes::from(first),
        stream,
    };
    let upstream = Arc::new(Upstream {
        vm_id: vm_id.clone(),
        destination,
        tls,
        hello_name: hello_name.filter(|_| tls),
        sender: Mutex::new(None),
    });
    let served = if tls {
        let Some(signer) = app.networks.signer(&vm_id).await else {
            tracing::warn!(vm_id, "an intercepted connection of a VM without a CA");
            return;
        };
        let Ok(builder) = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions() else {
            return;
        };
        let mut config = builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(ByName(signer)));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        match tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(guest)
            .await
        {
            Ok(guest) => serve_http(app, upstream, guest).await,
            Err(error) => {
                tracing::debug!(vm_id, err = %error, "an intercepted TLS handshake failed");
                return;
            }
        }
    } else {
        serve_http(app, upstream, guest).await
    };
    if let Err(error) = served {
        tracing::debug!(vm_id, err = %error, "an intercepted connection ended");
    }
}

async fn serve_http<S>(app: AppState, upstream: Arc<Upstream>, guest: S) -> hyper::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |request| {
        let (app, upstream) = (app.clone(), upstream.clone());
        async move { Ok::<_, std::convert::Infallible>(handle(&app, &upstream, request).await) }
    });
    hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(guest), service)
        .with_upgrades()
        .await
}

fn answer(status: StatusCode, body: &'static str) -> Response<GuestBody> {
    let mut response = Response::new(Either::Right(Full::new(Bytes::from_static(
        body.as_bytes(),
    ))));
    *response.status_mut() = status;
    response
}

async fn handle(
    app: &AppState,
    upstream: &Upstream,
    mut request: Request<Incoming>,
) -> Response<GuestBody> {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(|value| strip_port(value).to_owned())
        .or_else(|| request.uri().host().map(str::to_owned))
        .or_else(|| upstream.hello_name.clone())
        .and_then(|host| spec::canonical_name(&host));
    let Some(host) = host else {
        return answer(StatusCode::BAD_REQUEST, "a request must name its host\n");
    };
    // A request on a TLS connection goes to the name the connection was
    // made for: another one would reach a host the rules did not decide.
    if upstream
        .hello_name
        .as_ref()
        .is_some_and(|name| *name != host)
    {
        return answer(
            StatusCode::MISDIRECTED_REQUEST,
            "the request's host is not the connection's\n",
        );
    }
    // An absolute-form target names its own authority, which a server
    // routes by: it must be the host the rules decide.
    if request
        .uri()
        .host()
        .is_some_and(|named| spec::canonical_name(named).as_deref() != Some(host.as_str()))
    {
        return answer(
            StatusCode::MISDIRECTED_REQUEST,
            "the request's target names another host\n",
        );
    }
    // The rules decide the path as servers read it, and upstream gets that
    // path, in origin form.
    let Some(target) = request
        .uri()
        .path_and_query()
        .and_then(|target| spec::canonical_path(target.as_str()))
        .and_then(|target| target.parse::<hyper::Uri>().ok())
    else {
        return answer(StatusCode::BAD_REQUEST, "the request path is ambiguous\n");
    };
    *request.uri_mut() = target;
    let rules = app.networks.rules(&upstream.vm_id).await;
    let resolved = app.resolver.resolve(rules.egress.exact_hosts()).await;
    let lookup = |name: &str| resolved.get(name).cloned().unwrap_or_default();
    let decided = rules.egress.decide_request(
        &Connection {
            ip: upstream.destination.ip(),
            port: upstream.destination.port(),
            name: Some(&host),
            resolved: &lookup,
        },
        &spec::Request {
            method: request.method().as_str(),
            path: request.uri().path(),
            headers: request.headers(),
        },
    );
    let action = decided.map_or(rules.egress.default, |rule| rule.action);
    if action == Action::Deny {
        return answer(StatusCode::FORBIDDEN, REFUSED_BODY);
    }
    // TLS proves the upstream is the host's; plaintext goes only to an
    // address the host resolves to.
    if !upstream.tls
        && decided.is_some_and(|rule| rule.hosts.is_some())
        && !app.resolver.pins(&host, upstream.destination.ip()).await
    {
        return answer(StatusCode::FORBIDDEN, REFUSED_BODY);
    }
    if let Some(http) = decided.and_then(|rule| rule.http.as_ref()) {
        let headers = request.headers_mut();
        for name in &http.remove_headers {
            headers.remove(name.as_str());
        }
        for (name, value) in &http.set_headers {
            if let (Ok(name), Ok(value)) = (
                header::HeaderName::from_bytes(name.as_bytes()),
                header::HeaderValue::from_str(value),
            ) {
                headers.insert(name, value);
            }
        }
    }
    match forward(upstream, &host, request).await {
        Ok(response) => response.map(Either::Left),
        Err(error) => {
            tracing::debug!(vm_id = %upstream.vm_id, err = %format!("{error:#}"), "an intercepted request failed upstream");
            answer(
                StatusCode::BAD_GATEWAY,
                "the upstream could not be reached\n",
            )
        }
    }
}

async fn forward(
    upstream: &Upstream,
    host: &str,
    mut request: Request<Incoming>,
) -> Result<Response<Incoming>> {
    // Only a WebSocket keeps HTTP's framing after the switch; another
    // protocol (`h2c`) would carry requests no rule decides.
    let upgrading = match request.headers().get(header::UPGRADE) {
        None => false,
        Some(protocol) if protocol.as_bytes().eq_ignore_ascii_case(b"websocket") => true,
        Some(_) => {
            request.headers_mut().remove(header::UPGRADE);
            false
        }
    };
    let guest_upgrade = upgrading.then(|| hyper::upgrade::on(&mut request));
    let mut held = upstream.sender.lock().await;
    let reusable = held
        .as_ref()
        .is_some_and(|(name, sender)| name == host && sender.is_ready());
    if !reusable || upgrading {
        *held = Some((
            host.to_owned(),
            connect(upstream.destination, upstream.tls, host).await?,
        ));
    }
    let (_, sender) = held.as_mut().expect("connected above");
    let mut response = sender.send_request(request).await?;
    if upgrading {
        // The connection is the upgraded stream's from now on.
        held.take();
    }
    drop(held);
    if let (Some(guest_upgrade), StatusCode::SWITCHING_PROTOCOLS) =
        (guest_upgrade, response.status())
    {
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            if let Ok((guest, upstream)) = tokio::try_join!(guest_upgrade, upstream_upgrade) {
                let (mut guest, mut upstream) = (TokioIo::new(guest), TokioIo::new(upstream));
                let _ = tokio::io::copy_bidirectional(&mut guest, &mut upstream).await;
            }
        });
    }
    Ok(response)
}

async fn connect(
    destination: SocketAddr,
    tls: bool,
    host: &str,
) -> Result<hyper::client::conn::http1::SendRequest<Incoming>> {
    let stream = TcpStream::connect(destination)
        .await
        .with_context(|| format!("connect {destination}"))?;
    if !tls {
        return handshake(stream).await;
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .with_context(|| format!("`{host}` is not a server name"))?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .with_context(|| format!("TLS to {host}"))?;
    handshake(stream).await
}

async fn handshake<S>(stream: S) -> Result<hyper::client::conn::http1::SendRequest<Incoming>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) =
        hyper::client::conn::http1::handshake::<_, Incoming>(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(err = %error, "an upstream connection ended");
        }
    });
    Ok(sender)
}
