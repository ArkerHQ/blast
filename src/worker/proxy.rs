//! The HTTP proxy a worker's tunnel reaches its control plane through, read
//! from the `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` variables the
//! heartbeat's HTTP client also reads.

use std::fmt::Write as _;

use anyhow::{bail, Context as _, Result};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::http::Uri;

/// The proxy for a connection to `target` (a `ws://` or `wss://` URL), if the
/// environment names one and `NO_PROXY` does not exempt the host.
pub fn for_target(target: &Uri) -> Option<Uri> {
    from(target, |name| {
        std::env::var(name)
            .or_else(|_| std::env::var(name.to_ascii_lowercase()))
            .ok()
            .filter(|value| !value.trim().is_empty())
    })
}

fn from(target: &Uri, var: impl Fn(&str) -> Option<String>) -> Option<Uri> {
    // Plaintext is allowed only on loopback and must never leave the host.
    if target.scheme_str() == Some("ws") {
        return None;
    }
    let host = target.host()?;
    if var("NO_PROXY").is_some_and(|list| exempts(&list, host)) {
        return None;
    }
    let name = if target.scheme_str() == Some("wss") {
        "HTTPS_PROXY"
    } else {
        "HTTP_PROXY"
    };
    let proxy = var(name).or_else(|| var("ALL_PROXY"))?;
    let proxy = if proxy.contains("://") {
        proxy
    } else {
        format!("http://{proxy}")
    };
    proxy.parse().ok()
}

/// `NO_PROXY` matches addresses, CIDRs, `*`, or domain suffixes.
fn exempts(list: &str, host: &str) -> bool {
    let host = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let address = host.parse::<std::net::IpAddr>().ok();
    list.split(',')
        .map(|entry| entry.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|entry| !entry.is_empty())
        .any(|entry| {
            if let Some(network) = crate::network::spec::Cidr::parse(&entry) {
                return address.is_some_and(|ip| network.contains(ip));
            }
            let entry = entry.strip_prefix('[').map_or_else(
                || entry.split(':').next().unwrap_or_default(),
                |rest| rest.split_once(']').map_or(rest, |(host, _)| host),
            );
            entry == "*"
                || host == entry
                || host
                    .strip_suffix(entry)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
}

/// A TCP stream to `host:port` through `proxy`'s `CONNECT`.
pub async fn connect(proxy: &Uri, host: &str, port: u16) -> Result<TcpStream> {
    if proxy.scheme_str().is_some_and(|scheme| scheme != "http") {
        bail!("only an http:// proxy is supported");
    }
    let proxy_host = proxy
        .host()
        .context("proxy url names no host")?
        .trim_matches(['[', ']']);
    let proxy_port = proxy.port_u16().unwrap_or(80);
    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .with_context(|| format!("connect to proxy {proxy_host}:{proxy_port}"))?;
    let mut request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some(credentials) = proxy
        .authority()
        .and_then(|authority| authority.as_str().rsplit_once('@'))
        .map(|(userinfo, _)| userinfo)
    {
        let credentials = urlencoding::decode(credentials).context("proxy credentials")?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes());
        let _ = write!(request, "Proxy-Authorization: Basic {encoded}\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    let status = read_head(&mut stream).await?;
    if !status.starts_with("HTTP/1.1 200") && !status.starts_with("HTTP/1.0 200") {
        bail!("proxy refused CONNECT: {status}");
    }
    Ok(stream)
}

/// The proxy's answer head, read a byte at a time so nothing after it (the
/// first bytes of the TLS handshake) is consumed. Returns its status line.
async fn read_head(stream: &mut TcpStream) -> Result<String> {
    const MAX_HEAD: usize = 16 * 1024;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD {
            bail!("proxy answer head exceeds {MAX_HEAD} bytes");
        }
        let byte = stream
            .read_u8()
            .await
            .context("proxy closed during CONNECT")?;
        head.push(byte);
    }
    let head = String::from_utf8_lossy(&head);
    Ok(head.lines().next().unwrap_or_default().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy_for(target: &str, vars: &[(&str, &str)]) -> Option<String> {
        let target: Uri = target.parse().unwrap();
        from(&target, |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
        .map(|uri| uri.to_string())
    }

    #[test]
    fn a_secure_tunnel_takes_the_https_proxy() {
        let vars = [
            ("HTTPS_PROXY", "proxy.corp:3128"),
            ("HTTP_PROXY", "other:1"),
        ];
        assert_eq!(
            proxy_for("wss://cp.example.com/tunnel", &vars).as_deref(),
            Some("http://proxy.corp:3128/")
        );
        assert_eq!(proxy_for("ws://127.0.0.1/tunnel", &vars).as_deref(), None);
    }

    #[test]
    fn no_proxy_exempts_a_host_by_name_or_domain() {
        let with = |no_proxy| {
            proxy_for(
                "wss://api.example.com/tunnel",
                &[("HTTPS_PROXY", "http://p:1"), ("NO_PROXY", no_proxy)],
            )
        };
        assert_eq!(with("example.com"), None);
        assert_eq!(with(".example.com"), None);
        assert_eq!(with("localhost, *"), None);
        assert_eq!(with("api.example.com:443"), None);
        assert!(with("notexample.com").is_some());
        assert!(with("other.com").is_some());
    }

    #[test]
    fn private_networks_and_ipv6_bypass_the_proxy_only_when_named() {
        let vars = [
            ("HTTPS_PROXY", "http://proxy.corp:3128"),
            ("NO_PROXY", "100.64.0.0/10,10.0.0.0/8,fd00::/8,[::1]"),
        ];
        for target in [
            "wss://100.100.100.100/tunnel",
            "wss://10.1.2.3/tunnel",
            "wss://[fd00::123]/tunnel",
            "wss://[::1]/tunnel",
        ] {
            assert_eq!(proxy_for(target, &vars), None, "{target}");
        }
        for target in ["wss://192.0.2.1/tunnel", "wss://[2001:db8::1]/tunnel"] {
            assert!(proxy_for(target, &vars).is_some(), "{target}");
        }
    }

    #[test]
    fn no_proxy_variable_means_a_direct_connection() {
        assert_eq!(proxy_for("wss://cp.example.com/tunnel", &[]), None);
    }
}
