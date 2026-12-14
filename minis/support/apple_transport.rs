//! App-scoped routing, not system proxy configuration. TLS remains end-to-end.
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{ClientBuilder, Proxy, Url};
use rootcause::prelude::*;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream};

pub const ANISETTE_HOSTS: &[&str] = &["new.ani.sidestore.io", "win.ani.sidestore.io",
    "mac-ani.jkcoxson.com", "ani.jkcoxson.com", "ani.iloader.app",
    "ani3.stikstore.app", "ani2.stikstore.app", "anisette.lillq.me"];

/// Exact hostnames from the policy verified by the host for this tunnel.
/// This only selects routes. It cannot configure an account or a server URL.
#[derive(Clone)]
pub struct ProxyDomains(Vec<String>);

impl ProxyDomains {
    pub fn parse(value: &str) -> Option<Self> {
        if value.len() > 3072 { return None; }
        let mut hosts = Vec::new();
        if !value.is_empty() {
            for host in value.split(',') {
                let labels: Vec<_> = host.split('.').collect();
                let suffix = *labels.last()?;
                if hosts.len() >= 32 || host.len() > 253 || labels.len() < 3
                    || suffix.len() < 2 || !suffix.bytes().all(|b| b.is_ascii_lowercase())
                    || matches!(suffix, "local" | "localhost" | "internal" | "home" | "arpa" | "onion")
                    || host.ends_with(".apple.com") || hosts.iter().any(|h| h == host)
                    || labels.iter().any(|part| part.is_empty() || part.len() > 63
                        || part.starts_with('-') || part.ends_with('-')
                        || !part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
                { return None; }
                hosts.push(host.to_owned());
            }
        }
        Some(Self(hosts))
    }

    pub fn allows(&self, host: &str, port: u16) -> bool {
        let host = host.to_ascii_lowercase();
        port == 443 && (host == "apple.com" || host.ends_with(".apple.com") || self.0.contains(&host))
    }
}

fn process_domains() -> Result<ProxyDomains, Report> {
    match std::env::var("HARBOR_ANISETTE_HOSTS") {
        Ok(value) => ProxyDomains::parse(&value).ok_or_else(|| report!("Invalid routing policy")),
        Err(std::env::VarError::NotPresent) => Ok(ProxyDomains(ANISETTE_HOSTS.iter().map(|s| s.to_string()).collect())),
        Err(_) => bail!("Invalid routing policy"),
    }
}

pub fn allows(host: &str, port: u16) -> bool {
    process_domains().is_ok_and(|p| p.allows(host, port))
}

#[derive(Clone)]
struct LocalProxy { domains: ProxyDomains, endpoint: Url, user: String, password: String, port: u16 }
fn local_proxy() -> Result<Option<LocalProxy>, Report> {
    match std::env::var("HARBOR_APPLE_PROXY") {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => bail!("Apple transport configuration unavailable"),
        Ok(value) => parse_proxy(&value).map(Some),
    }
}
fn parse_proxy(value: &str) -> Result<LocalProxy, Report> {
    let mut url = Url::parse(value).map_err(|_| report!("Apple transport configuration unavailable"))?;
    let user = url.username().to_string();
    let password = url.password().unwrap_or_default().to_string();
    let valid_secret = |v: &str| v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit());
    if url.scheme() != "http" || url.host_str() != Some("127.0.0.1") || url.port().is_none_or(|p| p < 1024)
        || url.path() != "/" || url.query().is_some() || url.fragment().is_some()
        || !valid_secret(&user) || !valid_secret(&password) { bail!("Apple transport configuration unavailable"); }
    let port = url.port().unwrap();
    let _ = url.set_username(""); let _ = url.set_password(None);
    Ok(LocalProxy { domains: process_domains()?, endpoint: url, user, password, port })
}

/// Fixed status only: prove the guest can reach the extension's listener,
/// without exposing its credentials or contacting an external destination.
pub async fn listener_status() -> &'static str {
    match local_proxy() {
        Ok(Some(proxy)) => match tokio::time::timeout(std::time::Duration::from_secs(3),
            TcpStream::connect(("127.0.0.1", proxy.port))).await {
            Ok(Ok(stream)) => { drop(stream); "proxy_ready" }
            _ => "proxy_unavailable",
        },
        Ok(None) => "proxy_missing",
        Err(_) => "proxy_invalid",
    }
}

pub fn client_builder() -> Result<ClientBuilder, Report> {
    Ok(builder_with_proxy(local_proxy()?))
}
fn builder_with_proxy(proxy: Option<LocalProxy>) -> ClientBuilder {
    // Explicitly disable environment/system proxies and implicit fallback.
    let builder = ClientBuilder::new().no_proxy();
    match proxy {
        None => builder,
        Some(proxy) => {
            let endpoint = proxy.endpoint.clone();
            let rule = Proxy::custom(move |url| {
                (url.scheme() == "https" && url.host_str().is_some_and(|h| proxy.domains.allows(h, url.port_or_known_default().unwrap_or(0))))
                    .then(|| endpoint.clone())
            }).basic_auth(&proxy.user, &proxy.password);
            builder.proxy(rule)
        }
    }
}

async fn connect_proxy(proxy: &LocalProxy, host: &str, port: u16) -> Result<TcpStream, Report> {
    if !proxy.domains.allows(host, port) { bail!("Destination is outside Apple transport policy"); }
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).await
        .map_err(|_| report!("Apple transport listener unavailable"))?;
    let auth = STANDARD.encode(format!("{}:{}", proxy.user, proxy.password));
    let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.map_err(|_| report!("Apple transport connection failed"))?;
    // Read only the CONNECT headers: do not consume TLS bytes or log responses.
    let mut response = Vec::new();
    loop {
        if response.len() >= 8192 { bail!("Apple transport response refused"); }
        let b = stream.read_u8().await.map_err(|_| report!("Apple transport connection failed"))?;
        response.push(b);
        if response.ends_with(b"\r\n\r\n") { break; }
    }
    let status = String::from_utf8_lossy(&response);
    let first = status.lines().next().unwrap_or_default();
    if !first.starts_with("HTTP/1.") || first.split_whitespace().nth(1) != Some("200") {
        bail!("Apple transport CONNECT refused");
    }
    Ok(stream)
}

pub async fn websocket(url: &str) -> Result<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>, Report> {
    let parsed = Url::parse(url).map_err(|_| report!("Invalid anisette transport URL"))?;
    if let Some(proxy) = local_proxy()? {
        let host = parsed.host_str().ok_or_else(|| report!("Invalid anisette transport host"))?;
        let port = parsed.port_or_known_default().unwrap_or(0);
        if parsed.scheme() != "wss" || !proxy.domains.allows(host, port) { bail!("Destination is outside Apple transport policy"); }
        let stream = connect_proxy(&proxy, host, port).await?;
        // The original tungstenite Rustls connector still authenticates the real server.
        let (ws, _) = tokio_tungstenite::client_async_tls_with_config(url, stream, None, None).await
            .map_err(|_| report!("Anisette secure WebSocket connection failed"))?;
        Ok(ws)
    } else {
        let (ws, _) = tokio_tungstenite::connect_async(url).await
            .map_err(|_| report!("Anisette secure WebSocket connection failed"))?;
        Ok(ws)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries_do_not_capture_local_or_unrelated_traffic() {
        for host in ["gsa.apple.com", "developerservices2.apple.com", "NEW.ANI.SIDESTORE.IO"] { assert!(allows(host, 443)); }
        for host in ["10.7.0.1", "127.0.0.1", "apple.com.evil.test", "notapple.com", "github.com", "sidestore.io"] { assert!(!allows(host, 443)); }
        assert!(!allows("gsa.apple.com", 80));
    }
    #[test]
    fn malformed_proxy_cannot_become_direct_traffic() {
        assert!(parse_proxy("http://127.0.0.1:1080").is_err());
        assert!(parse_proxy("http://secret@remote.test:1080").is_err());
        let valid = format!("http://{}:{}@127.0.0.1:1080", "a".repeat(32), "b".repeat(32));
        assert!(parse_proxy(&valid).is_ok());
        assert!(parse_proxy(&(valid + "?leak=true")).is_err());
    }
    #[tokio::test]
    async fn connect_passes_hostname_and_auth_without_resolving_target_locally() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = parse_proxy(&format!("http://{}:{}@127.0.0.1:{port}", "a".repeat(32), "b".repeat(32))).unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = vec![0; 1024]; let n = socket.read(&mut bytes).await.unwrap();
            let text = std::str::from_utf8(&bytes[..n]).unwrap();
            assert!(text.starts_with("CONNECT gsa.apple.com:443 HTTP/1.1\r\n"));
            assert!(text.contains("Proxy-Authorization: Basic "));
            socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
        });
        connect_proxy(&proxy, "gsa.apple.com", 443).await.unwrap(); server.await.unwrap();
    }
    #[tokio::test]
    async fn https_uses_connect_but_local_http_stays_direct_and_refusal_has_no_fallback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = parse_proxy(&format!("http://{}:{}@127.0.0.1:{port}", "a".repeat(32), "b".repeat(32))).unwrap();
        let server = tokio::spawn(async move {
            for (prefix, reply) in [("CONNECT gsa.apple.com:443 ", "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                ("GET /direct ", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = vec![0;4096]; let n = socket.read(&mut bytes).await.unwrap();
                let text = std::str::from_utf8(&bytes[..n]).unwrap();
                assert!(text.starts_with(prefix));
                if prefix.starts_with("CONNECT") { assert!(text.to_ascii_lowercase().contains("proxy-authorization: basic ")); }
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let client = builder_with_proxy(Some(proxy)).timeout(std::time::Duration::from_secs(2)).build().unwrap();
        assert!(client.get("https://gsa.apple.com/").send().await.is_err());
        assert_eq!(client.get(format!("http://127.0.0.1:{port}/direct")).send().await.unwrap().status().as_u16(),200);
        server.await.unwrap();
    }
}
