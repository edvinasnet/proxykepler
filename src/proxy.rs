//! The proxy server: plain HTTP forwarding, CONNECT tunnels, HTTPS interception (MITM with
//! the local CA) and WebSocket pass-through. Every exchange is recorded in the [`Shared`] store.

use crate::ca::Ca;
use crate::settings::{Rule, RuleKind, Settings};
use crate::store::{BODY_CAP, Flow, Kind, Shared, State, append_capped};
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
use hyper::body::Body as _;
use hyper::body::{Frame, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

pub type Body = BoxBody<Bytes, std::io::Error>;

/// Host name that serves the CA certificate through the proxy (like a captive page).
pub const CERT_HOST: &str = "proxy.kepler";

pub struct Proxy {
    pub store: Shared,
    pub ca: Arc<Ca>,
    pub settings: Arc<RwLock<Settings>>,
    client: RwLock<(bool, reqwest::Client)>,
}

impl Proxy {
    pub fn new(store: Shared, ca: Arc<Ca>, settings: Arc<RwLock<Settings>>) -> Arc<Proxy> {
        let insecure = settings.read().unwrap().insecure_upstream;
        Arc::new(Proxy { store, ca, settings, client: RwLock::new((insecure, build_client(insecure))) })
    }

    fn settings(&self) -> Settings {
        self.settings.read().unwrap().clone()
    }

    /// Upstream HTTP client (rebuilt when the "insecure upstream" setting flips).
    pub fn client(&self) -> reqwest::Client {
        let insecure = self.settings.read().unwrap().insecure_upstream;
        {
            let c = self.client.read().unwrap();
            if c.0 == insecure {
                return c.1.clone();
            }
        }
        let c = build_client(insecure);
        *self.client.write().unwrap() = (insecure, c.clone());
        c
    }
}

fn build_client(insecure: bool) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_danger_accept_invalid_certs(insecure)
        .connect_timeout(std::time::Duration::from_secs(20))
        .pool_idle_timeout(std::time::Duration::from_secs(60))
        .build()
        .expect("http client")
}

/// Accepts connections until the task is aborted.
pub async fn serve(proxy: Arc<Proxy>, addr: SocketAddr) {
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            proxy.store.set_listen(String::new(), Some(format!("cannot listen on {addr}: {e}")));
            return;
        }
    };
    proxy.store.set_listen(format!("Listening on {addr}"), None);
    loop {
        let Ok((stream, peer)) = listener.accept().await else { continue };
        let _ = stream.set_nodelay(true);
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let proxy = proxy.clone();
                async move { Ok::<_, Infallible>(handle(proxy, req, peer).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .preserve_header_case(true)
                .title_case_headers(false)
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });
    }
}

/// Requests arriving at the proxy port itself (absolute-form URI or CONNECT).
async fn handle(proxy: Arc<Proxy>, req: Request<Incoming>, peer: SocketAddr) -> Response<Body> {
    if req.method() == Method::CONNECT {
        return connect(proxy, req, peer).await;
    }
    let uri = req.uri().clone();
    let Some(host) = uri.host().map(str::to_owned) else {
        // Not a proxy request: someone opened http://<proxy>:<port>/ in a browser.
        return info_page(&proxy, req.uri().path());
    };
    if host.eq_ignore_ascii_case(CERT_HOST) {
        return info_page(&proxy, uri.path());
    }
    let scheme = uri.scheme_str().unwrap_or("http").to_owned();
    let port = uri.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
    forward(proxy, req, &scheme, &host, port, peer).await
}

fn info_page(proxy: &Proxy, path: &str) -> Response<Body> {
    if path.ends_with(".pem") || path.ends_with(".crt") || path == "/ssl" || path == "/cert" {
        return Response::builder()
            .header("content-type", "application/x-x509-ca-cert")
            .header("content-disposition", "attachment; filename=\"proxykepler-ca.pem\"")
            .body(full(proxy.ca.cert_pem.clone()))
            .unwrap();
    }
    let html = format!(
        "<!doctype html><meta name=viewport content='width=device-width'><title>proxykepler</title>\
         <body style='font-family:system-ui;max-width:40em;margin:3em auto;padding:0 1em'>\
         <h1>proxykepler</h1><p>This device is using proxykepler as its HTTP proxy.</p>\
         <p><a href='/proxykepler-ca.pem'>Download the root certificate</a> and trust it to inspect HTTPS traffic.</p>\
         <p><small>Open <b>http://{CERT_HOST}/</b> on any proxied device to get here.</small></p>"
    );
    Response::builder().header("content-type", "text/html; charset=utf-8").body(full(html)).unwrap()
}

fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|n: Infallible| match n {}).boxed()
}

fn empty() -> Body {
    Empty::<Bytes>::new().map_err(|n: Infallible| match n {}).boxed()
}

fn split_authority(auth: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = auth.strip_prefix('[') {
        // [v6]:port
        if let Some((h, p)) = rest.split_once(']') {
            let port = p.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default_port);
            return (h.to_owned(), port);
        }
    }
    match auth.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_owned(), p.parse().unwrap_or(default_port)),
        _ => (auth.to_owned(), default_port),
    }
}

async fn connect(proxy: Arc<Proxy>, req: Request<Incoming>, peer: SocketAddr) -> Response<Body> {
    let auth = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
    let (host, port) = split_authority(&auth, 443);
    if let Some(r) = deny_loopback(&proxy, "CONNECT", "tunnel", &host, port, "", peer).await {
        return r;
    }
    tokio::spawn(async move {
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(u) => TokioIo::new(u),
            Err(_) => return,
        };
        let settings = proxy.settings();
        if settings.intercept(&host) && proxy.store.recording() {
            intercept(proxy, upgraded, host, port, peer).await;
        } else {
            tunnel(proxy, upgraded, host, port, peer, None).await;
        }
    });
    Response::new(empty())
}

/// Blind TCP pass-through (no decryption). `prefix`: bytes already read from the client.
async fn tunnel<C>(proxy: Arc<Proxy>, client: C, host: String, port: u16, peer: SocketAddr, prefix: Option<Vec<u8>>)
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let mut f = Flow::new(Kind::Tunnel, "CONNECT", "tunnel", &host, port, "");
    f.client = peer.to_string();
    let id = proxy.store.add(f);
    let mut upstream = match TcpStream::connect((host.as_str(), port)).await {
        Ok(s) => s,
        Err(e) => {
            proxy.store.update(id, |f| fail(f, format!("connect {host}:{port}: {e}")));
            return;
        }
    };
    proxy.store.update(id, |f| {
        f.status = Some(200);
        f.ttfb_ms = Some(f.elapsed_ms());
    });
    if let Some(p) = prefix {
        use tokio::io::AsyncWriteExt;
        if upstream.write_all(&p).await.is_err() {
            return;
        }
    }
    let (up, down) = pipe(client, upstream).await;
    proxy.store.update(id, |f| {
        f.duration_ms = Some(f.elapsed_ms());
        f.state = State::Done;
        f.resp_size = down;
        f.tag = Some(format!("↑{} ↓{}", human_bytes(up), human_bytes(down)));
    });
}

/// Copies both ways until one side closes (the other gets a few seconds to finish).
/// Returns (client → server, server → client) byte counts.
async fn pipe<A, B>(a: A, b: B) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::AsyncWriteExt;
    async fn copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W, n: &AtomicU64) {
        let mut buf = vec![0u8; 32 * 1024];
        while let Ok(k) = r.read(&mut buf).await {
            if k == 0 || w.write_all(&buf[..k]).await.is_err() {
                break;
            }
            n.fetch_add(k as u64, Ordering::Relaxed);
        }
        let _ = w.shutdown().await;
    }
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let (up, down) = (AtomicU64::new(0), AtomicU64::new(0));
    let fu = copy(ar, bw, &up);
    let fd = copy(br, aw, &down);
    tokio::pin!(fu, fd);
    let grace = std::time::Duration::from_secs(3);
    tokio::select! {
        _ = &mut fu => { let _ = tokio::time::timeout(grace, fd).await; }
        _ = &mut fd => { let _ = tokio::time::timeout(grace, fu).await; }
    }
    (up.load(Ordering::Relaxed), down.load(Ordering::Relaxed))
}

/// Loopback, also as an IPv4-mapped IPv6 address, or "any" (0.0.0.0 / ::).
fn is_local_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    ip.is_loopback() || ip.is_unspecified()
}

/// Does `host` point at this computer's loopback interface?
async fn targets_loopback(host: &str, port: u16) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_local_ip(ip);
    }
    match tokio::net::lookup_host((h.as_str(), port)).await {
        Ok(mut addrs) => addrs.any(|a| is_local_ip(a.ip())),
        Err(_) => false,
    }
}

/// Clients on other machines (proxy listening on the LAN) may not use the proxy to reach
/// services that only listen on this computer's loopback interface.
async fn deny_loopback(
    proxy: &Proxy,
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    peer: SocketAddr,
) -> Option<Response<Body>> {
    if is_local_ip(peer.ip()) || !targets_loopback(host, port).await {
        return None;
    }
    let mut f = Flow::new(Kind::Http, method, scheme, host, port, path);
    f.client = peer.to_string();
    f.tag = Some("denied".into());
    f.status = Some(403);
    fail(&mut f, format!("{peer} is not on this computer: it may not reach {host} (loopback) through the proxy"));
    proxy.store.add(f);
    Some(error_response(StatusCode::FORBIDDEN, "proxykepler: clients on the network may not reach this computer's localhost"))
}

fn fail(f: &mut Flow, msg: String) {
    f.state = State::Failed;
    f.error = Some(msg);
    f.duration_ms = Some(f.elapsed_ms());
}

pub fn human_bytes(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

/// Decrypt a CONNECT tunnel: TLS with a minted certificate (or plain HTTP if the client
/// doesn't start a TLS handshake), then serve HTTP/1.1 on it.
async fn intercept<C>(proxy: Arc<Proxy>, mut client: C, host: String, port: u16, peer: SocketAddr)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut first = [0u8; 1];
    let n = match client.read(&mut first).await {
        Ok(n) => n,
        Err(_) => return,
    };
    if n == 0 {
        return;
    }
    let client = Prefixed { prefix: first[..n].to_vec(), pos: 0, inner: client };
    if first[0] != 0x16 {
        // Not TLS (e.g. ws:// or plain HTTP through CONNECT): inspect as HTTP.
        serve_inner(proxy, client, "http", host, port, peer).await;
        return;
    }
    let acceptor = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client);
    let start = match acceptor.await {
        Ok(s) => s,
        Err(_) => return,
    };
    let sni = start.client_hello().server_name().map(str::to_owned).unwrap_or_else(|| host.clone());
    let cfg = match proxy.ca.server_config(&sni) {
        Ok(c) => c,
        Err(e) => {
            record_tls_error(&proxy, &host, port, peer, format!("certificate for {sni}: {e}"));
            return;
        }
    };
    match start.into_stream(cfg).await {
        Ok(tls) => serve_inner(proxy, tls, "https", host, port, peer).await,
        Err(e) => record_tls_error(
            &proxy,
            &host,
            port,
            peer,
            format!(
                "TLS handshake with the client failed: {e}. The client probably doesn't trust the proxykepler CA \
                 (install it via Certificate › Install) or uses certificate pinning — add the host to the SSL bypass list."
            ),
        ),
    }
}

fn record_tls_error(proxy: &Proxy, host: &str, port: u16, peer: SocketAddr, msg: String) {
    let mut f = Flow::new(Kind::Tunnel, "CONNECT", "https", host, port, "");
    f.client = peer.to_string();
    f.tag = Some("TLS error".into());
    fail(&mut f, msg);
    proxy.store.add(f);
}

async fn serve_inner<C>(proxy: Arc<Proxy>, io: C, scheme: &'static str, host: String, port: u16, peer: SocketAddr)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
        let (proxy, host) = (proxy.clone(), host.clone());
        async move {
            // Origin-form inside the tunnel: the Host header names the site (the CONNECT
            // target may be an IP address or another name for the same server).
            let host = req
                .uri()
                .host()
                .map(str::to_owned)
                .or_else(|| {
                    let h = req.headers().get("host")?.to_str().ok()?;
                    let (h, _) = split_authority(h.trim(), port);
                    (!h.is_empty()).then_some(h)
                })
                .unwrap_or(host);
            if host.eq_ignore_ascii_case(CERT_HOST) {
                return Ok::<_, Infallible>(info_page(&proxy, req.uri().path()));
            }
            Ok::<_, Infallible>(forward(proxy, req, scheme, &host, port, peer).await)
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(io), svc)
        .with_upgrades()
        .await;
}

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn is_hop(name: &str) -> bool {
    HOP_BY_HOP.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// Copies end-to-end headers: drops hop-by-hop ones, those the Connection header names, and `skip`.
fn end_to_end(src: &HeaderMap, skip: &[&str]) -> HeaderMap {
    let listed: Vec<String> = src
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let mut out = HeaderMap::new();
    for (k, v) in src {
        let name = k.as_str();
        if !is_hop(name) && !skip.contains(&name) && !listed.iter().any(|l| l == name) {
            out.append(k.clone(), v.clone());
        }
    }
    out
}

pub fn header_pairs(h: &HeaderMap) -> Vec<(String, String)> {
    h.iter().map(|(k, v)| (k.as_str().to_owned(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect()
}

fn version_str(v: hyper::Version) -> &'static str {
    match v {
        hyper::Version::HTTP_09 => "HTTP/0.9",
        hyper::Version::HTTP_10 => "HTTP/1.0",
        hyper::Version::HTTP_2 => "HTTP/2",
        hyper::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

fn path_and_query(uri: &hyper::Uri) -> String {
    uri.path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_else(|| "/".into())
}

fn is_websocket(req: &Request<Incoming>) -> bool {
    req.headers().get("upgrade").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

async fn forward(
    proxy: Arc<Proxy>,
    mut req: Request<Incoming>,
    scheme: &str,
    host: &str,
    port: u16,
    peer: SocketAddr,
) -> Response<Body> {
    let path = path_and_query(req.uri());
    let ws = is_websocket(&req);
    let mut f = Flow::new(
        if ws { Kind::WebSocket } else { Kind::Http },
        req.method().as_str(),
        if ws { if scheme == "https" { "wss" } else { "ws" } } else { scheme },
        host,
        port,
        &path,
    );
    f.client = peer.to_string();
    f.http_version = version_str(req.version()).into();
    f.req_headers = header_pairs(req.headers());

    if ws {
        let client_upgrade = hyper::upgrade::on(&mut req);
        let id = proxy.store.add(f);
        return websocket(proxy, req, client_upgrade, scheme, host, port, id).await;
    }

    if let Some(r) = deny_loopback(&proxy, req.method().as_str(), scheme, host, port, &path, peer).await {
        return r;
    }

    let (parts, body) = req.into_parts();
    // Small bodies of known size are read first (simple, retryable); anything else streams
    // upstream as it arrives while a capped copy is kept for the inspector.
    let small = body.size_hint().exact().is_some_and(|n| n <= BODY_CAP as u64);
    let mut streamed = None;
    let body = if small {
        match body.collect().await {
            Ok(b) => {
                f.req_body = b.to_bytes();
                reqwest::Body::from(f.req_body.clone())
            }
            Err(e) => {
                fail(&mut f, format!("reading request body: {e}"));
                proxy.store.add(f);
                return error_response(StatusCode::BAD_REQUEST, "could not read request body");
            }
        }
    } else {
        streamed = Some(body);
        reqwest::Body::from(Bytes::new())
    };
    let url = f.url();
    let settings = proxy.settings();
    let rule = settings.rule_for(&url).cloned();
    let id = proxy.store.add(f);
    let body = match streamed {
        Some(incoming) => request_tee(proxy.store.clone(), id, incoming),
        None => body,
    };

    let mut target_url = url.clone();
    if let Some(rule) = rule {
        match rule.kind {
            RuleKind::Block => {
                proxy.store.update(id, |f| {
                    f.tag = Some("blocked".into());
                    f.status = Some(403);
                    f.state = State::Done;
                    f.duration_ms = Some(f.elapsed_ms());
                });
                return error_response(StatusCode::FORBIDDEN, "Blocked by proxykepler");
            }
            RuleKind::MapLocal => return map_local(&proxy, id, &rule).await,
            RuleKind::MapRemote => {
                target_url = map_remote(&url, &rule.target);
                proxy.store.update(id, |f| f.tag = Some(format!("→ {}", rule.target)));
            }
        }
    }

    let headers = end_to_end(&parts.headers, &["host"]);
    let head = parts.method == Method::HEAD;
    let rb = proxy.client().request(parts.method, &target_url).headers(headers).body(body);
    send_upstream(proxy, id, rb, head).await
}

/// Streams a request body upstream and keeps a capped copy; the flow gets it at the end.
fn request_tee(store: Shared, id: Option<u64>, incoming: Incoming) -> reqwest::Body {
    struct Tee {
        store: Shared,
        id: Option<u64>,
        buf: Vec<u8>,
        truncated: bool,
    }
    impl Drop for Tee {
        fn drop(&mut self) {
            let (buf, truncated) = (std::mem::take(&mut self.buf), self.truncated);
            self.store.update(self.id, |f| {
                f.req_body = Bytes::from(buf);
                f.req_truncated = truncated;
            });
        }
    }
    let tee = Tee { store, id, buf: Vec::new(), truncated: false };
    let stream = futures_util::stream::unfold((incoming, tee), |(mut body, mut tee)| async move {
        loop {
            match body.frame().await? {
                Ok(frame) => {
                    let Ok(data) = frame.into_data() else { continue }; // trailers
                    if !tee.truncated && !append_capped(&mut tee.buf, &data) {
                        tee.truncated = true;
                    }
                    return Some((Ok::<_, std::io::Error>(data), (body, tee)));
                }
                Err(e) => return Some((Err(std::io::Error::other(e)), (body, tee))),
            }
        }
    });
    reqwest::Body::wrap_stream(stream)
}

/// `https://a.com/v1/x?y` + `http://localhost:3000` → `http://localhost:3000/v1/x?y`.
fn map_remote(url: &str, base: &str) -> String {
    let base = base.trim().trim_end_matches('/');
    let path = url.find("://").and_then(|i| url[i + 3..].find('/').map(|j| &url[i + 3 + j..])).unwrap_or("/");
    format!("{base}{path}")
}

async fn map_local(proxy: &Proxy, id: Option<u64>, rule: &Rule) -> Response<Body> {
    match tokio::fs::read(&rule.target).await {
        Ok(data) => {
            let ct = guess_mime(&rule.target);
            let status = StatusCode::from_u16(rule.status).unwrap_or(StatusCode::OK);
            let data = Bytes::from(data);
            proxy.store.update(id, |f| {
                f.tag = Some("mapped".into());
                f.status = Some(status.as_u16());
                f.resp_version = "HTTP/1.1".into();
                f.resp_headers = vec![("content-type".into(), ct.into()), ("content-length".into(), data.len().to_string())];
                f.resp_size = data.len() as u64;
                f.resp_body = data.clone();
                f.state = State::Done;
                f.ttfb_ms = Some(f.elapsed_ms());
                f.duration_ms = f.ttfb_ms;
            });
            Response::builder().status(status).header("content-type", ct).body(full(data)).unwrap()
        }
        Err(e) => {
            let msg = format!("Map Local: cannot read {}: {e}", rule.target);
            proxy.store.update(id, |f| {
                f.tag = Some("mapped".into());
                f.status = Some(500);
                fail(f, msg.clone());
            });
            error_response(StatusCode::INTERNAL_SERVER_ERROR, &msg)
        }
    }
}

pub fn guess_mime(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "json" => "application/json",
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript",
        "css" => "text/css",
        "xml" => "application/xml",
        "txt" => "text/plain; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

fn error_response(status: StatusCode, msg: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("x-proxykepler", "1")
        .body(full(format!("{msg}\n")))
        .unwrap()
}

/// Sends the request upstream, records the response and streams it back to the client
/// while keeping a copy of the body.
async fn send_upstream(proxy: Arc<Proxy>, id: Option<u64>, rb: reqwest::RequestBuilder, head: bool) -> Response<Body> {
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            let msg = error_chain(&e);
            proxy.store.update(id, |f| fail(f, msg.clone()));
            return error_response(StatusCode::BAD_GATEWAY, &format!("proxykepler: {msg}"));
        }
    };
    let status = resp.status();
    let version = resp.version();
    let headers = end_to_end(resp.headers(), &[]);
    let pairs = header_pairs(&headers);
    proxy.store.update(id, |f| {
        f.status = Some(status.as_u16());
        f.resp_version = version_str(version).into();
        f.resp_headers = pairs;
        f.ttfb_ms = Some(f.elapsed_ms());
    });

    // hyper stops polling the body once Content-Length bytes went out (and never polls it for
    // HEAD / 204 / 304), so "complete" is also judged by size.
    let no_body = head || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED;
    let expected = if no_body { Some(0) } else { resp.content_length() };
    let recorder = Recorder {
        store: proxy.store.clone(),
        id,
        buf: Vec::new(),
        size: 0,
        expected,
        truncated: false,
        error: None,
        finished: false,
    };
    let stream = futures_util::stream::unfold((resp.bytes_stream(), recorder), |(mut s, mut rec)| async move {
        match s.next().await {
            Some(Ok(chunk)) => {
                rec.size += chunk.len() as u64;
                if !rec.truncated && !append_capped(&mut rec.buf, &chunk) {
                    rec.truncated = true;
                }
                Some((Ok(Frame::data(chunk)), (s, rec)))
            }
            Some(Err(e)) => {
                rec.error = Some(error_chain(&e));
                rec.finished = true;
                Some((Err(std::io::Error::other(e)), (s, rec)))
            }
            None => {
                rec.finished = true;
                drop(rec); // records the finished body
                None
            }
        }
    });
    let mut out = Response::builder().status(status);
    *out.headers_mut().unwrap() = headers;
    // HEAD / 204 / 304 must not carry a body; hyper handles that, the stream just ends.
    out.body(BoxBody::new(StreamBody::new(stream))).unwrap()
}

/// Accumulates the response body; writes it to the flow when the stream ends or is dropped.
struct Recorder {
    store: Shared,
    id: Option<u64>,
    buf: Vec<u8>,
    size: u64,
    expected: Option<u64>,
    truncated: bool,
    error: Option<String>,
    finished: bool,
}

impl Drop for Recorder {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        let finished = self.finished || self.expected.is_some_and(|n| self.size >= n);
        let (size, truncated, error) = (self.size, self.truncated, self.error.take());
        self.store.update(self.id, move |f| {
            f.resp_body = Bytes::from(buf);
            f.resp_size = size;
            f.resp_truncated = truncated;
            f.duration_ms = Some(f.elapsed_ms());
            match (error, finished) {
                (Some(e), _) => {
                    f.state = State::Failed;
                    f.error = Some(e);
                }
                (None, true) => f.state = State::Done,
                (None, false) => {
                    f.state = State::Failed;
                    f.error = Some("client closed the connection before the response finished".into());
                }
            }
        });
    }
}

pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        let t = c.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        src = c.source();
    }
    s
}

/// WebSocket: replay the upgrade request upstream, relay the 101 and then pipe bytes.
async fn websocket(
    proxy: Arc<Proxy>,
    req: Request<Incoming>,
    client_upgrade: hyper::upgrade::OnUpgrade,
    scheme: &str,
    host: &str,
    port: u16,
    id: Option<u64>,
) -> Response<Body> {
    let (parts, _body) = req.into_parts();
    let mut up = Request::builder().method(parts.method.clone()).uri(path_and_query(&parts.uri));
    {
        let h = up.headers_mut().unwrap();
        for (k, v) in parts.headers.iter() {
            if k == "proxy-connection" || k == "proxy-authorization" {
                continue;
            }
            h.append(k.clone(), v.clone());
        }
        if !h.contains_key("host") {
            let host_val = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            };
            if let Ok(v) = HeaderValue::from_str(&host_val) {
                h.insert(HeaderName::from_static("host"), v);
            }
        }
    }
    let up = up.body(Empty::<Bytes>::new()).unwrap();

    let result = async {
        let tcp = TcpStream::connect((host, port)).await?;
        if scheme == "https" {
            let insecure = proxy.settings.read().unwrap().insecure_upstream;
            let tls = tls_connector(insecure);
            let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
            let s = tls.connect(name, tcp).await?;
            ws_handshake(s, up).await
        } else {
            ws_handshake(tcp, up).await
        }
    }
    .await;

    let (mut resp, conn_task) = match result {
        Ok(r) => r,
        Err(e) => {
            let msg = e.to_string();
            proxy.store.update(id, |f| fail(f, msg.clone()));
            return error_response(StatusCode::BAD_GATEWAY, &format!("proxykepler: websocket: {msg}"));
        }
    };
    let status = resp.status();
    let pairs = header_pairs(resp.headers());
    proxy.store.update(id, |f| {
        f.status = Some(status.as_u16());
        f.resp_version = "HTTP/1.1".into();
        f.resp_headers = pairs;
        f.ttfb_ms = Some(f.elapsed_ms());
    });
    let mut out = Response::builder().status(status);
    *out.headers_mut().unwrap() = resp.headers().clone();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        let body = resp.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
        proxy.store.update(id, |f| {
            f.resp_body = body.clone();
            f.resp_size = body.len() as u64;
            f.state = State::Done;
            f.duration_ms = Some(f.elapsed_ms());
        });
        drop(conn_task);
        return out.body(full(body)).unwrap();
    }
    let server_upgrade = hyper::upgrade::on(&mut resp);
    let store = proxy.store.clone();
    tokio::spawn(async move {
        let (c, s) = match tokio::try_join!(client_upgrade, server_upgrade) {
            Ok(x) => x,
            Err(e) => {
                store.update(id, |f| fail(f, format!("upgrade: {e}")));
                return;
            }
        };
        let (up, down) = pipe(TokioIo::new(c), TokioIo::new(s)).await;
        store.update(id, |f| {
            f.duration_ms = Some(f.elapsed_ms());
            f.state = State::Done;
            f.resp_size = down;
            f.tag = Some(format!("↑{} ↓{}", human_bytes(up), human_bytes(down)));
        });
        drop(conn_task);
    });
    out.body(empty()).unwrap()
}

type WsResult = (Response<Incoming>, tokio::task::JoinHandle<()>);

async fn ws_handshake<IO>(io: IO, req: Request<Empty<Bytes>>) -> anyhow::Result<WsResult>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    let task = tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let resp = sender.send_request(req).await?;
    Ok((resp, task))
}

fn tls_connector(insecure: bool) -> tokio_rustls::TlsConnector {
    let mut cfg = if insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(rustls::crypto::CryptoProvider::get_default().unwrap().clone())))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Stream with a few bytes already read (put back in front).
struct Prefixed<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

impl<T: AsyncRead + Unpin> AsyncRead for Prefixed<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Prefixed<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Sends a request built in the UI (repeat / compose) and records it like proxied traffic.
pub async fn send_manual(
    proxy: Arc<Proxy>,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Bytes,
    tag: &str,
) {
    let parsed: Result<hyper::Uri, _> = url.parse();
    let (scheme, host, port, path) = match &parsed {
        Ok(u) if u.host().is_some() => {
            let scheme = u.scheme_str().unwrap_or("http").to_owned();
            let port = u.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
            (scheme, u.host().unwrap().to_owned(), port, path_and_query(u))
        }
        _ => ("http".into(), url.clone(), 80, "/".into()),
    };
    let mut f = Flow::new(Kind::Http, &method, &scheme, &host, port, &path);
    f.client = "proxykepler".into();
    f.tag = Some(tag.into());
    f.req_headers = headers.clone();
    f.req_body = body.clone();
    let m = Method::from_bytes(method.as_bytes());
    let (Ok(m), Ok(u)) = (m, parsed) else {
        fail(&mut f, "invalid method or URL".into());
        proxy.store.add(f);
        return;
    };
    if u.host().is_none() {
        fail(&mut f, "URL needs scheme and host, e.g. https://example.com/".into());
        proxy.store.add(f);
        return;
    }
    let id = proxy.store.add(f);
    let mut hm = HeaderMap::new();
    for (k, v) in &headers {
        if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.trim().as_bytes()), HeaderValue::from_str(v.trim()))
            && !is_hop(k.as_str())
            && k != "host"
            && k != "content-length"
        {
            hm.append(k, v);
        }
    }
    let head = m == Method::HEAD;
    let rb = proxy.client().request(m, url).headers(hm).body(body);
    let resp = send_upstream(proxy, id, rb, head).await;
    // Drain so the recorder sees the whole body.
    let _ = resp.into_body().collect().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority() {
        assert_eq!(split_authority("a.com:8443", 443), ("a.com".into(), 8443));
        assert_eq!(split_authority("a.com", 443), ("a.com".into(), 443));
        assert_eq!(split_authority("[::1]:9000", 443), ("::1".into(), 9000));
    }

    #[tokio::test]
    async fn loopback_targets() {
        for h in ["localhost", "LOCALHOST.", "x.localhost", "127.0.0.1", "127.8.9.1", "[::1]", "::ffff:127.0.0.1", "0.0.0.0"] {
            assert!(targets_loopback(h, 80).await, "{h}");
        }
        for h in ["10.0.0.1", "192.168.1.5", "8.8.8.8"] {
            assert!(!targets_loopback(h, 80).await, "{h}");
        }
        assert!(is_local_ip("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn connection_listed_headers_are_dropped() {
        let mut h = HeaderMap::new();
        h.insert("connection", HeaderValue::from_static("keep-alive, X-Secret"));
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("host", HeaderValue::from_static("a"));
        h.insert("accept", HeaderValue::from_static("*/*"));
        let out = end_to_end(&h, &["host"]);
        assert_eq!(out.len(), 1);
        assert!(out.contains_key("accept"));
    }

    #[test]
    fn remote_mapping() {
        assert_eq!(map_remote("https://a.com/v1/x?y=1", "http://localhost:3000/"), "http://localhost:3000/v1/x?y=1");
        assert_eq!(map_remote("https://a.com", "http://l"), "http://l/");
    }
}
