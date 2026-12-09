//! Captured traffic, shared between the proxy tasks and the UI.

use bytes::Bytes;
use chrono::{DateTime, Local};
use eframe::egui;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

/// Bodies larger than this are cut (the traffic itself still passes through in full).
pub const BODY_CAP: usize = 32 * 1024 * 1024;
/// Oldest flows are dropped beyond this many.
pub const MAX_FLOWS: usize = 20_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Http,
    /// CONNECT tunnel passed through without decrypting.
    Tunnel,
    WebSocket,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Pending,
    Done,
    Failed,
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub id: u64,
    pub started: DateTime<Local>,
    pub start_instant: Instant,
    pub kind: Kind,
    pub state: State,
    pub client: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Path + query ("/a/b?x=1").
    pub path: String,
    pub http_version: String,
    pub req_headers: Vec<(String, String)>,
    pub req_body: Bytes,
    pub req_truncated: bool,
    pub status: Option<u16>,
    pub resp_version: String,
    pub resp_headers: Vec<(String, String)>,
    pub resp_body: Bytes,
    pub resp_truncated: bool,
    /// Bytes received from the server (body, before any truncation).
    pub resp_size: u64,
    pub ttfb_ms: Option<f64>,
    pub duration_ms: Option<f64>,
    pub error: Option<String>,
    /// Short tag shown in the list: "blocked", "mapped", "repeat", …
    pub tag: Option<String>,
}

impl Flow {
    pub fn new(kind: Kind, method: &str, scheme: &str, host: &str, port: u16, path: &str) -> Self {
        Flow {
            id: 0,
            started: Local::now(),
            start_instant: Instant::now(),
            kind,
            state: State::Pending,
            client: String::new(),
            method: method.to_owned(),
            scheme: scheme.to_owned(),
            host: host.to_owned(),
            port,
            path: path.to_owned(),
            http_version: "HTTP/1.1".into(),
            req_headers: Vec::new(),
            req_body: Bytes::new(),
            req_truncated: false,
            status: None,
            resp_version: String::new(),
            resp_headers: Vec::new(),
            resp_body: Bytes::new(),
            resp_truncated: false,
            resp_size: 0,
            ttfb_ms: None,
            duration_ms: None,
            error: None,
            tag: None,
        }
    }

    pub fn default_port(&self) -> bool {
        (self.scheme == "https" || self.scheme == "wss") && self.port == 443
            || (self.scheme == "http" || self.scheme == "ws") && self.port == 80
    }

    /// Host with the port when it isn't the scheme's default.
    pub fn authority(&self) -> String {
        if self.default_port() { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }

    pub fn url(&self) -> String {
        match self.kind {
            Kind::Tunnel => format!("{}:{}", self.host, self.port),
            _ => format!("{}://{}{}", self.scheme, self.authority(), self.path),
        }
    }

    pub fn req_header(&self, name: &str) -> Option<&str> {
        header(&self.req_headers, name)
    }

    pub fn resp_header(&self, name: &str) -> Option<&str> {
        header(&self.resp_headers, name)
    }

    /// Response Content-Type without parameters, lowercase.
    pub fn mime(&self) -> String {
        self.resp_header("content-type")
            .map(|c| c.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
            .unwrap_or_default()
    }

    pub fn elapsed_ms(&self) -> f64 {
        self.start_instant.elapsed().as_secs_f64() * 1000.0
    }
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

#[derive(Default)]
pub struct Store {
    /// Ordered by id (ids only grow), so lookups can binary-search.
    pub flows: VecDeque<Flow>,
    next_id: u64,
    pub recording: bool,
    /// Bumped on every change, so the UI can cache derived data.
    pub generation: u64,
    pub listen_status: String,
    pub listen_error: Option<String>,
    ctx: Option<egui::Context>,
}

#[derive(Clone, Default)]
pub struct Shared(Arc<Mutex<Store>>);

impl Shared {
    pub fn new() -> Self {
        let s = Shared::default();
        s.lock().recording = true;
        s
    }

    pub fn lock(&self) -> MutexGuard<'_, Store> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_ctx(&self, ctx: egui::Context) {
        self.lock().ctx = Some(ctx);
    }

    fn changed(s: &mut Store) {
        s.generation += 1;
        if let Some(c) = &s.ctx {
            c.request_repaint();
        }
    }

    pub fn recording(&self) -> bool {
        self.lock().recording
    }

    /// Adds a flow; returns its id, or `None` while recording is paused.
    pub fn add(&self, mut f: Flow) -> Option<u64> {
        let mut s = self.lock();
        if !s.recording {
            return None;
        }
        s.next_id += 1;
        f.id = s.next_id;
        let id = f.id;
        s.flows.push_back(f);
        while s.flows.len() > MAX_FLOWS {
            s.flows.pop_front();
        }
        Self::changed(&mut s);
        Some(id)
    }

    pub fn update(&self, id: Option<u64>, f: impl FnOnce(&mut Flow)) {
        let Some(id) = id else { return };
        let mut s = self.lock();
        if let Ok(i) = s.flows.binary_search_by_key(&id, |f| f.id) {
            f(&mut s.flows[i]);
            Self::changed(&mut s);
        }
    }

    pub fn set_listen(&self, status: String, error: Option<String>) {
        let mut s = self.lock();
        s.listen_status = status;
        s.listen_error = error;
        Self::changed(&mut s);
    }

    pub fn clear(&self) {
        let mut s = self.lock();
        s.flows.clear();
        Self::changed(&mut s);
    }

    pub fn remove(&self, ids: &[u64]) {
        let mut s = self.lock();
        s.flows.retain(|f| !ids.contains(&f.id));
        Self::changed(&mut s);
    }
}

/// Appends `chunk` to `buf` up to [`BODY_CAP`]; returns false once something was cut.
pub fn append_capped(buf: &mut Vec<u8>, chunk: &[u8]) -> bool {
    let room = BODY_CAP.saturating_sub(buf.len());
    buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
    chunk.len() <= room
}
