//! The window: toolbar, domain sidebar, traffic table, request / response inspector and
//! the settings / certificate / rules / compose windows.

use crate::body::{self, BodyKind};
use crate::ca::Ca;
use crate::proxy::{self, Proxy, human_bytes};
use crate::settings::{Rule, RuleKind, Settings};
use crate::store::{Flow, Kind, Shared, State};
use crate::sysproxy;
use crate::theme::{self, ThemeChoice};
use bytes::Bytes;
use eframe::egui::{self, Align, Color32, FontId, Layout, RichText, TextFormat, text::LayoutJob};
use egui_extras::{Column, TableBuilder};
use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Bodies above this are shown cut (the full body can still be saved / copied).
const SHOW_CAP: usize = 1024 * 1024;
/// Syntax highlighting is skipped above this size.
const HIGHLIGHT_CAP: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusFilter {
    All,
    S2,
    S3,
    S4,
    S5,
    Errors,
}

impl StatusFilter {
    const ALL: [StatusFilter; 6] = [Self::All, Self::S2, Self::S3, Self::S4, Self::S5, Self::Errors];
    fn label(self) -> &'static str {
        match self {
            Self::All => "Any status",
            Self::S2 => "2xx",
            Self::S3 => "3xx",
            Self::S4 => "4xx",
            Self::S5 => "5xx",
            Self::Errors => "Failed",
        }
    }
    fn matches(self, r: &Row) -> bool {
        let s = r.status.unwrap_or(0);
        match self {
            Self::All => true,
            Self::S2 => (200..300).contains(&s),
            Self::S3 => (300..400).contains(&s),
            Self::S4 => (400..500).contains(&s),
            Self::S5 => s >= 500,
            Self::Errors => r.state == State::Failed,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeFilter {
    All,
    Json,
    Html,
    Js,
    Css,
    Image,
    Font,
    Ws,
    Tunnel,
    Other,
}

impl TypeFilter {
    const ALL: [TypeFilter; 10] =
        [Self::All, Self::Json, Self::Html, Self::Js, Self::Css, Self::Image, Self::Font, Self::Ws, Self::Tunnel, Self::Other];
    fn label(self) -> &'static str {
        match self {
            Self::All => "Any type",
            Self::Json => "JSON",
            Self::Html => "HTML",
            Self::Js => "JS",
            Self::Css => "CSS",
            Self::Image => "Image",
            Self::Font => "Font",
            Self::Ws => "WebSocket",
            Self::Tunnel => "Tunnel / TLS",
            Self::Other => "Other",
        }
    }
    fn of(r: &Row) -> TypeFilter {
        let m = r.mime.as_str();
        match r.kind {
            Kind::Tunnel => return Self::Tunnel,
            Kind::WebSocket => return Self::Ws,
            Kind::Http => {}
        }
        if m.contains("json") {
            Self::Json
        } else if m.contains("html") {
            Self::Html
        } else if m.contains("javascript") || m.contains("ecmascript") {
            Self::Js
        } else if m.contains("css") {
            Self::Css
        } else if m.starts_with("image/") {
            Self::Image
        } else if m.starts_with("font/") || m.contains("woff") {
            Self::Font
        } else {
            Self::Other
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReqTab {
    Overview,
    Headers,
    Query,
    Body,
    Cookies,
    Raw,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RespTab {
    Headers,
    Body,
    Cookies,
    Raw,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyMode {
    Pretty,
    Text,
    Hex,
}

/// One table line (copied out of the store so the lock isn't held while drawing).
struct Row {
    id: u64,
    time: String,
    method: String,
    status: Option<u16>,
    state: State,
    kind: Kind,
    host: String,
    url: String,
    path: String,
    mime: String,
    size: u64,
    duration: Option<f64>,
    tag: Option<String>,
    started: Instant,
}

/// Decoded body ready for display.
type RawKey = (bool, u64, usize, usize, State, usize);

#[derive(Default)]
struct BodyView {
    key: (u64, usize, bool),
    kind: Option<BodyKind>,
    data: Bytes,
    /// Same bytes, shared with egui's image loader.
    image: Option<Arc<[u8]>>,
    note: Option<String>,
    pretty: Option<String>,
    text: Option<String>,
    job: Option<LayoutJob>,
    job_mode: Option<(BodyMode, bool)>,
}

#[derive(Default, Clone)]
struct Compose {
    method: String,
    url: String,
    headers: String,
    body: String,
}

enum Msg {
    Toast(String),
    Error(String),
    SysProxy(bool, Result<(), String>),
    Trusted(Option<bool>),
    Wiped(Result<Vec<String>, String>),
}

/// Destructive data actions waiting for a confirmation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Confirm {
    MapLocal,
    All,
}

enum Action {
    Repeat(u64),
    Edit(u64),
    CopyUrl(u64),
    CopyCurl(u64),
    CopyResponse(u64),
    SaveResponse(u64),
    Block(String),
    MapLocal(u64),
    MapRemote(u64),
    BypassSsl(String),
    Delete(u64),
    FilterHost(String),
}

pub struct App {
    rt: tokio::runtime::Runtime,
    store: Shared,
    proxy: Arc<Proxy>,
    ca: Arc<Ca>,
    shared_settings: Arc<RwLock<Settings>>,
    settings: Settings,
    server: Option<tokio::task::JoinHandle<()>>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,

    filter: String,
    status_filter: StatusFilter,
    type_filter: TypeFilter,
    host_filter: Option<String>,
    host_search: String,
    seen_gen: u64,
    view_dirty: bool,
    rows: Vec<Row>,
    hosts: Vec<(String, usize)>,
    total: usize,
    listen_status: String,
    listen_error: Option<String>,
    recording: bool,

    selected: Option<u64>,
    sel: Option<Flow>,
    scroll_to_sel: bool,
    req_tab: ReqTab,
    resp_tab: RespTab,
    body_mode: BodyMode,
    wrap: bool,
    req_view: BodyView,
    raw_cache: Option<(RawKey, Arc<str>)>,
    resp_view: BodyView,

    sysproxy_on: bool,
    sysproxy_busy: bool,
    ca_trusted: Option<bool>,
    toast: Option<(String, bool, Instant)>,

    settings_open: bool,
    settings_draft: Option<SettingsDraft>,
    cert_open: bool,
    rules_open: bool,
    compose: Option<Compose>,
    filter_focus: bool,
    update: crate::update::UpdateState,
    confirm: Option<Confirm>,
    wiping: bool,
    /// (files, bytes) in the config directory, measured when Settings opens.
    data_usage: (u64, u64),
}

/// Editable copy of the settings while the Settings window is open.
struct SettingsDraft {
    s: Settings,
    port: String,
    include: String,
    exclude: String,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> App {
        let mut settings = Settings::load();
        theme::install(&cc.egui_ctx, settings.theme);
        egui_extras::install_image_loaders(&cc.egui_ctx);
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(4).build().expect("tokio runtime");
        let store = Shared::new();
        store.set_ctx(cc.egui_ctx.clone());
        let ca = Arc::new(Ca::load_or_create(&Settings::dir()).expect("cannot create the CA certificate"));
        let (tx, rx) = channel();

        // Crash safety: a previous run left the system proxy pointing at us.
        if settings.system_proxy_left_on {
            let _ = sysproxy::set(false, settings.port);
            settings.system_proxy_left_on = false;
            settings.save();
        }
        let shared_settings = Arc::new(RwLock::new(settings.clone()));
        let proxy = Proxy::new(store.clone(), ca.clone(), shared_settings.clone());
        rt.spawn(exit_on_signal());

        let mut app = App {
            rt,
            store,
            proxy,
            ca,
            shared_settings,
            settings,
            server: None,
            tx,
            rx,
            filter: String::new(),
            status_filter: StatusFilter::All,
            type_filter: TypeFilter::All,
            host_filter: None,
            host_search: String::new(),
            seen_gen: u64::MAX,
            view_dirty: true,
            rows: Vec::new(),
            hosts: Vec::new(),
            total: 0,
            listen_status: String::new(),
            listen_error: None,
            recording: true,
            selected: None,
            sel: None,
            scroll_to_sel: false,
            req_tab: ReqTab::Overview,
            resp_tab: RespTab::Body,
            body_mode: BodyMode::Pretty,
            wrap: true,
            req_view: BodyView::default(),
            raw_cache: None,
            resp_view: BodyView::default(),
            sysproxy_on: false,
            sysproxy_busy: false,
            ca_trusted: None,
            toast: None,
            settings_open: false,
            settings_draft: None,
            cert_open: false,
            rules_open: false,
            compose: None,
            filter_focus: false,
            update: crate::update::UpdateState::default(),
            confirm: None,
            wiping: false,
            data_usage: (0, 0),
        };
        app.start_server();
        app.check_trust(&cc.egui_ctx);
        app
    }

    fn start_server(&mut self) {
        if let Some(h) = self.server.take() {
            h.abort();
        }
        let ip = if self.settings.listen_lan { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
        let addr = SocketAddr::from((ip, self.settings.port));
        self.server = Some(self.rt.spawn(proxy::serve(self.proxy.clone(), addr)));
    }

    fn check_trust(&self, ctx: &egui::Context) {
        let (tx, path, ctx) = (self.tx.clone(), self.ca.cert_path.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Trusted(sysproxy::ca_trusted(&path)));
            ctx.request_repaint();
        });
    }

    /// Push the edited settings to the proxy and disk.
    fn apply_settings(&mut self) {
        if self.wiping {
            return; // the config directory is being deleted
        }
        *self.shared_settings.write().unwrap() = self.settings.clone();
        self.settings.save();
    }

    fn toast(&mut self, msg: impl Into<String>, error: bool) {
        self.toast = Some((msg.into(), error, Instant::now()));
    }

    fn pump(&mut self, ctx: &egui::Context) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Toast(s) => self.toast(s, false),
                Msg::Error(s) => self.toast(s, true),
                Msg::Trusted(t) => self.ca_trusted = t,
                Msg::Wiped(r) => {
                    self.wiping = false;
                    match r {
                        Ok(notes) => {
                            for n in notes {
                                eprintln!("proxykepler: {n}");
                            }
                            // Nothing is left on disk; quit before anything writes again.
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        Err(e) => self.toast(format!("Delete failed: {e}"), true),
                    }
                }
                Msg::SysProxy(on, r) => {
                    self.sysproxy_busy = false;
                    match r {
                        Ok(()) => {
                            self.sysproxy_on = on;
                            self.settings.system_proxy_left_on = on;
                            self.apply_settings();
                            self.toast(
                                if on {
                                    format!("System proxy → 127.0.0.1:{}", self.settings.port)
                                } else {
                                    "System proxy restored".into()
                                },
                                false,
                            );
                        }
                        Err(e) => self.toast(format!("System proxy: {e}"), true),
                    }
                }
            }
        }
        if let Some((_, _, t)) = &self.toast {
            let left = Duration::from_secs(6).saturating_sub(t.elapsed());
            if left.is_zero() {
                self.toast = None;
            } else {
                ctx.request_repaint_after(left);
            }
        }
    }

    fn set_sysproxy(&mut self, on: bool, ctx: &egui::Context) {
        if self.sysproxy_busy {
            return;
        }
        self.sysproxy_busy = true;
        let (tx, port, ctx) = (self.tx.clone(), self.settings.port, ctx.clone());
        std::thread::spawn(move || {
            let r = sysproxy::set(on, port);
            let _ = tx.send(Msg::SysProxy(on, r));
            ctx.request_repaint();
        });
    }

    // ------------------------------------------------------------------ data

    fn refresh(&mut self, ctx: &egui::Context) {
        let s = self.store.lock();
        self.listen_status.clone_from(&s.listen_status);
        self.listen_error.clone_from(&s.listen_error);
        self.recording = s.recording;
        if s.generation == self.seen_gen && !self.view_dirty {
            return;
        }
        self.seen_gen = s.generation;
        self.view_dirty = false;
        self.total = s.flows.len();

        let mut hosts: std::collections::BTreeMap<&str, usize> = Default::default();
        for f in &s.flows {
            *hosts.entry(f.host.as_str()).or_default() += 1;
        }
        self.hosts = hosts.into_iter().map(|(h, n)| (h.to_owned(), n)).collect();

        let needle = self.filter.trim().to_lowercase();
        self.rows.clear();
        for f in &s.flows {
            if let Some(h) = &self.host_filter
                && &f.host != h
            {
                continue;
            }
            let url = f.url();
            let row = Row {
                id: f.id,
                time: f.started.format("%H:%M:%S%.3f").to_string(),
                method: f.method.clone(),
                status: f.status,
                state: f.state,
                kind: f.kind,
                host: f.host.clone(),
                path: if f.kind == Kind::Tunnel { String::new() } else { f.path.clone() },
                url,
                mime: f.mime(),
                size: f.resp_size,
                duration: f.duration_ms,
                tag: f.tag.clone(),
                started: f.start_instant,
            };
            if !self.status_filter.matches(&row) {
                continue;
            }
            if self.type_filter != TypeFilter::All && TypeFilter::of(&row) != self.type_filter {
                continue;
            }
            if !needle.is_empty() {
                let hay = format!(
                    "{} {} {} {}",
                    row.method,
                    row.url,
                    row.status.map(|s| s.to_string()).unwrap_or_default(),
                    row.tag.as_deref().unwrap_or("")
                )
                .to_lowercase();
                if !needle.split_whitespace().all(|w| hay.contains(w)) {
                    continue;
                }
            }
            self.rows.push(row);
        }

        self.sel = self.selected.and_then(|id| s.flows.binary_search_by_key(&id, |f| f.id).ok().map(|i| s.flows[i].clone()));
        drop(s);
        // A selection the filter hides would let ⌫ / ⌘R act on a request nobody can see.
        if self.sel.is_none() || self.selected.is_some_and(|id| !self.rows.iter().any(|r| r.id == id)) {
            self.selected = None;
            self.sel = None;
        }
        let (req_key, resp_key) = match &self.sel {
            Some(f) => ((f.id, f.req_body.len(), true), (f.id, f.resp_body.len(), f.state != State::Pending)),
            None => Default::default(),
        };
        if self.req_view.key != req_key {
            forget_image(ctx, "req_body", &self.req_view);
            self.req_view = match &self.sel {
                Some(f) => make_view(req_key, &f.req_headers, &f.req_body),
                None => BodyView::default(),
            };
        }
        if self.resp_view.key != resp_key {
            forget_image(ctx, "resp_body", &self.resp_view);
            self.resp_view = match &self.sel {
                Some(f) => make_view(resp_key, &f.resp_headers, &f.resp_body),
                None => BodyView::default(),
            };
        }
    }

    fn flow(&self, id: u64) -> Option<Flow> {
        let s = self.store.lock();
        s.flows.binary_search_by_key(&id, |f| f.id).ok().map(|i| s.flows[i].clone())
    }

    /// Raw request / response text, rebuilt only when the flow changes (not every frame).
    fn raw_text(&mut self, resp: bool, f: &Flow) -> Arc<str> {
        let key = (resp, f.id, f.req_body.len(), f.resp_body.len(), f.state, f.resp_headers.len());
        if let Some((k, t)) = &self.raw_cache
            && *k == key
        {
            return t.clone();
        }
        let t: Arc<str> = if resp { body::raw_response(f) } else { body::raw_request(f) }.into();
        self.raw_cache = Some((key, t.clone()));
        t
    }

    fn select(&mut self, id: Option<u64>) {
        if self.selected != id {
            self.selected = id;
            self.view_dirty = true;
        }
    }

    fn run(&mut self, a: Action, ctx: &egui::Context) {
        match a {
            Action::Repeat(id) => {
                if let Some(f) = self.flow(id) {
                    let p = self.proxy.clone();
                    self.rt.spawn(proxy::send_manual(p, f.method.clone(), f.url(), f.req_headers.clone(), f.req_body.clone(), "repeat"));
                }
            }
            Action::Edit(id) => {
                if let Some(f) = self.flow(id) {
                    self.compose = Some(Compose {
                        method: f.method.clone(),
                        url: f.url(),
                        headers: f
                            .req_headers
                            .iter()
                            .filter(|(k, _)| !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("proxy-connection"))
                            .map(|(k, v)| format!("{k}: {v}"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                        body: String::from_utf8_lossy(&f.req_body).into_owned(),
                    });
                }
            }
            Action::CopyUrl(id) => {
                if let Some(f) = self.flow(id) {
                    ctx.copy_text(f.url());
                    self.toast("URL copied", false);
                }
            }
            Action::CopyCurl(id) => {
                if let Some(f) = self.flow(id) {
                    ctx.copy_text(body::curl(&f));
                    self.toast("cURL command copied", false);
                }
            }
            Action::CopyResponse(id) => {
                if let Some(f) = self.flow(id) {
                    let data = body::decode(&f.resp_headers, &f.resp_body).unwrap_or_else(|_| f.resp_body.to_vec());
                    ctx.copy_text(String::from_utf8_lossy(&data).into_owned());
                    self.toast("Response body copied", false);
                }
            }
            Action::SaveResponse(id) => {
                if let Some(f) = self.flow(id) {
                    let data = body::decode(&f.resp_headers, &f.resp_body).unwrap_or_else(|_| f.resp_body.to_vec());
                    let name = f.path.split('?').next().unwrap_or("").rsplit('/').next().unwrap_or("").to_owned();
                    let name = if name.is_empty() { "response.bin".to_owned() } else { name };
                    if let Some(p) = rfd::FileDialog::new().set_file_name(&name).save_file() {
                        match std::fs::write(&p, data) {
                            Ok(()) => self.toast(format!("Saved {}", p.display()), false),
                            Err(e) => self.toast(format!("{}: {e}", p.display()), true),
                        }
                    }
                }
            }
            Action::Block(host) => {
                self.settings.rules.push(Rule {
                    enabled: true,
                    kind: RuleKind::Block,
                    pattern: format!("*://{host}/*"),
                    target: String::new(),
                    status: 200,
                });
                self.apply_settings();
                self.rules_open = true;
            }
            Action::MapLocal(id) => {
                if let Some(f) = self.flow(id) {
                    // Start from the current response so it can be edited.
                    let data = body::decode(&f.resp_headers, &f.resp_body).unwrap_or_else(|_| f.resp_body.to_vec());
                    let ext = match f.mime().as_str() {
                        m if m.contains("json") => "json",
                        m if m.contains("html") => "html",
                        m if m.contains("javascript") => "js",
                        m if m.contains("css") => "css",
                        _ => "txt",
                    };
                    let dir = Settings::dir().join("maplocal");
                    let _ = std::fs::create_dir_all(&dir);
                    // Flow ids restart every run: a timestamp keeps older rules' files intact.
                    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S%3f");
                    let file = dir.join(format!("{}-{stamp}.{ext}", sanitize(&f.host)));
                    if let Err(e) = std::fs::write(&file, data) {
                        self.toast(format!("Map Local: {}: {e}", file.display()), true);
                        return;
                    }
                    let url = f.url();
                    self.settings.rules.push(Rule {
                        enabled: true,
                        kind: RuleKind::MapLocal,
                        pattern: url.split('?').next().unwrap_or(&url).to_owned() + "*",
                        target: file.to_string_lossy().into_owned(),
                        status: f.status.unwrap_or(200),
                    });
                    self.apply_settings();
                    self.rules_open = true;
                    self.toast(format!("Map Local file: {} — edit it, the next request gets its content", file.display()), false);
                }
            }
            Action::MapRemote(id) => {
                if let Some(f) = self.flow(id) {
                    self.settings.rules.push(Rule {
                        enabled: true,
                        kind: RuleKind::MapRemote,
                        pattern: format!("{}://{}/*", f.scheme, f.authority()),
                        target: "http://localhost:3000".into(),
                        status: 200,
                    });
                    self.apply_settings();
                    self.rules_open = true;
                }
            }
            Action::BypassSsl(host) => {
                if !self.settings.ssl_exclude.contains(&host) {
                    self.settings.ssl_exclude.push(host.clone());
                    self.apply_settings();
                }
                self.toast(format!("{host} added to the SSL bypass list"), false);
            }
            Action::Delete(id) => self.store.remove(&[id]),
            Action::FilterHost(h) => {
                self.host_filter = Some(h);
                self.view_dirty = true;
            }
        }
    }

    // ------------------------------------------------------------------ UI parts

    fn shortcuts(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let typing = ui.ctx().memory(|m| m.focused().is_some());
        let (down, up, cmd_f, cmd_k, cmd_r, del, cmd_c) = ui.input(|i| {
            (
                i.key_pressed(egui::Key::ArrowDown),
                i.key_pressed(egui::Key::ArrowUp),
                i.modifiers.command && i.key_pressed(egui::Key::F),
                i.modifiers.command && i.key_pressed(egui::Key::K),
                i.modifiers.command && i.key_pressed(egui::Key::R),
                i.key_pressed(egui::Key::Delete) || i.key_pressed(egui::Key::Backspace),
                i.modifiers.command && i.modifiers.shift && i.key_pressed(egui::Key::C),
            )
        });
        if cmd_f {
            self.filter_focus = true;
        }
        if typing {
            return; // ⌘K / ⌫ … belong to the text field then
        }
        if cmd_k {
            self.store.clear();
            ui.ctx().forget_all_images();
        }
        if (down || up) && !self.rows.is_empty() {
            let pos = self.selected.and_then(|id| self.rows.iter().position(|r| r.id == id));
            let next = match (pos, down) {
                (None, _) => 0,
                (Some(p), true) => (p + 1).min(self.rows.len() - 1),
                (Some(p), false) => p.saturating_sub(1),
            };
            self.select(Some(self.rows[next].id));
            self.scroll_to_sel = true;
        }
        if let Some(id) = self.selected {
            if cmd_r {
                actions.push(Action::Repeat(id));
            }
            if del {
                actions.push(Action::Delete(id));
            }
            if cmd_c {
                actions.push(Action::CopyCurl(id));
            }
        }
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            let dark = ui.visuals().dark_mode;
            let rec = self.recording;
            let rec_label = if rec {
                RichText::new("⏺ Recording").color(Color32::from_rgb(220, 60, 60))
            } else {
                RichText::new("⏸ Paused")
            };
            if ui.button(rec_label).on_hover_text("Start / pause capturing").clicked() {
                self.store.lock().recording = !rec;
            }
            if ui.button("🗑 Clear").on_hover_text("Clear all traffic (⌘K)").clicked() {
                self.store.clear();
                ctx.forget_all_images();
            }
            theme::vsep(ui);
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("🔍 Filter URL, method, status… (⌘F)")
                    .desired_width(240.0),
            );
            if self.filter_focus {
                r.request_focus();
                self.filter_focus = false;
            }
            if r.changed() {
                self.view_dirty = true;
            }
            let (sf, tf) = (self.status_filter, self.type_filter);
            egui::ComboBox::from_id_salt("status_filter").selected_text(sf.label()).width(96.0).show_ui(ui, |ui| {
                for v in StatusFilter::ALL {
                    ui.selectable_value(&mut self.status_filter, v, v.label());
                }
            });
            egui::ComboBox::from_id_salt("type_filter").selected_text(tf.label()).width(96.0).show_ui(ui, |ui| {
                for v in TypeFilter::ALL {
                    ui.selectable_value(&mut self.type_filter, v, v.label());
                }
            });
            if sf != self.status_filter || tf != self.type_filter {
                self.view_dirty = true;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("⚙").on_hover_text("Settings").clicked() {
                    self.open_settings();
                }
                let cert = match self.ca_trusted {
                    Some(false) => RichText::new("🔒 Certificate ⚠").color(ui.visuals().warn_fg_color),
                    _ => RichText::new("🔒 Certificate"),
                };
                if ui.button(cert).on_hover_text("Root certificate: install / trust, phone setup").clicked() {
                    self.cert_open = true;
                    self.check_trust(ctx);
                }
                let n_rules = self.settings.rules.iter().filter(|r| r.enabled).count();
                let rules = if n_rules > 0 { format!("⚑ Rules ({n_rules})") } else { "⚑ Rules".into() };
                if ui.button(rules).on_hover_text("Block, Map Local, Map Remote").clicked() {
                    self.rules_open = true;
                }
                if ui.button("✏ Compose").on_hover_text("Build and send a request").clicked() {
                    self.compose = Some(Compose { method: "GET".into(), url: "https://".into(), ..Default::default() });
                }
                ui.menu_button("⬇ Export", |ui| {
                    if ui.button("HAR (shown requests)…").clicked() {
                        self.export_har(true, ui.ctx());
                        ui.close();
                    }
                    if ui.button("HAR (all requests)…").clicked() {
                        self.export_har(false, ui.ctx());
                        ui.close();
                    }
                });
                theme::vsep(ui);
                let mut ssl = self.settings.ssl_proxying;
                if ui
                    .toggle_value(&mut ssl, "🔓 SSL")
                    .on_hover_text("Decrypt HTTPS traffic (needs the root certificate trusted)")
                    .changed()
                {
                    self.settings.ssl_proxying = ssl;
                    self.apply_settings();
                }
                let mut sys = self.sysproxy_on;
                let label = if self.sysproxy_busy { "🌐 System proxy…" } else { "🌐 System proxy" };
                if ui
                    .add_enabled(!self.sysproxy_busy, egui::Button::selectable(sys, label))
                    .on_hover_text("Route this computer's traffic through proxykepler (restored on exit)")
                    .clicked()
                {
                    sys = !sys;
                    self.set_sysproxy(sys, ctx);
                }
                let _ = dark;
            });
        });
    }

    fn export_har(&mut self, shown_only: bool, ctx: &egui::Context) {
        let ids: std::collections::HashSet<u64> = self.rows.iter().map(|r| r.id).collect();
        let name = format!("proxykepler-{}.har", chrono::Local::now().format("%Y%m%d-%H%M%S"));
        let Some(p) = rfd::FileDialog::new().set_file_name(&name).add_filter("HAR", &["har"]).save_file() else { return };
        // Copy the flows out (bodies are shared `Bytes`) so the proxy isn't blocked while
        // bodies are decoded; build and write the file off the UI thread.
        let flows: Vec<Flow> = {
            let s = self.store.lock();
            s.flows.iter().filter(|f| !shown_only || ids.contains(&f.id)).cloned().collect()
        };
        self.toast(format!("Exporting {} requests…", flows.len()), false);
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let refs: Vec<&Flow> = flows.iter().collect();
            let msg = match std::fs::write(&p, body::har(&refs)) {
                Ok(()) => Msg::Toast(format!("Exported {}", p.display())),
                Err(e) => Msg::Error(format!("{}: {e}", p.display())),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if let Some(e) = &self.listen_error {
                ui.colored_label(ui.visuals().error_fg_color, format!("⚠ {e}"));
            } else {
                ui.colored_label(Color32::from_rgb(60, 170, 90), "●");
                ui.label(&self.listen_status);
            }
            if self.settings.listen_lan {
                for ip in sysproxy::lan_ips() {
                    ui.weak(format!("· LAN {ip}:{}", self.settings.port));
                }
            }
            theme::vsep(ui);
            ui.weak(format!("{} shown / {} captured", self.rows.len(), self.total));
            if !self.settings.ssl_proxying {
                theme::vsep(ui);
                ui.weak("SSL proxying off");
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let small = |t: String| RichText::new(t).small();
                if let Some(tag) = &self.update.available {
                    let r = ui.add(
                        egui::Label::new(small(format!("⬆ Update to {tag}")).strong().color(theme::accent(ui.visuals().dark_mode)))
                            .sense(egui::Sense::click()),
                    );
                    if r.on_hover_text("A newer proxykepler is released — click to update").clicked() {
                        self.update.dialog = true;
                    }
                    ui.weak(small("·".into()));
                }
                ui.weak(small(format!("proxykepler v{}", crate::update::CURRENT)))
                    .on_hover_text(format!("Version {} · built for {}", crate::update::CURRENT, std::env::consts::OS));
                if let Some((msg, err, _)) = &self.toast {
                    ui.weak(small("·".into()));
                    let c = if *err { ui.visuals().error_fg_color } else { theme::accent(ui.visuals().dark_mode) };
                    ui.colored_label(c, msg);
                }
            });
        });
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.label(RichText::new("DOMAINS").small().strong().weak());
        ui.add(egui::TextEdit::singleline(&mut self.host_search).hint_text("Find domain").desired_width(f32::INFINITY));
        ui.add_space(4.0);
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            let all = self.host_filter.is_none();
            if ui
                .add_sized([ui.available_width(), 22.0], egui::Button::selectable(all, format!("All traffic  ({})", self.total)).right_text(""))
                .clicked()
            {
                self.host_filter = None;
                self.view_dirty = true;
            }
            let needle = self.host_search.to_lowercase();
            let mut pick = None;
            let mut actions = Vec::new();
            for (h, n) in &self.hosts {
                if !needle.is_empty() && !h.to_lowercase().contains(&needle) {
                    continue;
                }
                let sel = self.host_filter.as_deref() == Some(h.as_str());
                let r = ui.add_sized(
                    [ui.available_width(), 22.0],
                    egui::Button::selectable(sel, RichText::new(h.as_str())).right_text(RichText::new(n.to_string()).weak()),
                );
                if r.clicked() {
                    pick = Some(h.clone());
                }
                r.context_menu(|ui| {
                    if ui.button("Copy domain").clicked() {
                        ui.ctx().copy_text(h.clone());
                        ui.close();
                    }
                    if ui.button("Block domain").clicked() {
                        actions.push(Action::Block(h.clone()));
                        ui.close();
                    }
                    if ui.button("Bypass SSL for domain").clicked() {
                        actions.push(Action::BypassSsl(h.clone()));
                        ui.close();
                    }
                });
            }
            if let Some(h) = pick {
                self.host_filter = if self.host_filter.as_ref() == Some(&h) { None } else { Some(h) };
                self.view_dirty = true;
            }
            let ctx = ui.ctx().clone();
            for a in actions {
                self.run(a, &ctx);
            }
        });
    }

    fn table(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if self.rows.is_empty() {
            ui.centered_and_justified(|ui| {
                let msg = if self.total == 0 {
                    format!(
                        "No traffic yet.\n\nTurn on 🌐 System proxy, or point an app at 127.0.0.1:{}\n\
                         e.g.  curl -x http://127.0.0.1:{} https://example.com\n\n\
                         Trust the root certificate (🔒 Certificate) to see HTTPS content.",
                        self.settings.port, self.settings.port
                    )
                } else {
                    "Nothing matches the filter.".into()
                };
                ui.label(RichText::new(msg).weak());
            });
            return;
        }
        let dark = ui.visuals().dark_mode;
        let weak = ui.visuals().weak_text_color();
        let sel_idx = if self.scroll_to_sel { self.selected.and_then(|id| self.rows.iter().position(|r| r.id == id)) } else { None };
        self.scroll_to_sel = false;
        let mut tb = TableBuilder::new(ui)
            .id_salt("flows")
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .stick_to_bottom(self.settings.auto_scroll)
            .min_scrolled_height(0.0)
            .max_scroll_height(f32::INFINITY)
            .column(Column::exact(52.0))
            .column(Column::initial(50.0).at_least(40.0))
            .column(Column::initial(62.0).at_least(44.0))
            .column(Column::initial(190.0).at_least(60.0).clip(true))
            .column(Column::remainder().at_least(120.0).clip(true))
            .column(Column::initial(84.0).at_least(40.0).clip(true))
            .column(Column::initial(72.0).at_least(40.0))
            .column(Column::initial(72.0).at_least(40.0))
            .column(Column::initial(92.0).at_least(60.0));
        if let Some(i) = sel_idx {
            tb = tb.scroll_to_row(i, None);
        }
        let mut clicked = None;
        tb.header(22.0, |mut h| {
            for t in ["#", "Status", "Method", "Host", "Path", "Type", "Size", "Time", "Started"] {
                h.col(|ui| {
                    ui.label(RichText::new(t).small().strong());
                });
            }
        })
        .body(|body| {
            body.rows(22.0, self.rows.len(), |mut row| {
                let r = &self.rows[row.index()];
                row.set_selected(self.selected == Some(r.id));
                let failed = r.state == State::Failed;
                let text_color = if failed {
                    Some(if dark { Color32::from_rgb(248, 113, 113) } else { Color32::from_rgb(200, 40, 40) })
                } else if r.state == State::Pending {
                    Some(weak)
                } else {
                    None
                };
                let rt = |s: &str| {
                    let t = RichText::new(s);
                    match text_color {
                        Some(c) => t.color(c),
                        None => t,
                    }
                };
                row.col(|ui| {
                    ui.label(RichText::new(r.id.to_string()).weak().monospace());
                });
                row.col(|ui| {
                    match (r.status, r.state) {
                        (Some(s), _) => ui.label(RichText::new(s.to_string()).monospace().color(status_color(s, dark))),
                        (None, State::Pending) => ui.label(RichText::new("…").weak()),
                        (None, _) => ui.label(RichText::new("ERR").monospace().color(status_color(599, dark))),
                    };
                });
                row.col(|ui| {
                    let m = match r.kind {
                        Kind::WebSocket => "WS",
                        _ => r.method.as_str(),
                    };
                    ui.label(rt(m).monospace().strong());
                });
                row.col(|ui| {
                    ui.label(rt(&r.host));
                });
                row.col(|ui| {
                    if let Some(tag) = &r.tag {
                        ui.label(RichText::new(tag).small().color(theme::accent(dark)));
                    }
                    let p = if r.kind == Kind::Tunnel { "(encrypted tunnel)" } else { r.path.as_str() };
                    ui.label(rt(p)).on_hover_text(&r.url);
                });
                row.col(|ui| {
                    let t = match r.kind {
                        Kind::Tunnel => "tunnel".to_owned(),
                        Kind::WebSocket => "websocket".to_owned(),
                        Kind::Http => r.mime.rsplit('/').next().unwrap_or("").to_owned(),
                    };
                    ui.label(RichText::new(t).weak());
                });
                row.col(|ui| {
                    if r.state != State::Pending || r.size > 0 {
                        ui.label(rt(&human_bytes(r.size)));
                    }
                });
                row.col(|ui| {
                    let d = r.duration.unwrap_or_else(|| r.started.elapsed().as_secs_f64() * 1000.0);
                    ui.label(rt(&fmt_ms(d)));
                });
                row.col(|ui| {
                    ui.label(RichText::new(&r.time).weak().monospace());
                });
                let resp = row.response();
                if resp.clicked() || resp.secondary_clicked() {
                    clicked = Some(r.id);
                }
                let (id, host) = (r.id, r.host.clone());
                let kind = r.kind;
                resp.context_menu(|ui| row_menu(ui, id, &host, kind, actions));
            });
        });
        if self.rows.iter().any(|r| r.state == State::Pending) {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
        if let Some(id) = clicked {
            self.select(Some(id));
        }
    }

    fn detail(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let Some(f) = self.sel.clone() else {
            ui.centered_and_justified(|ui| ui.label(RichText::new("Select a request to inspect it").weak()));
            return;
        };
        // Summary line.
        ui.horizontal(|ui| {
            let dark = ui.visuals().dark_mode;
            if let Some(s) = f.status {
                ui.label(RichText::new(format!("{s} {}", body::reason(s))).strong().color(status_color(s, dark)));
            }
            ui.label(RichText::new(&f.method).monospace().strong());
            ui.add(egui::Label::new(RichText::new(f.url()).monospace()).truncate()).on_hover_text(f.url());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if f.kind != Kind::Tunnel {
                    ui.menu_button("…", |ui| row_menu(ui, f.id, &f.host, f.kind, actions));
                    if ui.button("✏ Edit").on_hover_text("Edit and send again").clicked() {
                        actions.push(Action::Edit(f.id));
                    }
                    if ui.button("↻ Repeat").on_hover_text("Send again (⌘R)").clicked() {
                        actions.push(Action::Repeat(f.id));
                    }
                }
            });
        });
        ui.separator();
        let w = ui.available_width();
        egui::Panel::left("req_pane")
            .resizable(true)
            .default_size(w * 0.45)
            .min_size(200.0)
            .frame(egui::Frame::new().inner_margin(egui::Margin { right: 6, ..Default::default() }))
            .show(ui, |ui| self.request_pane(ui, &f));
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(egui::Margin { left: 6, ..Default::default() }))
            .show(ui, |ui| self.response_pane(ui, &f));
    }

    fn request_pane(&mut self, ui: &mut egui::Ui, f: &Flow) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("REQUEST").small().strong().weak());
            let q = body::query_pairs(&f.path).len();
            for (t, label) in [
                (ReqTab::Overview, "Overview".to_string()),
                (ReqTab::Headers, format!("Headers {}", f.req_headers.len())),
                (ReqTab::Query, if q > 0 { format!("Query {q}") } else { "Query".into() }),
                (ReqTab::Body, if f.req_body.is_empty() { "Body".into() } else { format!("Body {}", human_bytes(f.req_body.len() as u64)) }),
                (ReqTab::Cookies, "Cookies".into()),
                (ReqTab::Raw, "Raw".into()),
            ] {
                ui.selectable_value(&mut self.req_tab, t, label);
            }
        });
        ui.separator();
        match self.req_tab {
            ReqTab::Overview => scroll(ui, "req_over", |ui| overview(ui, f)),
            ReqTab::Headers => scroll(ui, "req_h", |ui| kv_grid(ui, "req_hg", &f.req_headers)),
            ReqTab::Query => scroll(ui, "req_q", |ui| {
                let q = body::query_pairs(&f.path);
                if q.is_empty() {
                    ui.weak("No query parameters");
                } else {
                    kv_grid(ui, "req_qg", &q);
                }
                let ct = f.req_header("content-type").unwrap_or("");
                if ct.contains("x-www-form-urlencoded") {
                    ui.add_space(8.0);
                    ui.label(RichText::new("FORM").small().strong().weak());
                    kv_grid(ui, "req_form", &body::form_pairs(&String::from_utf8_lossy(&f.req_body)));
                }
            }),
            ReqTab::Body => {
                let (mut mode, mut wrap) = (self.body_mode, self.wrap);
                body_ui(ui, "req_body", &mut self.req_view, &mut mode, &mut wrap, f.req_truncated);
                (self.body_mode, self.wrap) = (mode, wrap);
            }
            ReqTab::Cookies => scroll(ui, "req_c", |ui| {
                let (c, _) = body::cookies(f);
                if c.is_empty() {
                    ui.weak("No cookies sent");
                } else {
                    kv_grid(ui, "req_cg", &c);
                }
            }),
            ReqTab::Raw => {
                let text = self.raw_text(false, f);
                text_block(ui, "req_raw", &text);
            }
        }
    }

    fn response_pane(&mut self, ui: &mut egui::Ui, f: &Flow) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("RESPONSE").small().strong().weak());
            for (t, label) in [
                (RespTab::Headers, format!("Headers {}", f.resp_headers.len())),
                (RespTab::Body, if f.resp_size == 0 { "Body".into() } else { format!("Body {}", human_bytes(f.resp_size)) }),
                (RespTab::Cookies, "Cookies".into()),
                (RespTab::Raw, "Raw".into()),
            ] {
                ui.selectable_value(&mut self.resp_tab, t, label);
            }
        });
        ui.separator();
        if let Some(e) = &f.error {
            ui.colored_label(ui.visuals().error_fg_color, format!("⚠ {e}"));
            ui.add_space(4.0);
        }
        if f.kind == Kind::Tunnel && f.error.is_none() {
            ui.weak(format!(
                "Encrypted tunnel to {}:{} — passed through without decryption.\n\
                 Enable 🔓 SSL (and make sure the host isn't in the bypass list) to see its requests.",
                f.host, f.port
            ));
            return;
        }
        if f.status.is_none() {
            if f.state == State::Pending {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.weak("Waiting for the response…");
                });
            }
            return;
        }
        match self.resp_tab {
            RespTab::Headers => scroll(ui, "resp_h", |ui| kv_grid(ui, "resp_hg", &f.resp_headers)),
            RespTab::Body => {
                let (mut mode, mut wrap) = (self.body_mode, self.wrap);
                body_ui(ui, "resp_body", &mut self.resp_view, &mut mode, &mut wrap, f.resp_truncated);
                (self.body_mode, self.wrap) = (mode, wrap);
            }
            RespTab::Cookies => scroll(ui, "resp_c", |ui| {
                let (_, c) = body::cookies(f);
                if c.is_empty() {
                    ui.weak("No Set-Cookie headers");
                }
                for v in c {
                    ui.add(egui::Label::new(RichText::new(v).monospace()).selectable(true));
                    ui.separator();
                }
            }),
            RespTab::Raw => {
                let text = self.raw_text(true, f);
                text_block(ui, "resp_raw", &text);
            }
        }
    }

    // ------------------------------------------------------------------ windows

    fn open_settings(&mut self) {
        let s = self.settings.clone();
        self.settings_draft = Some(SettingsDraft {
            port: s.port.to_string(),
            include: s.ssl_include.join("\n"),
            exclude: s.ssl_exclude.join("\n"),
            s,
        });
        self.settings_open = true;
        self.data_usage = crate::data::usage(&Settings::dir());
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.settings_open {
            return;
        }
        let mut open = true;
        let mut apply = false;
        let mut data_actions: Vec<Confirm> = Vec::new();
        let mut clear_traffic = false;
        egui::Window::new("Settings").open(&mut open).collapsible(false).default_width(520.0).show(ctx, |ui| {
            let Some(d) = &mut self.settings_draft else { return };
            egui::Grid::new("settings_grid").num_columns(2).spacing([12.0, 10.0]).show(ui, |ui| {
                ui.label("Port");
                ui.add(egui::TextEdit::singleline(&mut d.port).desired_width(80.0));
                ui.end_row();
                ui.label("Listen");
                ui.vertical(|ui| {
                    ui.checkbox(&mut d.s.listen_lan, "on all interfaces (phones, other machines on the LAN)");
                    if d.s.listen_lan {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            "No password: anyone on this network can send traffic through this computer \
                             (this computer's localhost stays off limits to them). Use trusted networks only.",
                        );
                    }
                });
                ui.end_row();
                ui.label("HTTPS");
                ui.checkbox(&mut d.s.ssl_proxying, "decrypt HTTPS (SSL proxying)");
                ui.end_row();
                ui.label("Upstream");
                ui.checkbox(&mut d.s.insecure_upstream, "accept invalid server certificates (self-signed dev servers)");
                ui.end_row();
                ui.label("List");
                ui.checkbox(&mut d.s.auto_scroll, "follow new requests (scroll to bottom)");
                ui.end_row();
                ui.label("Theme");
                egui::ComboBox::from_id_salt("theme").selected_text(d.s.theme.label()).show_ui(ui, |ui| {
                    for t in ThemeChoice::ALL {
                        ui.selectable_value(&mut d.s.theme, t, t.label());
                    }
                });
                ui.end_row();
            });
            ui.add_space(8.0);
            ui.columns(2, |c| {
                c[0].label(RichText::new("SSL only for these hosts").strong());
                c[0].weak("one pattern per line, * wildcards; empty = all hosts");
                c[0].add(egui::TextEdit::multiline(&mut d.include).desired_rows(6).desired_width(f32::INFINITY).code_editor());
                c[1].label(RichText::new("Never decrypt (bypass)").strong());
                c[1].weak("pinned apps, OS services");
                c[1].add(egui::TextEdit::multiline(&mut d.exclude).desired_rows(6).desired_width(f32::INFINITY).code_editor());
            });
            ui.add_space(8.0);
            ui.separator();
            ui.label(RichText::new("Data & privacy").strong());
            ui.weak(
                "Captured traffic is kept in memory only (never written to disk) and is gone when you quit. \
                 On disk: settings, the root certificate + key, and Map Local response copies.",
            );
            let (files, bytes) = self.data_usage;
            let ml = crate::data::usage(&crate::data::maplocal_dir());
            ui.horizontal(|ui| {
                ui.weak(format!("{} — {files} files, {}", Settings::dir().display(), human_bytes(bytes)));
                if ui.small_button("Show").clicked() {
                    sysproxy::reveal(&self.ca.cert_path);
                }
            });
            ui.horizontal(|ui| {
                if ui.button("Clear captured traffic").clicked() {
                    clear_traffic = true;
                }
                if ui
                    .add_enabled(ml.0 > 0, egui::Button::new(format!("Delete Map Local files ({})", ml.0)))
                    .on_hover_text("Response copies made by right-click › Map Local, and the rules using them")
                    .clicked()
                {
                    data_actions.push(Confirm::MapLocal);
                }
                let danger = ui.visuals().error_fg_color;
                if ui
                    .add_enabled(!self.wiping, egui::Button::new(RichText::new("Delete all data & quit…").color(danger)))
                    .on_hover_text("Settings, rules, root certificate (also from the keychain), Map Local files")
                    .clicked()
                {
                    data_actions.push(Confirm::All);
                }
            });
            ui.weak("Exported HAR files and saved bodies are wherever you saved them — delete those yourself.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(theme::primary(ui, "Save")).clicked() {
                        apply = true;
                    }
                });
            });
        });
        if clear_traffic {
            self.store.clear();
            ctx.forget_all_images();
            self.toast("Captured traffic cleared", false);
        }
        if let Some(c) = data_actions.pop() {
            self.confirm = Some(c);
        }
        if apply && let Some(d) = self.settings_draft.take() {
            let mut s = d.s;
            match d.port.trim().parse::<u16>() {
                Ok(p) if p > 0 => s.port = p,
                _ => {
                    self.toast("Invalid port", true);
                    self.settings_draft = Some(SettingsDraft { s, ..d });
                    return;
                }
            }
            let lines = |t: &str| t.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect::<Vec<_>>();
            s.ssl_include = lines(&d.include);
            s.ssl_exclude = lines(&d.exclude);
            let restart = s.port != self.settings.port || s.listen_lan != self.settings.listen_lan;
            if s.theme != self.settings.theme {
                theme::set_choice(ctx, s.theme);
            }
            // Rules and runtime-only fields may have changed meanwhile: keep the live ones.
            s.rules = self.settings.rules.clone();
            s.system_proxy_left_on = self.settings.system_proxy_left_on;
            self.settings = s;
            self.apply_settings();
            if restart {
                self.start_server();
                if self.sysproxy_on {
                    self.set_sysproxy(true, ctx);
                }
            }
            open = false;
        }
        self.settings_open = open;
    }

    fn cert_window(&mut self, ctx: &egui::Context) {
        if !self.cert_open {
            return;
        }
        let mut open = true;
        egui::Window::new("Root certificate").open(&mut open).collapsible(false).default_width(560.0).show(ctx, |ui| {
            ui.label(
                "To read HTTPS traffic, proxykepler signs certificates with its own root CA. \
                 Devices and apps must trust this CA. It is unique to this computer and never leaves it.",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                match self.ca_trusted {
                    Some(true) => ui.colored_label(Color32::from_rgb(60, 170, 90), "✔ Trusted by this computer"),
                    Some(false) => ui.colored_label(ui.visuals().warn_fg_color, "⚠ Not trusted yet"),
                    None => ui.weak("Trust status unknown on this OS"),
                };
            });
            ui.horizontal(|ui| {
                ui.weak("File:");
                ui.add(egui::Label::new(RichText::new(self.ca.cert_path.display().to_string()).monospace()).selectable(true));
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.add(theme::primary(ui, "Install & trust on this computer")).clicked() {
                    let (tx, path, ctx) = (self.tx.clone(), self.ca.cert_path.clone(), ctx.clone());
                    std::thread::spawn(move || {
                        let r = sysproxy::trust_ca(&path);
                        let _ = tx.send(match r {
                            Ok(m) => Msg::Toast(m),
                            Err(e) => Msg::Error(e),
                        });
                        let _ = tx.send(Msg::Trusted(sysproxy::ca_trusted(&path)));
                        ctx.request_repaint();
                    });
                }
                if ui.button("Show in folder").clicked() {
                    sysproxy::reveal(&self.ca.cert_path);
                }
                if ui.button("Copy PEM").clicked() {
                    ctx.copy_text(self.ca.cert_pem.clone());
                }
            });
            ui.add_space(10.0);
            ui.label(RichText::new("Terminal / CLI tools").strong());
            let p = self.settings.port;
            let ca = self.ca.cert_path.display().to_string();
            let bundle = self.ca.bundle_path().display().to_string();
            let env = format!(
                "export http_proxy=http://127.0.0.1:{p} https_proxy=http://127.0.0.1:{p} \
                 HTTP_PROXY=http://127.0.0.1:{p} HTTPS_PROXY=http://127.0.0.1:{p}\n\
                 export SSL_CERT_FILE=\"{bundle}\" CURL_CA_BUNDLE=\"{bundle}\" \
                 REQUESTS_CA_BUNDLE=\"{bundle}\" NODE_EXTRA_CA_CERTS=\"{ca}\""
            );
            ui.add(
                egui::Label::new(RichText::new(&env).font(FontId::monospace(11.5)))
                    .selectable(true)
                    .wrap_mode(egui::TextWrapMode::Wrap),
            );
            if ui.button("Copy shell setup").clicked() {
                ctx.copy_text(env);
                self.toast("Paste into a terminal: its tools will use proxykepler", false);
            }
            ui.weak("The bundle is the system CAs plus the proxykepler CA, so bypassed hosts still verify.");
            ui.add_space(10.0);
            ui.label(RichText::new("Phones & other devices").strong());
            let ips = sysproxy::lan_ips();
            let ip = ips.first().cloned().unwrap_or_else(|| "<this computer's IP>".into());
            if !self.settings.listen_lan {
                ui.colored_label(ui.visuals().warn_fg_color, "Turn on \"Listen on all interfaces\" in ⚙ Settings first.");
            }
            ui.label(format!(
                "1. Same Wi-Fi: set the HTTP proxy to {ip} port {p}.\n\
                 2. Open http://{} in the device browser and download the certificate.\n\
                 3. iOS: Settings › General › VPN & Device Management › install the profile, then \
                    Settings › General › About › Certificate Trust Settings › enable it.\n   \
                    Android: Settings › Security › Encryption & credentials › Install a certificate › CA \
                    (apps only trust user CAs when they opt in).",
                proxy::CERT_HOST
            ));
        });
        self.cert_open = open;
    }

    fn rules_window(&mut self, ctx: &egui::Context) {
        if !self.rules_open {
            return;
        }
        let mut open = true;
        let mut changed = false;
        egui::Window::new("Rules").open(&mut open).collapsible(false).min_width(860.0).show(ctx, |ui| {
            ui.weak(
                "First enabled rule whose pattern matches the full URL wins. * matches anything, \
                 e.g. https://api.example.com/v1/*",
            );
            ui.add_space(6.0);
            let mut remove = None;
            egui::Grid::new("rules").num_columns(6).striped(true).spacing([8.0, 6.0]).show(ui, |ui| {
                ui.strong("On");
                ui.strong("Action");
                ui.strong("URL pattern");
                ui.strong("Target");
                ui.strong("Status");
                ui.label("");
                ui.end_row();
                for (i, r) in self.settings.rules.iter_mut().enumerate() {
                    changed |= ui.checkbox(&mut r.enabled, "").changed();
                    let before = r.kind;
                    egui::ComboBox::from_id_salt(("rk", i)).selected_text(r.kind.label()).width(100.0).show_ui(ui, |ui| {
                        for k in RuleKind::ALL {
                            ui.selectable_value(&mut r.kind, k, k.label());
                        }
                    });
                    changed |= before != r.kind;
                    changed |= ui
                        .add_sized([300.0, 24.0], egui::TextEdit::singleline(&mut r.pattern).hint_text("https://host/path*"))
                        .changed();
                    match r.kind {
                        RuleKind::Block => {
                            ui.weak("answers 403");
                            ui.label("");
                        }
                        RuleKind::MapLocal => {
                            ui.horizontal(|ui| {
                                changed |= ui
                                    .add_sized([200.0, 24.0], egui::TextEdit::singleline(&mut r.target).hint_text("file"))
                                    .changed();
                                if ui.small_button("…").on_hover_text("Pick file").clicked()
                                    && let Some(p) = rfd::FileDialog::new().pick_file()
                                {
                                    r.target = p.to_string_lossy().into_owned();
                                    changed = true;
                                }
                            });
                            changed |= ui.add(egui::DragValue::new(&mut r.status).range(100..=599)).changed();
                        }
                        RuleKind::MapRemote => {
                            changed |= ui
                                .add_sized([230.0, 24.0], egui::TextEdit::singleline(&mut r.target).hint_text("http://localhost:3000"))
                                .changed();
                            ui.label("");
                        }
                    }
                    if ui.small_button("🗑").clicked() {
                        remove = Some(i);
                    }
                    ui.end_row();
                }
            });
            if let Some(i) = remove {
                self.settings.rules.remove(i);
                changed = true;
            }
            ui.add_space(6.0);
            if ui.button("+ Add rule").clicked() {
                self.settings.rules.push(Rule { enabled: true, status: 200, ..Default::default() });
                changed = true;
            }
        });
        if changed {
            self.apply_settings();
        }
        self.rules_open = open;
    }

    fn compose_window(&mut self, ctx: &egui::Context) {
        let Some(c) = &mut self.compose else { return };
        let mut open = true;
        let mut send = false;
        egui::Window::new("Compose request").open(&mut open).collapsible(false).default_width(640.0).show(ctx, |ui| {
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("cm").selected_text(c.method.clone()).width(84.0).show_ui(ui, |ui| {
                    for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
                        ui.selectable_value(&mut c.method, m.to_owned(), m);
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut c.url).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
            });
            ui.add_space(4.0);
            ui.label(RichText::new("Headers").strong());
            ui.weak("Name: value, one per line");
            ui.add(egui::TextEdit::multiline(&mut c.headers).code_editor().desired_rows(7).desired_width(f32::INFINITY));
            ui.label(RichText::new("Body").strong());
            ui.add(egui::TextEdit::multiline(&mut c.body).code_editor().desired_rows(8).desired_width(f32::INFINITY));
            ui.horizontal(|ui| {
                ui.weak("The result appears in the traffic list (tagged \"composed\").");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(theme::primary(ui, "Send")).clicked() {
                        send = true;
                    }
                });
            });
        });
        if send {
            let headers: Vec<(String, String)> = c
                .headers
                .lines()
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                .filter(|(k, _)| !k.is_empty())
                .collect();
            let p = self.proxy.clone();
            let (m, u, b) = (c.method.trim().to_uppercase(), c.url.trim().to_owned(), Bytes::from(c.body.clone()));
            self.rt.spawn(proxy::send_manual(p, m, u, headers, b, "composed"));
        }
        if !open {
            self.compose = None;
        }
    }
}

impl App {
    /// "A newer version is released" → run update.sh in a terminal, or copy the command.
    fn update_dialog(&mut self, ctx: &egui::Context) {
        let st = &mut self.update;
        if !st.dialog {
            return;
        }
        let Some(tag) = st.available.clone() else {
            st.dialog = false;
            return;
        };
        let dir = crate::update::source_dir();
        let cmd = crate::update::command(dir.as_deref());
        let mut open = true;
        let (mut run, mut later) = (false, false);
        egui::Window::new("Update proxykepler")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(460.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(RichText::new(format!("{tag} is available — you have v{}.", crate::update::CURRENT)).strong());
                ui.add_space(4.0);
                ui.label(
                    "Updating pulls the new code, rebuilds and reinstalls the app in a terminal window (a few minutes). \
                     It quits proxykepler when it installs (the system proxy is switched back off).",
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Label::new(RichText::new(&cmd).monospace()).truncate());
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(cmd.clone());
                    }
                });
                if let Some(e) = &st.launch_error {
                    ui.colored_label(ui.visuals().error_fg_color, e);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    run = ui.add_enabled(dir.is_some(), theme::primary(ui, "Update now")).clicked();
                    later = ui.button("Later").clicked();
                });
                if dir.is_none() {
                    ui.weak("The folder this app was built from wasn't found — run update.sh from your proxykepler clone.");
                }
            });
        if run && let Some(d) = &dir {
            match crate::update::launch(d) {
                Ok(()) => st.dialog = false,
                Err(e) => st.launch_error = Some(e),
            }
        }
        if later || !open {
            st.dialog = false;
        }
    }
}

impl App {
    fn confirm_window(&mut self, ctx: &egui::Context) {
        let Some(c) = self.confirm else { return };
        let (mut go, mut cancel) = (false, false);
        let title = match c {
            Confirm::MapLocal => "Delete Map Local files?",
            Confirm::All => "Delete all proxykepler data?",
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .default_width(460.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                match c {
                    Confirm::MapLocal => {
                        ui.label(format!("Deletes {} and the rules that serve those files.", crate::data::maplocal_dir().display()));
                    }
                    Confirm::All => {
                        ui.label("This removes everything proxykepler stored on this computer:");
                        ui.label(format!(
                            "• {} — settings, rules, root certificate and its private key, Map Local files\n\
                             • the proxykepler CA in the {} (you may be asked for your password)\n\
                             • captured traffic in memory; the system proxy is switched off",
                            Settings::dir().display(),
                            if cfg!(target_os = "macos") { "login keychain" } else { "system certificate store" }
                        ));
                        ui.add_space(4.0);
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            "The app quits afterwards. Next start creates a new certificate, which devices must trust again.",
                        );
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if self.wiping {
                        ui.spinner();
                        ui.weak("Deleting…");
                    } else {
                        let label = if c == Confirm::All { "Delete everything & quit" } else { "Delete" };
                        go = ui
                            .add(egui::Button::new(RichText::new(label).color(Color32::WHITE)).fill(ui.visuals().error_fg_color))
                            .clicked();
                        cancel = ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape));
                    }
                });
            });
        if cancel {
            self.confirm = None;
        }
        if !go {
            return;
        }
        match c {
            Confirm::MapLocal => {
                self.confirm = None;
                let dir = crate::data::maplocal_dir();
                match crate::data::delete_maplocal() {
                    Ok(n) => {
                        let before = self.settings.rules.len();
                        self.settings.rules.retain(|r| !(r.kind == RuleKind::MapLocal && std::path::Path::new(&r.target).starts_with(&dir)));
                        let removed = before - self.settings.rules.len();
                        self.apply_settings();
                        self.toast(format!("Deleted {n} Map Local files and {removed} rules"), false);
                    }
                    Err(e) => self.toast(format!("{}: {e}", dir.display()), true),
                }
                self.data_usage = crate::data::usage(&Settings::dir());
            }
            Confirm::All => {
                self.wiping = true;
                self.store.lock().recording = false;
                self.store.clear();
                ctx.forget_all_images();
                let (tx, cert, ctx) = (self.tx.clone(), self.ca.cert_path.clone(), ctx.clone());
                std::thread::spawn(move || {
                    if sysproxy::ENABLED.load(std::sync::atomic::Ordering::SeqCst) {
                        let _ = sysproxy::set(false, 0);
                    }
                    let _ = tx.send(Msg::Wiped(crate::data::delete_all(&cert)));
                    ctx.request_repaint();
                });
            }
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        restore_system_proxy();
    }
}

/// Turn the system proxy back off if we set it (exit, crash signal).
pub fn restore_system_proxy() {
    if sysproxy::ENABLED.load(std::sync::atomic::Ordering::SeqCst) {
        let _ = sysproxy::set(false, 0);
        let mut s = Settings::load();
        s.system_proxy_left_on = false;
        s.save();
    }
}

async fn exit_on_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut hup), Ok(mut int)) =
            (signal(SignalKind::terminate()), signal(SignalKind::hangup()), signal(SignalKind::interrupt()))
        else {
            return;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = hup.recv() => {}
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    restore_system_proxy();
    std::process::exit(0);
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.update.poll(&ctx);
        self.pump(&ctx);
        self.refresh(&ctx);
        let mut actions = Vec::new();
        self.shortcuts(ui, &mut actions);
        let dark = ui.visuals().dark_mode;
        let chrome = theme::chrome(dark);
        egui::Panel::top("toolbar")
            .frame(egui::Frame::new().fill(chrome).inner_margin(egui::Margin::symmetric(8, 6)))
            .show(ui, |ui| self.toolbar(ui, &ctx));
        egui::Panel::bottom("status")
            .frame(egui::Frame::new().fill(chrome).inner_margin(egui::Margin::symmetric(10, 4)))
            .show(ui, |ui| self.status_bar(ui));
        egui::Panel::left("sidebar")
            .frame(egui::Frame::side_top_panel(ui.style()).fill(theme::raised(dark)))
            .resizable(true)
            .default_size(self.settings.sidebar_width)
            .min_size(140.0)
            .max_size(500.0)
            .show(ui, |ui| self.sidebar(ui));
        egui::Panel::bottom("detail")
            .resizable(true)
            .default_size(self.settings.detail_height)
            .min_size(120.0)
            .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(egui::Margin::symmetric(8, 6)))
            .show(ui, |ui| self.detail(ui, &mut actions));
        egui::CentralPanel::default().frame(egui::Frame::central_panel(ui.style()).inner_margin(egui::Margin::same(0))).show(ui, |ui| {
            self.table(ui, &mut actions)
        });
        self.settings_window(&ctx);
        self.cert_window(&ctx);
        self.rules_window(&ctx);
        self.compose_window(&ctx);
        self.update_dialog(&ctx);
        self.confirm_window(&ctx);
        for a in actions {
            self.run(a, &ctx);
        }
    }
}

// ---------------------------------------------------------------------- helpers

fn row_menu(ui: &mut egui::Ui, id: u64, host: &str, kind: Kind, actions: &mut Vec<Action>) {
    let mut item = |ui: &mut egui::Ui, label: &str, a: Action| {
        if ui.button(label).clicked() {
            actions.push(a);
            ui.close();
        }
    };
    if kind != Kind::Tunnel {
        item(ui, "Copy URL", Action::CopyUrl(id));
        item(ui, "Copy as cURL  (⌘⇧C)", Action::CopyCurl(id));
        item(ui, "Copy response body", Action::CopyResponse(id));
        item(ui, "Save response body…", Action::SaveResponse(id));
        ui.separator();
        item(ui, "Repeat  (⌘R)", Action::Repeat(id));
        item(ui, "Edit & repeat…", Action::Edit(id));
        ui.separator();
        item(ui, "Map Local (serve a file)…", Action::MapLocal(id));
        item(ui, "Map Remote (another server)…", Action::MapRemote(id));
    }
    item(ui, "Block domain", Action::Block(host.to_owned()));
    item(ui, "Bypass SSL for domain", Action::BypassSsl(host.to_owned()));
    item(ui, "Show only this domain", Action::FilterHost(host.to_owned()));
    ui.separator();
    item(ui, "Delete  (⌫)", Action::Delete(id));
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect()
}

fn status_color(s: u16, dark: bool) -> Color32 {
    let c = |r, g, b| Color32::from_rgb(r, g, b);
    match s {
        100..300 => {
            if dark {
                c(74, 200, 120)
            } else {
                c(22, 140, 70)
            }
        }
        300..400 => {
            if dark {
                c(96, 165, 250)
            } else {
                c(37, 99, 235)
            }
        }
        400..500 => c(217, 145, 40),
        _ => {
            if dark {
                c(248, 113, 113)
            } else {
                c(220, 38, 38)
            }
        }
    }
}

fn fmt_ms(ms: f64) -> String {
    if ms < 1000.0 { format!("{ms:.0} ms") } else { format!("{:.2} s", ms / 1000.0) }
}

fn scroll(ui: &mut egui::Ui, id: &str, f: impl FnOnce(&mut egui::Ui)) {
    egui::ScrollArea::both().id_salt(id).auto_shrink(false).show(ui, f);
}

fn kv_grid(ui: &mut egui::Ui, id: &str, pairs: &[(String, String)]) {
    if pairs.is_empty() {
        ui.weak("None");
        return;
    }
    let w = ui.available_width();
    egui::Grid::new(id).num_columns(2).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
        for (k, v) in pairs {
            ui.add(egui::Label::new(RichText::new(k).monospace().strong()).selectable(true));
            ui.add(egui::Label::new(RichText::new(v).monospace()).selectable(true).wrap_mode(egui::TextWrapMode::Wrap))
                .on_hover_text("Right-click to copy");
            ui.end_row();
        }
    });
    let _ = w;
}

fn overview(ui: &mut egui::Ui, f: &Flow) {
    let mut rows: Vec<(String, String)> = vec![
        ("URL".into(), f.url()),
        ("Method".into(), f.method.clone()),
        ("Protocol".into(), format!("{} → {}", f.http_version, if f.resp_version.is_empty() { "—" } else { &f.resp_version })),
        ("Status".into(), f.status.map(|s| format!("{s} {}", body::reason(s))).unwrap_or_else(|| "—".into())),
        ("Client".into(), f.client.clone()),
        ("Started".into(), f.started.format("%Y-%m-%d %H:%M:%S%.3f").to_string()),
        ("Waiting (TTFB)".into(), f.ttfb_ms.map(fmt_ms).unwrap_or_else(|| "—".into())),
        ("Total".into(), f.duration_ms.map(fmt_ms).unwrap_or_else(|| "—".into())),
        ("Request body".into(), human_bytes(f.req_body.len() as u64)),
        ("Response body".into(), human_bytes(f.resp_size)),
    ];
    if let Some(t) = &f.tag {
        rows.push(("Note".into(), t.clone()));
    }
    if let Some(e) = &f.error {
        rows.push(("Error".into(), e.clone()));
    }
    egui::Grid::new("overview").num_columns(2).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
        for (k, v) in rows {
            ui.label(RichText::new(k).weak());
            ui.add(egui::Label::new(RichText::new(v).monospace()).selectable(true).wrap_mode(egui::TextWrapMode::Wrap));
            ui.end_row();
        }
    });
}

fn text_block(ui: &mut egui::Ui, id: &str, text: &str) {
    let t = if text.len() > SHOW_CAP { &text[..floor_char(text, SHOW_CAP)] } else { text };
    if ui.small_button("Copy").clicked() {
        ui.ctx().copy_text(text.to_owned());
    }
    scroll(ui, id, |ui| {
        ui.add(egui::Label::new(RichText::new(t).monospace()).selectable(true).wrap_mode(egui::TextWrapMode::Wrap));
    });
}

fn floor_char(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn image_uri(id: &str, v: &BodyView) -> String {
    format!("bytes://{id}/{}-{}.img", v.key.0, v.key.1)
}

/// Frees egui's decoded copy of a body image that is no longer shown.
fn forget_image(ctx: &egui::Context, id: &str, v: &BodyView) {
    if v.image.is_some() {
        ctx.forget_image(&image_uri(id, v));
    }
}

fn make_view(key: (u64, usize, bool), headers: &[(String, String)], raw: &Bytes) -> BodyView {
    let mut v = BodyView { key, ..Default::default() };
    if !key.2 {
        return v; // still streaming: decode once complete
    }
    let data = match body::decode(headers, raw) {
        Ok(d) => Bytes::from(d),
        Err(e) => {
            v.note = Some(e);
            raw.clone()
        }
    };
    let kind = body::classify(headers, &data);
    if matches!(kind, BodyKind::Json | BodyKind::Text) {
        let text = String::from_utf8_lossy(&data).into_owned();
        if kind == BodyKind::Json {
            v.pretty = body::pretty_json(&data);
        }
        v.text = Some(text);
    }
    if kind == BodyKind::Image {
        v.image = Some(Arc::from(&data[..]));
    }
    v.kind = Some(kind);
    v.data = data;
    v
}

fn body_ui(ui: &mut egui::Ui, id: &str, v: &mut BodyView, mode: &mut BodyMode, wrap: &mut bool, truncated: bool) {
    let Some(kind) = v.kind else {
        if v.key.1 > 0 {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak(format!("Receiving… {}", human_bytes(v.key.1 as u64)));
            });
        } else {
            ui.weak("No body");
        }
        return;
    };
    if kind == BodyKind::Empty {
        ui.weak("No body");
        return;
    }
    ui.horizontal(|ui| {
        if kind != BodyKind::Image {
            ui.selectable_value(mode, BodyMode::Pretty, if kind == BodyKind::Json { "Pretty" } else { "Text" });
            if kind == BodyKind::Json {
                ui.selectable_value(mode, BodyMode::Text, "Raw");
            }
            ui.selectable_value(mode, BodyMode::Hex, "Hex");
            ui.checkbox(wrap, "Wrap");
        }
        ui.weak(human_bytes(v.data.len() as u64));
        if truncated {
            ui.colored_label(ui.visuals().warn_fg_color, "(cut at 32 MB)");
        }
        if let Some(n) = &v.note {
            ui.colored_label(ui.visuals().warn_fg_color, n);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.small_button("Copy").clicked() {
                let s = match (*mode, &v.pretty, &v.text) {
                    (BodyMode::Hex, _, _) => body::hex_dump(&v.data, usize::MAX),
                    (BodyMode::Pretty, Some(p), _) => p.clone(),
                    (_, _, Some(t)) => t.clone(),
                    _ => body::hex_dump(&v.data, usize::MAX),
                };
                ui.ctx().copy_text(s);
            }
        });
    });
    if kind == BodyKind::Image {
        scroll(ui, id, |ui| {
            let uri = image_uri(id, v);
            ui.add(egui::Image::from_bytes(uri, v.image.clone().unwrap_or_else(|| Arc::from(&[][..]))).max_width(ui.available_width()).fit_to_original_size(1.0));
        });
        return;
    }
    let eff_mode = if kind == BodyKind::Binary { BodyMode::Hex } else { *mode };
    if v.job_mode != Some((eff_mode, *wrap)) {
        let text: String = match eff_mode {
            BodyMode::Hex => body::hex_dump(&v.data, 256 * 1024),
            BodyMode::Pretty => v.pretty.clone().or_else(|| v.text.clone()).unwrap_or_default(),
            BodyMode::Text => v.text.clone().unwrap_or_default(),
        };
        let text = if text.len() > SHOW_CAP {
            format!("{}\n\n… cut for display ({} total) — use Copy or Save", &text[..floor_char(&text, SHOW_CAP)], human_bytes(text.len() as u64))
        } else {
            text
        };
        let json = kind == BodyKind::Json && eff_mode != BodyMode::Hex;
        v.job = Some(highlight(ui, &text, json && text.len() <= HIGHLIGHT_CAP));
        v.job_mode = Some((eff_mode, *wrap));
    }
    let Some(job) = &v.job else { return };
    let mut job = job.clone();
    let area = if *wrap { egui::ScrollArea::vertical() } else { egui::ScrollArea::both() };
    area.id_salt(id).auto_shrink(false).show(ui, |ui| {
        job.wrap.max_width = if *wrap { ui.available_width() } else { f32::INFINITY };
        ui.add(egui::Label::new(job).selectable(true));
    });
}

/// JSON syntax colouring (keys, strings, numbers, literals); plain monospace otherwise.
fn highlight(ui: &egui::Ui, text: &str, json: bool) -> LayoutJob {
    let dark = ui.visuals().dark_mode;
    let font = FontId::monospace(12.5);
    let plain = ui.visuals().text_color();
    let mut job = LayoutJob::default();
    let fmt = |c: Color32| TextFormat { font_id: font.clone(), color: c, ..Default::default() };
    if !json {
        job.append(text, 0.0, fmt(plain));
        return job;
    }
    let (key, string, number, lit, punct) = if dark {
        (
            Color32::from_rgb(130, 180, 255),
            Color32::from_rgb(152, 214, 140),
            Color32::from_rgb(240, 170, 100),
            Color32::from_rgb(220, 140, 220),
            Color32::from_rgb(150, 145, 140),
        )
    } else {
        (
            Color32::from_rgb(20, 80, 190),
            Color32::from_rgb(30, 130, 50),
            Color32::from_rgb(190, 90, 10),
            Color32::from_rgb(150, 40, 160),
            Color32::from_rgb(120, 115, 110),
        )
    };
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let start = i;
        let c = b[i];
        if c == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i = (i + 1).min(b.len());
            // A string followed by ':' is a key.
            let mut j = i;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            let color = if j < b.len() && b[j] == b':' { key } else { string };
            job.append(&text[start..i], 0.0, fmt(color));
        } else if c == b'-' || c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_digit() || matches!(b[i], b'-' | b'+' | b'.' | b'e' | b'E')) {
                i += 1;
            }
            job.append(&text[start..i], 0.0, fmt(number));
        } else if c.is_ascii_alphabetic() {
            while i < b.len() && b[i].is_ascii_alphabetic() {
                i += 1;
            }
            job.append(&text[start..i], 0.0, fmt(lit));
        } else {
            while i < b.len() && !matches!(b[i], b'"' | b'-' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z') {
                i += 1;
            }
            let seg = &text[start..i];
            let color = if seg.trim().is_empty() { plain } else { punct };
            job.append(seg, 0.0, fmt(color));
        }
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests that build an App share PROXYKEPLER_HOME (process-wide): run them one at a time.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Settings › Delete all data: confirm, then the config directory is gone.
    #[test]
    fn delete_all_data() {
        use egui_kittest::kittest::Queryable;
        let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("proxykepler-wipe-{}", std::process::id()));
        // SAFETY: test setup; the value is only read by Settings::dir.
        unsafe { std::env::set_var("PROXYKEPLER_HOME", &home) };
        let mut h = egui_kittest::Harness::builder()
            .with_size([1360.0, 900.0])
            .with_accessibility_check(false)
            .build_eframe(|cc| App::new(cc));
        h.state_mut().settings.port = 19555;
        h.state_mut().apply_settings();
        assert!(home.join("proxykepler-ca.key").exists() && home.join("settings.json").exists());
        h.state_mut().open_settings();
        h.run_steps(3);
        h.get_by_label("Delete all data & quit…").click();
        h.run_steps(3);
        h.get_by_label_contains("Delete all proxykepler data");
        h.get_by_label("Delete everything & quit").click();
        for _ in 0..50 {
            h.run_steps(1);
            if !h.state().wiping {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!h.state().wiping);
        assert!(!home.exists(), "config directory removed");
    }

    /// Status bar badge appears only with a newer release and opens the dialog.
    #[test]
    fn update_badge_opens_dialog() {
        use egui_kittest::kittest::Queryable;
        let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("proxykepler-upd-{}", std::process::id()));
        // SAFETY: test setup; the value is only read by Settings::dir.
        unsafe { std::env::set_var("PROXYKEPLER_HOME", &home) };
        let mut h = egui_kittest::Harness::builder()
            .with_size([1360.0, 860.0])
            .with_accessibility_check(false)
            .build_eframe(|cc| App::new(cc));
        h.run_steps(2);
        assert!(h.query_by_label_contains("Update to").is_none(), "nothing when up to date");
        h.state_mut().update.available = Some("v99.0.0".into());
        h.run_steps(2);
        h.get_by_label("⬆ Update to v99.0.0").click();
        h.run_steps(3);
        h.get_by_label_contains("v99.0.0 is available");
        h.get_by_label("Later").click();
        h.run_steps(2);
        assert!(!h.state().update.dialog);
        let _ = std::fs::remove_dir_all(home);
    }

    /// Renders the window with sample traffic to `$PROXYKEPLER_SHOT` (run manually:
    /// `PROXYKEPLER_SHOT=/tmp/shot.png cargo test screenshot -- --ignored`).
    #[test]
    #[ignore]
    fn screenshot() {
        let out = std::env::var("PROXYKEPLER_SHOT").expect("PROXYKEPLER_SHOT");
        let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("proxykepler-shot-{}", std::process::id()));
        // SAFETY: single-threaded test setup, before anything reads the environment.
        unsafe { std::env::set_var("PROXYKEPLER_HOME", &home) };
        let mut h = egui_kittest::Harness::builder().with_size([1360.0, 860.0]).with_accessibility_check(false).build_eframe(|cc| App::new(cc));
        let store = h.state().store.clone();
        let mk = |m: &str, host: &str, path: &str, status: u16, ct: &str, body: &str| {
            let mut f = Flow::new(Kind::Http, m, "https", host, 443, path);
            f.status = Some(status);
            f.state = State::Done;
            f.resp_version = "HTTP/2".into();
            f.req_headers = vec![("host".into(), host.into()), ("user-agent".into(), "curl/8.7.1".into()), ("accept".into(), "*/*".into())];
            f.resp_headers = vec![("content-type".into(), ct.into()), ("content-length".into(), body.len().to_string())];
            f.resp_body = Bytes::from(body.to_owned());
            f.resp_size = body.len() as u64;
            f.duration_ms = Some(87.0);
            f.ttfb_ms = Some(80.0);
            f
        };
        store.add(mk("GET", "api.example.com", "/v1/users?page=2&limit=20", 200, "application/json",
            r#"{"users":[{"id":1,"name":"Ada","admin":true,"score":12.5},{"id":2,"name":"Linus","admin":false,"tags":null}],"page":2}"#));
        store.add(mk("POST", "api.example.com", "/v1/login", 401, "application/json", r#"{"error":"bad credentials"}"#));
        store.add(mk("GET", "example.com", "/", 200, "text/html", "<!doctype html><title>Example</title>"));
        store.add(mk("GET", "cdn.example.com", "/app.js", 304, "application/javascript", ""));
        store.add(mk("GET", "api.example.com", "/v1/crash", 502, "text/plain", "upstream down"));
        let mut t = Flow::new(Kind::Tunnel, "CONNECT", "tunnel", "gateway.icloud.com", 443, "");
        t.status = Some(200);
        t.state = State::Done;
        t.tag = Some("↑1.2 KB ↓8.4 KB".into());
        store.add(t);
        h.state_mut().select(Some(1));
        for _ in 0..8 {
            h.step();
        }
        h.render().expect("render").save(&out).unwrap();
        h.state_mut().cert_open = true;
        h.state_mut().settings.rules.push(Rule { enabled: true, kind: RuleKind::MapLocal, pattern: "https://api.example.com/v1/users*".into(), target: "/tmp/users.json".into(), status: 200 });
        h.state_mut().rules_open = true;
        h.state_mut().resp_tab = RespTab::Headers;
        h.state_mut().req_tab = ReqTab::Headers;
        for _ in 0..8 {
            h.step();
        }
        h.render().expect("render").save(out.replace(".png", "-windows.png")).unwrap();
        h.state_mut().cert_open = false;
        h.state_mut().rules_open = false;
        h.state_mut().update.available = Some("v99.0.0".into());
        h.state_mut().update.dialog = true;
        for _ in 0..8 {
            h.step();
        }
        h.render().expect("render").save(out.replace(".png", "-update.png")).unwrap();
        h.state_mut().update.dialog = false;
        h.state_mut().open_settings();
        h.state_mut().confirm = Some(Confirm::All);
        for _ in 0..8 {
            h.step();
        }
        h.render().expect("render").save(out.replace(".png", "-data.png")).unwrap();
        let _ = std::fs::remove_dir_all(home);
    }
}
