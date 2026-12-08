// Hide the console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod body;
mod ca;
mod data;
mod proxy;
mod settings;
mod store;
mod sysproxy;
mod theme;
mod update;

fn main() -> eframe::Result {
    // `proxykepler --write-icon FILE [SIZE]`: the app icon as PNG (for packaging).
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--write-icon") {
        let Some(path) = args.get(2) else {
            eprintln!("usage: proxykepler --write-icon FILE.png [SIZE]");
            std::process::exit(2);
        };
        let size = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(512).clamp(16, 2048);
        if let Err(e) = std::fs::write(path, theme::icon_png(size)) {
            eprintln!("{path}: {e}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    // `proxykepler --headless [PORT]`: run only the proxy and log traffic to stdout.
    if args.get(1).map(String::as_str) == Some("--headless") {
        headless(args.get(2).and_then(|p| p.parse().ok()));
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("proxykepler")
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([760.0, 480.0])
            .with_icon(eframe::egui::IconData { rgba: theme::icon_rgba(256), width: 256, height: 256 }),
        ..Default::default()
    };
    let r = eframe::run_native("proxykepler", options, Box::new(|cc| Ok(Box::new(app::App::new(cc)))));
    app::restore_system_proxy();
    r
}

fn headless(port: Option<u16>) {
    use std::sync::{Arc, RwLock};
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut s = settings::Settings::load();
    if let Some(p) = port {
        s.port = p;
    }
    let ca = Arc::new(ca::Ca::load_or_create(&settings::Settings::dir()).expect("CA"));
    eprintln!("CA certificate: {}", ca.cert_path.display());
    let store = store::Shared::new();
    let ip = if s.listen_lan { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
    let addr = std::net::SocketAddr::from((ip, s.port));
    let proxy = proxy::Proxy::new(store.clone(), ca, Arc::new(RwLock::new(s)));
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async move {
        tokio::spawn(proxy::serve(proxy, addr));
        let mut printed = 0u64;
        let mut announced = false;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let s = store.lock();
            if !announced && (!s.listen_status.is_empty() || s.listen_error.is_some()) {
                announced = true;
                match &s.listen_error {
                    Some(e) => {
                        eprintln!("{e}");
                        std::process::exit(1);
                    }
                    None => eprintln!("{}", s.listen_status),
                }
            }
            // Print finished flows in order.
            let from = printed;
            for f in s.flows.iter().filter(|f| f.id > from) {
                if f.state == store::State::Pending {
                    break;
                }
                printed = f.id;
                let status = f.status.map(|c| c.to_string()).unwrap_or_else(|| "ERR".into());
                let extra = f.error.as_deref().or(f.tag.as_deref()).unwrap_or("");
                println!(
                    "{:>5} {} {:<7} {} {} {:.0}ms {}",
                    f.id,
                    status,
                    f.method,
                    f.url(),
                    proxy::human_bytes(f.resp_size),
                    f.duration_ms.unwrap_or(0.0),
                    extra
                );
            }
        }
    });
}
