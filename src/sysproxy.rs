//! OS integration: system-wide proxy settings and trusting the CA certificate.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set while proxykepler has switched the system proxy on (turned off again at exit).
pub static ENABLED: AtomicBool = AtomicBool::new(false);

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let msg = if err.is_empty() { String::from_utf8_lossy(&out.stdout).trim().to_owned() } else { err };
        Err(format!("{cmd} {}: {msg}", args.first().unwrap_or(&"")))
    }
}

#[cfg(target_os = "macos")]
fn services() -> Result<Vec<String>, String> {
    let out = run("networksetup", &["-listallnetworkservices"])?;
    Ok(out
        .lines()
        .skip(1) // "An asterisk (*) denotes that a network service is disabled."
        .filter(|l| !l.starts_with('*') && !l.trim().is_empty())
        .map(str::to_owned)
        .collect())
}

/// Points the OS HTTP + HTTPS proxy at 127.0.0.1:`port`, or turns it off.
pub fn set(on: bool, port: u16) -> Result<(), String> {
    let r = set_impl(on, port);
    if r.is_ok() {
        ENABLED.store(on, Ordering::SeqCst);
    }
    r
}

#[cfg(target_os = "macos")]
fn set_impl(on: bool, port: u16) -> Result<(), String> {
    let port = port.to_string();
    let mut done = 0;
    let mut last_err = None;
    for svc in services()? {
        let r = (|| {
            if on {
                run("networksetup", &["-setwebproxy", &svc, "127.0.0.1", &port])?;
                run("networksetup", &["-setsecurewebproxy", &svc, "127.0.0.1", &port])?;
            } else {
                run("networksetup", &["-setwebproxystate", &svc, "off"])?;
                run("networksetup", &["-setsecurewebproxystate", &svc, "off"])?;
            }
            Ok::<_, String>(())
        })();
        match r {
            Ok(()) => done += 1,
            Err(e) => last_err = Some(e),
        }
    }
    match (done, last_err) {
        (0, Some(e)) => Err(e),
        _ => Ok(()),
    }
}

#[cfg(target_os = "linux")]
fn set_impl(on: bool, port: u16) -> Result<(), String> {
    let gs = |args: &[&str]| run("gsettings", args);
    if on {
        let p = port.to_string();
        for scheme in ["http", "https"] {
            let schema = format!("org.gnome.system.proxy.{scheme}");
            gs(&["set", &schema, "host", "127.0.0.1"])?;
            gs(&["set", &schema, "port", &p])?;
        }
        gs(&["set", "org.gnome.system.proxy", "mode", "manual"])?;
    } else {
        gs(&["set", "org.gnome.system.proxy", "mode", "none"])?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn set_impl(_on: bool, _port: u16) -> Result<(), String> {
    Err("setting the system proxy is not supported on this OS — configure 127.0.0.1 manually".into())
}

/// Is the CA certificate trusted by the OS? `None` = can't tell on this OS.
pub fn ca_trusted(cert: &Path) -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        let p = cert.to_string_lossy();
        Some(run("security", &["verify-cert", "-c", &p, "-p", "ssl", "-L", "-q"]).is_ok()
            || run("security", &["verify-cert", "-c", &p, "-L", "-q"]).is_ok())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = cert;
        None
    }
}

/// Adds the CA to the user's trust store (macOS: login keychain; asks for the password).
pub fn trust_ca(cert: &Path) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_default();
        let kc = format!("{home}/Library/Keychains/login.keychain-db");
        let p = cert.to_string_lossy();
        run("security", &["add-trusted-cert", "-r", "trustRoot", "-k", &kc, &p])?;
        Ok("CA trusted in the login keychain. Restart browsers that were already open.".into())
    }
    #[cfg(target_os = "linux")]
    {
        // The path goes in as "$1", never spliced into the script text.
        let p = cert.to_string_lossy();
        let script = "if [ -d /usr/local/share/ca-certificates ]; then cp \"$1\" /usr/local/share/ca-certificates/proxykepler-ca.crt && update-ca-certificates; \
                      else cp \"$1\" /etc/pki/ca-trust/source/anchors/proxykepler-ca.pem && update-ca-trust; fi";
        run("pkexec", &["sh", "-c", script, "sh", p.as_ref()])?;
        Ok("CA added to the system store. Firefox keeps its own store: import it there too (Settings ▸ Certificates).".into())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(format!("import {} into the trusted root store manually", cert.display()))
    }
}

/// Open a file / folder with the OS default app.
pub fn reveal(path: &Path) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg("-R").arg(path).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(path.parent().unwrap_or(path)).spawn();
    #[cfg(windows)]
    let _ = Command::new("explorer").arg("/select,").arg(path).spawn();
}

/// Non-loopback IPv4 addresses (for configuring phones on the LAN).
pub fn lan_ips() -> Vec<String> {
    // Connecting a UDP socket sends nothing but picks the outgoing interface.
    let mut v = Vec::new();
    if let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0")
        && s.connect("10.255.255.255:1").is_ok()
        && let Ok(a) = s.local_addr()
        && !a.ip().is_loopback()
    {
        v.push(a.ip().to_string());
    }
    v
}
