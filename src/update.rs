//! "Is there a newer version?" — releases are git tags `vX.Y.Z` on the repository the app was
//! built from (install.sh builds from a clone, so that folder is known at compile time).
//! The check runs `git ls-remote --tags` in a background thread with prompts disabled, so it
//! never asks for a password; any failure just means "no news".

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

/// First check a few seconds after start, then this often.
const INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const FIRST_DELAY: Duration = Duration::from_secs(5);

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// The git clone this binary was built from (`PROXYKEPLER_SOURCE_DIR` overrides), if it still exists.
pub fn source_dir() -> Option<PathBuf> {
    let dir = std::env::var_os("PROXYKEPLER_SOURCE_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    (dir.join(".git").exists() && dir.join("update.sh").exists()).then_some(dir)
}

/// `v1.2.3` / `1.2.3` → (1, 2, 3).
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim().trim_start_matches('v');
    let mut it = s.split('.').map(|p| p.parse::<u64>().ok());
    let v = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(v)
}

/// Highest `vX.Y.Z` tag in `git ls-remote --tags` output.
pub fn latest_tag(ls_remote: &str) -> Option<String> {
    ls_remote
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1)?.strip_prefix("refs/tags/"))
        .map(|t| t.trim_end_matches("^{}"))
        .filter_map(|t| parse_version(t).map(|v| (v, t)))
        .max_by_key(|(v, _)| *v)
        .map(|(_, t)| t.to_string())
}

pub fn is_newer(tag: &str, current: &str) -> bool {
    matches!((parse_version(tag), parse_version(current)), (Some(a), Some(b)) if a > b)
}

fn ls_remote(dir: &Path) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["ls-remote", "--tags", "--refs", "origin"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes -o ConnectTimeout=10")
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Background check state, polled from the UI loop.
pub struct UpdateState {
    /// Newer release tag, when there is one.
    pub available: Option<String>,
    pub last_error: Option<String>,
    rx: Option<Receiver<Result<Option<String>, String>>>,
    next: Instant,
    /// Dialog open.
    pub dialog: bool,
    pub launch_error: Option<String>,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self { available: None, last_error: None, rx: None, next: Instant::now() + FIRST_DELAY, dialog: false, launch_error: None }
    }
}

impl UpdateState {
    /// Start a check when due, pick up a finished one. Cheap; call every frame.
    pub fn poll(&mut self, ctx: &eframe::egui::Context) {
        if cfg!(test) || std::env::var_os("PROXYKEPLER_NO_UPDATE_CHECK").is_some() {
            return;
        }
        if let Some(rx) = &self.rx {
            if let Ok(res) = rx.try_recv() {
                self.rx = None;
                match res {
                    Ok(tag) => {
                        self.available = tag.filter(|t| is_newer(t, CURRENT));
                        self.last_error = None;
                    }
                    Err(e) => self.last_error = Some(e),
                }
            }
            return;
        }
        let now = Instant::now();
        if now < self.next {
            ctx.request_repaint_after(self.next - now);
            return;
        }
        self.next = now + INTERVAL;
        let Some(dir) = source_dir() else { return };
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(ls_remote(&dir).map(|out| latest_tag(&out)));
            ctx.request_repaint();
        });
    }
}

/// Command a person can paste into a terminal.
pub fn command(dir: Option<&Path>) -> String {
    match dir {
        Some(d) => format!("{}/update.sh", d.display()),
        None => "cd <your proxykepler folder> && ./update.sh".into(),
    }
}

/// Run update.sh in a new terminal window (it rebuilds, quits this app and reinstalls it).
pub fn launch(dir: &Path) -> Result<(), String> {
    let script = dir.join("update.sh");
    if cfg!(target_os = "macos") {
        let ok = Command::new("open").arg("-a").arg("Terminal").arg(&script).status().map_err(|e| e.to_string())?.success();
        return if ok { Ok(()) } else { Err("could not open Terminal".into()) };
    }
    let s = script.to_string_lossy().to_string();
    let tries: [(&str, Vec<&str>); 4] = [
        ("x-terminal-emulator", vec!["-e", &s, "--pause"]),
        ("gnome-terminal", vec!["--", &s, "--pause"]),
        ("konsole", vec!["-e", &s, "--pause"]),
        ("xterm", vec!["-e", &s, "--pause"]),
    ];
    for (bin, args) in tries {
        if Command::new(bin).args(&args).current_dir(dir).spawn().is_ok() {
            return Ok(());
        }
    }
    Err("no terminal found — run the command yourself".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.31.2"), Some((0, 31, 2)));
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("v1.2.3-rc1"), None);
        assert!(is_newer("v0.31.0", "0.30.9") && is_newer("v1.0.0", "0.99.99"));
        assert!(!is_newer("v0.30.0", "0.30.0") && !is_newer("junk", "0.1.0"));
    }

    #[test]
    fn picks_highest_tag() {
        let out = "a1\trefs/tags/v0.9.0\nb2\trefs/tags/v0.10.0\nc3\trefs/tags/v0.10.0^{}\nd4\trefs/tags/nightly\n";
        assert_eq!(latest_tag(out).as_deref(), Some("v0.10.0"), "numeric, not text order");
        assert_eq!(latest_tag(""), None);
    }
}
