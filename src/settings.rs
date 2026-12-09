//! Persistent settings (JSON in the config directory) and traffic rules.

use crate::theme::ThemeChoice;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RuleKind {
    /// Answer with 403 without contacting the server.
    #[default]
    Block,
    /// Answer with a local file.
    MapLocal,
    /// Send the request to another base URL (scheme://host[:port]).
    MapRemote,
}

impl RuleKind {
    pub const ALL: [RuleKind; 3] = [RuleKind::Block, RuleKind::MapLocal, RuleKind::MapRemote];
    pub fn label(self) -> &'static str {
        match self {
            RuleKind::Block => "Block",
            RuleKind::MapLocal => "Map Local",
            RuleKind::MapRemote => "Map Remote",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Rule {
    pub enabled: bool,
    pub kind: RuleKind,
    /// Wildcard pattern over the full URL, e.g. `https://api.example.com/v1/*`.
    pub pattern: String,
    /// Map Local: file path. Map Remote: target base URL.
    #[serde(default)]
    pub target: String,
    /// Map Local: status code to answer with.
    #[serde(default = "default_status")]
    pub status: u16,
}

fn default_status() -> u16 {
    200
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub port: u16,
    /// Listen on all interfaces (phones / other machines on the LAN).
    pub listen_lan: bool,
    /// Decrypt HTTPS (MITM) at all.
    pub ssl_proxying: bool,
    /// Only these host patterns are decrypted; empty = all hosts.
    pub ssl_include: Vec<String>,
    /// Never decrypt these host patterns (pinned apps, OS services).
    pub ssl_exclude: Vec<String>,
    pub rules: Vec<Rule>,
    /// Skip upstream certificate checks (self-signed dev servers).
    pub insecure_upstream: bool,
    pub theme: ThemeChoice,
    pub sidebar_width: f32,
    pub detail_height: f32,
    pub auto_scroll: bool,
    /// proxykepler switched the OS proxy on and hasn't restored it yet (crash recovery).
    pub system_proxy_left_on: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            port: 9090,
            listen_lan: false,
            ssl_proxying: true,
            ssl_include: Vec::new(),
            ssl_exclude: [
                "*.apple.com",
                "*.icloud.com",
                "*.mzstatic.com",
                "*.apple-cloudkit.com",
                "*.push.apple.com",
                "*.googleapis.com.cn",
            ]
            .map(String::from)
            .to_vec(),
            rules: Vec::new(),
            insecure_upstream: false,
            theme: ThemeChoice::System,
            sidebar_width: 230.0,
            detail_height: 360.0,
            auto_scroll: true,
            system_proxy_left_on: false,
        }
    }
}

impl Settings {
    pub fn dir() -> PathBuf {
        if let Some(d) = std::env::var_os("PROXYKEPLER_HOME") {
            return d.into();
        }
        directories::ProjectDirs::from("", "", "proxykepler")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".proxykepler"))
    }

    fn path() -> PathBuf {
        Self::dir().join("settings.json")
    }

    pub fn load() -> Settings {
        std::fs::read(Self::path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// Written to a temporary file and renamed, so a crash mid-save can't leave a broken
    /// file (which would also lose `system_proxy_left_on`).
    pub fn save(&self) {
        let _ = std::fs::create_dir_all(Self::dir());
        let Ok(s) = serde_json::to_string_pretty(self) else { return };
        let tmp = Self::dir().join("settings.json.tmp");
        if std::fs::write(&tmp, s).is_ok() {
            let _ = std::fs::rename(&tmp, Self::path());
        }
    }

    /// Should HTTPS to `host` be decrypted?
    pub fn intercept(&self, host: &str) -> bool {
        self.ssl_proxying
            && !self.ssl_exclude.iter().any(|p| wildcard(p, host))
            && (self.ssl_include.is_empty() || self.ssl_include.iter().any(|p| wildcard(p, host)))
    }

    pub fn rule_for(&self, url: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.enabled && !r.pattern.trim().is_empty() && wildcard(r.pattern.trim(), url))
    }
}

/// Case-insensitive glob: `*` matches any run of characters, `?` one character.
pub fn wildcard(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(wildcard("*.apple.com", "api.apple.com"));
        assert!(!wildcard("*.apple.com", "apple.com"));
        assert!(wildcard("https://x.com/v1/*", "https://x.com/v1/users?id=1"));
        assert!(wildcard("example.com", "EXAMPLE.com"));
        assert!(wildcard("a?c", "abc"));
        assert!(!wildcard("a?c", "abbc"));
    }

    #[test]
    fn interception() {
        let s = Settings::default();
        assert!(s.intercept("example.com"));
        assert!(!s.intercept("gateway.icloud.com"));
        let s = Settings { ssl_include: vec!["*.example.com".into()], ..Settings::default() };
        assert!(s.intercept("api.example.com"));
        assert!(!s.intercept("other.org"));
    }
}
