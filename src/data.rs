//! What proxykepler keeps on disk, and removing it ("Data & privacy" in Settings).

use crate::settings::Settings;
use std::path::{Path, PathBuf};

/// Files and bytes under `dir` (recursive); (0, 0) when it doesn't exist.
pub fn usage(dir: &Path) -> (u64, u64) {
    let mut files = 0;
    let mut bytes = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => stack.push(e.path()),
                Ok(m) => {
                    files += 1;
                    bytes += m.len();
                }
                Err(_) => {}
            }
        }
    }
    (files, bytes)
}

pub fn maplocal_dir() -> PathBuf {
    Settings::dir().join("maplocal")
}

/// Deletes the response copies made by "Map Local"; returns how many files went.
pub fn delete_maplocal() -> std::io::Result<u64> {
    let dir = maplocal_dir();
    let (n, _) = usage(&dir);
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// Removes the root CA from the OS trust store (best effort). Returns what was done / failed.
pub fn untrust_ca(cert: &Path) -> Vec<String> {
    let mut notes = Vec::new();
    if cfg!(test) {
        return notes; // never touch the real keychain from tests
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        // Trust settings first (needs the certificate file), then every proxykepler CA
        // in the login keychain — also ones from earlier installs.
        let _ = Command::new("security").arg("remove-trusted-cert").arg(cert).output();
        let home = std::env::var("HOME").unwrap_or_default();
        let kc = format!("{home}/Library/Keychains/login.keychain-db");
        let found = Command::new("security")
            .args(["find-certificate", "-a", "-c", "proxykepler CA", "-Z", &kc])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let hashes: Vec<&str> = found.lines().filter_map(|l| l.strip_prefix("SHA-1 hash: ")).map(str::trim).collect();
        for h in &hashes {
            match Command::new("security").args(["delete-certificate", "-Z", h, &kc]).output() {
                Ok(o) if o.status.success() => notes.push(format!("removed CA {h} from the login keychain")),
                Ok(o) => notes.push(format!("keychain: {}", String::from_utf8_lossy(&o.stderr).trim())),
                Err(e) => notes.push(format!("keychain: {e}")),
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = cert;
        let files = ["/usr/local/share/ca-certificates/proxykepler-ca.crt", "/etc/pki/ca-trust/source/anchors/proxykepler-ca.pem"];
        if files.iter().any(|f| Path::new(f).exists()) {
            let script = "rm -f /usr/local/share/ca-certificates/proxykepler-ca.crt /etc/pki/ca-trust/source/anchors/proxykepler-ca.pem; \
                          (command -v update-ca-certificates >/dev/null && update-ca-certificates --fresh) || \
                          (command -v update-ca-trust >/dev/null && update-ca-trust) || true";
            match std::process::Command::new("pkexec").args(["sh", "-c", script]).status() {
                Ok(s) if s.success() => notes.push("removed the CA from the system store".into()),
                _ => notes.push("could not remove the CA from the system store (pkexec failed)".into()),
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = cert;
    }
    notes
}

/// Files proxykepler creates in its config directory (besides `maplocal/`).
pub const OWN_FILES: [&str; 5] =
    ["settings.json", "settings.json.tmp", "proxykepler-ca.pem", "proxykepler-ca.key", "proxykepler-bundle.pem"];

/// Everything: trust store entry, then proxykepler's own files. The directory itself only
/// goes when nothing else is left in it (`PROXYKEPLER_HOME` may point at a shared folder).
pub fn delete_all(cert: &Path) -> Result<Vec<String>, String> {
    delete_all_in(&Settings::dir(), cert)
}

fn delete_all_in(dir: &Path, cert: &Path) -> Result<Vec<String>, String> {
    let mut notes = untrust_ca(cert);
    let gone = |r: std::io::Result<()>| match r {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    for name in OWN_FILES {
        let p = dir.join(name);
        gone(std::fs::remove_file(&p)).map_err(|e| err(&p, e))?;
    }
    let ml = dir.join("maplocal");
    gone(std::fs::remove_dir_all(&ml)).map_err(|e| err(&ml, e))?;
    match std::fs::remove_dir(dir) {
        Ok(()) => notes.push(format!("deleted {}", dir.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => notes.push(format!("deleted proxykepler's files; kept {} (it has other files)", dir.display())),
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_files() {
        let d = std::env::temp_dir().join(format!("pk-usage-{}", std::process::id()));
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("a"), b"12345").unwrap();
        std::fs::write(d.join("sub/b"), b"123").unwrap();
        assert_eq!(usage(&d), (2, 8));
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(usage(&d), (0, 0));
    }

    #[test]
    fn delete_all_keeps_foreign_files() {
        let d = std::env::temp_dir().join(format!("pk-wipe-{}", std::process::id()));
        std::fs::create_dir_all(d.join("maplocal")).unwrap();
        for f in OWN_FILES {
            std::fs::write(d.join(f), b"x").unwrap();
        }
        std::fs::write(d.join("maplocal/a.json"), b"{}").unwrap();
        std::fs::write(d.join("notes.txt"), b"mine").unwrap();
        delete_all_in(&d, &d.join("proxykepler-ca.pem")).unwrap();
        assert_eq!(usage(&d), (1, 4), "only the foreign file is left");
        std::fs::remove_file(d.join("notes.txt")).unwrap();
        delete_all_in(&d, &d.join("proxykepler-ca.pem")).unwrap();
        assert!(!d.exists(), "empty directory removed");
    }
}
