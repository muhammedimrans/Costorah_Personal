//! Where the device key lives.
//!
//!   macOS: the login Keychain (`security` command), service `com.costorah.device-key`
//!   Linux: the Secret Service (GNOME Keyring, KWallet) through `secret-tool`, when it is installed and a desktop
//!          session bus is running
//!   Windows: `device.key.dpapi` in the state folder, encrypted with DPAPI for this Windows account on this PC
//!   otherwise, or with COSTORAH_KEYSTORE=file: `device.key` in the state folder (mode 0600)
//!
//! `device.key.ref` in the state folder records which store holds the key, so a key that later goes missing from the
//! Keychain is reported instead of silently replaced (a new key would no longer verify the old audit checkpoints).
//!
//! Note: `security add-generic-password -w` takes the secret as an argument, so it is visible to other processes of
//! the same user for the moment the command runs, once, when the key is created.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const SERVICE: &str = "com.costorah.device-key";
const ACCOUNT: &str = "costorah";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    File,
    Keychain,
    SecretService,
    Dpapi,
}

impl Backend {
    fn name(self) -> &'static str {
        match self {
            Backend::File => "file",
            Backend::Keychain => "keychain",
            Backend::SecretService => "secret-service",
            Backend::Dpapi => "dpapi",
        }
    }
    fn parse(s: &str) -> Option<Backend> {
        match s.trim() {
            "file" => Some(Backend::File),
            "keychain" => Some(Backend::Keychain),
            "secret-service" => Some(Backend::SecretService),
            "dpapi" => Some(Backend::Dpapi),
            _ => None,
        }
    }
}

fn have(cmd: &str) -> bool {
    if cfg!(windows) {
        return false;
    }
    Command::new("sh").arg("-c").arg(format!("command -v {cmd} >/dev/null 2>&1")).status().map(|s| s.success()).unwrap_or(false)
}

/// The store to use for a NEW key.
pub fn preferred() -> Backend {
    // tests never touch the real Keychain: `security add-generic-password -U` would overwrite a developer's own key
    if cfg!(test) {
        return Backend::File;
    }
    if let Some(b) = std::env::var("COSTORAH_KEYSTORE").ok().and_then(|v| Backend::parse(&v)) {
        return b;
    }
    if cfg!(windows) {
        return Backend::Dpapi;
    }
    if cfg!(target_os = "macos") && have("security") {
        return Backend::Keychain;
    }
    if cfg!(target_os = "linux") && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() && have("secret-tool") {
        return Backend::SecretService;
    }
    Backend::File
}

fn read_store(b: Backend, dir: &Path) -> Result<Option<String>, String> {
    let out = match b {
        Backend::File => return Ok(std::fs::read(dir.join("device.key")).ok().map(|k| aineb_core::canary::hex(&k))),
        Backend::Dpapi => {
            let Ok(sealed) = std::fs::read(dir.join("device.key.dpapi")) else { return Ok(None) };
            let seed = dpapi_unprotect(&sealed)?;
            return Ok((seed.len() == 32).then(|| aineb_core::canary::hex(&seed)));
        }
        Backend::Keychain => Command::new("security").args(["find-generic-password", "-a", ACCOUNT, "-s", SERVICE, "-w"]).output(),
        Backend::SecretService => Command::new("secret-tool").args(["lookup", "service", SERVICE, "account", ACCOUNT]).output(),
    }
    .map_err(|e| format!("{}: {e}", b.name()))?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok((out.status.success() && v.len() == 64).then_some(v))
}

/// The line `security -i` reads to save the key. Everything in it is our own text or hex, so nothing needs escaping.
fn keychain_command(seed_hex: &str) -> String {
    format!("add-generic-password -U -a \"{ACCOUNT}\" -s \"{SERVICE}\" -l \"Costorah device key\" -w \"{seed_hex}\"\n")
}

fn write_store(b: Backend, dir: &Path, seed_hex: &str, seed: &[u8; 32]) -> Result<(), String> {
    match b {
        Backend::File => crate::state::write_private(&dir.join("device.key"), seed).map_err(|e| e.to_string()),
        Backend::Dpapi => {
            let sealed = dpapi_protect(seed)?;
            crate::state::write_private(&dir.join("device.key.dpapi"), &sealed).map_err(|e| e.to_string())
        }
        Backend::Keychain => {
            // as text on the program's input, not as an argument: every program of this user can read the arguments of
            // a running one. `security -i` reports success even when a command in it failed, so the key is read back.
            let failed = |e: std::io::Error| e.to_string();
            let mut c = Command::new("security").arg("-i").stdin(Stdio::piped()).stdout(Stdio::null()).spawn().map_err(failed)?;
            let sent = c.stdin.take().unwrap().write_all(keychain_command(seed_hex).as_bytes());
            c.wait().map_err(failed)?;
            sent.map_err(failed)?;
            match read_store(b, dir) {
                Ok(Some(v)) if v == seed_hex => Ok(()),
                _ => Err("could not save the device key to the Keychain".into()),
            }
        }
        Backend::SecretService => {
            let mut c = Command::new("secret-tool")
                .args(["store", "--label=Costorah device key", "service", SERVICE, "account", ACCOUNT])
                .stdin(Stdio::piped())
                .spawn()
                .map_err(|e| e.to_string())?;
            c.stdin.take().unwrap().write_all(seed_hex.as_bytes()).map_err(|e| e.to_string())?;
            let st = c.wait().map_err(|e| e.to_string())?;
            st.success().then_some(()).ok_or_else(|| "could not save the device key to the Secret Service".into())
        }
    }
}

#[cfg(windows)]
fn dpapi_protect(b: &[u8]) -> Result<Vec<u8>, String> {
    crate::winsec::protect(b)
}
#[cfg(windows)]
fn dpapi_unprotect(b: &[u8]) -> Result<Vec<u8>, String> {
    crate::winsec::unprotect(b)
}
#[cfg(not(windows))]
fn dpapi_protect(_b: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI is Windows-only".into())
}
#[cfg(not(windows))]
fn dpapi_unprotect(_b: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI is Windows-only".into())
}

/// Load the device key seed, creating it in the preferred store on first run.
pub fn load_or_create(dir: &Path) -> Result<([u8; 32], Backend), String> {
    let ref_path = dir.join("device.key.ref");
    let recorded = std::fs::read_to_string(&ref_path).ok().and_then(|s| Backend::parse(&s));
    // installs from before the key store existed have device.key and no ref: keep using the file
    let backend = recorded.unwrap_or_else(|| if dir.join("device.key").exists() { Backend::File } else { preferred() });
    if let Some(hex) = read_store(backend, dir)? {
        let seed = crate::state::unhex32(&hex).ok_or("device key is malformed")?;
        return Ok((seed, backend));
    }
    if recorded.is_some() {
        return Err(format!(
            "the device key is missing from the {} store; Costorah will not make a new one silently because old audit checkpoints would no longer verify. Remove {} to start over with a new key.",
            backend.name(),
            ref_path.display()
        ));
    }
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::TryRngCore::unwrap_err(rand::rngs::OsRng), &mut seed);
    let hex = aineb_core::canary::hex(&seed);
    let backend = match write_store(backend, dir, &hex, &seed) {
        Ok(()) => backend,
        Err(e) => {
            eprintln!("costorah: {e}; keeping the device key in a private file instead");
            write_store(Backend::File, dir, &hex, &seed)?;
            Backend::File
        }
    };
    crate::state::write_private(&ref_path, backend.name().as_bytes()).map_err(|e| e.to_string())?;
    Ok((seed, backend))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// M-3 of the 2026-12 report: the key is not an argument of a program. On a Mac this runs the real `security -i`
    /// with a keychain of the test's own.
    #[test]
    fn the_keychain_command_is_one_line_security_understands() {
        let hex = "ab".repeat(32);
        let line = keychain_command(&hex);
        assert!(line.ends_with('\n') && line.matches('\n').count() == 1 && line.contains(&hex));
        if !cfg!(target_os = "macos") {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let kc = d.path().join("test.keychain-db").to_string_lossy().into_owned();
        let sec = |a: &[&str]| Command::new("security").args(a).output().unwrap();
        assert!(sec(&["create-keychain", "-p", "x", &kc]).status.success());
        assert!(sec(&["unlock-keychain", "-p", "x", &kc]).status.success());
        let mut c = Command::new("security").arg("-i").stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
        let line = line.replace('\n', &format!(" \"{kc}\"\n"));
        c.stdin.take().unwrap().write_all(line.as_bytes()).unwrap();
        c.wait().unwrap();
        let got = sec(&["find-generic-password", "-a", ACCOUNT, "-s", SERVICE, "-w", &kc]);
        sec(&["delete-keychain", &kc]);
        assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), hex, "{}", String::from_utf8_lossy(&got.stderr));
    }

    #[test]
    fn file_store_round_trip_and_missing_key_is_reported() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = load_or_create(d.path()).unwrap();
        assert_eq!(b, Backend::File);
        assert_eq!(load_or_create(d.path()).unwrap().0, a);
        std::fs::remove_file(d.path().join("device.key")).unwrap();
        let e = load_or_create(d.path()).unwrap_err();
        assert!(e.contains("missing"), "{e}");
    }
}
