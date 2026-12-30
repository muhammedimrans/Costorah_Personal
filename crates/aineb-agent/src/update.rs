//! Phase 5: signed updates.
//!
//! A release publishes `manifest.json` and `manifest.json.sig` next to the binaries. The signature is a raw Ed25519
//! signature (base64) over the exact bytes of the manifest, made with the release key that only the maintainer holds
//! (`scripts/release-sign.sh`). The public half is built into the binary (`COSTORAH_RELEASE_PUBKEY` at build time);
//! a build without it cannot update itself and says so.
//!
//! ```json
//! { "v": 1, "version": "0.2.0", "released_at": 1767225600, "expires_at": 1774992000, "notes": "...",
//!   "files": [ { "target": "linux-x86_64", "url": "https://.../aineb-agent-linux-x86_64", "sha256": "…" } ] }
//! ```
//!
//! `expires_at` (L9 in the security audit) is signed with the rest: a manifest past it is refused, so an old signed
//! manifest served again (by a mirror, a proxy or anyone between the laptop and GitHub) cannot keep a laptop on an
//! old version for longer than the manifest's lifetime without the person being told. A manifest without it is
//! refused too. `scripts/make-manifest.sh` sets it `MANIFEST_DAYS` (default 90) after the release; a release must
//! be made, or its manifest signed again, before then.
//!
//! The binary is downloaded over https, checked against the signed sha256, and put in place of the running one (the
//! old one is kept as `aineb-agent.old`). A binary installed by Homebrew or a .deb package is left to that package
//! manager.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_URL: &str = "https://github.com/muhammedimrans/Costorah_Personal/releases/latest/download/manifest.json";
const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_BINARY: u64 = 200 * 1024 * 1024;

/// The release key built into this binary, if any.
pub fn built_in_key() -> Option<&'static str> {
    option_env!("COSTORAH_RELEASE_PUBKEY").filter(|k| !k.is_empty())
}

/// The recovery key, kept offline by the maintainer: when the release key is lost or stolen, a release signed with it
/// brings a new release key to every laptop (CP-11).
fn recovery_key() -> Option<&'static str> {
    option_env!("COSTORAH_RECOVERY_PUBKEY").filter(|k| !k.is_empty())
}

/// The keys a release may be signed with.
pub fn trusted_keys() -> Result<Vec<VerifyingKey>, String> {
    [built_in_key(), recovery_key()].into_iter().flatten().map(parse_key).collect()
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct File {
    pub target: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Manifest {
    pub v: u32,
    pub version: String,
    #[serde(default)]
    pub released_at: i64,
    /// unix seconds after which this manifest is no longer trusted (required)
    pub expires_at: i64,
    #[serde(default)]
    pub notes: String,
    /// the newest version, up to this one, whose release notes call it a security update
    #[serde(default)]
    pub security: String,
    pub files: Vec<File>,
}

/// L9: refuse a manifest that has expired. A replayed old manifest stops working once its lifetime is over.
pub fn fresh(m: &Manifest, now: i64) -> Result<(), String> {
    if m.expires_at <= m.released_at {
        return Err("the update manifest's expiry is not after its release time".into());
    }
    if now >= m.expires_at {
        return Err(format!(
            "the update manifest for version {} expired at {} (unix time); the update server may be sending an old copy, or no release has been signed since. Check {DEFAULT_URL} by hand",
            m.version, m.expires_at
        ));
    }
    Ok(())
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// This machine's name in a manifest, e.g. `linux-x86_64`, `macos-aarch64` or `windows-x86_64` (the release file
/// behind it may end in `.exe`).
pub fn target() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Accept standard or URL-safe base64, with or without padding.
fn decode_b64(s: &str) -> Option<Vec<u8>> {
    let s: String = s.trim().chars().filter(|c| !c.is_whitespace()).map(|c| match c {
        '+' => '-',
        '/' => '_',
        c => c,
    }).collect();
    aineb_core::cloudproto::unb64(s.trim_end_matches('='))
}

pub fn parse_key(k: &str) -> Result<VerifyingKey, String> {
    let b: [u8; 32] = decode_b64(k).and_then(|b| b.try_into().ok()).ok_or("release key: expected 32 bytes of base64")?;
    VerifyingKey::from_bytes(&b).map_err(|e| format!("release key: {e}"))
}

/// Check the signature, by any one of `keys`, and read the manifest.
pub fn verify(keys: &[VerifyingKey], manifest: &[u8], sig_b64: &str) -> Result<Manifest, String> {
    let sig: [u8; 64] = decode_b64(sig_b64).and_then(|b| b.try_into().ok()).ok_or("signature: expected 64 bytes of base64")?;
    let sig = Signature::from_bytes(&sig);
    if !keys.iter().any(|k| k.verify_strict(manifest, &sig).is_ok()) {
        return Err("the release signature does not match the built-in release key".into());
    }
    let m: Manifest = serde_json::from_slice(manifest).map_err(|e| format!("manifest: {e}"))?;
    if m.v != 1 {
        return Err(format!("manifest version {} is not understood; update by hand", m.v));
    }
    Ok(m)
}

/// (major, minor, patch, is a release rather than a pre-release)
fn ver(s: &str) -> Option<(u64, u64, u64, bool)> {
    let s = s.trim().trim_start_matches('v');
    let (core, pre) = match s.split_once('-') {
        Some((c, _)) => (c, true),
        None => (s, false),
    };
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    let v = (it.next()??, it.next()??, it.next()??, !pre);
    it.next().is_none().then_some(v)
}

/// Is `candidate` newer than `current`?
pub fn newer(candidate: &str, current: &str) -> bool {
    match (ver(candidate), ver(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout(Duration::from_secs(300)).redirects(0).user_agent(concat!("aineb-agent/", env!("CARGO_PKG_VERSION"))).build()
}

/// https only. Plain http to this machine is for tests and development builds; a release build refuses it (L9).
fn allowed_url(u: &str) -> bool {
    u.starts_with("https://") || (cfg!(debug_assertions) && (u.starts_with("http://127.0.0.1:") || u.starts_with("http://localhost:")))
}

fn fetch(url: &str, max: u64) -> Result<Vec<u8>, String> {
    if !allowed_url(url) {
        return Err(format!("{url}: only https addresses are used for updates"));
    }
    // redirects (GitHub sends release files elsewhere) are followed one by one: every step has to be https
    let (agent, mut at) = (agent(), url.to_string());
    let mut steps = 0;
    let r = loop {
        let r = agent.get(&at).call().map_err(|e| format!("{url}: {e}"))?;
        if !(300..400).contains(&r.status()) {
            break r;
        }
        at = crate::mcpproxy::resolve_url(&at, r.header("location").unwrap_or("").trim());
        steps += 1;
        if !allowed_url(&at) {
            return Err(format!("{url}: was sent to a non-https address"));
        }
        if steps > 5 {
            return Err(format!("{url}: too many redirects"));
        }
    };
    let mut b = vec![];
    r.into_reader().take(max + 1).read_to_end(&mut b).map_err(|e| format!("{url}: {e}"))?;
    if b.len() as u64 > max {
        return Err(format!("{url}: larger than expected"));
    }
    Ok(b)
}

/// What the update server offers, checked against `keys`. None when this is the newest version.
pub fn check(url: &str, keys: &[VerifyingKey], current: &str) -> Result<Option<Manifest>, String> {
    check_at(url, keys, current, now_unix())
}

/// `check` at a given time (unix seconds).
pub fn check_at(url: &str, keys: &[VerifyingKey], current: &str, now: i64) -> Result<Option<Manifest>, String> {
    let m = fetch(url, MAX_MANIFEST)?;
    let sig = fetch(&format!("{url}.sig"), 1024)?;
    let m = verify(keys, &m, &String::from_utf8_lossy(&sig))?;
    fresh(&m, now)?;
    Ok(newer(&m.version, current).then_some(m))
}

/// What the dashboard says about a newer version.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub m: Manifest,
    /// a security update came out since `current`, with this version or one that was skipped
    pub security: bool,
}

pub fn found(m: Manifest, current: &str) -> Found {
    Found { security: newer(&m.security, current), m }
}

/// The manifest that belongs to one version, at the address of the newest one. None when that has another form (a
/// server of one's own).
fn url_of(latest: &str, version: &str) -> Option<String> {
    ver(version)?;
    latest.contains("/releases/latest/download/").then(|| latest.replace("/releases/latest/download/", &format!("/releases/download/v{}/", version.trim_start_matches('v'))))
}

/// `aineb-agent verify`: which released version is this file, byte for byte? The signed manifests of `versions` and of
/// the newest release are looked at. An expired manifest still counts here: it says what was released.
pub fn genuine(file: &Path, latest: &str, keys: &[VerifyingKey], versions: &[&str]) -> Result<Option<(String, String)>, String> {
    let mut h = Sha256::new();
    let mut f = std::fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut part = vec![0u8; 64 * 1024];
    loop {
        match std::io::Read::read(&mut f, &mut part) {
            Ok(0) => break,
            Ok(n) => h.update(&part[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("{}: {e}", file.display())),
        }
    }
    let have = aineb_core::canary::hex(&h.finalize());
    let mut urls: Vec<String> = versions.iter().filter_map(|v| url_of(latest, v)).collect();
    urls.push(latest.to_string());
    let (mut read, mut last) = (false, String::new());
    for u in urls {
        let m = fetch(&u, MAX_MANIFEST).and_then(|m| verify(keys, &m, &String::from_utf8_lossy(&fetch(&format!("{u}.sig"), 1024)?)));
        match m {
            Ok(m) => {
                read = true;
                if let Some(x) = m.files.iter().find(|x| x.sha256.trim().eq_ignore_ascii_case(&have)) {
                    return Ok(Some((m.version.clone(), x.target.clone())));
                }
            }
            Err(e) => last = e,
        }
    }
    // no list could be read: that says nothing about the file
    if read { Ok(None) } else { Err(last) }
}

/// Was this binary put here by a package manager?
pub fn managed_by(exe: &Path) -> Option<&'static str> {
    let s = exe.to_string_lossy();
    if s.contains("/Cellar/") || s.starts_with("/opt/homebrew/") || s.contains("/linuxbrew/") {
        Some("Homebrew: run `brew upgrade costorah`")
    } else if s.starts_with("/usr/bin/") || s.starts_with("/usr/lib/") {
        Some("your package manager: run `sudo apt update && sudo apt upgrade costorah`")
    } else {
        None
    }
}

/// Download this machine's binary from `m`, check it and put it in place of `exe`.
pub fn install(m: &Manifest, exe: &Path) -> Result<PathBuf, String> {
    let t = target();
    let f = m.files.iter().find(|f| f.target == t).ok_or_else(|| format!("release {} has no binary for {t}", m.version))?;
    let bin = fetch(&f.url, MAX_BINARY)?;
    let got = aineb_core::canary::hex(&Sha256::digest(&bin));
    if !got.eq_ignore_ascii_case(f.sha256.trim()) {
        return Err(format!("the downloaded binary does not match the signed checksum (got {got})"));
    }
    let dir = exe.parent().ok_or("no folder for the binary")?;
    let name = exe.file_name().ok_or("no binary name")?.to_string_lossy().into_owned();
    // a new file with a name nobody can guess: a file or link that is already there is never written to
    let mut r = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut r);
    let tmp = dir.join(format!(".{name}.{}.new", aineb_core::canary::hex(&r)));
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o755);
    let written = open.open(&tmp).and_then(|mut f| std::io::Write::write_all(&mut f, &bin).and_then(|_| f.sync_all()));
    #[cfg(unix)]
    let written = written.and_then(|_| std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o755)));
    let done = written.map_err(|e| format!("{}: {e}", tmp.display())).and_then(|_| replace(exe, &tmp, dir, &name));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// Put `tmp` in place of `exe` and keep the old one. Returns where the old one is.
fn replace(exe: &Path, tmp: &Path, dir: &Path, name: &str) -> Result<PathBuf, String> {
    let mut old = dir.join(format!("{name}.old"));
    if std::fs::remove_file(&old).is_err() && old.exists() {
        // Windows: an older copy that is still running (the service was not restarted since the last update)
        old = dir.join(format!("{name}.{}.old", std::process::id()));
    }
    if cfg!(windows) {
        // Windows lets a running program's file be renamed but not replaced or written: move the running copy (the
        // service) aside, then put the new one in its place
        std::fs::rename(exe, &old).map_err(|e| format!("moving the old binary aside: {e}"))?;
        if let Err(e) = std::fs::rename(tmp, exe) {
            let _ = std::fs::rename(&old, exe);
            return Err(format!("{}: {e}", exe.display()));
        }
        return Ok(old);
    }
    std::fs::copy(exe, &old).map_err(|e| format!("keeping the old binary: {e}"))?;
    std::fs::rename(tmp, exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    Ok(old)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed(k: &SigningKey, m: &serde_json::Value) -> (Vec<u8>, String) {
        let b = serde_json::to_vec(m).unwrap();
        let s = aineb_core::cloudproto::b64(&k.sign(&b).to_bytes());
        (b, s)
    }

    /// The manifest of v0.1.5 as it was released, with the key it was signed with. Whoever raises a crypto library finds out
    /// here, and not from users, whether programs and signatures that are out there still fit together.
    #[test]
    fn a_real_release_still_checks() {
        let key = parse_key("QHm6nK7CYS+XUQKKzYUR/LvEuvAoNQjE6lt4mWqwg14=").unwrap();
        let (m, sig) = (include_bytes!("../tests/data/release/v0.1.5.json"), include_str!("../tests/data/release/v0.1.5.json.sig"));
        let read = verify(&[key], m, sig).unwrap();
        assert_eq!((read.version.as_str(), read.files.len() > 4), ("0.1.5", true));
        let mut other = m.to_vec();
        other[40] ^= 1;
        assert!(verify(&[key], &other, sig).is_err());
    }

    #[test]
    fn versions() {
        assert!(newer("0.2.0", "0.1.9"));
        assert!(newer("v1.0.0", "0.9.9"));
        assert!(newer("0.1.0", "0.1.0-beta.1"));
        assert!(!newer("0.1.0-beta.2", "0.1.0"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.0.9", "0.1.0"), "never go back");
        assert!(!newer("garbage", "0.1.0"));
    }

    #[test]
    fn only_the_release_key_counts() {
        let k = SigningKey::from_bytes(&[5u8; 32]);
        let m = serde_json::json!({ "v": 1, "version": "9.9.9", "released_at": 1, "expires_at": 2, "files": [] });
        let (b, s) = signed(&k, &m);
        // the key as the release script prints it: standard base64 with padding
        let std_b64 = {
            let u = aineb_core::cloudproto::b64(&k.verifying_key().to_bytes()).replace('-', "+").replace('_', "/");
            format!("{u}=")
        };
        let key = [parse_key(&std_b64).unwrap()];
        assert_eq!(verify(&key, &b, &s).unwrap().version, "9.9.9");
        let mut tampered = b.clone();
        let n = tampered.len();
        tampered[n - 3] = b'0';
        assert!(verify(&key, &tampered, &s).is_err(), "changed manifest");
        let evil = SigningKey::from_bytes(&[6u8; 32]);
        let (b2, s2) = signed(&evil, &m);
        assert!(verify(&key, &b2, &s2).is_err(), "another key");
        // the recovery key counts next to the release key
        assert!(verify(&[key[0], evil.verifying_key()], &b2, &s2).is_ok());
        assert!(verify(&[], &b, &s).is_err());
        assert!(parse_key("short").is_err());
    }

    /// The release scripts (OpenSSL) and this code agree. Skipped where OpenSSL cannot do Ed25519 (LibreSSL).
    #[test]
    fn release_scripts_make_signatures_this_code_accepts() {
        use std::process::Command;
        // the release scripts run on the Linux release runner (and macOS); Git Bash on Windows is not their target
        if cfg!(windows) {
            eprintln!("skipped: release scripts are not run on Windows");
            return;
        }
        let ok = Command::new("openssl").arg("version").output().map(|o| String::from_utf8_lossy(&o.stdout).starts_with("OpenSSL 3") || String::from_utf8_lossy(&o.stdout).starts_with("OpenSSL 1.1.1")).unwrap_or(false);
        if !ok {
            eprintln!("skipped: no OpenSSL with Ed25519 here");
            return;
        }
        let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts");
        let d = tempfile::tempdir().unwrap();
        let out = Command::new("bash").arg(scripts.join("release-keygen.sh")).arg(d.path().join("k.pem")).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let pubkey = String::from_utf8_lossy(&out.stdout).lines().last().unwrap().trim().to_string();
        std::fs::create_dir(d.path().join("bin")).unwrap();
        std::fs::write(d.path().join("bin").join(format!("aineb-agent-{}", target())), b"binary").unwrap();
        let m = Command::new("bash").arg(scripts.join("make-manifest.sh")).args(["v1.2.3", "https://example.com/dl"]).arg(d.path().join("bin")).output().unwrap();
        assert!(m.status.success(), "{}", String::from_utf8_lossy(&m.stderr));
        std::fs::write(d.path().join("manifest.json"), &m.stdout).unwrap();
        let s = Command::new("bash").arg(scripts.join("release-sign.sh")).arg(d.path().join("manifest.json")).arg(d.path().join("k.pem")).output().unwrap();
        assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
        let sig = std::fs::read_to_string(d.path().join("manifest.json.sig")).unwrap();
        let man = verify(&[parse_key(&pubkey).unwrap()], &m.stdout, &sig).unwrap();
        assert_eq!(man.version, "1.2.3");
        assert_eq!(man.expires_at - man.released_at, 90 * 86400, "the release scripts set an expiry");
        assert!(fresh(&man, now_unix()).is_ok());
        assert_eq!(man.files[0].target, target());
        // the notes in docs/releases say which versions were security updates
        let sec = |v: &str| {
            let n = d.path().join("notes");
            let _ = std::fs::create_dir(&n);
            for (f, t) in [("v1.0.9", "**Security update.** x"), ("v1.0.10", "**Security update. Now.** x"), ("v1.1.0", "New things"), ("v2.0.0", "**Security update.** later")] {
                std::fs::write(n.join(f.to_string() + ".md"), t).unwrap();
            }
            let o = Command::new("bash").arg(scripts.join("make-manifest.sh")).args([v, "https://example.com/dl"]).arg(d.path().join("bin")).env("RELEASE_NOTES_DIR", n).output().unwrap();
            serde_json::from_slice::<Manifest>(&o.stdout).unwrap().security
        };
        assert_eq!((sec("v1.1.0"), sec("v1.0.9"), sec("v2.0.0"), sec("v0.9.0")), ("1.0.10".into(), "1.0.9".into(), "2.0.0".into(), String::new()));
        assert_eq!(man.files[0].sha256, aineb_core::canary::hex(&Sha256::digest(b"binary")));
    }

    #[test]
    fn a_version_has_its_own_address() {
        assert_eq!(url_of(DEFAULT_URL, "0.1.5").unwrap(), "https://github.com/muhammedimrans/Costorah_Personal/releases/download/v0.1.5/manifest.json");
        assert!(url_of(DEFAULT_URL, "../x").is_none() && url_of("https://my.example/manifest.json", "0.1.5").is_none());
    }

    #[test]
    fn package_managers_keep_their_binaries() {
        assert!(managed_by(Path::new("/opt/homebrew/Cellar/costorah/0.1.0/bin/aineb-agent")).is_some());
        assert!(managed_by(Path::new("/usr/bin/aineb-agent")).is_some());
        assert!(managed_by(Path::new("/home/k/.local/bin/aineb-agent")).is_none());
    }

    /// The whole update against a local server: signed manifest, download, checksum, swap, old binary kept.
    #[cfg_attr(not(debug_assertions), ignore = "plain http addresses are only for debug builds")]
    #[test]
    fn update_from_a_local_server() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("aineb-agent");
        std::fs::write(&exe, b"old binary").unwrap();
        let new_bin = b"new binary".to_vec();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let k = SigningKey::from_bytes(&[5u8; 32]);
        let now = now_unix();
        let good = serde_json::json!({ "v": 1, "version": "9.0.0", "released_at": now - 10, "expires_at": now + 86400, "files": [
            { "target": target(), "url": format!("{base}/bin"), "sha256": aineb_core::canary::hex(&Sha256::digest(&new_bin)) } ] });
        let (mb, ms) = signed(&k, &good);
        let bad = serde_json::json!({ "v": 1, "version": "9.0.1", "released_at": now - 10, "expires_at": now + 86400, "files": [
            { "target": target(), "url": format!("{base}/bin"), "sha256": "00".repeat(32) } ] });
        let (bb, bs) = signed(&k, &bad);
        // L9: the same release, signed long ago, with a lifetime that has run out (a replay)
        let stale = serde_json::json!({ "v": 1, "version": "9.0.0", "released_at": now - 200 * 86400, "expires_at": now - 110 * 86400, "files": [
            { "target": target(), "url": format!("{base}/bin"), "sha256": aineb_core::canary::hex(&Sha256::digest(&new_bin)) } ] });
        let (sb, ss) = signed(&k, &stale);
        let no_expiry = serde_json::json!({ "v": 1, "version": "9.0.0", "files": [] });
        let (nb, ns) = signed(&k, &no_expiry);
        let files: std::collections::HashMap<String, Vec<u8>> = [
            ("/manifest.json".to_string(), mb), ("/manifest.json.sig".to_string(), ms.into_bytes()),
            ("/bad.json".to_string(), bb), ("/bad.json.sig".to_string(), bs.into_bytes()), ("/bin".to_string(), new_bin.clone()),
            ("/hop".to_string(), b"/bin".to_vec()), ("/plain".to_string(), b"http://example.com/bin".to_vec()), ("/round".to_string(), b"/round".to_vec()),
            ("/stale.json".to_string(), sb), ("/stale.json.sig".to_string(), ss.into_bytes()),
            ("/noexp.json".to_string(), nb), ("/noexp.json.sig".to_string(), ns.into_bytes()),
        ].into_iter().collect();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut s = s;
                let mut buf = [0u8; 2048];
                let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
                let path = String::from_utf8_lossy(&buf[..n]).split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = files.get(&path).cloned().unwrap_or_default();
                let to = if ["/hop", "/plain", "/round"].contains(&path.as_str()) { String::from_utf8_lossy(&body).into_owned() } else { String::new() };
                let head = format!("HTTP/1.1 {}\r\nLocation: {to}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", if !to.is_empty() { "302 Found" } else if files.contains_key(&path) { "200 OK" } else { "404 Not Found" }, body.len());
                let _ = std::io::Write::write_all(&mut s, head.as_bytes());
                let _ = std::io::Write::write_all(&mut s, &body);
            }
        });
        let key = [k.verifying_key()];
        assert!(check(&format!("{base}/manifest.json"), &key, "9.0.0").unwrap().is_none(), "already newest");
        let m = check(&format!("{base}/manifest.json"), &key, "0.1.0").unwrap().expect("offered");
        // L-2 of the 2026-12 report: a link waiting under the old temporary name is not written through
        #[cfg(unix)]
        {
            std::fs::write(d.path().join("victim"), b"mine").unwrap();
            std::os::unix::fs::symlink(d.path().join("victim"), d.path().join(".aineb-agent.new")).unwrap();
        }
        let old = install(&m, &exe).unwrap();
        #[cfg(unix)]
        assert_eq!(std::fs::read(d.path().join("victim")).unwrap(), b"mine");
        assert_eq!(std::fs::read_dir(d.path()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".new")).count(), usize::from(cfg!(unix)), "no temporary file stays");
        // verify: the installed file is the released one, the old one and a changed one are not
        let murl = format!("{base}/manifest.json");
        assert_eq!(genuine(&exe, &murl, &key, &[]).unwrap(), Some((m.version.clone(), target())));
        assert_eq!(genuine(&old, &murl, &key, &[]).unwrap(), None);
        // no list, or one signed by somebody else, is no answer at all
        assert!(genuine(&exe, &format!("{base}/none.json"), &key, &[]).is_err());
        assert!(genuine(&exe, &murl, &[SigningKey::from_bytes(&[9u8; 32]).verifying_key()], &[]).is_err());
        // every step of a redirect has to be https (here: or this computer)
        assert_eq!(fetch(&format!("{base}/hop"), 100).unwrap(), new_bin);
        assert!(fetch(&format!("{base}/plain"), 100).unwrap_err().contains("non-https"));
        assert!(fetch(&format!("{base}/round"), 100).unwrap_err().contains("too many"));
        assert_eq!(std::fs::read(&exe).unwrap(), new_bin);
        assert_eq!(std::fs::read(&old).unwrap(), b"old binary");
        let m = check(&format!("{base}/bad.json"), &key, "0.1.0").unwrap().unwrap();
        assert!(install(&m, &exe).unwrap_err().contains("checksum"));
        assert_eq!(std::fs::read(&exe).unwrap(), new_bin, "a bad download changes nothing");
        assert!(check("http://example.com/manifest.json", &key, "0.1.0").is_err(), "plain http");
        let e = check(&format!("{base}/stale.json"), &key, "0.1.0").unwrap_err();
        assert!(e.contains("expired"), "{e}");
        assert!(check(&format!("{base}/noexp.json"), &key, "0.1.0").unwrap_err().contains("expires_at"), "no expiry, no update");
        // the fresh manifest stops being trusted once its own lifetime is over
        assert!(check_at(&format!("{base}/manifest.json"), &key, "0.1.0", now + 86400).unwrap_err().contains("expired"));
    }

    #[test]
    fn manifests_expire() {
        let m = |rel: i64, exp: i64| Manifest { v: 1, version: "1.0.0".into(), released_at: rel, expires_at: exp, notes: String::new(), security: String::new(), files: vec![] };
        assert!(fresh(&m(100, 200), 150).is_ok());
        assert!(fresh(&m(100, 200), 200).is_err(), "expired at the second");
        assert!(fresh(&m(100, 200), 10_000).is_err());
        assert!(fresh(&m(200, 100), 150).is_err(), "expiry before release");
    }

    /// L9: plain http to this machine only in test and development builds; release builds want https.
    #[test]
    fn localhost_only_in_development_builds() {
        assert_eq!(allowed_url("http://127.0.0.1:8080/manifest.json"), cfg!(debug_assertions));
        assert_eq!(allowed_url("http://localhost:8080/manifest.json"), cfg!(debug_assertions));
        assert!(allowed_url("https://github.com/x/manifest.json"));
        assert!(!allowed_url("http://example.com/manifest.json"));
        assert!(!allowed_url("http://127.0.0.1.evil.example/manifest.json"));
    }
}
