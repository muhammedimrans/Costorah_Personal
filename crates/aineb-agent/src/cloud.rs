//! Costorah Cloud, from the laptop's side: `aineb-agent login`, policy sync, heartbeat.
//!
//! Enrolment is the RFC 8628 device grant. The laptop sends its device public key (with a signature proving it
//! holds the private key), shows a short code and a key fingerprint, and the person approves it on the web while
//! signed in with their passkey. From then on the laptop signs every request with its device key; it never holds a
//! password or bearer token for the account.
//!
//! The cloud's public key is pinned at enrolment (or given with `--server-key`), and everything the cloud sends down
//! must be signed with it. Policy versions only go up: an older signed policy is refused, so a replayed response
//! cannot roll rules back.
//!
//! Files in the state folder (mode 0600):
//!   cloud.json          server, device id, account, pinned cloud key, last applied policy version
//!   cloud-policy.json   the last signed policy, as received
//!   cloud-rules.json    its rules, in the `rules.json` format
//!   cloud-limits.json   its spending limits, in the `limits.json` format
//!   cloud-approvers.json the account's passkey public keys as the cloud last offered them (Phase 4)
//!   approvers-trusted.json the passkeys this laptop itself trusts to approve. The cloud cannot add to it: a passkey
//!                       the cloud offers counts only once it is in this file, which happens when (a) the laptop is
//!                       connected (`aineb-agent login`: the passkeys on the account at that moment, while the person
//!                       is at the laptop approving it), or (b) the person confirms it on this laptop (`aineb-agent
//!                       approvers confirm FINGERPRINT` or the dashboard). A signature from a trusted passkey is not
//!                       enough: the server chooses what a passkey signs at sign-in (audit finding CP-27). So someone who takes over the cloud
//!                       server, its database and its signing key still cannot add an approver of their own.
//!
//! Nothing about prompts, files, tool calls or the audit log is ever sent.

use crate::state::{self, Keys};
use aineb_core::cloudproto::{self, b64, unb64, KillPayload, PolicyPayload, Signed};
use aineb_core::passkey::{self, ApproverKey, Assertion};
use aineb_core::sealed;
use rand::{RngCore, TryRngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Enrollment {
    pub server: String,
    pub device_id: String,
    pub account_id: String,
    pub email: String,
    /// base64url Ed25519 public key of the cloud, pinned at enrolment
    pub server_key: String,
    #[serde(default)]
    pub policy_version: i64,
    #[serde(default)]
    pub enrolled_at: u64,
    /// the last remote kill switch state applied (Phase 4)
    #[serde(default)]
    pub kill_seq: i64,
    /// the passkeys on the account were pinned in approvers-trusted.json (at login, or once after updating from a
    /// version without pinning)
    #[serde(default)]
    pub approvers_pinned: bool,
}

pub fn path(dir: &Path) -> std::path::PathBuf {
    dir.join("cloud.json")
}

pub fn load(dir: &Path) -> Option<Enrollment> {
    std::fs::read(path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

fn save(dir: &Path, e: &Enrollment) -> Result<(), String> {
    state::write_private(&path(dir), &serde_json::to_vec_pretty(e).unwrap()).map_err(|e| e.to_string())
}

/// Plain http is allowed only to this computer (development); anything else must be https.
pub fn check_server(server: &str) -> Result<String, String> {
    let s = server.trim().trim_end_matches('/').to_string();
    let rest = if let Some(r) = s.strip_prefix("https://") {
        r
    } else if let Some(r) = s.strip_prefix("http://") {
        let host = r.split(['/', ':']).next().unwrap_or("");
        if host != "localhost" && host != "127.0.0.1" {
            return Err(format!("{s}: the cloud address must start with https://"));
        }
        r
    } else {
        return Err(format!("{s}: the cloud address must start with https://"));
    };
    if rest.is_empty() || rest.contains(['?', '#', '@', ' ']) {
        return Err(format!("{s}: not a plain server address"));
    }
    Ok(s)
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout(Duration::from_secs(30)).user_agent(concat!("aineb-agent/", env!("CARGO_PKG_VERSION"))).build()
}

/// (status, JSON body) for any HTTP answer; Err only when the cloud could not be reached.
fn send(req: ureq::Request, body: Option<&[u8]>) -> Result<(u16, Value), String> {
    let res = match body {
        Some(b) => req.set("content-type", "application/json").send_bytes(b),
        None => req.call(),
    };
    let resp = match res {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("cloud not reachable: {e}")),
    };
    let code = resp.status();
    let mut buf = Vec::new();
    use std::io::Read;
    resp.into_reader().take(1 << 20).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok((code, serde_json::from_slice(&buf).unwrap_or(Value::Null)))
}

fn nonce() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.unwrap_err().fill_bytes(&mut b);
    aineb_core::canary::hex(&b)
}

/// A request signed with this laptop's device key.
pub fn signed(e: &Enrollment, keys: &Keys, method: &str, path_q: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let bytes = body.map(|b| b.to_string().into_bytes());
    let ts = crate::service::now() as i64;
    let mut req = agent().request(method, &format!("{}{path_q}", e.server));
    for (k, v) in cloudproto::sign_request(&keys.device, &e.device_id, method, path_q, bytes.as_deref().unwrap_or(b""), ts, &nonce()) {
        req = req.set(k, &v);
    }
    send(req, bytes.as_deref())
}

fn err_text(v: &Value) -> String {
    v.get("error").and_then(|e| e.as_str()).unwrap_or("unexpected answer").to_string()
}

pub fn platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(windows) {
        "windows"
    } else {
        "other"
    }
}

pub fn default_name() -> String {
    let h = std::process::Command::new("hostname").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty());
    h.unwrap_or_else(|| "my laptop".into()).chars().filter(|c| !c.is_control()).take(60).collect()
}

pub struct LoginOptions<'a> {
    pub server: &'a str,
    pub name: &'a str,
    pub server_key: Option<&'a str>,
    pub open_browser: bool,
    /// longest wait for the person to approve (the code itself expires after 10 minutes)
    pub max_wait: Duration,
}

/// Enroll this laptop with the person's account. `say` gets the lines to show.
pub fn login(dir: &Path, o: &LoginOptions, say: &mut dyn FnMut(&str)) -> Result<Enrollment, String> {
    let server = check_server(o.server)?;
    let keys = Keys::load_or_create(dir)?;
    let pk = b64(&keys.device.verifying_key().to_bytes());
    let platform = platform();
    let proof = cloudproto::sign_b64(&keys.device, &cloudproto::code_message(&pk, o.name, platform));
    let body = json!({ "public_key": pk, "name": o.name, "platform": platform, "proof": proof, "machine": crate::machine::id() }).to_string();
    let (code, v) = send(agent().post(&format!("{server}/v1/device/code")), Some(body.as_bytes()))?;
    if code != 200 {
        return Err(format!("the cloud refused the login request: {}", err_text(&v)));
    }
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let (device_code, user_code, uri, complete) = (s("device_code"), s("user_code"), s("verification_uri"), s("verification_uri_complete"));
    let fp = cloudproto::fingerprint(&keys.device.verifying_key().to_bytes());
    if !s("fingerprint").is_empty() && s("fingerprint") != fp {
        return Err("the cloud reported a different key fingerprint than this laptop's; not continuing".into());
    }
    say(&format!("To connect this laptop, open {uri} and enter the code {user_code}"));
    say(&format!("Check that the page shows this laptop's key: {fp}"));
    if o.open_browser && complete.starts_with(&server) {
        let _ = crate::setup::opener(&complete).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
    let mut interval = v.get("interval").and_then(|x| x.as_u64()).unwrap_or(5).clamp(1, 60);
    let started = std::time::Instant::now();
    let tproof = cloudproto::sign_b64(&keys.device, &cloudproto::token_message(&device_code));
    let tbody = json!({ "device_code": device_code, "proof": tproof }).to_string();
    loop {
        if started.elapsed() > o.max_wait {
            return Err("nobody approved this laptop in time; run `aineb-agent login` again".into());
        }
        std::thread::sleep(Duration::from_secs(interval));
        let (code, v) = match send(agent().post(&format!("{server}/v1/device/token")), Some(tbody.as_bytes())) {
            Ok(r) => r,
            Err(e) => {
                say(&format!("({e}; trying again)"));
                continue;
            }
        };
        if code == 200 {
            let got_key = v.get("server_key").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if unb64(&got_key).map(|k| k.len()) != Some(32) {
                return Err("the cloud sent no valid signing key".into());
            }
            if let Some(want) = o.server_key {
                if want.trim() != got_key {
                    return Err("the cloud's signing key is not the one you gave with --server-key; not enrolling".into());
                }
            }
            let e = Enrollment {
                server: server.clone(),
                device_id: v["device_id"].as_str().unwrap_or("").into(),
                account_id: v["account_id"].as_str().unwrap_or("").into(),
                email: v["email"].as_str().unwrap_or("").into(),
                server_key: got_key,
                policy_version: 0,
                enrolled_at: crate::service::now(),
                kill_seq: 0,
                approvers_pinned: false,
            };
            if e.device_id.is_empty() || e.account_id.is_empty() {
                return Err("the cloud's answer was incomplete".into());
            }
            save(dir, &e)?;
            return Ok(e);
        }
        match v.get("error").and_then(|x| x.as_str()) {
            Some("authorization_pending") => {}
            Some("slow_down") => interval += 5,
            Some("access_denied") => return Err("the login was denied on the web".into()),
            Some("expired_token") => return Err("the code expired; run `aineb-agent login` again".into()),
            _ => return Err(format!("the cloud refused the login: {}", err_text(&v))),
        }
    }
}

/// Forget the enrolment and the synced rules. The laptop keeps all its local protection.
pub fn logout(dir: &Path) -> Result<bool, String> {
    let had = path(dir).exists();
    for f in ["cloud.json", "cloud-policy.json", "cloud-rules.json", "cloud-limits.json", "cloud-approvers.json", TRUSTED_FILE, crate::phonekey::READERS, crate::phonekey::FILE] {
        match std::fs::remove_file(dir.join(f)) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{f}: {e}")),
        }
    }
    Ok(had)
}

#[derive(Debug, PartialEq)]
pub enum Synced {
    Unchanged(i64),
    Applied(i64),
}

/// Check a signed policy and, if it is newer, write it where the service reads it.
pub fn apply_policy(dir: &Path, e: &mut Enrollment, sp: &Signed) -> Result<Synced, String> {
    let key = unb64(&e.server_key).ok_or("cloud.json: bad pinned key")?;
    let bytes = sp.open(&key, "policy")?;
    let p: PolicyPayload = serde_json::from_slice(&bytes).map_err(|err| format!("policy: {err}"))?;
    if p.v != 1 {
        return Err(format!("policy format {} is newer than this aineb-agent; update it", p.v));
    }
    if p.account != e.account_id || p.device != e.device_id {
        return Err("the signed policy is for another account or device".into());
    }
    if p.version < e.policy_version {
        return Err(format!("refusing an older policy (version {} after {})", p.version, e.policy_version));
    }
    // updated from a version without pinning: the passkeys this laptop already used become the trusted set, before
    // anything new from the cloud is looked at
    ensure_pinned_in(dir, e)?;
    if p.version == e.policy_version && dir.join("cloud-rules.json").exists() {
        return Ok(Synced::Unchanged(p.version));
    }
    let rules = json!({ "rules": p.rules });
    // a policy this agent cannot read is not applied; the previous one stays in force
    crate::rules::parse_as(&rules.to_string(), "web rule").map_err(|err| format!("policy from the cloud: {err}"))?;
    let limits = json!({ "limits": p.limits });
    serde_json::from_value::<Vec<crate::spend::Limit>>(limits["limits"].clone()).map_err(|err| format!("limits from the cloud: {err}"))?;
    state::write_private(&dir.join("cloud-limits.json"), limits.to_string().as_bytes()).map_err(|e| e.to_string())?;
    state::write_private(&dir.join("cloud-rules.json"), rules.to_string().as_bytes()).map_err(|e| e.to_string())?;
    state::write_private(&dir.join("cloud-approvers.json"), &serde_json::to_vec_pretty(&p.approvers).unwrap()).map_err(|e| e.to_string())?;
    state::write_private(&dir.join(crate::phonekey::READERS), &serde_json::to_vec_pretty(&p.readers).unwrap()).map_err(|e| e.to_string())?;
    state::write_private(&dir.join("cloud-policy.json"), &serde_json::to_vec_pretty(sp).unwrap()).map_err(|e| e.to_string())?;
    if !e.approvers_pinned {
        // a new connection: the person is at this laptop and has just approved it with their passkey on the web,
        // so the account's passkeys now are the ones they use (trust on first use, once, at login)
        pin(dir, &p.approvers, "when this laptop was connected")?;
        e.approvers_pinned = true;
    }
    e.policy_version = p.version;
    save(dir, e)?;
    Ok(Synced::Applied(p.version))
}

/// Fetch and apply the account's policy.
pub fn sync(dir: &Path, keys: &Keys) -> Result<Synced, String> {
    let mut e = load(dir).ok_or("this laptop is not connected to a Costorah account; run `aineb-agent login`")?;
    let (code, v) = signed(&e, keys, "GET", "/v1/device/policy", None)?;
    if code != 200 {
        return Err(format!("cloud: {}", err_text(&v)));
    }
    let sp: Signed = serde_json::from_value(v).map_err(|err| format!("cloud answer: {err}"))?;
    apply_policy(dir, &mut e, &sp)
}

/// Tell the cloud this laptop is alive. Returns the cloud's answer (its policy version).
pub fn heartbeat(dir: &Path, keys: &Keys) -> Result<Value, String> {
    let e = load(dir).ok_or("not connected")?;
    let (code, v) = signed(&e, keys, "POST", "/v1/device/heartbeat", Some(&json!({ "seals": true, "machine": crate::machine::id() })))?;
    if code != 200 {
        return Err(format!("cloud: {}", err_text(&v)));
    }
    Ok(v)
}

/// Account recovery codes left, from a heartbeat answer: (left, total). None from a server older than the count.
pub fn recovery_count(hb: &Value) -> Option<(i64, i64)> {
    let left = hb.get("recovery_codes_left")?.as_i64()?;
    Some((left.max(0), hb.get("recovery_codes_total").and_then(|t| t.as_i64()).unwrap_or(10)))
}

/// The account's plan, from a heartbeat answer. None from a server that does not say, or says something unknown.
pub fn plan(hb: &Value) -> Option<String> {
    hb.get("plan")?.as_str().filter(|p| matches!(*p, "free" | "pro" | "power" | "unlimited")).map(String::from)
}

/// The web app's Account page on the server this laptop is connected to, where recovery codes are made (after a
/// passkey sign-in). None for an address that is not https (or http on this computer).
pub fn account_url(server: &str) -> Option<String> {
    check_server(server).ok().map(|s| format!("{s}/#/account"))
}

// ---------- Phase 4: phone approvals and the remote kill switch ----------

pub const TRUSTED_FILE: &str = "approvers-trusted.json";

/// A passkey this laptop trusts to approve, and how it came to be trusted.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Trusted {
    pub key: ApproverKey,
    pub since: u64,
    pub how: String,
}

/// The passkeys the cloud offers in the last signed policy (trusted here or not).
pub fn offered(dir: &Path) -> Vec<ApproverKey> {
    std::fs::read(dir.join("cloud-approvers.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// The passkeys this laptop itself has accepted.
pub fn trusted(dir: &Path) -> Vec<Trusted> {
    std::fs::read(dir.join(TRUSTED_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_trusted(dir: &Path, t: &[Trusted]) -> Result<(), String> {
    state::write_private(&dir.join(TRUSTED_FILE), &serde_json::to_vec_pretty(t).unwrap()).map_err(|e| e.to_string())
}

fn is_trusted(t: &[Trusted], k: &ApproverKey) -> bool {
    t.iter().any(|x| x.key.same_key(k))
}

/// Add keys to the trusted set (those not there yet).
fn pin(dir: &Path, keys: &[ApproverKey], how: &str) -> Result<Vec<ApproverKey>, String> {
    let mut t = trusted(dir);
    let mut added = vec![];
    for k in keys {
        if !is_trusted(&t, k) {
            t.push(Trusted { key: k.clone(), since: crate::service::now(), how: how.into() });
            added.push(k.clone());
        }
    }
    // written even when empty, so "nothing trusted yet" is recorded and not mistaken for an older install
    save_trusted(dir, &t)?;
    Ok(added)
}

fn ensure_pinned_in(dir: &Path, e: &mut Enrollment) -> Result<(), String> {
    if e.approvers_pinned || !dir.join("cloud-approvers.json").exists() {
        return Ok(());
    }
    pin(dir, &offered(dir), "already in use before this laptop pinned its passkeys")?;
    e.approvers_pinned = true;
    save(dir, e)
}

/// After updating from a version without pinning: trust the passkeys this laptop already accepted (the last signed
/// policy on disk), so phone approvals keep working. Called when the service starts and before each policy.
pub fn ensure_pinned(dir: &Path) -> Result<(), String> {
    match load(dir) {
        Some(mut e) => ensure_pinned_in(dir, &mut e),
        None => Ok(()),
    }
}

/// The passkeys whose signatures this laptop accepts: offered by the cloud (so removing one on the web takes it away
/// here too) and trusted by this laptop (so adding one on the web alone is not enough).
pub fn approvers(dir: &Path) -> Vec<ApproverKey> {
    let t = trusted(dir);
    offered(dir).into_iter().filter(|k| is_trusted(&t, k)).collect()
}

/// Passkeys on the account that this laptop does not trust yet: the person confirms them here, after checking that
/// the fingerprint is the one the web page shows for a passkey they added themselves.
pub fn waiting_approvers(dir: &Path) -> Vec<ApproverKey> {
    let t = trusted(dir);
    offered(dir).into_iter().filter(|k| !is_trusted(&t, k)).collect()
}

/// Trust a waiting passkey, named by its fingerprint. Only for the person at this laptop: the command and the local
/// API route are refused to agents.
pub fn confirm_approver(dir: &Path, fingerprint: &str) -> Result<ApproverKey, String> {
    let w = waiting_approvers(dir);
    let mut hits = w.iter().filter(|k| passkey::same_fingerprint(&k.fingerprint(), fingerprint));
    let k = hits.next().ok_or_else(|| {
        if approvers(dir).iter().any(|k| passkey::same_fingerprint(&k.fingerprint(), fingerprint)) {
            "this passkey is already trusted here".to_string()
        } else {
            format!("no passkey with fingerprint {fingerprint} is waiting (`aineb-agent approvers` lists them)")
        }
    })?;
    if hits.next().is_some() {
        return Err("two waiting passkeys share this fingerprint; not choosing between them".into());
    }
    pin(dir, std::slice::from_ref(k), "confirmed on this laptop")?;
    Ok(k.clone())
}

/// Stop trusting a passkey here (it can still sign in on the web; approvals from it are refused on this laptop).
pub fn forget_approver(dir: &Path, fingerprint: &str) -> Result<ApproverKey, String> {
    let mut t = trusted(dir);
    let i = t.iter().position(|x| passkey::same_fingerprint(&x.key.fingerprint(), fingerprint)).ok_or_else(|| format!("no trusted passkey with fingerprint {fingerprint}"))?;
    let gone = t.remove(i);
    save_trusted(dir, &t)?;
    Ok(gone.key)
}

/// Why an approval from the phone does not count here, in words for the person.
fn untrusted_signer(dir: &Path, cred: &str) -> Option<String> {
    waiting_approvers(dir).into_iter().find(|k| k.cred_id == cred).map(|k| {
        format!("it was signed with the passkey \"{}\" ({}), which this laptop has not confirmed; check it was you who added it, then run `aineb-agent approvers confirm {}`", k.name, k.fingerprint(), k.fingerprint())
    })
}

/// (relying party id, web origin) of the cloud, for checking passkey assertions.
pub fn rp(e: &Enrollment) -> (String, String) {
    let u = url_host(&e.server);
    (u, e.server.trim_end_matches('/').to_string())
}

fn url_host(server: &str) -> String {
    let rest = server.split_once("://").map(|(_, r)| r).unwrap_or(server);
    let hostport = rest.split('/').next().unwrap_or("");
    match hostport.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or("").to_string(),
        None => hostport.rsplit_once(':').map(|(h, _)| h).unwrap_or(hostport).to_string(),
    }
}

#[derive(Debug, PartialEq)]
pub enum Phone {
    /// approved with this passkey (checked here)
    Approved(String),
    Denied,
    /// nobody answered in time (the request was withdrawn)
    NoAnswer,
    /// phone approvals cannot be used now (why)
    Off(String),
}

/// What the phone shows for a request, as it stands in the encrypted text.
fn shown(tool: &str, summary: &str) -> String {
    json!({ "tool": tool, "summary": summary }).to_string()
}

/// Ask the person's phone about one call and wait up to `wait` for the answer. The answer counts only if a passkey
/// of the account signed this device, this request and this action hash. Tool and summary leave this computer encrypted.
/// Ask the phone and wait up to `wait`. `cancel` set (an answer came from the local dashboard first) withdraws the
/// request at the next poll and returns NoAnswer.
pub fn ask_phone(dir: &Path, keys: &Keys, tool: &str, summary: &str, action_hash_hex: &str, wait: Duration, cancel: Option<&std::sync::atomic::AtomicBool>) -> Phone {
    let Some(e) = load(dir) else { return Phone::Off("not connected".into()) };
    let keyset = approvers(dir);
    if keyset.is_empty() {
        return Phone::Off(if waiting_approvers(dir).is_empty() {
            "no passkey on the account can approve".into()
        } else {
            "a passkey on your account is waiting for you to confirm it on this laptop (`aineb-agent approvers`)".into()
        });
    }
    let mut b = [0u8; 12];
    rand::rngs::OsRng.unwrap_err().fill_bytes(&mut b);
    let id = format!("req_{}", aineb_core::canary::hex(&b));
    let pk = match crate::phonekey::load(dir) {
        Ok(k) => k,
        Err(w) => return Phone::Off(w),
    };
    // a hash of the exact call, mixed with a secret of this laptop: the server cannot try out which command it was
    let action_hash_hex = &pk.blind("action", action_hash_hex);
    let text = pk.seal(&sealed::place("approval", &e.device_id, &id, action_hash_hex), &shown(tool, summary));
    let body = json!({ "id": id, "sealed": text, "action_hash": action_hash_hex, "expires_in": wait.as_secs() + 5 });
    match signed(&e, keys, "POST", "/v1/device/approvals", Some(&body)) {
        Ok((200, _)) => {}
        Ok((_, v)) => return Phone::Off(format!("cloud: {}", err_text(&v))),
        Err(err) => return Phone::Off(err),
    }
    let deadline = std::time::Instant::now() + wait;
    let cancelled = || cancel.map(|c| c.load(std::sync::atomic::Ordering::SeqCst)).unwrap_or(false);
    loop {
        if cancelled() {
            let _ = signed(&e, keys, "POST", &format!("/v1/device/approvals/{id}/cancel"), Some(&json!({})));
            return Phone::NoAnswer;
        }
        // short polls when another place may answer first, so the phone request is withdrawn soon after
        let left = deadline.saturating_duration_since(std::time::Instant::now()).as_secs().min(if cancel.is_some() { 3 } else { 25 });
        let answer = signed(&e, keys, "GET", &format!("/v1/device/approvals/{id}?wait={left}"), None);
        if let Ok((200, v)) = &answer {
            match v["status"].as_str() {
                Some("approved") => {
                    let (rp_id, origin) = rp(&e);
                    let checked = serde_json::from_value::<Assertion>(v["assertion"].clone()).map_err(|_| "no passkey signature".to_string()).and_then(|a| {
                        passkey::verify(&keyset, &rp_id, &origin, &passkey::approval_challenge(&e.device_id, &id, action_hash_hex, "approve"), &a)
                            .map_err(|why| untrusted_signer(dir, &a.cred_id).unwrap_or(why))
                    });
                    return match checked {
                        Ok(cred) => Phone::Approved(cred),
                        Err(why) => Phone::Off(format!("the approval from the cloud did not check out ({why})")),
                    };
                }
                Some("denied") => return Phone::Denied,
                Some("pending") => {}
                _ => return Phone::NoAnswer,
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = signed(&e, keys, "POST", &format!("/v1/device/approvals/{id}/cancel"), Some(&json!({})));
            return Phone::NoAnswer;
        }
        if answer.is_err() {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Events {
    /// the remote kill switch changed: Some(true) on, Some(false) off
    pub kill: Option<bool>,
    /// the account's policy is newer than the one applied here
    pub policy_changed: bool,
    /// files the person asked for on the phone (the signature is not checked yet: [`check_undo`])
    pub undo: Vec<UndoAsk>,
}

/// "Put these files back", from the phone.
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
pub struct UndoAsk {
    pub id: String,
    pub asked_at: i64,
    pub offers: Vec<String>,
    pub assertion: Value,
}

/// How long a request from the phone counts: the laptop may have been asleep.
pub const UNDO_ASK_SECS: i64 = 86400;

/// The name of one deleted file for the cloud: a hash, so that a signature over it can mean only this file and this deletion.
pub fn undo_offer(k: &crate::phonekey::PhoneKey, device: &str, id: u64, ts: u64, root: &str, file: &str) -> String {
    use sha2::Digest;
    k.blind("offer", &aineb_core::canary::hex(&sha2::Sha256::digest([b"costorah-undo-offer", device.as_bytes(), &id.to_le_bytes(), &ts.to_le_bytes(), root.as_bytes(), file.as_bytes()].join(&0u8))))
}

/// Encrypt what stands in the phone's list of deleted files. The time stays readable, for the order of the list.
fn seal_files(k: &crate::phonekey::PhoneKey, device: &str, files: &[Value]) -> Vec<Value> {
    files
        .iter()
        .map(|f| {
            let offer = f["offer"].as_str().unwrap_or("");
            let text = json!({ "file": f["file"], "project": f["project"], "agent": f["agent"] }).to_string();
            json!({ "offer": offer, "ts": f["ts"], "sealed": k.seal(&sealed::place("undo", device, offer, ""), &text) })
        })
        .collect()
}

/// Tell the cloud which deleted files can be put back (names only, encrypted for the person's browsers). `Ok(false)`: this cloud does not know about it yet.
pub fn offer_undo(dir: &Path, keys: &Keys, files: &[Value], news: bool) -> Result<bool, String> {
    let e = load(dir).ok_or("not connected")?;
    let files = seal_files(&crate::phonekey::load(dir)?, &e.device_id, files);
    match signed(&e, keys, "POST", "/v1/device/undo", Some(&json!({ "files": files, "news": news })))? {
        (200, _) => Ok(true),
        (404 | 405, _) => Ok(false),
        (_, v) => Err(format!("cloud: {}", err_text(&v))),
    }
}

/// Did the person sign for exactly these files on this laptop, not long ago? Returns the passkey.
pub fn check_undo(dir: &Path, u: &UndoAsk, now: i64) -> Result<String, String> {
    let e = load(dir).ok_or("not connected")?;
    if u.asked_at + UNDO_ASK_SECS < now || u.asked_at > now + 3600 {
        return Err("the request is too old".into());
    }
    let a: Assertion = serde_json::from_value(u.assertion.clone()).map_err(|_| "no passkey signature")?;
    let (rp_id, origin) = rp(&e);
    passkey::verify(&approvers(dir), &rp_id, &origin, &passkey::undo_challenge(&e.device_id, u.asked_at, &u.offers), &a).map_err(|why| untrusted_signer(dir, &a.cred_id).unwrap_or(why))
}

/// Tell the phone how it went: the files that are back, and why others are not.
pub fn undo_done(dir: &Path, keys: &Keys, id: &str, back: &[String], not: &[(String, String)]) -> Result<(), String> {
    let e = load(dir).ok_or("not connected")?;
    let k = crate::phonekey::load(dir)?;
    let not: Vec<(&String, String)> = not.iter().map(|(o, why)| (o, k.seal(&sealed::place("why", &e.device_id, o, ""), why))).collect();
    match signed(&e, keys, "POST", &format!("/v1/device/undo/{id}/done"), Some(&json!({ "back": back, "not_sealed": not })))? {
        (200, _) => Ok(()),
        (_, v) => Err(format!("cloud: {}", err_text(&v))),
    }
}

/// Check a remote kill switch state against what this laptop trusts. "On" needs the cloud's signature; "off" also
/// needs a passkey of the account over this exact state.
pub fn check_kill(dir: &Path, e: &Enrollment, k: &Value) -> Result<(i64, bool), String> {
    let sp: Signed = serde_json::from_value(k["signed"].clone()).map_err(|_| "kill signal is not signed")?;
    let key = unb64(&e.server_key).ok_or("cloud.json: bad pinned key")?;
    let p: KillPayload = serde_json::from_slice(&sp.open(&key, "kill")?).map_err(|err| format!("kill signal: {err}"))?;
    if p.v != 1 || p.account != e.account_id {
        return Err("kill signal for another account".into());
    }
    if p.seq <= e.kill_seq {
        return Err(format!("old kill signal ({} after {})", p.seq, e.kill_seq));
    }
    if !p.on {
        let a: Assertion = serde_json::from_value(k["assertion"].clone()).map_err(|_| "turning agents back on needs a passkey signature")?;
        let (rp_id, origin) = rp(e);
        passkey::verify(&approvers(dir), &rp_id, &origin, &passkey::kill_off_challenge(&e.account_id, p.seq), &a)?;
    }
    Ok((p.seq, p.on))
}

/// Wait up to `wait` for a kill switch or policy change. A kill signal that does not check out is reported as an
/// error and not remembered (so a forged signal with a high number cannot make the laptop skip real ones later);
/// the caller waits before asking again.
pub fn events(dir: &Path, keys: &Keys, wait: u64) -> Result<Events, String> {
    let mut e = load(dir).ok_or("not connected")?;
    let (code, v) = signed(&e, keys, "GET", &format!("/v1/device/events?kill={}&policy={}&undo=1&wait={wait}", e.kill_seq, e.policy_version), None)?;
    if code != 200 {
        return Err(format!("cloud: {}", err_text(&v)));
    }
    let mut out = Events { kill: None, policy_changed: v["policy_version"].as_i64().unwrap_or(0) > e.policy_version, undo: vec![] };
    out.undo = v["undo"].as_array().into_iter().flatten().take(20).filter_map(|u| serde_json::from_value(u.clone()).ok()).collect();
    if v["kill"].is_object() && v["kill"]["seq"].as_i64().unwrap_or(0) > e.kill_seq {
        let (seq, on) = check_kill(dir, &e, &v["kill"])?;
        e.kill_seq = seq;
        save(dir, &e)?;
        out.kill = Some(on);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn recovery_count_and_account_page() {
        assert_eq!(recovery_count(&json!({ "paused": false, "recovery_codes_left": 7, "recovery_codes_total": 10 })), Some((7, 10)));
        assert_eq!(recovery_count(&json!({ "paused": false, "recovery_codes_left": 0 })), Some((0, 10)));
        assert_eq!(recovery_count(&json!({ "paused": false })), None, "an older server: unknown, not zero");
        assert_eq!(recovery_count(&json!({ "recovery_codes_left": "lots" })), None);
        assert_eq!(account_url("https://app.costorah.com/"), Some("https://app.costorah.com/#/account".into()));
        assert_eq!(account_url("http://localhost:8080"), Some("http://localhost:8080/#/account".into()));
        assert_eq!(account_url("http://evil.example"), None);
        assert_eq!(account_url("javascript:alert(1)"), None);
    }

    fn enr(server_key: &SigningKey) -> Enrollment {
        Enrollment {
            server: "https://cloud.example".into(),
            device_id: "dev_1".into(),
            account_id: "acc_1".into(),
            email: "k@example.com".into(),
            server_key: b64(&server_key.verifying_key().to_bytes()),
            policy_version: 0,
            enrolled_at: 0,
            kill_seq: 0,
            approvers_pinned: false,
        }
    }
    fn policy(k: &SigningKey, version: i64, account: &str, rules: Value) -> Signed {
        let p = PolicyPayload { v: 1, account: account.into(), device: "dev_1".into(), version, issued_at: 0, rules: rules.as_array().cloned().unwrap(), limits: vec![], approvers: vec![], readers: vec![] };
        Signed::new(k, "policy", &serde_json::to_vec(&p).unwrap())
    }

    #[test]
    fn server_addresses() {
        assert_eq!(check_server("https://app.example.com/").unwrap(), "https://app.example.com");
        assert!(check_server("http://app.example.com").is_err());
        assert!(check_server("http://localhost:8787").is_ok());
        assert!(check_server("http://localhost.evil.com").is_err());
        assert!(check_server("https://user@host").is_err());
        assert!(check_server("ftp://x").is_err());
    }

    #[test]
    fn policy_must_be_signed_newer_and_ours() {
        let d = tempfile::tempdir().unwrap();
        let k = SigningKey::from_bytes(&[3u8; 32]);
        let mut e = enr(&k);
        save(d.path(), &e).unwrap();
        let r = json!([{ "tool": "Bash", "match": "prod-db", "action": "deny" }]);
        assert_eq!(apply_policy(d.path(), &mut e, &policy(&k, 2, "acc_1", r.clone())).unwrap(), Synced::Applied(2));
        assert!(std::fs::read_to_string(d.path().join("cloud-rules.json")).unwrap().contains("prod-db"));
        assert_eq!(load(d.path()).unwrap().policy_version, 2);
        assert_eq!(apply_policy(d.path(), &mut e, &policy(&k, 2, "acc_1", r.clone())).unwrap(), Synced::Unchanged(2));
        // rollback to an older signed policy
        assert!(apply_policy(d.path(), &mut e, &policy(&k, 1, "acc_1", json!([]))).unwrap_err().contains("older"));
        // signed by another key
        let evil = SigningKey::from_bytes(&[4u8; 32]);
        assert!(apply_policy(d.path(), &mut e, &policy(&evil, 9, "acc_1", json!([]))).is_err());
        // another account's policy
        assert!(apply_policy(d.path(), &mut e, &policy(&k, 9, "acc_2", json!([]))).is_err());
        // a policy with a rule this agent cannot parse is not applied
        assert!(apply_policy(d.path(), &mut e, &policy(&k, 9, "acc_1", json!([{ "tool": "Bash", "match": "(", "action": "deny" }]))).is_err());
        assert!(std::fs::read_to_string(d.path().join("cloud-rules.json")).unwrap().contains("prod-db"), "previous policy stays");
        assert!(logout(d.path()).unwrap());
        assert!(!d.path().join("cloud-rules.json").exists() && load(d.path()).is_none());
    }

    /// The whole path against a real cloud on a local port: device login, approval on the "web", a rule saved on the
    /// web, signed sync, and that rule taking effect here.
    // the cloud server needs OpenSSL (webauthn-rs), which the Windows CI runner does not have: Linux and macOS run it
    #[cfg(unix)]
    #[test]
    fn login_and_sync_against_a_local_cloud() {
        use std::sync::{mpsc, Arc};
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://localhost:{}", addr.port());
        let cfg = costorah_cloud::Config { origin: url::Url::parse(&origin).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "t <t@localhost>".into(), new_key: false };
        let st = Arc::new(costorah_cloud::AppState::new(cfg, costorah_cloud::mail::Mailer::memory()).unwrap());
        let app = costorah_cloud::router(st.clone());
        rt.spawn(async move { axum::serve(listener, app).await.unwrap() });

        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        let (tx, rx) = mpsc::channel::<String>();
        let server = origin.clone();
        let t = std::thread::spawn(move || {
            let o = LoginOptions { server: &server, name: "test laptop", server_key: None, open_browser: false, max_wait: Duration::from_secs(60) };
            login(&dir, &o, &mut |l| {
                let _ = tx.send(l.to_string());
            })
        });
        let line = rx.recv_timeout(Duration::from_secs(30)).expect("login printed its code");
        let code = line.rsplit(' ').next().unwrap().to_string();
        assert!(line.contains(&format!("{origin}/device")), "{line}");
        st.approve_device_for_test(&code, "khan@example.com").unwrap();
        let e = t.join().unwrap().expect("login succeeded");
        assert_eq!(e.email, "khan@example.com");
        assert_eq!(unb64(&e.server_key).unwrap(), st.server_pubkey().to_vec(), "pinned the cloud's key");

        let keys = Keys::load_or_create(d.path()).unwrap();
        assert_eq!(sync(d.path(), &keys).unwrap(), Synced::Applied(0), "no web rules yet");
        let v = st.set_policy_for_test("khan@example.com", &json!({
            "rules": [{ "tool": "Bash", "match": "terraform destroy", "action": "deny", "reason": "never from an agent" }],
            "limits": [{ "tool": "stripe_charge", "per_call": 20, "per_day": 100, "currency": "USD" }]
        })).unwrap();
        assert_eq!(sync(d.path(), &keys).unwrap(), Synced::Applied(v));
        assert_eq!(sync(d.path(), &keys).unwrap(), Synced::Unchanged(v));
        let rf = crate::rules::RuleFile::at(d.path().join("cloud-rules.json"), "web rule");
        let (rules, err) = rf.current();
        assert!(err.is_none(), "{err:?}");
        let hit = crate::rules::evaluate(&rules, "Bash", "terraform destroy -auto-approve").expect("web rule matches");
        assert_eq!(hit.action, crate::rules::Action::Deny);
        assert!(std::fs::read_to_string(d.path().join("cloud-limits.json")).unwrap().contains("stripe_charge"));
        let hb = heartbeat(d.path(), &keys).unwrap();
        assert!(hb["policy_version"].is_i64());
        // the plan for the settings page; a server without billing gives everything
        assert_eq!(plan(&hb).as_deref(), Some("unlimited"));
        assert!(plan(&json!({})).is_none() && plan(&json!({ "plan": "<b>" })).is_none());

        // Phase 4: a passkey on the account reaches this laptop inside the signed policy
        let pk = aineb_core::passkey::TestPasskey::new(7);
        st.add_approver_for_test("khan@example.com", &pk.key()).unwrap();
        assert!(events(d.path(), &keys, 0).unwrap().policy_changed);
        assert!(matches!(sync(d.path(), &keys).unwrap(), Synced::Applied(_)));
        // added after this laptop was connected: offered by the cloud, but not trusted until confirmed here
        assert!(approvers(d.path()).is_empty());
        assert_eq!(waiting_approvers(d.path()).len(), 1);
        let fp = pk.key().fingerprint();
        assert_eq!(confirm_approver(d.path(), &fp).unwrap().cred_id, pk.cred_id);
        assert_eq!(approvers(d.path()).len(), 1);
        assert!(confirm_approver(d.path(), &fp).unwrap_err().contains("already trusted"));
        let account = st.account_for_test("khan@example.com").unwrap();
        let e = load(d.path()).unwrap();
        let (rp_id, web) = rp(&e);
        assert_eq!(rp_id, "localhost");

        // a phone approval: the laptop waits, the phone signs this exact request, the laptop checks the signature
        let ask = |dir: std::path::PathBuf, wait: u64| {
            std::thread::spawn(move || {
                let keys = Keys::load_or_create(&dir).unwrap();
                ask_phone(&dir, &keys, "Bash", "Bash: terraform apply", &"ab".repeat(32), Duration::from_secs(wait), None)
            })
        };
        fn pending(st: &costorah_cloud::AppState) -> (String, String, String) {
            for _ in 0..100 {
                if let Some(p) = st.pending_approvals_for_test("khan@example.com").pop() {
                    return p;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("no request reached the cloud");
        }
        let t = ask(d.path().to_path_buf(), 20);
        let (id, device, ah) = pending(&st);
        assert_eq!(device, e.device_id);
        let started = std::time::Instant::now();
        let a = pk.sign(&rp_id, &web, &aineb_core::passkey::approval_challenge(&device, &id, &ah, "approve"), 0x05);
        costorah_cloud::phone::decide(&st, &account, &id, "approve", Some(&a)).map_err(|e| e.1).unwrap();
        assert!(matches!(t.join().unwrap(), Phone::Approved(_)));
        assert!(started.elapsed() < Duration::from_secs(5), "the long poll answered at once");

        // denied on the phone
        let t = ask(d.path().to_path_buf(), 20);
        let (id, _, _) = pending(&st);
        costorah_cloud::phone::decide(&st, &account, &id, "deny", None).map_err(|e| e.1).unwrap();
        assert_eq!(t.join().unwrap(), Phone::Denied);

        // nobody answers: the request is withdrawn and the agent's own prompt asks
        assert_eq!(ask(d.path().to_path_buf(), 1).join().unwrap(), Phone::NoAnswer);
        assert!(st.pending_approvals_for_test("khan@example.com").is_empty(), "withdrawn");

        // through the service: a call that needs a person's OK is approved on the phone and then allowed
        let svc = crate::service::Service::open(d.path().to_path_buf(), crate::state::Config { phone_wait_secs: 20, ..Default::default() }).unwrap();
        let st2 = st.clone();
        let (acc2, rp2, web2) = (account.clone(), rp_id.clone(), web.clone());
        let phone = std::thread::spawn(move || {
            let (id, device, ah) = pending(&st2);
            let pk = aineb_core::passkey::TestPasskey::new(7);
            let a = pk.sign(&rp2, &web2, &aineb_core::passkey::approval_challenge(&device, &id, &ah, "approve"), 0x05);
            costorah_cloud::phone::decide(&st2, &acc2, &id, "approve", Some(&a)).map_err(|e| e.1).unwrap();
        });
        let answer = svc.pre_tool_use("claude-code", &json!({ "session_id": "s1", "tool_name": "Bash", "tool_input": { "command": "git push --force-with-lease" } }));
        phone.join().unwrap();
        assert!(matches!(answer, crate::service::Answer::Allow), "{answer:?}");
        assert!(svc.recent(5).to_string().contains("approved on your phone"));
        // the phone and the dashboard are asked together: the dashboard answers first, the phone request is withdrawn
        let svc = std::sync::Arc::new(svc);
        let s2 = svc.clone();
        let t = std::thread::spawn(move || s2.pre_tool_use("claude-code", &json!({ "session_id": "s3", "tool_name": "Bash", "tool_input": { "command": "git push --force-with-lease origin dev" } })));
        let _ = pending(&st);
        let item = loop {
            if let Some(i) = svc.waiting_list()["items"].as_array().and_then(|a| a.first().cloned()) {
                break i;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(item["phone"]["state"], "asking");
        svc.answer_waiting(&json!({ "id": item["id"], "answer": "approve" })).unwrap();
        assert!(matches!(t.join().unwrap(), crate::service::Answer::Allow));
        let mut withdrawn = false;
        for _ in 0..100 {
            if st.pending_approvals_for_test("khan@example.com").is_empty() {
                withdrawn = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(withdrawn, "the phone request was withdrawn after the dashboard answered");
        let svc = std::sync::Arc::try_unwrap(svc).ok().expect("one owner");
        // with phone approvals off, the agent's own prompt asks as before
        let svc_off = crate::service::Service::open(d.path().to_path_buf(), crate::state::Config { phone_approvals: false, ..Default::default() }).unwrap();
        let answer = svc_off.pre_tool_use("claude-code", &json!({ "session_id": "s2", "tool_name": "Bash", "tool_input": { "command": "git push --force-with-lease" } }));
        assert!(matches!(answer, crate::service::Answer::Ask(_)), "{answer:?}");
        drop((svc, svc_off));

        // deleted files: the phone sees the names, signs for the ones it wants, and the laptop checks that and puts them back
        let w = tempfile::tempdir().unwrap();
        let w = crate::state::plain_path(w.path().canonicalize().unwrap());
        std::fs::create_dir_all(w.join("src")).unwrap();
        std::fs::create_dir_all(w.join(".git")).unwrap();
        for f in ["a", "b", "c"] {
            std::fs::write(w.join(format!("src/{f}.txt")), format!("text {f}\n")).unwrap();
        }
        let svc = crate::service::Service::open(d.path().to_path_buf(), Default::default()).unwrap();
        for f in ["a", "b"] {
            let c = json!({ "session_id": "u", "tool_use_id": f, "tool_name": "Bash", "tool_input": { "command": format!("rm src/{f}.txt") }, "cwd": w, "tool_response": "ok" });
            assert!(matches!(svc.pre_tool_use("grok", &c), crate::service::Answer::NoObjection));
            std::fs::remove_file(w.join(format!("src/{f}.txt"))).unwrap();
            svc.post_tool_use("grok", &c);
        }
        svc.send_undo_offers(false);
        let named = || {
            let k = crate::phonekey::load(d.path()).unwrap();
            let mut l = st.undo_files_for_test("khan@example.com");
            for f in &mut l {
                f.2 = serde_json::from_str::<Value>(&k.open(&sealed::place("undo", &f.0, &f.1, ""), &f.2).expect("encrypted with this laptop's key")).unwrap()["file"].as_str().unwrap().to_string();
            }
            l.sort_by(|a, b| a.2.cmp(&b.2));
            l
        };
        let list = named();
        assert_eq!(list.iter().map(|f| (f.2.as_str(), f.3.as_str())).collect::<Vec<_>>(), [("src/a.txt", "offered"), ("src/b.txt", "offered")]);
        let (device, offer) = (list[0].0.clone(), list[0].1.clone());
        let ask = |offers: Vec<String>, at: i64, signed: &[String]| {
            let a = pk.sign(&rp_id, &web, &aineb_core::passkey::undo_challenge(&device, at, signed), 0x05);
            costorah_cloud::phone::ask_undo(&st, &account, costorah_cloud::phone::UndoAsk { device_id: device.clone(), offers, asked_at: at, assertion: a }).map_err(|e| e.1)
        };
        let t = crate::service::now() as i64;
        assert!(ask(vec![offer.clone()], t, &[list[1].1.clone()]).is_err(), "signed for another file");
        assert!(ask(vec![offer.clone()], t - 7200, &[offer.clone()]).is_err(), "too old");
        assert!(ask(vec!["0".repeat(64)], t, &["0".repeat(64)]).is_err(), "not on the list");
        ask(vec![offer.clone()], t, &[offer.clone()]).unwrap();
        // the laptop checks for itself: a cloud that swaps the file or the time gets nothing
        let u = events(d.path(), &keys, 0).unwrap().undo.remove(0);
        assert!(check_undo(d.path(), &u, t).is_ok());
        assert!(check_undo(d.path(), &UndoAsk { offers: vec![list[1].1.clone()], ..u.clone() }, t).is_err());
        assert!(check_undo(d.path(), &UndoAsk { asked_at: t + 5, ..u.clone() }, t).is_err());
        assert!(check_undo(d.path(), &u, t + UNDO_ASK_SECS + 1).is_err());
        assert!(check_undo(d.path(), &UndoAsk { assertion: Value::Null, ..u.clone() }, t).is_err());
        svc.cloud_events(0).unwrap();
        assert_eq!(std::fs::read_to_string(w.join("src/a.txt")).unwrap(), "text a\n");
        assert!(!w.join("src/b.txt").exists(), "only what was asked for");
        assert!(events(d.path(), &keys, 0).unwrap().undo.is_empty(), "answered");
        svc.send_undo_offers(true);
        assert_eq!(named().iter().map(|f| (f.2.as_str(), f.3.as_str())).collect::<Vec<_>>(), [("src/a.txt", "back"), ("src/b.txt", "offered")]);
        // whoever reads the server's database finds no command, no file and no project in it, and no hash to try guesses on
        let all = st.everything_for_test();
        let project = w.file_name().unwrap().to_str().unwrap();
        for word in ["terraform apply", "git push", "force-with-lease", "a.txt", "b.txt", "text a", project, "grok", &"ab".repeat(32)] {
            assert!(!all.contains(word), "the server knows {word}");
        }
        assert!(all.contains("khan@example.com"), "the look into the database works");
        assert!(svc.recent(5).to_string().contains("on your phone (passkey checked)"));
        drop(svc);

        // remote kill: on needs only the cloud's signature, off also needs the passkey
        costorah_cloud::phone::set_kill(&st, &account, true, None).map_err(|e| e.1).unwrap();
        assert_eq!(events(d.path(), &keys, 0).unwrap().kill, Some(true));
        assert_eq!(load(d.path()).unwrap().kill_seq, 1);
        assert_eq!(events(d.path(), &keys, 0).unwrap().kill, None, "seen once");
        let off = pk.sign(&rp_id, &web, &aineb_core::passkey::kill_off_challenge(&account, 2), 0x05);
        costorah_cloud::phone::set_kill(&st, &account, false, Some(&off)).map_err(|e| e.1).unwrap();
        assert_eq!(events(d.path(), &keys, 0).unwrap().kill, Some(false));

        assert!(logout(d.path()).unwrap());
        assert!(!d.path().join("cloud-rules.json").exists());
        assert!(!d.path().join("cloud-approvers.json").exists());
    }

    /// The person's browser reads what the laptop encrypted; the server, a browser nobody signed for and one that signed out do not.
    #[test]
    #[cfg(unix)]
    fn only_the_persons_browsers_can_read() {
        use aineb_core::passkey::TestPasskey;
        use aineb_core::sealed::{open, reader_challenge, Reader, TestReader};
        use std::sync::Arc;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let cfg = costorah_cloud::Config { origin: url::Url::parse(&origin).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "t <t@localhost>".into(), new_key: false };
        let st = Arc::new(costorah_cloud::AppState::new(cfg, costorah_cloud::mail::Mailer::memory()).unwrap());
        let app = costorah_cloud::router(st.clone());
        rt.spawn(async move { axum::serve(listener, app).await.unwrap() });
        let d = tempfile::tempdir().unwrap();
        let me = "khan@example.com";
        let (dir, server, st2) = (d.path().to_path_buf(), origin.clone(), st.clone());
        let e = login(&dir, &LoginOptions { server: &server, name: "laptop", server_key: None, open_browser: false, max_wait: Duration::from_secs(60) }, &mut |l| {
            if l.contains("/device") {
                st2.approve_device_for_test(l.rsplit(' ').next().unwrap(), me).unwrap();
            }
        })
        .unwrap();
        // the passkey is on the account before the laptop looks, so it is trusted from the start
        let (pk, stranger) = (TestPasskey::new(1), TestPasskey::new(2));
        st.add_approver_for_test(me, &pk.key()).unwrap();
        let svc = crate::service::Service::open(dir.clone(), Default::default()).unwrap();
        svc.cloud_tick();
        let account = st.account_for_test(me).unwrap();
        let (rp_id, web) = rp(&e);
        let signed_by = |p: &TestPasskey, r: &TestReader, name: &str| Reader { key: r.key.clone(), name: name.into(), assertion: p.sign(&rp_id, &web, &reader_challenge(&account, &r.key), 0x05) };
        let (phone, pc, thief) = (TestReader::new(1), TestReader::new(2), TestReader::new(3));
        st.add_reader_for_test(me, "s-phone", &signed_by(&pk, &phone, "Phone"));
        st.add_reader_for_test(me, "s-pc", &signed_by(&pk, &pc, "PC"));
        // a break-in at the server adds a browser of its own, with a passkey of its own
        st.add_approver_for_test(me, &stranger.key()).unwrap();
        st.add_reader_for_test(me, "s-thief", &signed_by(&stranger, &thief, "Evil"));
        svc.cloud_tick();
        let names = || crate::phonekey::browsers(&dir).into_iter().map(|b| b.name).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(names(), ["PC", "Phone"].map(String::from).into());
        let id = |r: &TestReader| aineb_core::sealed::reader_id(&r.key);
        assert!(st.wraps_for_test(&id(&thief)).is_empty(), "no key for a browser that no trusted passkey signed for");
        let key = |r: &TestReader| {
            let (dev, no, w) = st.wraps_for_test(&id(r)).pop().unwrap();
            assert_eq!(dev, e.device_id);
            (no, r.unwrap(&w, no, &dev).expect("this browser's key"))
        };
        let (no, k) = key(&phone);
        assert_eq!(key(&pc), (no, k));
        let mine = crate::phonekey::load(&dir).unwrap();
        let p = sealed::place("undo", &e.device_id, "x", "");
        assert_eq!(open(&k, &p, &mine.seal(&p, "src/a.txt")).as_deref(), Some("src/a.txt"));
        // nothing changed: no new key, nothing sent
        svc.cloud_tick();
        assert_eq!(key(&phone).0, no);
        // the PC signs out: a new key that only the phone gets
        st.end_session_for_test("s-pc");
        svc.cloud_tick();
        assert_eq!(names(), ["Phone"].map(String::from).into());
        let (no2, k2) = key(&phone);
        assert!(no2 > no && k2 != k && key(&pc).0 == no);
        let later = crate::phonekey::load(&dir).unwrap().seal(&p, "secret name");
        assert_eq!(open(&k2, &p, &later).as_deref(), Some("secret name"));
        assert_eq!(open(&key(&pc).1, &p, &later), None);
        let log = svc.recent(20).to_string();
        assert!(log.contains("can now read") && log.contains("can no longer read") && !log.contains("Evil"), "{log}");
        assert!(logout(&dir).unwrap() && !dir.join(crate::phonekey::FILE).exists());
    }

    /// A kill "off" that the cloud signed but no passkey did is not believed, and is not remembered.
    #[test]
    fn kill_off_needs_a_passkey() {
        let d = tempfile::tempdir().unwrap();
        let k = SigningKey::from_bytes(&[3u8; 32]);
        let e = enr(&k);
        save(d.path(), &e).unwrap();
        let pk = aineb_core::passkey::TestPasskey::new(9);
        std::fs::write(d.path().join("cloud-approvers.json"), serde_json::to_vec(&vec![pk.key()]).unwrap()).unwrap();
        pin(d.path(), &[pk.key()], "test").unwrap();
        let sig = |on: bool, seq: i64| {
            let p = KillPayload { v: 1, account: "acc_1".into(), on, seq, issued_at: 0 };
            serde_json::to_value(Signed::new(&k, "kill", &serde_json::to_vec(&p).unwrap())).unwrap()
        };
        assert_eq!(check_kill(d.path(), &e, &json!({ "signed": sig(true, 1) })).unwrap(), (1, true));
        assert!(check_kill(d.path(), &e, &json!({ "signed": sig(false, 1) })).is_err(), "off without a passkey");
        let wrong = pk.sign("cloud.example", "https://cloud.example", &aineb_core::passkey::kill_off_challenge("acc_1", 5), 0x05);
        assert!(check_kill(d.path(), &e, &json!({ "signed": sig(false, 1), "assertion": wrong })).is_err(), "signed for another state");
        let right = pk.sign("cloud.example", "https://cloud.example", &aineb_core::passkey::kill_off_challenge("acc_1", 1), 0x05);
        assert_eq!(check_kill(d.path(), &e, &json!({ "signed": sig(false, 1), "assertion": right })).unwrap(), (1, false));
        let evil = SigningKey::from_bytes(&[4u8; 32]);
        let p = KillPayload { v: 1, account: "acc_1".into(), on: true, seq: 1, issued_at: 0 };
        let forged = serde_json::to_value(Signed::new(&evil, "kill", &serde_json::to_vec(&p).unwrap())).unwrap();
        assert!(check_kill(d.path(), &e, &json!({ "signed": forged })).is_err(), "not the pinned cloud key");
    }

    fn policy_with(k: &SigningKey, version: i64, approvers: Vec<ApproverKey>) -> Signed {
        let p = PolicyPayload { v: 1, account: "acc_1".into(), device: "dev_1".into(), version, issued_at: 0, rules: vec![], limits: vec![], approvers, readers: vec![] };
        Signed::new(k, "policy", &serde_json::to_vec(&p).unwrap())
    }

    /// The cloud (or someone who took it over, signing key and all) adds a passkey: it is offered, never trusted on
    /// its own, and an approval or a kill "off" signed with it does not count. Only the person confirming it here
    /// adds it: a signature from a trusted passkey does not (CP-27: a breached server can obtain one from a sign-in).
    #[test]
    fn a_passkey_added_in_the_cloud_needs_the_laptop() {
        use aineb_core::passkey::TestPasskey;
        let d = tempfile::tempdir().unwrap();
        let k = SigningKey::from_bytes(&[3u8; 32]);
        let mut e = enr(&k);
        save(d.path(), &e).unwrap();
        let (rp, origin) = ("cloud.example", "https://cloud.example");
        let phone = TestPasskey::new(1);
        // connecting the laptop pins the passkeys on the account at that moment
        apply_policy(d.path(), &mut e, &policy_with(&k, 1, vec![phone.key()])).unwrap();
        assert!(e.approvers_pinned);
        assert_eq!(approvers(d.path()), vec![phone.key()]);
        assert_eq!(trusted(d.path())[0].how, "when this laptop was connected");

        // an intruder's passkey arrives in a validly signed policy
        let evil = TestPasskey::new(2);
        apply_policy(d.path(), &mut e, &policy_with(&k, 2, vec![phone.key(), evil.key()])).unwrap();
        assert_eq!(approvers(d.path()), vec![phone.key()], "not trusted");
        assert_eq!(waiting_approvers(d.path()), vec![evil.key()]);
        let kill_off = evil.sign(rp, origin, &aineb_core::passkey::kill_off_challenge("acc_1", 1), 0x05);
        assert!(passkey::verify(&approvers(d.path()), rp, origin, &aineb_core::passkey::kill_off_challenge("acc_1", 1), &kill_off).is_err());
        assert!(untrusted_signer(d.path(), &evil.cred_id).unwrap().contains("has not confirmed"));

        // it swaps its key under the trusted passkey's credential id: still not trusted
        let mut swapped = evil.key();
        swapped.cred_id = phone.cred_id.clone();
        apply_policy(d.path(), &mut e, &policy_with(&k, 3, vec![phone.key(), evil.key(), swapped])).unwrap();
        assert_eq!(approvers(d.path()), vec![phone.key()]);
        assert_eq!(waiting_approvers(d.path()).len(), 2);

        // CP-27: the server got the trusted passkey to sign the vouch older versions accepted (as a sign-in challenge)
        // and sends it along: the new passkey still waits for the person
        let ch: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(["costorah-add-approver-v1", "acc_1", &evil.key().cred_id, "ES256", &evil.key().key].join("\n").as_bytes()).into();
        let mut p: Value = serde_json::to_value(PolicyPayload { v: 1, account: "acc_1".into(), device: "dev_1".into(), version: 4, issued_at: 0, rules: vec![], limits: vec![], approvers: vec![phone.key(), evil.key()], readers: vec![] }).unwrap();
        p["approvers"][1]["endorsement"] = serde_json::to_value(phone.sign(rp, origin, &ch, 0x05)).unwrap();
        apply_policy(d.path(), &mut e, &Signed::new(&k, "policy", p.to_string().as_bytes())).unwrap();
        assert_eq!(approvers(d.path()), vec![phone.key()], "a vouch is not enough");
        assert_eq!(waiting_approvers(d.path()), vec![evil.key()]);

        // removing a passkey on the web takes it away here too; confirming the intruder's needs the person
        apply_policy(d.path(), &mut e, &policy_with(&k, 6, vec![phone.key(), evil.key()])).unwrap();
        assert_eq!(approvers(d.path()), vec![phone.key()]);
        assert!(confirm_approver(d.path(), "0000-0000-0000-0000").unwrap_err().contains("no passkey"));
        confirm_approver(d.path(), &evil.key().fingerprint()).unwrap();
        assert_eq!(approvers(d.path()).len(), 2);
        forget_approver(d.path(), &evil.key().fingerprint()).unwrap();
        assert_eq!(approvers(d.path()), vec![phone.key()]);
        assert!(logout(d.path()).unwrap());
        assert!(!d.path().join(TRUSTED_FILE).exists());
    }

    /// Updating from a version without pinning keeps the passkeys already in use, and nothing that arrives later.
    #[test]
    fn updating_pins_the_passkeys_already_in_use() {
        use aineb_core::passkey::TestPasskey;
        let d = tempfile::tempdir().unwrap();
        let k = SigningKey::from_bytes(&[3u8; 32]);
        let phone = TestPasskey::new(1);
        let mut e = enr(&k);
        e.policy_version = 4;
        // what an older aineb-agent left on disk
        let old = serde_json::to_value(&e).unwrap();
        let mut old = old.as_object().unwrap().clone();
        old.remove("approvers_pinned");
        state::write_private(&path(d.path()), &serde_json::to_vec(&old).unwrap()).unwrap();
        std::fs::write(d.path().join("cloud-approvers.json"), serde_json::to_vec(&vec![phone.key()]).unwrap()).unwrap();
        std::fs::write(d.path().join("cloud-rules.json"), b"{\"rules\":[]}").unwrap();
        let mut e = load(d.path()).unwrap();
        assert!(!e.approvers_pinned);
        // a newer policy with an extra passkey arrives before the service ran the update step
        let evil = TestPasskey::new(2);
        apply_policy(d.path(), &mut e, &policy_with(&k, 5, vec![phone.key(), evil.key()])).unwrap();
        assert_eq!(approvers(d.path()), vec![phone.key()]);
        assert_eq!(waiting_approvers(d.path()), vec![evil.key()]);
        assert!(load(d.path()).unwrap().approvers_pinned);
        // the same, through the service's start-up step, with an unchanged policy
        let d2 = tempfile::tempdir().unwrap();
        state::write_private(&path(d2.path()), &serde_json::to_vec(&old).unwrap()).unwrap();
        std::fs::write(d2.path().join("cloud-approvers.json"), serde_json::to_vec(&vec![phone.key()]).unwrap()).unwrap();
        ensure_pinned(d2.path()).unwrap();
        assert_eq!(approvers(d2.path()), vec![phone.key()]);
        assert_eq!(trusted(d2.path())[0].how, "already in use before this laptop pinned its passkeys");
    }
}
