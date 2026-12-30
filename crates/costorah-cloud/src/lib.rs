//! Costorah Cloud (Phase 3): accounts with e-mail and passkeys, `aineb-agent login` device enrolment, signed policy
//! sync and usage counts.
//!
//! Local-first: the cloud holds only the account (e-mail, passkey public keys, rules the person sets on the web),
//! device public keys and names, and short-lived sign-up and login state. It never sees prompts, files, tool input or
//! output, or the audit log.
//!
//! Not tied to a hosting provider: one binary and one SQLite file, run behind any TLS-terminating proxy. All
//! settings come from environment variables (see `main.rs`).
//!
//! Endpoints (JSON):
//!
//! | Method | Path | Who | What |
//! |---|---|---|---|
//! | POST | /v1/signup/email `{email}` | anyone | send a 6-digit code (same answer whether or not the address has an account) |
//! | POST | /v1/signup/verify `{email, code}` | anyone | check the code, create the account, sign in (the first passkey comes after, or later) |
//! | POST | /v1/login/start `{email}` | anyone | start a passkey sign-in |
//! | POST | /v1/login/finish `{ceremony, credential}` | anyone | sign in |
//! | GET/POST | /v1/recovery, /v1/recover/* | see `recovery.rs` | recovery codes, and getting back in without a passkey |
//! | POST | /v1/logout | web session | |
//! | GET  | /v1/me | web session | account, passkeys, devices |
//! | POST | /v1/passkeys/start, /v1/passkeys/finish | web session | add another passkey |
//! | POST | /v1/passkeys/{id}/confirm | web session (signed in in the last 10 minutes) | a passkey added with a code by e-mail counts fully at once |
//! | DELETE | /v1/passkeys/{id} | web session (signed in in the last 10 minutes) | remove a passkey, in 24 hours, or at once with `{recovery_code}`; never the last one; signs out other browsers |
//! | POST | /v1/passkeys/{id}/keep | web session (signed in in the last 10 minutes) | stop its removal |
//! | POST | /v1/sessions/end | web session (signed in in the last 10 minutes) | sign out every other browser |
//! | GET  | /v1/devices | web session | |
//! | PATCH | /v1/devices/{id} | web session | rename |
//! | DELETE | /v1/devices/{id} | web session (signed in in the last 10 minutes) | remove |
//! | DELETE | /v1/account `{email}` | web session (signed in in the last 10 minutes) | delete the account and everything in it |
//! | GET | /healthz | anyone | does the server and its database answer |
//! | GET/PUT | /v1/policy | web session (saving: signed in in the last 10 minutes) | rules and spending limits for every device |
//! | GET  | /v1/usage | web session | counts only |
//! | POST | /v1/device/code | laptop | RFC 8628 device authorization, with proof of the device key |
//! | GET  | /v1/device/pending?code= | web session | what is asking to be approved |
//! | POST | /v1/device/approve `{user_code, approve}` | web session (approving: signed in in the last 10 minutes) | |
//! | POST | /v1/device/token | laptop | poll; on approval returns the device id and the cloud's public key |
//! | GET  | /v1/device/policy | signed device request | the signed policy for this device |
//! | POST | /v1/device/heartbeat | signed device request | last seen; how many recovery codes are left (the count only) and the plan |
//! | GET  | /v1/server-key | anyone | the cloud's Ed25519 public key |

pub mod beta;
pub mod billing;
pub mod db;
mod letter;
pub mod mail;
pub mod maillogin;
pub mod phone;
pub mod plans;
pub mod push;
pub mod recovery;
mod web;

use aineb_core::cloudproto::{self, b64, unb64, PolicyPayload, Signed};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use rand::{RngCore, TryRngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use webauthn_rs::prelude::*;

pub const SESSION_SECS: i64 = 30 * 86400;
pub const EMAIL_CODE_SECS: i64 = 15 * 60;
pub const EMAIL_CODE_RESEND_SECS: i64 = 60;
pub const EMAIL_CODE_ATTEMPTS: i64 = 5;
pub const CEREMONY_SECS: i64 = 5 * 60;
pub const DEVICE_CODE_SECS: i64 = 10 * 60;
pub const DEVICE_POLL_SECS: i64 = 5;
pub const MAX_RULES: usize = 200;
pub const MAX_LIMITS: usize = 50;
/// Adding a passkey needs a sign-in this recent: a stolen or left-open session alone cannot add an approver.
pub const FRESH_AUTH_SECS: i64 = 10 * 60;

/// How many times `mails_per_address_day` and `logins_per_address` all clients together get for one address.
const ALL_CLIENTS: i64 = 4;

/// Volume limits. They stop one person from sending floods of e-mail or filling the database; per-address
/// limits also cap how many sign-up codes anyone can guess for one address. The reverse proxy in front of the server
/// limits how fast one client may ask (deploy/gcp/provision.sh) and names the client in X-Forwarded-For, so that one client
/// uses up only its own share here. Each can be set with an environment variable.
#[derive(Clone, Debug)]
pub struct Limits {
    /// sign-up e-mails to one address per 24 hours (COSTORAH_MAX_MAILS_PER_ADDRESS)
    /// (each client; all clients together may ask for `ALL_CLIENTS` times as many)
    pub mails_per_address_day: i64,
    /// codes asked for by one client per hour (COSTORAH_MAX_MAILS_PER_CLIENT); needs the proxy's X-Forwarded-For
    pub mails_per_client_hour: i64,
    /// sign-up e-mails in total per hour (COSTORAH_MAX_MAILS_PER_HOUR)
    pub mails_per_hour: i64,
    /// unfinished sign-in steps for one address and client (COSTORAH_MAX_LOGINS_PER_ADDRESS); a new one then takes the
    /// place of that client's oldest, and nobody is refused
    pub logins_per_address: i64,
    /// unexpired device codes in total (COSTORAH_MAX_DEVICE_CODES)
    pub device_codes: i64,
    /// unexpired passkey steps in total (COSTORAH_MAX_CEREMONIES)
    pub ceremonies: i64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { mails_per_address_day: 5, mails_per_client_hour: 20, mails_per_hour: 200, logins_per_address: 10, device_codes: 10_000, ceremonies: 10_000 }
    }
}

impl Limits {
    pub fn from_env() -> Limits {
        let d = Limits::default();
        let get = |k: &str, v: i64| std::env::var(k).ok().and_then(|s| s.parse().ok()).filter(|n: &i64| *n > 0).unwrap_or(v);
        Limits {
            mails_per_address_day: get("COSTORAH_MAX_MAILS_PER_ADDRESS", d.mails_per_address_day),
            mails_per_client_hour: get("COSTORAH_MAX_MAILS_PER_CLIENT", d.mails_per_client_hour),
            mails_per_hour: get("COSTORAH_MAX_MAILS_PER_HOUR", d.mails_per_hour),
            logins_per_address: get("COSTORAH_MAX_LOGINS_PER_ADDRESS", d.logins_per_address),
            device_codes: get("COSTORAH_MAX_DEVICE_CODES", d.device_codes),
            ceremonies: get("COSTORAH_MAX_CEREMONIES", d.ceremonies),
        }
    }
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.unwrap_err().fill_bytes(&mut b);
    b
}

fn sha(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().to_vec()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub struct Config {
    /// The public origin of the web app, e.g. `https://app.costorah.example`. Passkeys are bound to its host.
    pub origin: Url,
    /// SQLite path, or `:memory:`.
    pub db_path: String,
    /// The cloud's Ed25519 signing key (32-byte seed file, created with mode 0600 if missing). None: a fresh key per
    /// run (tests only).
    pub key_path: Option<PathBuf>,
    pub mail_from: String,
    /// Make a new signing key even though accounts exist (the old one is lost)
    pub new_key: bool,
}

pub struct AppState {
    pub cfg: Config,
    pub db: Mutex<Connection>,
    pub webauthn: Webauthn,
    pub server_key: SigningKey,
    pub mailer: mail::Mailer,
    secure: bool,
    /// bumped on every change a laptop or phone may be waiting for (long polls wake up and look again)
    pub events: tokio::sync::watch::Sender<u64>,
    pub vapid: p256::ecdsa::SigningKey,
    pub pusher: push::Pusher,
    /// Phase 5: Stripe billing
    pub billing: Option<billing::Stripe>,
    /// the plans are on: with Stripe, or with `COSTORAH_PLANS=on`; None puts every account on the unlimited plan
    pub plans: Option<plans::Plans>,
    /// Phase 6: who may sign up (open, invite or closed)
    pub signup: beta::Signup,
    pub limits: Limits,
    /// when each account saved its rules in the last hour, and a gate so that few of them are checked at once (CP-39)
    saves: Mutex<HashMap<String, Vec<i64>>>,
    checking: Arc<tokio::sync::Semaphore>,
    /// codes asked for in the last 24 hours, per client: when, and for which address. Kept in memory only
    asked: Mutex<HashMap<String, Vec<(i64, String)>>>,
    client_salt: [u8; 16],
}

pub fn load_or_create_key(p: &std::path::Path) -> Result<SigningKey, String> {
    match std::fs::read(p) {
        Ok(b) => {
            let seed: [u8; 32] = b.as_slice().try_into().map_err(|_| format!("{}: expected a 32-byte key", p.display()))?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = rand_bytes::<32>();
            use std::io::Write;
            #[cfg(unix)]
            use std::os::unix::fs::OpenOptionsExt;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            o.mode(0o600);
            let mut f = o.open(p).map_err(|e| format!("{}: {e}", p.display()))?;
            f.write_all(&seed).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

impl AppState {
    pub fn new(cfg: Config, mailer: mail::Mailer) -> Result<AppState, String> {
        let host = cfg.origin.host_str().ok_or("origin has no host")?.to_string();
        let secure = cfg.origin.scheme() == "https";
        if !secure && host != "localhost" && host != "127.0.0.1" {
            return Err("the origin must be https (plain http is allowed only for localhost)".into());
        }
        let webauthn = WebauthnBuilder::new(&host, &cfg.origin).map_err(|e| format!("webauthn: {e}"))?.rp_name("Costorah").build().map_err(|e| format!("webauthn: {e}"))?;
        let db = db::open(&cfg.db_path)?;
        let server_key = match &cfg.key_path {
            Some(p) => {
                // a new key would make every laptop refuse our rules and kill signals, without a word (CP-42)
                let accounts: i64 = db.query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get(0)).map_err(|e| e.to_string())?;
                if accounts > 0 && !p.exists() && !cfg.new_key {
                    return Err(format!(
                        "the signing key {} is missing, but {} already has {accounts} account(s). Their laptops trust only that key: put it back from your backup. If it is lost for good, set COSTORAH_CLOUD_NEW_KEY=yes for one start; every laptop then has to run `aineb-agent login` again",
                        p.display(),
                        cfg.db_path
                    ));
                }
                load_or_create_key(p)?
            }
            None => SigningKey::from_bytes(&rand_bytes::<32>()),
        };
        let vapid = push::vapid_key(&server_key.to_bytes());
        let (events, _) = tokio::sync::watch::channel(0u64);
        Ok(AppState { cfg, db: Mutex::new(db), webauthn, server_key, mailer, secure, events, vapid, pusher: push::Pusher::from_env(None), billing: None, plans: None, signup: beta::Signup::Open, limits: Limits::from_env(), saves: Mutex::default(), checking: Arc::new(tokio::sync::Semaphore::new(1)), asked: Mutex::default(), client_salt: rand_bytes() })
    }

    pub fn with_pusher(mut self, p: push::Pusher) -> AppState {
        self.pusher = p;
        self
    }

    pub fn with_signup(mut self, s: beta::Signup) -> AppState {
        self.signup = s;
        self
    }

    pub fn with_limits(mut self, l: Limits) -> AppState {
        self.limits = l;
        self
    }

    pub fn with_billing(mut self, b: Option<billing::Stripe>) -> AppState {
        self.billing = b;
        // whoever sells plans has plans; `with_plans` adds the free days
        self.plans = self.plans.or(self.billing.as_ref().map(|_| plans::Plans { since: 0, trial_days: 0 }));
        self
    }

    /// Switch the plans on with this many free days for everybody, or off (None).
    pub fn with_plans(mut self, trial_days: Option<i64>, t: i64) -> Result<AppState, String> {
        let p = plans::switch(&self.db(), trial_days, t)?;
        self.plans = p;
        Ok(self)
    }

    /// The database. A crash in another request while it held the lock does not take the server down with it: an open
    /// transaction was rolled back when that request unwound, so the connection is fine to use (CP-41).
    pub fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Does the database answer? For /healthz and the systemd watchdog.
    pub fn healthy(&self) -> Result<(), String> {
        self.db().query_row("SELECT COUNT(*) FROM (SELECT 1 FROM accounts LIMIT 1)", [], |_| Ok(())).map_err(|e| e.to_string())
    }

    /// Wake everything waiting for a change.
    pub fn bump(&self) {
        self.events.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn server_pubkey(&self) -> [u8; 32] {
        self.server_key.verifying_key().to_bytes()
    }

    /// Who is asking, for the limits: the address the reverse proxy wrote last in X-Forwarded-For, an IPv6 one cut to
    /// its /64 (one customer's network), scrambled with a salt made at each start. "" when there is no such header.
    fn client(&self, headers: &HeaderMap) -> String {
        let last = headers.get_all("x-forwarded-for").iter().last().and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next());
        let Some(ip) = last.and_then(|v| v.trim().parse::<IpAddr>().ok()) else { return String::new() };
        let net = match ip.to_canonical() {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets()[..8].to_vec(),
        };
        b64(&sha(&[b"costorah-client", &self.client_salt, &net])[..12])
    }

    fn cookie_name(&self) -> &'static str {
        if self.secure {
            "__Host-costorah"
        } else {
            "costorah_session"
        }
    }

    fn origin_str(&self) -> String {
        self.cfg.origin.origin().ascii_serialization()
    }

    /// Test helper: approve a pending device code for an account with this e-mail, creating the account if needed.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn approve_device_for_test(&self, user_code: &str, email: &str) -> Result<(), String> {
        let c = self.db();
        let id: String = match c.query_row("SELECT id FROM accounts WHERE email=?1", [email], |r| r.get(0)).optional().map_err(|e| e.to_string())? {
            Some(id) => id,
            None => {
                let id = format!("acc_{}", b64(&rand_bytes::<12>()));
                c.execute("INSERT INTO accounts (id, email, created_at) VALUES (?1, ?2, ?3)", params![id, email, now()]).map_err(|e| e.to_string())?;
                id
            }
        };
        let n = c.execute("UPDATE device_codes SET status='approved', account_id=?1 WHERE user_code=?2 AND status='pending'", params![id, user_code]).map_err(|e| e.to_string())?;
        if n == 1 {
            Ok(())
        } else {
            Err("no such pending code".into())
        }
    }

    /// Test helper: give an account a passkey public key that can sign approvals (a software passkey in tests).
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn add_approver_for_test(&self, email: &str, k: &aineb_core::passkey::ApproverKey) -> Result<(), String> {
        let c = self.db();
        let account: String = c.query_row("SELECT id FROM accounts WHERE email=?1", [email], |r| r.get(0)).map_err(|e| e.to_string())?;
        let raw = unb64(&k.cred_id).ok_or("cred id")?;
        c.execute(
            "INSERT INTO passkeys (cred_id, account_id, passkey_json, name, created_at, approver_json) VALUES (?1,?2,'{}',?3,?4,?5)",
            params![raw, account, k.name, now(), serde_json::to_string(k).unwrap()],
        )
        .map_err(|e| e.to_string())?;
        c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [&account]).map_err(|e| e.to_string())?;
        drop(c);
        self.bump();
        Ok(())
    }

    /// Test helper: the account id for an e-mail.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn account_for_test(&self, email: &str) -> Result<String, String> {
        self.db().query_row("SELECT id FROM accounts WHERE email=?1", [email], |r| r.get(0)).map_err(|e| e.to_string())
    }

    /// Test helper: waiting approvals of an account as (id, device id, action hash).
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn pending_approvals_for_test(&self, email: &str) -> Vec<(String, String, String)> {
        let c = self.db();
        let mut q = c.prepare("SELECT a.id, a.device_id, a.action_hash FROM approvals a JOIN accounts x ON x.id=a.account_id WHERE x.email=?1 AND a.status='pending'").unwrap();
        q.query_map([email], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().flatten().collect()
    }

    /// Test helper: a browser that is signed in and wants to read. `session`: any name for its sign-in.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn add_reader_for_test(&self, email: &str, session: &str, r: &aineb_core::sealed::Reader) {
        let account = self.account_for_test(email).unwrap();
        let (c, t) = (self.db(), now());
        c.execute("INSERT OR IGNORE INTO sessions (token_hash, account_id, created_at, expires_at) VALUES (?1,?2,?3,?4)", params![session.as_bytes(), account, t, t + 3600]).unwrap();
        c.execute("INSERT INTO readers (id, account_id, key, name, cred_id, assertion_json, session, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", params![r.id(), account, r.key, r.name, r.assertion.cred_id, serde_json::to_string(&r.assertion).unwrap(), session.as_bytes(), t]).unwrap();
        c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [&account]).unwrap();
    }

    /// Test helper: sign a browser out.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn end_session_for_test(&self, session: &str) {
        self.db().execute("DELETE FROM sessions WHERE token_hash=?1", params![session.as_bytes()]).unwrap();
    }

    /// Test helper: the phone keys for one browser, as (device id, number, wrapped key).
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn wraps_for_test(&self, reader: &str) -> Vec<(String, u32, aineb_core::sealed::Wrapped)> {
        let c = self.db();
        let mut q = c.prepare("SELECT device_id, no, enc, ct FROM seal_wraps WHERE reader=?1 ORDER BY no").unwrap();
        q.query_map([reader], |r| Ok((r.get(0)?, r.get(1)?, aineb_core::sealed::Wrapped { reader: reader.into(), enc: r.get(2)?, ct: r.get(3)? }))).unwrap().flatten().collect()
    }

    /// Test helper: all text the database holds, every table and column.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn everything_for_test(&self) -> String {
        let c = self.db();
        let mut out = String::new();
        let tables: Vec<String> = c.prepare("SELECT name FROM sqlite_master WHERE type='table'").unwrap().query_map([], |r| r.get(0)).unwrap().flatten().collect();
        for t in tables {
            let mut q = c.prepare(&format!("SELECT * FROM {t}")).unwrap();
            let n = q.column_count();
            let mut rows = q.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                for i in 0..n {
                    match r.get_ref(i).unwrap() {
                        rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b) => out.push_str(&String::from_utf8_lossy(b)),
                        v => out.push_str(&format!("{v:?}")),
                    }
                    out.push('|');
                }
                out.push('\n');
            }
        }
        out
    }

    /// Test helper: the deleted files of an account as (device id, offer, file, state). The file is what this server knows of
    /// it: nothing but encrypted text from a laptop since v0.1.6.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn undo_files_for_test(&self, email: &str) -> Vec<(String, String, String, String)> {
        let c = self.db();
        let mut q = c.prepare("SELECT u.device_id, u.offer, u.file || u.sealed, u.state FROM undo_files u JOIN accounts x ON x.id=u.account_id WHERE x.email=?1 ORDER BY u.ts, u.rowid").unwrap();
        q.query_map([email], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().flatten().collect()
    }

    /// Test helper: everything the cloud holds about deleted files.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn undo_text_for_test(&self) -> String {
        let c = self.db();
        let mut q = c.prepare("SELECT offer||'|'||file||'|'||project||'|'||agent||'|'||why FROM undo_files").unwrap();
        q.query_map([], |r| r.get::<_, String>(0)).unwrap().flatten().collect::<Vec<_>>().join("\n")
    }

    /// Test helper: set an account's policy as if the person saved it on the web.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn set_policy_for_test(&self, email: &str, policy: &Value) -> Result<i64, String> {
        let p = validate_policy(policy).map_err(|e| e.1)?;
        let c = self.db();
        c.execute("UPDATE accounts SET policy_json=?1, policy_version=policy_version+1 WHERE email=?2", params![p.to_string(), email]).map_err(|e| e.to_string())?;
        let v = c.query_row("SELECT policy_version FROM accounts WHERE email=?1", [email], |r| r.get(0)).map_err(|e| e.to_string());
        drop(c);
        self.bump();
        v
    }
}

const FRESH_FIRST: &str = "for your safety, sign in again with your passkey before ";

#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // the web app then asks for the passkey and tries again
        let fresh = self.1.starts_with(FRESH_FIRST);
        (self.0, Json(if fresh { json!({ "error": self.1, "sign_in_again": true }) } else { json!({ "error": self.1 }) })).into_response()
    }
}

fn bad(msg: &str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}
fn internal<E: std::fmt::Display>(e: E) -> ApiError {
    eprintln!("costorah-cloud: internal error: {e}");
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
}
fn too_many(msg: &str) -> ApiError {
    ApiError(StatusCode::TOO_MANY_REQUESTS, msg.into())
}
fn mail_busy(e: String) -> ApiError {
    eprintln!("costorah-cloud: could not send a code: {e}");
    ApiError(StatusCode::SERVICE_UNAVAILABLE, "the code could not be sent; try again in a few minutes".into())
}
fn unauth() -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, "sign in first".into())
}

type R<T> = Result<T, ApiError>;
type St = State<Arc<AppState>>;

pub fn normalize_email(s: &str) -> Option<String> {
    let e = s.trim().to_lowercase();
    let (local, domain) = e.split_once('@')?;
    let ok = !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && e.len() <= 254
        && e.chars().all(|c| c.is_ascii_alphanumeric() || "@.+-_".contains(c));
    ok.then_some(e)
}

// ---------- web sessions ----------

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

fn session_account(st: &AppState, headers: &HeaderMap) -> R<String> {
    let tok = cookie_value(headers, st.cookie_name()).ok_or_else(unauth)?;
    let h = sha(&[b"costorah-session", tok.as_bytes()]);
    let c = st.db();
    c.query_row("SELECT account_id FROM sessions WHERE token_hash=?1 AND expires_at>?2", params![h, now()], |r| r.get(0)).optional().map_err(internal)?.ok_or_else(unauth)
}

/// Cookie-authenticated requests that change something must come from our own web app. The session cookie is
/// SameSite=Strict and bodies must be JSON (a cross-site form cannot send that without a preflight we never answer);
/// this also checks the Origin header, which browsers send on every such request.
fn same_origin(st: &AppState, headers: &HeaderMap) -> R<()> {
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(o) if o == st.origin_str() => Ok(()),
        _ => Err(ApiError(StatusCode::FORBIDDEN, "request did not come from the Costorah web app".into())),
    }
}

fn session_write(st: &AppState, headers: &HeaderMap) -> R<String> {
    same_origin(st, headers)?;
    session_account(st, headers)
}

/// Like `session_write`, but the session must come from a sign-in in the last `FRESH_AUTH_SECS`. Used for adding or
/// removing a passkey, signing out other browsers, making recovery codes, joining or removing a laptop, changing the
/// rules and deleting the account (`what` says which): a passkey can approve the laptop's asks and switch the kill switch off, so a session cookie alone (a
/// browser left open, a stolen cookie) must not be enough.
fn fresh_session_write(st: &AppState, headers: &HeaderMap, what: &str) -> R<String> {
    passkey_session(st, headers, what, FRESH_AUTH_SECS)
}

/// Like `session_write`, but not for a session from a code by e-mail.
fn passkey_session_write(st: &AppState, headers: &HeaderMap, what: &str) -> R<String> {
    passkey_session(st, headers, what, SESSION_SECS)
}

fn passkey_session(st: &AppState, headers: &HeaderMap, what: &str, max_age: i64) -> R<String> {
    same_origin(st, headers)?;
    let tok = cookie_value(headers, st.cookie_name()).ok_or_else(unauth)?;
    let h = sha(&[b"costorah-session", tok.as_bytes()]);
    let c = st.db();
    let row: Option<(String, i64, i64)> =
        c.query_row("SELECT account_id, created_at, by_mail FROM sessions WHERE token_hash=?1 AND expires_at>?2", params![h, now()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().map_err(internal)?;
    let (account, created, by_mail) = row.ok_or_else(unauth)?;
    // a code by e-mail is never enough here, however new
    if !matches!(by_mail, maillogin::BY_PASSKEY | maillogin::BY_MAILED_PASSKEY) || created < now() - max_age {
        return Err(ApiError(StatusCode::FORBIDDEN, format!("{FRESH_FIRST}{what}")));
    }
    Ok(account)
}

/// What could lock the owner out (removing passkeys, new recovery codes, deleting the account, the way of signing in) asks for
/// more than a fresh sign-in: a passkey that a code by e-mail added cannot do it until the owner confirmed it, however old it is.
fn owner_session_write(st: &AppState, headers: &HeaderMap, what: &str) -> R<String> {
    let account = fresh_session_write(st, headers, what)?;
    if maillogin::session_kind(st, headers)? != maillogin::BY_PASSKEY {
        return Err(ApiError(StatusCode::FORBIDDEN, format!("This passkey was added with a code by e-mail. Before {what}, confirm it with a passkey you had before, or get back in with a recovery code (sign out, then \"Lost your passkey?\").")));
    }
    Ok(account)
}

/// An account without a passkey has nothing yet that a passkey guards: no laptops, no rules, no approvals.
fn no_passkey_yet(st: &AppState, account: &str) -> R<bool> {
    st.db().query_row("SELECT NOT EXISTS (SELECT 1 FROM passkeys WHERE account_id=?1)", [account], |r| r.get(0)).map_err(internal)
}

/// How a passkey comes to an account.
#[derive(Clone, Copy, PartialEq)]
enum Adding {
    /// the first one: a code by e-mail is enough, nothing is guarded yet
    First,
    /// after a fresh sign-in with a passkey
    WithPasskey,
    /// after a fresh sign-in with a code by e-mail: it waits (`maillogin.rs`)
    WithMail,
}

fn may_add_passkey(st: &AppState, headers: &HeaderMap) -> R<(String, Adding)> {
    let account = session_write(st, headers)?;
    if no_passkey_yet(st, &account)? {
        return Ok((account, Adding::First));
    }
    match maillogin::session_kind(st, headers)? {
        maillogin::BY_PASSKEY => {}
        // it hands on no more than it has
        maillogin::BY_MAILED_PASSKEY => return Ok((fresh_session_write(st, headers, "adding another one")?, Adding::WithMail)),
        _ => {
            maillogin::may_add(st, headers, &account)?;
            return Ok((account, Adding::WithMail));
        }
    }
    Ok((fresh_session_write(st, headers, "adding another one")?, Adding::WithPasskey))
}

fn start_session(st: &AppState, c: &Connection, account: &str) -> R<HeaderValue> {
    start_session_with(st, c, account, maillogin::BY_PASSKEY)
}

fn start_session_with(st: &AppState, c: &Connection, account: &str, by_mail: i64) -> R<HeaderValue> {
    let secs = if matches!(by_mail, maillogin::BY_CODE | maillogin::BY_WAITING_PASSKEY) { maillogin::SESSION_SECS } else { SESSION_SECS };
    let tok = b64(&rand_bytes::<32>());
    let h = sha(&[b"costorah-session", tok.as_bytes()]);
    c.execute("INSERT INTO sessions (token_hash, account_id, created_at, expires_at, by_mail) VALUES (?1, ?2, ?3, ?4, ?5)", params![h, account, now(), now() + secs, by_mail]).map_err(internal)?;
    let secure = if st.secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{}={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={secs}{secure}", st.cookie_name())).map_err(internal)
}

// ---------- ceremonies ----------

fn save_ceremony(st: &AppState, c: &Connection, client: &str, kind: &str, email: Option<&str>, account: Option<&str>, handle: Option<&str>, state: &impl serde::Serialize) -> R<String> {
    let id = b64(&rand_bytes::<18>());
    let sj = serde_json::to_string(state).map_err(internal)?;
    let open: i64 = c.query_row("SELECT COUNT(*) FROM ceremonies WHERE expires_at>?1", [now()], |r| r.get(0)).map_err(internal)?;
    if open >= st.limits.ceremonies {
        return Err(too_many("the server is busy; try again in a few minutes"));
    }
    c.execute(
        "INSERT INTO ceremonies (id, kind, email, account_id, user_handle, state_json, expires_at, client) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![id, kind, email, account, handle, sj, now() + CEREMONY_SECS, client],
    )
    .map_err(internal)?;
    Ok(id)
}

struct Ceremony {
    email: Option<String>,
    account: Option<String>,
    state: String,
}

/// Take a ceremony (single use): it is deleted whether or not it then succeeds.
fn take_ceremony(c: &Connection, id: &str, kind: &str) -> R<Ceremony> {
    let row = c
        .query_row("SELECT email, account_id, state_json FROM ceremonies WHERE id=?1 AND kind=?2 AND expires_at>?3", params![id, kind, now()], |r| {
            Ok(Ceremony { email: r.get(0)?, account: r.get(1)?, state: r.get(2)? })
        })
        .optional()
        .map_err(internal)?;
    c.execute("DELETE FROM ceremonies WHERE id=?1", [id]).map_err(internal)?;
    row.ok_or_else(|| bad("this sign-in step has expired; start again"))
}

fn account_passkeys(c: &Connection, account: &str) -> R<Vec<Passkey>> {
    let mut q = c.prepare("SELECT passkey_json FROM passkeys WHERE account_id=?1").map_err(internal)?;
    let rows = q.query_map([account], |r| r.get::<_, String>(0)).map_err(internal)?;
    let mut out = vec![];
    for r in rows {
        out.push(serde_json::from_str::<Passkey>(&r.map_err(internal)?).map_err(internal)?);
    }
    Ok(out)
}

/// `made`: what the browser sent. It says where the passkey lives (this device, a phone, a USB key); that is not proven and
/// only helps the browser to ask for the right thing at the next sign-in instead of for a USB key.
fn store_passkey(c: &Connection, account: &str, pk: &Passkey, name: &str, made: &RegisterPublicKeyCredential) -> R<()> {
    let transports = made.response.transports.as_ref().filter(|t| !t.is_empty() && t.len() <= 8).and_then(|t| serde_json::to_string(t).ok()).unwrap_or_default();
    let id: &[u8] = pk.cred_id().as_ref();
    let n = c
        .execute(
            "INSERT OR IGNORE INTO passkeys (cred_id, account_id, passkey_json, name, created_at, transports) VALUES (?1,?2,?3,?4,?5,?6)",
            params![id, account, serde_json::to_string(pk).map_err(internal)?, name, now(), transports],
        )
        .map_err(internal)?;
    if n == 0 {
        return Err(bad("this passkey is already registered"));
    }
    Ok(())
}

// ---------- sign-up ----------

#[derive(Deserialize)]
struct EmailReq {
    email: String,
    /// Phase 6: an invite code, needed while sign-up is invite-only
    #[serde(default)]
    invite: Option<String>,
}

async fn signup_mode(State(st): St) -> Json<Value> {
    Json(json!({ "mode": st.signup.name(), "plans": st.billing.as_ref().map(|b| b.offered()).unwrap_or_default(), "billing": st.billing.is_some(), "trial_days": st.plans.map(|p| p.trial_days).unwrap_or(0) }))
}

/// May this client have a code sent to an address now? `key` is the address's row in `email_codes` and `email_sends`.
fn allow_code(st: &AppState, c: &Connection, client: &str, key: &str, t: i64) -> R<()> {
    let recent = c.query_row("SELECT 1 FROM email_codes WHERE email=?1 AND created_at>?2", params![key, t - EMAIL_CODE_RESEND_SECS], |_| Ok(())).optional().map_err(internal)?.is_some();
    if recent {
        return Err(too_many("a code was sent less than a minute ago; check your inbox"));
    }
    // a few codes per address per day for each client, and a ceiling for all clients together: this caps the mail one
    // address can get and the guesses at its codes, and one stranger does not use up the owner's share
    let (mut to_addr, mut from_client) = (0, 0);
    if !client.is_empty() {
        for (at, k) in st.asked.lock().unwrap_or_else(|e| e.into_inner()).get(client).into_iter().flatten() {
            to_addr += (k == key && *at > t - 86400) as i64;
            from_client += (*at > t - 3600) as i64;
        }
    }
    let all: i64 = c.query_row("SELECT COUNT(*) FROM email_sends WHERE email=?1 AND sent_at>?2", params![key, t - 86400], |r| r.get(0)).map_err(internal)?;
    let limit = st.limits.mails_per_address_day;
    let over = if client.is_empty() { all >= limit } else { to_addr >= limit || all >= limit * ALL_CLIENTS };
    if over {
        return Err(too_many("too many codes were sent to this address today; try again tomorrow"));
    }
    if from_client >= st.limits.mails_per_client_hour {
        return Err(too_many("too many codes were asked for from your network; try again in an hour"));
    }
    // a ceiling on all mail per hour, so the server cannot be used to flood inboxes
    let sent: i64 = c.query_row("SELECT COUNT(*) FROM email_sends WHERE sent_at>?1 AND mailed=1", [t - 3600], |r| r.get(0)).map_err(internal)?;
    if sent >= st.limits.mails_per_hour {
        return Err(too_many("too many codes are being sent right now; try again in an hour"));
    }
    Ok(())
}

/// Count a code asked for by `client`. `mailed`: a mail really goes out (recovery sends none to an address without an
/// account, but the request still counts for the client and the address).
fn count_code(st: &AppState, c: &Connection, client: &str, key: &str, mailed: bool, t: i64) -> R<()> {
    c.execute("INSERT INTO email_sends (email, sent_at, mailed) VALUES (?1, ?2, ?3)", params![key, t, mailed]).map_err(internal)?;
    if !client.is_empty() {
        let mut asked = st.asked.lock().unwrap_or_else(|e| e.into_inner());
        asked.retain(|_, v| {
            v.retain(|(at, _)| *at > t - 86400);
            !v.is_empty()
        });
        asked.entry(client.to_string()).or_default().push((t, key.to_string()));
    }
    Ok(())
}

async fn signup_email(State(st): St, headers: HeaderMap, Json(r): Json<EmailReq>) -> R<Json<Value>> {
    let client = st.client(&headers);
    let email = normalize_email(&r.email).ok_or_else(|| bad("that does not look like an e-mail address"))?;
    let t = now();
    let exists = {
        let c = st.db();
        db::sweep(&c, t);
        beta::check_signup(&st, &c, r.invite.as_deref())?;
        let exists: bool = c.query_row("SELECT 1 FROM accounts WHERE email=?1", [&email], |_| Ok(())).optional().map_err(internal)?.is_some();
        allow_code(&st, &c, &client, &email, t)?;
        count_code(&st, &c, &client, &email, true, t)?;
        exists
    };
    let from = st.cfg.mail_from.clone();
    if exists {
        // same answer as for a new address, so the form does not reveal who has an account
        {
            let c = st.db();
            c.execute("INSERT OR REPLACE INTO email_codes (email, code_hash, created_at, expires_at, attempts) VALUES (?1, ?2, ?3, ?4, ?5)", params![email, vec![0u8; 32], t, t + EMAIL_CODE_SECS, EMAIL_CODE_ATTEMPTS])
                .map_err(internal)?;
        }
        st.mailer
            .send(&from, &email, "Your Costorah account", "Someone (hopefully you) tried to sign up for Costorah with this address, which already has an account.\n\nSign in with your passkey instead. If this was not you, you can ignore this e-mail.")
            .map_err(mail_busy)?;
    } else {
        let code = format!("{:06}", u32::from_be_bytes(rand_bytes::<4>()) % 1_000_000);
        {
            let c = st.db();
            let h = sha(&[b"costorah-email-code", email.as_bytes(), code.as_bytes()]);
            c.execute("INSERT OR REPLACE INTO email_codes (email, code_hash, created_at, expires_at, attempts) VALUES (?1, ?2, ?3, ?4, 0)", params![email, h, t, t + EMAIL_CODE_SECS])
                .map_err(internal)?;
        }
        st.mailer
            .send_code(&from, &email, "Your Costorah sign-up code", &format!("Your Costorah code is {code}\n\nIt works for 15 minutes. If you did not ask for it, you can ignore this e-mail."), &code)
            .map_err(mail_busy)?;
    }
    Ok(Json(json!({ "sent": true, "expires_in": EMAIL_CODE_SECS })))
}

#[derive(Deserialize)]
struct VerifyReq {
    email: String,
    code: String,
    #[serde(default)]
    invite: Option<String>,
}

/// The code proves the address, and the account is there: signed in as with any code by e-mail (`maillogin.rs`). The page
/// then offers to make a passkey, now or later; nothing here is lost when the person closes that window.
async fn signup_verify(State(st): St, Json(r): Json<VerifyReq>) -> R<Response> {
    let email = normalize_email(&r.email).ok_or_else(|| bad("that does not look like an e-mail address"))?;
    let code: String = r.code.chars().filter(|c| c.is_ascii_digit()).collect();
    let mut c = st.db();
    let row: Option<(Vec<u8>, i64)> = c.query_row("SELECT code_hash, attempts FROM email_codes WHERE email=?1 AND expires_at>?2", params![email, now()], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(internal)?;
    let wrong = || bad("that code is wrong or has expired; check the newest e-mail, or send a new code");
    let Some((h, attempts)) = row else { return Err(wrong()) };
    if attempts >= EMAIL_CODE_ATTEMPTS {
        c.execute("DELETE FROM email_codes WHERE email=?1", [&email]).map_err(internal)?;
        return Err(bad("too many wrong codes; send a new one"));
    }
    if !ct_eq(&h, &sha(&[b"costorah-email-code", email.as_bytes(), code.as_bytes()])) {
        c.execute("UPDATE email_codes SET attempts=attempts+1 WHERE email=?1", [&email]).map_err(internal)?;
        return Err(wrong());
    }
    // all or nothing: an invite is used up only when the account is made
    let tx = c.transaction().map_err(internal)?;
    let t = now();
    let used = match st.signup {
        beta::Signup::Open => None,
        beta::Signup::Closed => return Err(beta::closed()),
        beta::Signup::Invite => match r.invite.as_deref() {
            Some(code) => Some(beta::take(&tx, code, t)?.ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "That invite code is wrong, used up or expired.".into()))?),
            None => return Err(ApiError(StatusCode::FORBIDDEN, "That invite code is wrong, used up or expired.".into())),
        },
    };
    let account = format!("acc_{}", b64(&rand_bytes::<12>()));
    let n = tx.execute("INSERT OR IGNORE INTO accounts (id, email, user_handle, created_at) VALUES (?1, ?2, ?3, ?4)", params![account, email, Uuid::new_v4().to_string(), t]).map_err(internal)?;
    if n == 0 {
        return Err(bad("this address already has an account; sign in instead"));
    }
    if let Some((hash, Some(g))) = used {
        plans::note_use(&tx, &hash, &account, t)?;
        plans::give(&tx, &account, &g, t)?;
    }
    tx.execute("DELETE FROM email_codes WHERE email=?1", [&email]).map_err(internal)?;
    let cookie = start_session_with(&st, &tx, &account, maillogin::BY_CODE)?;
    tx.commit().map_err(internal)?;
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true, "email": email }))).into_response())
}

#[derive(Deserialize)]
struct RegFinish {
    ceremony: String,
    credential: RegisterPublicKeyCredential,
    #[serde(default)]
    name: Option<String>,
}

fn passkey_name(n: Option<&str>) -> String {
    n.map(|s| s.chars().filter(|c| !c.is_control()).take(60).collect::<String>()).filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "Passkey".into())
}

// ---------- sign-in ----------

async fn login_start(State(st): St, headers: HeaderMap, Json(r): Json<EmailReq>) -> R<Json<Value>> {
    let client = st.client(&headers);
    let email = normalize_email(&r.email).ok_or_else(|| bad("that does not look like an e-mail address"))?;
    let c = st.db();
    let account: Option<String> = c.query_row("SELECT id FROM accounts WHERE email=?1", [&email], |r| r.get(0)).optional().map_err(internal)?;
    let Some(account) = account else { return Err(ApiError(StatusCode::NOT_FOUND, "no account with this address; sign up first".into())) };
    let keys = account_passkeys(&c, &account)?;
    if keys.is_empty() {
        return Err(bad("this account has no passkey yet; get a sign-in code by e-mail"));
    }
    // too many unfinished ones: the oldest go, first this client's own, so nobody can keep the owner out
    for (own, keep) in [(true, st.limits.logins_per_address), (false, st.limits.logins_per_address * ALL_CLIENTS)] {
        c.execute(
            "DELETE FROM ceremonies WHERE id IN (SELECT id FROM ceremonies WHERE kind='login' AND email=?1 AND (NOT ?2 OR client=?3) ORDER BY rowid DESC LIMIT -1 OFFSET ?4)",
            params![email, own, client, keep - 1],
        )
        .map_err(internal)?;
    }
    let (mut rcr, auth) = st.webauthn.start_passkey_authentication(&keys).map_err(internal)?;
    for k in &mut rcr.public_key.allow_credentials {
        let raw: &[u8] = k.id.as_ref();
        let known: Option<String> = c.query_row("SELECT transports FROM passkeys WHERE cred_id=?1", [raw], |r| r.get(0)).optional().map_err(internal)?;
        k.transports = known.and_then(|t| serde_json::from_str(&t).ok());
    }
    let id = save_ceremony(&st, &c, &client, "login", Some(&email), Some(&account), None, &auth)?;
    Ok(Json(json!({ "ceremony": id, "options": rcr })))
}

#[derive(Deserialize)]
struct AuthFinish {
    ceremony: String,
    credential: PublicKeyCredential,
}

/// Finish a passkey assertion for `account` and update the stored counter.
fn finish_assertion(st: &AppState, c: &Connection, account: &str, state: &PasskeyAuthentication, cred: &PublicKeyCredential) -> R<()> {
    let res = st.webauthn.finish_passkey_authentication(cred, state).map_err(|e| ApiError(StatusCode::UNAUTHORIZED, format!("the passkey did not verify ({e})")))?;
    let cid: &[u8] = res.cred_id().as_ref();
    let row: Option<String> = c.query_row("SELECT passkey_json FROM passkeys WHERE cred_id=?1 AND account_id=?2", params![cid, account], |r| r.get(0)).optional().map_err(internal)?;
    let mut pk: Passkey = serde_json::from_str(&row.ok_or_else(unauth)?).map_err(internal)?;
    if pk.update_credential(&res) == Some(true) {
        c.execute("UPDATE passkeys SET passkey_json=?1 WHERE cred_id=?2", params![serde_json::to_string(&pk).map_err(internal)?, cid]).map_err(internal)?;
    }
    c.execute("UPDATE passkeys SET last_used=?1 WHERE cred_id=?2", params![now(), cid]).map_err(internal)?;
    Ok(())
}

async fn login_finish(State(st): St, headers: HeaderMap, Json(r): Json<AuthFinish>) -> R<Response> {
    let c = st.db();
    db::sweep(&c, now());
    let cer = take_ceremony(&c, &r.ceremony, "login")?;
    let account = cer.account.ok_or_else(|| internal("login ceremony without account"))?;
    let auth: PasskeyAuthentication = serde_json::from_str(&cer.state).map_err(internal)?;
    finish_assertion(&st, &c, &account, &auth, &r.credential)?;
    // signing in again in the same browser takes the place of its old session
    let old = cookie_value(&headers, st.cookie_name()).map(|tok| sha(&[b"costorah-session", tok.as_bytes()]));
    if let Some(old) = &old {
        c.execute("DELETE FROM sessions WHERE token_hash=?1 AND account_id=?2", params![old, account]).map_err(internal)?;
    }
    let id: &[u8] = r.credential.raw_id.as_ref();
    let cookie = start_session_with(&st, &c, &account, maillogin::kind_of(&c, id)?)?;
    // when this passkey is removed, the browsers it signed in go with it
    c.execute("UPDATE sessions SET cred_id=?1 WHERE rowid=last_insert_rowid()", [id]).map_err(internal)?;
    // the same browser goes on reading what the laptops encrypted for it
    if let Some(old) = &old {
        c.execute("UPDATE readers SET session=(SELECT token_hash FROM sessions WHERE rowid=(SELECT MAX(rowid) FROM sessions)) WHERE session=?1 AND account_id=?2", params![old, account]).map_err(internal)?;
    }
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true, "email": cer.email }))).into_response())
}

async fn logout(State(st): St, headers: HeaderMap) -> R<Response> {
    same_origin(&st, &headers)?;
    if let Some(tok) = cookie_value(&headers, st.cookie_name()) {
        let c = st.db();
        c.execute("DELETE FROM sessions WHERE token_hash=?1", [sha(&[b"costorah-session", tok.as_bytes()])]).map_err(internal)?;
        drop(c);
        st.bump();
    }
    let secure = if st.secure { "; Secure" } else { "" };
    let clear = HeaderValue::from_str(&format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}", st.cookie_name())).map_err(internal)?;
    Ok(([(header::SET_COOKIE, clear)], Json(json!({ "ok": true }))).into_response())
}

// ---------- account ----------

/// Tell the owner about a change that someone else could have made. The change stands even if the mail cannot go out.
fn notice(st: &AppState, email: &str, subject: &str, body: &str) {
    if let Err(e) = st.mailer.send(&st.cfg.mail_from, email, subject, body) {
        eprintln!("costorah-cloud: could not send a notice: {e}");
    }
}

fn email_of(c: &Connection, account: &str) -> R<String> {
    c.query_row("SELECT email FROM accounts WHERE id=?1", [account], |r| r.get(0)).map_err(internal)
}

#[derive(Deserialize)]
struct DeleteAccount {
    /// typed by the person, so a wrong click deletes nothing
    email: String,
}

/// Delete the account and everything kept about it: passkeys, laptops, rules, requests, sessions, recovery codes. A
/// paid subscription is ended at Stripe first; if that fails nothing is deleted.
async fn account_delete(State(st): St, headers: HeaderMap, Json(r): Json<DeleteAccount>) -> R<Response> {
    // without a passkey there is none to ask for
    let mut account = session_write(&st, &headers)?;
    if !no_passkey_yet(&st, &account)? {
        account = owner_session_write(&st, &headers, "deleting your account")?;
    }
    let (email, sub): (String, Option<String>) =
        st.db().query_row("SELECT email, stripe_sub FROM accounts WHERE id=?1", [&account], |r| Ok((r.get(0)?, r.get(1)?))).map_err(internal)?;
    if normalize_email(&r.email).as_deref() != Some(email.as_str()) {
        return Err(bad("type the e-mail address of this account to delete it"));
    }
    if let (Some(sub), Some(stripe)) = (sub, st.billing.clone()) {
        tokio::task::spawn_blocking(move || stripe.cancel(&sub)).await.map_err(internal)?.map_err(|e| {
            eprintln!("costorah-cloud: could not end a subscription: {e}");
            ApiError(StatusCode::BAD_GATEWAY, "your subscription could not be ended, so nothing was deleted; try again in a few minutes".into())
        })?;
    }
    {
        let mut c = st.db();
        let t = c.transaction().map_err(internal)?;
        // the rest goes with the account (ON DELETE CASCADE); these are not tied to it
        t.execute("DELETE FROM nonces WHERE device_id IN (SELECT id FROM devices WHERE account_id=?1)", [&account]).map_err(internal)?;
        t.execute("DELETE FROM device_codes WHERE account_id=?1", [&account]).map_err(internal)?;
        t.execute("DELETE FROM ceremonies WHERE account_id=?1 OR email=?2", params![account, email]).map_err(internal)?;
        recovery::forget(&t, &email)?;
        t.execute("DELETE FROM accounts WHERE id=?1", [&account]).map_err(internal)?;
        t.commit().map_err(internal)?;
    }
    st.saves.lock().unwrap_or_else(|e| e.into_inner()).remove(&account);
    st.bump();
    notice(
        &st,
        &email,
        "Your Costorah account was deleted",
        "Your Costorah account and everything in it were just deleted: passkeys, laptops, rules, approval requests and recovery codes.\n\nCostorah keeps protecting your laptops with their own rules. Your web rules stay on each laptop until you run `aineb-agent logout` there.\n\nIf this was not you, someone else could sign in to your account. You can make a new account with this address.",
    );
    let secure = if st.secure { "; Secure" } else { "" };
    let clear = HeaderValue::from_str(&format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}", st.cookie_name())).map_err(internal)?;
    Ok(([(header::SET_COOKIE, clear)], Json(json!({ "ok": true }))).into_response())
}

fn devices_json(c: &Connection, account: &str) -> R<Vec<Value>> {
    let mut q = c.prepare("SELECT id, name, platform, created_at, last_seen, pubkey, seals FROM devices WHERE account_id=?1 ORDER BY created_at").map_err(internal)?;
    let rows = q
        .query_map([account], |r| {
            let pk: Vec<u8> = r.get(5)?;
            Ok(json!({ "id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "platform": r.get::<_, String>(2)?, "created_at": r.get::<_, i64>(3)?,
                "last_seen": r.get::<_, Option<i64>>(4)?, "fingerprint": cloudproto::fingerprint(&pk), "seals": r.get::<_, bool>(6)? }))
        })
        .map_err(internal)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(internal)
}

async fn me(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
    let (email, mail_login): (String, bool) = c.query_row("SELECT email, mail_login FROM accounts WHERE id=?1", [&account], |r| Ok((r.get(0)?, r.get(1)?))).map_err(internal)?;
    let tok = cookie_value(&headers, st.cookie_name()).unwrap_or_default();
    let (kind, since): (i64, i64) = c.query_row("SELECT by_mail, created_at FROM sessions WHERE token_hash=?1", [sha(&[b"costorah-session", tok.as_bytes()])], |r| Ok((r.get(0)?, r.get(1)?))).map_err(internal)?;
    let (by_mail, new_key, code_fresh) = (matches!(kind, maillogin::BY_CODE | maillogin::BY_WAITING_PASSKEY), kind == maillogin::BY_WAITING_PASSKEY, kind == maillogin::BY_CODE && since >= now() - FRESH_AUTH_SECS);
    let mut q = c.prepare("SELECT cred_id, name, created_at, last_used, transports, wait_until, mailed, leaves_at FROM passkeys WHERE account_id=?1 ORDER BY created_at").map_err(internal)?;
    let approvers = phone::approver_keys(&c, &account)?;
    let passkeys = q
        .query_map([&account], |r| {
            let id = b64(&r.get::<_, Vec<u8>>(0)?);
            // the fingerprint lets the person check a passkey on the laptop (`aineb-agent approvers`) against this page
            let k = approvers.iter().find(|k| k.cred_id == id);
            Ok(json!({ "name": r.get::<_, String>(1)?, "created_at": r.get::<_, i64>(2)?, "last_used": r.get::<_, Option<i64>>(3)?,
                "cred_id": id, "can_approve": k.is_some(), "fingerprint": k.map(|k| k.fingerprint()), "alg": k.map(|k| k.alg.clone()),
                "key": k.map(|k| k.key.clone()), "transports": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(Value::Null),
                "waits_until": Some(r.get::<_, i64>(5)?).filter(|w| *w > now()),
                "added_by_mail": r.get::<_, bool>(6)?, "leaves_at": Some(r.get::<_, i64>(7)?).filter(|w| *w > 0) }))
        })
        .map_err(internal)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(internal)?;
    let sessions: i64 = c.query_row("SELECT COUNT(*) FROM sessions WHERE account_id=?1 AND expires_at>?2", params![account, now()], |r| r.get(0)).map_err(internal)?;
    Ok(Json(json!({ "email": email, "account": account, "sessions": sessions, "by_mail": by_mail, "new_passkey": new_key, "owner": kind == maillogin::BY_PASSKEY, "code_fresh": code_fresh, "email_login": mail_login, "rp_id": st.cfg.origin.host_str().unwrap_or(""), "passkeys": passkeys, "devices": devices_json(&c, &account)? })))
}

async fn passkey_add_start(State(st): St, headers: HeaderMap, Json(_r): Json<Value>) -> R<Json<Value>> {
    let (account, _) = may_add_passkey(&st, &headers)?;
    let c = st.db();
    let (email, handle): (String, String) = c.query_row("SELECT email, user_handle FROM accounts WHERE id=?1", [&account], |r| Ok((r.get(0)?, r.get(1)?))).map_err(internal)?;
    let existing = account_passkeys(&c, &account)?;
    let exclude: Vec<CredentialID> = existing.iter().map(|p| p.cred_id().clone()).collect();
    let handle = Uuid::parse_str(&handle).unwrap_or_else(|_| Uuid::new_v4());
    let (ccr, reg) = st.webauthn.start_passkey_registration(handle, &email, &email, Some(exclude)).map_err(internal)?;
    let id = save_ceremony(&st, &c, "", "addkey", None, Some(&account), Some(&handle.to_string()), &reg)?;
    Ok(Json(json!({ "ceremony": id, "options": ccr })))
}

/// With the first passkey come the recovery codes, shown once, and this browser counts as signed in with it.
async fn passkey_add_finish(State(st): St, headers: HeaderMap, Json(r): Json<RegFinish>) -> R<Response> {
    let (account, adding) = may_add_passkey(&st, &headers)?;
    let first = adding == Adding::First;
    let c = st.db();
    let cer = take_ceremony(&c, &r.ceremony, "addkey")?;
    if cer.account.as_deref() != Some(account.as_str()) {
        return Err(unauth());
    }
    let reg: PasskeyRegistration = serde_json::from_str(&cer.state).map_err(internal)?;
    let pk = st.webauthn.finish_passkey_registration(&r.credential, &reg).map_err(|e| bad(&format!("the passkey could not be registered ({e})")))?;
    let name = passkey_name(r.name.as_deref());
    store_passkey(&c, &account, &pk, &name, &r.credential)?;
    let cred_id = b64(pk.cred_id().as_ref());
    let waits_until = if adding == Adding::WithMail { maillogin::let_wait(&c, pk.cred_id().as_ref())? } else { 0 };
    // laptops get the new passkey with the next signed policy, but trust it only once the person confirms it on the laptop
    c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [&account]).map_err(internal)?;
    let email: String = c.query_row("SELECT email FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    let (mut codes, mut cookie) = (vec![], None);
    if first {
        codes = recovery::new_codes(&c, &account)?;
        let tok = cookie_value(&headers, st.cookie_name()).unwrap_or_default();
        // the other browsers signed in with a code are signed out: from now on such a sign-in opens less
        c.execute("DELETE FROM sessions WHERE account_id=?1 AND (token_hash=?2 OR by_mail<>0)", params![account, sha(&[b"costorah-session", tok.as_bytes()])]).map_err(internal)?;
        cookie = Some(start_session(&st, &c, &account)?);
    }
    drop(c);
    st.bump();
    // tell the owner, so a passkey added by someone else does not go unnoticed
    let body = if first {
        format!("Your Costorah account has its first passkey now, named \"{name}\". It approves steps and guards your rules and laptops. Keep the recovery codes that were just shown.\n\nIf this was not you, somebody can read your e-mail: change its password at once, and do not connect a laptop to this account.")
    } else if adding == Adding::WithMail {
        maillogin::added_notice(&st, &name)
    } else { format!(
        "A passkey named \"{name}\" was just added to your Costorah account.\n\nYour laptops will not accept approvals from it until you confirm it on a laptop (aineb-agent approvers).\n\nIf this was not you, do not confirm it: sign in to Costorah and turn the kill switch on."
    ) };
    if let Err(e) = st.mailer.send(&st.cfg.mail_from, &email, "A passkey was added to your Costorah account", &body) {
        eprintln!("costorah-cloud: could not send the new-passkey notice: {e}");
    }
    if adding == Adding::WithMail {
        // whoever reads the mailbox could delete that e-mail, so the phones tell it too
        phone::notify_phones(st.clone(), account.clone());
    }
    let mut res = Json(json!({ "ok": true, "cred_id": cred_id, "recovery_codes": codes, "waits_until": (waits_until > 0).then_some(waits_until) })).into_response();
    if let Some(cookie) = cookie {
        res.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    Ok(res)
}

/// So long a removed passkey can still sign in and stop its removal.
pub const LEAVE_SECS: i64 = 86400;

#[derive(Deserialize, Default)]
struct RemoveReq {
    #[serde(default)]
    recovery_code: Option<String>,
}

/// Take a passkey away. It approves nothing from now on, but for 24 hours it still signs in and can stop this: whoever got
/// into the account cannot lock the owner out in one step. At once goes a passkey that a code by e-mail added and nobody
/// confirmed, and any other one with a recovery code that is older than a day (a lost or stolen device).
/// Every other browser is signed out, because one of them may have signed in with it.
async fn passkey_remove(State(st): St, headers: HeaderMap, Path(id): Path<String>, body: axum::body::Bytes) -> R<Json<Value>> {
    let account = owner_session_write(&st, &headers, "removing a passkey")?;
    let r: RemoveReq = if body.is_empty() { RemoveReq::default() } else { serde_json::from_slice(&body).map_err(|_| bad("that is not a request this page sends"))? };
    let cred = unb64(&id).ok_or_else(|| bad("no such passkey"))?;
    let mut c = st.db();
    let tx = c.transaction().map_err(internal)?;
    let row: Option<(String, bool, i64)> = tx.query_row("SELECT name, mailed, leaves_at FROM passkeys WHERE cred_id=?1 AND account_id=?2", params![cred, account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().map_err(internal)?;
    let (name, mailed, leaves) = row.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such passkey".into()))?;
    let another: bool = tx.query_row("SELECT EXISTS (SELECT 1 FROM passkeys WHERE account_id=?1 AND cred_id<>?2 AND mailed=0 AND leaves_at=0)", params![account, cred], |r| r.get(0)).map_err(internal)?;
    if !mailed && !another {
        return Err(bad("this is the only passkey that can manage your account; add or confirm another one first"));
    }
    let code = r.recovery_code.as_deref().filter(|c| !c.trim().is_empty());
    if let Some(code) = code.filter(|_| !mailed) {
        recovery::use_old_code(&tx, &account, code)?;
    }
    let now_gone = mailed || code.is_some();
    let leaves_at = if leaves > 0 { leaves } else { now() + LEAVE_SECS };
    if now_gone {
        tx.execute("DELETE FROM passkeys WHERE cred_id=?1 AND account_id=?2", params![cred, account]).map_err(internal)?;
    } else {
        tx.execute("UPDATE passkeys SET leaves_at=?3 WHERE cred_id=?1 AND account_id=?2", params![cred, account, leaves_at]).map_err(internal)?;
    }
    let ended = end_other_sessions(&st, &tx, &headers, &account)?;
    tx.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [&account]).map_err(internal)?;
    let email = email_of(&tx, &account)?;
    tx.commit().map_err(internal)?;
    drop(c);
    st.bump();
    let body = if now_gone {
        format!("The passkey \"{name}\" was just removed from your Costorah account. It no longer signs in or approves anything, and every other browser was signed out.\n\nIf this was not you, someone else can sign in to your account: recover it with one of your recovery codes, which removes their passkeys, and turn the kill switch on.")
    } else {
        format!("The passkey \"{name}\" is being removed from your Costorah account. It approves nothing any more, and every other browser was signed out. In 24 hours it is gone.\n\nIf this was not you, sign in on {} with \"{name}\" now and choose Keep. Then remove passkeys you do not know, and turn the kill switch on.", st.origin_str())
    };
    notice(&st, &email, if now_gone { "A passkey was removed from your Costorah account" } else { "A passkey is being removed from your Costorah account" }, &body);
    if !now_gone {
        phone::notify_phones(st.clone(), account);
    }
    Ok(Json(json!({ "ok": true, "signed_out": ended, "leaves_at": (!now_gone).then_some(leaves_at) })))
}

/// Stop the removal of a passkey.
async fn passkey_keep(State(st): St, headers: HeaderMap, Path(id): Path<String>, Json(_r): Json<Value>) -> R<Json<Value>> {
    let account = owner_session_write(&st, &headers, "keeping a passkey")?;
    let cred = unb64(&id).ok_or_else(|| bad("no such passkey"))?;
    let c = st.db();
    if c.execute("UPDATE passkeys SET leaves_at=0 WHERE cred_id=?1 AND account_id=?2 AND leaves_at>0", params![cred, account]).map_err(internal)? == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "this passkey is not being removed".into()));
    }
    c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [&account]).map_err(internal)?;
    let name: String = c.query_row("SELECT name FROM passkeys WHERE cred_id=?1", [&cred], |r| r.get(0)).map_err(internal)?;
    let email = email_of(&c, &account)?;
    drop(c);
    st.bump();
    notice(&st, &email, "A passkey of your Costorah account stays", &format!("The removal of the passkey \"{name}\" was stopped. It approves again.\n\nIf this was not you, sign in with your own passkey and remove it at once with a recovery code."));
    Ok(Json(json!({ "ok": true })))
}

/// End every session of the account but the one that asks. Returns how many.
fn end_other_sessions(st: &AppState, c: &Connection, headers: &HeaderMap, account: &str) -> R<usize> {
    let tok = cookie_value(headers, st.cookie_name()).ok_or_else(unauth)?;
    c.execute("DELETE FROM sessions WHERE account_id=?1 AND token_hash<>?2", params![account, sha(&[b"costorah-session", tok.as_bytes()])]).map_err(internal)
}

/// Sign out everywhere but here.
async fn sessions_end(State(st): St, headers: HeaderMap, Json(_r): Json<Value>) -> R<Json<Value>> {
    let account = fresh_session_write(&st, &headers, "signing out your other browsers")?;
    let c = st.db();
    let ended = end_other_sessions(&st, &c, &headers, &account)?;
    let email: String = c.query_row("SELECT email FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    drop(c);
    st.bump();
    let body = "Every other browser was just signed out of your Costorah account.\n\nIf this was not you, sign in to Costorah with your passkey, remove passkeys you do not know and turn the kill switch on.";
    if let Err(e) = st.mailer.send(&st.cfg.mail_from, &email, "Your other browsers were signed out of Costorah", body) {
        eprintln!("costorah-cloud: could not send the signed-out notice: {e}");
    }
    Ok(Json(json!({ "ok": true, "signed_out": ended })))
}

async fn devices(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
    Ok(Json(json!({ "devices": devices_json(&c, &account)? })))
}

#[derive(Deserialize)]
struct DevicePatch {
    name: String,
}

fn clean_label(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

async fn device_patch(State(st): St, headers: HeaderMap, Path(id): Path<String>, Json(r): Json<DevicePatch>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    let c = st.db();
    let name = Some(clean_label(&r.name, 60)).filter(|s| !s.is_empty()).ok_or_else(|| bad("give the laptop a name"))?;
    let n = c.execute("UPDATE devices SET name=?1 WHERE id=?2 AND account_id=?3", params![name, id, account]).map_err(internal)?;
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such device".into()));
    }
    Ok(Json(json!({ "ok": true })))
}

/// Take a laptop off the account. It then no longer hears the kill switch or gets web rules, so this needs a fresh
/// sign-in and the owner is told (CP-37).
async fn device_delete(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R<Json<Value>> {
    let account = fresh_session_write(&st, &headers, "removing a laptop")?;
    let (name, email) = {
        let c = st.db();
        let name: Option<String> = c.query_row("SELECT name FROM devices WHERE id=?1 AND account_id=?2", params![id, account], |r| r.get(0)).optional().map_err(internal)?;
        let name = name.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such device".into()))?;
        c.execute("DELETE FROM devices WHERE id=?1 AND account_id=?2", params![id, account]).map_err(internal)?;
        (name, email_of(&c, &account)?)
    };
    st.bump();
    let body = format!("The laptop \"{name}\" was just removed from your Costorah account. The kill switch, your web rules and phone approvals no longer reach it. Its own protection stays on, with the web rules it had.\n\nIf this was not you, someone else can sign in to your account: remove passkeys you do not know, sign out other browsers, and connect the laptop again with `aineb-agent login`.");
    notice(&st, &email, "A laptop was removed from your Costorah account", &body);
    Ok(Json(json!({ "ok": true })))
}

// ---------- policy ----------

/// Check a policy the person saved on the web: the same shape as the local `rules.json` and `limits.json`. Unknown
/// fields and broken patterns are refused, so a typo never silently weakens a rule.
///
/// Patterns get the same limits as on the laptop (`cloudproto::PATTERN_*`): a pattern of a few characters can otherwise
/// take seconds and gigabytes to prepare, here and on every laptop (CP-39).
pub fn validate_policy(v: &Value) -> Result<Value, ApiError> {
    let obj = v.as_object().ok_or_else(|| bad("policy must be an object with rules and limits"))?;
    if obj.keys().any(|k| k != "rules" && k != "limits") {
        return Err(bad("policy may only have rules and limits"));
    }
    let empty = vec![];
    let rules = obj.get("rules").map(|r| r.as_array().ok_or_else(|| bad("rules must be a list"))).transpose()?.unwrap_or(&empty);
    let limits = obj.get("limits").map(|r| r.as_array().ok_or_else(|| bad("limits must be a list"))).transpose()?.unwrap_or(&empty);
    if rules.len() > MAX_RULES || limits.len() > MAX_LIMITS {
        return Err(bad("too many rules or limits"));
    }
    let text: usize = rules.iter().filter_map(|r| r["match"].as_str()).map(str::len).sum();
    if text > cloudproto::PATTERN_TEXT {
        return Err(bad("the patterns of all rules together are too long"));
    }
    for (i, r) in rules.iter().enumerate() {
        let o = r.as_object().ok_or_else(|| bad(&format!("rule {} must be an object", i + 1)))?;
        if o.keys().any(|k| !["tool", "match", "action", "reason"].contains(&k.as_str())) {
            return Err(bad(&format!("rule {}: unknown field", i + 1)));
        }
        let tool = o.get("tool").and_then(|t| t.as_str()).filter(|t| !t.is_empty() && t.len() <= 200).ok_or_else(|| bad(&format!("rule {}: tool is required", i + 1)))?;
        let _ = tool;
        match o.get("action").and_then(|a| a.as_str()) {
            Some("allow" | "ask" | "deny") => {}
            _ => return Err(bad(&format!("rule {}: action must be allow, ask or deny", i + 1))),
        }
        if let Some(m) = o.get("match") {
            let m = m.as_str().filter(|m| m.len() <= 1000).ok_or_else(|| bad(&format!("rule {}: match must be text", i + 1)))?;
            regex::RegexBuilder::new(m).size_limit(cloudproto::PATTERN_SIZE).build().map_err(|e| match e {
                regex::Error::CompiledTooBig(_) => bad(&format!("rule {}: this pattern is too large; use a shorter or simpler one", i + 1)),
                e => bad(&format!("rule {}: bad match pattern: {e}", i + 1)),
            })?;
        }
        if let Some(rs) = o.get("reason") {
            rs.as_str().filter(|s| s.len() <= 300).ok_or_else(|| bad(&format!("rule {}: reason must be short text", i + 1)))?;
        }
    }
    for (i, l) in limits.iter().enumerate() {
        let o = l.as_object().ok_or_else(|| bad(&format!("limit {} must be an object", i + 1)))?;
        if o.keys().any(|k| !["tool", "per_call", "per_day", "currency", "minor_units"].contains(&k.as_str())) {
            return Err(bad(&format!("limit {}: unknown field", i + 1)));
        }
        o.get("tool").and_then(|t| t.as_str()).filter(|t| !t.is_empty() && t.len() <= 200).ok_or_else(|| bad(&format!("limit {}: tool is required", i + 1)))?;
        for f in ["per_call", "per_day"] {
            o.get(f).and_then(|x| x.as_f64()).filter(|x| x.is_finite() && *x >= 0.0).ok_or_else(|| bad(&format!("limit {}: {f} must be a number of 0 or more", i + 1)))?;
        }
        if let Some(cur) = o.get("currency") {
            cur.as_str().filter(|s| s.len() == 3 && s.chars().all(|c| c.is_ascii_alphabetic())).ok_or_else(|| bad(&format!("limit {}: currency must be a 3-letter code", i + 1)))?;
        }
        if let Some(m) = o.get("minor_units") {
            m.as_bool().ok_or_else(|| bad(&format!("limit {}: minor_units must be true or false", i + 1)))?;
        }
    }
    Ok(json!({ "rules": rules, "limits": limits }))
}

async fn policy_get(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
    let (p, v): (String, i64) = c.query_row("SELECT policy_json, policy_version FROM accounts WHERE id=?1", [&account], |r| Ok((r.get(0)?, r.get(1)?))).map_err(internal)?;
    let mut p: Value = serde_json::from_str(&p).map_err(internal)?;
    p["version"] = json!(v);
    Ok(Json(p))
}

/// How often an account may save its rules in an hour. Checking them costs time.
pub const SAVES_PER_HOUR: usize = 60;

async fn policy_put(State(st): St, headers: HeaderMap, Json(v): Json<Value>) -> R<Json<Value>> {
    let account = fresh_session_write(&st, &headers, "changing your rules")?;
    {
        let mut saves = st.saves.lock().unwrap_or_else(|e| e.into_inner());
        let t = now();
        saves.retain(|_, v| {
            v.retain(|at| *at > t - 3600);
            !v.is_empty()
        });
        let mine = saves.entry(account.clone()).or_default();
        if mine.len() >= SAVES_PER_HOUR {
            return Err(too_many("you saved your rules very often in the last hour; try again later"));
        }
        mine.push(t);
    }
    let mut v = v;
    if let Some(o) = v.as_object_mut() {
        o.remove("version");
    }
    // away from the workers that answer requests, and one at a time: preparing patterns takes the processor
    let turn = st.checking.clone().acquire_owned().await.map_err(internal)?;
    let p = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        validate_policy(&v)
    })
    .await
    .map_err(internal)??;
    let (ver, email, changed) = {
        let c = st.db();
        let before: String = c.query_row("SELECT policy_json FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
        c.execute("UPDATE accounts SET policy_json=?1, policy_version=policy_version+1 WHERE id=?2", params![p.to_string(), account]).map_err(internal)?;
        let ver: i64 = c.query_row("SELECT policy_version FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
        (ver, email_of(&c, &account)?, serde_json::from_str::<Value>(&before).ok().as_ref() != Some(&p))
    };
    st.bump();
    if changed {
        let n = |k: &str| p[k].as_array().map_or(0, Vec::len);
        let body = format!("The rules for all your laptops were just changed on the web. There are now {} rule(s) and {} spending limit(s).\n\nIf this was not you, someone else can sign in to your account: turn the kill switch on, remove passkeys you do not know and sign out other browsers.", n("rules"), n("limits"));
        notice(&st, &email, "Your Costorah rules were changed", &body);
    }
    Ok(Json(json!({ "ok": true, "version": ver })))
}

async fn usage(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
    let devices: i64 = c.query_row("SELECT COUNT(*) FROM devices WHERE account_id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    let active: i64 = c.query_row("SELECT COUNT(*) FROM devices WHERE account_id=?1 AND last_seen>?2", params![account, now() - 7 * 86400], |r| r.get(0)).map_err(internal)?;
    let passkeys: i64 = c.query_row("SELECT COUNT(*) FROM passkeys WHERE account_id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    let ver: i64 = c.query_row("SELECT policy_version FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    Ok(Json(json!({ "devices": devices, "devices_active_7d": active, "passkeys": passkeys, "policy_version": ver })))
}

// ---------- device enrolment (RFC 8628 device grant, with proof of the device key) ----------

const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

fn new_user_code() -> String {
    let b = rand_bytes::<8>();
    let s: String = b.iter().map(|x| USER_CODE_ALPHABET[(*x as usize) % USER_CODE_ALPHABET.len()] as char).collect();
    format!("{}-{}", &s[..4], &s[4..])
}

pub fn normalize_user_code(s: &str) -> String {
    let c: String = s.chars().filter(|c| c.is_ascii_alphabetic()).map(|c| c.to_ascii_uppercase()).collect();
    if c.len() == 8 {
        format!("{}-{}", &c[..4], &c[4..])
    } else {
        c
    }
}

#[derive(Deserialize)]
struct CodeReq {
    public_key: String,
    name: String,
    platform: String,
    proof: String,
    /// from v0.1.6 on: which computer this is (`machine_of`)
    machine: Option<String>,
}

/// A laptop that has not checked in for this long no longer keeps the computer from joining another account (sold, or
/// its owner lost the account).
const FORGOTTEN_SECS: i64 = 90 * 86400;

/// The hash a laptop sends of its computer's number, or nothing when it is not one.
fn machine_of(s: Option<&str>) -> &str {
    s.filter(|m| m.len() == 43 && unb64(m).is_some_and(|b| b.len() == 32)).unwrap_or("")
}

/// One laptop, one account: refuse a key or a computer that is in somebody else's account. Which one is not said.
fn in_one_account(c: &Connection, account: &str, pk: &[u8], machine: &str, t: i64) -> R<()> {
    let taken: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE account_id<>?1 AND (pubkey=?2 OR (machine<>'' AND machine=?3)) AND COALESCE(last_seen, created_at)>?4)",
            params![account, pk, machine, t - FORGOTTEN_SECS],
            |r| r.get(0),
        )
        .map_err(internal)?;
    if taken {
        return Err(ApiError(StatusCode::CONFLICT, "this laptop is already connected to another Costorah account; remove it there first, under Laptops".into()));
    }
    Ok(())
}

async fn device_code(State(st): St, Json(r): Json<CodeReq>) -> R<Json<Value>> {
    let pk = unb64(&r.public_key).filter(|k| k.len() == 32).ok_or_else(|| bad("public_key must be a base64url Ed25519 key"))?;
    if r.name.len() > 120 || r.platform.len() > 40 {
        return Err(bad("name or platform too long"));
    }
    if !cloudproto::verify_b64(&pk, &cloudproto::code_message(&r.public_key, &r.name, &r.platform), &r.proof) {
        return Err(bad("the device key proof does not verify"));
    }
    let name = clean_label(&r.name, 60);
    let platform = clean_label(&r.platform, 20);
    let machine = machine_of(r.machine.as_deref());
    let device_code = b64(&rand_bytes::<32>());
    let t = now();
    let c = st.db();
    db::sweep(&c, t);
    let open: i64 = c.query_row("SELECT COUNT(*) FROM device_codes WHERE expires_at>?1", [t], |r| r.get(0)).map_err(internal)?;
    if open >= st.limits.device_codes {
        return Err(too_many("the server is busy; try again in a few minutes"));
    }
    let mut user_code = new_user_code();
    for _ in 0..5 {
        let res = c.execute(
            "INSERT INTO device_codes (device_code_hash, user_code, pubkey, name, platform, created_at, expires_at, machine) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![sha(&[b"costorah-device-code", device_code.as_bytes()]), user_code, pk, name, platform, t, t + DEVICE_CODE_SECS, machine],
        );
        match res {
            Ok(_) => break,
            Err(_) => user_code = new_user_code(),
        }
    }
    let uri = st.cfg.origin.join("/device").map_err(internal)?;
    let complete = format!("{uri}?code={user_code}");
    Ok(Json(json!({
        "device_code": device_code, "user_code": user_code, "verification_uri": uri.as_str(), "verification_uri_complete": complete,
        "expires_in": DEVICE_CODE_SECS, "interval": DEVICE_POLL_SECS, "fingerprint": cloudproto::fingerprint(&pk),
    })))
}

/// Take a computer out of the accounts that have not heard of it for `FORGOTTEN_SECS`, and tell their owners.
fn leave_forgotten(st: &AppState, c: &Connection, account: &str, pk: &[u8], machine: &str) -> R<()> {
    let old: Vec<(String, String, String)> = {
        let mut q = c.prepare("SELECT d.id, d.name, a.email FROM devices d JOIN accounts a ON a.id=d.account_id WHERE d.account_id<>?1 AND (d.pubkey=?2 OR (d.machine<>'' AND d.machine=?3))").map_err(internal)?;
        let rows = q.query_map(params![account, pk, machine], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)?
    };
    for (id, name, email) in old {
        c.execute("DELETE FROM devices WHERE id=?1", [&id]).map_err(internal)?;
        let body = format!("The laptop \"{name}\" had not checked in for more than 90 days and was now connected to another account. It is no longer in yours.\n\nIf the laptop is still yours, somebody else is using it: sign in to Costorah on the web and look at your Laptops page.");
        notice(st, &email, "A laptop left your Costorah account", &body);
    }
    Ok(())
}

#[derive(Deserialize)]
struct PendingQ {
    code: String,
}

async fn device_pending(State(st): St, headers: HeaderMap, Query(q): Query<PendingQ>) -> R<Json<Value>> {
    session_account(&st, &headers)?;
    let code = normalize_user_code(&q.code);
    let c = st.db();
    let row: Option<(String, String, Vec<u8>, i64)> = c
        .query_row("SELECT name, platform, pubkey, expires_at FROM device_codes WHERE user_code=?1 AND status='pending' AND expires_at>?2", params![code, now()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()
        .map_err(internal)?;
    let (name, platform, pk, exp) = row.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no laptop is waiting with that code (it may have expired)".into()))?;
    Ok(Json(json!({ "user_code": code, "name": name, "platform": platform, "fingerprint": cloudproto::fingerprint(&pk), "expires_in": exp - now() })))
}

#[derive(Deserialize)]
struct ApproveReq {
    user_code: String,
    approve: bool,
}

async fn device_approve(State(st): St, headers: HeaderMap, Json(r): Json<ApproveReq>) -> R<Json<Value>> {
    // a joined laptop sees your rules and can ask your phone, so joining needs a fresh sign-in; refusing does not
    let account = if r.approve { fresh_session_write(&st, &headers, "connecting a laptop")? } else { session_write(&st, &headers)? };
    let code = normalize_user_code(&r.user_code);
    let status = if r.approve { "approved" } else { "denied" };
    let (name, email) = {
        let c = st.db();
        let gone = || ApiError(StatusCode::NOT_FOUND, "no laptop is waiting with that code (it may have expired)".into());
        let (name, again, pk, machine): (String, bool, Vec<u8>, String) = c
            .query_row(
                "SELECT d.name, EXISTS(SELECT 1 FROM devices v WHERE v.pubkey=d.pubkey AND v.account_id=?2), d.pubkey, d.machine FROM device_codes d WHERE d.user_code=?1 AND d.status='pending' AND d.expires_at>?3",
                params![code, account, now()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(gone)?;
        if r.approve {
            in_one_account(&c, &account, &pk, &machine, now())?;
        }
        // a laptop that is already on this account (logging in again) needs no room
        if r.approve && !again {
            billing::check_device_room(&st, &c, &account)?;
        }
        let n = c
            .execute("UPDATE device_codes SET status=?1, account_id=?2 WHERE user_code=?3 AND status='pending' AND expires_at>?4", params![status, account, code, now()])
            .map_err(internal)?;
        if n == 0 {
            return Err(gone());
        }
        (name, email_of(&c, &account)?)
    };
    if r.approve {
        let body = format!("The laptop \"{name}\" was just connected to your Costorah account.\n\nIf this was not you, remove it on the Laptops page, then remove passkeys you do not know and sign out other browsers.");
        notice(&st, &email, "A laptop was connected to your Costorah account", &body);
    }
    Ok(Json(json!({ "ok": true, "status": status })))
}

#[derive(Deserialize)]
struct TokenReq {
    device_code: String,
    proof: String,
}

fn oauth_err(code: &str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, code.into())
}

async fn device_token(State(st): St, Json(r): Json<TokenReq>) -> R<Json<Value>> {
    let h = sha(&[b"costorah-device-code", r.device_code.as_bytes()]);
    let t = now();
    let c = st.db();
    let row: Option<(Vec<u8>, String, String, i64, String, Option<String>, i64, String)> = c
        .query_row("SELECT pubkey, name, platform, expires_at, status, account_id, last_poll, machine FROM device_codes WHERE device_code_hash=?1", [&h], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
        })
        .optional()
        .map_err(internal)?;
    let Some((pk, name, platform, exp, status, account, last_poll, machine)) = row else { return Err(oauth_err("expired_token")) };
    // only the laptop that asked can collect the result
    if !cloudproto::verify_b64(&pk, &cloudproto::token_message(&r.device_code), &r.proof) {
        return Err(oauth_err("invalid_grant"));
    }
    if exp <= t {
        c.execute("DELETE FROM device_codes WHERE device_code_hash=?1", [&h]).map_err(internal)?;
        return Err(oauth_err("expired_token"));
    }
    match status.as_str() {
        "pending" => {
            c.execute("UPDATE device_codes SET last_poll=?1 WHERE device_code_hash=?2", params![t, h]).map_err(internal)?;
            if t - last_poll < DEVICE_POLL_SECS - 1 {
                return Err(oauth_err("slow_down"));
            }
            Err(oauth_err("authorization_pending"))
        }
        "denied" => {
            c.execute("DELETE FROM device_codes WHERE device_code_hash=?1", [&h]).map_err(internal)?;
            Err(oauth_err("access_denied"))
        }
        "approved" => {
            let account = account.ok_or_else(|| internal("approved code without account"))?;
            c.execute("DELETE FROM device_codes WHERE device_code_hash=?1", [&h]).map_err(internal)?;
            // again here, because two accounts can approve the same laptop at the same time
            in_one_account(&c, &account, &pk, &machine, t)?;
            leave_forgotten(&st, &c, &account, &pk, &machine)?;
            let existing: Option<(String, String)> = c.query_row("SELECT id, account_id FROM devices WHERE pubkey=?1", [&pk], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(internal)?;
            let id = match existing {
                Some((id, acc)) if acc == account => {
                    c.execute("UPDATE devices SET name=?1, platform=?2, machine=?4 WHERE id=?3", params![name, platform, id, machine]).map_err(internal)?;
                    id
                }
                Some(_) => return Err(oauth_err("access_denied")),
                None => {
                    if billing::check_device_room(&st, &c, &account).is_err() {
                        return Err(oauth_err("access_denied"));
                    }
                    let id = format!("dev_{}", b64(&rand_bytes::<12>()));
                    c.execute("INSERT INTO devices (id, account_id, pubkey, name, platform, created_at, last_seen, machine) VALUES (?1,?2,?3,?4,?5,?6,?6,?7)", params![id, account, pk, name, platform, t, machine])
                        .map_err(internal)?;
                    id
                }
            };
            let email: String = c.query_row("SELECT email FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
            Ok(Json(json!({ "device_id": id, "account_id": account, "email": email, "server_key": b64(&st.server_pubkey()) })))
        }
        _ => Err(oauth_err("invalid_grant")),
    }
}

// ---------- signed device requests ----------

pub struct DeviceRow {
    pub id: String,
    pub account: String,
}

pub fn device_auth(st: &AppState, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> R<DeviceRow> {
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
    let denied = || ApiError(StatusCode::UNAUTHORIZED, "device signature missing or invalid".into());
    let (Some(id), Some(ts), Some(nonce), Some(sig)) = (h("x-costorah-device"), h("x-costorah-ts"), h("x-costorah-nonce"), h("x-costorah-sig")) else { return Err(denied()) };
    let ts: i64 = ts.parse().map_err(|_| denied())?;
    let t = now();
    if (t - ts).abs() > cloudproto::MAX_SKEW_SECS {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "device clock is too far from the cloud's clock".into()));
    }
    if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(denied());
    }
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or(uri.path());
    let c = st.db();
    let row: Option<(Vec<u8>, String)> = c.query_row("SELECT pubkey, account_id FROM devices WHERE id=?1", [&id], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(internal)?;
    let Some((pk, account)) = row else { return Err(ApiError(StatusCode::UNAUTHORIZED, "this device is not enrolled (it may have been removed from your account)".into())) };
    if !cloudproto::verify_b64(&pk, &cloudproto::request_message(method.as_str(), pq, ts, &nonce, body), &sig) {
        return Err(denied());
    }
    // single use: a captured request cannot be replayed inside the time window
    let n = c
        .execute("INSERT OR IGNORE INTO nonces (device_id, nonce, expires_at) VALUES (?1, ?2, ?3)", params![id, nonce.to_lowercase(), t + 2 * cloudproto::MAX_SKEW_SECS])
        .map_err(internal)?;
    if n == 0 {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "replayed request".into()));
    }
    c.execute("UPDATE devices SET last_seen=?1 WHERE id=?2", params![t, id]).map_err(internal)?;
    Ok(DeviceRow { id, account })
}

async fn device_policy(State(st): St, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    let c = st.db();
    let (p, v): (String, i64) = c.query_row("SELECT policy_json, policy_version FROM accounts WHERE id=?1", [&d.account], |r| Ok((r.get(0)?, r.get(1)?))).map_err(internal)?;
    let p: Value = serde_json::from_str(&p).map_err(internal)?;
    let payload = PolicyPayload {
        v: 1,
        account: d.account.clone(),
        device: d.id.clone(),
        version: v,
        issued_at: now(),
        rules: p["rules"].as_array().cloned().unwrap_or_default(),
        limits: p["limits"].as_array().cloned().unwrap_or_default(),
        approvers: phone::approver_keys(&c, &d.account)?,
        readers: phone::readers(&c, &d.account)?,
    };
    let bytes = serde_json::to_vec(&payload).map_err(internal)?;
    Ok(Json(serde_json::to_value(Signed::new(&st.server_key, "policy", &bytes)).map_err(internal)?))
}

async fn device_heartbeat(State(st): St, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    let c = st.db();
    // from v0.1.6 on a laptop says that it encrypts what the phone shows; the page tells the person which ones do not
    let said = serde_json::from_slice::<Value>(&body).unwrap_or_default();
    let seals = said["seals"] == true;
    // and which computer it is: laptops connected with an older version get it here
    let machine = machine_of(said["machine"].as_str());
    c.execute("UPDATE devices SET machine=?1 WHERE id=?2 AND ?1<>'' AND machine<>?1", params![machine, d.id]).map_err(internal)?;
    c.execute("UPDATE devices SET seals=?1 WHERE id=?2 AND seals<>?1", params![seals, d.id]).map_err(internal)?;
    let v: i64 = c.query_row("SELECT policy_version FROM accounts WHERE id=?1", [&d.account], |r| r.get(0)).map_err(internal)?;
    // the count only, so the laptop dashboard can warn when none are left; codes are made and shown only on the web,
    // after a fresh passkey sign-in
    let left = recovery::codes_left(&c, &d.account)?;
    Ok(Json(json!({ "device_id": d.id, "policy_version": v, "time": now(), "recovery_codes_left": left, "recovery_codes_total": recovery::CODES, "plan": billing::plan_of(&st, &c, &d.account)?.name() })))
}

async fn server_key(State(st): St) -> Json<Value> {
    Json(json!({ "server_key": b64(&st.server_pubkey()), "fingerprint": cloudproto::fingerprint(&st.server_pubkey()) }))
}

/// For an uptime check from outside: answers only when the database does too.
async fn healthz(State(st): St) -> Response {
    let h = tokio::task::spawn_blocking(move || st.healthy());
    match tokio::time::timeout(std::time::Duration::from_secs(5), h).await {
        Ok(Ok(Ok(()))) => (StatusCode::OK, "ok\n").into_response(),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "the database does not answer\n").into_response(),
    }
}

async fn security_headers(State(st): St, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    if st.secure {
        // browsers then refuse plain http for this host, so a network attacker cannot strip TLS
        h.insert("strict-transport-security", HeaderValue::from_static("max-age=31536000"));
    }
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'self'; script-src 'self'; worker-src 'self'; manifest-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    res
}

pub fn router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(web::index))
        .route("/device", get(web::index))
        .route("/app.js", get(web::app_js))
        .route("/sealed.js", get(web::sealed_js))
        .route("/app.css", get(web::app_css))
        .route("/v1/server-key", get(server_key))
        .route("/v1/signup/mode", get(signup_mode))
        .route("/v1/signup/email", post(signup_email))
        .route("/v1/signup/verify", post(signup_verify))
        .route("/v1/login/start", post(login_start))
        .route("/v1/login/finish", post(login_finish))
        .route("/v1/recovery", get(recovery::status))
        .route("/v1/recovery/codes", post(recovery::regenerate))
        .route("/v1/recover/start", post(recovery::start))
        .route("/v1/recover/verify", post(recovery::verify))
        .route("/v1/recover/finish", post(recovery::finish))
        .route("/v1/logout", post(logout))
        .route("/v1/account", axum::routing::delete(account_delete))
        .route("/healthz", get(healthz))
        .route("/v1/me", get(me))
        .route("/v1/passkeys/start", post(passkey_add_start))
        .route("/v1/passkeys/finish", post(passkey_add_finish))
        .route("/v1/passkeys/{id}/confirm", post(maillogin::confirm))
        .route("/v1/passkeys/{id}/keep", post(passkey_keep))
        .route("/v1/passkeys/{id}", axum::routing::delete(passkey_remove))
        .route("/v1/sessions/end", post(sessions_end))
        .route("/v1/devices", get(devices))
        .route("/v1/devices/{id}", patch(device_patch).delete(device_delete))
        .route("/v1/policy", get(policy_get).put(policy_put))
        .route("/v1/usage", get(usage))
        .route("/v1/device/code", post(device_code))
        .route("/v1/device/pending", get(device_pending))
        .route("/v1/device/approve", post(device_approve))
        .route("/v1/device/token", post(device_token))
        .route("/v1/device/policy", get(device_policy))
        .route("/v1/device/heartbeat", post(device_heartbeat))
        .route("/approve", get(web::index))
        .route("/sw.js", get(web::sw_js))
        .route("/manifest.webmanifest", get(web::manifest))
        .route("/icon.svg", get(web::icon))
        .route("/fonts/outfit.woff2", get(web::font))
        .route("/apple-touch-icon.png", get(web::apple_touch_icon))
        .route("/icon-192.png", get(web::icon_192))
        .route("/icon-512.png", get(web::icon_512))
        .route("/icon-maskable-512.png", get(web::icon_maskable_512))
        .route("/badge-96.png", get(web::badge_96))
        .merge(phone::routes())
        .merge(billing::routes())
        .merge(plans::routes())
        .merge(maillogin::routes())
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .layer(axum::middleware::from_fn_with_state(st.clone(), security_headers))
        .with_state(st)
}

#[cfg(test)]
mod release_build_tests {
    /// L11: every `*_for_test` helper is built only for tests or with the `test-helpers` feature, so the server a
    /// release ships has no way to approve devices, add passkeys or set policies behind the web flows.
    #[test]
    fn test_helpers_stay_out_of_release_builds() {
        let mut found = 0;
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files: Vec<_> = std::fs::read_dir(&src).unwrap().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "rs")).collect();
        files.sort();
        for path in files {
            let f = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            for (i, l) in lines.iter().enumerate() {
                let t = l.trim_start();
                if t.starts_with("pub fn ") && t.split('(').next().unwrap_or("").ends_with("_for_test") {
                    found += 1;
                    let gated = lines[..i].iter().rev().take_while(|p| p.trim_start().starts_with("#[") || p.trim_start().starts_with("///")).any(|p| p.contains(r#"cfg(any(test, feature = "test-helpers"))"#));
                    assert!(gated, "{f}:{}: `{}` is built into release builds; gate it with #[cfg(any(test, feature = \"test-helpers\"))]", i + 1, t);
                }
            }
        }
        assert!(found >= 5, "the helpers moved: update this test ({found} found)");
        let toml = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
        let deps = toml.split("[dev-dependencies]").next().unwrap();
        assert!(!deps.contains(r#"features = ["test-helpers"]"#), "test-helpers must only be switched on for tests");
    }
}
