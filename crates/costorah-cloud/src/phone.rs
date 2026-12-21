//! Phase 4: phone control. Approvals signed with a passkey, Web Push to wake the phone, and a remote kill switch.
//!
//! The cloud relays; the laptop decides. An approval is a passkey assertion over a challenge that names the device,
//! the request and the hash of the exact action ([`aineb_core::passkey::approval_challenge`]); the laptop checks it
//! against the account's passkey public keys, which reach it inside the signed policy. A kill-switch "on" signal needs
//! only the cloud's signature (stopping is always safe); "off" also needs a passkey assertion, checked on the laptop.
//!
//! What the cloud stores here: approval summaries (tool, a short description, the action's hash, the outcome) for 30
//! days, the kill switch state, and push subscription addresses.
//!
//! | Method | Path | Who | What |
//! |---|---|---|---|
//! | POST | /v1/device/approvals `{id, tool, summary, action_hash, expires_in}` | signed device request | ask the phone |
//! | GET  | /v1/device/approvals/{id}?wait=N | signed device request | the answer (waits up to N s) |
//! | POST | /v1/device/approvals/{id}/cancel | signed device request | answered on the laptop or timed out |
//! | GET  | /v1/device/events?kill=SEQ&policy=V&wait=N | signed device request | kill switch and policy changes (waits) |
//! | GET  | /v1/approvals | web session | waiting requests and recent history |
//! | POST | /v1/approvals/{id} `{decision, assertion}` | web session | approve (passkey needed) or deny |
//! | GET/POST | /v1/kill `{on, assertion?}` | web session | remote kill switch for every device |
//! | GET  | /v1/push/key | anyone | the VAPID public key |
//! | POST/DELETE | /v1/push/subscribe `{endpoint}` | web session | this phone's push subscription |

use super::*;
use aineb_core::cloudproto::KillPayload;
use aineb_core::passkey::{self, ApproverKey, Assertion};
use std::time::Duration;

pub const APPROVAL_MAX_SECS: i64 = 120;
pub const LONG_POLL_MAX_SECS: u64 = 30;
pub const MAX_PENDING_PER_DEVICE: i64 = 20;

fn approver_from_passkey(pk: &Passkey, name: &str) -> Option<ApproverKey> {
    let k = pk.get_public_key();
    let cred_id = b64(pk.cred_id().as_ref());
    match (&k.type_, &k.key) {
        (COSEAlgorithm::ES256, COSEKeyType::EC_EC2(e)) if matches!(e.curve, ECDSACurve::SECP256R1) => {
            let mut v = vec![4u8];
            v.extend_from_slice(e.x.as_ref());
            v.extend_from_slice(e.y.as_ref());
            Some(ApproverKey { cred_id, alg: "ES256".into(), key: b64(&v), name: name.into(), endorsement: None })
        }
        (COSEAlgorithm::EDDSA, COSEKeyType::EC_OKP(o)) => Some(ApproverKey { cred_id, alg: "EdDSA".into(), key: b64(o.x.as_ref()), name: name.into(), endorsement: None }),
        _ => None,
    }
}

/// The passkeys of an account that can sign approvals.
pub fn approver_keys(c: &Connection, account: &str) -> R<Vec<ApproverKey>> {
    let mut q = c.prepare("SELECT passkey_json, name, approver_json, endorsement_json FROM passkeys WHERE account_id=?1 ORDER BY created_at").map_err(internal)?;
    let rows = q
        .query_map([account], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?)))
        .map_err(internal)?;
    let mut out = vec![];
    for r in rows {
        let (pj, name, aj, ej) = r.map_err(internal)?;
        let key = aj.and_then(|a| serde_json::from_str::<ApproverKey>(&a).ok()).or_else(|| serde_json::from_str::<Passkey>(&pj).ok().and_then(|pk| approver_from_passkey(&pk, &name)));
        if let Some(mut k) = key {
            k.endorsement = ej.and_then(|e| serde_json::from_str::<Assertion>(&e).ok());
            out.push(k);
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
pub(crate) struct EndorseReq {
    /// the passkey being vouched for (base64url credential id)
    cred_id: String,
    /// an assertion by another passkey of the account over `passkey::endorse_challenge`
    assertion: Assertion,
}

/// Store a vouch for a newer passkey, signed by another passkey of the account. The cloud checks it so a mistake
/// shows at once, but the laptops are what count: each one accepts the vouch only from a passkey it already trusts.
pub(crate) async fn endorse(State(st): St, headers: HeaderMap, Json(r): Json<EndorseReq>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    let c = st.db.lock().unwrap();
    let keys = approver_keys(&c, &account)?;
    let target = keys.iter().find(|k| k.cred_id == r.cred_id).ok_or_else(|| bad("no such passkey on this account, or it cannot approve"))?;
    if r.assertion.cred_id == target.cred_id {
        return Err(bad("a passkey cannot vouch for itself; use one of your other passkeys"));
    }
    let others: Vec<ApproverKey> = keys.iter().filter(|k| k.cred_id != target.cred_id).cloned().collect();
    passkey::verify(&others, &rp_id(&st), &st.origin_str(), &passkey::endorse_challenge(&account, target), &r.assertion)
        .map_err(|e| ApiError(StatusCode::FORBIDDEN, format!("passkey check failed: {e}")))?;
    let raw = unb64(&target.cred_id).ok_or_else(|| bad("bad credential id"))?;
    c.execute("UPDATE passkeys SET endorsement_json=?1 WHERE cred_id=?2 AND account_id=?3", params![serde_json::to_string(&r.assertion).map_err(internal)?, raw, account]).map_err(internal)?;
    c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [&account]).map_err(internal)?;
    drop(c);
    st.bump();
    Ok(Json(json!({ "ok": true })))
}

fn rp_id(st: &AppState) -> String {
    st.cfg.origin.host_str().unwrap_or("").to_string()
}

fn verify_assertion(st: &AppState, c: &Connection, account: &str, challenge: &[u8], a: &Assertion) -> R<String> {
    let keys = approver_keys(c, account)?;
    let cred = passkey::verify(&keys, &rp_id(st), &st.origin_str(), challenge, a).map_err(|e| ApiError(StatusCode::FORBIDDEN, format!("passkey check failed: {e}")))?;
    if let Some(raw) = unb64(&cred) {
        let _ = c.execute("UPDATE passkeys SET last_used=?1 WHERE cred_id=?2", params![now(), raw]);
    }
    Ok(cred)
}

/// Wait until `check` returns something, or `wait` runs out (then the last answer). Woken by any change.
async fn long_poll<F: Fn() -> R<(bool, Value)>>(st: &AppState, wait: u64, check: F) -> R<Json<Value>> {
    let mut rx = st.events.subscribe();
    let until = tokio::time::Instant::now() + Duration::from_secs(wait.min(LONG_POLL_MAX_SECS));
    loop {
        let (done, v) = check()?;
        if done {
            return Ok(Json(v));
        }
        match tokio::time::timeout_at(until, rx.changed()).await {
            Ok(Ok(())) => continue,
            _ => return Ok(Json(check()?.1)),
        }
    }
}

fn clean(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(max).collect()
}

// ---------- the laptop asks ----------

#[derive(Deserialize)]
struct NewApproval {
    id: String,
    tool: String,
    summary: String,
    action_hash: String,
    expires_in: i64,
}

fn valid_id(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn device_approval_new(State(st): St, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    let r: NewApproval = serde_json::from_slice(&body).map_err(|e| bad(&format!("bad request: {e}")))?;
    if !valid_id(&r.id) || r.action_hash.len() != 64 || !r.action_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("bad approval id or action hash"));
    }
    let t = now();
    let exp = t + r.expires_in.clamp(10, APPROVAL_MAX_SECS);
    {
        let c = st.db.lock().unwrap();
        billing::check_phone(&st, &c, &d.account)?;
        let pending: i64 = c.query_row("SELECT COUNT(*) FROM approvals WHERE device_id=?1 AND status='pending' AND expires_at>?2", params![d.id, t], |r| r.get(0)).map_err(internal)?;
        if pending >= MAX_PENDING_PER_DEVICE {
            return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many requests are already waiting for your phone".into()));
        }
        let n = c
            .execute(
                "INSERT OR IGNORE INTO approvals (id, account_id, device_id, tool, summary, action_hash, created_at, expires_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![r.id, d.account, d.id, clean(&r.tool, 64), clean(&r.summary, 500), r.action_hash.to_lowercase(), t, exp],
            )
            .map_err(internal)?;
        if n == 0 {
            return Err(bad("this approval id is already used"));
        }
    }
    st.bump();
    notify_phones(st.clone(), d.account.clone());
    Ok(Json(json!({ "id": r.id, "status": "pending", "expires_at": exp })))
}

#[derive(Deserialize)]
struct WaitQ {
    #[serde(default)]
    wait: u64,
}

fn approval_state(c: &Connection, device: &str, id: &str) -> R<(bool, Value)> {
    let row: Option<(String, i64, Option<String>)> = c
        .query_row("SELECT status, expires_at, assertion_json FROM approvals WHERE id=?1 AND device_id=?2", params![id, device], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()
        .map_err(internal)?;
    let Some((mut status, exp, assertion)) = row else { return Err(ApiError(StatusCode::NOT_FOUND, "no such approval".into())) };
    if status == "pending" && exp < now() {
        c.execute("UPDATE approvals SET status='expired' WHERE id=?1 AND status='pending'", [id]).map_err(internal)?;
        status = "expired".into();
    }
    let assertion: Value = assertion.and_then(|a| serde_json::from_str(&a).ok()).unwrap_or(Value::Null);
    Ok((status != "pending", json!({ "id": id, "status": status, "assertion": assertion })))
}

async fn device_approval_get(State(st): St, method: Method, uri: Uri, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<WaitQ>, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    long_poll(&st, q.wait, || approval_state(&st.db.lock().unwrap(), &d.id, &id)).await
}

async fn device_approval_cancel(State(st): St, method: Method, uri: Uri, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    let v = {
        let c = st.db.lock().unwrap();
        c.execute("UPDATE approvals SET status='cancelled', decided_at=?1 WHERE id=?2 AND device_id=?3 AND status='pending'", params![now(), id, d.id]).map_err(internal)?;
        approval_state(&c, &d.id, &id)?.1
    };
    st.bump();
    Ok(Json(v))
}

#[derive(Deserialize)]
struct EventsQ {
    #[serde(default)]
    kill: i64,
    #[serde(default)]
    policy: i64,
    #[serde(default)]
    wait: u64,
}

fn kill_state(c: &Connection, account: &str) -> R<Option<Value>> {
    let row: Option<(i64, i64, i64, String, Option<String>)> = c
        .query_row("SELECT seq, on_, issued_at, signed_json, assertion_json FROM kill_state WHERE account_id=?1", [account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .optional()
        .map_err(internal)?;
    Ok(row.map(|(seq, on, issued_at, signed, assertion)| {
        json!({
            "seq": seq, "on": on != 0, "issued_at": issued_at,
            "signed": serde_json::from_str::<Value>(&signed).unwrap_or(Value::Null),
            "assertion": assertion.and_then(|a| serde_json::from_str::<Value>(&a).ok()).unwrap_or(Value::Null),
        })
    }))
}

async fn device_events(State(st): St, method: Method, uri: Uri, headers: HeaderMap, Query(q): Query<EventsQ>, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    long_poll(&st, q.wait, || {
        let c = st.db.lock().unwrap();
        let kill = kill_state(&c, &d.account)?;
        let pv: i64 = c.query_row("SELECT policy_version FROM accounts WHERE id=?1", [&d.account], |r| r.get(0)).map_err(internal)?;
        let kseq = kill.as_ref().and_then(|k| k["seq"].as_i64()).unwrap_or(0);
        Ok((kseq > q.kill || pv > q.policy, json!({ "kill": kill, "policy_version": pv })))
    })
    .await
}

// ---------- the person answers ----------

async fn approvals_list(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db.lock().unwrap();
    let t = now();
    let mut q = c
        .prepare(
            "SELECT a.id, a.device_id, COALESCE(d.name, 'removed device'), a.tool, a.summary, a.action_hash, a.created_at, a.expires_at, \
             CASE WHEN a.status='pending' AND a.expires_at<?2 THEN 'expired' ELSE a.status END, a.decided_at \
             FROM approvals a LEFT JOIN devices d ON d.id=a.device_id WHERE a.account_id=?1 ORDER BY a.created_at DESC LIMIT 50",
        )
        .map_err(internal)?;
    let rows = q
        .query_map(params![account, t], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "device_id": r.get::<_, String>(1)?, "device": r.get::<_, String>(2)?,
                "tool": r.get::<_, String>(3)?, "summary": r.get::<_, String>(4)?, "action_hash": r.get::<_, String>(5)?,
                "created_at": r.get::<_, i64>(6)?, "expires_at": r.get::<_, i64>(7)?, "status": r.get::<_, String>(8)?,
                "decided_at": r.get::<_, Option<i64>>(9)?,
            }))
        })
        .map_err(internal)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(internal)?;
    let (pending, history): (Vec<Value>, Vec<Value>) = rows.into_iter().partition(|r| r["status"] == "pending");
    let keys = approver_keys(&c, &account)?;
    Ok(Json(json!({
        "pending": pending,
        "history": history.into_iter().take(20).collect::<Vec<_>>(),
        "rp_id": rp_id(&st),
        "credentials": keys.iter().map(|k| k.cred_id.clone()).collect::<Vec<_>>(),
        "can_approve": !keys.is_empty(),
        "kill": kill_state(&c, &account)?.map(|k| json!({ "on": k["on"], "seq": k["seq"] })),
    })))
}

#[derive(Deserialize)]
struct Decide {
    decision: String,
    assertion: Option<Assertion>,
}

async fn approval_decide(State(st): St, headers: HeaderMap, Path(id): Path<String>, Json(r): Json<Decide>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    decide(&st, &account, &id, &r.decision, r.assertion.as_ref())?;
    Ok(Json(json!({ "ok": true })))
}

/// Record the person's answer to one request.
pub fn decide(st: &AppState, account: &str, id: &str, decision: &str, assertion: Option<&Assertion>) -> R<()> {
    if decision != "approve" && decision != "deny" {
        return Err(bad("decision must be approve or deny"));
    }
    {
        let c = st.db.lock().unwrap();
        let row: Option<(String, String, String, i64)> = c
            .query_row("SELECT device_id, action_hash, status, expires_at FROM approvals WHERE id=?1 AND account_id=?2", params![id, account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()
            .map_err(internal)?;
        let Some((device, ah, status, exp)) = row else { return Err(ApiError(StatusCode::NOT_FOUND, "no such request".into())) };
        if status != "pending" || exp < now() {
            return Err(ApiError(StatusCode::CONFLICT, "this request is no longer waiting (it was answered, cancelled or ran out of time)".into()));
        }
        // approving needs a passkey; denying never lets anything run, so it does not, but a given assertion must verify
        let cred = match (assertion, decision) {
            (None, "approve") => return Err(bad("approving needs your passkey")),
            (None, _) => None,
            (Some(a), d) => Some(verify_assertion(st, &c, account, &passkey::approval_challenge(&device, id, &ah, d), a)?),
        };
        let status = if decision == "approve" { "approved" } else { "denied" };
        let aj = assertion.map(|a| serde_json::to_string(a).unwrap_or_default());
        let n = c
            .execute("UPDATE approvals SET status=?1, decided_at=?2, assertion_json=?3, cred_id=?4 WHERE id=?5 AND status='pending'", params![status, now(), aj, cred, id])
            .map_err(internal)?;
        if n == 0 {
            return Err(ApiError(StatusCode::CONFLICT, "this request was answered meanwhile".into()));
        }
    }
    st.bump();
    Ok(())
}

async fn kill_get(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db.lock().unwrap();
    let k = kill_state(&c, &account)?;
    let seq = k.as_ref().and_then(|k| k["seq"].as_i64()).unwrap_or(0);
    let on = k.as_ref().map(|k| k["on"] == true).unwrap_or(false);
    Ok(Json(json!({ "on": on, "seq": seq, "next_seq": seq + 1, "account": account, "rp_id": rp_id(&st), "credentials": approver_keys(&c, &account)?.iter().map(|k| k.cred_id.clone()).collect::<Vec<_>>() })))
}

#[derive(Deserialize)]
struct KillReq {
    on: bool,
    assertion: Option<Assertion>,
}

/// Set the kill switch for every device of `account`. Turning it off needs `assertion` over the next kill state.
pub fn set_kill(st: &AppState, account: &str, on: bool, assertion: Option<&Assertion>) -> R<Value> {
    let v = {
        let c = st.db.lock().unwrap();
        let seq: i64 = c.query_row("SELECT seq FROM kill_state WHERE account_id=?1", [account], |r| r.get(0)).optional().map_err(internal)?.unwrap_or(0) + 1;
        let aj = if on {
            None
        } else {
            let a = assertion.ok_or_else(|| bad("turning agents back on needs your passkey"))?;
            verify_assertion(st, &c, account, &passkey::kill_off_challenge(account, seq), a)?;
            Some(serde_json::to_string(a).map_err(internal)?)
        };
        let t = now();
        let payload = KillPayload { v: 1, account: account.into(), on, seq, issued_at: t };
        let signed = Signed::new(&st.server_key, "kill", &serde_json::to_vec(&payload).map_err(internal)?);
        c.execute(
            "INSERT INTO kill_state (account_id, seq, on_, issued_at, signed_json, assertion_json) VALUES (?1,?2,?3,?4,?5,?6) \
             ON CONFLICT(account_id) DO UPDATE SET seq=excluded.seq, on_=excluded.on_, issued_at=excluded.issued_at, signed_json=excluded.signed_json, assertion_json=excluded.assertion_json",
            params![account, seq, on as i64, t, serde_json::to_string(&signed).map_err(internal)?, aj],
        )
        .map_err(internal)?;
        json!({ "on": on, "seq": seq })
    };
    st.bump();
    Ok(v)
}

async fn kill_post(State(st): St, headers: HeaderMap, Json(r): Json<KillReq>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    Ok(Json(set_kill(&st, &account, r.on, r.assertion.as_ref())?))
}

// ---------- push ----------

async fn push_key(State(st): St) -> Json<Value> {
    Json(json!({ "key": push::vapid_public(&st.vapid) }))
}

#[derive(Deserialize)]
struct SubReq {
    endpoint: String,
}

async fn push_subscribe(State(st): St, headers: HeaderMap, Json(r): Json<SubReq>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    if !st.pusher.allowed(&r.endpoint) {
        return Err(bad("this browser's push service is not supported yet"));
    }
    let c = st.db.lock().unwrap();
    billing::check_phone(&st, &c, &account)?;
    let n: i64 = c.query_row("SELECT COUNT(*) FROM push_subs WHERE account_id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    if n >= 10 {
        c.execute("DELETE FROM push_subs WHERE endpoint IN (SELECT endpoint FROM push_subs WHERE account_id=?1 ORDER BY created_at LIMIT 1)", [&account]).map_err(internal)?;
    }
    c.execute("INSERT INTO push_subs (endpoint, account_id, created_at) VALUES (?1,?2,?3) ON CONFLICT(endpoint) DO UPDATE SET account_id=excluded.account_id, failures=0", params![r.endpoint, account, now()])
        .map_err(internal)?;
    Ok(Json(json!({ "ok": true })))
}

async fn push_unsubscribe(State(st): St, headers: HeaderMap, Json(r): Json<SubReq>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    let c = st.db.lock().unwrap();
    c.execute("DELETE FROM push_subs WHERE endpoint=?1 AND account_id=?2", params![r.endpoint, account]).map_err(internal)?;
    Ok(Json(json!({ "ok": true })))
}

fn vapid_subject(st: &AppState) -> String {
    let f = &st.cfg.mail_from;
    let addr = f.rsplit_once('<').map(|(_, a)| a.trim_end_matches('>')).unwrap_or(f).trim();
    if addr.contains('@') {
        format!("mailto:{addr}")
    } else {
        st.origin_str()
    }
}

/// Wake every phone of the account (in the background; a failed push never blocks the laptop).
pub fn notify_phones(st: Arc<AppState>, account: String) {
    let endpoints: Vec<String> = {
        let c = st.db.lock().unwrap();
        let Ok(mut q) = c.prepare("SELECT endpoint FROM push_subs WHERE account_id=?1") else { return };
        q.query_map([&account], |r| r.get::<_, String>(0)).map(|rows| rows.flatten().collect()).unwrap_or_default()
    };
    if endpoints.is_empty() {
        return;
    }
    let subject = vapid_subject(&st);
    let send = move || {
        for e in endpoints {
            match push::send(&st.pusher, &st.vapid, &e, &subject, now()) {
                push::Sent::Ok => {}
                push::Sent::Gone => {
                    let _ = st.db.lock().unwrap().execute("DELETE FROM push_subs WHERE endpoint=?1", [&e]);
                }
                push::Sent::Failed(err) => {
                    eprintln!("costorah-cloud: push failed: {err}");
                    let c = st.db.lock().unwrap();
                    let _ = c.execute("UPDATE push_subs SET failures=failures+1 WHERE endpoint=?1", [&e]);
                    let _ = c.execute("DELETE FROM push_subs WHERE endpoint=?1 AND failures>=20", [&e]);
                }
            }
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(h) => {
            h.spawn_blocking(send);
        }
        Err(_) => send(),
    }
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/device/approvals", post(device_approval_new))
        .route("/v1/device/approvals/{id}", get(device_approval_get))
        .route("/v1/device/approvals/{id}/cancel", post(device_approval_cancel))
        .route("/v1/device/events", get(device_events))
        .route("/v1/approvals", get(approvals_list))
        .route("/v1/approvals/{id}", post(approval_decide))
        .route("/v1/kill", get(kill_get).post(kill_post))
        .route("/v1/push/key", get(push_key))
        .route("/v1/push/subscribe", post(push_subscribe).delete(push_unsubscribe))
}
