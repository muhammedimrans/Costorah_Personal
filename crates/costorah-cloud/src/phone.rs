//! Phase 4: phone control. Approvals signed with a passkey, Web Push to wake the phone, and a remote kill switch.
//!
//! The cloud relays; the laptop decides. An approval is a passkey assertion over a challenge that names the device,
//! the request and the hash of the exact action ([`aineb_core::passkey::approval_challenge`]); the laptop checks it
//! against the account's passkey public keys, which reach it inside the signed policy. A kill-switch "on" signal needs
//! only the cloud's signature (stopping is always safe); "off" also needs a passkey assertion, checked on the laptop.
//!
//! What the cloud stores here: approval summaries (tool, a short description, a hash, the outcome) for 30
//! days, the names of deleted files that can be put back (8 days; never what is in them), the kill switch state, and push
//! subscription addresses. Summaries and names come encrypted from the laptop, for the person's own browsers
//! ([`aineb_core::sealed`]); this server cannot read them. Laptops before v0.1.6 still send them readable.
//!
//! | Method | Path | Who | What |
//! |---|---|---|---|
//! | POST | /v1/device/approvals `{id, sealed, action_hash, expires_in}` (old: `tool, summary`) | signed device request | ask the phone |
//! | POST | /v1/device/keys `{no, wraps}` | signed device request | the laptop's phone key, encrypted for each browser |
//! | POST | /v1/readers `{key, name, assertion}` | web session | this browser wants to read (passkey needed) |
//! | POST | /v1/readers/here `{id}` | web session | this browser is signed in again; does it still count? |
//! | DELETE | /v1/readers/{id} | web session | this browser reads nothing from now on |
//! | GET  | /v1/device/approvals/{id}?wait=N | signed device request | the answer (waits up to N s) |
//! | POST | /v1/device/approvals/{id}/cancel | signed device request | answered on the laptop or timed out |
//! | GET  | /v1/device/events?kill=SEQ&policy=V&wait=N | signed device request | kill switch and policy changes (waits) |
//! | GET  | /v1/approvals | web session | waiting requests and recent history |
//! | POST | /v1/approvals/{id} `{decision, assertion}` | web session | approve (passkey needed) or deny |
//! | POST | /v1/device/undo `{files, news}` | signed device request | the deleted files that can be put back (names only) |
//! | POST | /v1/device/undo/{id}/done `{back, not}` | signed device request | how a request from the phone went |
//! | GET  | /v1/undo | web session | the deleted files of all laptops |
//! | POST | /v1/undo `{device_id, offers, asked_at, assertion}` | web session | put files back (passkey needed) |
//! | GET/POST | /v1/kill `{on, assertion?}` | web session | remote kill switch for every device |
//! | GET  | /v1/push/key | anyone | the VAPID public key |
//! | POST/DELETE | /v1/push/subscribe `{endpoint}` | web session | this phone's push subscription |

use super::*;
use aineb_core::cloudproto::KillPayload;
use aineb_core::passkey::{self, ApproverKey, Assertion};
use aineb_core::sealed::{self, Reader, Wrapped};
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
            Some(ApproverKey { cred_id, alg: "ES256".into(), key: b64(&v), name: name.into() })
        }
        (COSEAlgorithm::EDDSA, COSEKeyType::EC_OKP(o)) => Some(ApproverKey { cred_id, alg: "EdDSA".into(), key: b64(o.x.as_ref()), name: name.into() }),
        _ => None,
    }
}

/// The passkeys of an account that can sign approvals. One that was added with a code by e-mail and still waits is not among them, nor one that is being removed.
pub fn approver_keys(c: &Connection, account: &str) -> R<Vec<ApproverKey>> {
    let mut q = c.prepare("SELECT passkey_json, name, approver_json FROM passkeys WHERE account_id=?1 AND wait_until<=?2 AND leaves_at=0 ORDER BY created_at").map_err(internal)?;
    let rows = q
        .query_map(params![account, now()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)))
        .map_err(internal)?;
    let mut out = vec![];
    for r in rows {
        let (pj, name, aj) = r.map_err(internal)?;
        let key = aj.and_then(|a| serde_json::from_str::<ApproverKey>(&a).ok()).or_else(|| serde_json::from_str::<Passkey>(&pj).ok().and_then(|pk| approver_from_passkey(&pk, &name)));
        out.extend(key);
    }
    Ok(out)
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
    /// tool and summary, encrypted by the laptop
    #[serde(default)]
    sealed: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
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
    if r.sealed.is_empty() == r.tool.is_empty() || !r.sealed.is_empty() && (!sealed::is_sealed(&r.sealed) || !r.summary.is_empty()) {
        return Err(bad("give either an encrypted summary, or a tool and a summary"));
    }
    let t = now();
    let exp = t + r.expires_in.clamp(10, APPROVAL_MAX_SECS);
    {
        let c = st.db();
        billing::check_phone(&st, &c, &d.account)?;
        let pending: i64 = c.query_row("SELECT COUNT(*) FROM approvals WHERE device_id=?1 AND status='pending' AND expires_at>?2", params![d.id, t], |r| r.get(0)).map_err(internal)?;
        if pending >= MAX_PENDING_PER_DEVICE {
            return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many requests are already waiting for your phone".into()));
        }
        let n = c
            .execute(
                "INSERT OR IGNORE INTO approvals (id, account_id, device_id, tool, summary, action_hash, created_at, expires_at, sealed) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![r.id, d.account, d.id, clean(&r.tool, 64), clean(&r.summary, 500), r.action_hash.to_lowercase(), t, exp, r.sealed],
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
    long_poll(&st, q.wait, || approval_state(&st.db(), &d.id, &id)).await
}

async fn device_approval_cancel(State(st): St, method: Method, uri: Uri, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    let v = {
        let c = st.db();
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
    /// this laptop can put files back
    #[serde(default)]
    undo: i64,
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
        let c = st.db();
        let kill = kill_state(&c, &d.account)?;
        let pv: i64 = c.query_row("SELECT policy_version FROM accounts WHERE id=?1", [&d.account], |r| r.get(0)).map_err(internal)?;
        let kseq = kill.as_ref().and_then(|k| k["seq"].as_i64()).unwrap_or(0);
        let undo = if q.undo > 0 { undo_asked(&c, &d.id)? } else { vec![] };
        Ok((kseq > q.kill || pv > q.policy || !undo.is_empty(), json!({ "kill": kill, "policy_version": pv, "undo": undo })))
    })
    .await
}

// ---------- the person answers ----------

/// Which browser asks, so that it gets the phone keys that are for it.
#[derive(Deserialize)]
struct ReaderQ {
    #[serde(default)]
    reader: String,
}

async fn approvals_list(State(st): St, headers: HeaderMap, Query(rq): Query<ReaderQ>) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
    let t = now();
    let mut q = c
        .prepare(
            "SELECT a.id, a.device_id, COALESCE(d.name, 'removed device'), a.tool, a.summary, a.action_hash, a.created_at, a.expires_at, \
             CASE WHEN a.status='pending' AND a.expires_at<?2 THEN 'expired' ELSE a.status END, a.decided_at, a.sealed \
             FROM approvals a LEFT JOIN devices d ON d.id=a.device_id WHERE a.account_id=?1 ORDER BY a.created_at DESC LIMIT 50",
        )
        .map_err(internal)?;
    let rows = q
        .query_map(params![account, t], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "device_id": r.get::<_, String>(1)?, "device": r.get::<_, String>(2)?,
                "tool": r.get::<_, String>(3)?, "summary": r.get::<_, String>(4)?, "action_hash": r.get::<_, String>(5)?,
                "created_at": r.get::<_, i64>(6)?, "expires_at": r.get::<_, i64>(7)?, "status": r.get::<_, String>(8)?,
                "decided_at": r.get::<_, Option<i64>>(9)?, "sealed": r.get::<_, String>(10)?,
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
        "keys": wraps_for(&c, &account, &rq.reader)?,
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
        let c = st.db();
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

// ---------- deleted files ----------

/// How many deleted files of one laptop are listed.
pub const MAX_UNDO_FILES: usize = 60;
/// The laptop keeps copies for a week.
pub const UNDO_KEEP_SECS: i64 = 8 * 86400;
/// A request waits this long for a laptop that is asleep.
pub const UNDO_ASK_SECS: i64 = 86400;
/// "Files were deleted" is news for this long.
const UNDO_NEWS_SECS: i64 = 900;

#[derive(Deserialize)]
struct UndoFile {
    offer: String,
    /// file, project and agent, encrypted by the laptop
    #[serde(default)]
    sealed: String,
    #[serde(default)]
    file: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    agent: String,
    ts: i64,
}

#[derive(Deserialize)]
struct UndoList {
    files: Vec<UndoFile>,
    #[serde(default)]
    news: bool,
}

fn valid_offer(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The whole list of one laptop. What it no longer names is gone from the list, except what was asked for or answered.
async fn device_undo_list(State(st): St, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    let r: UndoList = serde_json::from_slice(&body).map_err(|e| bad(&format!("bad request: {e}")))?;
    if r.files.len() > MAX_UNDO_FILES || r.files.iter().any(|f| !valid_offer(&f.offer) || !f.sealed.is_empty() && (!sealed::is_sealed(&f.sealed) || !f.file.is_empty())) {
        return Err(bad("too many files, or a bad id"));
    }
    let t = now();
    let mut fresh = 0;
    {
        let mut c = st.db();
        billing::check_phone(&st, &c, &d.account)?;
        let tx = c.transaction().map_err(internal)?;
        tx.execute("UPDATE undo_files SET listed=0 WHERE device_id=?1", [&d.id]).map_err(internal)?;
        for f in &r.files {
            let old = tx.execute("UPDATE undo_files SET listed=1 WHERE device_id=?1 AND offer=?2", params![d.id, f.offer]).map_err(internal)?;
            if old == 0 {
                fresh += tx
                    .execute(
                        "INSERT INTO undo_files (device_id, offer, account_id, file, project, agent, ts, added_at, news, listed, sealed) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,1,?10)",
                        params![d.id, f.offer, d.account, clean(&f.file, 200), clean(&f.project, 80), clean(&f.agent, 40), f.ts.clamp(0, t), t, r.news as i64, f.sealed],
                    )
                    .map_err(internal)?;
            }
        }
        tx.execute("DELETE FROM undo_files WHERE device_id=?1 AND listed=0 AND state='offered'", [&d.id]).map_err(internal)?;
        tx.commit().map_err(internal)?;
    }
    if r.news && fresh > 0 {
        notify_phones(st.clone(), d.account.clone());
    }
    Ok(Json(json!({ "ok": true })))
}

/// What the person asked for and this laptop has not answered yet.
fn undo_asked(c: &Connection, device: &str) -> R<Vec<Value>> {
    let mut q = c.prepare("SELECT id, asked_at, offers_json, assertion_json FROM undo_asks WHERE device_id=?1 AND asked_at>?2 ORDER BY asked_at LIMIT 20").map_err(internal)?;
    let rows = q
        .query_map(params![device, now() - UNDO_ASK_SECS], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))
        .map_err(internal)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(internal)?;
    Ok(rows.into_iter().map(|(id, at, o, a)| json!({ "id": id, "asked_at": at, "offers": serde_json::from_str::<Value>(&o).unwrap_or(Value::Null), "assertion": serde_json::from_str::<Value>(&a).unwrap_or(Value::Null) })).collect())
}

#[derive(Deserialize)]
struct UndoDone {
    #[serde(default)]
    back: Vec<String>,
    #[serde(default)]
    not: Vec<(String, String)>,
    /// the same with the reason encrypted
    #[serde(default)]
    not_sealed: Vec<(String, String)>,
}

async fn device_undo_done(State(st): St, method: Method, uri: Uri, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    let r: UndoDone = serde_json::from_slice(&body).map_err(|e| bad(&format!("bad request: {e}")))?;
    {
        let mut c = st.db();
        let tx = c.transaction().map_err(internal)?;
        let offers: Option<String> = tx.query_row("SELECT offers_json FROM undo_asks WHERE id=?1 AND device_id=?2", params![id, d.id], |r| r.get(0)).optional().map_err(internal)?;
        let offers: Vec<String> = offers.and_then(|o| serde_json::from_str(&o).ok()).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such request".into()))?;
        for o in &offers {
            let why = r.not.iter().find(|n| n.0 == *o).map(|n| clean(&n.1, 160));
            let hidden = r.not_sealed.iter().find(|n| n.0 == *o && sealed::is_sealed(&n.1)).map(|n| n.1.clone());
            let state = if why.is_none() && hidden.is_none() && r.back.contains(o) { "back" } else { "failed" };
            tx.execute("UPDATE undo_files SET state=?1, why=?2, sealed_why=?6, answered_at=?3 WHERE device_id=?4 AND offer=?5", params![state, why.unwrap_or_default(), now(), d.id, o, hidden.unwrap_or_default()]).map_err(internal)?;
        }
        tx.execute("DELETE FROM undo_asks WHERE id=?1", [&id]).map_err(internal)?;
        tx.commit().map_err(internal)?;
    }
    st.bump();
    Ok(Json(json!({ "ok": true })))
}

async fn undo_list(State(st): St, headers: HeaderMap, Query(rq): Query<ReaderQ>) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
    let t = now();
    let mut q = c
        .prepare(
            "SELECT u.device_id, d.name, d.last_seen, u.offer, u.file, u.project, u.agent, u.ts, \
             CASE WHEN u.state='asked' AND u.answered_at<?2 THEN 'offered' ELSE u.state END, u.why, u.news=1 AND u.added_at>?3 AND u.state='offered', u.listed, u.sealed, u.sealed_why \
             FROM undo_files u JOIN devices d ON d.id=u.device_id WHERE u.account_id=?1 AND (u.state NOT IN ('back','failed') OR u.answered_at>?4) ORDER BY u.ts DESC, u.file LIMIT 300",
        )
        .map_err(internal)?;
    let rows = q
        .query_map(params![account, t - UNDO_ASK_SECS, t - UNDO_NEWS_SECS, t - 86400], |r| {
            Ok(json!({
                "device_id": r.get::<_, String>(0)?, "device": r.get::<_, String>(1)?, "last_seen": r.get::<_, Option<i64>>(2)?, "offer": r.get::<_, String>(3)?,
                "file": r.get::<_, String>(4)?, "project": r.get::<_, String>(5)?, "agent": r.get::<_, String>(6)?, "ts": r.get::<_, i64>(7)?,
                "state": r.get::<_, String>(8)?, "why": r.get::<_, String>(9)?, "news": r.get::<_, i64>(10)? != 0, "listed": r.get::<_, i64>(11)? != 0,
                "sealed": r.get::<_, String>(12)?, "sealed_why": r.get::<_, String>(13)?,
            }))
        })
        .map_err(internal)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(internal)?;
    let keys = approver_keys(&c, &account)?;
    Ok(Json(json!({ "files": rows, "keys": wraps_for(&c, &account, &rq.reader)?, "now": t, "rp_id": rp_id(&st), "credentials": keys.iter().map(|k| k.cred_id.clone()).collect::<Vec<_>>(), "can_approve": !keys.is_empty() })))
}

#[derive(Deserialize)]
pub struct UndoAsk {
    pub device_id: String,
    pub offers: Vec<String>,
    pub asked_at: i64,
    pub assertion: Assertion,
}

async fn undo_ask(State(st): St, headers: HeaderMap, Json(r): Json<UndoAsk>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    ask_undo(&st, &account, r)?;
    Ok(Json(json!({ "ok": true })))
}

/// Hand the person's signed wish to the laptop, which checks the signature again and puts the files back.
pub fn ask_undo(st: &AppState, account: &str, mut r: UndoAsk) -> R<()> {
    r.offers.sort_unstable();
    r.offers.dedup();
    let t = now();
    if r.offers.is_empty() || r.offers.len() > MAX_UNDO_FILES || !r.offers.iter().all(|o| valid_offer(o)) {
        return Err(bad("choose the files to put back"));
    }
    if (r.asked_at - t).abs() > 600 {
        return Err(bad("this request is too old; try again"));
    }
    {
        let mut c = st.db();
        verify_assertion(st, &c, account, &passkey::undo_challenge(&r.device_id, r.asked_at, &r.offers), &r.assertion)?;
        let tx = c.transaction().map_err(internal)?;
        for o in &r.offers {
            let n = tx
                .execute(
                    "UPDATE undo_files SET state='asked', why='', sealed_why='', answered_at=?1 WHERE device_id=?2 AND offer=?3 AND account_id=?4 AND (state IN ('offered','failed') OR state='asked' AND answered_at<?5)",
                    params![t, r.device_id, o, account, t - UNDO_ASK_SECS],
                )
                .map_err(internal)?;
            if n == 0 {
                return Err(ApiError(StatusCode::CONFLICT, "one of these files is not on the list any more, or was asked for already".into()));
            }
        }
        let id = format!("undo_{}", b64(&rand::random::<[u8; 12]>()));
        tx.execute(
            "INSERT INTO undo_asks (id, account_id, device_id, asked_at, offers_json, assertion_json) VALUES (?1,?2,?3,?4,?5,?6)",
            params![id, account, r.device_id, r.asked_at, serde_json::to_string(&r.offers).map_err(internal)?, serde_json::to_string(&r.assertion).map_err(internal)?],
        )
        .map_err(internal)?;
        tx.commit().map_err(internal)?;
    }
    st.bump();
    Ok(())
}

// ---------- browsers that may read ----------

/// More would only be old browsers: the oldest goes.
const MAX_READERS: i64 = 12;

/// The browsers that may read: signed in, and signed for by a passkey that counts now. Each laptop checks the signature itself.
pub fn readers(c: &Connection, account: &str) -> R<Vec<Reader>> {
    let keys = approver_keys(c, account)?;
    let mut q = c
        .prepare("SELECT r.key, r.name, r.assertion_json FROM readers r JOIN sessions s ON s.token_hash=r.session AND s.account_id=r.account_id WHERE r.account_id=?1 AND s.expires_at>?2 ORDER BY r.created_at, r.id")
        .map_err(internal)?;
    let rows = q.query_map(params![account, now()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))).map_err(internal)?.collect::<Result<Vec<_>, _>>().map_err(internal)?;
    Ok(rows
        .into_iter()
        .filter_map(|(key, name, a)| Some(Reader { key, name, assertion: serde_json::from_str(&a).ok()? }))
        .filter(|r| keys.iter().any(|k| k.cred_id == r.assertion.cred_id))
        .collect())
}

/// The phone keys that laptops encrypted for this browser. (For any other they would be of no use.)
fn wraps_for(c: &Connection, account: &str, reader: &str) -> R<Vec<Value>> {
    if reader.is_empty() {
        return Ok(vec![]);
    }
    let mut q = c.prepare("SELECT w.device_id, w.no, w.enc, w.ct FROM seal_wraps w JOIN devices d ON d.id=w.device_id WHERE d.account_id=?1 AND w.reader=?2 ORDER BY w.no DESC LIMIT 200").map_err(internal)?;
    let v = q
        .query_map(params![account, reader], |r| Ok(json!({ "device_id": r.get::<_, String>(0)?, "no": r.get::<_, i64>(1)?, "enc": r.get::<_, String>(2)?, "ct": r.get::<_, String>(3)? })))
        .map_err(internal)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(internal)?;
    Ok(v)
}

/// Laptops fetch the list of browsers with the next signed rules, at once when they are online.
fn readers_changed(st: &AppState, c: &Connection, account: &str) -> R<()> {
    c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [account]).map_err(internal)?;
    st.bump();
    Ok(())
}

fn session_hash(st: &AppState, headers: &HeaderMap) -> Vec<u8> {
    sha(&[b"costorah-session", cookie_value(headers, st.cookie_name()).unwrap_or_default().as_bytes()])
}

#[derive(Deserialize)]
struct NewReader {
    key: String,
    #[serde(default)]
    name: String,
    assertion: Assertion,
}

async fn reader_add(State(st): St, headers: HeaderMap, Json(r): Json<NewReader>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    if !sealed::is_key(&r.key) {
        return Err(bad("not a key this server knows"));
    }
    let c = st.db();
    let cred = verify_assertion(&st, &c, &account, &sealed::reader_challenge(&account, &r.key), &r.assertion)?;
    let id = sealed::reader_id(&r.key);
    c.execute(
        "INSERT INTO readers (id, account_id, key, name, cred_id, assertion_json, session, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8) \
         ON CONFLICT(account_id, id) DO UPDATE SET name=excluded.name, cred_id=excluded.cred_id, assertion_json=excluded.assertion_json, session=excluded.session, created_at=excluded.created_at",
        params![id, account, r.key, clean(&r.name, 40), cred, serde_json::to_string(&r.assertion).map_err(internal)?, session_hash(&st, &headers), now()],
    )
    .map_err(internal)?;
    c.execute("DELETE FROM readers WHERE account_id=?1 AND id NOT IN (SELECT id FROM readers WHERE account_id=?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2)", params![account, MAX_READERS]).map_err(internal)?;
    readers_changed(&st, &c, &account)?;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
struct Here {
    id: String,
}

/// After signing in again, the browser says which reader it is. `known: false`: it needs a passkey's signature first.
async fn reader_here(State(st): St, headers: HeaderMap, Json(r): Json<Here>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    let c = st.db();
    let mine = session_hash(&st, &headers);
    let row: Option<(Vec<u8>, String)> = c.query_row("SELECT session, cred_id FROM readers WHERE account_id=?1 AND id=?2", params![account, r.id], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(internal)?;
    let Some((session, cred)) = row else { return Ok(Json(json!({ "known": false }))) };
    if !approver_keys(&c, &account)?.iter().any(|k| k.cred_id == cred) {
        return Ok(Json(json!({ "known": false })));
    }
    if session != mine {
        c.execute("UPDATE readers SET session=?3 WHERE account_id=?1 AND id=?2", params![account, r.id, mine]).map_err(internal)?;
        readers_changed(&st, &c, &account)?;
    }
    Ok(Json(json!({ "known": true })))
}

async fn reader_remove(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    let c = st.db();
    if c.execute("DELETE FROM readers WHERE account_id=?1 AND id=?2", params![account, id]).map_err(internal)? > 0 {
        c.execute("DELETE FROM seal_wraps WHERE reader=?2 AND device_id IN (SELECT id FROM devices WHERE account_id=?1)", params![account, id]).map_err(internal)?;
        readers_changed(&st, &c, &account)?;
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct PhoneKeys {
    no: u32,
    wraps: Vec<Wrapped>,
}

/// A laptop hands its phone key to the browsers it accepted.
async fn device_keys(State(st): St, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> R<Json<Value>> {
    let d = device_auth(&st, &method, &uri, &headers, &body)?;
    let r: PhoneKeys = serde_json::from_slice(&body).map_err(|e| bad(&format!("bad request: {e}")))?;
    let text = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if r.wraps.len() as i64 > MAX_READERS || r.wraps.iter().any(|w| !text(&w.reader, 32) || !text(&w.enc, 100) || !text(&w.ct, 100)) {
        return Err(bad("too many keys, or not a key"));
    }
    {
        let mut c = st.db();
        let tx = c.transaction().map_err(internal)?;
        for w in &r.wraps {
            tx.execute(
                "INSERT INTO seal_wraps (device_id, no, reader, enc, ct, at) VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT(device_id, no, reader) DO UPDATE SET enc=excluded.enc, ct=excluded.ct",
                params![d.id, r.no, w.reader, w.enc, w.ct, now()],
            )
            .map_err(internal)?;
        }
        tx.commit().map_err(internal)?;
    }
    st.bump();
    Ok(Json(json!({ "ok": true })))
}

async fn kill_get(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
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
        let c = st.db();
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
    let c = st.db();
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
    let c = st.db();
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
        let c = st.db();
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
                    let _ = st.db().execute("DELETE FROM push_subs WHERE endpoint=?1", [&e]);
                }
                push::Sent::Failed(err) => {
                    eprintln!("costorah-cloud: push failed: {err}");
                    let c = st.db();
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
        .route("/v1/device/keys", post(device_keys))
        .route("/v1/readers", post(reader_add))
        .route("/v1/readers/here", post(reader_here))
        .route("/v1/readers/{id}", axum::routing::delete(reader_remove))
        .route("/v1/approvals", get(approvals_list))
        .route("/v1/approvals/{id}", post(approval_decide))
        .route("/v1/device/undo", post(device_undo_list))
        .route("/v1/device/undo/{id}/done", post(device_undo_done))
        .route("/v1/undo", get(undo_list).post(undo_ask))
        .route("/v1/kill", get(kill_get).post(kill_post))
        .route("/v1/push/key", get(push_key))
        .route("/v1/push/subscribe", post(push_subscribe).delete(push_unsubscribe))
}
