//! Signing in with a code by e-mail, for a browser that has none of the account's passkeys.
//!
//! A mailbox is easier to take over than a passkey, so this sign-in opens less: the person can look at everything, refuse
//! a request, turn the kill switch on and use a plan key. An account starts this way: until it
//! has its first passkey, that session may make it (and only then do laptops, rules and approvals open). Everything `fresh_session_write` and `passkey_session_write` guard (connecting and
//! removing laptops, rules, passkeys, recovery codes, deleting the account, billing) asks for a passkey first, and
//! approving, putting files back and switching the kill switch off are signed by a passkey anyway. Such a session ends
//! after a day. The owner can switch this way in off.
//!
//! In the first 10 minutes such a session may also add a passkey, for a new computer or phone while the old one is not at
//! hand. That passkey signs in at once, but for 24 hours it opens no more than the code did, and it approves nothing: so a
//! stranger in the mailbox gets nothing at once, and the owner is told by e-mail, on the phone and on the page. The
//! owner ends the wait with a passkey that counts (`confirm`), or removes the new one. Laptops still ask the person there
//! before they take its approvals. **It can never lock the owner out:** until it is confirmed, it removes no passkey, makes no
//! recovery codes, deletes no account and does not change how the owner signs in, also after the 24 hours.
//!
//! The code is the only proof here, so it has 8 digits: with 5 tries for a code and 20 codes a day for an address,
//! guessing succeeds about once in a million days.
//!
//! | Method | Path | Who | What |
//! |---|---|---|---|
//! | POST | /v1/login/email/start `{email}` | anyone | send a code to the address (same answer whether or not it has an account) |
//! | POST | /v1/login/email/finish `{email, code}` | anyone | sign in |
//! | POST | /v1/passkeys/start, /finish | web session by code, last 10 minutes | add a passkey that waits |
//! | POST | /v1/passkeys/{id}/confirm | web session (passkey, last 10 minutes) | end its wait |
//! | POST | /v1/account/email-login `{on}` | web session (passkey, last 10 minutes) | allow this way in, or not |

use super::*;

/// A session from an e-mail code lasts a day.
pub const SESSION_SECS: i64 = 86400;
/// So long a passkey that was added with a code by e-mail opens no more than the code did.
pub const WAIT_SECS: i64 = 86400;
/// At most so many of them wait at a time.
const MOST_WAITING: i64 = 3;

/// `sessions.by_mail`: how the person signed in.
pub const BY_PASSKEY: i64 = 0;
pub const BY_CODE: i64 = 1;
/// with a passkey that still waits
pub const BY_WAITING_PASSKEY: i64 = 2;
/// with a passkey that a code by e-mail added, after its wait, and that the owner has not confirmed
pub const BY_MAILED_PASSKEY: i64 = 3;

pub(crate) fn session_kind(st: &AppState, headers: &HeaderMap) -> R<i64> {
    let tok = cookie_value(headers, st.cookie_name()).ok_or_else(unauth)?;
    let h = sha(&[b"costorah-session", tok.as_bytes()]);
    st.db().query_row("SELECT by_mail FROM sessions WHERE token_hash=?1 AND expires_at>?2", params![h, now()], |r| r.get(0)).optional().map_err(internal)?.ok_or_else(unauth)
}

/// May this session, opened with a code, add a passkey to an account that has one already?
pub(crate) fn may_add(st: &AppState, headers: &HeaderMap, account: &str) -> R<()> {
    let tok = cookie_value(headers, st.cookie_name()).ok_or_else(unauth)?;
    let h = sha(&[b"costorah-session", tok.as_bytes()]);
    let c = st.db();
    let fresh = c
        .query_row(
            "SELECT 1 FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE s.token_hash=?1 AND s.account_id=?2 AND s.by_mail=?3 AND s.created_at>=?4 AND a.mail_login=1",
            params![h, account, BY_CODE, now() - FRESH_AUTH_SECS],
            |_| Ok(()),
        )
        .optional()
        .map_err(internal)?
        .is_some();
    if !fresh {
        return Err(ApiError(StatusCode::FORBIDDEN, "To add a passkey, sign out and sign in again with a new code by e-mail, or with a passkey you have. The code counts for 10 minutes.".into()));
    }
    let waiting: i64 = c.query_row("SELECT COUNT(*) FROM passkeys WHERE account_id=?1 AND wait_until>?2", params![account, now()], |r| r.get(0)).map_err(internal)?;
    if waiting >= MOST_WAITING {
        return Err(too_many("three new passkeys wait already; confirm or remove them first, with a passkey that counts fully"));
    }
    Ok(())
}

/// The passkey that was just stored waits. Returns until when.
pub(crate) fn let_wait(c: &Connection, cred: &[u8]) -> R<i64> {
    let until = now() + WAIT_SECS;
    c.execute("UPDATE passkeys SET wait_until=?1, mailed=1 WHERE cred_id=?2", params![until, cred]).map_err(internal)?;
    Ok(until)
}

/// What a sign-in with this passkey opens.
pub(crate) fn kind_of(c: &Connection, cred: &[u8]) -> R<i64> {
    let row: Option<(i64, bool)> = c.query_row("SELECT wait_until, mailed FROM passkeys WHERE cred_id=?1", [cred], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(internal)?;
    Ok(match row.ok_or_else(unauth)? {
        (w, _) if w > now() => BY_WAITING_PASSKEY,
        (_, true) => BY_MAILED_PASSKEY,
        _ => BY_PASSKEY,
    })
}

pub(crate) fn added_notice(st: &AppState, name: &str) -> String {
    format!(
        "A passkey named \"{name}\" was just added to your Costorah account, after a sign-in with a code by e-mail.\n\nIt signs in now. For 24 hours it opens no more than such a code does: no approvals, no changes to rules or laptops. After that it still cannot remove your other passkeys, make recovery codes or delete your account, until you confirm it on {} with a passkey you had before. Your laptops ask you once more before they take its approvals (aineb-agent approvers).\n\nIf this was not you, somebody can read your e-mail. Sign in with your own passkey, remove \"{name}\", switch off signing in by e-mail, and change the password of your mailbox.",
        st.origin_str()
    )
}

/// The owner, signed in with a passkey that counts, says that a waiting one is theirs.
pub(crate) async fn confirm(State(st): St, headers: HeaderMap, Path(id): Path<String>, Json(_r): Json<Value>) -> R<Json<Value>> {
    let account = owner_session_write(&st, &headers, "confirming a passkey")?;
    let cred = unb64(&id).ok_or_else(|| bad("no such passkey"))?;
    let c = st.db();
    let n = c.execute("UPDATE passkeys SET wait_until=0, mailed=0 WHERE cred_id=?1 AND account_id=?2 AND mailed=1", params![cred, account]).map_err(internal)?;
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "this passkey needs no confirming".into()));
    }
    c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [&account]).map_err(internal)?;
    let email = email_of(&c, &account)?;
    let name: String = c.query_row("SELECT name FROM passkeys WHERE cred_id=?1", [&cred], |r| r.get(0)).map_err(internal)?;
    drop(c);
    st.bump();
    notice(&st, &email, "A passkey of your Costorah account was confirmed", &format!("The passkey \"{name}\" was confirmed with another passkey of yours and counts fully now.\n\nIf this was not you, sign in to Costorah, remove passkeys you do not know and turn the kill switch on."));
    Ok(Json(json!({ "ok": true })))
}

/// The address's row in `email_codes` and `email_sends`, apart from those for sign-up and recovery.
pub(crate) fn mail_key(email: &str) -> String {
    format!("signin:{email}")
}

fn code_hash(email: &str, code: &str) -> Vec<u8> {
    sha(&[b"costorah-signin-code", email.as_bytes(), code.as_bytes()])
}

#[derive(Deserialize)]
struct StartReq {
    email: String,
}

async fn start(State(st): St, headers: HeaderMap, Json(r): Json<StartReq>) -> R<Json<Value>> {
    let email = normalize_email(&r.email).ok_or_else(|| bad("that does not look like an e-mail address"))?;
    let (key, from) = (mail_key(&email), st.client(&headers));
    let t = now();
    let code = format!("{:08}", u64::from_be_bytes(rand_bytes::<8>()) % 100_000_000);
    let send = {
        let c = st.db();
        db::sweep(&c, t);
        allow_code(&st, &c, &from, &key, t)?;
        let send = c.query_row("SELECT 1 FROM accounts WHERE email=?1 AND mail_login=1", [&email], |_| Ok(())).optional().map_err(internal)?.is_some();
        count_code(&st, &c, &from, &key, send, t)?;
        // the row exists either way (with a hash nobody can match), so the next step answers the same for every address
        let h = if send { code_hash(&email, &code) } else { vec![0u8; 32] };
        c.execute("INSERT OR REPLACE INTO email_codes (email, code_hash, created_at, expires_at, attempts) VALUES (?1, ?2, ?3, ?4, 0)", params![key, h, t, t + EMAIL_CODE_SECS]).map_err(internal)?;
        send
    };
    if send {
        let body = format!(
            "Your Costorah sign-in code is {} {}\n\nIt works for 15 minutes, only on {}. Costorah never asks for it anywhere else: do not give it to anyone.\n\nWith it you can look at your account and stop your agents. Approving a step, your rules and your laptops need your passkey.\n\nIf you did not ask for this, ignore this e-mail. You can switch this way of signing in off under Account and plan.",
            &code[..4],
            &code[4..],
            st.origin_str()
        );
        // not in the answer: only an address with an account can get here
        if let Err(e) = st.mailer.send_code(&st.cfg.mail_from, &email, "Your Costorah sign-in code", &body, &format!("{} {}", &code[..4], &code[4..])) {
            eprintln!("costorah-cloud: could not send a sign-in code: {e}");
        }
    }
    Ok(Json(json!({ "sent": true, "expires_in": EMAIL_CODE_SECS })))
}

#[derive(Deserialize)]
struct FinishReq {
    email: String,
    code: String,
}

async fn finish(State(st): St, headers: HeaderMap, Json(r): Json<FinishReq>) -> R<Response> {
    let email = normalize_email(&r.email).ok_or_else(|| bad("that does not look like an e-mail address"))?;
    let key = mail_key(&email);
    let code: String = r.code.chars().filter(|c| c.is_ascii_digit()).collect();
    let c = st.db();
    let wrong = || bad("that code is wrong or has expired");
    let row: Option<(Vec<u8>, i64)> = c.query_row("SELECT code_hash, attempts FROM email_codes WHERE email=?1 AND expires_at>?2", params![key, now()], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(internal)?;
    let Some((h, attempts)) = row else { return Err(wrong()) };
    if attempts >= EMAIL_CODE_ATTEMPTS {
        c.execute("DELETE FROM email_codes WHERE email=?1", [&key]).map_err(internal)?;
        return Err(bad("too many wrong codes; ask for a new one"));
    }
    // looked up again: the owner may have switched this off, or deleted the account, since the code was sent
    let account: Option<String> = c.query_row("SELECT id FROM accounts WHERE email=?1 AND mail_login=1", [&email], |r| r.get(0)).optional().map_err(internal)?;
    let (true, Some(account)) = (ct_eq(&h, &code_hash(&email, &code)), account) else {
        c.execute("UPDATE email_codes SET attempts=attempts+1 WHERE email=?1", [&key]).map_err(internal)?;
        return Err(wrong());
    };
    c.execute("DELETE FROM email_codes WHERE email=?1", [&key]).map_err(internal)?;
    // signing in again in the same browser takes the place of its old session
    if let Some(tok) = cookie_value(&headers, st.cookie_name()) {
        c.execute("DELETE FROM sessions WHERE token_hash=?1 AND account_id=?2", params![sha(&[b"costorah-session", tok.as_bytes()]), account]).map_err(internal)?;
    }
    let cookie = start_session_with(&st, &c, &account, BY_CODE)?;
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true, "email": email }))).into_response())
}

#[derive(Deserialize)]
struct SwitchReq {
    on: bool,
}

async fn switch(State(st): St, headers: HeaderMap, Json(r): Json<SwitchReq>) -> R<Json<Value>> {
    let account = owner_session_write(&st, &headers, "changing how you sign in")?;
    let c = st.db();
    c.execute("UPDATE accounts SET mail_login=?1 WHERE id=?2", params![r.on, account]).map_err(internal)?;
    if !r.on {
        c.execute("DELETE FROM sessions WHERE account_id=?1 AND by_mail<>0", [&account]).map_err(internal)?;
        // and with it the passkeys that such a code added and nobody has confirmed
        c.execute("DELETE FROM passkeys WHERE account_id=?1 AND mailed=1", [&account]).map_err(internal)?;
    }
    Ok(Json(json!({ "ok": true, "on": r.on })))
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/v1/login/email/start", post(start)).route("/v1/login/email/finish", post(finish)).route("/v1/account/email-login", post(switch))
}
