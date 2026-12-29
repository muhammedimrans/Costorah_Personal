//! Signing in with a code by e-mail, for a browser that has none of the account's passkeys.
//!
//! A mailbox is easier to take over than a passkey, so this sign-in opens less: the person can look at everything, refuse
//! a request, turn the kill switch on and use a plan key. An account starts this way: until it
//! has its first passkey, that session may make it (and only then do laptops, rules and approvals open). Everything `fresh_session_write` and `passkey_session_write` guard (connecting and
//! removing laptops, rules, passkeys, recovery codes, deleting the account, billing) asks for a passkey first, and
//! approving, putting files back and switching the kill switch off are signed by a passkey anyway. Such a session ends
//! after a day. The owner can switch this way in off.
//!
//! The code is the only proof here, so it has 8 digits: with 5 tries for a code and 20 codes a day for an address,
//! guessing succeeds about once in a million days.
//!
//! | Method | Path | Who | What |
//! |---|---|---|---|
//! | POST | /v1/login/email/start `{email}` | anyone | send a code to the address (same answer whether or not it has an account) |
//! | POST | /v1/login/email/finish `{email, code}` | anyone | sign in |
//! | POST | /v1/account/email-login `{on}` | web session (passkey, last 10 minutes) | allow this way in, or not |

use super::*;

/// A session from an e-mail code lasts a day.
pub const SESSION_SECS: i64 = 86400;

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
        if let Err(e) = st.mailer.send(&st.cfg.mail_from, &email, "Your Costorah sign-in code", &body) {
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
    let cookie = start_session_with(&st, &c, &account, true)?;
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true, "email": email }))).into_response())
}

#[derive(Deserialize)]
struct SwitchReq {
    on: bool,
}

async fn switch(State(st): St, headers: HeaderMap, Json(r): Json<SwitchReq>) -> R<Json<Value>> {
    let account = fresh_session_write(&st, &headers, "changing how you sign in")?;
    let c = st.db();
    c.execute("UPDATE accounts SET mail_login=?1 WHERE id=?2", params![r.on, account]).map_err(internal)?;
    if !r.on {
        c.execute("DELETE FROM sessions WHERE account_id=?1 AND by_mail=1", [&account]).map_err(internal)?;
    }
    Ok(Json(json!({ "ok": true, "on": r.on })))
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/v1/login/email/start", post(start)).route("/v1/login/email/finish", post(finish)).route("/v1/account/email-login", post(switch))
}
