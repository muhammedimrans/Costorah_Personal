//! Account recovery: getting back in after losing every passkey.
//!
//! With the first passkey the person gets ten recovery codes, shown once. The cloud keeps only a hash of each. To recover, the
//! person needs both a recovery code and a one-time code sent to the account's e-mail address; then they make a new
//! passkey. Recovery removes the passkeys from before (unless the person keeps them), signs out every other web session
//! and e-mails the owner.
//!
//! A recovered passkey does not weaken the laptop side: laptops trust a passkey added after they were connected only
//! once the person confirms it on the laptop. Someone who steals
//! a recovery code and the mailbox can get into the web account, but cannot approve agent steps on a laptop.
//!
//! | Method | Path | Who | What |
//! |---|---|---|---|
//! | GET  | /v1/recovery | web session | how many recovery codes are left |
//! | POST | /v1/recovery/codes | web session (signed in in the last 10 minutes) | make ten new codes, shown once; old ones stop working |
//! | POST | /v1/recover/start `{email}` | anyone | send a one-time code to the address (same answer whether or not it has an account) |
//! | POST | /v1/recover/verify `{email, code, recovery_code}` | anyone | check both codes, start making a new passkey |
//! | POST | /v1/recover/finish `{ceremony, credential, name?, keep_passkeys?}` | anyone | store the new passkey in place of the old ones, use up the recovery code, sign in |

use super::*;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS recovery_codes (
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code_hash     BLOB NOT NULL,
  created_at    INTEGER NOT NULL,
  used_at       INTEGER,
  PRIMARY KEY (account_id, code_hash)
);
"#;

/// How many codes a set holds.
pub const CODES: usize = 10;

/// Crockford base32 without I, L, O and U, so codes read back without mix-ups.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// One code: 16 characters (80 random bits), shown as XXXX-XXXX-XXXX-XXXX. 80 bits is far beyond guessing, so a
/// fast hash (SHA-256 with the account id) is enough to store it (guess: no slow hash needed at this length).
fn new_code() -> String {
    let b = rand_bytes::<10>();
    let mut bits: u128 = 0;
    for x in b {
        bits = (bits << 8) | x as u128;
    }
    let chars: Vec<u8> = (0..16).map(|i| ALPHABET[((bits >> (75 - 5 * i)) & 31) as usize]).collect();
    let s = String::from_utf8(chars).unwrap();
    format!("{}-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12], &s[12..16])
}

/// What the person typed, as stored: letters and digits only, upper case, and the look-alikes I, L and O read as 1,
/// 1 and 0 (as Crockford base32 does).
pub fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            u => u,
        })
        .collect()
}

fn code_hash(account: &str, code: &str) -> Vec<u8> {
    sha(&[b"costorah-recovery-code", account.as_bytes(), normalize(code).as_bytes()])
}

/// Replace the account's codes with a new set and return them (the only time they exist in clear).
pub fn new_codes(c: &Connection, account: &str) -> R<Vec<String>> {
    c.execute("DELETE FROM recovery_codes WHERE account_id=?1", [account]).map_err(internal)?;
    let mut out = Vec::with_capacity(CODES);
    while out.len() < CODES {
        let code = new_code();
        let n = c
            .execute("INSERT OR IGNORE INTO recovery_codes (account_id, code_hash, created_at) VALUES (?1, ?2, ?3)", params![account, code_hash(account, &code), now()])
            .map_err(internal)?;
        if n == 1 {
            out.push(code);
        }
    }
    Ok(out)
}

pub fn codes_left(c: &Connection, account: &str) -> R<i64> {
    c.query_row("SELECT COUNT(*) FROM recovery_codes WHERE account_id=?1 AND used_at IS NULL", [account], |r| r.get(0)).map_err(internal)
}

/// The hash of `code` if it is an unused code of `account`.
fn unused(c: &Connection, account: &str, code: &str) -> R<Option<Vec<u8>>> {
    let h = code_hash(account, code);
    let found = c.query_row("SELECT 1 FROM recovery_codes WHERE account_id=?1 AND code_hash=?2 AND used_at IS NULL", params![account, h], |_| Ok(())).optional().map_err(internal)?;
    Ok(found.map(|_| h))
}

/// Use up a code to remove a passkey at once. Codes from the last 24 hours do not count: whoever just made them could
/// otherwise go around the 24 hours that the owner has to stop a removal.
pub(crate) fn use_old_code(c: &Connection, account: &str, code: &str) -> R<()> {
    let h = unused(c, account, code)?.ok_or_else(|| bad("that recovery code is wrong or used up"))?;
    let made: i64 = c.query_row("SELECT created_at FROM recovery_codes WHERE account_id=?1 AND code_hash=?2", params![account, h], |r| r.get(0)).map_err(internal)?;
    if made > now() - LEAVE_SECS {
        return Err(bad("your recovery codes were made less than 24 hours ago, so they cannot remove a passkey at once yet"));
    }
    c.execute("UPDATE recovery_codes SET used_at=?3 WHERE account_id=?1 AND code_hash=?2", params![account, h, now()]).map_err(internal)?;
    Ok(())
}

pub(crate) async fn status(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
    Ok(Json(json!({ "left": codes_left(&c, &account)?, "total": CODES })))
}

/// New codes need a fresh sign-in: with a session alone (a browser left open) someone could make codes of their own.
pub(crate) async fn regenerate(State(st): St, headers: HeaderMap, Json(_r): Json<Value>) -> R<Json<Value>> {
    let account = owner_session_write(&st, &headers, "making new recovery codes")?;
    let (codes, email) = {
        let c = st.db();
        let codes = new_codes(&c, &account)?;
        let email: String = c.query_row("SELECT email FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
        (codes, email)
    };
    let body = "New recovery codes were just made for your Costorah account. The old ones no longer work.\n\nIf this was not you, sign in to Costorah with your passkey and make new codes, and turn the kill switch on.";
    if let Err(e) = st.mailer.send(&st.cfg.mail_from, &email, "New Costorah recovery codes", body) {
        eprintln!("costorah-cloud: could not send the new-codes notice: {e}");
    }
    Ok(Json(json!({ "codes": codes })))
}

/// The address's row in `email_codes` and `email_sends` for recovery, apart from its sign-up row (no address has a
/// colon), so asking for one kind of code never replaces or uses up the other.
fn mail_key(email: &str) -> String {
    format!("recover:{email}")
}

/// Drop waiting codes for an address whose account is being deleted. (Which address was sent a mail is dropped after
/// 24 hours, as for everyone.)
pub(crate) fn forget(c: &Connection, email: &str) -> R<()> {
    c.execute("DELETE FROM email_codes WHERE email IN (?1, ?2, ?3)", params![email, mail_key(email), maillogin::mail_key(email)]).map_err(internal)?;
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct StartReq {
    email: String,
}

/// Send a one-time code to the address. The answer is the same whether or not the address has an account; only an
/// account that has recovery codes left gets a mail. The same volume limits as for sign-up mail apply; an address has
/// its own allowance for each.
pub(crate) async fn start(State(st): St, headers: HeaderMap, Json(r): Json<StartReq>) -> R<Json<Value>> {
    let email = normalize_email(&r.email).ok_or_else(|| bad("that does not look like an e-mail address"))?;
    let (key, from) = (mail_key(&email), st.client(&headers));
    let t = now();
    let code = format!("{:06}", u32::from_be_bytes(rand_bytes::<4>()) % 1_000_000);
    let send = {
        let c = st.db();
        db::sweep(&c, t);
        allow_code(&st, &c, &from, &key, t)?;
        let account: Option<String> = c.query_row("SELECT id FROM accounts WHERE email=?1", [&email], |r| r.get(0)).optional().map_err(internal)?;
        let has_codes = match &account {
            Some(a) => codes_left(&c, a)? > 0,
            None => false,
        };
        count_code(&st, &c, &from, &key, has_codes, t)?;
        // the row exists either way (a hash nobody can match when there is nothing to recover), so the next steps
        // answer the same for every address
        let h = if has_codes { sha(&[b"costorah-recover-code", email.as_bytes(), code.as_bytes()]) } else { vec![0u8; 32] };
        c.execute("INSERT OR REPLACE INTO email_codes (email, code_hash, created_at, expires_at, attempts) VALUES (?1, ?2, ?3, ?4, 0)", params![key, h, t, t + EMAIL_CODE_SECS]).map_err(internal)?;
        has_codes
    };
    if send {
        let sent = st.mailer.send_code(
            &st.cfg.mail_from,
            &email,
            "Your Costorah recovery code",
            &format!("Someone (hopefully you) is recovering your Costorah account. Your code is {code}\n\nIt works for 15 minutes, together with one of your recovery codes. If this was not you, ignore this e-mail: without a recovery code it cannot be used."),
            &code,
        );
        // not in the answer: only an address with an account can get here
        if let Err(e) = sent {
            eprintln!("costorah-cloud: could not send a recovery code: {e}");
        }
    }
    Ok(Json(json!({ "sent": true, "expires_in": EMAIL_CODE_SECS })))
}

#[derive(Deserialize)]
pub(crate) struct VerifyReq {
    email: String,
    code: String,
    recovery_code: String,
}

/// Check the e-mail code and the recovery code, then start making a new passkey. A wrong recovery code counts as a
/// wrong try on the e-mail code, so each e-mail allows 5 guesses and each address 5 e-mails a day. The recovery code
/// is used up only when the new passkey is stored.
pub(crate) async fn verify(State(st): St, Json(r): Json<VerifyReq>) -> R<Json<Value>> {
    let email = normalize_email(&r.email).ok_or_else(|| bad("that does not look like an e-mail address"))?;
    let key = mail_key(&email);
    let code: String = r.code.chars().filter(|c| c.is_ascii_digit()).collect();
    let c = st.db();
    let row: Option<(Vec<u8>, i64)> = c.query_row("SELECT code_hash, attempts FROM email_codes WHERE email=?1 AND expires_at>?2", params![key, now()], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(internal)?;
    let wrong = || bad("the e-mail code or the recovery code is wrong, used up or expired");
    let Some((h, attempts)) = row else { return Err(wrong()) };
    if attempts >= EMAIL_CODE_ATTEMPTS {
        c.execute("DELETE FROM email_codes WHERE email=?1", [&key]).map_err(internal)?;
        return Err(bad("too many wrong tries; ask for a new e-mail code"));
    }
    let account: Option<String> = c.query_row("SELECT id FROM accounts WHERE email=?1", [&email], |r| r.get(0)).optional().map_err(internal)?;
    let ok_mail = ct_eq(&h, &sha(&[b"costorah-recover-code", email.as_bytes(), code.as_bytes()]));
    let used = match (&account, ok_mail) {
        (Some(a), true) => unused(&c, a, &r.recovery_code)?,
        _ => None,
    };
    let (Some(account), Some(code_hash)) = (account, used) else {
        c.execute("UPDATE email_codes SET attempts=attempts+1 WHERE email=?1", [&key]).map_err(internal)?;
        return Err(wrong());
    };
    c.execute("DELETE FROM email_codes WHERE email=?1", [&key]).map_err(internal)?;
    let handle: String = c.query_row("SELECT user_handle FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    let handle = Uuid::parse_str(&handle).unwrap_or_else(|_| Uuid::new_v4());
    let exclude: Vec<CredentialID> = account_passkeys(&c, &account)?.iter().map(|p| p.cred_id().clone()).collect();
    let (ccr, reg) = st.webauthn.start_passkey_registration(handle, &email, &email, Some(exclude)).map_err(internal)?;
    let state = json!({ "reg": reg, "code_hash": b64(&code_hash) });
    let id = save_ceremony(&st, &c, "", "recover", Some(&email), Some(&account), Some(&handle.to_string()), &state)?;
    Ok(Json(json!({ "ceremony": id, "options": ccr })))
}

#[derive(Deserialize)]
pub(crate) struct FinishReq {
    ceremony: String,
    credential: RegisterPublicKeyCredential,
    #[serde(default)]
    name: Option<String>,
    /// keep the passkeys from before; without it they are removed, as one of them may be in someone else's hands
    #[serde(default)]
    keep_passkeys: bool,
}

pub(crate) async fn finish(State(st): St, Json(r): Json<FinishReq>) -> R<Response> {
    let c = st.db();
    let cer = take_ceremony(&c, &r.ceremony, "recover")?;
    let account = cer.account.ok_or_else(|| internal("recover ceremony without account"))?;
    let email = cer.email.unwrap_or_default();
    let state: Value = serde_json::from_str(&cer.state).map_err(internal)?;
    let reg: PasskeyRegistration = serde_json::from_value(state["reg"].clone()).map_err(internal)?;
    let code_hash = state["code_hash"].as_str().and_then(unb64).ok_or_else(|| internal("recover ceremony without code"))?;
    let pk = st.webauthn.finish_passkey_registration(&r.credential, &reg).map_err(|e| bad(&format!("the passkey could not be registered ({e})")))?;
    // the code is used up here, once: two recoveries racing with the same code cannot both finish
    let n = c.execute("UPDATE recovery_codes SET used_at=?1 WHERE account_id=?2 AND code_hash=?3 AND used_at IS NULL", params![now(), account, code_hash]).map_err(internal)?;
    if n != 1 {
        return Err(bad("this recovery code was already used; start again with another one"));
    }
    let name = passkey_name(r.name.as_deref());
    let removed = if r.keep_passkeys { 0 } else { c.execute("DELETE FROM passkeys WHERE account_id=?1", [&account]).map_err(internal)? };
    store_passkey(&c, &account, &pk, &name, &r.credential)?;
    c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id=?1", [&account]).map_err(internal)?;
    // whoever was signed in before (perhaps the person who took the passkey) is signed out
    c.execute("DELETE FROM sessions WHERE account_id=?1", [&account]).map_err(internal)?;
    let cookie = start_session(&st, &c, &account)?;
    let left = codes_left(&c, &account)?;
    drop(c);
    st.bump();
    let old = if r.keep_passkeys { "Your older passkeys still work.".to_string() } else { format!("Passkeys removed: {removed}. They no longer sign in or approve anything.") };
    let body = format!(
        "Your Costorah account was just recovered with a recovery code, and a new passkey named \"{name}\" was added. {old} Every other browser was signed out. {left} recovery codes are left.\n\nYour laptops will not accept approvals from the new passkey until you confirm it on each laptop (aineb-agent approvers).\n\nIf this was not you, someone has one of your recovery codes and access to this mailbox: change your e-mail password at once, then recover the account yourself with another recovery code, make new recovery codes and turn the kill switch on."
    );
    if let Err(e) = st.mailer.send(&st.cfg.mail_from, &email, "Your Costorah account was recovered", &body) {
        eprintln!("costorah-cloud: could not send the recovery notice: {e}");
    }
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true, "email": email, "codes_left": left, "passkeys_removed": removed }))).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_look_right_and_read_back() {
        let c = new_code();
        assert_eq!(c.len(), 19);
        assert!(c.chars().all(|ch| ch == '-' || ALPHABET.contains(&(ch as u8))), "{c}");
        assert_ne!(new_code(), new_code());
        assert_eq!(normalize("abcd-efgh-jk0o-1il9"), "ABCDEFGHJK001119");
        assert_eq!(code_hash("acc", "ABCD-EFGH"), code_hash("acc", " abcd efgh "));
        assert_ne!(code_hash("acc", "ABCD-EFGH"), code_hash("acc2", "ABCD-EFGH"));
    }
}
