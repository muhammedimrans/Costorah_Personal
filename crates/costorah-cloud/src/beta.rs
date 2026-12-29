//! Phase 6: private beta and open sign-up.
//!
//! `COSTORAH_SIGNUP` sets who may make an account: `open` (anyone, the default for a self-hosted cloud), `invite`
//! (an invite code is needed: the private beta) or `closed` (nobody new; existing accounts keep working). Invite codes
//! are made on the server with `costorah-cloud invite create`; only their SHA-256 is stored, with a number of uses and
//! an expiry. `costorah-cloud stats` prints counts for watching the beta (accounts, active laptops, plans, phone
//! approvals). Nothing in either touches what people's agents do; the cloud never has that.

use crate::plans::Grant;
use crate::{internal, now, sha, ApiError, AppState, R};
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signup {
    Open,
    Invite,
    Closed,
}

impl Signup {
    pub fn parse(s: &str) -> Option<Signup> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Some(Signup::Open),
            "invite" | "invite-only" | "beta" => Some(Signup::Invite),
            "closed" => Some(Signup::Closed),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Signup::Open => "open",
            Signup::Invite => "invite",
            Signup::Closed => "closed",
        }
    }
}

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS invites (
  code_hash   BLOB PRIMARY KEY,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  uses_left   INTEGER NOT NULL,
  used        INTEGER NOT NULL DEFAULT 0,
  note        TEXT NOT NULL DEFAULT ''
);
"#;

/// Crockford base32 without I, L, O, U, so a code read aloud or typed from a screenshot comes out right.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A new code like `CST-7K2M-9QXD-4FTB` (60 random bits).
pub fn new_code() -> String {
    let b = crate::rand_bytes::<8>();
    let mut n = u64::from_be_bytes(b);
    let mut chars = vec![];
    for _ in 0..12 {
        chars.push(ALPHABET[(n & 31) as usize] as char);
        n >>= 5;
    }
    let s: String = chars.into_iter().collect();
    format!("CST-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12])
}

/// What was typed, in the stored form: upper case, no dashes or spaces, the usual look-alikes mapped, no prefix.
pub fn normalize(s: &str) -> String {
    let up: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    up.strip_prefix("CST").map(str::to_string).unwrap_or(up)
}

fn hash(code: &str) -> Vec<u8> {
    sha(&[b"costorah-invite", normalize(code).as_bytes()])
}

fn short_id(h: &[u8]) -> String {
    aineb_core::canary::hex(&h[..4])
}

/// Make `count` codes, each good for `uses` sign-ups within `days` days. Returns the codes (shown once).
pub fn create(c: &Connection, count: u32, uses: u32, days: u32, note: &str, t: i64) -> Result<Vec<String>, String> {
    create_with(c, count, uses, days, note, None, t)
}

/// The same, with a plan for every account that uses the code: a plan key.
pub fn create_with(c: &Connection, count: u32, uses: u32, days: u32, note: &str, grant: Option<&Grant>, t: i64) -> Result<Vec<String>, String> {
    if grant.and_then(|g| g.days).is_some_and(|d| !(1..=3650).contains(&d)) {
        return Err("a plan can last 1-3650 days".into());
    }
    if count == 0 || count > 1000 || uses == 0 || uses > 10_000 || days == 0 || days > 3650 {
        return Err("count 1-1000, uses 1-10000, days 1-3650".into());
    }
    let note: String = note.chars().filter(|c| !c.is_control()).take(120).collect();
    let mut out = vec![];
    for _ in 0..count {
        let code = new_code();
        c.execute(
            "INSERT INTO invites (code_hash, created_at, expires_at, uses_left, note, plan, plan_days) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![hash(&code), t, t + i64::from(days) * 86400, uses, note, grant.map(|g| g.plan.name()), grant.and_then(|g| g.days)],
        )
        .map_err(|e| e.to_string())?;
        out.push(code);
    }
    Ok(out)
}

pub fn list(c: &Connection, t: i64) -> Result<Vec<Value>, String> {
    let mut q = c.prepare("SELECT code_hash, created_at, expires_at, uses_left, used, note, plan, plan_days FROM invites ORDER BY created_at, code_hash").map_err(|e| e.to_string())?;
    let rows = q
        .query_map([], |r| {
            let h: Vec<u8> = r.get(0)?;
            let exp: i64 = r.get(2)?;
            let left: i64 = r.get(3)?;
            Ok(json!({ "id": short_id(&h), "created_at": r.get::<_, i64>(1)?, "expires_at": exp, "uses_left": left, "used": r.get::<_, i64>(4)?,
                "note": r.get::<_, String>(5)?, "plan": r.get::<_, Option<String>>(6)?, "plan_days": r.get::<_, Option<i64>>(7)?, "active": left > 0 && exp > t }))
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

/// Stop a code from working: by the code itself, or by the id that `list` shows.
pub fn revoke(c: &Connection, which: &str) -> Result<usize, String> {
    let w = which.trim();
    let by_id = w.len() == 8 && w.bytes().all(|b| b.is_ascii_hexdigit());
    if by_id {
        let mut q = c.prepare("SELECT code_hash FROM invites").map_err(|e| e.to_string())?;
        let hs: Vec<Vec<u8>> = q.query_map([], |r| r.get(0)).map_err(|e| e.to_string())?.filter_map(Result::ok).filter(|h: &Vec<u8>| short_id(h) == w.to_ascii_lowercase()).collect();
        let mut n = 0;
        for h in hs {
            n += c.execute("UPDATE invites SET uses_left=0 WHERE code_hash=?1", [h]).map_err(|e| e.to_string())?;
        }
        return Ok(n);
    }
    c.execute("UPDATE invites SET uses_left=0 WHERE code_hash=?1", [hash(w)]).map_err(|e| e.to_string())
}

pub fn valid(c: &Connection, code: &str, t: i64) -> R<bool> {
    if normalize(code).len() != 12 {
        return Ok(false);
    }
    c.query_row("SELECT 1 FROM invites WHERE code_hash=?1 AND uses_left>0 AND expires_at>?2", params![hash(code), t], |_| Ok(())).optional().map_err(internal).map(|o| o.is_some())
}

/// Use up one sign-up of the code (atomically; false when it has none left or has expired).
pub fn consume(c: &Connection, code: &str, t: i64) -> R<bool> {
    if normalize(code).len() != 12 {
        return Ok(false);
    }
    let n = c.execute("UPDATE invites SET uses_left=uses_left-1, used=used+1 WHERE code_hash=?1 AND uses_left>0 AND expires_at>?2", params![hash(code), t]).map_err(internal)?;
    Ok(n == 1)
}

/// Use up one use of a code, and say what it gives: its stored hash, and the plan if it is a plan key.
pub fn take(c: &Connection, code: &str, t: i64) -> R<Option<(Vec<u8>, Option<Grant>)>> {
    if !consume(c, code, t)? {
        return Ok(None);
    }
    let h = hash(code);
    let (plan, days): (Option<String>, Option<i64>) = c.query_row("SELECT plan, plan_days FROM invites WHERE code_hash=?1", [&h], |r| Ok((r.get(0)?, r.get(1)?))).map_err(internal)?;
    Ok(Some((h, plan.as_deref().and_then(crate::plans::grantable).map(|plan| Grant { plan, days }))))
}

pub fn need_invite() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "Costorah is in private beta, so sign-up needs an invite code.".into())
}
pub fn closed() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "Sign-up is closed for now. If you have an account, sign in.".into())
}

/// Gate for the first sign-up step.
pub fn check_signup(st: &AppState, c: &Connection, invite: Option<&str>) -> R<()> {
    match st.signup {
        Signup::Open => Ok(()),
        Signup::Closed => Err(closed()),
        Signup::Invite => match invite {
            Some(code) if valid(c, code, now())? => Ok(()),
            Some(_) => Err(ApiError(StatusCode::FORBIDDEN, "That invite code is wrong, used up or expired.".into())),
            None => Err(need_invite()),
        },
    }
}

/// Counts for watching the beta. Only aggregates; no e-mail addresses.
pub fn stats(c: &Connection, t: i64) -> Result<Value, String> {
    let n = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<i64, String> { c.query_row(sql, p, |r| r.get(0)).map_err(|e| e.to_string()) };
    let week = t - 7 * 86400;
    let mut plans = serde_json::Map::new();
    {
        let mut q = c.prepare("SELECT plan, COUNT(*) FROM accounts GROUP BY plan ORDER BY plan").map_err(|e| e.to_string())?;
        for r in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).map_err(|e| e.to_string())? {
            let (p, k) = r.map_err(|e| e.to_string())?;
            plans.insert(p, json!(k));
        }
    }
    Ok(json!({
        "accounts": n("SELECT COUNT(*) FROM accounts", &[])?,
        "accounts_new_7d": n("SELECT COUNT(*) FROM accounts WHERE created_at>?1", &[&week])?,
        "accounts_with_a_laptop": n("SELECT COUNT(DISTINCT account_id) FROM devices", &[])?,
        "laptops": n("SELECT COUNT(*) FROM devices", &[])?,
        "laptops_seen_7d": n("SELECT COUNT(*) FROM devices WHERE last_seen>?1", &[&week])?,
        "plans": plans,
        "with_a_plan_key": n("SELECT COUNT(*) FROM accounts WHERE grant_plan IS NOT NULL AND (grant_until IS NULL OR grant_until>?1)", &[&t])?,
        "phone_approvals_7d": n("SELECT COUNT(*) FROM approvals WHERE created_at>?1", &[&week])?,
        "phone_approvals_answered_7d": n("SELECT COUNT(*) FROM approvals WHERE created_at>?1 AND status IN ('approved','denied')", &[&week])?,
        "invites_active": n("SELECT COUNT(*) FROM invites WHERE uses_left>0 AND expires_at>?1", &[&t])?,
        "invites_used": n("SELECT COALESCE(SUM(used),0) FROM invites", &[])?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_survive_retyping() {
        let c = new_code();
        assert!(c.starts_with("CST-") && c.len() == 18, "{c}");
        assert_eq!(normalize(&c).len(), 12);
        assert_eq!(normalize(&c.to_lowercase().replace('-', " ")), normalize(&c));
        assert_eq!(normalize("cst-0O1I-L000-0000"), "001110000000");
        assert_ne!(new_code(), new_code());
    }

    #[test]
    fn create_use_revoke() {
        let db = crate::db::open(":memory:").unwrap();
        let t = 1_000_000;
        let codes = create(&db, 2, 2, 7, "first wave", t).unwrap();
        assert!(create(&db, 0, 1, 1, "", t).is_err());
        let a = &codes[0];
        assert!(valid(&db, a, t).unwrap());
        assert!(valid(&db, &a.to_lowercase(), t).unwrap());
        assert!(!valid(&db, "CST-0000-0000-0000", t).unwrap());
        assert!(!valid(&db, "short", t).unwrap());
        assert!(consume(&db, a, t).unwrap());
        assert!(consume(&db, a, t).unwrap());
        assert!(!consume(&db, a, t).unwrap(), "two uses only");
        assert!(!valid(&db, &codes[1], t + 8 * 86400).unwrap(), "expired");
        let l = list(&db, t).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l.iter().filter(|x| x["active"] == true).count(), 1);
        let id = l.iter().find(|x| x["active"] == true).unwrap()["id"].as_str().unwrap().to_string();
        assert_eq!(revoke(&db, &id).unwrap(), 1);
        assert!(!valid(&db, &codes[1], t).unwrap());
        let s = stats(&db, t).unwrap();
        assert_eq!((s["invites_used"].as_i64(), s["invites_active"].as_i64(), s["accounts"].as_i64()), (Some(2), Some(0), Some(0)));
        assert_eq!(Signup::parse("Invite"), Some(Signup::Invite));
        assert_eq!(Signup::parse("maybe"), None);
    }
}
