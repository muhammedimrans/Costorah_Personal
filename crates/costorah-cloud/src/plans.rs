//! What an account may use now, when this server has plans (`COSTORAH_PLANS=on`, or Stripe settings).
//!
//! Three things can lift an account above Free, and the best of them counts:
//!   paid    a subscription (`billing.rs`)
//!   key     a plan key made on the server with `costorah-cloud key create`, or `costorah-cloud account plan`
//!   trial   Pro for `COSTORAH_TRIAL_DAYS` days (7) after signing up. Accounts from before the plans were switched on
//!           get the same days from that moment
//! After that an account is on Free: the protection on its laptops, laptops already connected and the remote kill
//! switch stay. Two mails say so: one to the earlier accounts when their days begin, one to everybody when they end.
//!
//! A plan key is an invite code that also carries a plan. Only its SHA-256 is stored, each account can use one key once,
//! and a stopped key gives nothing new (`account plan EMAIL none` takes a plan back).

use super::*;
use crate::billing::Plan;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS settings (
  name          TEXT PRIMARY KEY,
  value         INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS key_uses (
  code_hash     BLOB NOT NULL,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  used_at       INTEGER NOT NULL,
  PRIMARY KEY (code_hash, account_id)
);
"#;

/// Columns added to older databases. grant_mail 0: tell the person when the grant ends; trial_mail 1: told that the
/// days began, 2: done.
pub const COLUMNS: &[(&str, &str)] = &[
    ("accounts", "grant_plan TEXT"),
    ("accounts", "grant_until INTEGER"),
    ("accounts", "grant_mail INTEGER NOT NULL DEFAULT 1"),
    ("accounts", "trial_mail INTEGER NOT NULL DEFAULT 0"),
    ("invites", "plan TEXT"),
    ("invites", "plan_days INTEGER"),
    ("ceremonies", "grant_plan TEXT"),
    ("ceremonies", "grant_days INTEGER"),
    ("ceremonies", "grant_code BLOB"),
];

pub const DAY: i64 = 86400;
pub const TRIAL_DAYS: i64 = 7;
/// Mails sent in one round (one a minute).
const MAILS: usize = 20;

/// The plans are on at this server.
#[derive(Debug, Clone, Copy)]
pub struct Plans {
    pub since: i64,
    pub trial_days: i64,
}

/// Switch the plans on, or off again. The first start with them begins everybody's free days.
pub fn switch(c: &Connection, trial_days: Option<i64>, t: i64) -> Result<Option<Plans>, String> {
    let e = |e: rusqlite::Error| e.to_string();
    let Some(trial_days) = trial_days else {
        c.execute("DELETE FROM settings WHERE name='plans_since'", []).map_err(e)?;
        return Ok(None);
    };
    if !(0..=90).contains(&trial_days) {
        return Err("COSTORAH_TRIAL_DAYS must be 0 to 90".into());
    }
    if c.execute("INSERT OR IGNORE INTO settings (name, value) VALUES ('plans_since', ?1)", [t]).map_err(e)? == 1 {
        c.execute("UPDATE accounts SET trial_mail=0", []).map_err(e)?;
    }
    let since = c.query_row("SELECT value FROM settings WHERE name='plans_since'", [], |r| r.get(0)).map_err(e)?;
    Ok(Some(Plans { since, trial_days }))
}

/// A plan from a key: for good when there are no days.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub plan: Plan,
    pub days: Option<i64>,
}

pub fn grantable(s: &str) -> Option<Plan> {
    if s == "unlimited" {
        return Some(Plan::Unlimited);
    }
    Plan::parse(s).filter(|p| *p != Plan::Free)
}

/// The plan an account is on, why, and until when (None: no end known).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub plan: Plan,
    pub why: &'static str,
    pub until: Option<i64>,
}

pub fn standing(plans: Option<Plans>, c: &Connection, account: &str, t: i64) -> rusqlite::Result<Standing> {
    let Some(plans) = plans else { return Ok(Standing { plan: Plan::Unlimited, why: "off", until: None }) };
    let free = Standing { plan: Plan::Free, why: "free", until: None };
    let row = c
        .query_row("SELECT plan, plan_until, grant_plan, grant_until, created_at FROM accounts WHERE id=?1", [account], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<i64>>(3)?, r.get::<_, i64>(4)?))
        })
        .optional()?;
    let Some((paid, paid_until, grant, grant_until, created)) = row else { return Ok(free) };
    let mut best = free;
    let mut offer = |plan: Plan, why: &'static str, until: Option<i64>| {
        if plan > best.plan {
            best = Standing { plan, why, until };
        }
    };
    offer(Plan::parse(&paid).unwrap_or(Plan::Free), "paid", paid_until);
    if grant_until.is_none_or(|u| u > t) {
        offer(grant.as_deref().and_then(grantable).unwrap_or(Plan::Free), "key", grant_until);
    }
    let trial = trial_end(plans, created);
    if trial > t {
        offer(Plan::Pro, "trial", Some(trial));
    }
    Ok(best)
}

fn trial_end(p: Plans, created: i64) -> i64 {
    created.max(p.since) + p.trial_days * DAY
}

/// Give an account the plan of a key. The same plan again adds its days; a smaller one than it has is refused.
pub fn give(c: &Connection, account: &str, g: &Grant, t: i64) -> R<()> {
    let (old, until): (Option<String>, Option<i64>) = c.query_row("SELECT grant_plan, grant_until FROM accounts WHERE id=?1", [account], |r| Ok((r.get(0)?, r.get(1)?))).map_err(internal)?;
    let old = old.as_deref().and_then(grantable).filter(|_| until.is_none_or(|u| u > t));
    let mut from = t;
    if let Some(old) = old {
        if old > g.plan || (old == g.plan && until.is_none()) {
            return Err(bad("your account already has this plan or a bigger one"));
        }
        if old == g.plan {
            from = until.unwrap_or(t);
        }
    }
    set(c, account, Some(g), from).map_err(internal)
}

/// Set or take away what a key gave, whatever was there.
fn set(c: &Connection, account: &str, g: Option<&Grant>, from: i64) -> rusqlite::Result<()> {
    let until = g.and_then(|g| g.days).map(|d| from + d * DAY);
    c.execute("UPDATE accounts SET grant_plan=?1, grant_until=?2, grant_mail=?3 WHERE id=?4", params![g.map(|g| g.plan.name()), until, until.is_none(), account]).map(|_| ())
}

// ---------- the operator's commands ----------

/// `account plan EMAIL PLAN|none`
pub fn set_for_email(c: &Connection, email: &str, g: Option<&Grant>, t: i64) -> Result<(), String> {
    let email = normalize_email(email).ok_or("that does not look like an e-mail address")?;
    let id: Option<String> = c.query_row("SELECT id FROM accounts WHERE email=?1", [&email], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    set(c, &id.ok_or("no account with this address")?, g, t).map_err(|e| e.to_string())
}

/// `account codes EMAIL`: ten new recovery codes for somebody who lost every passkey and every code.
pub fn codes_for_email(c: &Connection, email: &str) -> Result<Vec<String>, String> {
    let email = normalize_email(email).ok_or("that does not look like an e-mail address")?;
    let id: Option<String> = c.query_row("SELECT id FROM accounts WHERE email=?1", [&email], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    recovery::new_codes(c, &id.ok_or("no account with this address")?).map_err(|e| e.1)
}

// ---------- using a key in an account ----------

#[derive(Deserialize)]
struct KeyReq {
    key: String,
}

async fn redeem(State(st): St, headers: HeaderMap, Json(r): Json<KeyReq>) -> R<Json<Value>> {
    let account = session_write(&st, &headers)?;
    let t = now();
    let mut c = st.db();
    // all or nothing: a key that gives nothing is not used up
    let tx = c.transaction().map_err(internal)?;
    let wrong = || bad("that key is wrong, used up or expired");
    let (hash, grant) = beta::take(&tx, &r.key, t)?.ok_or_else(wrong)?;
    let grant = grant.ok_or_else(|| bad("this is an invite code for a new account; it does not carry a plan"))?;
    note_use(&tx, &hash, &account, t)?;
    give(&tx, &account, &grant, t)?;
    tx.commit().map_err(internal)?;
    drop(c);
    st.bump();
    Ok(Json(json!({ "ok": true, "plan": grant.plan.name() })))
}

pub fn note_use(c: &Connection, hash: &[u8], account: &str, t: i64) -> R<()> {
    if c.execute("INSERT OR IGNORE INTO key_uses (code_hash, account_id, used_at) VALUES (?1, ?2, ?3)", params![hash, account, t]).map_err(internal)? == 0 {
        return Err(bad("your account has used this key already"));
    }
    Ok(())
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/v1/billing/key", post(redeem))
}

// ---------- the mails ----------

/// The date in UTC, as in "5 January 2027".
fn day(t: i64) -> String {
    const M: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    // days since 1970 to a civil date (Howard Hinnant's algorithm)
    let z = t.div_euclid(DAY) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{d} {} {}", M[(m - 1) as usize], yoe + era * 400 + i64::from(m <= 2))
}

const KEEPS: &str = "Costorah keeps protecting your laptops. All checks, undo, your rules on the web and the remote kill switch stay, and laptops you have connected stay connected. Without Pro there are no approvals on your phone (questions appear on the laptop instead), and you cannot add more laptops than Free allows.";

/// Send the mails that are due. Called once a minute; a mail that cannot be handed over is tried again next time.
pub fn mails(st: &AppState, t: i64) -> usize {
    let Some(p) = st.plans else { return 0 };
    let account_page = format!("{}/#/account", st.origin_str());
    // (account, address, subject, text, what to note when it is sent); no subject: only note it
    let mut due: Vec<(String, String, Option<&'static str>, String, &'static str)> = vec![];
    {
        let c = st.db();
        let find = |sql: &str, a: i64, b: i64| -> rusqlite::Result<Vec<(String, String, i64)>> {
            let mut q = c.prepare(&format!("{sql} ORDER BY created_at LIMIT {MAILS}"))?;
            let rows = q.query_map(params![a, b], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect();
            rows
        };
        let on_free = |id: &str| standing(st.plans, &c, id, t).map(|s| s.plan == Plan::Free).unwrap_or(false);
        let length = p.trial_days * DAY;
        if p.trial_days > 0 {
            if p.since + length > t {
                for (id, to, _) in find("SELECT id, email, created_at FROM accounts WHERE trial_mail=0 AND created_at<?1 AND ?2=?2", p.since, 0).unwrap_or_default() {
                    let text = format!("Costorah now has plans. Thank you for trying it early.\n\nYou have everything in Pro free of charge until {}. After that your account moves to Free, unless you choose a plan. Nothing is charged by itself.\n\n{KEEPS}\n\nYour account: {account_page}", day(p.since + length));
                    due.push((id, to, Some("Your free Pro days have started"), text, "trial_mail=1"));
                }
            }
            for (id, to, _) in find("SELECT id, email, created_at FROM accounts WHERE trial_mail<2 AND MAX(created_at, ?1)<=?2", p.since, t - length).unwrap_or_default() {
                let text = format!("Your {} free days of Costorah Pro are over, and your account is on Free now. Nothing was charged.\n\n{KEEPS}\n\nTo go on with Pro, choose a plan: {account_page}", p.trial_days);
                let tell = on_free(&id);
                due.push((id, to, tell.then_some("Your free Pro days are over"), text, "trial_mail=2"));
            }
        }
        for (id, to, _) in find("SELECT id, email, created_at FROM accounts WHERE grant_mail=0 AND grant_until<=?1 AND ?2=?2", t, 0).unwrap_or_default() {
            let text = format!("Your Costorah plan has ended, and your account is on Free now.\n\n{KEEPS}\n\nTo go on, choose a plan: {account_page}");
            let tell = on_free(&id);
            due.push((id, to, tell.then_some("Your Costorah plan has ended"), text, "grant_mail=1"));
        }
    }
    let mut sent = 0;
    for (id, to, subject, text, note) in due {
        if let Some(subject) = subject {
            if let Err(e) = st.mailer.send(&st.cfg.mail_from, &to, subject, &text) {
                eprintln!("costorah-cloud: a mail about a plan has to wait: {e}");
                break;
            }
            sent += 1;
        }
        if let Err(e) = st.db().execute(&format!("UPDATE accounts SET {note} WHERE id=?1"), [&id]) {
            // without the note the same mail would go out every minute
            eprintln!("costorah-cloud: could not note a mail: {e}");
            break;
        }
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(day(0), "1 January 1970");
        assert_eq!(day(951_782_400), "29 February 2000");
        assert_eq!(day(1_798_675_200), "31 December 2026");
        assert_eq!(day(1_798_761_600), "1 January 2027");
    }

    #[test]
    fn the_best_of_paid_key_and_trial_counts() {
        let c = db::open(":memory:").unwrap();
        let t = 2_000_000_000;
        c.execute("INSERT INTO accounts (id, email, user_handle, created_at) VALUES ('old','old@x.y','',?1), ('new','new@x.y','',?2)", [t - 90 * DAY, t + DAY]).unwrap();
        assert_eq!(standing(None, &c, "old", t).unwrap().plan, Plan::Unlimited, "no plans on this server");
        let p = switch(&c, Some(7), t).unwrap();
        // a restart does not start the days again
        assert_eq!(switch(&c, Some(7), t + 5 * DAY).unwrap().unwrap().since, t);
        let at = |id: &str, d: i64| {
            let s = standing(p, &c, id, t + d * DAY).unwrap();
            (s.plan, s.why)
        };
        assert_eq!((at("old", 6), at("old", 7)), ((Plan::Pro, "trial"), (Plan::Free, "free")));
        assert_eq!((at("new", 7), at("new", 8)), ((Plan::Pro, "trial"), (Plan::Free, "free")));
        let g = |plan, days| Grant { plan, days };
        give(&c, "old", &g(Plan::Pro, Some(30)), t).unwrap();
        give(&c, "old", &g(Plan::Pro, Some(30)), t + DAY).unwrap();
        assert_eq!((at("old", 59), at("old", 60)), ((Plan::Pro, "key"), (Plan::Free, "free")), "the same plan again adds its days");
        give(&c, "old", &g(Plan::Unlimited, None), t).unwrap();
        assert_eq!(at("old", 5000), (Plan::Unlimited, "key"));
        assert!(give(&c, "old", &g(Plan::Pro, Some(30)), t).is_err() && give(&c, "old", &g(Plan::Unlimited, Some(5)), t).is_err(), "never less than before");
        c.execute("UPDATE accounts SET plan='power' WHERE id='new'", []).unwrap();
        assert_eq!(at("new", 3), (Plan::Power, "paid"));
        set_for_email(&c, "OLD@x.y", None, t).unwrap();
        assert_eq!(at("old", 9).0, Plan::Free);
        assert!(set_for_email(&c, "nobody@x.y", None, t).is_err());
        assert!(switch(&c, Some(91), t).is_err());
        assert!(grantable("free").is_none() && grantable("gold").is_none() && grantable("unlimited").is_some());
    }
}
