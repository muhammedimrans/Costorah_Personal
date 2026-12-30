//! The cloud's SQLite store. What it holds is the whole of what Costorah keeps about a person in the cloud:
//!
//!   accounts       e-mail, a random user handle for passkeys, the rules set on the web (signed when sent)
//!   passkeys       passkey public keys and their counters (no private key ever reaches the cloud)
//!   devices        each laptop's Ed25519 public key, its name and platform, last seen
//!   email_codes    pending sign-up and recovery codes, hashed, 15 minutes
//!   email_sends    which address was sent a code or asked for one, 24 hours (for the limits)
//!   sessions       web sign-in sessions, hashed tokens
//!   ceremonies     in-flight passkey ceremonies (server-side state, 5 minutes), with a scrambled client address
//!   device_codes   pending `aineb-agent login` requests (RFC 8628 device grant), 10 minutes
//!   nonces         recently used request nonces of signed device requests (replay guard), 10 minutes
//!   approvals      phone approval requests: the tool and a short summary, encrypted by the laptop (`sealed.rs`; laptops
//!                  before v0.1.6 send them readable), a hash and the answer, 30 days
//!   undo_files     names of deleted files that a laptop can put back (project folder, file, agent: encrypted the same
//!                  way; time), 8 days
//!   readers        public keys of the browsers that may read them, each signed for by a passkey
//!   seal_wraps     a laptop's phone key, encrypted for one of those browsers
//!   undo_asks      which of them the person asked for, with the passkey's signature, until the laptop answered (1 day)
//!   kill_state     the remote kill switch, signed
//!   push_subs      Web Push addresses of the person's phones
//!   invites        beta invite codes, hashed, with uses left and an expiry (Phase 6)
//!   recovery_codes account recovery codes, hashed (SHA-256 with the account id), and when each was used
//!   stripe_events  ids of Stripe webhook events already handled, 30 days (accounts also hold the plan and the
//!                  Stripe customer and subscription ids; card details never reach this server)
//!
//! No prompt, content of a file, tool input or output, or audit record is ever stored here.

use rusqlite::Connection;

pub const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS accounts (
  id            TEXT PRIMARY KEY,
  email         TEXT NOT NULL UNIQUE,
  user_handle   TEXT NOT NULL DEFAULT '',
  created_at    INTEGER NOT NULL,
  policy_json   TEXT NOT NULL DEFAULT '{"rules":[],"limits":[]}',
  policy_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS passkeys (
  cred_id       BLOB PRIMARY KEY,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  passkey_json  TEXT NOT NULL,
  name          TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  last_used     INTEGER
);
CREATE TABLE IF NOT EXISTS devices (
  id            TEXT PRIMARY KEY,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  pubkey        BLOB NOT NULL UNIQUE,
  name          TEXT NOT NULL,
  platform      TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  last_seen     INTEGER,
  paused        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS email_codes (
  email         TEXT PRIMARY KEY,
  code_hash     BLOB NOT NULL,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  attempts      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS email_sends (
  email         TEXT NOT NULL,
  sent_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS email_sends_email ON email_sends (email, sent_at);
CREATE INDEX IF NOT EXISTS email_sends_time ON email_sends (sent_at);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash    BLOB PRIMARY KEY,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ceremonies (
  id            TEXT PRIMARY KEY,
  kind          TEXT NOT NULL,
  email         TEXT,
  account_id    TEXT,
  user_handle   TEXT,
  state_json    TEXT NOT NULL,
  expires_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_codes (
  device_code_hash BLOB PRIMARY KEY,
  user_code     TEXT NOT NULL UNIQUE,
  pubkey        BLOB NOT NULL,
  name          TEXT NOT NULL,
  platform      TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  status        TEXT NOT NULL DEFAULT 'pending',
  account_id    TEXT,
  last_poll     INTEGER NOT NULL DEFAULT 0,
  attempts      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS nonces (
  device_id     TEXT NOT NULL,
  nonce         TEXT NOT NULL,
  expires_at    INTEGER NOT NULL,
  PRIMARY KEY (device_id, nonce)
);
-- Phase 4: phone approvals (summary and hash only), the remote kill switch, Web Push subscriptions
CREATE TABLE IF NOT EXISTS approvals (
  id            TEXT PRIMARY KEY,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id     TEXT NOT NULL,
  tool          TEXT NOT NULL,
  summary       TEXT NOT NULL,
  action_hash   TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  status        TEXT NOT NULL DEFAULT 'pending',
  decided_at    INTEGER,
  assertion_json TEXT,
  cred_id       TEXT
);
CREATE INDEX IF NOT EXISTS approvals_account ON approvals(account_id, created_at);
CREATE TABLE IF NOT EXISTS undo_files (
  device_id     TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  offer         TEXT NOT NULL,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  file          TEXT NOT NULL,
  project       TEXT NOT NULL,
  agent         TEXT NOT NULL,
  ts            INTEGER NOT NULL,
  added_at      INTEGER NOT NULL,
  news          INTEGER NOT NULL DEFAULT 0,
  listed        INTEGER NOT NULL DEFAULT 1,
  state         TEXT NOT NULL DEFAULT 'offered',
  why           TEXT NOT NULL DEFAULT '',
  answered_at   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (device_id, offer)
);
CREATE TABLE IF NOT EXISTS undo_asks (
  id            TEXT PRIMARY KEY,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  device_id     TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  asked_at      INTEGER NOT NULL,
  offers_json   TEXT NOT NULL,
  assertion_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS readers (
  id            TEXT NOT NULL,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  key           TEXT NOT NULL,
  name          TEXT NOT NULL,
  cred_id       TEXT NOT NULL,
  assertion_json TEXT NOT NULL,
  -- the sign-in this browser uses now: signed out, it reads nothing new
  session       BLOB NOT NULL,
  created_at    INTEGER NOT NULL,
  PRIMARY KEY (account_id, id)
);
CREATE TABLE IF NOT EXISTS seal_wraps (
  device_id     TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  no            INTEGER NOT NULL,
  reader        TEXT NOT NULL,
  enc           TEXT NOT NULL,
  ct            TEXT NOT NULL,
  at            INTEGER NOT NULL,
  PRIMARY KEY (device_id, no, reader)
);
CREATE TABLE IF NOT EXISTS kill_state (
  account_id    TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL,
  on_           INTEGER NOT NULL,
  issued_at     INTEGER NOT NULL,
  signed_json   TEXT NOT NULL,
  assertion_json TEXT
);
CREATE TABLE IF NOT EXISTS push_subs (
  endpoint      TEXT PRIMARY KEY,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created_at    INTEGER NOT NULL,
  failures      INTEGER NOT NULL DEFAULT 0
);
-- Phase 5: Stripe webhook events already handled (Stripe retries)
CREATE TABLE IF NOT EXISTS stripe_events (
  id            TEXT PRIMARY KEY,
  received_at   INTEGER NOT NULL
);
"#;

/// Approval summaries are kept this long, for the history on the web.
pub const APPROVAL_KEEP_SECS: i64 = 30 * 86400;

pub fn open(path: &str) -> Result<Connection, String> {
    let c = if path == ":memory:" { Connection::open_in_memory() } else { Connection::open(path) }.map_err(|e| format!("open {path}: {e}"))?;
    c.execute_batch("PRAGMA journal_mode = WAL;").ok();
    c.execute_batch(SCHEMA).map_err(|e| format!("schema: {e}"))?;
    c.execute_batch(crate::beta::SCHEMA).map_err(|e| format!("schema: {e}"))?;
    c.execute_batch(crate::plans::SCHEMA).map_err(|e| format!("schema: {e}"))?;
    c.execute_batch(crate::recovery::SCHEMA).map_err(|e| format!("schema: {e}"))?;
    // the server and `costorah-cloud invite ...` may use the file at the same time
    let _ = c.busy_timeout(std::time::Duration::from_secs(5));
    // Phase 4 column on a Phase 3 database (fails harmlessly when it is already there)
    let _ = c.execute_batch("ALTER TABLE passkeys ADD COLUMN approver_json TEXT;");
    // was a mail really sent (all rows from before were), and which client started a passkey ceremony
    let _ = c.execute_batch("ALTER TABLE email_sends ADD COLUMN mailed INTEGER NOT NULL DEFAULT 1;");
    let _ = c.execute_batch("ALTER TABLE ceremonies ADD COLUMN client TEXT NOT NULL DEFAULT '';");
    // Phase 5 columns; stripe_event_at: when the last applied subscription event was made; stripe_ended: the
    // subscription that ended last, whose late events count for nothing (CP-40)
    for col in ["plan TEXT NOT NULL DEFAULT 'free'", "plan_status TEXT", "plan_until INTEGER", "stripe_customer TEXT", "stripe_sub TEXT", "stripe_event_at INTEGER NOT NULL DEFAULT 0", "stripe_ended TEXT"] {
        let _ = c.execute_batch(&format!("ALTER TABLE accounts ADD COLUMN {col};"));
    }
    for (table, col) in crate::plans::COLUMNS {
        let _ = c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col};"));
    }
    // signing in with a code by e-mail (maillogin.rs), and where each passkey lives (a hint for the browser)
    for (table, col) in [("sessions", "by_mail INTEGER NOT NULL DEFAULT 0"), ("accounts", "mail_login INTEGER NOT NULL DEFAULT 1"), ("passkeys", "transports TEXT NOT NULL DEFAULT ''"), ("passkeys", "wait_until INTEGER NOT NULL DEFAULT 0"), ("passkeys", "mailed INTEGER NOT NULL DEFAULT 0"), ("passkeys", "leaves_at INTEGER NOT NULL DEFAULT 0"), ("sessions", "cred_id BLOB")] {
        let _ = c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col};"));
    }
    // encrypted by the laptop (sealed.rs)
    for (table, col) in [("approvals", "sealed"), ("undo_files", "sealed"), ("undo_files", "sealed_why")] {
        let _ = c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} TEXT NOT NULL DEFAULT '';"));
    }
    let _ = c.execute_batch("ALTER TABLE devices ADD COLUMN seals INTEGER NOT NULL DEFAULT 0;");
    // which computer it is (a hash the laptop makes), so one laptop is in one account only; empty from older versions
    for table in ["devices", "device_codes"] {
        let _ = c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN machine TEXT NOT NULL DEFAULT '';"));
    }
    // a browser that is signed out reads nothing new: the laptops hear of it with the next signed rules (phone.rs, readers)
    c.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS reader_out AFTER DELETE ON sessions WHEN EXISTS (SELECT 1 FROM readers WHERE session=OLD.token_hash) \
         BEGIN UPDATE accounts SET policy_version=policy_version+1 WHERE id=OLD.account_id; END;",
    )
    .map_err(|e| format!("schema: {e}"))?;
    // the web had a Pause button that did nothing (CP-38); the column stays so that older databases keep working
    let _ = c.execute("UPDATE devices SET paused=0 WHERE paused<>0", []);
    #[cfg(unix)]
    if path != ":memory:" {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(c)
}

/// Drop expired short-lived rows. Called on a timer and opportunistically.
pub fn sweep(c: &Connection, now: i64) {
    for t in ["email_codes", "sessions", "ceremonies", "device_codes", "nonces"] {
        let _ = c.execute(&format!("DELETE FROM {t} WHERE expires_at < ?1"), [now]);
    }
    // a passkey added with a code by e-mail is a full one now (maillogin.rs); the laptops get it with the next signed rules
    let _ = c.execute("UPDATE accounts SET policy_version=policy_version+1 WHERE id IN (SELECT account_id FROM passkeys WHERE wait_until BETWEEN 1 AND ?1)", [now]);
    let _ = c.execute("UPDATE passkeys SET wait_until=0 WHERE wait_until BETWEEN 1 AND ?1", [now]);
    // passkeys whose removal nobody stopped (lib.rs, passkey_remove), and the browsers that signed in with them since
    const GONE: &str = "SELECT p.cred_id FROM passkeys p WHERE p.leaves_at BETWEEN 1 AND ?1 AND EXISTS (SELECT 1 FROM passkeys o WHERE o.account_id=p.account_id AND o.mailed=0 AND o.leaves_at=0)";
    let _ = c.execute(&format!("UPDATE accounts SET policy_version=policy_version+1 WHERE id IN (SELECT account_id FROM passkeys WHERE cred_id IN ({GONE}))"), [now]);
    let _ = c.execute(&format!("DELETE FROM sessions WHERE cred_id IN ({GONE})"), [now]);
    let _ = c.execute(&format!("DELETE FROM passkeys WHERE cred_id IN ({GONE})"), [now]);
    let _ = c.execute("UPDATE approvals SET status='expired' WHERE status='pending' AND expires_at < ?1", [now]);
    let _ = c.execute("DELETE FROM approvals WHERE created_at < ?1", [now - APPROVAL_KEEP_SECS]);
    let _ = c.execute("DELETE FROM undo_files WHERE added_at < ?1", [now - crate::phone::UNDO_KEEP_SECS]);
    let _ = c.execute("DELETE FROM undo_asks WHERE asked_at < ?1", [now - crate::phone::UNDO_ASK_SECS]);
    let _ = c.execute("DELETE FROM email_sends WHERE sent_at < ?1", [now - 86400]);
    // a browser that is signed out for a month, and phone keys that no kept request was encrypted with
    let _ = c.execute("DELETE FROM readers WHERE created_at < ?1 AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.token_hash=readers.session)", [now - 30 * 86400]);
    let _ = c.execute("DELETE FROM seal_wraps WHERE EXISTS (SELECT 1 FROM seal_wraps n WHERE n.device_id=seal_wraps.device_id AND n.no>seal_wraps.no AND n.at < ?1)", [now - APPROVAL_KEEP_SECS]);
    let _ = c.execute("DELETE FROM stripe_events WHERE received_at < ?1", [now - 30 * 86400]);
    let _ = c.execute("DELETE FROM invites WHERE expires_at < ?1", [now - 90 * 86400]);
}
