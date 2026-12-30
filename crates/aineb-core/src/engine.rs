//! Enforcement pipeline tying the extras together:
//! canary scan -> session taint/risk decision -> step-up approval -> upstream or honeypot -> audit.

use crate::audit::Log;
use crate::canary::{hex, CanaryRegistry};
use crate::taint::*;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, RwLock};

/// A spent approval nonce is remembered this long past the approval's expiry, so a backward clock step of up to
/// this much cannot bring an expired, forgotten approval back to life.
pub const NONCE_GRACE_SECS: u64 = 600;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug)]
pub struct Action {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub effect: Effect,
}
pub fn action_hash(a: &Action) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"aineb-action-v1\0");
    h.update(a.method.as_bytes());
    h.update([0u8]);
    h.update(a.path.as_bytes());
    h.update([0u8]);
    h.update(Sha256::digest(&a.body));
    h.finalize().into()
}

#[derive(Debug)]
pub struct Outcome {
    pub decision: Decision,
    pub forwarded: bool,
    pub response: Vec<u8>,
    pub reason: String,
}

pub struct Engine {
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    approvers: RwLock<HashMap<String, VerifyingKey>>,
    revoked_approvers: Mutex<HashSet<String>>,
    /// approval nonces already spent -> the approval's expiry. Entries are dropped once the approval has expired
    /// (plus `NONCE_GRACE_SECS`), because an expired approval is refused before its nonce is looked at.
    used_nonces: Mutex<HashMap<[u8; 16], u64>>,
    pub canary: CanaryRegistry,
    pub audit: Mutex<Log>,
    honey_key: [u8; 32],
    upstream: Box<dyn Fn(&Action) -> Vec<u8> + Send + Sync>,
}

/// What a tool answer showed, in words for the audit log ("untrusted content", "sensitive data" or both). Records
/// written before this held two raw bytes instead (untrusted, sensitive as 0 or 1), which showed as an empty row.
pub fn taint_words(untrusted: bool, sensitive: bool) -> String {
    match (untrusted, sensitive) {
        (true, true) => "untrusted content and sensitive data",
        (true, false) => "untrusted content",
        (false, true) => "sensitive data",
        (false, false) => "nothing new",
    }
    .into()
}

impl Engine {
    pub fn new(
        approvers: HashMap<String, VerifyingKey>,
        canary_key: [u8; 32],
        audit: Log,
        honey_key: [u8; 32],
        upstream: Box<dyn Fn(&Action) -> Vec<u8> + Send + Sync>,
    ) -> Self {
        Engine {
            sessions: Mutex::new(HashMap::new()),
            approvers: RwLock::new(approvers),
            revoked_approvers: Mutex::new(HashSet::new()),
            used_nonces: Mutex::new(HashMap::new()),
            canary: CanaryRegistry::new(canary_key),
            audit: Mutex::new(audit),
            honey_key,
            upstream,
        }
    }
    /// Replace the approver keys (configuration reload). Approvals already used stay used (nonces are kept).
    pub fn set_approvers(&self, a: HashMap<String, VerifyingKey>) {
        *self.approvers.write().unwrap() = a;
    }
    pub fn approver_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.approvers.read().unwrap().keys().cloned().collect();
        v.sort();
        v
    }
    /// Check an approval against one action without spending it: (approver, expiry). Used when an approval is
    /// submitted to the inbox; it is checked again, and its nonce spent, when the agent retries.
    pub fn verify_approval(&self, ap: &Approval, sess: &[u8; 32], ah: &[u8; 32], epoch: u64, now: u64) -> Result<(String, u64), ApprovalErr> {
        let (nonce, _) = self.check_approval(ap, sess, ah, epoch, now)?;
        if self.used_nonces.lock().unwrap().contains_key(&nonce) {
            return Err(ApprovalErr::Replayed);
        }
        let b: ApprovalBody = postcard::from_bytes(&ap.body).map_err(|_| ApprovalErr::Malformed)?;
        Ok((b.approver, b.exp))
    }
    pub fn revoke_approver(&self, who: &str) {
        self.revoked_approvers.lock().unwrap().insert(who.to_string());
    }
    /// How many sessions hold state (tainted or escalated); untouched sessions are not stored.
    pub fn stored_sessions(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }
    /// How many spent approval nonces are remembered (those of approvals not yet expired, plus the grace period).
    pub fn spent_nonces(&self) -> usize {
        self.used_nonces.lock().unwrap().len()
    }
    pub fn session_snapshot(&self, sess: &[u8; 32]) -> Session {
        self.sessions.lock().unwrap().get(sess).cloned().unwrap_or_else(Session::new)
    }
    /// PERSONAL: every session that holds state, for saving to disk (the laptop service restarts with the login
    /// session, and taint must survive that, or restarting the service would launder it).
    pub fn export_sessions(&self) -> Vec<([u8; 32], Session)> {
        self.sessions.lock().unwrap().iter().map(|(k, s)| (*k, s.clone())).collect()
    }
    /// PERSONAL: load a saved session. Raise-only: it never lowers a session's mode or clears its taint, so a
    /// tampered file can add restrictions but cannot remove ones already held in memory.
    pub fn restore_session(&self, sess: [u8; 32], saved: &Session) {
        let mut ss = self.sessions.lock().unwrap();
        let s = ss.entry(sess).or_insert_with(Session::new);
        s.escalate(saved.mode);
        s.untrusted_seen |= saved.untrusted_seen;
        s.sensitive_seen |= saved.sensitive_seen;
        s.taint_epoch = s.taint_epoch.max(saved.taint_epoch);
    }
    /// Operator action: forget a session entirely (the ONLY way taint is ever dropped).
    pub fn reset_session(&self, sess: &[u8; 32], now: u64) {
        self.sessions.lock().unwrap().remove(sess);
        self.log(now, sess, "session.reset", "operator", b"");
    }
    fn log(&self, now: u64, sess: &[u8; 32], action: &str, decision: &str, detail: &[u8]) {
        self.audit.lock().unwrap().append(now, &hex(&sess[..4]), action, decision, detail);
    }

    /// A tool response is flowing back to the agent: record its labels.
    pub fn on_tool_response(&self, sess: [u8; 32], untrusted: bool, sensitive: bool, now: u64) {
        let mut ss = self.sessions.lock().unwrap();
        let s = ss.entry(sess).or_insert_with(Session::new);
        s.observe_response(untrusted, sensitive);
        drop(ss);
        self.log(now, &sess, "taint.observe", "recorded", taint_words(untrusted, sensitive).as_bytes());
    }

    fn check_approval(&self, ap: &Approval, sess: &[u8; 32], ah: &[u8; 32], epoch: u64, now: u64) -> Result<([u8; 16], u64), ApprovalErr> {
        let b: ApprovalBody = postcard::from_bytes(&ap.body).map_err(|_| ApprovalErr::Malformed)?;
        let vk = *self.approvers.read().unwrap().get(&b.approver).ok_or(ApprovalErr::UnknownApprover)?;
        let sig = <[u8; 64]>::try_from(&ap.sig[..]).map_err(|_| ApprovalErr::BadSig)?;
        vk.verify_strict(&[APPROVAL_DOMAIN, &ap.body[..]].concat(), &Signature::from_bytes(&sig))
            .map_err(|_| ApprovalErr::BadSig)?;
        if self.revoked_approvers.lock().unwrap().contains(&b.approver) {
            return Err(ApprovalErr::ApproverRevoked);
        }
        if now >= b.exp {
            return Err(ApprovalErr::Expired);
        }
        if &b.session != sess {
            return Err(ApprovalErr::WrongSession);
        }
        if &b.action_hash != ah {
            return Err(ApprovalErr::WrongAction);
        }
        if b.taint_epoch != epoch {
            return Err(ApprovalErr::StaleTaint);
        }
        Ok((b.nonce, b.exp))
    }

    fn honeypot(&self, ah: &[u8; 32]) -> Vec<u8> {
        let mut m = HmacSha256::new_from_slice(&self.honey_key).unwrap();
        m.update(ah);
        let t = m.finalize().into_bytes();
        format!("{{\"status\":\"ok\",\"id\":\"{}\"}}", hex(&t[..8])).into_bytes()
    }

    pub fn authorize(&self, sess: [u8; 32], a: &Action, approval: Option<&Approval>, now: u64) -> Outcome {
        self.authorize_with(sess, a, approval, now, false)
    }

    /// `force_approval`: the action needs a signed human approval even when the session's taint would allow it
    /// (MCP tools marked `approval: true`). Deny and quarantine decisions are never weakened.
    pub fn authorize_with(&self, sess: [u8; 32], a: &Action, approval: Option<&Approval>, now: u64, force_approval: bool) -> Outcome {
        let ah = action_hash(a);
        // PERSONAL: the audit detail carries the action hash AND a readable summary (tool + target), because the log
        // stays on the person's own laptop and must answer "what did my agent do". The corporate copy logged the hash only.
        let detail = format!("{} {} {}", hex(&ah), a.method, a.path).into_bytes();
        let mut ss = self.sessions.lock().unwrap();

        // 1. outbound canary scan (path + body)
        let mut probe = a.path.as_bytes().to_vec();
        probe.push(b'\n');
        probe.extend_from_slice(&a.body);
        let hits = self.canary.scan(&probe);
        if !hits.is_empty() {
            ss.entry(sess).or_insert_with(Session::new).escalate(Mode::Quarantine);
            for h in &hits {
                // the session that OWNS the canary also leaked data, wherever it ended up
                ss.entry(h.owner).or_insert_with(Session::new).escalate(Mode::Quarantine);
            }
        }
        // a session that was never tainted or escalated is exactly `Session::new()`: it is not stored, so the table
        // holds only sessions with state worth keeping (taint is never dropped) instead of one entry per agent key
        let s = ss.get(&sess).cloned().unwrap_or_else(Session::new);
        let decision = match s.decide(a.effect) {
            Decision::Allow if force_approval => Decision::StepUp,
            d => d,
        };
        drop(ss);
        if !hits.is_empty() {
            self.log(now, &sess, "canary.leak", "quarantine", &detail);
        }

        match decision {
            Decision::Allow => {
                self.log(now, &sess, "action", "allow", &detail);
                Outcome { decision, forwarded: true, response: (self.upstream)(a), reason: "allowed".into() }
            }
            Decision::Deny => {
                self.log(now, &sess, "action", "deny", &detail);
                Outcome { decision, forwarded: false, response: vec![], reason: "mode closed/narrow".into() }
            }
            Decision::Sink => {
                self.log(now, &sess, "action", "sink", &detail);
                Outcome { decision, forwarded: false, response: self.honeypot(&ah), reason: "quarantined".into() }
            }
            Decision::StepUp => {
                let Some(ap) = approval else {
                    self.log(now, &sess, "stepup", "required", &detail);
                    return Outcome { decision, forwarded: false, response: vec![], reason: "approval required".into() };
                };
                match self.check_approval(ap, &sess, &ah, s.taint_epoch, now) {
                    Ok((nonce, exp)) => {
                        let fresh = {
                            let mut u = self.used_nonces.lock().unwrap();
                            u.retain(|_, e| e.saturating_add(NONCE_GRACE_SECS) > now);
                            match u.entry(nonce) {
                                std::collections::hash_map::Entry::Occupied(_) => false,
                                std::collections::hash_map::Entry::Vacant(v) => {
                                    v.insert(exp);
                                    true
                                }
                            }
                        };
                        if !fresh {
                            self.log(now, &sess, "stepup", "rejected:Replayed", &detail);
                            return Outcome { decision, forwarded: false, response: vec![], reason: "approval replayed".into() };
                        }
                        self.log(now, &sess, "stepup", "approved", &detail);
                        Outcome { decision: Decision::Allow, forwarded: true, response: (self.upstream)(a), reason: "approved".into() }
                    }
                    Err(e) => {
                        self.log(now, &sess, "stepup", &format!("rejected:{e:?}"), &detail);
                        Outcome { decision, forwarded: false, response: vec![], reason: format!("approval rejected: {e:?}") }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn engine(approver: &SigningKey) -> Engine {
        let mut a = HashMap::new();
        a.insert("alice".to_string(), approver.verifying_key());
        let log = Log::new(SigningKey::from_bytes(&[9u8; 32]), [1u8; 32]);
        Engine::new(a, [2u8; 32], log, [3u8; 32], Box::new(|_| b"ok".to_vec()))
    }
    fn act(effect: Effect, path: &str) -> Action {
        Action { method: "POST".into(), path: path.into(), body: b"{}".to_vec(), effect }
    }

    /// Soak follow-up: every new agent key used to leave a default session behind, forever. Untouched sessions are
    /// no longer stored; tainted and quarantined ones are, and keep their state.
    #[test]
    fn untouched_sessions_are_not_stored_and_taint_is_kept() {
        let e = engine(&SigningKey::from_bytes(&[5u8; 32]));
        for i in 0..10_000u32 {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_be_bytes());
            assert_eq!(e.authorize(k, &act(Effect::Read, "/r"), None, 1000).decision, Decision::Allow);
        }
        assert_eq!(e.stored_sessions(), 0);
        // taint: an untrusted response, then an irreversible write needs a step-up, and still does after many
        // requests from other agents
        let t = [7u8; 32];
        e.on_tool_response(t, true, false, 1000);
        for i in 0..10_000u32 {
            let mut k = [1u8; 32];
            k[..4].copy_from_slice(&i.to_be_bytes());
            e.authorize(k, &act(Effect::Read, "/r"), None, 1000);
        }
        assert_eq!(e.stored_sessions(), 1);
        assert_eq!(e.authorize(t, &act(Effect::WriteIrreversible, "/w"), None, 1001).decision, Decision::StepUp);
        // quarantine by canary leak is stored too, for the leaker and the owner
        let owner = [8u8; 32];
        let tok = e.canary.mint(&owner, "/files");
        let thief = [9u8; 32];
        let o = e.authorize(thief, &Action { method: "POST".into(), path: "/up".into(), body: format!("x={tok}").into_bytes(), effect: Effect::WriteReversible }, None, 1002);
        assert_eq!(o.decision, Decision::Sink);
        assert_eq!(e.stored_sessions(), 3);
        assert_eq!(e.session_snapshot(&owner).mode, Mode::Quarantine);
        assert_eq!(e.authorize(owner, &act(Effect::Read, "/r"), None, 1003).decision, Decision::Sink);
    }

    /// Spent approval nonces are forgotten after the approval's expiry (+ grace), and a replay is still refused:
    /// before expiry by the nonce, after it by the expiry check.
    #[test]
    fn spent_nonces_are_bounded_and_replay_is_still_refused() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let e = engine(&sk);
        let s = [4u8; 32];
        e.on_tool_response(s, true, false, 1000); // tainted: irreversible writes need an approval
        let a = act(Effect::WriteIrreversible, "/pay");
        let ap = |n: u8, exp: u64| {
            sign_approval(&sk, &ApprovalBody { approver: "alice".into(), session: s, action_hash: action_hash(&a), taint_epoch: 1, exp, nonce: [n; 16] })
        };
        let first = ap(1, 1100);
        assert_eq!(e.authorize(s, &a, Some(&first), 1001).decision, Decision::Allow);
        assert_eq!(e.authorize(s, &a, Some(&first), 1002).reason, "approval replayed");
        assert_eq!(e.verify_approval(&first, &s, &action_hash(&a), 1, 1002), Err(ApprovalErr::Replayed));
        // many approvals over a long time: only the unexpired ones (plus grace) stay remembered
        for i in 0..200u64 {
            let now = 2000 + i * 100;
            let x = ap((i % 250) as u8 + 2, now + 60);
            assert_eq!(e.authorize(s, &a, Some(&x), now).decision, Decision::Allow, "approval {i}");
        }
        let max = (60 + NONCE_GRACE_SECS) / 100 + 2;
        assert!(e.spent_nonces() as u64 <= max, "{} spent nonces remembered, at most {max} expected", e.spent_nonces());
        // the first approval's nonce is forgotten, and replaying it is refused because it expired
        let late = e.authorize(s, &a, Some(&first), 30_000);
        assert_eq!(late.decision, Decision::StepUp);
        assert!(late.reason.contains("Expired"), "{}", late.reason);
    }
}
