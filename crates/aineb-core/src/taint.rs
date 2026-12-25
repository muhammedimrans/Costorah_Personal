//! Session risk state + information-flow (taint) rules + approval tokens.
//! State lives server-side, keyed by the agent's identity key, so a compromised agent
//! cannot clear its own taint. There is intentionally NO method that lowers taint or mode.

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Mode {
    Open,
    Narrow,
    Quarantine,
    Closed,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Effect {
    Read,
    /// PERSONAL: changes something on this computer and sends nothing by itself (an edit, `ls`, a local build)
    WriteLocal,
    WriteReversible,
    WriteIrreversible,
    Money,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Allow,
    StepUp,
    Sink,
    Deny,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub mode: Mode,
    pub untrusted_seen: bool,
    pub sensitive_seen: bool,
    pub taint_epoch: u64,
}

impl Session {
    pub fn new() -> Self {
        Session { mode: Mode::Open, untrusted_seen: false, sensitive_seen: false, taint_epoch: 0 }
    }
    /// A tool RESPONSE flowed back toward the agent.
    pub fn observe_response(&mut self, untrusted: bool, sensitive: bool) {
        if untrusted {
            self.untrusted_seen = true;
            self.taint_epoch += 1;
        }
        if sensitive {
            self.sensitive_seen = true;
        }
    }
    /// Monotonic: can only raise the mode.
    pub fn escalate(&mut self, to: Mode) {
        if to > self.mode {
            self.mode = to;
        }
    }
    pub fn decide(&self, effect: Effect) -> Decision {
        use {Decision::*, Effect::*, Mode::*};
        match (self.mode, effect) {
            (Closed, _) => Deny,
            (Quarantine, _) => Sink,
            (Narrow, Read | WriteLocal | WriteReversible) => Allow,
            (Narrow, _) => Deny,
            (Open, Read | WriteLocal) => Allow,
            // lethal trifecta: untrusted input + sensitive data + outbound effect
            (Open, WriteReversible) if self.untrusted_seen && self.sensitive_seen => StepUp,
            (Open, WriteIrreversible | Money) if self.untrusted_seen => StepUp,
            (Open, _) => Allow,
        }
    }
}

pub const APPROVAL_DOMAIN: &[u8] = b"aineb-approval-v1\0";

/// A human's signature over ONE exact action in ONE session at ONE taint state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalBody {
    pub approver: String,
    pub session: [u8; 32],
    pub action_hash: [u8; 32],
    pub taint_epoch: u64,
    pub exp: u64,
    pub nonce: [u8; 16],
}
#[derive(Clone, Debug)]
pub struct Approval {
    pub body: Vec<u8>,
    pub sig: Vec<u8>,
}
pub fn sign_approval(sk: &SigningKey, b: &ApprovalBody) -> Approval {
    let body = postcard::to_allocvec(b).unwrap();
    let sig = sk.sign(&[APPROVAL_DOMAIN, &body[..]].concat()).to_bytes().to_vec();
    Approval { body, sig }
}
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ApprovalErr {
    Malformed,
    UnknownApprover,
    BadSig,
    ApproverRevoked,
    Expired,
    WrongSession,
    WrongAction,
    StaleTaint,
    Replayed,
}
