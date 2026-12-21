#![no_main]
//! Phone approvals as the laptop checks them: an assertion relayed by the cloud, every field attacker-controlled.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let mut p = s.splitn(4, '\u{1}');
    let a = aineb_core::passkey::Assertion {
        cred_id: p.next().unwrap_or("").into(),
        authenticator_data: p.next().unwrap_or("").into(),
        client_data_json: p.next().unwrap_or("").into(),
        signature: p.next().unwrap_or("").into(),
    };
    let pk = aineb_core::passkey::TestPasskey::new(7);
    let mut keys = vec![pk.key()];
    keys.push(aineb_core::passkey::ApproverKey { cred_id: a.cred_id.clone(), alg: "EdDSA".into(), key: aineb_core::cloudproto::b64(&[9u8; 32]), name: String::new(), endorsement: None });
    let ch = aineb_core::passkey::approval_challenge("dev", "req", &"ab".repeat(32), "approve");
    assert!(aineb_core::passkey::verify(&keys, "localhost", "http://localhost:8787", &ch, &a).is_err(), "a forged assertion was accepted");
});
