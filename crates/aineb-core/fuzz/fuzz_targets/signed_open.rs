#![no_main]
//! Signed policy / kill envelopes from the cloud: never accepted without the pinned key's signature.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(s) = serde_json::from_slice::<aineb_core::cloudproto::Signed>(data) {
        // a key nobody holds the private half of
        assert!(s.open(&[7u8; 32], "policy").is_err());
    }
    let _ = aineb_core::cloudproto::unb64(&String::from_utf8_lossy(data));
});
