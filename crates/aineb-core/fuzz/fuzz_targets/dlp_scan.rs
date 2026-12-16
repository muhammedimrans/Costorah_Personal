#![no_main]
//! Secret and injection scanners over arbitrary text (tool output, commands): no panics, redaction stays valid UTF-8.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let hits = aineb_core::dlp::scan_secrets(&s, true);
    let _ = aineb_core::dlp::redact(&s, &hits);
    let _ = aineb_core::dlp::scan_injection(&s);
});
