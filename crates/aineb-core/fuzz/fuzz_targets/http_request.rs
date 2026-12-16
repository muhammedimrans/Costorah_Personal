#![no_main]
//! The local service's HTTP parser: any bytes from a local process.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let mut r = std::io::BufReader::new(data);
    let _ = aineb_core::httpx::read_request(&mut r, &aineb_core::httpx::Limits::default());
});
