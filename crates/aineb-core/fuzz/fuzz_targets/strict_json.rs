#![no_main]
//! Strict JSON objects (duplicate keys refused): bodies from agents and MCP servers.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let _ = aineb_core::strictjson::parse_strict_object(data);
});
