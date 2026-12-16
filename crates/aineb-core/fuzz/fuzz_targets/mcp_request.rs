#![no_main]
//! MCP JSON-RPC requests and results as the gateway sees them.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let cfg: aineb_core::mcp::McpRoute = serde_json::from_str("{}").unwrap();
    let _ = aineb_core::mcp::check_request(data, &cfg);
    let _ = aineb_core::mcp::result_text(data);
    let pins = aineb_core::mcp::PinStore::open(None).unwrap();
    let _ = aineb_core::mcp::filter_tools_list(data, "application/json", "r", &cfg, &pins);
    let _ = aineb_core::mcp::filter_tools_list(data, "text/event-stream", "r", &cfg, &pins);
});
