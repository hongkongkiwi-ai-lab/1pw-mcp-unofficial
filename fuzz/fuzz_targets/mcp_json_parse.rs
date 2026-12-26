#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Malformed JSON-RPC must fail as a Parse error, never panic.
    let parsed: Result<password_manager_mcp::mcp::JsonRpcRequest, _> =
        serde_json::from_slice(data);
    if let Ok(req) = parsed {
        // Round-trip through the response type (Serialize lives on JsonRpcResponse).
        let resp = password_manager_mcp::mcp::JsonRpcResponse::ok(req.id.clone(), serde_json::json!({}));
        let _ = serde_json::to_string(&resp);
        let _ = req.method.len();
    }
});
