#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Malformed agent frames must never panic — only return None/garbage-safe values.
    let _ = password_manager_mcp::sshagent::parse_wire_payload(data);
    let _ = password_manager_mcp::sshagent::public_key_blob(&String::from_utf8_lossy(data));
});
