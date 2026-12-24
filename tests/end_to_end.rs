use onepw_mcp::broker::VaultBroker;
use onepw_mcp::crypto::auk::AccountUnlockKey;
use onepw_mcp::crypto::secret_key::SecretKey;
use onepw_mcp::mcp::{
    JsonRpcRequest, extract_field, handle_mcp_request, redact_concealed, resolve_op_uri,
};
use onepw_mcp::protocol::b5::DecryptedItem;
use onepw_mcp::server::{AppState, build_router};
use onepw_mcp::store::EncryptedSnapshot;
use serde_json::json;

#[tokio::test]
async fn end_to_end_snapshot_broker_mcp_and_http() {
    let sk = SecretKey::generate();
    let email = "agent@example.com";
    let password = "correct-horse-battery-staple";

    let snap = EncryptedSnapshot::create_demo(email, password, &sk, 1_000).unwrap();
    let auk = AccountUnlockKey::new(email, password, sk);

    // Case-insensitive vault allowlist
    let broker = VaultBroker::new(vec!["dev-agents".into()], None);
    let status = broker
        .unlock_from_snapshot(&auk, &snap, "test-snapshot")
        .await
        .unwrap();
    assert!(status.unlocked);
    assert_eq!(status.vault_count, 1);
    assert_eq!(status.item_count, 1);

    // Search must match metadata values, NOT JSON keys like "tags" or "url"
    let no_false_pos = broker.search_items("tags", None).await.unwrap();
    assert!(no_false_pos.is_empty());
    let matched = broker.search_items("github", None).await.unwrap();
    assert_eq!(matched.len(), 1);

    // op:// URI resolution
    let resolved = resolve_op_uri(
        &broker,
        "op://Dev-Agents/GitHub Personal Access Token/credential",
    )
    .await
    .unwrap();
    assert_eq!(resolved, "ghp_demo_self_hosted_secret_token_12345");

    // 1. Verify MCP JSON-RPC flow
    let init_req: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }))
    .unwrap();
    let init_resp = handle_mcp_request(&broker, init_req).await.unwrap();
    assert!(init_resp.error.is_none());
    assert_eq!(
        init_resp.result.unwrap()["serverInfo"]["name"],
        json!("1pw-mcp")
    );

    // Invalid jsonrpc version returns -32600
    let bad_ver: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "1.0",
        "id": 2,
        "method": "ping"
    }))
    .unwrap();
    let bad_resp = handle_mcp_request(&broker, bad_ver).await.unwrap();
    assert_eq!(bad_resp.error.unwrap().code, -32600);

    // Notification (no id) returns None
    let notif: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }))
    .unwrap();
    assert!(handle_mcp_request(&broker, notif).await.is_none());

    let call_req: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "op_read_field",
            "arguments": {
                "item": "GitHub Personal Access Token",
                "field": "credential"
            }
        }
    }))
    .unwrap();
    let call_resp = handle_mcp_request(&broker, call_req).await.unwrap();
    let text = call_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(text.contains("ghp_demo_self_hosted_secret_token_12345"));

    // 2. Verify self-hosted HTTP + /mcp server with Bearer token
    let state = AppState::new(broker.clone(), Some("secret-bearer-token".into()));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // Unauthorized without token
    let unauth = client
        .get(format!("{base}/api/v1/vaults"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // Authorized vaults list (also verifies case-insensitive Bearer scheme)
    let vaults: serde_json::Value = client
        .get(format!("{base}/api/v1/vaults"))
        .header("Authorization", "bearer secret-bearer-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vaults[0]["name"], json!("Dev-Agents"));

    // Redacted by default on /api/v1/items/{id}
    let item_redacted: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token"
        ))
        .bearer_auth("secret-bearer-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        item_redacted["details"]["fields"][1]["value"],
        json!("[REDACTED]")
    );

    // Least-privilege single-field endpoint
    let field_resp: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .bearer_auth("secret-bearer-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        field_resp["value"],
        json!("ghp_demo_self_hosted_secret_token_12345")
    );

    // Streamable HTTP MCP POST /mcp
    let mcp_resp: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("secret-bearer-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/list"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(mcp_resp["result"]["tools"].as_array().unwrap().len() >= 7);

    // Malformed JSON to /mcp returns JSON-RPC -32700 Parse Error
    let parse_err: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("secret-bearer-token")
        .body("{not valid json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(parse_err["error"]["code"], json!(-32700));
}

#[test]
fn redacts_sections_b5_fields_and_password_history() {
    let mut details = json!({
        "fields": [
            { "name": "username", "type": "T", "value": "alice" },
            { "name": "password", "designation": "password", "type": "P", "value": "top-secret-pw" }
        ],
        "sections": [
            {
                "title": "API Keys",
                "fields": [
                    { "n": "api_key_id", "t": "API Key", "k": "concealed", "v": "sk-live-secret-999" },
                    { "n": "region", "t": "Region", "k": "string", "v": "ap-east-1" }
                ]
            }
        ],
        "passwordHistory": [
            { "time": 1700000000, "value": "old-leaked-password" }
        ]
    });

    // Verify extraction works across both top-level and B5 section fields before redaction
    let item = DecryptedItem {
        uuid: "item-1".into(),
        vault_uuid: "vault-1".into(),
        category_uuid: "001".into(),
        title: "Prod Login".into(),
        overview: json!({}),
        details: details.clone(),
    };
    assert_eq!(
        extract_field(&item, "password").as_deref(),
        Some("top-secret-pw")
    );
    assert_eq!(
        extract_field(&item, "API Key").as_deref(),
        Some("sk-live-secret-999")
    );
    assert_eq!(extract_field(&item, "region").as_deref(), Some("ap-east-1"));

    // Now redact and verify all concealed fields + password history are scrubbed
    redact_concealed(&mut details);
    assert_eq!(details["fields"][0]["value"], json!("alice"));
    assert_eq!(details["fields"][1]["value"], json!("[REDACTED]"));
    assert_eq!(
        details["sections"][0]["fields"][0]["v"],
        json!("[REDACTED]")
    );
    assert_eq!(details["sections"][0]["fields"][1]["v"], json!("ap-east-1"));
    assert_eq!(details["passwordHistory"][0]["value"], json!("[REDACTED]"));
}
