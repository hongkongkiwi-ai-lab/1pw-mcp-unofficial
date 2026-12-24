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

#[tokio::test]
async fn policy_session_lease_webhooks_ui_and_audit_end_to_end() {
    use axum::{Router, body::Bytes, http::HeaderMap, routing::post};
    use onepw_mcp::audit::{AuditLogger, verify_audit_log};
    use onepw_mcp::policy::{
        AccessMode, ApprovalMode, PolicyAction, PolicyConfig, PolicyEngine, PolicyRule,
        mint_capability_token,
    };
    use onepw_mcp::webhook::{WebhookConfig, WebhookKind, sign_webhook_payload};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    // 1. Start a local mock webhook receiver to verify outgoing signed webhooks
    let received: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let received_clone = received.clone();
    let webhook_router = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let store = received_clone.clone();
            async move {
                let ev = headers
                    .get("x-op1-event")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let sig = headers
                    .get("x-op1-signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let txt = String::from_utf8_lossy(&body).to_string();
                store.lock().await.push((ev, sig, txt));
                "ok"
            }
        }),
    );
    let hook_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = hook_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(hook_listener, webhook_router).await.unwrap();
    });

    // 2. Configure strict policy + hash-chained JSONL audit log + outgoing webhook
    let audit_path =
        std::env::temp_dir().join(format!("1pw-e2e-audit-{}.jsonl", uuid::Uuid::new_v4()));
    let audit = AuditLogger::open(&audit_path).unwrap();
    let hook_secret = "webhook-hmac-secret";
    let lease_secret = "lease-signing-secret";
    let cfg = PolicyConfig {
        default_action: PolicyAction::Deny,
        default_lease_ttl_secs: 600,
        approval_mode: ApprovalMode::Webhook,
        approval_timeout_secs: 5,
        public_base_url: Some("http://127.0.0.1:8787".into()),
        webhooks: vec![WebhookConfig {
            name: "test-hook".into(),
            kind: WebhookKind::Generic,
            url: format!("http://{hook_addr}/hook"),
            signing_secret: Some(hook_secret.into()),
            auth_header: None,
            chat_id: None,
            events: vec!["all".into()],
        }],
        rules: vec![
            PolicyRule {
                name: "meta".into(),
                vaults: vec!["*".into()],
                items: vec!["*".into()],
                fields: vec!["*".into()],
                modes: vec![AccessMode::Metadata, AccessMode::Admin],
                action: PolicyAction::Auto,
                lease_ttl_secs: None,
            },
            PolicyRule {
                name: "dev-session".into(),
                vaults: vec!["Dev-Agents".into()],
                items: vec!["*".into()],
                fields: vec!["*".into()],
                modes: vec![AccessMode::ReadField],
                action: PolicyAction::Session,
                lease_ttl_secs: Some(600),
            },
        ],
    };

    let engine = PolicyEngine::new(cfg, audit, Some(lease_secret.into()));
    let sk = SecretKey::generate();
    let email = "agent@example.com";
    let password = "correct-horse-battery-staple";
    let snap = EncryptedSnapshot::create_demo(email, password, &sk, 1_000).unwrap();
    let auk = AccountUnlockKey::new(email, password, sk);
    let broker = VaultBroker::with_policy(vec!["Dev-Agents".into()], None, engine);
    broker
        .unlock_from_snapshot(&auk, &snap, "test-policy")
        .await
        .unwrap();

    let state = AppState::new(broker.clone(), Some("api-tok".into()));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // Control plane UI is served
    let ui_resp = client.get(format!("{base}/ui")).send().await.unwrap();
    assert_eq!(ui_resp.status(), 200);
    assert!(
        ui_resp
            .text()
            .await
            .unwrap()
            .contains("1pw-mcp Control Plane")
    );

    // Raw reveal is denied by default_action = Deny
    let denied = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token?reveal=true"
        ))
        .bearer_auth("api-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);

    // Trigger session-gated read_field in background -> approve via /api/v1/approvals/{id}/approve
    let c2 = client.clone();
    let b2 = base.clone();
    let req_task = tokio::spawn(async move {
        c2.get(format!(
            "{b2}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .bearer_auth("api-tok")
        .header("X-OP1-Caller", "claude-agent")
        .send()
        .await
        .unwrap()
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let pending: serde_json::Value = client
        .get(format!("{base}/api/v1/approvals"))
        .bearer_auth("api-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let req_id = pending[0]["req_id"].as_str().unwrap().to_string();

    let approve_resp = client
        .post(format!("{base}/api/v1/approvals/{req_id}/approve"))
        .bearer_auth("api-tok")
        .json(&json!({ "session": true, "ttl_secs": 600 }))
        .send()
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), 200);

    let first_field: serde_json::Value = req_task.await.unwrap().json().await.unwrap();
    assert_eq!(
        first_field["value"],
        json!("ghp_demo_self_hosted_secret_token_12345")
    );

    // Second request succeeds immediately via session lease (zero approval prompt!)
    let second_field: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .bearer_auth("api-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        second_field["value"],
        json!("ghp_demo_self_hosted_secret_token_12345")
    );

    // Revoke all leases, then verify signed X-OP1-Lease capability token still grants unattended access
    let rev = client
        .post(format!("{base}/api/v1/leases/revoke"))
        .bearer_auth("api-tok")
        .json(&json!({ "all": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), 200);

    let (cap_tok, _) = mint_capability_token(
        lease_secret,
        "ci-agent",
        vec!["Dev-Agents".into()],
        vec!["*".into()],
        vec![AccessMode::ReadField],
        300,
    )
    .unwrap();
    let cap_field: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .bearer_auth("api-tok")
        .header("X-OP1-Lease", &cap_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cap_field["value"],
        json!("ghp_demo_self_hosted_secret_token_12345")
    );

    // Verify outgoing webhooks were delivered, HMAC-signed, and NEVER contained the raw secret!
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let hooks = received.lock().await;
    assert!(!hooks.is_empty(), "expected outgoing webhooks");
    for (_ev, sig, body) in hooks.iter() {
        assert_eq!(sig, &sign_webhook_payload(hook_secret, body.as_bytes()));
        assert!(
            !body.contains("ghp_demo_self_hosted_secret_token_12345"),
            "webhook leaked secret value!"
        );
    }

    // Verify tamper-evident hash-chained JSONL audit log
    let verified = verify_audit_log(&audit_path).unwrap();
    assert!(verified >= 4);
    let _ = std::fs::remove_file(&audit_path);
}
