use password_manager_mcp::broker::VaultBroker;
use password_manager_mcp::crypto::auk::AccountUnlockKey;
use password_manager_mcp::crypto::secret_key::SecretKey;
use password_manager_mcp::mcp::{
    JsonRpcRequest, extract_field, handle_mcp_request, redact_concealed, resolve_op_uri,
};
use password_manager_mcp::protocol::b5::DecryptedItem;
use password_manager_mcp::server::{AppState, build_router};
use password_manager_mcp::store::EncryptedSnapshot;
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
    assert_eq!(status.item_count, 3);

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
        json!("password-manager-mcp")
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
        account: None,
        provider: None,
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
    use password_manager_mcp::audit::{AuditLogger, verify_audit_log};
    use password_manager_mcp::policy::{
        AccessMode, ApprovalMode, PolicyAction, PolicyConfig, PolicyEngine, PolicyRule,
        mint_capability_token,
    };
    use password_manager_mcp::webhook::{WebhookConfig, WebhookKind, sign_webhook_payload};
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
        accounts: vec![],
        proxy_allowed_hosts: vec![],
        revocation_file: None,
        risk: Default::default(),
        webhooks: vec![WebhookConfig {
            name: "test-hook".into(),
            kind: WebhookKind::Generic,
            url: format!("http://{hook_addr}/hook"),
            signing_secret: Some(hook_secret.into()),
            auth_header: None,
            chat_id: None,
            events: vec!["all".into()],
            allow_private: true,
        }],
        api_tokens: vec![],
        rules: vec![
            PolicyRule {
                name: "meta".into(),
                vaults: vec!["*".into()],
                items: vec!["*".into()],
                fields: vec!["*".into()],
                paths: vec!["*".into()],
                categories: vec!["*".into()],
                tags: vec!["*".into()],
                modes: vec![AccessMode::Metadata, AccessMode::Admin],
                action: PolicyAction::Auto,
                lease_ttl_secs: None,
                max_risk: None,
            },
            PolicyRule {
                name: "dev-session".into(),
                vaults: vec!["Dev-Agents".into()],
                items: vec!["*".into()],
                fields: vec!["*".into()],
                paths: vec!["*".into()],
                categories: vec!["*".into()],
                tags: vec!["*".into()],
                modes: vec![AccessMode::ReadField],
                action: PolicyAction::Session,
                lease_ttl_secs: Some(600),
                max_risk: None,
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
            .contains("password-manager-mcp Control Plane")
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

    // Second request from the same caller succeeds immediately via session lease (zero approval prompt!)
    let second_field: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .bearer_auth("api-tok")
        .header("X-OP1-Caller", "claude-agent")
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

#[tokio::test]
async fn multi_method_auth_and_signed_callback_end_to_end() {
    use password_manager_mcp::audit::AuditLogger;
    use password_manager_mcp::auth::{ApiTokenConfig, sha256_hex};
    use password_manager_mcp::policy::{
        AccessMode, ApprovalMode, PolicyAction, PolicyConfig, PolicyEngine, PolicyRule,
        mint_capability_token, sign_approval_callback,
    };

    let lease_secret = "cb-lease-secret-xyz";
    let scoped_raw = "op1_tok_scoped_ci_agent_999";
    let cfg = PolicyConfig {
        default_action: PolicyAction::Deny,
        default_lease_ttl_secs: 600,
        approval_mode: ApprovalMode::Webhook,
        approval_timeout_secs: 5,
        public_base_url: Some("http://127.0.0.1:8787".into()),
        accounts: vec![],
        proxy_allowed_hosts: vec![],
        revocation_file: None,
        risk: Default::default(),
        webhooks: vec![],
        api_tokens: vec![ApiTokenConfig {
            name: "ci-metadata-only".into(),
            sha256: Some(sha256_hex(scoped_raw)),
            token: None,
            caller: Some("ci-bot".into()),
            allowed_vaults: vec!["Dev-Agents".into()],
            allowed_modes: vec![AccessMode::Metadata],
        }],
        rules: vec![
            PolicyRule {
                name: "meta".into(),
                vaults: vec!["*".into()],
                items: vec!["*".into()],
                fields: vec!["*".into()],
                paths: vec!["*".into()],
                categories: vec!["*".into()],
                tags: vec!["*".into()],
                modes: vec![AccessMode::Metadata, AccessMode::Admin],
                action: PolicyAction::Auto,
                lease_ttl_secs: None,
                max_risk: None,
            },
            PolicyRule {
                name: "dev-session".into(),
                vaults: vec!["Dev-Agents".into()],
                items: vec!["*".into()],
                fields: vec!["*".into()],
                paths: vec!["*".into()],
                categories: vec!["*".into()],
                tags: vec!["*".into()],
                modes: vec![AccessMode::ReadField],
                action: PolicyAction::Session,
                lease_ttl_secs: Some(600),
                max_risk: None,
            },
        ],
    };

    let engine = PolicyEngine::new(cfg, AuditLogger::in_memory(), Some(lease_secret.into()));
    let sk = SecretKey::generate();
    let email = "agent@example.com";
    let password = "correct-horse-battery-staple";
    let snap = EncryptedSnapshot::create_demo(email, password, &sk, 1_000).unwrap();
    let auk = AccountUnlockKey::new(email, password, sk);
    let broker = VaultBroker::with_policy(vec!["Dev-Agents".into()], None, engine);
    broker
        .unlock_from_snapshot(&auk, &snap, "test-auth")
        .await
        .unwrap();

    let state = AppState::new(broker.clone(), Some("admin-tok".into()))
        .with_proxy_header(Some("Tailscale-User-Login".into()));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // 1. Scoped SHA-256 token via X-API-Key: allowed for metadata, forbidden for read_field & admin endpoints
    let vaults_resp = client
        .get(format!("{base}/api/v1/vaults"))
        .header("X-API-Key", scoped_raw)
        .send()
        .await
        .unwrap();
    assert_eq!(vaults_resp.status(), 200);

    let field_denied = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .header("X-API-Key", scoped_raw)
        .send()
        .await
        .unwrap();
    assert_eq!(field_denied.status(), 403);

    let admin_denied = client
        .get(format!("{base}/api/v1/approvals"))
        .header("X-API-Key", scoped_raw)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_denied.status(), 403);

    // 2. Standalone Authorization: Lease <token> without any global API token
    let (lease_tok, _) = mint_capability_token(
        lease_secret,
        "unattended-worker",
        vec!["Dev-Agents".into()],
        vec!["*".into()],
        vec![AccessMode::ReadField],
        300,
    )
    .unwrap();
    let lease_field: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .header("Authorization", format!("Lease {lease_tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        lease_field["value"],
        json!("ghp_demo_self_hosted_secret_token_12345")
    );

    // Lease token cannot access admin endpoints
    let lease_admin = client
        .get(format!("{base}/api/v1/audit"))
        .header("Authorization", format!("Lease {lease_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(lease_admin.status(), 403);

    // 3. Trusted reverse proxy header (Tailscale-User-Login)
    let proxy_vaults = client
        .get(format!("{base}/api/v1/vaults"))
        .header("Tailscale-User-Login", "alice@example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_vaults.status(), 200);

    // 4. Signed one-tap webhook callback resolves pending approval without Bearer header
    // Tampered signature rejected
    let bad_cb = client
        .get(format!(
            "{base}/api/v1/approvals/req_fake/callback?decision=approve_session&exp=9999999999&sig=bad"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cb.status(), 401);

    // Trigger pending approval and resolve via signed callback URL
    let c2 = client.clone();
    let b2 = base.clone();
    let req_task = tokio::spawn(async move {
        c2.get(format!(
            "{b2}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let pending: serde_json::Value = client
        .get(format!("{base}/api/v1/approvals"))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let req_id = pending[0]["req_id"].as_str().unwrap().to_string();
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 120;
    let sig = sign_approval_callback(lease_secret, &req_id, "approve_session", exp);
    // Step 1: GET renders confirmation HTML without mutating state (prevents link-preview auto-approval!)
    let cb_get = client
        .get(format!(
            "{base}/api/v1/approvals/{req_id}/callback?decision=approve_session&exp={exp}&sig={sig}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_get.status(), 200);
    assert!(
        cb_get
            .text()
            .await
            .unwrap()
            .contains("Confirm password-manager-mcp Action")
    );

    // Still pending after GET
    let still_pending: serde_json::Value = client
        .get(format!("{base}/api/v1/approvals"))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(still_pending.as_array().unwrap().len(), 1);

    // Step 2: POST actually executes the signed callback
    let cb_post = client
        .post(format!(
            "{base}/api/v1/approvals/{req_id}/callback?decision=approve_session&exp={exp}&sig={sig}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_post.status(), 200);

    let resolved_field: serde_json::Value = req_task.await.unwrap().json().await.unwrap();
    assert_eq!(
        resolved_field["value"],
        json!("ghp_demo_self_hosted_secret_token_12345")
    );
}

#[tokio::test]
async fn daemon_client_http_uds_and_write_rotate_end_to_end() {
    use password_manager_mcp::audit::AuditLogger;
    use password_manager_mcp::client::DaemonClient;
    use password_manager_mcp::policy::{
        AccessMode, ApprovalMode, PolicyAction, PolicyConfig, PolicyEngine, PolicyRule,
    };

    let tmp_snap =
        std::env::temp_dir().join(format!("1pw-write-test-{}.1pw.json", uuid::Uuid::new_v4()));
    let sk = SecretKey::generate();
    let email = "agent@example.com";
    let password = "correct-horse-battery-staple";
    let snap = EncryptedSnapshot::create_demo(email, password, &sk, 1_000).unwrap();
    snap.save(&tmp_snap).unwrap();

    let cfg = PolicyConfig {
        default_action: PolicyAction::Deny,
        default_lease_ttl_secs: 600,
        approval_mode: ApprovalMode::NonInteractive,
        approval_timeout_secs: 5,
        public_base_url: None,
        accounts: vec![],
        proxy_allowed_hosts: vec![],
        revocation_file: None,
        risk: Default::default(),
        webhooks: vec![],
        api_tokens: vec![],
        rules: vec![PolicyRule {
            name: "dev-full".into(),
            vaults: vec!["Dev-Agents".into()],
            items: vec!["*".into()],
            fields: vec!["*".into()],
            paths: vec!["*".into()],
            categories: vec!["*".into()],
            tags: vec!["*".into()],
            modes: vec![
                AccessMode::Metadata,
                AccessMode::ReadField,
                AccessMode::BlindInject,
                AccessMode::Write,
                AccessMode::Admin,
            ],
            action: PolicyAction::Auto,
            lease_ttl_secs: None,
            max_risk: None,
        }],
    };
    let engine = PolicyEngine::new(cfg, AuditLogger::in_memory(), None);
    let auk = AccountUnlockKey::new(email, password, sk.clone());
    let broker = VaultBroker::with_policy(vec!["Dev-Agents".into()], None, engine);
    broker
        .unlock_from_snapshot_with_path(&auk, &snap, "test-write", Some(tmp_snap.clone()))
        .await
        .unwrap();

    // 1. Start HTTP daemon
    let state = AppState::new(broker.clone(), Some("daemon-tok".into()));
    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let dc = DaemonClient::new(
        &format!("http://{addr}"),
        Some("daemon-tok".into()),
        None,
        "test-cli",
    )
    .unwrap();

    // Create a new encrypted item via DaemonClient -> POST /api/v1/items
    let created = dc
        .post_json(
            "/api/v1/items",
            &json!({
                "vault": "Dev-Agents",
                "title": "Stripe Test Key",
                "category": "102",
                "tags": ["payments"],
                "fields": [
                    {"id": "credential", "label": "API Key", "value": "sk_test_initial_111", "concealed": true}
                ]
            }),
        )
        .await
        .unwrap();
    assert_eq!(created["title"], json!("Stripe Test Key"));

    // Resolve via op:// URI through daemon
    let initial_val = dc
        .resolve_op_uri("op://Dev-Agents/Stripe Test Key/credential")
        .await
        .unwrap();
    assert_eq!(initial_val, "sk_test_initial_111");

    // Rotate secret via DaemonClient -> POST /api/v1/items/{id}/rotate
    let rotated = dc
        .post_json(
            "/api/v1/items/Stripe%20Test%20Key/rotate",
            &json!({
                "field": "credential",
                "vault": "Dev-Agents",
                "value": "sk_test_rotated_222"
            }),
        )
        .await
        .unwrap();
    assert_eq!(rotated["rotated"], json!(true));

    // Verify rotated value through daemon & MCP proxy
    let after_val = dc
        .resolve_op_uri("op://Dev-Agents/Stripe Test Key/credential")
        .await
        .unwrap();
    assert_eq!(after_val, "sk_test_rotated_222");

    let mcp_raw = dc
        .post_mcp_raw(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .await
        .unwrap()
        .unwrap();
    let mcp_json: serde_json::Value = serde_json::from_str(&mcp_raw).unwrap();
    let tool_names: Vec<&str> = mcp_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"op_create_item"));
    assert!(tool_names.contains(&"op_rotate_field"));

    // Reload encrypted snapshot from disk and confirm new item + rotated secret + passwordHistory persisted!
    let reloaded_snap = EncryptedSnapshot::load(&tmp_snap).unwrap();
    let broker2 = VaultBroker::new(vec!["Dev-Agents".into()], None);
    broker2
        .unlock_from_snapshot(&auk, &reloaded_snap, "reload-check")
        .await
        .unwrap();
    let reloaded_item = broker2
        .get_item("Stripe Test Key", Some("Dev-Agents"))
        .await
        .unwrap();
    assert_eq!(
        extract_field(&reloaded_item, "credential").as_deref(),
        Some("sk_test_rotated_222")
    );
    assert_eq!(
        reloaded_item.details["passwordHistory"][0]["value"],
        json!("sk_test_initial_111")
    );

    // 2. Also verify Unix Domain Socket DaemonClient on Unix
    #[cfg(unix)]
    {
        let sock_path =
            std::env::temp_dir().join(format!("1pw-uds-test-{}.sock", uuid::Uuid::new_v4()));
        let uds_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let uds_app = build_router(state);
        tokio::spawn(async move {
            axum::serve(uds_listener, uds_app).await.unwrap();
        });
        let uds_client = DaemonClient::new(
            &format!("unix://{}", sock_path.display()),
            Some("daemon-tok".into()),
            None,
            "uds-cli",
        )
        .unwrap();
        let val = uds_client
            .resolve_op_uri("op://Dev-Agents/Stripe Test Key/credential")
            .await
            .unwrap();
        assert_eq!(val, "sk_test_rotated_222");
        let _ = std::fs::remove_file(&sock_path);
    }

    let _ = std::fs::remove_file(&tmp_snap);
}

#[tokio::test]
async fn security_hardening_risk_guardrails_and_rich_items_end_to_end() {
    use axum::{Json, Router, routing::post};
    use password_manager_mcp::audit::AuditLogger;
    use password_manager_mcp::auth::{ApiTokenConfig, sha256_hex};
    use password_manager_mcp::client::DaemonClient;
    use password_manager_mcp::policy::{
        AccessMode, ApprovalMode, PolicyAction, PolicyConfig, PolicyEngine, PolicyRule,
        mint_capability_token,
    };
    use password_manager_mcp::risk::{GuardrailProfile, RiskConfig};

    // 1. Mock fast-model OpenAI-compatible risk scoring server
    let mock_risk_app = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<serde_json::Value>| async move {
            let user_msg = body["messages"][1]["content"].as_str().unwrap_or("");
            // Confirm raw secrets are NEVER sent to the fast risk model
            assert!(!user_msg.contains("ghp_demo_self_hosted_secret_token_12345"));
            assert!(!user_msg.contains("DEMO_PRIVATE_KEY_MATERIAL"));
            // Return high risk (88) for private_key, low risk (12) otherwise
            let (score, reason) = if user_msg.contains("private_key") {
                (88, "SSH private key reveal requested")
            } else {
                (12, "routine dev read")
            };
            Json(json!({
                "choices": [{
                    "message": {
                        "content": format!("{{\"score\":{score},\"reason\":\"{reason}\"}}")
                    }
                }]
            }))
        }),
    );
    let risk_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let risk_addr = risk_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(risk_listener, mock_risk_app).await.unwrap();
    });

    let lease_secret = "hardening-lease-secret";
    let meta_tok = "op1_tok_meta_only_mcp";
    let other_vault_tok = "op1_tok_other_vault";

    let cfg = PolicyConfig {
        default_action: PolicyAction::Deny,
        default_lease_ttl_secs: 600,
        approval_mode: ApprovalMode::NonInteractive,
        approval_timeout_secs: 5,
        public_base_url: None,
        accounts: vec![],
        proxy_allowed_hosts: vec![],
        revocation_file: None,
        risk: RiskConfig {
            enabled: true,
            profile: GuardrailProfile::Guarded,
            deny_critical: true,
            model_url: Some(format!("http://{risk_addr}/v1/chat/completions")),
            model: Some("fast-mock-model".into()),
            api_key: None,
            timeout_ms: 1500,
            fail_closed: false,
        },
        webhooks: vec![],
        api_tokens: vec![
            ApiTokenConfig {
                name: "meta-only".into(),
                sha256: Some(sha256_hex(meta_tok)),
                token: None,
                caller: Some("meta-bot".into()),
                allowed_vaults: vec!["Dev-Agents".into()],
                allowed_modes: vec![AccessMode::Metadata],
            },
            ApiTokenConfig {
                name: "other-vault-bot".into(),
                sha256: Some(sha256_hex(other_vault_tok)),
                token: None,
                caller: Some("other-bot".into()),
                allowed_vaults: vec!["Other-Vault".into()],
                allowed_modes: vec![AccessMode::Metadata],
            },
        ],
        rules: vec![
            PolicyRule {
                name: "meta-and-blind".into(),
                vaults: vec!["*".into()],
                items: vec!["*".into()],
                fields: vec!["*".into()],
                paths: vec!["*".into()],
                categories: vec!["*".into()],
                tags: vec!["*".into()],
                modes: vec![AccessMode::Metadata, AccessMode::BlindInject],
                action: PolicyAction::Auto,
                lease_ttl_secs: None,
                max_risk: None,
            },
            PolicyRule {
                name: "dev-otp-note-sshpub".into(),
                vaults: vec!["Dev-Agents".into()],
                items: vec!["*".into()],
                fields: vec!["otp".into(), "notesPlain".into(), "public_key".into()],
                paths: vec!["*".into()],
                categories: vec!["*".into()],
                tags: vec!["*".into()],
                modes: vec![AccessMode::ReadField],
                action: PolicyAction::Auto,
                lease_ttl_secs: None,
                max_risk: None,
            },
            PolicyRule {
                name: "ssh-private-auto-attempted".into(),
                vaults: vec!["Dev-Agents".into()],
                items: vec!["*".into()],
                fields: vec!["private_key".into()],
                paths: vec!["*".into()],
                categories: vec!["ssh_key".into()],
                tags: vec!["*".into()],
                modes: vec![AccessMode::RawReveal],
                action: PolicyAction::Auto,
                lease_ttl_secs: None,
                max_risk: None,
            },
        ],
    };

    let engine = PolicyEngine::new(cfg, AuditLogger::in_memory(), Some(lease_secret.into()));
    let sk = SecretKey::generate();
    let email = "agent@example.com";
    let password = "correct-horse-battery-staple";
    let snap = EncryptedSnapshot::create_demo(email, password, &sk, 1_000).unwrap();
    let auk = AccountUnlockKey::new(email, password, sk);
    let broker = VaultBroker::with_policy(vec!["Dev-Agents".into()], None, engine);
    broker
        .unlock_from_snapshot(&auk, &snap, "test-hardening")
        .await
        .unwrap();

    let state = AppState::new(broker.clone(), Some("admin-tok".into()));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // C1: Scoped metadata-only token CANNOT call op_read_field over POST /mcp
    let mcp_denied: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .header("X-API-Key", meta_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "op_read_field",
                "arguments": { "item": "GitHub Personal Access Token", "field": "credential" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_denied["result"]["isError"], json!(true));

    // H3: Scoped token for Other-Vault gets empty vault & item lists (cannot enumerate Dev-Agents)
    let other_vaults: serde_json::Value = client
        .get(format!("{base}/api/v1/vaults"))
        .header("X-API-Key", other_vault_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(other_vaults.as_array().unwrap().len(), 0);

    // H12: /ui serves nonce-based CSP without 'unsafe-inline' in script-src
    let ui_resp = client.get(format!("{base}/ui")).send().await.unwrap();
    let csp = ui_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'nonce-"));
    assert!(!csp.contains("script-src 'unsafe-inline'"));

    // H14: op_get_item(reveal=false) redacts notesPlain and OTP fields
    let redacted_gh: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token"
        ))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(redacted_gh["details"]["notesPlain"], json!("[REDACTED]"));
    assert_eq!(
        redacted_gh["details"]["fields"][2]["value"],
        json!("[REDACTED]")
    );

    // C4: BlindInject-only capability token works on POST /api/v1/inject/resolve (DaemonClient) but fails on read_field
    let (blind_tok, _) = mint_capability_token(
        lease_secret,
        "blind-runner",
        vec!["Dev-Agents".into()],
        vec!["*".into()],
        vec![AccessMode::BlindInject],
        300,
    )
    .unwrap();
    let dc_blind = DaemonClient::new(&base, None, Some(blind_tok.clone()), "blind-runner").unwrap();
    let injected = dc_blind
        .resolve_op_uri("op://Dev-Agents/GitHub Personal Access Token/credential")
        .await
        .unwrap();
    assert_eq!(injected, "ghp_demo_self_hosted_secret_token_12345");
    let read_denied = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token/fields/credential"
        ))
        .header("Authorization", format!("Lease {blind_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(read_denied.status(), 403);

    // Rich items: Live TOTP, Secure Note, SSH key metadata, and Category/Tag filters
    let otp_resp: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/items/GitHub%20Personal%20Access%20Token/otp"
        ))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = otp_resp["otp"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("expected otp.code in response, got: {otp_resp}"));
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));

    let note_resp: serde_json::Value = client
        .get(format!("{base}/api/v1/items/Dev%20Runbook%20Note/note"))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        note_resp["notes"]
            .as_str()
            .unwrap()
            .contains("Deploy checklist")
    );

    // SSH public key succeeds, but SSH private key is BLOCKED by GuardrailProfile::Guarded + fast-model Critical score (88)!
    let ssh_pub: serde_json::Value = client
        .get(format!("{base}/api/v1/items/Dev%20SSH%20Key/ssh"))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        ssh_pub["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519 ")
    );
    assert!(ssh_pub.get("private_key").is_none());

    let ssh_priv_blocked = client
        .get(format!(
            "{base}/api/v1/items/Dev%20SSH%20Key/ssh?include_private=true"
        ))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(ssh_priv_blocked.status(), 403);

    // Category & tag filters
    let ssh_only: serde_json::Value = client
        .get(format!("{base}/api/v1/items?category=ssh_key"))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ssh_only.as_array().unwrap().len(), 1);
    assert_eq!(ssh_only[0]["title"], json!("Dev SSH Key"));

    let runbook_only: serde_json::Value = client
        .get(format!("{base}/api/v1/items?tag=notes"))
        .bearer_auth("admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(runbook_only.as_array().unwrap().len(), 1);
    assert_eq!(runbook_only[0]["title"], json!("Dev Runbook Note"));
}

#[tokio::test]
async fn tcp_transport_blocks_blind_inject_and_rate_limits_auth() {
    use password_manager_mcp::audit::AuditLogger;
    use password_manager_mcp::policy::{
        AccessMode, PolicyConfig, PolicyEngine, mint_capability_token,
    };
    use password_manager_mcp::server::TransportKind;
    use std::time::Duration;

    let lease_secret = "tcp-gate-lease-secret";
    let engine = PolicyEngine::new(
        PolicyConfig {
            revocation_file: None,
            ..PolicyConfig::default()
        },
        AuditLogger::in_memory(),
        Some(lease_secret.into()),
    );
    let sk = SecretKey::generate();
    let snap = EncryptedSnapshot::create_demo(
        "agent@example.com",
        "correct-horse-battery-staple",
        &sk,
        1_000,
    )
    .unwrap();
    let auk = AccountUnlockKey::new("agent@example.com", "correct-horse-battery-staple", sk);
    let broker = VaultBroker::with_policy(vec!["Dev-Agents".into()], None, engine);
    broker
        .unlock_from_snapshot(&auk, &snap, "tcp-gate")
        .await
        .unwrap();

    let state = AppState::new(broker.clone(), Some("s3cret-global-token".into()));
    let app = build_router(state).layer(axum::Extension(TransportKind::Tcp));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let svc = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move {
        axum::serve(listener, svc).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Blind-inject-only capability token CANNOT extract raw secrets over TCP.
    let (blind_tok, _) = mint_capability_token(
        lease_secret,
        "blind-runner",
        vec!["Dev-Agents".into()],
        vec!["*".into()],
        vec![AccessMode::BlindInject],
        300,
    )
    .unwrap();
    let denied = client
        .post(format!("{base}/api/v1/inject/resolve"))
        .header("Authorization", format!("Lease {blind_tok}"))
        .json(&json!({ "uri": "op://Dev-Agents/GitHub Personal Access Token/credential" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        denied.status(),
        403,
        "blind-only lease must be rejected over TCP"
    );

    // 2. The same token still works over a trusted-local (UDS-equivalent) transport.
    let local_state = AppState::new(broker, None);
    let local_app = build_router(local_state).layer(axum::Extension(TransportKind::Uds));
    let local_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(local_listener, local_app).await.unwrap();
    });
    let local_base = format!("http://{local_addr}");
    let local_client = reqwest::Client::new();
    let allowed = local_client
        .post(format!("{local_base}/api/v1/inject/resolve"))
        .header("Authorization", format!("Lease {blind_tok}"))
        .json(&json!({ "uri": "op://Dev-Agents/GitHub Personal Access Token/credential" }))
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), 200);
    let value: serde_json::Value = allowed.json().await.unwrap();
    assert_eq!(
        value["value"],
        json!("ghp_demo_self_hosted_secret_token_12345")
    );

    // 4. Global-token callers are bound to the token fingerprint; X-OP1-Caller cannot impersonate.
    let attributed = client
        .get(format!("{base}/api/v1/vaults"))
        .header("Authorization", "Bearer s3cret-global-token")
        .header("X-OP1-Caller", "claude-agent")
        .send()
        .await
        .unwrap();
    assert_eq!(attributed.status(), 200);
    let audit: serde_json::Value = client
        .get(format!("{base}/api/v1/audit?limit=5"))
        .header("Authorization", "Bearer s3cret-global-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = audit.as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["caller"].as_str().unwrap_or("").starts_with("tok_")),
        "bearer caller must be fingerprint-bound, not the spoofed X-OP1-Caller header"
    );

    // 3. Failed-auth rate limiting: after 30 bad-token 401s the peer gets 429.
    let mut saw_429 = false;
    for _ in 0..32 {
        let resp = client
            .get(format!("{base}/api/v1/vaults"))
            .header("Authorization", "Bearer wrong-token")
            .send()
            .await
            .unwrap();
        if resp.status() == 429 {
            saw_429 = true;
        }
    }
    assert!(saw_429, "expected 429 after repeated failed auths");
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[tokio::test]
async fn revoked_jti_persistence_and_policy_dry_run() {
    use password_manager_mcp::audit::AuditLogger;
    use password_manager_mcp::policy::{
        AccessMode, AuthzRequest, PolicyConfig, PolicyEngine, mint_capability_token,
    };

    let dir = std::env::temp_dir().join(format!("pm-mcp-revoke-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let revocation_file = dir.join("revoked-jtis.json");
    let secret = "persistence-lease-secret";

    let mk_cfg = || PolicyConfig {
        revocation_file: Some(revocation_file.clone()),
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(mk_cfg(), AuditLogger::in_memory(), Some(secret.into()));
    let (tok, claims) = mint_capability_token(
        secret,
        "ci-runner",
        vec!["Dev-Agents".into()],
        vec!["*".into()],
        vec![AccessMode::BlindInject],
        600,
    )
    .unwrap();
    assert!(engine.verify_lease_identity(&tok).await.is_ok());
    assert!(engine.revoke_lease(&claims.jti).await);
    assert!(engine.verify_lease_identity(&tok).await.is_err());
    assert!(
        revocation_file.exists(),
        "revocation file must be persisted"
    );

    // A fresh engine (daemon restart) must still consider the JTI revoked.
    let engine2 = PolicyEngine::new(mk_cfg(), AuditLogger::in_memory(), Some(secret.into()));
    assert!(
        engine2.verify_lease_identity(&tok).await.is_err(),
        "revoked JTI must survive an engine restart"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Policy dry run: read_field on a prod-named vault escalates or denies, never returns secrets.
    let dry_engine = PolicyEngine::permissive_default();
    let outcome = dry_engine
        .evaluate_dry(&AuthzRequest {
            caller: "simulated-agent".into(),
            action: "cli_get_field".into(),
            vault: Some("Production".into()),
            item: Some("Stripe API Key".into()),
            field: Some("credential".into()),
            category: None,
            tags: vec![],
            mode: AccessMode::ReadField,
            capability_token: None,
        })
        .await;
    assert_eq!(outcome.matched_rule, "default");
    assert!(!outcome.risk_reasons.is_empty());
}

#[tokio::test]
async fn ssh_agent_lists_and_signs_without_exposing_private_key() {
    use base64::Engine as _;
    use password_manager_mcp::policy::{PolicyConfig, PolicyEngine};
    use password_manager_mcp::risk::{GuardrailProfile, RiskConfig};
    use password_manager_mcp::sshagent;
    use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
    use ssh_key::{LineEnding, PrivateKey};
    // Ed25519PublicKey lives under ssh_key::public
    use ssh_key::public::Ed25519PublicKey;

    // Real Ed25519 keypair, stored in OpenSSH PEM format like 1Password does.
    let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let verifying = signing.verifying_key();
    let kp = Ed25519Keypair {
        public: Ed25519PublicKey(verifying.to_bytes()),
        private: Ed25519PrivateKey::from_bytes(&signing.to_bytes()),
    };
    let pem = PrivateKey::new(KeypairData::Ed25519(kp), "agent-test")
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap()
        .to_string();
    assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    // OpenSSH format: base64 of the wire blob (string "ssh-ed25519" + string pubkey bytes)
    let mut wire = Vec::new();
    wire.extend_from_slice(&11u32.to_be_bytes());
    wire.extend_from_slice(b"ssh-ed25519");
    wire.extend_from_slice(&32u32.to_be_bytes());
    wire.extend_from_slice(&verifying.to_bytes());
    let pub_pem = format!(
        "ssh-ed25519 {} agent-test",
        base64::engine::general_purpose::STANDARD.encode(wire)
    );

    let engine = PolicyEngine::new(
        PolicyConfig {
            risk: RiskConfig {
                profile: GuardrailProfile::Auto,
                ..RiskConfig::default()
            },
            ..PolicyConfig::default()
        },
        password_manager_mcp::audit::AuditLogger::in_memory(),
        None,
    );
    let sk = SecretKey::generate();
    let snap = EncryptedSnapshot::create_demo(
        "agent@example.com",
        "correct-horse-battery-staple",
        &sk,
        1_000,
    )
    .unwrap();
    let auk = AccountUnlockKey::new("agent@example.com", "correct-horse-battery-staple", sk);
    let broker = VaultBroker::with_policy(vec!["Dev-Agents".into()], None, engine);
    broker
        .unlock_from_snapshot(&auk, &snap, "agent-test")
        .await
        .unwrap();

    let created = broker
        .create_item(
            "Dev-Agents",
            "Agent Test Key",
            "114",
            vec![
                password_manager_mcp::broker::NewFieldSpec {
                    id: "public_key".into(),
                    label: "public key".into(),
                    value: pub_pem.clone(),
                    concealed: false,
                },
                password_manager_mcp::broker::NewFieldSpec {
                    id: "private_key".into(),
                    label: "private key".into(),
                    value: pem.clone(),
                    concealed: true,
                },
            ],
            None,
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(created.title, "Agent Test Key");

    // 1. Identity listing (metadata mode) exposes only the public blob + title.
    let identities = sshagent::list_identities(&broker).await.unwrap();
    let mine = identities
        .iter()
        .find(|i| i.title == "Agent Test Key")
        .expect("identity listed");
    assert_eq!(mine.algorithm, "ssh-ed25519");
    assert_eq!(mine.blob, sshagent::public_key_blob(&pub_pem).unwrap());

    // 2. Signing under ssh_sign mode returns a valid signature over the challenge.
    let challenge = b"ssh-signature-challenge-bytes";
    let blob = sshagent::public_key_blob(&pub_pem).unwrap();
    let sig = sshagent::sign_identity(&broker, "agent-cli", None, &blob, challenge, 0)
        .await
        .unwrap();
    // <string algo><string sig>
    assert_eq!(&sig[4..15], b"ssh-ed25519");
    let sig_len = u32::from_be_bytes(sig[15..19].try_into().unwrap()) as usize;
    assert_eq!(sig_len, 64);
    let sig_bytes: [u8; 64] = sig[19..19 + 64].try_into().unwrap();
    verifying
        .verify_strict(challenge, &ed25519_dalek::Signature::from_bytes(&sig_bytes))
        .expect("signature must verify");

    // 3. The private key never appears in any output of the sign path.
    assert!(!String::from_utf8_lossy(&sig).contains("BEGIN OPENSSH"));
}

#[tokio::test]
async fn mcp_2025_06_18_transport_features() {
    let sk = SecretKey::generate();
    let snap = EncryptedSnapshot::create_demo(
        "agent@example.com",
        "correct-horse-battery-staple",
        &sk,
        1_000,
    )
    .unwrap();
    let auk = AccountUnlockKey::new("agent@example.com", "correct-horse-battery-staple", sk);
    use password_manager_mcp::policy::PolicyEngine;
    let broker = VaultBroker::with_policy(
        vec!["Dev-Agents".into()],
        None,
        PolicyEngine::permissive_default(),
    );
    broker
        .unlock_from_snapshot(&auk, &snap, "mcp-transport")
        .await
        .unwrap();
    let state = AppState::new(broker, Some("transport-tok".into()));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. initialize negotiates the newest protocol version and issues a session id.
    let init: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("transport-tok")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(init["result"]["protocolVersion"], json!("2025-06-18"));
    assert!(init["result"]["capabilities"]["resources"].is_object());
    assert!(init["result"]["capabilities"]["prompts"].is_object());

    // Older clients get their requested version echoed back.
    let legacy: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("transport-tok")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(legacy["result"]["protocolVersion"], json!("2024-11-05"));

    // 2. Batch array support: multiple requests in one POST, responses in order.
    let batch: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("transport-tok")
        .json(&json!([
            { "jsonrpc": "2.0", "id": 1, "method": "ping" },
            { "jsonrpc": "2.0", "id": 2, "method": "prompts/list" }
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch.as_array().unwrap().len(), 2);
    assert_eq!(batch[0]["result"], json!({}));
    assert!(batch[1]["result"]["prompts"].as_array().unwrap().len() >= 2);

    // 3. Prompts + resources.
    let prompt: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("transport-tok")
        .json(&json!({
            "jsonrpc": "2.0", "id": 3, "method": "prompts/get",
            "params": { "name": "rotate-a-secret" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!prompt["result"]["messages"].as_array().unwrap().is_empty());

    let resources: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("transport-tok")
        .json(&json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resource_list = resources["result"]["resources"].as_array().unwrap();
    assert!(
        resource_list
            .iter()
            .any(|r| r["uri"] == json!("pm://Dev-Agents"))
    );

    let read: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("transport-tok")
        .json(&json!({
            "jsonrpc": "2.0", "id": 5, "method": "resources/read",
            "params": { "uri": "pm://Dev-Agents" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = read["result"]["contents"][0]["text"].as_str().unwrap();
    let summaries: serde_json::Value = serde_json::from_str(text).unwrap();
    assert!(
        summaries
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["title"] == json!("GitHub Personal Access Token"))
    );

    // 4. GET /mcp without a session id is rejected (spec: Bad Request).
    let no_session = client
        .get(format!("{base}/mcp"))
        .bearer_auth("transport-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(no_session.status(), 400);
}

/// Live Bitwarden sync test against a real/self-hosted Vaultwarden instance.
/// Skipped unless these env vars are set:
///   PM_TEST_BW_URL, PM_TEST_BW_EMAIL, PM_TEST_BW_PASSWORD
/// Run explicitly:  cargo test --test end_to_end bitwarden_live -- --ignored
#[tokio::test]
#[ignore = "requires a live Vaultwarden/Bitwarden instance (set PM_TEST_BW_* env vars)"]
async fn bitwarden_live_sync_roundtrip() {
    let Ok(url) = std::env::var("PM_TEST_BW_URL") else {
        return;
    };
    let Ok(email) = std::env::var("PM_TEST_BW_EMAIL") else {
        return;
    };
    let Ok(password) = std::env::var("PM_TEST_BW_PASSWORD") else {
        return;
    };
    use password_manager_mcp::protocol::bitwarden::BitwardenEndpoints;

    let endpoints = BitwardenEndpoints::resolve(Some(&url), None, None);
    let broker = VaultBroker::new(vec![], None);
    let (summary, snapshot) = broker
        .unlock_bitwarden_live(&email, Some(&url), &email, &password, None, None)
        .await
        .expect("live Vaultwarden sync failed");
    let _ = endpoints;
    println!(
        "synced account '{}' ({}): {} folders, {} ciphers",
        summary.name,
        summary.provider,
        snapshot.folders.len(),
        snapshot.ciphers.len()
    );
}

// NOTE(Windows): this test currently hard-crashes init-demo on Windows
// (exit 0xC000013D, no stderr) — needs debugging on a Windows machine before it can run there.
#[cfg(unix)]
#[tokio::test]
async fn bitwarden_import_maps_camelcase_and_field_types() {
    // Drives the built binary end-to-end: import a standard Bitwarden export and verify
    // camelCase card keys, hidden (type 1) custom fields, and login-object validation.
    let bin = env!("CARGO_BIN_EXE_password-manager-mcp");
    let dir = std::env::temp_dir().join(format!("pm-import-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let sk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 34 uppercase alphanumerics
    let init_output = std::process::Command::new(bin)
        .args([
            "init-demo",
            "--out",
            &dir.join("vault.1pw.json").to_string_lossy(),
            "--email",
            "dev@example.com",
            "--password",
            "correct-horse-battery-staple",
            "--secret-key",
            sk,
        ])
        .output()
        .unwrap();
    assert!(
        init_output.status.success(),
        "init-demo failed: status={:?} stderr={}",
        init_output.status,
        String::from_utf8_lossy(&init_output.stderr)
    );

    let export = json!({
        "encrypted": false,
        "folders": [],
        "items": [
            {"id": "c1", "type": 3, "name": "Visa", "card": {
                "cardholderName": "A. Holder", "brand": "visa", "number": "4111111111111111",
                "expMonth": "12", "expYear": "2029", "code": "123"
            }},
            {"id": "h1", "type": 1, "name": "Hidden Field Login",
             "login": {"username": "u", "password": "p-with-length-16x"},
             "fields": [{"name": "secret-attr", "value": "hidden-value", "type": 1}]},
            {"id": "n1", "type": 1, "name": "Login Without Login Object"}
        ]
    });
    let export_path = dir.join("export.json");
    std::fs::write(&export_path, serde_json::to_string(&export).unwrap()).unwrap();

    let run = |args: &[&str]| {
        let mut cmd = std::process::Command::new(bin);
        cmd.env("OP1_SNAPSHOT", dir.join("vault.1pw.json"))
            .env("OP1_EMAIL", "dev@example.com")
            .env("OP1_PASSWORD", "correct-horse-battery-staple")
            .env("OP1_SECRET_KEY", sk)
            .args(args);
        cmd.output().unwrap()
    };
    let summary = run(&[
        "import",
        "--file",
        &export_path.to_string_lossy(),
        "--vault",
        "Dev-Agents",
    ]);
    let summary_json: serde_json::Value = serde_json::from_slice(&summary.stdout).unwrap();
    assert_eq!(
        summary_json["imported"],
        json!(2),
        "card + hidden-field login imported"
    );
    assert_eq!(
        summary_json["skipped"],
        json!(1),
        "login without login object skipped"
    );
    assert_eq!(
        summary_json["skipped_items"][0]["title"],
        json!("Login Without Login Object")
    );

    // Card number must be present as a concealed field (verify via get with reveal).
    let card: serde_json::Value =
        serde_json::from_slice(&run(&["get", "Visa", "--reveal"]).stdout).unwrap();
    let card_fields = card["details"]["fields"].as_array().unwrap();
    assert!(card_fields.iter().any(|f| f["id"] == "card_number"
        && f["type"] == "CONCEALED"
        && f["value"] == "4111111111111111"));
    assert!(
        card_fields
            .iter()
            .any(|f| f["label"] == "cardholder" && f["value"] == "A. Holder")
    );

    // Hidden custom field must be CONCEALED (type discriminator 1).
    let hidden: serde_json::Value =
        serde_json::from_slice(&run(&["get", "Hidden Field Login", "--reveal"]).stdout).unwrap();
    let hidden_fields = hidden["details"]["fields"].as_array().unwrap();
    let attr = hidden_fields
        .iter()
        .find(|f| f["label"] == "secret-attr")
        .expect("custom field imported");
    assert_eq!(
        attr["type"], "CONCEALED",
        "type-1 custom field must be concealed"
    );

    std::fs::remove_dir_all(&dir).ok();
}
