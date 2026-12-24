use crate::auth::{AuthIdentity, TokenVerifier};
use crate::broker::VaultBroker;
use crate::error::OpError;
use crate::mcp::{
    JsonRpcRequest, JsonRpcResponse, extract_field, handle_mcp_request_with_context, item_summary,
    redact_concealed,
};
use crate::policy::{AccessMode, ApprovalOutcome, AuthzRequest};
use crate::ui::UI_HTML;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub broker: VaultBroker,
    pub tokens: Arc<TokenVerifier>,
    /// Optional trusted reverse-proxy user header (e.g. `Tailscale-User-Login`, `X-Forwarded-User`).
    pub trust_proxy_header: Option<Arc<String>>,
}

impl AppState {
    pub fn new(broker: VaultBroker, api_token: Option<String>) -> Self {
        let named = broker.policy().config().api_tokens.clone();
        let tokens = TokenVerifier::new(api_token.as_deref(), &named)
            .expect("valid api_tokens configuration");
        Self {
            broker,
            tokens: Arc::new(tokens),
            trust_proxy_header: None,
        }
    }

    pub fn with_proxy_header(mut self, header: Option<String>) -> Self {
        self.trust_proxy_header = header
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .map(Arc::new);
        self
    }
}

fn check_csrf_headers(headers: &HeaderMap) -> Result<(), Response> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && sfs.eq_ignore_ascii_case("cross-site")
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cross-site request blocked" })),
        )
            .into_response());
    }
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        let origin_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .map(|rest| rest.split('/').next().unwrap_or(rest));
        let req_host = headers.get("host").and_then(|v| v.to_str().ok());
        if let (Some(oh), Some(rh)) = (origin_host, req_host)
            && !oh.eq_ignore_ascii_case(rh)
        {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "origin mismatch blocked" })),
            )
                .into_response());
        }
    }
    Ok(())
}

fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<AuthIdentity, Response> {
    check_csrf_headers(headers)?;

    // 1. Authorization: Bearer <tok> OR Authorization: Lease <tok>
    if let Some(auth_hdr) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some((scheme, raw_tok)) = auth_hdr.split_once(' ')
    {
        let tok = raw_tok.trim();
        if scheme.eq_ignore_ascii_case("bearer")
            && let Some(id) = state.tokens.verify(tok)
        {
            return Ok(id);
        }
        if scheme.eq_ignore_ascii_case("lease")
            && let Ok(claims) = state.broker.policy().verify_lease_identity(tok)
        {
            return Ok(AuthIdentity {
                caller: claims.caller,
                method: "lease",
                allowed_vaults: claims.vaults,
                allowed_modes: claims.modes,
            });
        }
    }

    // 2. X-API-Key: <tok>
    if let Some(key) = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some(id) = state.tokens.verify(key)
    {
        return Ok(id);
    }

    // 3. Standalone X-OP1-Lease capability token (allows scoped CI/agents without global API token)
    if let Some(lease_tok) = extract_lease_token(headers)
        && let Ok(claims) = state.broker.policy().verify_lease_identity(&lease_tok)
    {
        return Ok(AuthIdentity {
            caller: claims.caller,
            method: "lease",
            allowed_vaults: claims.vaults,
            allowed_modes: claims.modes,
        });
    }

    // 4. Opt-in trusted reverse proxy user header (Tailscale Serve / Cloudflare Access / mTLS proxy)
    if let Some(hdr_name) = &state.trust_proxy_header
        && let Some(user) = headers
            .get(hdr_name.as_str())
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Ok(AuthIdentity {
            caller: user.to_string(),
            method: "proxy_header",
            allowed_vaults: Vec::new(),
            allowed_modes: Vec::new(),
        });
    }

    // 5. If no tokens are configured (e.g. loopback/UDS local dev), allow with default identity
    if !state.tokens.requires_auth() && state.trust_proxy_header.is_none() {
        return Ok(AuthIdentity {
            caller: "local".into(),
            method: "unauthenticated",
            allowed_vaults: Vec::new(),
            allowed_modes: Vec::new(),
        });
    }

    Err((
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response())
}

fn require_admin_auth(id: &AuthIdentity) -> Result<(), Response> {
    if id.method == "lease" {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "lease tokens cannot access admin endpoints" })),
        )
            .into_response());
    }
    if !id.allowed_modes.is_empty() && !id.allowed_modes.contains(&AccessMode::Admin) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "scoped token lacks admin mode" })),
        )
            .into_response());
    }
    Ok(())
}

fn enforce_identity_scope(
    id: &AuthIdentity,
    vault: Option<&str>,
    mode: AccessMode,
) -> Result<(), Response> {
    if !id.allowed_modes.is_empty() && !id.allowed_modes.contains(&mode) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": format!("token not authorized for mode '{}'", mode.as_str()) })),
        )
            .into_response());
    }
    if !id.allowed_vaults.is_empty()
        && let Some(v) = vault
        && !id
            .allowed_vaults
            .iter()
            .any(|p| p == "*" || crate::policy::glob_match_ci(p, v))
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": format!("token not authorized for vault '{v}'") })),
        )
            .into_response());
    }
    Ok(())
}

fn extract_caller_for(headers: &HeaderMap, id: &AuthIdentity) -> String {
    if id.method == "scoped_token" || id.method == "lease" || id.method == "proxy_header" {
        // Cryptographically bound caller identity takes precedence over client-supplied header.
        return id.caller.clone();
    }
    headers
        .get("x-op1-caller")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| id.caller.clone())
}

fn extract_lease_token(headers: &HeaderMap) -> Option<String> {
    if let Some(tok) = headers
        .get("x-op1-lease")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Some(tok);
    }
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let (scheme, tok) = s.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("lease") {
                Some(tok.trim().to_string())
            } else {
                None
            }
        })
        .filter(|s| !s.is_empty())
}

fn map_err(e: OpError) -> Response {
    let status = match e {
        OpError::Locked => StatusCode::LOCKED,
        OpError::NotFound(_) => StatusCode::NOT_FOUND,
        OpError::Unauthorized(_) => StatusCode::FORBIDDEN,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": e.to_string() }))).into_response()
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ui", get(ui_page))
        .route("/api/v1/status", get(api_status))
        .route("/api/v1/lock", post(api_lock))
        .route("/api/v1/vaults", get(api_vaults))
        .route("/api/v1/items", get(api_items))
        .route("/api/v1/items/{id}", get(api_get_item))
        .route("/api/v1/items/{id}/fields/{field}", get(api_get_field))
        .route("/api/v1/leases", get(api_list_leases))
        .route("/api/v1/leases/revoke", post(api_revoke_leases))
        .route("/api/v1/approvals", get(api_list_approvals))
        .route("/api/v1/approvals/{id}/approve", post(api_approve_pending))
        .route("/api/v1/approvals/{id}/deny", post(api_deny_pending))
        .route(
            "/api/v1/approvals/{id}/callback",
            get(api_approval_callback),
        )
        .route("/api/v1/audit", get(api_audit_tail))
        .route("/mcp", post(mcp_http))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "1pw-mcp" }))
}

async fn ui_page() -> impl IntoResponse {
    (
        [
            (
                "content-security-policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("cache-control", "no-store"),
        ],
        Html(UI_HTML),
    )
}

async fn api_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    check_auth(&state, &headers)?;
    let st = state.broker.status().await;
    Ok(Json(serde_json::to_value(st).unwrap()))
}

async fn api_lock(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let id = check_auth(&state, &headers)?;
    require_admin_auth(&id)?;
    let caller = extract_caller_for(&headers, &id);
    state.broker.lock_by(&caller).await;
    Ok(Json(json!({ "locked": true })))
}

async fn api_vaults(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let id = check_auth(&state, &headers)?;
    enforce_identity_scope(&id, None, AccessMode::Metadata)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller_for(&headers, &id),
            action: "api_vaults".into(),
            vault: None,
            item: None,
            field: None,
            mode: AccessMode::Metadata,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let vaults = state.broker.list_vaults().await.map_err(map_err)?;
    Ok(Json(serde_json::to_value(vaults).unwrap()))
}

#[derive(Deserialize)]
struct ItemsQuery {
    vault: Option<String>,
    q: Option<String>,
}

async fn api_items(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<ItemsQuery>,
) -> Result<Json<Value>, Response> {
    let id = check_auth(&state, &headers)?;
    enforce_identity_scope(&id, params.vault.as_deref(), AccessMode::Metadata)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller_for(&headers, &id),
            action: "api_items".into(),
            vault: params.vault.clone(),
            item: None,
            field: None,
            mode: AccessMode::Metadata,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let items = match params.q.as_deref() {
        Some(q) if !q.is_empty() => state
            .broker
            .search_items(q, params.vault.as_deref())
            .await
            .map_err(map_err)?,
        _ => state
            .broker
            .list_items(params.vault.as_deref())
            .await
            .map_err(map_err)?,
    };
    let summaries: Vec<Value> = items.iter().map(item_summary).collect();
    Ok(Json(Value::Array(summaries)))
}

#[derive(Deserialize)]
struct GetItemQuery {
    vault: Option<String>,
    #[serde(default)]
    reveal: bool,
}

async fn api_get_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<GetItemQuery>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers)?;
    let mut item = state
        .broker
        .get_item(&id, params.vault.as_deref())
        .await
        .map_err(map_err)?;
    let resolved_vault = state
        .broker
        .vault_name_for_uuid(&item.vault_uuid)
        .await
        .or_else(|| params.vault.clone());
    let mode = if params.reveal {
        AccessMode::RawReveal
    } else {
        AccessMode::Metadata
    };
    enforce_identity_scope(&auth_id, resolved_vault.as_deref(), mode)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller_for(&headers, &auth_id),
            action: "api_get_item".into(),
            vault: resolved_vault,
            item: Some(item.title.clone()),
            field: None,
            mode,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    if !params.reveal {
        redact_concealed(&mut item.details);
    }
    Ok(Json(serde_json::to_value(item).unwrap()))
}

#[derive(Deserialize)]
struct GetFieldQuery {
    vault: Option<String>,
}

async fn api_get_field(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, field)): Path<(String, String)>,
    Query(params): Query<GetFieldQuery>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers)?;
    let item = state
        .broker
        .get_item(&id, params.vault.as_deref())
        .await
        .map_err(map_err)?;
    let resolved_vault = state
        .broker
        .vault_name_for_uuid(&item.vault_uuid)
        .await
        .or_else(|| params.vault.clone());
    enforce_identity_scope(&auth_id, resolved_vault.as_deref(), AccessMode::ReadField)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller_for(&headers, &auth_id),
            action: "api_get_field".into(),
            vault: resolved_vault,
            item: Some(item.title.clone()),
            field: Some(field.clone()),
            mode: AccessMode::ReadField,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let val = extract_field(&item, &field)
        .ok_or_else(|| map_err(OpError::NotFound(format!("field '{field}' not found"))))?;
    Ok(Json(json!({
        "item": item.title,
        "uuid": item.uuid,
        "field": field,
        "value": val
    })))
}

async fn api_list_leases(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers)?;
    require_admin_auth(&auth_id)?;
    let leases = state.broker.policy().list_leases().await;
    Ok(Json(serde_json::to_value(leases).unwrap()))
}

#[derive(Deserialize)]
struct RevokeLeaseBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    all: bool,
}

async fn api_revoke_leases(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RevokeLeaseBody>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers)?;
    require_admin_auth(&auth_id)?;
    if !body.all
        && let Some(id) = body.id
    {
        let revoked = state.broker.policy().revoke_lease(&id).await;
        Ok(Json(json!({ "revoked": revoked, "id": id })))
    } else {
        let count = state.broker.policy().revoke_all_leases().await;
        Ok(Json(json!({ "revoked_all": count })))
    }
}

async fn api_list_approvals(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers)?;
    require_admin_auth(&auth_id)?;
    let pending = state.broker.policy().list_pending().await;
    Ok(Json(serde_json::to_value(pending).unwrap()))
}

#[derive(Deserialize)]
struct ApproveBody {
    #[serde(default = "default_true")]
    session: bool,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}

async fn api_approve_pending(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<ApproveBody>>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers)?;
    require_admin_auth(&auth_id)?;
    let (session, ttl) = match body {
        Some(Json(b)) => (
            b.session,
            b.ttl_secs
                .unwrap_or(state.broker.policy().config().default_lease_ttl_secs),
        ),
        None => (true, state.broker.policy().config().default_lease_ttl_secs),
    };
    let outcome = if session {
        ApprovalOutcome::ApproveSession { ttl_secs: ttl }
    } else {
        ApprovalOutcome::ApproveOnce
    };
    let resolved = state.broker.policy().resolve_pending(&id, outcome).await;
    if resolved {
        Ok(Json(
            json!({ "resolved": true, "req_id": id, "session": session }),
        ))
    } else {
        Err(map_err(OpError::NotFound(format!(
            "pending approval '{id}' not found or already resolved"
        ))))
    }
}

async fn api_deny_pending(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers)?;
    require_admin_auth(&auth_id)?;
    let resolved = state
        .broker
        .policy()
        .resolve_pending(&id, ApprovalOutcome::Deny)
        .await;
    if resolved {
        Ok(Json(
            json!({ "resolved": true, "req_id": id, "denied": true }),
        ))
    } else {
        Err(map_err(OpError::NotFound(format!(
            "pending approval '{id}' not found or already resolved"
        ))))
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    decision: String,
    exp: u64,
    sig: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

/// Signed one-tap webhook approve/deny callback endpoint.
/// Verified via HMAC-SHA256 (`OP1_LEASE_SECRET`) + expiry timestamp; no Bearer header required.
async fn api_approval_callback(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    if let Err(e) = state
        .broker
        .policy()
        .verify_callback(&id, &q.decision, q.exp, &q.sig)
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let ttl = q
        .ttl_secs
        .unwrap_or(state.broker.policy().config().default_lease_ttl_secs);
    let (outcome, label) = match q.decision.as_str() {
        "approve_session" => (
            ApprovalOutcome::ApproveSession { ttl_secs: ttl },
            "Approved (Session Lease)",
        ),
        "approve_once" => (ApprovalOutcome::ApproveOnce, "Approved (Once)"),
        "deny" => (ApprovalOutcome::Deny, "Denied"),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid decision" })),
            )
                .into_response();
        }
    };
    let resolved = state.broker.policy().resolve_pending(&id, outcome).await;
    let status = if resolved {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };
    let msg = if resolved {
        format!("1pw-mcp request {id}: {label}.")
    } else {
        format!("1pw-mcp request {id} was already resolved or expired.")
    };
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>1pw-mcp</title></head><body style=\"font-family:system-ui;background:#0d1117;color:#e6edf3;padding:32px\"><h2>{msg}</h2></body></html>"
    );
    (
        status,
        [
            (
                "content-security-policy",
                "default-src 'none'; style-src 'unsafe-inline'",
            ),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("cache-control", "no-store"),
        ],
        Html(html),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
}

fn default_audit_limit() -> usize {
    50
}

async fn api_audit_tail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<AuditQuery>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers)?;
    require_admin_auth(&auth_id)?;
    let entries = state.broker.policy().audit_tail(params.limit.min(500));
    Ok(Json(serde_json::to_value(entries).unwrap()))
}

/// Streamable HTTP MCP JSON-RPC 2.0 endpoint (`POST /mcp`).
async fn mcp_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let auth_id = check_auth(&state, &headers)?;
    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return Ok(Json(JsonRpcResponse::err(
                None,
                -32700,
                format!("Parse error: {e}"),
            ))
            .into_response());
        }
    };
    let caller = extract_caller_for(&headers, &auth_id);
    let lease = extract_lease_token(&headers);
    match handle_mcp_request_with_context(&state.broker, req, &caller, lease.as_deref()).await {
        Some(resp) => Ok((StatusCode::OK, Json(resp)).into_response()),
        None => Ok(StatusCode::ACCEPTED.into_response()),
    }
}

pub async fn serve(bind: SocketAddr, state: AppState) -> std::io::Result<()> {
    let broker_for_shutdown = state.broker.clone();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(
        "1pw-mcp self-hosted HTTP + MCP server listening on http://{bind} (UI: http://{bind}/ui)"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("Shutting down: locking broker and zeroizing keys");
            broker_for_shutdown.lock_by("shutdown").await;
        })
        .await
}

/// Serve the HTTP + MCP API over a local Unix Domain Socket with `0600` permissions (zero network exposure).
#[cfg(unix)]
pub async fn serve_uds(socket_path: &std::path::Path, state: AppState) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = tokio::net::UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    let broker_for_shutdown = state.broker.clone();
    let cleanup_path = socket_path.to_path_buf();
    let app = build_router(state);
    tracing::info!(
        "1pw-mcp listening on Unix domain socket {} (mode 0600)",
        socket_path.display()
    );
    let res = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("Shutting down UDS server: locking broker and zeroizing keys");
            broker_for_shutdown.lock_by("shutdown").await;
        })
        .await;
    let _ = std::fs::remove_file(&cleanup_path);
    res
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
