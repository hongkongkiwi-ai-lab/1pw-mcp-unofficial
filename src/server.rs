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
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct AppState {
    pub broker: VaultBroker,
    pub api_token: Option<Arc<Zeroizing<String>>>,
}

impl AppState {
    pub fn new(broker: VaultBroker, api_token: Option<String>) -> Self {
        Self {
            broker,
            api_token: api_token.map(|t| Arc::new(Zeroizing::new(t))),
        }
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

fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    check_csrf_headers(headers)?;
    let Some(expected) = &state.api_token else {
        return Ok(());
    };
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let (scheme, token) = s.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(token.trim())
            } else {
                None
            }
        });
    let ok = match provided {
        Some(p) => {
            // Compare SHA-256 digests in constant time to avoid leaking token length.
            let provided_hash = Sha256::digest(p.as_bytes());
            let expected_hash = Sha256::digest(expected.as_bytes());
            bool::from(provided_hash.ct_eq(&expected_hash))
        }
        None => false,
    };
    if ok {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response())
    }
}

fn extract_caller(headers: &HeaderMap) -> String {
    headers
        .get("x-op1-caller")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "http".to_string())
}

fn extract_lease_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-op1-lease")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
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
    check_auth(&state, &headers)?;
    let caller = extract_caller(&headers);
    state.broker.lock_by(&caller).await;
    Ok(Json(json!({ "locked": true })))
}

async fn api_vaults(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    check_auth(&state, &headers)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller(&headers),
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
    check_auth(&state, &headers)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller(&headers),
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
    check_auth(&state, &headers)?;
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
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller(&headers),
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
    check_auth(&state, &headers)?;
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
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller(&headers),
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
    check_auth(&state, &headers)?;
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
    check_auth(&state, &headers)?;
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
    check_auth(&state, &headers)?;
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
    check_auth(&state, &headers)?;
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
    check_auth(&state, &headers)?;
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
    check_auth(&state, &headers)?;
    let entries = state.broker.policy().audit_tail(params.limit.min(500));
    Ok(Json(serde_json::to_value(entries).unwrap()))
}

/// Streamable HTTP MCP JSON-RPC 2.0 endpoint (`POST /mcp`).
async fn mcp_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_auth(&state, &headers)?;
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
    let caller = extract_caller(&headers);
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
