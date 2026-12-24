use crate::broker::VaultBroker;
use crate::error::OpError;
use crate::mcp::{
    JsonRpcRequest, JsonRpcResponse, extract_field, handle_mcp_request, item_summary,
    redact_concealed,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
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

fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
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

fn map_err(e: OpError) -> Response {
    let status = match e {
        OpError::Locked => StatusCode::LOCKED,
        OpError::NotFound(_) => StatusCode::NOT_FOUND,
        OpError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": e.to_string() }))).into_response()
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/status", get(api_status))
        .route("/api/v1/lock", post(api_lock))
        .route("/api/v1/vaults", get(api_vaults))
        .route("/api/v1/items", get(api_items))
        .route("/api/v1/items/{id}", get(api_get_item))
        .route("/api/v1/items/{id}/fields/{field}", get(api_get_field))
        .route("/mcp", post(mcp_http))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "1pw-mcp" }))
}

async fn api_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    check_auth(&state, &headers)?;
    let st = state.broker.status().await;
    Ok(Json(serde_json::to_value(st).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response()
    })?))
}

async fn api_lock(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    check_auth(&state, &headers)?;
    state.broker.lock().await;
    Ok(Json(json!({ "locked": true })))
}

async fn api_vaults(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    check_auth(&state, &headers)?;
    let vaults = state.broker.list_vaults().await.map_err(map_err)?;
    Ok(Json(serde_json::to_value(vaults).unwrap_or(Value::Null)))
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
    if !params.reveal {
        redact_concealed(&mut item.details);
    }
    Ok(Json(serde_json::to_value(item).unwrap_or(Value::Null)))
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
    let val = extract_field(&item, &field)
        .ok_or_else(|| map_err(OpError::NotFound(format!("field '{field}' not found"))))?;
    Ok(Json(json!({
        "item": item.title,
        "uuid": item.uuid,
        "field": field,
        "value": val
    })))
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
            return Ok((
                StatusCode::OK,
                Json(JsonRpcResponse::err(
                    None,
                    -32700,
                    format!("Parse error: {e}"),
                )),
            )
                .into_response());
        }
    };
    match handle_mcp_request(&state.broker, req).await {
        Some(resp) => Ok((StatusCode::OK, Json(resp)).into_response()),
        None => Ok(StatusCode::ACCEPTED.into_response()),
    }
}

pub async fn serve(bind: SocketAddr, state: AppState) -> std::io::Result<()> {
    let broker_for_shutdown = state.broker.clone();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!("1pw-mcp self-hosted HTTP + MCP server listening on http://{bind}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("shutting down: locking broker and zeroizing keys");
            broker_for_shutdown.lock().await;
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
