use crate::auth::{AuthIdentity, TokenVerifier, sha256_hex};
use crate::broker::{NewFieldSpec, VaultBroker, item_tags};
use crate::crypto::jwe::b64url_encode;
use crate::error::OpError;
use crate::mcp::{
    JsonRpcRequest, JsonRpcResponse, extract_field, extract_note, extract_ssh_key_info,
    handle_mcp_request_with_auth, item_summary, redact_concealed, resolve_op_uri_with_auth,
};
use crate::otp::generate_totp_for_item;
use crate::policy::{AccessMode, ApprovalOutcome, AuthzRequest, glob_match_ci};
use crate::ui::render_ui_html;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use ipnet::IpNet;
use rand::Rng;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Connection transport, attached as a request extension by the per-listener serve entrypoints.
/// Absent only for direct `build_router` users (tests, embedded embedders): treated as a trusted
/// local connection for blind-inject semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    Tcp,
    Uds,
}

/// Per-peer sliding-window rate limiter for failed HTTP authentications (401 responses).
type FailureLog = (VecDeque<Instant>, Option<Instant>);

#[derive(Default)]
pub struct AuthRateLimiter {
    /// peer ip -> (failure timestamps within window, blocked_until)
    failures: std::sync::Mutex<HashMap<IpAddr, FailureLog>>,
    /// Lifetime counters for /metrics.
    pub total_failures: std::sync::atomic::AtomicU64,
    pub total_blocks: std::sync::atomic::AtomicU64,
}

impl AuthRateLimiter {
    pub const MAX_FAILURES: usize = 30;
    pub const WINDOW: Duration = Duration::from_secs(60);
    pub const BLOCK: Duration = Duration::from_secs(300);

    fn is_blocked(&self, ip: &IpAddr) -> bool {
        let mut guard = self.failures.lock().unwrap();
        Self::prune(&mut guard, ip);
        let blocked = guard
            .get(ip)
            .and_then(|(_, blocked)| *blocked)
            .is_some_and(|until| Instant::now() < until);
        if blocked {
            self.total_blocks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        blocked
    }

    fn record_failure(&self, ip: &IpAddr) {
        let mut guard = self.failures.lock().unwrap();
        Self::prune(&mut guard, ip);
        let entry = guard.entry(*ip).or_default();
        entry.0.push_back(Instant::now());
        self.total_failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if entry.0.len() >= Self::MAX_FAILURES {
            entry.1 = Some(Instant::now() + Self::BLOCK);
            entry.0.clear();
            self.total_blocks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn record_success(&self, ip: &IpAddr) {
        self.failures.lock().unwrap().remove(ip);
    }

    fn prune(map: &mut std::sync::MutexGuard<'_, HashMap<IpAddr, FailureLog>>, ip: &IpAddr) {
        let Some(entry) = map.get_mut(ip) else {
            return;
        };
        let cutoff = Instant::now() - Self::WINDOW;
        entry.0.retain(|t| *t > cutoff);
        if let Some(until) = entry.1
            && Instant::now() >= until
        {
            entry.1 = None;
            entry.0.clear();
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub broker: VaultBroker,
    pub tokens: Arc<TokenVerifier>,
    /// Optional trusted reverse-proxy user header (e.g. `Tailscale-User-Login`, `X-Forwarded-User`).
    pub trust_proxy_header: Option<Arc<String>>,
    /// CIDR allowlist of peers allowed to set the trusted proxy header (fail-closed).
    pub trusted_proxy_cidrs: Vec<IpNet>,
    pub auth_limiter: Arc<AuthRateLimiter>,
    /// Process start time (for uptime metrics).
    pub started: std::time::Instant,
    /// MCP 2025-06-18 session ids issued via `Mcp-Session-Id`.
    pub mcp_sessions: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    /// Server -> SSE notification hub (approval requests etc.).
    pub mcp_events: tokio::sync::broadcast::Sender<Value>,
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
            trusted_proxy_cidrs: Vec::new(),
            auth_limiter: Arc::new(AuthRateLimiter::default()),
            started: std::time::Instant::now(),
            mcp_sessions: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            mcp_events: tokio::sync::broadcast::channel(64).0,
        }
    }

    pub fn with_proxy_header(mut self, header: Option<String>) -> Self {
        self.trust_proxy_header = header
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .map(Arc::new);
        self
    }

    pub fn with_trusted_proxy_cidrs(mut self, cidrs: Vec<IpNet>) -> Self {
        self.trusted_proxy_cidrs = cidrs;
        self
    }

    /// Effective proxy trust: when a proxy header is configured with no explicit CIDR allowlist,
    /// fall back to loopback-only (strict default).
    pub fn effective_proxy_cidrs(&self) -> Vec<IpNet> {
        if !self.trusted_proxy_cidrs.is_empty() {
            self.trusted_proxy_cidrs.clone()
        } else if self.trust_proxy_header.is_some() {
            vec![
                "127.0.0.1/32".parse().expect("valid cidr"),
                "::1/128".parse().expect("valid cidr"),
            ]
        } else {
            Vec::new()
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
        // Explicitly reject `Origin: null` (sandboxed iframe, data: URL, local file) and non-HTTP(S) schemes
        let origin_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .map(|rest| rest.split('/').next().unwrap_or(rest))
            .filter(|h| !h.is_empty());
        let req_host = headers.get("host").and_then(|v| v.to_str().ok());
        match (origin_host, req_host) {
            (Some(oh), Some(rh)) if oh.eq_ignore_ascii_case(rh) => {}
            _ => {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "origin mismatch blocked" })),
                )
                    .into_response());
            }
        }
    }
    Ok(())
}

fn sanitize_caller(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '@' | '/' | '-'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

async fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<AuthIdentity, Response> {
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
            && let Ok(claims) = state.broker.policy().verify_lease_identity(tok).await
        {
            return Ok(AuthIdentity {
                caller: claims.caller,
                method: "lease",
                allowed_vaults: claims.vaults,
                allowed_modes: claims.modes,
                credential_fingerprint: Some(credential_fingerprint(tok)),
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
        && let Ok(claims) = state
            .broker
            .policy()
            .verify_lease_identity(&lease_tok)
            .await
    {
        return Ok(AuthIdentity {
            caller: claims.caller,
            method: "lease",
            allowed_vaults: claims.vaults,
            allowed_modes: claims.modes,
            credential_fingerprint: Some(credential_fingerprint(&lease_tok)),
        });
    }

    // 4. Opt-in trusted reverse proxy user header (Tailscale Serve / Cloudflare Access / mTLS proxy).
    // Peer identity is validated against the trusted-proxy CIDR allowlist by `trusted_proxy_guard`
    // before this point.
    if let Some(hdr_name) = &state.trust_proxy_header
        && let Some(user) = headers
            .get(hdr_name.as_str())
            .and_then(|v| v.to_str().ok())
            .and_then(sanitize_caller)
    {
        return Ok(AuthIdentity {
            caller: user,
            method: "proxy_header",
            allowed_vaults: Vec::new(),
            allowed_modes: Vec::new(),
            credential_fingerprint: None,
        });
    }

    // 5. If no tokens are configured (e.g. loopback/UDS local dev), allow with default identity
    if !state.tokens.requires_auth() && state.trust_proxy_header.is_none() {
        return Ok(AuthIdentity {
            caller: "local".into(),
            method: "unauthenticated",
            allowed_vaults: Vec::new(),
            allowed_modes: Vec::new(),
            credential_fingerprint: None,
        });
    }

    Err((
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response())
}

/// Short SHA-256 fingerprint of a presented credential, binding leases to the token itself.
fn credential_fingerprint(token: &str) -> String {
    let digest = sha256_hex(token);
    digest[..16].to_string()
}

fn require_admin_auth(id: &AuthIdentity) -> Result<(), Response> {
    if id.method == "lease" || id.method == "proxy_header" {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "credential cannot access admin endpoints" })),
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
            .any(|p| p == "*" || glob_match_ci(p, v))
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": format!("token not authorized for vault '{v}'") })),
        )
            .into_response());
    }
    Ok(())
}

fn vault_allowed_by_identity(id: &AuthIdentity, vault_name: &str, vault_uuid: &str) -> bool {
    if id.allowed_vaults.is_empty() {
        return true;
    }
    id.allowed_vaults
        .iter()
        .any(|p| glob_match_ci(p, vault_name) || glob_match_ci(p, vault_uuid))
}

fn extract_caller_for(headers: &HeaderMap, id: &AuthIdentity) -> String {
    if id.method == "unauthenticated" {
        // Loopback/UDS local callers may self-label via header (same-user trust boundary).
        return headers
            .get("x-op1-caller")
            .and_then(|v| v.to_str().ok())
            .and_then(sanitize_caller)
            .unwrap_or_else(|| id.caller.clone());
    }
    // bearer / scoped_token / lease / proxy_header: caller is bound to the presented credential.
    // The client-supplied X-OP1-Caller header is ignored so it cannot impersonate another caller
    // and piggyback their session lease or approval history.
    id.caller.clone()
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
    let msg = if status == StatusCode::INTERNAL_SERVER_ERROR {
        "internal server error".to_string()
    } else {
        e.to_string()
    };
    (status, Json(json!({ "error": msg }))).into_response()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn authorize_admin_action(
    state: &AppState,
    headers: &HeaderMap,
    auth_id: &AuthIdentity,
    action: &str,
) -> Result<(), Response> {
    require_admin_auth(auth_id)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller_for(headers, auth_id),
            action: action.into(),
            vault: None,
            item: None,
            field: None,
            category: None,
            tags: vec![],
            mode: AccessMode::Admin,
            capability_token: extract_lease_token(headers),
        })
        .await
        .map_err(map_err)?;
    Ok(())
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/readyz", get(health))
        .route("/ui", get(ui_page))
        .route("/api/v1/status", get(api_status))
        .route("/api/v1/accounts", get(api_accounts))
        .route("/api/v1/lock", post(api_lock))
        .route("/api/v1/vaults", get(api_vaults))
        .route("/api/v1/items", get(api_items).post(api_create_item))
        .route("/api/v1/items/{id}", get(api_get_item))
        .route("/api/v1/items/{id}/fields/{field}", get(api_get_field))
        .route("/api/v1/items/{id}/otp", get(api_get_otp))
        .route("/api/v1/items/{id}/note", get(api_get_note))
        .route("/api/v1/items/{id}/ssh", get(api_get_ssh_key))
        .route("/api/v1/items/{id}/rotate", post(api_rotate_field))
        .route("/api/v1/inject/resolve", post(api_inject_resolve))
        .route("/api/v1/leases", get(api_list_leases))
        .route("/api/v1/leases/revoke", post(api_revoke_leases))
        .route("/api/v1/approvals", get(api_list_approvals))
        .route("/api/v1/approvals/{id}/approve", post(api_approve_pending))
        .route("/api/v1/approvals/{id}/deny", post(api_deny_pending))
        .route(
            "/api/v1/approvals/{id}/callback",
            get(api_approval_callback_get).post(api_approval_callback_post),
        )
        .route("/api/v1/audit", get(api_audit_tail))
        .route("/metrics", get(api_metrics))
        .route(
            "/mcp",
            post(mcp_http).get(mcp_sse).delete(mcp_delete_session),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            trusted_proxy_guard,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .with_state(state)
}

async fn security_headers_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry("cache-control")
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    headers
        .entry("x-content-type-options")
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry("referrer-policy")
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    headers
        .entry("x-frame-options")
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    resp
}

/// Fail-closed guard for the trusted reverse proxy identity header: only peers within the
/// configured CIDR allowlist may set `--trust-proxy-header` identities. Requests without peer
/// info (Unix domain socket, or direct `build_router` embedders) are treated as local-trusted;
/// production `serve()` always attaches `ConnectInfo`, so enforcement is complete there.
async fn trusted_proxy_guard(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let cidrs = state.effective_proxy_cidrs();
    if !cidrs.is_empty()
        && let Some(axum::extract::ConnectInfo(peer)) = req
            .extensions()
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
    {
        let allowed = cidrs.iter().any(|c| c.contains(&peer.ip()));
        if !allowed {
            tracing::warn!(
                peer = %peer,
                "rejected proxy identity header from non-allowlisted peer"
            );
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "peer not in trusted proxy CIDR allowlist" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

/// Per-peer rate limiting for failed HTTP authentications: after `MAX_FAILURES` 401 responses
/// within the window, the peer is blocked for `BLOCK` seconds (mitigates low-entropy token
/// brute force).
async fn auth_rate_limit_middleware(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|axum::extract::ConnectInfo(a)| a.ip());
    let limiter = &state.auth_limiter;
    if let Some(ip) = peer
        && limiter.is_blocked(&ip)
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "60")],
            Json(json!({ "error": "too many failed authentication attempts; retry later" })),
        )
            .into_response();
    }
    let resp = next.run(req).await;
    if let Some(ip) = peer {
        if resp.status() == StatusCode::UNAUTHORIZED {
            limiter.record_failure(&ip);
        } else if resp.status().is_success() {
            limiter.record_success(&ip);
        }
    }
    resp
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "password-manager-mcp" }))
}

async fn api_accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    enforce_identity_scope(&auth_id, None, AccessMode::Metadata)?;
    Ok(Json(
        serde_json::to_value(state.broker.list_accounts().await).unwrap(),
    ))
}

async fn ui_page() -> Response {
    let mut nonce_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = b64url_encode(&nonce_bytes);
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
    let mut resp = Html(render_ui_html(&nonce)).into_response();
    let headers = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&csp) {
        headers.insert(HeaderName::from_static("content-security-policy"), v);
    }
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    );
    resp
}

async fn api_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    check_auth(&state, &headers).await?;
    let st = state.broker.status().await;
    Ok(Json(serde_json::to_value(st).unwrap()))
}

async fn api_lock(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let id = check_auth(&state, &headers).await?;
    authorize_admin_action(&state, &headers, &id, "api_lock").await?;
    let caller = extract_caller_for(&headers, &id);
    state.broker.lock_by(&caller).await;
    // MCP 2025-06-18: tell SSE subscribers that tool availability changed.
    let _ = state.mcp_events.send(json!({
        "jsonrpc": "2.0",
        "method": "notifications/tools/list_changed"
    }));
    Ok(Json(json!({ "locked": true })))
}

async fn api_vaults(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let id = check_auth(&state, &headers).await?;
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
            category: None,
            tags: vec![],
            mode: AccessMode::Metadata,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let vaults: Vec<_> = state
        .broker
        .list_vaults()
        .await
        .map_err(map_err)?
        .into_iter()
        .filter(|v| vault_allowed_by_identity(&id, &v.name, &v.uuid))
        .collect();
    Ok(Json(serde_json::to_value(vaults).unwrap()))
}

#[derive(Deserialize)]
struct ItemsQuery {
    vault: Option<String>,
    q: Option<String>,
    category: Option<String>,
    tag: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn api_items(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<ItemsQuery>,
) -> Result<Json<Value>, Response> {
    let id = check_auth(&state, &headers).await?;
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
            category: params.category.clone(),
            tags: params.tag.clone().into_iter().collect(),
            mode: AccessMode::Metadata,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let items = match params.q.as_deref() {
        Some(q) if !q.is_empty() => state
            .broker
            .search_items_filtered(
                q,
                params.vault.as_deref(),
                params.category.as_deref(),
                params.tag.as_deref(),
            )
            .await
            .map_err(map_err)?,
        _ => state
            .broker
            .list_items_filtered(
                params.vault.as_deref(),
                params.category.as_deref(),
                params.tag.as_deref(),
            )
            .await
            .map_err(map_err)?,
    };
    let mut summaries = Vec::new();
    for it in &items {
        let vname = state
            .broker
            .vault_name_for_uuid(&it.vault_uuid)
            .await
            .unwrap_or_default();
        if vault_allowed_by_identity(&id, &vname, &it.vault_uuid) {
            summaries.push(item_summary(it));
        }
    }
    let total = summaries.len();
    let mut page: Vec<Value> = summaries
        .into_iter()
        .skip(params.offset.unwrap_or(0))
        .take(params.limit.map(|l| l.min(1000)).unwrap_or(usize::MAX))
        .collect();
    if params.limit.is_some() || params.offset.is_some() {
        Ok(Json(json!({
            "items": page,
            "total": total,
            "offset": params.offset.unwrap_or(0),
        })))
    } else {
        let _ = &mut page;
        Ok(Json(Value::Array(page)))
    }
}

#[derive(Deserialize)]
struct CreateItemBody {
    vault: String,
    title: String,
    #[serde(default = "default_category")]
    category: String,
    notes: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    fields: Vec<NewFieldSpec>,
}

fn default_category() -> String {
    "102".into()
}

async fn api_create_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateItemBody>,
) -> Result<(StatusCode, Json<Value>), Response> {
    let auth_id = check_auth(&state, &headers).await?;
    enforce_identity_scope(&auth_id, Some(&body.vault), AccessMode::Write)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller_for(&headers, &auth_id),
            action: "api_create_item".into(),
            vault: Some(body.vault.clone()),
            item: Some(body.title.clone()),
            field: None,
            category: Some(body.category.clone()),
            tags: body.tags.clone(),
            mode: AccessMode::Write,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let created = state
        .broker
        .create_item(
            &body.vault,
            &body.title,
            &body.category,
            body.fields,
            body.notes,
            body.tags,
        )
        .await
        .map_err(map_err)?;
    Ok((StatusCode::CREATED, Json(item_summary(&created))))
}

#[derive(Deserialize)]
struct RotateFieldBody {
    field: String,
    vault: Option<String>,
    value: Option<String>,
    #[serde(default = "default_rotate_len")]
    length: usize,
}

fn default_rotate_len() -> usize {
    32
}

async fn api_rotate_field(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<RotateFieldBody>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    enforce_identity_scope(&auth_id, body.vault.as_deref(), AccessMode::Write)?;
    let existing = state
        .broker
        .get_item_scoped(&id, body.vault.as_deref(), &auth_id.allowed_vaults)
        .await
        .map_err(map_err)?;
    let resolved_vault = state
        .broker
        .vault_name_for_uuid(&existing.vault_uuid)
        .await
        .or_else(|| body.vault.clone());
    enforce_identity_scope(&auth_id, resolved_vault.as_deref(), AccessMode::Write)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller_for(&headers, &auth_id),
            action: "api_rotate_field".into(),
            vault: resolved_vault,
            item: Some(existing.title.clone()),
            field: Some(body.field.clone()),
            category: Some(existing.category_uuid.clone()),
            tags: item_tags(&existing),
            mode: AccessMode::Write,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let (updated, _) = state
        .broker
        .rotate_field(
            &id,
            body.vault.as_deref(),
            &body.field,
            body.value,
            body.length,
        )
        .await
        .map_err(map_err)?;
    Ok(Json(json!({
        "rotated": true,
        "uuid": updated.uuid,
        "title": updated.title,
        "field": body.field,
    })))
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
    let auth_id = check_auth(&state, &headers).await?;
    let mode = if params.reveal {
        AccessMode::RawReveal
    } else {
        AccessMode::Metadata
    };
    enforce_identity_scope(&auth_id, params.vault.as_deref(), mode)?;
    let mut item = state
        .broker
        .get_item_scoped(&id, params.vault.as_deref(), &auth_id.allowed_vaults)
        .await
        .map_err(map_err)?;
    let resolved_vault = state
        .broker
        .vault_name_for_uuid(&item.vault_uuid)
        .await
        .or_else(|| params.vault.clone());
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
            category: Some(item.category_uuid.clone()),
            tags: item_tags(&item),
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
    let auth_id = check_auth(&state, &headers).await?;
    enforce_identity_scope(&auth_id, params.vault.as_deref(), AccessMode::ReadField)?;
    let item = state
        .broker
        .get_item_scoped(&id, params.vault.as_deref(), &auth_id.allowed_vaults)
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
            category: Some(item.category_uuid.clone()),
            tags: item_tags(&item),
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

async fn api_get_otp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<GetFieldQuery>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    enforce_identity_scope(&auth_id, params.vault.as_deref(), AccessMode::ReadField)?;
    let item = state
        .broker
        .get_item_scoped(&id, params.vault.as_deref(), &auth_id.allowed_vaults)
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
            action: "api_get_otp".into(),
            vault: resolved_vault,
            item: Some(item.title.clone()),
            field: Some("otp".into()),
            category: Some(item.category_uuid.clone()),
            tags: item_tags(&item),
            mode: AccessMode::ReadField,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let otp = generate_totp_for_item(&item).map_err(map_err)?;
    Ok(Json(json!({
        "item": item.title,
        "uuid": item.uuid,
        "otp": otp
    })))
}

async fn api_get_note(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<GetFieldQuery>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    enforce_identity_scope(&auth_id, params.vault.as_deref(), AccessMode::ReadField)?;
    let item = state
        .broker
        .get_item_scoped(&id, params.vault.as_deref(), &auth_id.allowed_vaults)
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
            action: "api_get_note".into(),
            vault: resolved_vault,
            item: Some(item.title.clone()),
            field: Some("notesPlain".into()),
            category: Some(item.category_uuid.clone()),
            tags: item_tags(&item),
            mode: AccessMode::ReadField,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    let note = extract_note(&item).ok_or_else(|| {
        map_err(OpError::NotFound(format!(
            "no notes on item '{}'",
            item.title
        )))
    })?;
    Ok(Json(json!({
        "item": item.title,
        "uuid": item.uuid,
        "categoryUuid": item.category_uuid,
        "tags": item_tags(&item),
        "notes": note
    })))
}

#[derive(Deserialize)]
struct GetSshQuery {
    vault: Option<String>,
    #[serde(default)]
    include_private: bool,
}

async fn api_get_ssh_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<GetSshQuery>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    let mode = if params.include_private {
        AccessMode::RawReveal
    } else {
        AccessMode::ReadField
    };
    let field_name = if params.include_private {
        "private_key"
    } else {
        "public_key"
    };
    enforce_identity_scope(&auth_id, params.vault.as_deref(), mode)?;
    let item = state
        .broker
        .get_item_scoped(&id, params.vault.as_deref(), &auth_id.allowed_vaults)
        .await
        .map_err(map_err)?;
    let resolved_vault = state
        .broker
        .vault_name_for_uuid(&item.vault_uuid)
        .await
        .or_else(|| params.vault.clone());
    enforce_identity_scope(&auth_id, resolved_vault.as_deref(), mode)?;
    state
        .broker
        .policy()
        .authorize(AuthzRequest {
            caller: extract_caller_for(&headers, &auth_id),
            action: "api_get_ssh_key".into(),
            vault: resolved_vault,
            item: Some(item.title.clone()),
            field: Some(field_name.into()),
            category: Some(item.category_uuid.clone()),
            tags: item_tags(&item),
            mode,
            capability_token: extract_lease_token(&headers),
        })
        .await
        .map_err(map_err)?;
    Ok(Json(extract_ssh_key_info(&item, params.include_private)))
}

#[derive(Deserialize)]
struct InjectResolveBody {
    uri: String,
}

/// Dedicated BlindInject endpoint for `password-manager-mcp run --daemon ...` so blind-inject-only tokens
/// never need `read_field` permission — but ONLY over the local Unix domain socket (0600, same-user
/// peer trust). Over TCP (`serve`) the endpoint requires `read_field` scope and authorizes under
/// `read_field` policy rules, so blind-inject-only tokens can never extract raw secret values over
/// the network. Requests without an explicit transport extension (bare `build_router` embedders)
/// are treated as trusted-local for backward compatibility.
async fn api_inject_resolve(
    State(state): State<AppState>,
    transport: Option<axum::Extension<TransportKind>>,
    headers: HeaderMap,
    Json(body): Json<InjectResolveBody>,
) -> Result<Json<Value>, Response> {
    let on_trusted_local = transport.as_ref().map(|t| t.0) != Some(TransportKind::Tcp);
    let mode = if on_trusted_local {
        AccessMode::BlindInject
    } else {
        AccessMode::ReadField
    };
    let auth_id = check_auth(&state, &headers).await?;
    let caller = extract_caller_for(&headers, &auth_id);
    let lease = extract_lease_token(&headers);
    let val = resolve_op_uri_with_auth(
        &state.broker,
        &body.uri,
        &caller,
        mode,
        lease.as_deref(),
        Some(&auth_id),
    )
    .await
    .map_err(|msg| {
        let status = if msg.contains("not found") {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::FORBIDDEN
        };
        (status, Json(json!({ "error": msg }))).into_response()
    })?;
    Ok(Json(json!({ "value": val })))
}

async fn api_list_leases(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    authorize_admin_action(&state, &headers, &auth_id, "api_list_leases").await?;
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
    let auth_id = check_auth(&state, &headers).await?;
    authorize_admin_action(&state, &headers, &auth_id, "api_revoke_leases").await?;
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
    let auth_id = check_auth(&state, &headers).await?;
    authorize_admin_action(&state, &headers, &auth_id, "api_list_approvals").await?;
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
    let auth_id = check_auth(&state, &headers).await?;
    authorize_admin_action(&state, &headers, &auth_id, "api_approve_pending").await?;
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
    let auth_id = check_auth(&state, &headers).await?;
    authorize_admin_action(&state, &headers, &auth_id, "api_deny_pending").await?;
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
}

fn callback_html_response(status: StatusCode, body_html: String) -> Response {
    (
        status,
        [
            (
                "content-security-policy",
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            ),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("cache-control", "no-store"),
        ],
        Html(format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>password-manager-mcp</title></head><body style=\"font-family:system-ui;background:#0d1117;color:#e6edf3;padding:32px;max-width:600px;margin:auto\">{body_html}</body></html>"
        )),
    )
        .into_response()
}

/// Step 1 (GET): Render an HTML confirmation form for signed webhook links.
/// Never mutates state on GET so Slack/Telegram/ntfy/email link prefetchers cannot auto-approve.
async fn api_approval_callback_get(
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
    let label = match q.decision.as_str() {
        "approve_session" => "Approve (Session Lease)",
        "approve_once" => "Approve (Once)",
        "deny" => "Deny",
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid decision" })),
            )
                .into_response();
        }
    };
    let summary = state.broker.policy().get_pending_summary(&id).await;
    let esc_id = html_escape(&id);
    let esc_dec = html_escape(&q.decision);
    let esc_sig = html_escape(&q.sig);
    let detail_html = match summary {
        Some(s) => format!(
            "<p>Caller: <code>{}</code> | Mode: <code>{}</code> | Risk: <strong>{} ({})</strong></p><p>Target: <code>{} / {} / {}</code></p>",
            html_escape(&s.caller),
            html_escape(s.mode.as_str()),
            html_escape(&s.risk_level),
            s.risk_score,
            html_escape(s.vault.as_deref().unwrap_or("*")),
            html_escape(s.item.as_deref().unwrap_or("*")),
            html_escape(s.field.as_deref().unwrap_or("*")),
        ),
        None => "<p>This request was already resolved or expired.</p>".to_string(),
    };
    let btn_color = if q.decision == "deny" {
        "#da3633"
    } else {
        "#238636"
    };
    let body = format!(
        "<h2>Confirm password-manager-mcp Action</h2>{detail_html}<form method=\"POST\" action=\"/api/v1/approvals/{esc_id}/callback?decision={esc_dec}&amp;exp={}&amp;sig={esc_sig}\"><button type=\"submit\" style=\"background:{btn_color};color:#fff;border:0;padding:10px 18px;border-radius:6px;font-size:1rem;cursor:pointer\">Confirm: {label}</button></form>",
        q.exp
    );
    callback_html_response(StatusCode::OK, body)
}

/// Step 2 (POST): Execute the signed webhook approve/deny decision.
/// TTL is taken strictly from the pending request's policy rule (never from untrusted query params).
async fn api_approval_callback_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    if let Err(resp) = check_csrf_headers(&headers) {
        return resp;
    }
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
    let ttl = state
        .broker
        .policy()
        .get_pending_summary(&id)
        .await
        .map(|s| s.suggested_ttl_secs)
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
    let esc_id = html_escape(&id);
    let msg = if resolved {
        format!("<h2>password-manager-mcp request {esc_id}: {label}.</h2>")
    } else {
        format!("<h2>password-manager-mcp request {esc_id} was already resolved or expired.</h2>")
    };
    callback_html_response(status, msg)
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
}

fn default_audit_limit() -> usize {
    50
}

/// Prometheus text exposition (admin-only): broker state, leases, approvals, auth counters.
async fn api_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    authorize_admin_action(&state, &headers, &auth_id, "api_metrics").await?;
    let st = state.broker.status().await;
    let leases = state.broker.policy().list_leases().await.len();
    let pending = state.broker.policy().list_pending().await.len();
    let failures = state
        .auth_limiter
        .total_failures
        .load(std::sync::atomic::Ordering::Relaxed);
    let blocks = state
        .auth_limiter
        .total_blocks
        .load(std::sync::atomic::Ordering::Relaxed);
    let accounts = state.broker.list_accounts().await.len();
    let body = format!(
        "# HELP pm_broker_unlocked Whether the broker currently holds decrypted vault keys.\n# TYPE pm_broker_unlocked gauge\npm_broker_unlocked {}\n# HELP pm_broker_vaults Number of decrypted vaults in memory.\n# TYPE pm_broker_vaults gauge\npm_broker_vaults {}\n# HELP pm_broker_items Number of decrypted items in memory.\n# TYPE pm_broker_items gauge\npm_broker_items {}\n# HELP pm_configured_accounts Number of configured provider accounts.\n# TYPE pm_configured_accounts gauge\npm_configured_accounts {}\n# HELP pm_active_leases Number of active session leases.\n# TYPE pm_active_leases gauge\npm_active_leases {leases}\n# HELP pm_pending_approvals Number of pending approval requests.\n# TYPE pm_pending_approvals gauge\npm_pending_approvals {pending}\n# HELP pm_auth_failures_total Total failed HTTP authentications.\n# TYPE pm_auth_failures_total counter\npm_auth_failures_total {failures}\n# HELP pm_auth_blocks_total Total peer blocks issued by the rate limiter.\n# TYPE pm_auth_blocks_total counter\npm_auth_blocks_total {blocks}\n# HELP pm_uptime_seconds Broker process uptime.\n# TYPE pm_uptime_seconds gauge\npm_uptime_seconds {}\n",
        u8::from(st.unlocked),
        st.vault_count,
        st.item_count,
        accounts,
        state.started.elapsed().as_secs(),
    );
    Ok((
        [
            ("content-type", "text/plain; version=0.0.4; charset=utf-8"),
            ("cache-control", "no-store"),
        ],
        body,
    ))
}

async fn api_audit_tail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<AuditQuery>,
) -> Result<Json<Value>, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    authorize_admin_action(&state, &headers, &auth_id, "api_audit_tail").await?;
    let entries = state.broker.policy().audit_tail(params.limit.min(500));
    Ok(Json(serde_json::to_value(entries).unwrap()))
}

/// Streamable HTTP MCP JSON-RPC 2.0 endpoint (`POST /mcp`, single message or batch array).
/// `initialize` responses carry a `Mcp-Session-Id` header (2025-06-18 sessions).
async fn mcp_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let auth_id = check_auth(&state, &headers).await?;
    let caller = extract_caller_for(&headers, &auth_id);
    let lease = extract_lease_token(&headers);
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return Ok(Json(JsonRpcResponse::err(
                None,
                -32700,
                format!("Parse error: {e}"),
            ))
            .into_response());
        }
    };
    let mut new_session: Option<String> = None;
    let batch = parsed.is_array();
    let items: Vec<Value> = if batch {
        parsed.as_array().cloned().unwrap_or_default()
    } else {
        vec![parsed]
    };
    let mut responses: Vec<JsonRpcResponse> = Vec::new();
    for item in items {
        let Ok(req) = serde_json::from_value::<JsonRpcRequest>(item) else {
            responses.push(JsonRpcResponse::err(
                None,
                -32700,
                "Parse error: invalid JSON-RPC message".to_string(),
            ));
            continue;
        };
        let is_initialize = req.method == "initialize";
        let is_lock_tool = req.method == "tools/call"
            && req
                .params
                .as_ref()
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .map(|n| n == "op_lock" || n == "pm_lock")
                .unwrap_or(false);
        if let Some(resp) = handle_mcp_request_with_auth(
            &state.broker,
            req,
            &caller,
            lease.as_deref(),
            Some(&auth_id),
        )
        .await
        {
            // Broadcast only when the lock actually succeeded (denied locks change nothing).
            let lock_succeeded = is_lock_tool && resp.error.is_none();
            responses.push(resp);
            if lock_succeeded {
                let _ = state.mcp_events.send(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                }));
            }
        }
        if is_initialize && new_session.is_none() {
            let session_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
            state
                .mcp_sessions
                .lock()
                .unwrap()
                .insert(session_id.clone());
            new_session = Some(session_id);
        }
    }
    let mut resp = if responses.is_empty() {
        StatusCode::ACCEPTED.into_response()
    } else if batch {
        Json(Value::Array(
            responses
                .iter()
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                .collect(),
        ))
        .into_response()
    } else {
        Json(responses.remove(0)).into_response()
    };
    if let Some(session_id) = new_session
        && let Ok(v) = HeaderValue::from_str(&session_id)
    {
        resp.headers_mut().insert("mcp-session-id", v);
    }
    Ok(resp)
}

/// MCP 2025-06-18 `GET /mcp`: Server-Sent Events stream delivering server-initiated
/// notifications (e.g. `notifications/message` for pending approval requests).
async fn mcp_sse(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, Response> {
    check_auth(&state, &headers).await?;
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let Some(session_id) = session_id else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing Mcp-Session-Id header (call initialize first)" })),
        )
            .into_response());
    };
    if !state.mcp_sessions.lock().unwrap().contains(&session_id) {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "unknown or expired MCP session" })),
        )
            .into_response());
    }
    let mut rx = state.mcp_events.subscribe();
    let stream = async_stream::stream! {
        loop {
            match rx.recv().await {
                Ok(v) => {
                    yield Ok::<_, std::convert::Infallible>(
                        axum::response::sse::Event::default()
                            .event("message")
                            .data(v.to_string()),
                    );
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    continue; // skip missed notifications
                }
                Err(_) => break, // hub closed
            }
        }
    };
    let sse = axum::response::Sse::new(stream).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    );
    Ok(sse.into_response())
}

/// MCP 2025-06-18 `DELETE /mcp`: client-initiated session termination.
async fn mcp_delete_session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&state, &headers).await {
        return resp;
    }
    if let Some(session_id) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        state.mcp_sessions.lock().unwrap().remove(session_id);
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Poll pending approvals and broadcast `notifications/message` frames to SSE sessions.
async fn mcp_approval_notifier(broker: VaultBroker, events: tokio::sync::broadcast::Sender<Value>) {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    loop {
        let pendings = broker.policy().list_pending().await;
        for p in pendings {
            if seen.insert(p.req_id.clone()) {
                let _ = events.send(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {
                        "level": "warning",
                        "message": format!("approval requested: {} {} {} (risk {} {}); approve via POST /api/v1/approvals/{}/approve or the /ui Control Plane",
                            p.caller, p.mode.as_str(),
                            p.item.as_deref().unwrap_or("*"),
                            p.risk_level, p.risk_score, p.req_id),
                        "req_id": p.req_id
                    }
                }));
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

pub async fn serve(bind: SocketAddr, state: AppState) -> std::io::Result<()> {
    disable_core_dumps();
    let broker_for_shutdown = state.broker.clone();
    tokio::spawn(mcp_approval_notifier(
        state.broker.clone(),
        state.mcp_events.clone(),
    ));
    let app = build_router(state)
        .layer(axum::Extension(TransportKind::Tcp))
        .into_make_service_with_connect_info::<SocketAddr>();
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(
        "password-manager-mcp self-hosted HTTP + MCP server listening on http://{bind} (UI: http://{bind}/ui)"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("Shutting down: locking broker and zeroizing keys");
            broker_for_shutdown.lock_by("shutdown").await;
        })
        .await
}

/// Best-effort process hardening: disable core dumps and (on macOS) forbid debugger attach so
/// crash dumps and trace attachments cannot spill master keys.
fn disable_core_dumps() {
    #[cfg(unix)]
    {
        unsafe {
            let rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &rl);
        }
        #[cfg(target_os = "macos")]
        unsafe {
            libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        }
    }
}

/// Serve the HTTP + MCP API over a local Unix Domain Socket with `0600` permissions (zero network exposure).
#[cfg(unix)]
pub async fn serve_uds(socket_path: &std::path::Path, state: AppState) -> std::io::Result<()> {
    disable_core_dumps();
    tokio::spawn(mcp_approval_notifier(
        state.broker.clone(),
        state.mcp_events.clone(),
    ));
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        if parent != std::path::Path::new("/tmp") && parent != std::path::Path::new("/var/tmp") {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    // Eliminate the bind->chmod window: restrict default mode before creating the socket file.
    unsafe {
        libc::umask(0o077);
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = tokio::net::UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    let broker_for_shutdown = state.broker.clone();
    let cleanup_path = socket_path.to_path_buf();
    let app = build_router(state).layer(axum::Extension(TransportKind::Uds));
    tracing::info!(
        "password-manager-mcp listening on Unix domain socket {} (mode 0600)",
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
