use crate::audit::{AuditDecision, AuditEntry, AuditLogger};
use crate::auth::ApiTokenConfig;
use crate::crypto::jwe::{b64_decode, b64url_encode};
use crate::error::{OpError, Result};
use crate::webhook::{WebhookConfig, WebhookEvent, dispatch_webhooks};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::{RwLock, oneshot};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Access granularity enforced by policy rules and session leases.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Vault/item listing, search, and redacted `get_item` (no concealed secrets).
    Metadata,
    /// `1pw-mcp run`: injects `op://` secrets into subprocess env without returning them to LLM.
    BlindInject,
    /// Reading a single field value (`op_read_field`, `GET /api/v1/items/{id}/fields/{field}`).
    ReadField,
    /// Full unredacted item dump (`reveal=true`).
    RawReveal,
    /// Administrative actions (`op_lock`, lease revocation, audit viewing).
    Admin,
}

impl AccessMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::BlindInject => "blind_inject",
            Self::ReadField => "read_field",
            Self::RawReveal => "raw_reveal",
            Self::Admin => "admin",
        }
    }

    pub fn parse_mode(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "metadata" => Ok(Self::Metadata),
            "blind_inject" | "blind" => Ok(Self::BlindInject),
            "read_field" | "read" => Ok(Self::ReadField),
            "raw_reveal" | "reveal" => Ok(Self::RawReveal),
            "admin" => Ok(Self::Admin),
            other => Err(OpError::Protocol(format!(
                "invalid access mode '{other}' (expected: metadata, blind_inject, read_field, raw_reveal, admin)"
            ))),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Allowed immediately without prompting (still audit-logged).
    Auto,
    /// Prompts once, then mints a scoped session lease covering subsequent requests.
    Session,
    /// Prompts on every single request (never cached as a session lease).
    Always,
    /// Hard fail-closed block.
    Deny,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Headless / CI mode: `auto` and valid leases/tokens pass; interactive prompts fail closed.
    NonInteractive,
    /// Interactive terminal prompt on `/dev/tty` or stdin.
    Prompt,
    /// Native OS dialog (macOS Touch ID / `osascript` dialog; fails closed on unsupported platforms).
    Native,
    /// macOS Touch ID / biometric authentication (`LAContext`; fails closed if unavailable).
    TouchId,
    /// Queues a pending approval, fires outgoing webhooks, and waits for API/UI/CLI approval.
    Webhook,
}

impl ApprovalMode {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "non-interactive" | "non_interactive" | "headless" => Ok(Self::NonInteractive),
            "prompt" | "tty" => Ok(Self::Prompt),
            "native" | "dialog" | "macos" => Ok(Self::Native),
            "touchid" | "touch-id" | "touch_id" | "biometric" => Ok(Self::TouchId),
            "webhook" | "remote" | "queue" => Ok(Self::Webhook),
            other => Err(OpError::Protocol(format!(
                "invalid approval mode '{other}' (expected: non-interactive, prompt, native, touchid, webhook)"
            ))),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyRule {
    #[serde(default = "default_rule_name")]
    pub name: String,
    #[serde(default = "default_wildcard")]
    pub vaults: Vec<String>,
    #[serde(default = "default_wildcard")]
    pub items: Vec<String>,
    #[serde(default = "default_wildcard")]
    pub fields: Vec<String>,
    #[serde(default)]
    pub modes: Vec<AccessMode>,
    pub action: PolicyAction,
    #[serde(default)]
    pub lease_ttl_secs: Option<u64>,
}

fn default_rule_name() -> String {
    "unnamed-rule".into()
}
fn default_wildcard() -> Vec<String> {
    vec!["*".into()]
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_action")]
    pub default_action: PolicyAction,
    #[serde(default = "default_lease_ttl_secs")]
    pub default_lease_ttl_secs: u64,
    #[serde(default = "default_approval_mode")]
    pub approval_mode: ApprovalMode,
    #[serde(default = "default_approval_timeout_secs")]
    pub approval_timeout_secs: u64,
    /// Optional public/local base URL (e.g. `http://127.0.0.1:8787`) used in webhook links.
    #[serde(default)]
    pub public_base_url: Option<String>,
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
    #[serde(default)]
    pub api_tokens: Vec<ApiTokenConfig>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

fn default_action() -> PolicyAction {
    PolicyAction::Deny
}
fn default_lease_ttl_secs() -> u64 {
    3600
}
fn default_approval_mode() -> ApprovalMode {
    ApprovalMode::NonInteractive
}
fn default_approval_timeout_secs() -> u64 {
    60
}

impl Default for PolicyConfig {
    /// Backward-compatible default when no `policy.toml` is provided:
    /// allows operations within already-allowed vaults while still audit-logging every action.
    fn default() -> Self {
        Self {
            default_action: PolicyAction::Auto,
            default_lease_ttl_secs: 3600,
            approval_mode: ApprovalMode::NonInteractive,
            approval_timeout_secs: 60,
            public_base_url: None,
            webhooks: Vec::new(),
            api_tokens: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl PolicyConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        toml::from_str(&content).map_err(|e| OpError::Protocol(format!("invalid policy.toml: {e}")))
    }

    /// Generate a well-documented starter `policy.toml` implementing the 3-tier model.
    pub fn starter_toml() -> &'static str {
        r#"# 1pw-mcp tiered security & approval policy
# Fail closed by default: anything not matched by a rule is denied.
default_action = "deny"
default_lease_ttl_secs = 3600
# Approval modes: "non_interactive" | "prompt" | "native" | "webhook"
approval_mode = "webhook"
approval_timeout_secs = 60
public_base_url = "http://127.0.0.1:8787"

# Metadata & admin operations (no raw secrets exposed)
[[rules]]
name = "allow-metadata"
vaults = ["*"]
modes = ["metadata", "admin"]
action = "auto"

# Dev-Agents vault: blind injection (`1pw-mcp run`) is automatic & logged
[[rules]]
name = "dev-blind-inject"
vaults = ["Dev-Agents"]
modes = ["blind_inject"]
action = "auto"

# Dev-Agents vault: raw field reads ask once per 2h session
[[rules]]
name = "dev-session-read"
vaults = ["Dev-Agents"]
modes = ["read_field"]
action = "session"
lease_ttl_secs = 7200

# Staging vault: blind injection asks once per 30m; raw LLM reveal is denied by default_action
[[rules]]
name = "staging-blind-session"
vaults = ["Staging"]
modes = ["blind_inject"]
action = "session"
lease_ttl_secs = 1800

# Production vault: always require explicit per-request approval for blind injection
[[rules]]
name = "prod-always-approve"
vaults = ["Production"]
modes = ["blind_inject"]
action = "always"

# Optional outgoing webhooks (Slack, Telegram, ntfy, or generic signed JSON)
# [[webhooks]]
# name = "ntfy-alerts"
# kind = "ntfy"
# url = "https://ntfy.sh/your-private-topic"
# events = ["approval_requested", "denied", "approved_session", "lock"]
#
# [[webhooks]]
# name = "slack-secops"
# kind = "slack"
# url = "https://hooks.slack.com/services/T000/B000/XXXX"
# events = ["approval_requested", "denied", "lock"]
#
# [[webhooks]]
# name = "siem-generic"
# kind = "generic"
# url = "https://siem.internal/hooks/1pw-mcp"
# signing_secret = "replace-with-random-hmac-secret"
# events = ["all"]
"#
    }
}

/// Active in-memory session lease granted after a one-time approval.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lease {
    pub id: String,
    pub caller: String,
    pub vaults: Vec<String>,
    pub items: Vec<String>,
    pub modes: Vec<AccessMode>,
    pub created_at: String,
    pub expires_at_unix: u64,
    pub source: String,
}

impl Lease {
    pub fn is_expired(&self) -> bool {
        now_unix() >= self.expires_at_unix
    }

    pub fn matches(&self, vault: Option<&str>, item: Option<&str>, mode: AccessMode) -> bool {
        if self.is_expired() {
            return false;
        }
        if !self.modes.contains(&mode) {
            return false;
        }
        let vault_ok = match vault {
            Some(v) => self.vaults.iter().any(|p| glob_match_ci(p, v)),
            None => self.vaults.iter().any(|p| p == "*"),
        };
        let item_ok = match item {
            Some(i) => self.items.iter().any(|p| glob_match_ci(p, i)),
            None => self.items.iter().any(|p| p == "*"),
        };
        vault_ok && item_ok
    }
}

/// Signed capability token payload (`OP1_LEASE` / `X-OP1-Lease`) for unattended non-interactive runs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityClaims {
    pub jti: String,
    pub caller: String,
    pub vaults: Vec<String>,
    pub items: Vec<String>,
    pub modes: Vec<AccessMode>,
    pub iat: u64,
    pub exp: u64,
}

/// Mint an HMAC-SHA256 signed capability token (`v1.<payload_b64url>.<sig_b64url>`).
pub fn mint_capability_token(
    secret: &str,
    caller: impl Into<String>,
    vaults: Vec<String>,
    items: Vec<String>,
    modes: Vec<AccessMode>,
    ttl_secs: u64,
) -> Result<(String, CapabilityClaims)> {
    if secret.trim().is_empty() {
        return Err(OpError::Crypto(
            "lease signing secret cannot be empty".into(),
        ));
    }
    let now = now_unix();
    let claims = CapabilityClaims {
        jti: format!("cap_{}", uuid::Uuid::new_v4().simple()),
        caller: caller.into(),
        vaults: if vaults.is_empty() {
            vec!["*".into()]
        } else {
            vaults
        },
        items: if items.is_empty() {
            vec!["*".into()]
        } else {
            items
        },
        modes,
        iat: now,
        exp: now.saturating_add(ttl_secs),
    };
    let payload_bytes = serde_json::to_vec(&claims)?;
    let payload_b64 = b64url_encode(&payload_bytes);
    let signing_input = format!("v1.{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(signing_input.as_bytes());
    let sig_b64 = b64url_encode(&mac.finalize().into_bytes());

    Ok((format!("{signing_input}.{sig_b64}"), claims))
}

/// Verify an HMAC-SHA256 signed capability token in constant time.
pub fn verify_capability_token(secret: &str, token: &str) -> Result<CapabilityClaims> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != "v1" {
        return Err(OpError::Unauthorized(
            "malformed capability lease token".into(),
        ));
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let provided_sig = b64_decode(parts[2])
        .map_err(|_| OpError::Unauthorized("invalid capability token signature encoding".into()))?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(signing_input.as_bytes());
    let expected_sig = mac.finalize().into_bytes();

    let sig_ok = provided_sig.len() == expected_sig.len()
        && bool::from(provided_sig.as_slice().ct_eq(expected_sig.as_slice()));
    if !sig_ok {
        return Err(OpError::Unauthorized(
            "invalid capability token signature".into(),
        ));
    }

    let payload_bytes = b64_decode(parts[1])
        .map_err(|_| OpError::Unauthorized("invalid capability token payload encoding".into()))?;
    let claims: CapabilityClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| OpError::Unauthorized("invalid capability token claims".into()))?;

    if now_unix() >= claims.exp {
        return Err(OpError::Unauthorized(
            "capability lease token expired".into(),
        ));
    }
    Ok(claims)
}

#[derive(Clone, Debug, Serialize)]
pub struct PendingApprovalSummary {
    pub req_id: String,
    pub caller: String,
    pub action: String,
    pub vault: Option<String>,
    pub item: Option<String>,
    pub field: Option<String>,
    pub mode: AccessMode,
    pub created_at: String,
    pub suggested_ttl_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalOutcome {
    ApproveOnce,
    ApproveSession { ttl_secs: u64 },
    Deny,
}

struct PendingEntry {
    summary: PendingApprovalSummary,
    tx: oneshot::Sender<ApprovalOutcome>,
}

/// Authorization request passed to `PolicyEngine::authorize`.
#[derive(Clone, Debug)]
pub struct AuthzRequest {
    pub caller: String,
    pub action: String,
    pub vault: Option<String>,
    pub item: Option<String>,
    pub field: Option<String>,
    pub mode: AccessMode,
    pub capability_token: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AuthzGrant {
    pub req_id: String,
    pub decision: AuditDecision,
    pub lease_id: Option<String>,
}

#[derive(Clone)]
pub struct PolicyEngine {
    config: Arc<PolicyConfig>,
    audit: AuditLogger,
    leases: Arc<RwLock<HashMap<String, Lease>>>,
    pending: Arc<RwLock<HashMap<String, PendingEntry>>>,
    lease_secret: Option<Arc<Zeroizing<String>>>,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig, audit: AuditLogger, lease_secret: Option<String>) -> Self {
        Self {
            config: Arc::new(config),
            audit,
            leases: Arc::new(RwLock::new(HashMap::new())),
            pending: Arc::new(RwLock::new(HashMap::new())),
            lease_secret: lease_secret.map(|s| Arc::new(Zeroizing::new(s))),
        }
    }

    pub fn permissive_default() -> Self {
        Self::new(PolicyConfig::default(), AuditLogger::in_memory(), None)
    }

    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Evaluate policy rules, active session leases, capability tokens, and interactive/webhook approval.
    pub async fn authorize(&self, req: AuthzRequest) -> Result<AuthzGrant> {
        let req_id = format!("req_{}", uuid::Uuid::new_v4().simple());
        let (rule_name, action, rule_ttl) = self.match_rule(&req);

        match action {
            PolicyAction::Deny => {
                self.record_and_notify(
                    &req_id,
                    &req,
                    &rule_name,
                    AuditDecision::Denied,
                    None,
                    Some("denied by policy rule".into()),
                );
                return Err(OpError::Unauthorized(format!(
                    "access denied by policy rule '{rule_name}' (mode={}, vault={})",
                    req.mode.as_str(),
                    req.vault.as_deref().unwrap_or("*")
                )));
            }
            PolicyAction::Auto => {
                self.record_and_notify(
                    &req_id,
                    &req,
                    &rule_name,
                    AuditDecision::AllowAuto,
                    None,
                    None,
                );
                return Ok(AuthzGrant {
                    req_id,
                    decision: AuditDecision::AllowAuto,
                    lease_id: None,
                });
            }
            PolicyAction::Session => {
                // 1. Check active in-memory session leases
                if let Some(lease_id) = self.find_matching_lease(&req).await {
                    self.record_and_notify(
                        &req_id,
                        &req,
                        &rule_name,
                        AuditDecision::LeaseHit,
                        Some(lease_id.clone()),
                        None,
                    );
                    return Ok(AuthzGrant {
                        req_id,
                        decision: AuditDecision::LeaseHit,
                        lease_id: Some(lease_id),
                    });
                }
                // 2. Check signed OP1_LEASE capability token (non-interactive unattended runs)
                if let Some(ref tok) = req.capability_token
                    && let Some(cap_id) = self.check_capability_token(tok, &req)?
                {
                    self.record_and_notify(
                        &req_id,
                        &req,
                        &rule_name,
                        AuditDecision::CapabilityToken,
                        Some(cap_id.clone()),
                        None,
                    );
                    return Ok(AuthzGrant {
                        req_id,
                        decision: AuditDecision::CapabilityToken,
                        lease_id: Some(cap_id),
                    });
                }
            }
            PolicyAction::Always => {
                // Never satisfied by cached leases; always requires explicit approval.
            }
        }

        // Needs explicit approval via configured ApprovalMode
        let ttl = rule_ttl.unwrap_or(self.config.default_lease_ttl_secs);
        let outcome = self.request_approval(&req_id, &req, action, ttl).await;

        match outcome {
            ApprovalOutcome::ApproveOnce => {
                self.record_and_notify(
                    &req_id,
                    &req,
                    &rule_name,
                    AuditDecision::ApprovedOnce,
                    None,
                    None,
                );
                Ok(AuthzGrant {
                    req_id,
                    decision: AuditDecision::ApprovedOnce,
                    lease_id: None,
                })
            }
            ApprovalOutcome::ApproveSession { ttl_secs } => {
                // Only mint a session lease if policy allows Session (not Always).
                let lease_id = if action == PolicyAction::Session {
                    Some(self.mint_session_lease(&req, ttl_secs).await)
                } else {
                    None
                };
                let decision = if lease_id.is_some() {
                    AuditDecision::ApprovedSession
                } else {
                    AuditDecision::ApprovedOnce
                };
                self.record_and_notify(
                    &req_id,
                    &req,
                    &rule_name,
                    decision.clone(),
                    lease_id.clone(),
                    None,
                );
                Ok(AuthzGrant {
                    req_id,
                    decision,
                    lease_id,
                })
            }
            ApprovalOutcome::Deny => {
                self.record_and_notify(
                    &req_id,
                    &req,
                    &rule_name,
                    AuditDecision::Denied,
                    None,
                    Some("approval denied or timed out".into()),
                );
                Err(OpError::Unauthorized(format!(
                    "approval required and denied/timed out (req_id={req_id}, mode={:?})",
                    self.config.approval_mode
                )))
            }
        }
    }

    /// Record a broker lock / kill-switch event and revoke all active session leases.
    pub async fn on_broker_lock(&self, caller: &str) {
        self.revoke_all_leases().await;
        self.deny_all_pending().await;
        let req_id = format!("req_{}", uuid::Uuid::new_v4().simple());
        self.audit.record(
            &req_id,
            caller,
            "lock",
            None,
            None,
            None,
            AccessMode::Admin.as_str(),
            "kill-switch",
            AuditDecision::AllowAuto,
            None,
            Some("broker locked and all leases revoked".into()),
        );
        dispatch_webhooks(
            &self.config.webhooks,
            WebhookEvent {
                event: "lock".into(),
                ts: Utc::now().to_rfc3339(),
                req_id,
                caller: caller.to_string(),
                action: "lock".into(),
                vault: None,
                item: None,
                field: None,
                mode: AccessMode::Admin.as_str().into(),
                decision: Some("locked".into()),
                lease_id: None,
                approve_url: None,
                deny_url: None,
            },
        );
    }

    pub async fn list_leases(&self) -> Vec<Lease> {
        let mut guard = self.leases.write().await;
        guard.retain(|_, l| !l.is_expired());
        let mut out: Vec<_> = guard.values().cloned().collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        out
    }

    pub async fn revoke_lease(&self, id: &str) -> bool {
        self.leases.write().await.remove(id).is_some()
    }

    pub async fn revoke_all_leases(&self) -> usize {
        let mut guard = self.leases.write().await;
        let n = guard.len();
        guard.clear();
        n
    }

    pub async fn list_pending(&self) -> Vec<PendingApprovalSummary> {
        let guard = self.pending.read().await;
        let mut out: Vec<_> = guard.values().map(|e| e.summary.clone()).collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        out
    }

    pub async fn resolve_pending(&self, req_id: &str, outcome: ApprovalOutcome) -> bool {
        if let Some(entry) = self.pending.write().await.remove(req_id) {
            let _ = entry.tx.send(outcome);
            true
        } else {
            false
        }
    }

    async fn deny_all_pending(&self) {
        let mut guard = self.pending.write().await;
        for (_, entry) in guard.drain() {
            let _ = entry.tx.send(ApprovalOutcome::Deny);
        }
    }

    pub fn audit_tail(&self, limit: usize) -> Vec<AuditEntry> {
        self.audit.tail(limit)
    }

    fn match_rule(&self, req: &AuthzRequest) -> (String, PolicyAction, Option<u64>) {
        for rule in &self.config.rules {
            if !rule.modes.is_empty() && !rule.modes.contains(&req.mode) {
                continue;
            }
            let vault_ok = match req.vault.as_deref() {
                Some(v) => rule.vaults.iter().any(|p| glob_match_ci(p, v)),
                None => rule.vaults.iter().any(|p| p == "*"),
            };
            if !vault_ok {
                continue;
            }
            let item_ok = match req.item.as_deref() {
                Some(i) => rule.items.iter().any(|p| glob_match_ci(p, i)),
                None => rule.items.iter().any(|p| p == "*"),
            };
            if !item_ok {
                continue;
            }
            let field_ok = match req.field.as_deref() {
                Some(f) => rule.fields.iter().any(|p| glob_match_ci(p, f)),
                None => rule.fields.iter().any(|p| p == "*"),
            };
            if !field_ok {
                continue;
            }
            return (rule.name.clone(), rule.action, rule.lease_ttl_secs);
        }
        (
            "default".into(),
            self.config.default_action,
            Some(self.config.default_lease_ttl_secs),
        )
    }

    async fn find_matching_lease(&self, req: &AuthzRequest) -> Option<String> {
        let guard = self.leases.read().await;
        guard
            .values()
            .find(|l| l.matches(req.vault.as_deref(), req.item.as_deref(), req.mode))
            .map(|l| l.id.clone())
    }

    fn check_capability_token(&self, token: &str, req: &AuthzRequest) -> Result<Option<String>> {
        let Some(ref secret) = self.lease_secret else {
            return Ok(None);
        };
        let claims = verify_capability_token(secret.as_str(), token)?;
        if !claims.modes.contains(&req.mode) {
            return Ok(None);
        }
        let vault_ok = match req.vault.as_deref() {
            Some(v) => claims.vaults.iter().any(|p| glob_match_ci(p, v)),
            None => claims.vaults.iter().any(|p| p == "*"),
        };
        let item_ok = match req.item.as_deref() {
            Some(i) => claims.items.iter().any(|p| glob_match_ci(p, i)),
            None => claims.items.iter().any(|p| p == "*"),
        };
        if vault_ok && item_ok {
            Ok(Some(claims.jti))
        } else {
            Ok(None)
        }
    }

    async fn mint_session_lease(&self, req: &AuthzRequest, ttl_secs: u64) -> String {
        let clamped_ttl = ttl_secs.clamp(1, 86_400);
        let id = format!("lease_{}", uuid::Uuid::new_v4().simple());
        let lease = Lease {
            id: id.clone(),
            caller: req.caller.clone(),
            vaults: vec![req.vault.clone().unwrap_or_else(|| "*".into())],
            items: vec!["*".into()],
            modes: vec![req.mode],
            created_at: Utc::now().to_rfc3339(),
            expires_at_unix: now_unix().saturating_add(clamped_ttl),
            source: "session_approval".into(),
        };
        let mut guard = self.leases.write().await;
        guard.retain(|_, l| !l.is_expired());
        guard.insert(id.clone(), lease);
        id
    }

    pub fn verify_callback(&self, req_id: &str, decision: &str, exp: u64, sig: &str) -> Result<()> {
        let secret = self.lease_secret.as_ref().ok_or_else(|| {
            OpError::Unauthorized("lease_secret not configured for callbacks".into())
        })?;
        verify_approval_callback(secret.as_str(), req_id, decision, exp, sig)
    }

    pub fn verify_lease_identity(&self, token: &str) -> Result<CapabilityClaims> {
        let secret = self
            .lease_secret
            .as_ref()
            .ok_or_else(|| OpError::Unauthorized("lease_secret not configured".into()))?;
        verify_capability_token(secret.as_str(), token)
    }

    async fn request_approval(
        &self,
        req_id: &str,
        req: &AuthzRequest,
        action: PolicyAction,
        ttl_secs: u64,
    ) -> ApprovalOutcome {
        match self.config.approval_mode {
            ApprovalMode::NonInteractive => ApprovalOutcome::Deny,
            ApprovalMode::Prompt => prompt_tty(req, action, ttl_secs).await,
            ApprovalMode::Native => prompt_native_dialog(req, action, ttl_secs).await,
            ApprovalMode::TouchId => prompt_macos_touchid(req, action, ttl_secs)
                .await
                .unwrap_or(ApprovalOutcome::Deny),
            ApprovalMode::Webhook => self.request_webhook_approval(req_id, req, ttl_secs).await,
        }
    }

    async fn request_webhook_approval(
        &self,
        req_id: &str,
        req: &AuthzRequest,
        ttl_secs: u64,
    ) -> ApprovalOutcome {
        const MAX_PENDING_APPROVALS: usize = 64;
        let (tx, rx) = oneshot::channel();
        let summary = PendingApprovalSummary {
            req_id: req_id.to_string(),
            caller: req.caller.clone(),
            action: req.action.clone(),
            vault: req.vault.clone(),
            item: req.item.clone(),
            field: req.field.clone(),
            mode: req.mode,
            created_at: Utc::now().to_rfc3339(),
            suggested_ttl_secs: ttl_secs,
        };
        {
            let mut guard = self.pending.write().await;
            if guard.len() >= MAX_PENDING_APPROVALS {
                tracing::warn!(
                    max = MAX_PENDING_APPROVALS,
                    "Pending approval queue full; failing closed"
                );
                return ApprovalOutcome::Deny;
            }
            guard.insert(req_id.to_string(), PendingEntry { summary, tx });
        }

        let base = self
            .config
            .public_base_url
            .as_deref()
            .map(|b| b.trim_end_matches('/'));
        let exp = now_unix().saturating_add(self.config.approval_timeout_secs.max(60));
        let (approve_url, deny_url) = match (base, self.lease_secret.as_ref()) {
            (Some(b), Some(secret)) => {
                let app_sig =
                    sign_approval_callback(secret.as_str(), req_id, "approve_session", exp);
                let den_sig = sign_approval_callback(secret.as_str(), req_id, "deny", exp);
                (
                    Some(format!(
                        "{b}/api/v1/approvals/{req_id}/callback?decision=approve_session&exp={exp}&sig={app_sig}"
                    )),
                    Some(format!(
                        "{b}/api/v1/approvals/{req_id}/callback?decision=deny&exp={exp}&sig={den_sig}"
                    )),
                )
            }
            (Some(b), None) => (Some(format!("{b}/ui")), Some(format!("{b}/ui"))),
            (None, _) => (None, None),
        };
        dispatch_webhooks(
            &self.config.webhooks,
            WebhookEvent {
                event: "approval_requested".into(),
                ts: Utc::now().to_rfc3339(),
                req_id: req_id.to_string(),
                caller: req.caller.clone(),
                action: req.action.clone(),
                vault: req.vault.clone(),
                item: req.item.clone(),
                field: req.field.clone(),
                mode: req.mode.as_str().into(),
                decision: Some("pending".into()),
                lease_id: None,
                approve_url,
                deny_url,
            },
        );

        let timeout = Duration::from_secs(self.config.approval_timeout_secs.max(1));
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(outcome)) => outcome,
            _ => {
                // Clean up timed-out entry and fail closed
                self.pending.write().await.remove(req_id);
                ApprovalOutcome::Deny
            }
        }
    }

    fn record_and_notify(
        &self,
        req_id: &str,
        req: &AuthzRequest,
        rule_name: &str,
        decision: AuditDecision,
        lease_id: Option<String>,
        reason: Option<String>,
    ) {
        let entry = self.audit.record(
            req_id,
            &req.caller,
            &req.action,
            req.vault.clone(),
            req.item.clone(),
            req.field.clone(),
            req.mode.as_str(),
            rule_name,
            decision.clone(),
            lease_id.clone(),
            reason,
        );
        let event_name = match decision {
            AuditDecision::Denied => Some("denied"),
            AuditDecision::ApprovedSession => Some("approved_session"),
            AuditDecision::ApprovedOnce => Some("approved_once"),
            _ => None,
        };
        if let Some(ev) = event_name {
            dispatch_webhooks(
                &self.config.webhooks,
                WebhookEvent {
                    event: ev.into(),
                    ts: entry.ts,
                    req_id: entry.req_id,
                    caller: entry.caller,
                    action: entry.action,
                    vault: entry.vault,
                    item: entry.item,
                    field: entry.field,
                    mode: entry.mode,
                    decision: Some(ev.into()),
                    lease_id,
                    approve_url: None,
                    deny_url: None,
                },
            );
        }
    }
}

async fn prompt_tty(req: &AuthzRequest, action: PolicyAction, ttl_secs: u64) -> ApprovalOutcome {
    let prompt_text = format!(
        "\n[1pw-mcp approval] caller={} mode={} vault={} item={} field={}\n",
        req.caller,
        req.mode.as_str(),
        req.vault.as_deref().unwrap_or("*"),
        req.item.as_deref().unwrap_or("*"),
        req.field.as_deref().unwrap_or("*")
    );
    let allow_session = action == PolicyAction::Session;
    tokio::task::spawn_blocking(move || {
        use std::io::{BufRead, Write};
        #[cfg(unix)]
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty");
        #[cfg(not(unix))]
        let tty: std::io::Result<std::fs::File> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no /dev/tty",
        ));

        let Ok(mut file) = tty else {
            return ApprovalOutcome::Deny;
        };
        let _ = file.write_all(prompt_text.as_bytes());
        if allow_session {
            let _ = write!(file, "Approve [o]nce, [s]ession ({ttl_secs}s), or [d]eny? ");
        } else {
            let _ = write!(file, "Approve [o]nce or [d]eny? ");
        }
        let _ = file.flush();

        let mut line = String::new();
        let mut reader = std::io::BufReader::new(file);
        if reader.read_line(&mut line).is_err() {
            return ApprovalOutcome::Deny;
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "s" | "session" if allow_session => ApprovalOutcome::ApproveSession { ttl_secs },
            "o" | "once" | "y" | "yes" => ApprovalOutcome::ApproveOnce,
            _ => ApprovalOutcome::Deny,
        }
    })
    .await
    .unwrap_or(ApprovalOutcome::Deny)
}

/// Sign a one-tap webhook approve/deny callback URL using HMAC-SHA256.
pub fn sign_approval_callback(secret: &str, req_id: &str, decision: &str, exp: u64) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(format!("cb1:{req_id}:{decision}:{exp}").as_bytes());
    b64url_encode(&mac.finalize().into_bytes())
}

/// Verify a signed one-tap webhook callback URL in constant time.
pub fn verify_approval_callback(
    secret: &str,
    req_id: &str,
    decision: &str,
    exp: u64,
    sig: &str,
) -> Result<()> {
    if now_unix() > exp {
        return Err(OpError::Unauthorized(
            "approval callback link expired".into(),
        ));
    }
    let expected = sign_approval_callback(secret, req_id, decision, exp);
    let ok = bool::from(sig.as_bytes().ct_eq(expected.as_bytes()));
    if !ok {
        return Err(OpError::Unauthorized(
            "invalid approval callback signature".into(),
        ));
    }
    Ok(())
}

/// Trigger native macOS Touch ID / Apple Watch / device owner authentication via `LAContext`.
/// Returns `None` if Touch ID / Swift runtime is unavailable so `ApprovalMode::Native` can fall back.
async fn prompt_macos_touchid(
    req: &AuthzRequest,
    action: PolicyAction,
    ttl_secs: u64,
) -> Option<ApprovalOutcome> {
    #[cfg(target_os = "macos")]
    {
        let reason = format!(
            "1pw-mcp: allow {} ({}) on {}/{}",
            sanitize_applescript(&req.caller),
            req.mode.as_str(),
            sanitize_applescript(req.vault.as_deref().unwrap_or("*")),
            sanitize_applescript(req.item.as_deref().unwrap_or("*"))
        );
        let swift_code = r#"
import Foundation
import LocalAuthentication
let ctx = LAContext()
var err: NSError?
let reason = ProcessInfo.processInfo.environment["OP1_TOUCHID_REASON"] ?? "Approve 1pw-mcp secret access"
guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { exit(2) }
let sema = DispatchSemaphore(value: 0)
var ok = false
ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
    ok = success
    sema.signal()
}
_ = sema.wait(timeout: .now() + 60)
exit(ok ? 0 : 1)
"#;
        let out = tokio::process::Command::new("swift")
            .arg("-e")
            .arg(swift_code)
            .env("OP1_TOUCHID_REASON", &reason)
            .output()
            .await
            .ok()?;
        match out.status.code() {
            Some(0) => {
                if action == PolicyAction::Session {
                    Some(ApprovalOutcome::ApproveSession { ttl_secs })
                } else {
                    Some(ApprovalOutcome::ApproveOnce)
                }
            }
            Some(2) => None, // Biometrics/policy unavailable -> allow fallback to osascript
            _ => Some(ApprovalOutcome::Deny),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (req, action, ttl_secs);
        None
    }
}

async fn prompt_native_dialog(
    req: &AuthzRequest,
    action: PolicyAction,
    ttl_secs: u64,
) -> ApprovalOutcome {
    #[cfg(target_os = "macos")]
    {
        // Try native Touch ID / Apple Watch first; if unavailable, fall back to osascript dialog.
        if let Some(outcome) = prompt_macos_touchid(req, action, ttl_secs).await {
            return outcome;
        }
        let allow_session = action == PolicyAction::Session;
        let msg = format!(
            "Caller: {}\\nMode: {}\\nVault: {}\\nItem: {}\\nField: {}",
            sanitize_applescript(&req.caller),
            req.mode.as_str(),
            sanitize_applescript(req.vault.as_deref().unwrap_or("*")),
            sanitize_applescript(req.item.as_deref().unwrap_or("*")),
            sanitize_applescript(req.field.as_deref().unwrap_or("*"))
        );
        let script = if allow_session {
            format!(
                "button returned of (display dialog \"{msg}\" with title \"1pw-mcp Approval\" buttons {{\"Deny\", \"Approve Once\", \"Approve Session\"}} default button \"Deny\" with icon caution)"
            )
        } else {
            format!(
                "button returned of (display dialog \"{msg}\" with title \"1pw-mcp Approval\" buttons {{\"Deny\", \"Approve Once\"}} default button \"Deny\" with icon caution)"
            )
        };
        let out = tokio::process::Command::new("osascript")
            .arg("-e")
            .arg(&script)
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => {
                let choice = String::from_utf8_lossy(&o.stdout).trim().to_string();
                match choice.as_str() {
                    "Approve Session" if allow_session => {
                        ApprovalOutcome::ApproveSession { ttl_secs }
                    }
                    "Approve Once" => ApprovalOutcome::ApproveOnce,
                    _ => ApprovalOutcome::Deny,
                }
            }
            _ => ApprovalOutcome::Deny,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (req, action, ttl_secs);
        ApprovalOutcome::Deny
    }
}

#[cfg(target_os = "macos")]
fn sanitize_applescript(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '"' | '\\' => '\'',
            other => other,
        })
        .collect()
}

/// Case-insensitive wildcard matcher supporting `*` and `?`.
pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching_works() {
        assert!(glob_match_ci("*", "Dev-Agents"));
        assert!(glob_match_ci("dev-*", "Dev-Agents"));
        assert!(glob_match_ci(
            "GitHub*Token",
            "github personal access token"
        ));
        assert!(!glob_match_ci("prod-*", "Dev-Agents"));
    }

    #[test]
    fn capability_token_mint_verify_and_tamper_reject() {
        let (tok, claims) = mint_capability_token(
            "signing-secret-123",
            "ci-agent",
            vec!["Dev-Agents".into()],
            vec!["*".into()],
            vec![AccessMode::BlindInject],
            300,
        )
        .unwrap();
        let verified = verify_capability_token("signing-secret-123", &tok).unwrap();
        assert_eq!(verified.jti, claims.jti);
        assert_eq!(verified.caller, "ci-agent");

        // Wrong secret rejected
        assert!(verify_capability_token("wrong-secret", &tok).is_err());
        // Tampered token rejected
        let tampered = format!("{tok}x");
        assert!(verify_capability_token("signing-secret-123", &tampered).is_err());
    }

    #[tokio::test]
    async fn session_lease_and_webhook_queue_work() {
        let cfg: PolicyConfig = toml::from_str(PolicyConfig::starter_toml()).unwrap();
        let engine = PolicyEngine::new(
            cfg,
            AuditLogger::in_memory(),
            Some("test-lease-secret".into()),
        );

        // Auto-allowed blind_inject on Dev-Agents
        let grant = engine
            .authorize(AuthzRequest {
                caller: "agent".into(),
                action: "run".into(),
                vault: Some("Dev-Agents".into()),
                item: Some("GitHub Token".into()),
                field: Some("credential".into()),
                mode: AccessMode::BlindInject,
                capability_token: None,
            })
            .await
            .unwrap();
        assert_eq!(grant.decision, AuditDecision::AllowAuto);

        // RawReveal on Staging is denied by default_action = "deny"
        assert!(
            engine
                .authorize(AuthzRequest {
                    caller: "agent".into(),
                    action: "get_item".into(),
                    vault: Some("Staging".into()),
                    item: Some("DB".into()),
                    field: None,
                    mode: AccessMode::RawReveal,
                    capability_token: None,
                })
                .await
                .is_err()
        );

        // Session rule (read_field on Dev-Agents) enters pending queue -> approve session -> 2nd call hits lease!
        let eng_clone = engine.clone();
        let auth_task = tokio::spawn(async move {
            eng_clone
                .authorize(AuthzRequest {
                    caller: "agent".into(),
                    action: "read_field".into(),
                    vault: Some("Dev-Agents".into()),
                    item: Some("GitHub Token".into()),
                    field: Some("credential".into()),
                    mode: AccessMode::ReadField,
                    capability_token: None,
                })
                .await
        });

        // Wait briefly for pending request to appear
        tokio::time::sleep(Duration::from_millis(30)).await;
        let pending = engine.list_pending().await;
        assert_eq!(pending.len(), 1);
        assert!(
            engine
                .resolve_pending(
                    &pending[0].req_id,
                    ApprovalOutcome::ApproveSession { ttl_secs: 600 }
                )
                .await
        );

        let first = auth_task.await.unwrap().unwrap();
        assert_eq!(first.decision, AuditDecision::ApprovedSession);
        assert!(first.lease_id.is_some());

        // Second request hits session lease immediately with zero prompting!
        let second = engine
            .authorize(AuthzRequest {
                caller: "agent".into(),
                action: "read_field".into(),
                vault: Some("Dev-Agents".into()),
                item: Some("Another Item".into()),
                field: Some("token".into()),
                mode: AccessMode::ReadField,
                capability_token: None,
            })
            .await
            .unwrap();
        assert_eq!(second.decision, AuditDecision::LeaseHit);
        assert_eq!(second.lease_id, first.lease_id);

        // Capability token bypasses prompt for Staging blind_inject in non-interactive mode
        let (cap_tok, _) = mint_capability_token(
            "test-lease-secret",
            "ci-runner",
            vec!["Staging".into()],
            vec!["*".into()],
            vec![AccessMode::BlindInject],
            300,
        )
        .unwrap();
        let cap_grant = engine
            .authorize(AuthzRequest {
                caller: "ci-runner".into(),
                action: "run".into(),
                vault: Some("Staging".into()),
                item: Some("API Key".into()),
                field: Some("credential".into()),
                mode: AccessMode::BlindInject,
                capability_token: Some(cap_tok),
            })
            .await
            .unwrap();
        assert_eq!(cap_grant.decision, AuditDecision::CapabilityToken);
    }
}
