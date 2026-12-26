use crate::audit::{AuditDecision, AuditEntry, AuditLogger};
use crate::auth::ApiTokenConfig;
use crate::crypto::jwe::{b64_decode, b64url_encode};
use crate::error::{OpError, Result};
use crate::risk::{
    RiskAssessment, RiskConfig, RiskContext, RiskLevel, apply_guardrails, assess_risk,
};
use crate::webhook::{WebhookConfig, WebhookEvent, dispatch_webhooks};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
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
    /// `password-manager-mcp run`: injects `op://` secrets into subprocess env without returning them to LLM.
    BlindInject,
    /// Reading a single field value (`op_read_field`, `GET /api/v1/items/{id}/fields/{field}`).
    ReadField,
    /// Full unredacted item dump (`reveal=true`).
    RawReveal,
    /// Creating new items or rotating secret fields (re-encrypts snapshot).
    Write,
    /// Administrative actions (`op_lock`, lease revocation, audit viewing).
    Admin,
    /// SSH agent signature requests (returns a signature, never key material).
    SshSign,
}

impl AccessMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::BlindInject => "blind_inject",
            Self::ReadField => "read_field",
            Self::RawReveal => "raw_reveal",
            Self::Write => "write",
            Self::Admin => "admin",
            Self::SshSign => "ssh_sign",
        }
    }

    pub fn parse_mode(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "metadata" => Ok(Self::Metadata),
            "blind_inject" | "blind" => Ok(Self::BlindInject),
            "read_field" | "read" => Ok(Self::ReadField),
            "raw_reveal" | "reveal" => Ok(Self::RawReveal),
            "write" | "create" | "rotate" => Ok(Self::Write),
            "admin" => Ok(Self::Admin),
            "ssh_sign" | "ssh" | "ssh-agent" => Ok(Self::SshSign),
            other => Err(OpError::Protocol(format!(
                "invalid access mode '{other}' (expected: metadata, blind_inject, read_field, raw_reveal, write, admin, ssh_sign)"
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

impl PolicyAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Session => "session",
            Self::Always => "always",
            Self::Deny => "deny",
        }
    }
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
    /// Canonical `op://<vault>/<item>/<field>` (or `op://<vault>/<item>`) glob patterns.
    #[serde(default = "default_wildcard")]
    pub paths: Vec<String>,
    /// 1Password category UUIDs (`001`, `003`, `102`, `114`, ...) or names (`login`, `secure_note`, `ssh_key`, `api_credential`, ...).
    #[serde(default = "default_wildcard")]
    pub categories: Vec<String>,
    /// Item tag globs (case-insensitive).
    #[serde(default = "default_wildcard")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub modes: Vec<AccessMode>,
    pub action: PolicyAction,
    #[serde(default)]
    pub lease_ttl_secs: Option<u64>,
    /// Optional risk ceiling: if the request's assessed risk exceeds `max_risk`, `auto` escalates to `session` (or `always` for Critical).
    #[serde(default)]
    pub max_risk: Option<RiskLevel>,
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
    /// Multi-account backend definitions (1Password B5, Bitwarden Official Cloud, Bitwarden Self-Hosted / Vaultwarden).
    #[serde(default)]
    pub accounts: Vec<crate::accounts::AccountConfig>,
    /// Explicit host allowlist for `pm_http_request` blind proxy (e.g. `["api.github.com", "*.slack.com"]`).
    #[serde(default)]
    pub proxy_allowed_hosts: Vec<String>,
    /// Risk analysis & guardrail profile (`read_only`, `strict`, `guarded`, `auto`, `full`) + optional fast AI risk model.
    #[serde(default)]
    pub risk: RiskConfig,
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
    #[serde(default)]
    pub api_tokens: Vec<ApiTokenConfig>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
    /// Optional path persisting revoked capability-token JTIs so daemon restarts cannot
    /// resurrect revoked `OP1_LEASE` tokens. Written atomically with 0600 permissions.
    #[serde(default)]
    pub revocation_file: Option<std::path::PathBuf>,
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
    /// allows operations within already-allowed vaults while still audit-logging and risk-scoring every action.
    fn default() -> Self {
        Self {
            default_action: PolicyAction::Auto,
            default_lease_ttl_secs: 3600,
            approval_mode: ApprovalMode::NonInteractive,
            approval_timeout_secs: 60,
            public_base_url: None,
            accounts: Vec::new(),
            proxy_allowed_hosts: Vec::new(),
            risk: RiskConfig::default(),
            webhooks: Vec::new(),
            api_tokens: Vec::new(),
            rules: Vec::new(),
            revocation_file: None,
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
        r#"# password-manager-mcp tiered security & approval policy
# Fail closed by default: anything not matched by a rule is denied.
default_action = "deny"
default_lease_ttl_secs = 3600
# Approval modes: "non_interactive" | "prompt" | "native" | "touchid" | "webhook"
approval_mode = "webhook"
approval_timeout_secs = 60
public_base_url = "http://127.0.0.1:8787"

# Risk analysis & guardrail profile
# Profiles: "read_only" | "strict" | "guarded" | "auto" | "full"
[risk]
enabled = true
profile = "guarded"
deny_critical = true
# Optional fast AI risk scorer (receives ONLY non-secret metadata, never raw secrets)
# model_url = "https://api.openai.com/v1/chat/completions"
# model = "gpt-4o-mini"
# timeout_ms = 1500
# fail_closed = false

# Metadata & admin operations (no raw secrets exposed)
[[rules]]
name = "allow-metadata"
vaults = ["*"]
modes = ["metadata", "admin"]
action = "auto"

# Dev-Agents vault: blind injection (`pm_run` / `password-manager-mcp run`) requires approval by default so unauthenticated HTTP callers cannot exfiltrate raw values
[[rules]]
name = "dev-blind-inject"
vaults = ["Dev-Agents"]
modes = ["blind_inject"]
action = "always"
max_risk = "medium"

# Example multi-account configuration (1Password B5 + Bitwarden official cloud + self-hosted Vaultwarden)
# [[accounts]]
# name = "work-op"
# provider = "1password"
# snapshot = "~/.config/password-manager-mcp/work.1pw.json"
# default = true
#
# [[accounts]]
# name = "personal-bw"
# provider = "bitwarden"
# server_url = "https://vault.bitwarden.com"
# email = "you@example.com"
#
# [[accounts]]
# name = "homelab-vw"
# provider = "vaultwarden"
# server_url = "https://vault.home.lan"
# email = "you@home.lan"

# Exact path rule: allow live TOTP codes & SSH public keys in Dev-Agents without prompting
[[rules]]
name = "dev-otp-and-ssh-pub"
paths = ["op://Dev-Agents/*/otp", "op://Dev-Agents/*/public_key"]
modes = ["read_field"]
action = "auto"

# Category & tag rule: SSH private keys always require explicit approval
[[rules]]
name = "ssh-private-key-always"
categories = ["ssh_key"]
fields = ["private_key", "private key"]
modes = ["read_field", "raw_reveal"]
action = "always"

# SSH agent signing (`password-manager-mcp ssh-agent` / op_ssh_sign): approve once per
# key per 30m session; signatures are returned, private key bytes never leave the broker
[[rules]]
name = "ssh-agent-sign"
categories = ["ssh_key"]
modes = ["ssh_sign"]
action = "session"
lease_ttl_secs = 1800

# Dev/Staging vault writes (documents, create/rotate, import): approve once per 30m session
[[rules]]
name = "dev-write-session"
vaults = ["Dev-Agents", "Staging"]
modes = ["write"]
action = "session"
lease_ttl_secs = 1800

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
# url = "https://siem.internal/hooks/password-manager-mcp"
# signing_secret = "replace-with-random-hmac-secret"
# events = ["all"]
#
# Persist revoked capability-token JTIs so daemon restarts cannot resurrect revoked OP1_LEASE tokens:
# revocation_file = "~/.password-manager-mcp/revoked-jtis.json"
"#
    }
}

/// Result of a `policy test` dry run (no side effects, no approvals).
#[derive(Clone, Debug, Serialize)]
pub struct DryRunOutcome {
    pub matched_rule: String,
    pub base_action: String,
    pub effective_action: String,
    pub requires_approval: bool,
    pub lease_ttl_secs: Option<u64>,
    pub risk_score: u8,
    pub risk_level: String,
    pub risk_reasons: Vec<String>,
    pub risk_engine: String,
    pub escalation_reason: Option<String>,
}

fn policy_action_str(a: PolicyAction) -> String {
    match a {
        PolicyAction::Auto => "auto".into(),
        PolicyAction::Session => "session".into(),
        PolicyAction::Always => "always".into(),
        PolicyAction::Deny => "deny".into(),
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

    pub fn matches(
        &self,
        caller: &str,
        vault: Option<&str>,
        item: Option<&str>,
        mode: AccessMode,
    ) -> bool {
        if self.is_expired() {
            return false;
        }
        if self.caller != caller {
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

/// Load persisted capability-token JTI revocations from an atomic 0600 JSON file.
fn load_revocations(path: &std::path::Path) -> Option<HashMap<String, u64>> {
    let bytes = std::fs::read(path).ok()?;
    let map: HashMap<String, u64> = serde_json::from_slice(&bytes).ok()?;
    let now = now_unix();
    Some(
        map.into_iter()
            .filter(|(_, revoked_at)| now.saturating_sub(*revoked_at) < REVOCATION_RETENTION_SECS)
            .collect(),
    )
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
    pub risk_score: u8,
    pub risk_level: String,
    pub risk_reasons: Vec<String>,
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
    pub category: Option<String>,
    pub tags: Vec<String>,
}

impl AuthzRequest {
    /// Canonical `op://<vault>/<item>/<field>` (or `op://<vault>/<item>`) path for policy path matching.
    pub fn canonical_path(&self) -> String {
        let v = self.vault.as_deref().unwrap_or("*");
        let i = self.item.as_deref().unwrap_or("*");
        match self.field.as_deref() {
            Some(f) if !f.is_empty() => format!("op://{v}/{i}/{f}"),
            _ => format!("op://{v}/{i}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuthzGrant {
    pub req_id: String,
    pub decision: AuditDecision,
    pub lease_id: Option<String>,
    pub risk: RiskAssessment,
}

#[derive(Clone)]
pub struct PolicyEngine {
    config: Arc<PolicyConfig>,
    audit: AuditLogger,
    leases: Arc<RwLock<HashMap<String, Lease>>>,
    /// jti -> revoked_at_unix. Persisted to `config.revocation_file` when configured so daemon
    /// restarts cannot resurrect revoked capability tokens.
    revoked_jtis: Arc<RwLock<HashMap<String, u64>>>,
    pending: Arc<RwLock<HashMap<String, PendingEntry>>>,
    lease_secret: Option<Arc<Zeroizing<String>>>,
}

/// Revoked JTI entries older than this are pruned from the persistence file (max practical
/// capability-token lifetime is far shorter).
const REVOCATION_RETENTION_SECS: u64 = 90 * 24 * 3600;

impl PolicyEngine {
    pub fn new(config: PolicyConfig, audit: AuditLogger, lease_secret: Option<String>) -> Self {
        let revoked = config
            .revocation_file
            .as_deref()
            .and_then(load_revocations)
            .unwrap_or_default();
        Self {
            config: Arc::new(config),
            audit,
            leases: Arc::new(RwLock::new(HashMap::new())),
            revoked_jtis: Arc::new(RwLock::new(revoked)),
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

    /// Side-effect-free dry run of the authorization pipeline for `policy test`:
    /// risk assessment -> rule match -> `max_risk` ceiling -> guardrail profile.
    /// Never prompts, mints leases, writes audit entries, or fires webhooks.
    pub async fn evaluate_dry(&self, req: &AuthzRequest) -> DryRunOutcome {
        let risk_ctx = RiskContext {
            caller: &req.caller,
            action: &req.action,
            mode: req.mode,
            vault: req.vault.as_deref(),
            item: req.item.as_deref(),
            field: req.field.as_deref(),
            category: req.category.as_deref(),
            tags: &req.tags,
        };
        let risk = assess_risk(&self.config.risk, &risk_ctx).await;
        let (rule_name, base_action, rule_ttl, max_risk) = self.match_rule(req);
        let mut effective = base_action;
        let mut escalation_reason: Option<String> = None;
        if let Some(ceiling) = max_risk
            && risk.level > ceiling
            && effective == PolicyAction::Auto
        {
            effective = if risk.level >= RiskLevel::Critical {
                PolicyAction::Always
            } else {
                PolicyAction::Session
            };
            escalation_reason = Some(format!(
                "risk {} ({}) exceeded rule '{}' max_risk {}",
                risk.level.as_str(),
                risk.score,
                rule_name,
                ceiling.as_str()
            ));
        }
        let (guarded, guardrail_reason) =
            apply_guardrails(&self.config.risk, req.mode, effective, &risk);
        effective = guarded;
        if guardrail_reason.is_some() {
            escalation_reason = guardrail_reason;
        }
        DryRunOutcome {
            matched_rule: rule_name,
            base_action: policy_action_str(base_action),
            effective_action: policy_action_str(effective),
            requires_approval: matches!(effective, PolicyAction::Session | PolicyAction::Always),
            lease_ttl_secs: rule_ttl,
            risk_score: risk.score,
            risk_level: risk.level.as_str().into(),
            risk_reasons: risk.reasons,
            risk_engine: risk.engine,
            escalation_reason,
        }
    }

    /// Evaluate risk, guardrail profile, policy rules, active session leases, capability tokens, and interactive/webhook approval.
    pub async fn authorize(&self, req: AuthzRequest) -> Result<AuthzGrant> {
        let req_id = format!("req_{}", uuid::Uuid::new_v4().simple());

        // 1. Run deterministic + optional fast-model AI risk analysis (metadata-only, never raw secrets)
        let risk_ctx = RiskContext {
            caller: &req.caller,
            action: &req.action,
            mode: req.mode,
            vault: req.vault.as_deref(),
            item: req.item.as_deref(),
            field: req.field.as_deref(),
            category: req.category.as_deref(),
            tags: &req.tags,
        };
        let risk = assess_risk(&self.config.risk, &risk_ctx).await;

        // 2. Match top-to-bottom policy rules (vault, item, field, path, category, tag, mode)
        let (rule_name, mut action, rule_ttl, max_risk) = self.match_rule(&req);
        let mut escalation_reason: Option<String> = None;

        // 3. Enforce per-rule max_risk ceiling
        if let Some(ceiling) = max_risk
            && risk.level > ceiling
            && action == PolicyAction::Auto
        {
            action = if risk.level >= RiskLevel::Critical {
                PolicyAction::Always
            } else {
                PolicyAction::Session
            };
            escalation_reason = Some(format!(
                "risk {} ({}) exceeded rule '{}' max_risk {}",
                risk.level.as_str(),
                risk.score,
                rule_name,
                ceiling.as_str()
            ));
        }

        // 4. Enforce global guardrail profile (read_only / strict / guarded / auto / full)
        let (guarded_action, guardrail_reason) =
            apply_guardrails(&self.config.risk, req.mode, action, &risk);
        action = guarded_action;
        if let Some(gr) = guardrail_reason {
            escalation_reason = Some(gr);
        }

        match action {
            PolicyAction::Deny => {
                let reason = escalation_reason.unwrap_or_else(|| "denied by policy rule".into());
                self.record_and_notify(
                    &req_id,
                    &req,
                    &rule_name,
                    AuditDecision::Denied,
                    None,
                    Some(reason.clone()),
                    &risk,
                );
                return Err(OpError::Unauthorized(format!(
                    "access denied ({reason}; rule='{rule_name}', mode={}, vault={}, risk={}({}))",
                    req.mode.as_str(),
                    req.vault.as_deref().unwrap_or("*"),
                    risk.level.as_str(),
                    risk.score
                )));
            }
            PolicyAction::Auto => {
                self.record_and_notify(
                    &req_id,
                    &req,
                    &rule_name,
                    AuditDecision::AllowAuto,
                    None,
                    escalation_reason,
                    &risk,
                );
                return Ok(AuthzGrant {
                    req_id,
                    decision: AuditDecision::AllowAuto,
                    lease_id: None,
                    risk,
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
                        escalation_reason,
                        &risk,
                    );
                    return Ok(AuthzGrant {
                        req_id,
                        decision: AuditDecision::LeaseHit,
                        lease_id: Some(lease_id),
                        risk,
                    });
                }
                // 2. Check signed OP1_LEASE capability token (non-interactive unattended runs)
                if let Some(ref tok) = req.capability_token
                    && let Some(cap_id) = self.check_capability_token(tok, &req).await?
                {
                    self.record_and_notify(
                        &req_id,
                        &req,
                        &rule_name,
                        AuditDecision::CapabilityToken,
                        Some(cap_id.clone()),
                        escalation_reason,
                        &risk,
                    );
                    return Ok(AuthzGrant {
                        req_id,
                        decision: AuditDecision::CapabilityToken,
                        lease_id: Some(cap_id),
                        risk,
                    });
                }
            }
            PolicyAction::Always => {
                // Never satisfied by cached leases; always requires explicit approval.
            }
        }

        // Needs explicit approval via configured ApprovalMode
        let ttl = rule_ttl.unwrap_or(self.config.default_lease_ttl_secs);
        let outcome = self
            .request_approval(&req_id, &req, action, ttl, &risk)
            .await;

        match outcome {
            ApprovalOutcome::ApproveOnce => {
                self.record_and_notify(
                    &req_id,
                    &req,
                    &rule_name,
                    AuditDecision::ApprovedOnce,
                    None,
                    escalation_reason,
                    &risk,
                );
                Ok(AuthzGrant {
                    req_id,
                    decision: AuditDecision::ApprovedOnce,
                    lease_id: None,
                    risk,
                })
            }
            ApprovalOutcome::ApproveSession { ttl_secs } => {
                // Only mint a session lease if policy allows Session (not Always) and vault+item are explicit.
                let lease_id = if action == PolicyAction::Session {
                    self.mint_session_lease(&req, ttl_secs).await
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
                    escalation_reason,
                    &risk,
                );
                Ok(AuthzGrant {
                    req_id,
                    decision,
                    lease_id,
                    risk,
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
                    &risk,
                );
                Err(OpError::Unauthorized(format!(
                    "approval required and denied/timed out (req_id={req_id}, mode={:?}, risk={}({}))",
                    self.config.approval_mode,
                    risk.level.as_str(),
                    risk.score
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
                ts: Timestamp::now().to_string(),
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
                risk_score: None,
                risk_level: None,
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
        if id.starts_with("cap_") {
            let newly_revoked = self
                .revoked_jtis
                .write()
                .await
                .insert(id.to_string(), now_unix())
                .is_none();
            self.persist_revocations().await;
            return newly_revoked;
        }
        self.leases.write().await.remove(id).is_some()
    }

    /// Atomically persist the revocation set (pruning entries older than the retention window).
    async fn persist_revocations(&self) {
        let Some(ref path) = self.config.revocation_file else {
            return;
        };
        let now = now_unix();
        let snapshot: std::collections::BTreeMap<String, u64> = {
            let mut guard = self.revoked_jtis.write().await;
            guard.retain(|_, revoked_at| {
                now.saturating_sub(*revoked_at) < REVOCATION_RETENTION_SECS
            });
            guard.iter().map(|(k, v)| (k.clone(), *v)).collect()
        };
        let json = match serde_json::to_string_pretty(&snapshot) {
            Ok(j) => j,
            Err(e) => {
                tracing::warn!(error = %e, "failed to serialize JTI revocations");
                return;
            }
        };
        let path = path.clone();
        let _ = tokio::task::spawn_blocking(move || -> std::result::Result<(), std::io::Error> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = path.with_file_name(format!(
                ".{}.tmp-{}",
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("revocations"),
                uuid::Uuid::new_v4().simple()
            ));
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)?;
                f.write_all(json.as_bytes())?;
                f.sync_all()?;
            }
            #[cfg(not(unix))]
            std::fs::write(&tmp, json.as_bytes())?;
            std::fs::rename(&tmp, &path)?;
            Ok(())
        })
        .await;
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

    pub async fn get_pending_summary(&self, req_id: &str) -> Option<PendingApprovalSummary> {
        self.pending
            .read()
            .await
            .get(req_id)
            .map(|e| e.summary.clone())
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

    fn match_rule(
        &self,
        req: &AuthzRequest,
    ) -> (String, PolicyAction, Option<u64>, Option<RiskLevel>) {
        let canonical = req.canonical_path();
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
            let path_ok = rule
                .paths
                .iter()
                .any(|p| p == "*" || glob_match_ci(p, &canonical));
            if !path_ok {
                continue;
            }
            let cat_ok = if rule.categories.iter().any(|c| c == "*") {
                true
            } else {
                match req.category.as_deref() {
                    Some(cat) => rule.categories.iter().any(|p| category_matches(p, cat)),
                    None => false,
                }
            };
            if !cat_ok {
                continue;
            }
            let tags_ok = if rule.tags.iter().any(|t| t == "*") {
                true
            } else {
                req.tags
                    .iter()
                    .any(|item_tag| rule.tags.iter().any(|p| glob_match_ci(p, item_tag)))
            };
            if !tags_ok {
                continue;
            }
            return (
                rule.name.clone(),
                rule.action,
                rule.lease_ttl_secs,
                rule.max_risk,
            );
        }
        (
            "default".into(),
            self.config.default_action,
            Some(self.config.default_lease_ttl_secs),
            None,
        )
    }

    async fn find_matching_lease(&self, req: &AuthzRequest) -> Option<String> {
        let guard = self.leases.read().await;
        guard
            .values()
            .find(|l| {
                l.matches(
                    &req.caller,
                    req.vault.as_deref(),
                    req.item.as_deref(),
                    req.mode,
                )
            })
            .map(|l| l.id.clone())
    }

    async fn check_capability_token(
        &self,
        token: &str,
        req: &AuthzRequest,
    ) -> Result<Option<String>> {
        let Some(ref secret) = self.lease_secret else {
            return Ok(None);
        };
        let claims = verify_capability_token(secret.as_str(), token)?;
        if self.revoked_jtis.read().await.contains_key(&claims.jti) {
            return Err(OpError::Unauthorized(
                "capability lease token has been revoked".into(),
            ));
        }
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

    async fn mint_session_lease(&self, req: &AuthzRequest, ttl_secs: u64) -> Option<String> {
        // Never mint a blanket wildcard session lease when vault or item is unspecified;
        // degrade safely to ApproveOnce instead.
        let vault = req.vault.as_deref().filter(|s| !s.is_empty())?;
        let item = req.item.as_deref().filter(|s| !s.is_empty())?;
        let clamped_ttl = ttl_secs.clamp(1, 86_400);
        let id = format!("lease_{}", uuid::Uuid::new_v4().simple());
        let lease = Lease {
            id: id.clone(),
            caller: req.caller.clone(),
            vaults: vec![vault.to_string()],
            items: vec![item.to_string()],
            modes: vec![req.mode],
            created_at: Timestamp::now().to_string(),
            expires_at_unix: now_unix().saturating_add(clamped_ttl),
            source: "session_approval".into(),
        };
        let mut guard = self.leases.write().await;
        guard.retain(|_, l| !l.is_expired());
        guard.insert(id.clone(), lease);
        Some(id)
    }

    pub fn verify_callback(&self, req_id: &str, decision: &str, exp: u64, sig: &str) -> Result<()> {
        let secret = self.lease_secret.as_ref().ok_or_else(|| {
            OpError::Unauthorized("lease_secret not configured for callbacks".into())
        })?;
        verify_approval_callback(secret.as_str(), req_id, decision, exp, sig)
    }

    pub async fn verify_lease_identity(&self, token: &str) -> Result<CapabilityClaims> {
        let secret = self
            .lease_secret
            .as_ref()
            .ok_or_else(|| OpError::Unauthorized("lease_secret not configured".into()))?;
        let claims = verify_capability_token(secret.as_str(), token)?;
        if self.revoked_jtis.read().await.contains_key(&claims.jti) {
            return Err(OpError::Unauthorized(
                "capability lease token has been revoked".into(),
            ));
        }
        Ok(claims)
    }

    async fn request_approval(
        &self,
        req_id: &str,
        req: &AuthzRequest,
        action: PolicyAction,
        ttl_secs: u64,
        risk: &RiskAssessment,
    ) -> ApprovalOutcome {
        match self.config.approval_mode {
            ApprovalMode::NonInteractive => ApprovalOutcome::Deny,
            ApprovalMode::Prompt => prompt_tty(req, action, ttl_secs).await,
            ApprovalMode::Native => prompt_native_dialog(req, action, ttl_secs).await,
            ApprovalMode::TouchId => prompt_macos_touchid(req, action, ttl_secs)
                .await
                .unwrap_or(ApprovalOutcome::Deny),
            ApprovalMode::Webhook => {
                self.request_webhook_approval(req_id, req, ttl_secs, risk)
                    .await
            }
        }
    }

    async fn request_webhook_approval(
        &self,
        req_id: &str,
        req: &AuthzRequest,
        ttl_secs: u64,
        risk: &RiskAssessment,
    ) -> ApprovalOutcome {
        const MAX_PENDING_APPROVALS: usize = 64;
        const MAX_PENDING_PER_CALLER: usize = 8;
        let (tx, rx) = oneshot::channel();
        let summary = PendingApprovalSummary {
            req_id: req_id.to_string(),
            caller: req.caller.clone(),
            action: req.action.clone(),
            vault: req.vault.clone(),
            item: req.item.clone(),
            field: req.field.clone(),
            mode: req.mode,
            created_at: Timestamp::now().to_string(),
            suggested_ttl_secs: ttl_secs,
            risk_score: risk.score,
            risk_level: risk.level.as_str().into(),
            risk_reasons: risk.reasons.clone(),
        };
        {
            let mut guard = self.pending.write().await;
            let caller_pending = guard
                .values()
                .filter(|p| p.summary.caller == req.caller)
                .count();
            if guard.len() >= MAX_PENDING_APPROVALS || caller_pending >= MAX_PENDING_PER_CALLER {
                tracing::warn!(
                    max = MAX_PENDING_APPROVALS,
                    caller_pending = caller_pending,
                    caller = %req.caller,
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
                ts: Timestamp::now().to_string(),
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
                risk_score: Some(risk.score),
                risk_level: Some(risk.level.as_str().into()),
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

    #[allow(clippy::too_many_arguments)]
    fn record_and_notify(
        &self,
        req_id: &str,
        req: &AuthzRequest,
        rule_name: &str,
        decision: AuditDecision,
        lease_id: Option<String>,
        reason: Option<String>,
        risk: &RiskAssessment,
    ) {
        let entry = self.audit.record_with_risk(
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
            Some(risk.score),
            Some(risk.level.as_str().into()),
            Some(risk.engine.clone()),
        );
        // Every authorization decision is dispatched so SIEM targets with `events = ["all"]`
        // observe the full stream (allow_auto, lease_hit, capability_token included).
        let event_name = match decision {
            AuditDecision::Denied => "denied",
            AuditDecision::ApprovedSession => "approved_session",
            AuditDecision::ApprovedOnce => "approved_once",
            AuditDecision::AllowAuto => "allow_auto",
            AuditDecision::LeaseHit => "lease_hit",
            AuditDecision::CapabilityToken => "capability_token",
            AuditDecision::Error => "error",
        };
        dispatch_webhooks(
            &self.config.webhooks,
            WebhookEvent {
                event: event_name.into(),
                ts: entry.ts,
                req_id: entry.req_id,
                caller: entry.caller,
                action: entry.action,
                vault: entry.vault,
                item: entry.item,
                field: entry.field,
                mode: entry.mode,
                decision: Some(event_name.into()),
                lease_id,
                approve_url: None,
                deny_url: None,
                risk_score: Some(risk.score),
                risk_level: Some(risk.level.as_str().into()),
            },
        );
    }
}

async fn prompt_tty(req: &AuthzRequest, action: PolicyAction, ttl_secs: u64) -> ApprovalOutcome {
    let prompt_text = format!(
        "\n[password-manager-mcp approval] caller={} mode={} vault={} item={} field={}\n",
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

/// Sign a one-tap webhook approve/deny callback URL using length-prefixed HMAC-SHA256.
pub fn sign_approval_callback(secret: &str, req_id: &str, decision: &str, exp: u64) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    let canonical = format!(
        "cb2:{}:{}:{}:{}:{}",
        req_id.len(),
        req_id,
        decision.len(),
        decision,
        exp
    );
    mac.update(canonical.as_bytes());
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
    let valid_token = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    if !valid_token(req_id) || !valid_token(decision) {
        return Err(OpError::Unauthorized("invalid callback parameters".into()));
    }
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
            "password-manager-mcp: allow {} ({}) on {}/{}",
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
let reason = ProcessInfo.processInfo.environment["OP1_TOUCHID_REASON"] ?? "Approve password-manager-mcp secret access"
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
        let out = tokio::process::Command::new("/usr/bin/swift")
            .arg("-e")
            .arg(swift_code)
            .env_clear()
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
                "button returned of (display dialog \"{msg}\" with title \"password-manager-mcp Approval\" buttons {{\"Deny\", \"Approve Once\", \"Approve Session\"}} default button \"Deny\" with icon caution)"
            )
        } else {
            format!(
                "button returned of (display dialog \"{msg}\" with title \"password-manager-mcp Approval\" buttons {{\"Deny\", \"Approve Once\"}} default button \"Deny\" with icon caution)"
            )
        };
        let out = tokio::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(&script)
            .env_clear()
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
    #[cfg(target_os = "linux")]
    {
        prompt_linux_dialog(req, action, ttl_secs).await
    }
    #[cfg(target_os = "windows")]
    {
        prompt_windows_dialog(req, action, ttl_secs).await
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (req, action, ttl_secs);
        ApprovalOutcome::Deny
    }
}

/// Linux native dialog: zenity, then kdialog; fails closed to Deny when neither exists.
#[cfg(target_os = "linux")]
async fn prompt_linux_dialog(
    req: &AuthzRequest,
    action: PolicyAction,
    ttl_secs: u64,
) -> ApprovalOutcome {
    let allow_session = action == PolicyAction::Session;
    let msg = format!(
        "password-manager-mcp approval\nCaller: {}\nMode: {}\nVault: {}\nItem: {}\nField: {}",
        sanitize_dialog_text(&req.caller),
        req.mode.as_str(),
        sanitize_dialog_text(req.vault.as_deref().unwrap_or("*")),
        sanitize_dialog_text(req.item.as_deref().unwrap_or("*")),
        sanitize_dialog_text(req.field.as_deref().unwrap_or("*"))
    );
    // zenity: OK prints nothing and exits 0; --extra-button prints the button text and exits
    // non-zero. Termination/signal and failed exec print nothing non-affirmative -> Deny.
    // Bind the owned Command BEFORE calling arg(): chaining arg() on a temporary borrows
    // from a dropped value (E0716).
    let mut zenity = dialog_command("/usr/bin/zenity");
    zenity
        .arg("--question")
        .arg("--no-markup")
        .arg("--title=password-manager-mcp Approval")
        .arg(format!("--text={msg}"))
        .arg("--ok-label=Approve Once")
        .arg("--cancel-label=Deny");
    if allow_session {
        zenity.arg("--extra-button=Approve Session");
    }
    if let Ok(out) = zenity.output().await {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if allow_session && stdout == "Approve Session" {
            // Extra buttons always exit non-zero; the printed label is the only signal.
            return ApprovalOutcome::ApproveSession { ttl_secs };
        }
        if stdout.is_empty() && out.status.success() {
            return ApprovalOutcome::ApproveOnce;
        }
        return ApprovalOutcome::Deny;
    }
    // kdialog: exit code 0 = yes/ok.
    if let Ok(out) = dialog_command("/usr/bin/kdialog")
        .arg("--title")
        .arg("password-manager-mcp Approval")
        .arg("--yesno")
        .arg(&msg)
        .output()
        .await
    {
        return if out.status.success() {
            ApprovalOutcome::ApproveOnce
        } else {
            ApprovalOutcome::Deny
        };
    }
    ApprovalOutcome::Deny
}

/// Windows native dialog via PowerShell MessageBox (System.Windows.Forms); no Hello biometrics yet.
#[cfg(target_os = "windows")]
async fn prompt_windows_dialog(
    req: &AuthzRequest,
    action: PolicyAction,
    ttl_secs: u64,
) -> ApprovalOutcome {
    let allow_session = action == PolicyAction::Session;
    let buttons = 4u32; // MessageBoxButtons.YesNo — tri-state Cancel must never map to approval
    let msg = format!(
        "password-manager-mcp approval\nCaller: {}\nMode: {}\nVault: {}\nItem: {}\nField: {}\n\nYes = Approve Once, No = Deny{}",
        sanitize_dialog_text(&req.caller),
        req.mode.as_str(),
        sanitize_dialog_text(req.vault.as_deref().unwrap_or("*")),
        sanitize_dialog_text(req.item.as_deref().unwrap_or("*")),
        sanitize_dialog_text(req.field.as_deref().unwrap_or("*")),
        if allow_session {
            " (a session lease rides along with this approval)"
        } else {
            ""
        }
    );
    let ps = format!(
        "Add-Type -AssemblyName System.Windows.Forms; $r = [System.Windows.Forms.MessageBox]::Show('{}', 'password-manager-mcp Approval', {buttons}, 48); Write-Output $r",
        msg.replace('\'', "''")
    );
    let powershell = std::env::var("SystemRoot")
        .map(|root| format!("{root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"))
        .unwrap_or_else(|_| "powershell".to_string());
    let out = tokio::process::Command::new(powershell)
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .env_clear()
        .output()
        .await;
    match out {
        Ok(o) if o.status.success() => {
            let choice = String::from_utf8_lossy(&o.stdout).trim().to_string();
            map_windows_result(&choice, allow_session, ttl_secs)
        }
        _ => ApprovalOutcome::Deny,
    }
}

/// Pure mapping of a Windows MessageBox result to an approval outcome. Only "Yes" grants
/// approval; Escape, window close (Cancel), No, errors, and unexpected output all Deny.
/// Session leases ride along with an affirmative Yes, never with a dismissal.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn map_windows_result(choice: &str, allow_session: bool, ttl_secs: u64) -> ApprovalOutcome {
    match choice {
        "Yes" if allow_session => ApprovalOutcome::ApproveSession { ttl_secs },
        "Yes" => ApprovalOutcome::ApproveOnce,
        _ => ApprovalOutcome::Deny,
    }
}

/// Strip control characters and quote/escape sequences from text embedded in dialogs.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn sanitize_dialog_text(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '"' | '\'' | '\\' | '`' | '$' | '<' | '>' => ' ',
            other => other,
        })
        .collect()
}

/// Command builder for desktop dialogs: inherits the user session (DISPLAY/Wayland/DBus) so
/// the dialog can actually render, while scrubbing broker credential variables.
#[cfg(target_os = "linux")]
fn dialog_command(program: &str) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    for (k, _) in std::env::vars() {
        if k.starts_with("OP1_") {
            cmd.env_remove(&k);
        }
    }
    cmd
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

/// Map friendly 1Password category aliases to canonical category UUIDs, or fall back to glob matching.
pub fn category_matches(pattern: &str, item_category: &str) -> bool {
    let p_norm = pattern.trim().to_ascii_lowercase();
    let c_norm = item_category.trim().to_ascii_lowercase();
    if p_norm == "*" || glob_match_ci(&p_norm, &c_norm) {
        return true;
    }
    let canonical = match p_norm.as_str() {
        "login" => Some("001"),
        "credit_card" | "credit-card" | "card" => Some("002"),
        "secure_note" | "secure-note" | "note" | "notes" => Some("003"),
        "identity" => Some("004"),
        "password" => Some("005"),
        "document" => Some("006"),
        "software_license" | "license" => Some("100"),
        "bank_account" | "bank" => Some("101"),
        "api_credential" | "api-credential" | "api_key" | "api" => Some("102"),
        "database" | "db" => Some("103"),
        "server" => Some("110"),
        "ssh_key" | "ssh-key" | "ssh" => Some("114"),
        _ => None,
    };
    canonical.is_some_and(|uuid| c_norm == uuid)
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

        // Blind inject on Dev-Agents requires explicit approval in starter_toml() (fails closed if not approved)
        let blind_task = {
            let eng_clone = engine.clone();
            tokio::spawn(async move {
                eng_clone
                    .authorize(AuthzRequest {
                        caller: "agent".into(),
                        action: "run".into(),
                        vault: Some("Dev-Agents".into()),
                        item: Some("GitHub Token".into()),
                        field: Some("credential".into()),
                        mode: AccessMode::BlindInject,
                        capability_token: None,
                        category: Some("102".into()),
                        tags: vec!["dev".into()],
                    })
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        let pending = engine.list_pending().await;
        assert_eq!(pending.len(), 1);
        assert!(
            engine
                .resolve_pending(&pending[0].req_id, ApprovalOutcome::ApproveOnce)
                .await
        );
        let grant = blind_task.await.unwrap().unwrap();
        assert_eq!(grant.decision, AuditDecision::ApprovedOnce);

        // Exact path rule: op://Dev-Agents/*/public_key is auto-allowed for read_field
        let pub_grant = engine
            .authorize(AuthzRequest {
                caller: "agent".into(),
                action: "read_field".into(),
                vault: Some("Dev-Agents".into()),
                item: Some("Dev SSH Key".into()),
                field: Some("public_key".into()),
                mode: AccessMode::ReadField,
                capability_token: None,
                category: Some("114".into()),
                tags: vec!["dev".into()],
            })
            .await
            .unwrap();
        assert_eq!(pub_grant.decision, AuditDecision::AllowAuto);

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
                    category: Some("103".into()),
                    tags: vec![],
                })
                .await
                .is_err()
        );

        // Session rule (read_field on Dev-Agents) enters pending queue -> approve session -> 2nd call on same item hits lease!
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
                    category: Some("102".into()),
                    tags: vec!["dev".into()],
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

        // Second request for the same item hits the scoped session lease immediately with zero prompting!
        let second = engine
            .authorize(AuthzRequest {
                caller: "agent".into(),
                action: "read_field".into(),
                vault: Some("Dev-Agents".into()),
                item: Some("GitHub Token".into()),
                field: Some("credential".into()),
                mode: AccessMode::ReadField,
                capability_token: None,
                category: Some("102".into()),
                tags: vec!["dev".into()],
            })
            .await
            .unwrap();
        assert_eq!(second.decision, AuditDecision::LeaseHit);
        assert_eq!(second.lease_id, first.lease_id);

        // Capability token bypasses prompt for Staging blind_inject in non-interactive mode
        let (cap_tok, cap_claims) = mint_capability_token(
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
                capability_token: Some(cap_tok.clone()),
                category: Some("102".into()),
                tags: vec![],
            })
            .await
            .unwrap();
        assert_eq!(cap_grant.decision, AuditDecision::CapabilityToken);

        // Revoking a capability token JTI blocks reuse immediately
        assert!(engine.revoke_lease(&cap_claims.jti).await);
        assert!(engine.verify_lease_identity(&cap_tok).await.is_err());
    }
}

#[cfg(test)]
mod windows_dialog_tests {
    use super::*;

    #[test]
    fn windows_dismissal_never_approves() {
        // Blocker regression: Escape / window close / No / garbage must deny, never mint
        // a session lease — even when a session was requested.
        for choice in ["Cancel", "No", "", "garbage", "null"] {
            assert!(
                matches!(map_windows_result(choice, true, 600), ApprovalOutcome::Deny),
                "choice '{choice}' must deny a session request"
            );
            assert!(
                matches!(
                    map_windows_result(choice, false, 600),
                    ApprovalOutcome::Deny
                ),
                "choice '{choice}' must deny a once request"
            );
        }
    }

    #[test]
    fn windows_yes_approves_and_sessions() {
        assert!(matches!(
            map_windows_result("Yes", false, 600),
            ApprovalOutcome::ApproveOnce
        ));
        assert!(matches!(
            map_windows_result("Yes", true, 600),
            ApprovalOutcome::ApproveSession { ttl_secs: 600 }
        ));
    }
}
