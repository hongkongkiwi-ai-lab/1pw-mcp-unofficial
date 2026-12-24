use crate::error::{OpError, Result};
use crate::policy::{AccessMode, PolicyAction};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Risk severity level assigned to every secret access request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn from_score(score: u8) -> Self {
        match score {
            0..=29 => Self::Low,
            30..=59 => Self::Medium,
            60..=84 => Self::High,
            _ => Self::Critical,
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" | "med" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" | "crit" => Ok(Self::Critical),
            other => Err(OpError::Protocol(format!(
                "invalid risk level '{other}' (expected: low, medium, high, critical)"
            ))),
        }
    }
}

/// High-level guardrail profile that bounds what policy rules and approval modes are allowed to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailProfile {
    /// Hard read-only mode: blocks all `write`, `raw_reveal`, and `admin` mutations regardless of rules.
    ReadOnly,
    /// Strict security mode: denies Critical risk, forces `always` on High risk / Write / RawReveal, never allows `auto` for Write or RawReveal.
    Strict,
    /// Recommended balanced mode: escalates High risk to `always`, Critical risk to `deny` (or `always` if configured), and prevents `auto` on RawReveal/Write.
    Guarded,
    /// Standard policy-driven mode: honors policy rules while still computing and logging risk scores on every request.
    Auto,
    /// Full access mode: permits all modes including Write and RawReveal per policy rules, with full risk auditing.
    Full,
}

impl GuardrailProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Strict => "strict",
            Self::Guarded => "guarded",
            Self::Auto => "auto",
            Self::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read_only" | "readonly" | "ro" => Ok(Self::ReadOnly),
            "strict" => Ok(Self::Strict),
            "guarded" | "safe" => Ok(Self::Guarded),
            "auto" | "standard" => Ok(Self::Auto),
            "full" | "unrestricted" => Ok(Self::Full),
            other => Err(OpError::Protocol(format!(
                "invalid guardrail profile '{other}' (expected: read_only, strict, guarded, auto, full)"
            ))),
        }
    }
}

/// Configuration for the deterministic + optional fast-model AI risk analyzer.
/// IMPORTANT: Only non-secret metadata (caller, vault, item title, category, tags, field name, mode)
/// is EVER sent to the fast model. Raw secret values are NEVER transmitted.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RiskConfig {
    /// Master toggle for risk assessment (default: true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Guardrail profile bounding approval modes (default: `auto` for backwards compatibility; starter policy uses `guarded`).
    #[serde(default = "default_profile")]
    pub profile: GuardrailProfile,
    /// If true, `Critical` risk requests are hard-denied under `guarded` and `strict` profiles (default: true).
    #[serde(default = "default_true")]
    pub deny_critical: bool,
    /// Optional OpenAI-compatible chat completions endpoint for fast-model risk scoring
    /// (e.g. `http://127.0.0.1:11434/v1/chat/completions`, `https://api.openai.com/v1/chat/completions`,
    /// `https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`, `https://api.groq.com/openai/v1/chat/completions`).
    #[serde(default)]
    pub model_url: Option<String>,
    /// Fast model name (e.g. `gpt-4o-mini`, `gemini-2.5-flash-lite`, `llama-3.1-8b-instant`, `qwen2.5:0.5b`).
    #[serde(default)]
    pub model: Option<String>,
    /// Optional API key for the risk model endpoint (prefer `OP1_RISK_API_KEY` env var over plaintext in policy.toml).
    #[serde(default)]
    pub api_key: Option<String>,
    /// Hard timeout in milliseconds for fast-model calls (default: 1500ms).
    #[serde(default = "default_model_timeout_ms")]
    pub timeout_ms: u64,
    /// If true, add +15 risk penalty when the fast model is configured but unreachable/times out (default: false).
    #[serde(default)]
    pub fail_closed: bool,
}

fn default_true() -> bool {
    true
}
fn default_profile() -> GuardrailProfile {
    GuardrailProfile::Auto
}
fn default_model_timeout_ms() -> u64 {
    1500
}

impl Default for RiskConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            profile: GuardrailProfile::Auto,
            deny_critical: true,
            model_url: None,
            model: None,
            api_key: None,
            timeout_ms: 1500,
            fail_closed: false,
        }
    }
}

/// Non-secret metadata passed to the risk analyzer.
#[derive(Clone, Debug, Serialize)]
pub struct RiskContext<'a> {
    pub caller: &'a str,
    pub action: &'a str,
    pub mode: AccessMode,
    pub vault: Option<&'a str>,
    pub item: Option<&'a str>,
    pub category: Option<&'a str>,
    pub tags: &'a [String],
    pub field: Option<&'a str>,
}

/// Output of the risk assessment engine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub score: u8,
    pub level: RiskLevel,
    pub engine: String,
    pub reasons: Vec<String>,
}

/// Deterministic, zero-latency baseline risk scorer (microseconds, offline, never downgradable by AI).
pub fn assess_deterministic(ctx: &RiskContext<'_>) -> RiskAssessment {
    let mut score: i32 = match ctx.mode {
        AccessMode::Metadata => 5,
        AccessMode::BlindInject => 15,
        AccessMode::ReadField => 30,
        AccessMode::RawReveal => 55,
        AccessMode::Write => 60,
        AccessMode::Admin => 45,
    };
    let mut reasons = vec![format!("mode={}", ctx.mode.as_str())];

    let vault_l = ctx.vault.unwrap_or("").to_ascii_lowercase();
    let item_l = ctx.item.unwrap_or("").to_ascii_lowercase();
    let field_l = ctx.field.unwrap_or("").to_ascii_lowercase();
    let cat_l = ctx.category.unwrap_or("").to_ascii_lowercase();
    let tags_l: Vec<String> = ctx.tags.iter().map(|t| t.to_ascii_lowercase()).collect();

    // 1. Environment / vault sensitivity
    let prod_keywords = [
        "prod",
        "production",
        "live",
        "root",
        "master",
        "billing",
        "finance",
        "treasury",
        "bank",
    ];
    let sensitive_vault = vault_l.contains("personal") || vault_l.contains("private");
    let has_prod = sensitive_vault
        || prod_keywords.iter().any(|k| {
            vault_l.contains(k)
                || item_l.contains(k)
                || tags_l.iter().any(|t| t == k || t.contains(k))
        });
    if has_prod && ctx.mode != AccessMode::Metadata {
        score += 30;
        reasons.push("production/sensitive target".into());
    } else if ["staging", "stage", "uat", "preprod"]
        .iter()
        .any(|k| vault_l.contains(k) || tags_l.iter().any(|t| t.contains(k)))
        && ctx.mode != AccessMode::Metadata
    {
        score += 15;
        reasons.push("staging target".into());
    } else if ["dev", "test", "sandbox", "local", "demo"]
        .iter()
        .any(|k| vault_l.contains(k) || tags_l.iter().any(|t| t.contains(k)))
    {
        score -= 10;
        reasons.push("dev/sandbox target".into());
    }

    // 2. Category sensitivity
    if matches!(cat_l.as_str(), "114" | "ssh_key" | "ssh key") {
        if field_l.contains("public") || field_l == "fingerprint" || field_l == "key_type" {
            score -= 20;
            reasons.push("non-secret SSH public metadata".into());
        } else if ctx.mode != AccessMode::Metadata {
            score += 35;
            reasons.push("SSH private key access".into());
        }
    } else if matches!(
        cat_l.as_str(),
        "002" | "004" | "103" | "credit_card" | "bank_account" | "identity"
    ) && ctx.mode != AccessMode::Metadata
    {
        score += 30;
        reasons.push("financial/identity item".into());
    } else if matches!(cat_l.as_str(), "100" | "110" | "database" | "server")
        && matches!(
            ctx.mode,
            AccessMode::ReadField | AccessMode::RawReveal | AccessMode::Write
        )
    {
        score += 20;
        reasons.push("infrastructure/database credential".into());
    }

    // 3. Field sensitivity
    let critical_fields = [
        "private_key",
        "private key",
        "pem",
        "seed",
        "mnemonic",
        "recovery",
        "master_password",
        "root_password",
        "signing_key",
        "secret_access_key",
        "aws_secret",
    ];
    let non_secret_fields = [
        "public_key",
        "public key",
        "fingerprint",
        "key_type",
        "username",
        "email",
        "url",
        "hostname",
        "host",
        "port",
        "region",
    ];
    if critical_fields.iter().any(|k| field_l.contains(k)) {
        score += 35;
        reasons.push(format!("high-value field '{}'", ctx.field.unwrap_or("")));
    } else if !field_l.is_empty() && non_secret_fields.iter().any(|k| field_l == *k) {
        score -= 20;
        reasons.push(format!("non-secret field '{}'", ctx.field.unwrap_or("")));
    } else if matches!(field_l.as_str(), "otp" | "totp" | "one-time password") {
        score += 10;
        reasons.push("live TOTP code".into());
    }

    // 4. Caller anomaly signals
    if ctx.caller.is_empty() || ctx.caller == "unknown" || ctx.caller == "http" {
        score += 10;
        reasons.push("generic/unidentified caller".into());
    }

    let clamped = score.clamp(0, 100) as u8;
    RiskAssessment {
        score: clamped,
        level: RiskLevel::from_score(clamped),
        engine: "deterministic".into(),
        reasons,
    }
}

/// Run deterministic risk scoring + optional fast-model AI scoring (monotonic: AI can only raise risk, never lower it).
pub async fn assess_risk(cfg: &RiskConfig, ctx: &RiskContext<'_>) -> RiskAssessment {
    let mut base = assess_deterministic(ctx);
    if !cfg.enabled {
        return base;
    }

    let Some(url) = cfg
        .model_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return base;
    };
    let model = cfg
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("gpt-4o-mini");

    match query_fast_model(url, model, cfg.api_key.as_deref(), cfg.timeout_ms, ctx).await {
        Ok((ai_score, ai_reason)) => {
            // Monotonic safety: AI can raise risk or add context, never downgrade a deterministic floor.
            if ai_score > base.score {
                base.score = ai_score;
                base.level = RiskLevel::from_score(base.score);
            }
            if !ai_reason.is_empty() {
                base.reasons.push(format!("ai({model}): {ai_reason}"));
            }
            base.engine = format!("deterministic+ai:{model}");
        }
        Err(e) => {
            tracing::warn!(error = %e, model = %model, "Fast-model risk analysis failed; using deterministic score");
            if cfg.fail_closed {
                base.score = base.score.saturating_add(15).min(100);
                base.level = RiskLevel::from_score(base.score);
                base.reasons
                    .push("ai-unavailable fail-closed penalty".into());
            }
            base.engine = "deterministic(ai-fallback)".into();
        }
    }

    base
}

#[derive(Deserialize)]
struct FastModelJson {
    score: u8,
    #[serde(default)]
    reason: String,
}

/// Validate fast-model endpoint URL against non-HTTP(S) schemes and cloud metadata SSRF targets.
fn is_safe_model_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return false;
    }
    let host_port = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    !matches!(
        host,
        "" | "0.0.0.0"
            | "169.254.169.254"
            | "169.254.170.2"
            | "metadata.google.internal"
            | "metadata"
            | "fd00:ec2::254"
    ) && !host.starts_with("169.254.")
        && !host.starts_with("::ffff:169.254.")
}

async fn query_fast_model(
    url: &str,
    model: &str,
    api_key: Option<&str>,
    timeout_ms: u64,
    ctx: &RiskContext<'_>,
) -> std::result::Result<(u8, String), String> {
    if !is_safe_model_url(url) {
        return Err(format!("blocked unsafe risk model URL '{url}'"));
    }
    let client = reqwest::Client::builder()
        .user_agent("1pw-mcp-risk/0.3.0")
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(timeout_ms.min(5000)))
        .timeout(Duration::from_millis(timeout_ms.clamp(200, 10_000)))
        .build()
        .map_err(|e| e.to_string())?;

    // Strict metadata-only payload — NEVER includes secret values!
    let metadata_json = serde_json::to_string(ctx).map_err(|e| e.to_string())?;
    let body = serde_json::json!({
        "model": model,
        "temperature": 0.0,
        "max_tokens": 96,
        "response_format": { "type": "json_object" },
        "messages": [
            {
                "role": "system",
                "content": "You are a zero-trust secret broker risk scorer. Given ONLY request metadata JSON (never secrets), return strictly JSON: {\"score\": <0-100 integer>, \"reason\": \"<short <=12 word reason>\"}. Score higher for production, private keys, raw_reveal, write, or anomalous callers."
            },
            {
                "role": "user",
                "content": metadata_json
            }
        ]
    });

    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .json(&body);
    if let Some(key) = api_key.filter(|k| !k.trim().is_empty()) {
        req = req.bearer_auth(key.trim());
    }

    let resp = req.send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let payload: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let content = payload["choices"][0]["message"]["content"]
        .as_str()
        .ok_or_else(|| "missing choices[0].message.content".to_string())?;

    // Extract JSON even if wrapped in markdown fences
    let trimmed = content
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let parsed: FastModelJson =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid model JSON: {e}"))?;
    Ok((
        parsed.score.min(100),
        parsed.reason.chars().take(120).collect(),
    ))
}

/// Apply guardrail profile + risk assessment to escalate or deny a policy action.
/// Guardrails can ONLY tighten (escalate) an action — they NEVER weaken `Deny` or `Always`.
pub fn apply_guardrails(
    cfg: &RiskConfig,
    mode: AccessMode,
    base_action: PolicyAction,
    risk: &RiskAssessment,
) -> (PolicyAction, Option<String>) {
    if base_action == PolicyAction::Deny {
        return (PolicyAction::Deny, None);
    }

    match cfg.profile {
        GuardrailProfile::ReadOnly => {
            if matches!(mode, AccessMode::Write | AccessMode::RawReveal) {
                return (
                    PolicyAction::Deny,
                    Some(format!(
                        "blocked by read_only guardrail profile (mode={})",
                        mode.as_str()
                    )),
                );
            }
            if risk.level == RiskLevel::Critical && cfg.deny_critical {
                return (
                    PolicyAction::Deny,
                    Some(format!(
                        "blocked critical risk (score={}) under read_only profile",
                        risk.score
                    )),
                );
            }
            (base_action, None)
        }
        GuardrailProfile::Strict => {
            if risk.level == RiskLevel::Critical && cfg.deny_critical {
                return (
                    PolicyAction::Deny,
                    Some(format!(
                        "blocked critical risk (score={}) under strict profile",
                        risk.score
                    )),
                );
            }
            if (matches!(mode, AccessMode::Write | AccessMode::RawReveal)
                || risk.level >= RiskLevel::High)
                && base_action != PolicyAction::Always
            {
                return (
                    PolicyAction::Always,
                    Some(format!(
                        "escalated to always by strict profile (risk={}, score={})",
                        risk.level.as_str(),
                        risk.score
                    )),
                );
            }
            (base_action, None)
        }
        GuardrailProfile::Guarded => {
            if risk.level == RiskLevel::Critical {
                if cfg.deny_critical {
                    return (
                        PolicyAction::Deny,
                        Some(format!(
                            "blocked critical risk (score={}) under guarded profile",
                            risk.score
                        )),
                    );
                } else if base_action != PolicyAction::Always {
                    return (
                        PolicyAction::Always,
                        Some(format!(
                            "escalated critical risk (score={}) to always",
                            risk.score
                        )),
                    );
                }
            }
            if risk.level == RiskLevel::High && base_action != PolicyAction::Always {
                return (
                    PolicyAction::Always,
                    Some(format!(
                        "escalated high risk (score={}) to always under guarded profile",
                        risk.score
                    )),
                );
            }
            if matches!(mode, AccessMode::Write | AccessMode::RawReveal)
                && base_action == PolicyAction::Auto
            {
                return (
                    PolicyAction::Session,
                    Some(format!(
                        "escalated {} from auto to session under guarded profile",
                        mode.as_str()
                    )),
                );
            }
            (base_action, None)
        }
        GuardrailProfile::Auto | GuardrailProfile::Full => (base_action, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_risk_distinguishes_dev_public_vs_prod_ssh_private() {
        let low = assess_deterministic(&RiskContext {
            caller: "claude-desktop",
            action: "op_read_field",
            mode: AccessMode::ReadField,
            vault: Some("Dev-Agents"),
            item: Some("Dev SSH Key"),
            category: Some("114"),
            tags: &["dev".into()],
            field: Some("public_key"),
        });
        assert_eq!(low.level, RiskLevel::Low);

        let crit = assess_deterministic(&RiskContext {
            caller: "agent-ci",
            action: "op_read_field",
            mode: AccessMode::ReadField,
            vault: Some("Production-Infra"),
            item: Some("Root Bastion SSH Key"),
            category: Some("114"),
            tags: &["prod".into()],
            field: Some("private_key"),
        });
        assert_eq!(crit.level, RiskLevel::Critical);
        assert!(crit.score >= 85);
    }

    #[test]
    fn guardrail_profiles_escalate_and_never_weaken() {
        let high = RiskAssessment {
            score: 75,
            level: RiskLevel::High,
            engine: "deterministic".into(),
            reasons: vec!["test".into()],
        };
        let crit = RiskAssessment {
            score: 95,
            level: RiskLevel::Critical,
            engine: "deterministic".into(),
            reasons: vec!["test".into()],
        };

        let guarded = RiskConfig {
            profile: GuardrailProfile::Guarded,
            ..Default::default()
        };
        assert_eq!(
            apply_guardrails(&guarded, AccessMode::ReadField, PolicyAction::Auto, &high).0,
            PolicyAction::Always
        );
        assert_eq!(
            apply_guardrails(&guarded, AccessMode::ReadField, PolicyAction::Auto, &crit).0,
            PolicyAction::Deny
        );

        let ro = RiskConfig {
            profile: GuardrailProfile::ReadOnly,
            ..Default::default()
        };
        assert_eq!(
            apply_guardrails(&ro, AccessMode::Write, PolicyAction::Auto, &high).0,
            PolicyAction::Deny
        );
        assert_eq!(
            apply_guardrails(&ro, AccessMode::RawReveal, PolicyAction::Auto, &high).0,
            PolicyAction::Deny
        );
    }
}
