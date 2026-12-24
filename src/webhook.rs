use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WebhookKind {
    Generic,
    Slack,
    Telegram,
    Ntfy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebhookConfig {
    /// Human-readable name for logs
    #[serde(default = "default_webhook_name")]
    pub name: String,
    /// Target format: generic | slack | telegram | ntfy
    #[serde(default = "default_webhook_kind")]
    pub kind: WebhookKind,
    /// Destination URL (for Telegram: https://api.telegram.org/bot<TOKEN>/sendMessage)
    pub url: String,
    /// Optional HMAC-SHA256 signing secret (sent as `X-OP1-Signature: sha256=<hex>` on generic webhooks)
    #[serde(default)]
    pub signing_secret: Option<String>,
    /// Optional Authorization header value (e.g. `Bearer <token>` for ntfy or custom endpoints)
    #[serde(default)]
    pub auth_header: Option<String>,
    /// Required for Telegram (`chat_id`)
    #[serde(default)]
    pub chat_id: Option<String>,
    /// Events to subscribe to: `approval_requested`, `denied`, `approved_session`, `approved_once`, `lock`, `all`
    #[serde(default = "default_events")]
    pub events: Vec<String>,
}

fn default_webhook_name() -> String {
    "default".into()
}
fn default_webhook_kind() -> WebhookKind {
    WebhookKind::Generic
}
fn default_events() -> Vec<String> {
    vec![
        "approval_requested".into(),
        "denied".into(),
        "approved_session".into(),
        "lock".into(),
    ]
}

/// Outgoing webhook event payload. NEVER contains raw secret values.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebhookEvent {
    pub event: String,
    pub ts: String,
    pub req_id: String,
    pub caller: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approve_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<String>,
}

impl WebhookConfig {
    pub fn matches_event(&self, event_name: &str) -> bool {
        self.events
            .iter()
            .any(|e| e == "all" || e.eq_ignore_ascii_case(event_name))
    }
}

/// Compute `sha256=<hex>` HMAC signature for generic outgoing webhooks.
pub fn sign_webhook_payload(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Fire-and-forget outgoing webhook dispatcher for all matching configured targets.
pub fn dispatch_webhooks(configs: &[WebhookConfig], event: WebhookEvent) {
    if configs.is_empty() {
        return;
    }
    let targets: Vec<WebhookConfig> = configs
        .iter()
        .filter(|c| c.matches_event(&event.event))
        .cloned()
        .collect();
    if targets.is_empty() {
        return;
    }

    tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .user_agent("1pw-mcp-webhook/0.1.0")
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "Failed to build webhook HTTP client");
                return;
            }
        };

        for cfg in targets {
            if let Err(e) = send_single(&client, &cfg, &event).await {
                tracing::warn!(
                    webhook = %cfg.name,
                    kind = ?cfg.kind,
                    event = %event.event,
                    error = %e,
                    "Outgoing webhook delivery failed"
                );
            }
        }
    });
}

fn format_summary(ev: &WebhookEvent) -> String {
    let target = match (&ev.vault, &ev.item, &ev.field) {
        (Some(v), Some(i), Some(f)) => format!("{v} / {i} / {f}"),
        (Some(v), Some(i), None) => format!("{v} / {i}"),
        (Some(v), None, None) => v.clone(),
        _ => ev.action.clone(),
    };
    let mut msg = format!(
        "[1pw-mcp] {} | caller={} | mode={} | target={}",
        ev.event, ev.caller, ev.mode, target
    );
    if let Some(ref dec) = ev.decision {
        msg.push_str(&format!(" | decision={dec}"));
    }
    if let (Some(level), Some(score)) = (&ev.risk_level, ev.risk_score) {
        msg.push_str(&format!(" | risk={level}({score})"));
    }
    if ev.event == "approval_requested" {
        msg.push_str(&format!(
            "\nApprove: 1pw-mcp approve {}  |  Deny: 1pw-mcp deny {}",
            ev.req_id, ev.req_id
        ));
        if let Some(ref url) = ev.approve_url {
            msg.push_str(&format!("\nUI: {url}"));
        }
    }
    msg
}

/// Reject non-HTTP(S) schemes and cloud metadata SSRF targets on outgoing webhooks.
pub fn is_safe_webhook_url(url: &str) -> bool {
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
        "" | "169.254.169.254"
            | "169.254.170.2"
            | "metadata.google.internal"
            | "metadata"
            | "fd00:ec2::254"
    )
}

async fn send_single(
    client: &reqwest::Client,
    cfg: &WebhookConfig,
    ev: &WebhookEvent,
) -> std::result::Result<(), String> {
    if !is_safe_webhook_url(&cfg.url) {
        return Err(format!("blocked unsafe webhook URL '{}'", cfg.url));
    }
    let req = match cfg.kind {
        WebhookKind::Generic => {
            let body = serde_json::to_vec(ev).map_err(|e| e.to_string())?;
            let mut r = client
                .post(&cfg.url)
                .header("Content-Type", "application/json")
                .header("X-OP1-Event", &ev.event)
                .header("X-OP1-Request-ID", &ev.req_id);
            if let Some(ref secret) = cfg.signing_secret {
                r = r.header("X-OP1-Signature", sign_webhook_payload(secret, &body));
            }
            if let Some(ref auth) = cfg.auth_header {
                r = r.header("Authorization", auth);
            }
            r.body(body)
        }
        WebhookKind::Slack => {
            let text = format_summary(ev);
            let payload = json!({
                "text": text,
                "blocks": [
                    {
                        "type": "section",
                        "text": { "type": "mrkdwn", "text": format!("*1pw-mcp*: `{}`\n*Caller*: `{}` | *Mode*: `{}`\n*Vault*: `{}` | *Item*: `{}` | *Field*: `{}`\n*Request ID*: `{}`",
                            ev.event,
                            ev.caller,
                            ev.mode,
                            ev.vault.as_deref().unwrap_or("-"),
                            ev.item.as_deref().unwrap_or("-"),
                            ev.field.as_deref().unwrap_or("-"),
                            ev.req_id
                        )}
                    }
                ]
            });
            client.post(&cfg.url).json(&payload)
        }
        WebhookKind::Telegram => {
            let chat_id = cfg
                .chat_id
                .as_deref()
                .ok_or_else(|| "telegram webhook missing chat_id".to_string())?;
            let payload = json!({
                "chat_id": chat_id,
                "text": format_summary(ev),
                "disable_web_page_preview": true
            });
            client.post(&cfg.url).json(&payload)
        }
        WebhookKind::Ntfy => {
            let title = format!("1pw-mcp: {}", ev.event);
            let priority = match ev.event.as_str() {
                "approval_requested" => "high",
                "denied" | "lock" => "default",
                _ => "low",
            };
            let tags = match ev.event.as_str() {
                "approval_requested" => "key,warning",
                "denied" => "no_entry",
                "lock" => "lock",
                _ => "shield",
            };
            let mut r = client
                .post(&cfg.url)
                .header("Title", title)
                .header("Priority", priority)
                .header("Tags", tags)
                .body(format_summary(ev));
            if let Some(ref auth) = cfg.auth_header {
                r = r.header("Authorization", auth);
            }
            if let Some(ref approve_url) = ev.approve_url {
                r = r.header("Click", approve_url);
            }
            r
        }
    };

    let resp = req.send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_hmac_signature_is_deterministic() {
        let sig1 = sign_webhook_payload("super-secret", b"{\"event\":\"denied\"}");
        let sig2 = sign_webhook_payload("super-secret", b"{\"event\":\"denied\"}");
        let sig3 = sign_webhook_payload("other-secret", b"{\"event\":\"denied\"}");
        assert!(sig1.starts_with("sha256="));
        assert_eq!(sig1, sig2);
        assert_ne!(sig1, sig3);
    }
}
