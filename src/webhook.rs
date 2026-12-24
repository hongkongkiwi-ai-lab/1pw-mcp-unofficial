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
    /// Explicitly allow private/loopback webhook destinations (cloud metadata hosts/IPs remain blocked).
    #[serde(default)]
    pub allow_private: bool,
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
            .user_agent("password-manager-mcp-webhook/0.4.0")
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
        "[password-manager-mcp] {} | caller={} | mode={} | target={}",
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
            "\nApprove: password-manager-mcp approve {}  |  Deny: password-manager-mcp deny {}",
            ev.req_id, ev.req_id
        ));
        if let Some(ref url) = ev.approve_url {
            msg.push_str(&format!("\nUI: {url}"));
        }
    }
    msg
}

/// Check if an IP address is disallowed for SSRF protection (loopback, link-local, metadata, private, multicast, unspecified).
pub fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || v4.is_unspecified()
                // CGNAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ip(std::net::IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local fc00::/7
                || (segs[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (segs[0] & 0xffc0) == 0xfe80
                // AWS/Cloud metadata fd00:ec2::254
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2)
        }
    }
}

/// Parse URL host and port safely (supports HTTP/HTTPS only; rejects credentials in userinfo or alternate IP notations).
pub fn parse_http_host_port(url: &str) -> std::result::Result<(String, u16), String> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|e| format!("invalid URL: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported URL scheme '{scheme}'"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL userinfo credentials are not permitted".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "URL missing port".to_string())?;
    Ok((host, port))
}

/// Static syntax check rejecting non-HTTP(S) schemes, cloud metadata names, and blocked IP literals.
pub fn is_safe_webhook_url(url: &str) -> bool {
    let Ok((host, _)) = parse_http_host_port(url) else {
        return false;
    };
    if matches!(
        host.as_str(),
        "" | "metadata.google.internal" | "metadata" | "localhost" | "0.0.0.0"
    ) || host.ends_with(".localhost")
        || host.ends_with(".internal")
    {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !is_blocked_ip(ip);
    }
    // Reject decimal/hex/octal obfuscated IPv4 hostnames (e.g. 2852039166 or 0x7f000001)
    if host.chars().all(|c| c.is_ascii_digit() || c == '.')
        || host.starts_with("0x")
        || host.starts_with("0X")
    {
        return false;
    }
    true
}

/// Validate an outbound URL statically AND via DNS resolution, returning pinned socket addresses.
pub async fn resolve_and_validate_url(
    url: &str,
    allow_private: bool,
) -> std::result::Result<(String, Vec<std::net::SocketAddr>), String> {
    let (host, port) = parse_http_host_port(url)?;
    if matches!(host.as_str(), "" | "metadata.google.internal" | "metadata") {
        return Err(format!("blocked metadata host '{host}'"));
    }
    if !allow_private && !is_safe_webhook_url(url) {
        return Err(format!("blocked unsafe outbound URL '{url}'"));
    }
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for '{host}'"));
    }
    for addr in &addrs {
        let ip = addr.ip();
        let is_metadata = matches!(
            ip,
            std::net::IpAddr::V4(v4) if v4.octets() == [169, 254, 169, 254] || v4.octets() == [169, 254, 170, 2]
        ) || matches!(
            ip,
            std::net::IpAddr::V6(v6) if v6.segments()[0] == 0xfd00 && v6.segments()[1] == 0x0ec2
        );
        if is_metadata || (!allow_private && is_blocked_ip(ip)) {
            return Err(format!(
                "blocked outbound connection to disallowed IP {ip} (host '{host}')"
            ));
        }
    }
    Ok((host, addrs))
}

async fn send_single(
    client: &reqwest::Client,
    cfg: &WebhookConfig,
    ev: &WebhookEvent,
) -> std::result::Result<(), String> {
    let (_host, _addrs) = resolve_and_validate_url(&cfg.url, cfg.allow_private).await?;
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
                        "text": { "type": "mrkdwn", "text": format!("*password-manager-mcp*: `{}`\n*Caller*: `{}` | *Mode*: `{}`\n*Vault*: `{}` | *Item*: `{}` | *Field*: `{}`\n*Request ID*: `{}`",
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
            let title = format!("password-manager-mcp: {}", ev.event);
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
