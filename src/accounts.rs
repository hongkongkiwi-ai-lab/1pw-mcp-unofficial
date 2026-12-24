use crate::error::{OpError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

/// Supported password manager backend providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    #[default]
    #[serde(
        alias = "1password",
        alias = "1pw",
        alias = "op",
        alias = "onepassword"
    )]
    OnePassword,
    #[serde(alias = "bw", alias = "vaultwarden")]
    Bitwarden,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OnePassword => "1password",
            Self::Bitwarden => "bitwarden",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "1password" | "1pw" | "op" | "onepassword" | "one_password" | "b5" => {
                Ok(Self::OnePassword)
            }
            "bitwarden" | "bw" | "vaultwarden" | "vw" => Ok(Self::Bitwarden),
            other => Err(OpError::Protocol(format!(
                "invalid provider '{other}' (expected: 1password, bitwarden)"
            ))),
        }
    }
}

impl std::fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Declarative multi-account entry configured in `policy.toml` (`[[accounts]]`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountConfig {
    /// Unique alias identifying this account (e.g. "work-op", "personal-bw", "homelab-vw").
    pub name: String,
    #[serde(default)]
    pub provider: ProviderKind,
    #[serde(default)]
    pub email: Option<String>,
    /// Optional local encrypted snapshot file path.
    #[serde(default)]
    pub snapshot: Option<PathBuf>,
    /// Optional server base URL (e.g. https://vault.bitwarden.com, https://vault.bitwarden.eu, https://vw.home.lan).
    #[serde(default)]
    pub server_url: Option<String>,
    /// Optional explicit Bitwarden identity URL override.
    #[serde(default)]
    pub identity_url: Option<String>,
    /// Optional explicit Bitwarden API URL override.
    #[serde(default)]
    pub api_url: Option<String>,
    /// Use OS keychain scoped to this account name.
    #[serde(default = "default_true")]
    pub keychain: bool,
    /// Optional keychain service override.
    #[serde(default)]
    pub keychain_service: Option<String>,
    /// Optional allowlist of vault/folder names or UUIDs for this account.
    #[serde(default)]
    pub allowed_vaults: Vec<String>,
    /// Mark as the default account when URI/request omits an account name.
    #[serde(default)]
    pub default: bool,
}

fn default_true() -> bool {
    true
}

/// Public summary of a configured or unlocked account (never exposes secrets).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountSummary {
    pub name: String,
    pub provider: String,
    pub unlocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub vault_count: usize,
    pub item_count: usize,
    pub is_default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<u64>,
}

/// Parsed secret reference URI supporting:
/// - `pm://<account>/<vault>/<item>/<field>[?attribute=otp&ssh-format=openssh]`
/// - `op://<vault>/<item>/<field>` (3-segment)
/// - `op://<vault>/<item>/<section>/<field>` (4-segment)
/// - `bw://<vault>/<item>/<field>` (3-segment)
/// - `bw://<account>/<vault>/<item>/<field>` (4-segment)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretUri {
    pub scheme: String,
    pub provider_hint: Option<ProviderKind>,
    pub account: Option<String>,
    pub vault: String,
    pub item: String,
    pub section: Option<String>,
    pub field: String,
    pub query: HashMap<String, String>,
}

impl SecretUri {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("pm://") {
            ("pm", r)
        } else if let Some(r) = trimmed.strip_prefix("op://") {
            ("op", r)
        } else if let Some(r) = trimmed.strip_prefix("bw://") {
            ("bw", r)
        } else {
            return Err(OpError::Protocol(format!(
                "invalid secret URI '{raw}': expected pm://, op://, or bw://"
            )));
        };

        let (path_part, query_part) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };

        let mut query = HashMap::new();
        if let Some(q) = query_part {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                if let Some((k, v)) = pair.split_once('=') {
                    query.insert(k.to_ascii_lowercase(), percent_decode_simple(v));
                } else {
                    query.insert(pair.to_ascii_lowercase(), String::new());
                }
            }
        }

        let parts: Vec<&str> = path_part.split('/').filter(|s| !s.is_empty()).collect();
        let provider_hint = match scheme {
            "op" => Some(ProviderKind::OnePassword),
            "bw" => Some(ProviderKind::Bitwarden),
            _ => None,
        };

        let (account, vault, item, section, field) = match (scheme, parts.as_slice()) {
            ("pm", [a, v, i, f]) => (
                Some(percent_decode_simple(a)),
                percent_decode_simple(v),
                percent_decode_simple(i),
                None,
                percent_decode_simple(f),
            ),
            ("pm", [a, v, i, s, f]) => (
                Some(percent_decode_simple(a)),
                percent_decode_simple(v),
                percent_decode_simple(i),
                Some(percent_decode_simple(s)),
                percent_decode_simple(f),
            ),
            ("op", [v, i, f]) => (
                None,
                percent_decode_simple(v),
                percent_decode_simple(i),
                None,
                percent_decode_simple(f),
            ),
            ("op", [v, i, s, f]) => (
                None,
                percent_decode_simple(v),
                percent_decode_simple(i),
                Some(percent_decode_simple(s)),
                percent_decode_simple(f),
            ),
            ("bw", [v, i, f]) => (
                None,
                percent_decode_simple(v),
                percent_decode_simple(i),
                None,
                percent_decode_simple(f),
            ),
            ("bw", [a, v, i, f]) => (
                Some(percent_decode_simple(a)),
                percent_decode_simple(v),
                percent_decode_simple(i),
                None,
                percent_decode_simple(f),
            ),
            _ => {
                return Err(OpError::Protocol(format!(
                    "invalid {scheme}:// URI '{raw}': expected {}",
                    match scheme {
                        "pm" => "pm://<account>/<vault>/<item>/<field>",
                        "bw" => "bw://[<account>/]<vault>/<item>/<field>",
                        _ => "op://<vault>/<item>/[<section>/]<field>",
                    }
                )));
            }
        };

        Ok(Self {
            scheme: scheme.to_string(),
            provider_hint,
            account,
            vault,
            item,
            section,
            field,
            query,
        })
    }

    pub fn attribute(&self) -> Option<&str> {
        self.query.get("attribute").map(|s| s.as_str())
    }

    pub fn ssh_format(&self) -> Option<&str> {
        self.query.get("ssh-format").map(|s| s.as_str())
    }

    pub fn is_otp_attribute(&self) -> bool {
        self.attribute()
            .is_some_and(|a| a.eq_ignore_ascii_case("otp") || a.eq_ignore_ascii_case("totp"))
            || self.field.eq_ignore_ascii_case("one-time password")
            || self.field.eq_ignore_ascii_case("otp")
            || self.field.eq_ignore_ascii_case("totp")
    }
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(b) = u8::from_str_radix(&input[i + 1..i + 3], 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pm_op_and_bw_uris() {
        let u1 = SecretUri::parse("pm://personal-bw/Dev/GitHub/password").unwrap();
        assert_eq!(u1.account.as_deref(), Some("personal-bw"));
        assert_eq!(u1.vault, "Dev");
        assert_eq!(u1.item, "GitHub");
        assert_eq!(u1.field, "password");
        assert_eq!(u1.provider_hint, None);

        let u2 = SecretUri::parse(
            "op://Dev-Agents/GitHub/TOTP%20Section/one-time%20password?attribute=otp",
        )
        .unwrap();
        assert_eq!(u2.provider_hint, Some(ProviderKind::OnePassword));
        assert_eq!(u2.section.as_deref(), Some("TOTP Section"));
        assert_eq!(u2.field, "one-time password");
        assert!(u2.is_otp_attribute());

        let u3 = SecretUri::parse("bw://homelab/Servers/SSH%20Key/private_key?ssh-format=openssh")
            .unwrap();
        assert_eq!(u3.provider_hint, Some(ProviderKind::Bitwarden));
        assert_eq!(u3.account.as_deref(), Some("homelab"));
        assert_eq!(u3.vault, "Servers");
        assert_eq!(u3.ssh_format(), Some("openssh"));
    }
}
