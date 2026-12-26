use crate::error::{OpError, Result};
use crate::protocol::b5::DecryptedItem;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedTotp {
    pub secret: Zeroizing<Vec<u8>>,
    pub algorithm: OtpAlgorithm,
    pub digits: u32,
    pub period: u64,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

/// Safe TOTP output returned to callers — NEVER contains the underlying TOTP secret seed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OtpCode {
    pub code: String,
    pub period: u64,
    pub remaining_secs: u64,
    pub algorithm: String,
    pub digits: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// Decode RFC 4648 Base32 (case-insensitive, ignores spaces, hyphens, and `=` padding).
pub fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(OpError::Crypto("empty base32 TOTP secret".into()));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(cleaned.len() * 5 / 8));
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for ch in cleaned.bytes() {
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => {
                return Err(OpError::Crypto(format!(
                    "invalid base32 character '{}' in TOTP secret",
                    ch as char
                )));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err(OpError::Crypto("decoded TOTP secret is empty".into()));
    }
    Ok(out)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex_str, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse an `otpauth://totp/...` URI or a raw Base32 secret string.
pub fn parse_totp_uri(input: &str) -> Result<ParsedTotp> {
    let trimmed = input.trim();
    if let Some(rest) = trimmed
        .strip_prefix("otpauth://totp/")
        .or_else(|| trimmed.strip_prefix("OTPAUTH://TOTP/"))
    {
        let (label_raw, query) = match rest.split_once('?') {
            Some((l, q)) => (l, q),
            None => {
                return Err(OpError::Protocol(
                    "otpauth://totp URI missing query parameters".into(),
                ));
            }
        };
        let label = percent_decode(label_raw);
        let (mut issuer, account) = match label.split_once(':') {
            Some((iss, acc)) => (
                Some(iss.trim().to_string()).filter(|s| !s.is_empty()),
                Some(acc.trim().to_string()).filter(|s| !s.is_empty()),
            ),
            None => (
                None,
                Some(label.trim().to_string()).filter(|s| !s.is_empty()),
            ),
        };

        let mut secret_b32: Option<Zeroizing<String>> = None;
        let mut algorithm = OtpAlgorithm::Sha1;
        let mut digits: u32 = 6;
        let mut period: u64 = 30;

        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let key = k.to_ascii_lowercase();
                let val = percent_decode(v);
                match key.as_str() {
                    "secret" => secret_b32 = Some(Zeroizing::new(val)),
                    "issuer" if !val.is_empty() => issuer = Some(val),
                    "algorithm" => {
                        algorithm = match val.to_ascii_uppercase().as_str() {
                            "SHA1" => OtpAlgorithm::Sha1,
                            "SHA256" => OtpAlgorithm::Sha256,
                            "SHA512" => OtpAlgorithm::Sha512,
                            other => {
                                return Err(OpError::Protocol(format!(
                                    "unsupported TOTP algorithm '{other}'"
                                )));
                            }
                        }
                    }
                    "digits" => {
                        let d: u32 = val.parse().map_err(|_| {
                            OpError::Protocol(format!("invalid TOTP digits '{val}'"))
                        })?;
                        if !(6..=8).contains(&d) {
                            return Err(OpError::Protocol(format!(
                                "TOTP digits must be 6..=8, got {d}"
                            )));
                        }
                        digits = d;
                    }
                    "period" => {
                        let p: u64 = val.parse().map_err(|_| {
                            OpError::Protocol(format!("invalid TOTP period '{val}'"))
                        })?;
                        if !(1..=300).contains(&p) {
                            return Err(OpError::Protocol(format!(
                                "TOTP period must be 1..=300, got {p}"
                            )));
                        }
                        period = p;
                    }
                    _ => {}
                }
            }
        }

        let secret_str = secret_b32.ok_or_else(|| {
            OpError::Protocol("otpauth://totp URI missing required 'secret' parameter".into())
        })?;
        let secret = decode_base32(&secret_str)?;
        Ok(ParsedTotp {
            secret,
            algorithm,
            digits,
            period,
            issuer,
            account,
        })
    } else if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        Err(OpError::Protocol(
            "only otpauth://totp/ URIs are supported".into(),
        ))
    } else {
        // Fallback: raw Base32 secret with standard RFC 6238 defaults (SHA1, 6 digits, 30s)
        let secret = decode_base32(trimmed)?;
        Ok(ParsedTotp {
            secret,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account: None,
        })
    }
}

/// Compute an RFC 6238 TOTP code at the specified Unix timestamp (seconds).
pub fn generate_totp_at(parsed: &ParsedTotp, unix_secs: u64) -> OtpCode {
    let counter = unix_secs / parsed.period;
    let remaining_secs = parsed.period - (unix_secs % parsed.period);
    let msg = counter.to_be_bytes();

    let digest: Vec<u8> = match parsed.algorithm {
        OtpAlgorithm::Sha1 => {
            let mut mac =
                HmacSha1::new_from_slice(&parsed.secret).expect("HMAC-SHA1 accepts any key size");
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = HmacSha256::new_from_slice(&parsed.secret)
                .expect("HMAC-SHA256 accepts any key size");
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = HmacSha512::new_from_slice(&parsed.secret)
                .expect("HMAC-SHA512 accepts any key size");
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulus = 10u32.pow(parsed.digits);
    let code = format!(
        "{:0width$}",
        binary % modulus,
        width = parsed.digits as usize
    );

    OtpCode {
        code,
        period: parsed.period,
        remaining_secs,
        algorithm: parsed.algorithm.as_str().to_string(),
        digits: parsed.digits,
        issuer: parsed.issuer.clone(),
        account: parsed.account.clone(),
    }
}

/// Compute a live RFC 6238 TOTP code for the current system clock.
pub fn generate_totp_now(uri_or_secret: &str) -> Result<OtpCode> {
    let parsed = parse_totp_uri(uri_or_secret)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Ok(generate_totp_at(&parsed, now))
}

fn find_otp_in_fields(fields: &[serde_json::Value]) -> Option<Zeroizing<String>> {
    for f in fields {
        let ftype = f
            .get("type")
            .or_else(|| f.get("k"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let is_otp_type = ftype.eq_ignore_ascii_case("OTP")
            || ftype.eq_ignore_ascii_case("TOTP")
            || ftype.eq_ignore_ascii_case("ONE_TIME_PASSWORD");
        let val = f
            .get("value")
            .or_else(|| f.get("v"))
            .and_then(|v| v.as_str());
        if let Some(v) = val {
            if is_otp_type || v.to_ascii_lowercase().starts_with("otpauth://totp/") {
                return Some(Zeroizing::new(v.to_string()));
            }
            let is_otp_name = ["id", "label", "name", "t", "designation"].iter().any(|k| {
                f.get(*k).and_then(|x| x.as_str()).is_some_and(|s| {
                    let sl = s.to_ascii_lowercase();
                    sl == "otp"
                        || sl == "totp"
                        || sl == "one-time password"
                        || sl == "one_time_password"
                        || sl == "2fa"
                })
            });
            if is_otp_name && !v.trim().is_empty() {
                return Some(Zeroizing::new(v.to_string()));
            }
        }
    }
    None
}

/// Find the TOTP URI or Base32 seed inside a decrypted 1Password item.
pub fn extract_otp_secret(item: &DecryptedItem) -> Option<Zeroizing<String>> {
    if let Some(fields) = item.details.get("fields").and_then(|f| f.as_array())
        && let Some(s) = find_otp_in_fields(fields)
    {
        return Some(s);
    }
    if let Some(sections) = item.details.get("sections").and_then(|s| s.as_array()) {
        for sec in sections {
            if let Some(fields) = sec.get("fields").and_then(|f| f.as_array())
                && let Some(s) = find_otp_in_fields(fields)
            {
                return Some(s);
            }
        }
    }
    None
}

/// Generate a live TOTP code for a decrypted 1Password item.
pub fn generate_item_otp(item: &DecryptedItem) -> Result<OtpCode> {
    let secret = extract_otp_secret(item).ok_or_else(|| {
        OpError::NotFound(format!("no OTP/TOTP field found on item '{}'", item.title))
    })?;
    generate_totp_now(&secret)
}

pub use generate_item_otp as generate_totp_for_item;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector_matches() {
        // RFC 6238 Appendix B: secret = "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
        // At T = 59s with 8 digits, SHA1 -> "94287082"
        let uri = "otpauth://totp/Acme:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&algorithm=SHA1&digits=8&period=30";
        let parsed = parse_totp_uri(uri).unwrap();
        let otp = generate_totp_at(&parsed, 59);
        assert_eq!(otp.code, "94287082");
        assert_eq!(otp.remaining_secs, 1);
        assert_eq!(otp.issuer.as_deref(), Some("Acme"));
        assert_eq!(otp.account.as_deref(), Some("alice@example.com"));
    }

    #[test]
    fn raw_base32_totp_works() {
        let parsed = parse_totp_uri("JBSWY3DPEHPK3PXP").unwrap();
        let otp = generate_totp_at(&parsed, 1_700_000_000);
        assert_eq!(otp.code.len(), 6);
        assert!(otp.code.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(otp.period, 30);
    }
}
