use crate::error::{OpError, Result};
use rand::Rng;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SECRET_KEY_VERSION: &str = "A3";
pub const SECRET_KEY_ID_LEN: usize = 6;
pub const SECRET_KEY_RANDOM_LEN: usize = 26;
pub const FULL_SECRET_KEY_LEN: usize = 2 + SECRET_KEY_ID_LEN + SECRET_KEY_RANDOM_LEN; // 34

const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTVWXYZ";

/// Parsed 1Password Secret Key (`A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    pub version: String,
    pub account_id: String,
    pub secret: String,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("version", &self.version)
            .field("account_id", &self.account_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl SecretKey {
    /// Parse a Secret Key with or without dashes (whitespace trimmed).
    pub fn parse(input: &str) -> Result<Self> {
        let stripped: String = input
            .trim()
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .collect();

        if stripped.len() != FULL_SECRET_KEY_LEN {
            return Err(OpError::InvalidSecretKey(format!(
                "expected {FULL_SECRET_KEY_LEN} alphanumeric chars, got {}",
                stripped.len()
            )));
        }
        if !stripped
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(OpError::InvalidSecretKey(
                "must contain only uppercase ASCII letters and digits".into(),
            ));
        }

        let version = stripped[0..2].to_string();
        let account_id = stripped[2..8].to_string();
        let secret = stripped[8..34].to_string();

        Ok(Self {
            version,
            account_id,
            secret,
        })
    }

    /// Generate a new random A3 Secret Key without modulo bias.
    pub fn generate() -> Self {
        let mut rng = rand::thread_rng();
        let mut pick = |len: usize| -> String {
            (0..len)
                .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
                .collect()
        };

        Self {
            version: SECRET_KEY_VERSION.to_string(),
            account_id: pick(SECRET_KEY_ID_LEN),
            secret: pick(SECRET_KEY_RANDOM_LEN),
        }
    }

    /// Format with standard dashes: `A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX`.
    pub fn to_dashed_string(&self) -> String {
        let head = &self.secret[0..6];
        let tail = &self.secret[6..];
        let mut parts = vec![self.version.as_str(), self.account_id.as_str(), head];
        for chunk in tail.as_bytes().chunks(5) {
            parts.push(std::str::from_utf8(chunk).unwrap_or_default());
        }
        parts.join("-")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_generate_and_parse() {
        let sk = SecretKey::generate();
        let dashed = sk.to_dashed_string();
        assert_eq!(dashed.len(), 34 + 6);
        let parsed = SecretKey::parse(&dashed).unwrap();
        assert_eq!(parsed.version, sk.version);
        assert_eq!(parsed.account_id, sk.account_id);
        assert_eq!(parsed.secret, sk.secret);
    }

    #[test]
    fn rejects_invalid_length() {
        assert!(SecretKey::parse("A3-SHORT").is_err());
    }
}
