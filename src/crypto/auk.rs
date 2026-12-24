use crate::crypto::secret_key::SecretKey;
use crate::error::{OpError, Result};
use hkdf::Hkdf;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 650_000;
const PBES2_INFO: &[u8] = b"PBES2g-HS256";

/// 32-byte derived Account Unlock Key (AUK) or SRP `x` key material.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedKey(pub [u8; 32]);

/// Implements 1Password's Two-Secret Key Derivation (2SKD) per the 1Password White Paper
/// and `edeckers/lib1password-unofficial`:
///
/// 1. `password_norm = NFKD(password.trim())`
/// 2. `s_m = HKDF-SHA256(ikm = salt, salt = email.to_lowercase(), info = "PBES2g-HS256")`
/// 3. `k_m = PBKDF2-HMAC-SHA256(password = password_norm, salt = s_m, iterations)`
/// 4. `k_s = HKDF-SHA256(ikm = secret_key.secret, salt = secret_key.account_id, info = secret_key.version)`
/// 5. `AUK = k_m XOR k_s`
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AccountUnlockKey {
    email: String,
    normalized_password: String,
    secret_key: SecretKey,
}

impl std::fmt::Debug for AccountUnlockKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountUnlockKey")
            .field("email", &self.email)
            .field("secret_key", &self.secret_key)
            .finish()
    }
}

impl AccountUnlockKey {
    pub fn new(email: impl Into<String>, password: &str, secret_key: SecretKey) -> Self {
        let email = email.into().trim().to_lowercase();
        let normalized_password: String = password.trim().nfkd().collect();
        Self {
            email,
            normalized_password,
            secret_key,
        }
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// Derive the 32-byte 2SKD key for a given salt (`p2s`) and iteration count (`p2c`).
    /// Used both for unlocking the master keyset (`encryptedBy == "mp"`) and for SRP `x`.
    pub fn derive(&self, salt: &[u8], iterations: u32) -> Result<DerivedKey> {
        const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
        if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
            return Err(OpError::Crypto(format!(
                "PBKDF2 iterations must be in 1..={MAX_PBKDF2_ITERATIONS}"
            )));
        }

        // Step 1: HKDF-SHA256(salt = email, ikm = salt, info = "PBES2g-HS256")
        let hk_master = Hkdf::<Sha256>::new(Some(self.email.as_bytes()), salt);
        let mut s_m = [0u8; 32];
        hk_master
            .expand(PBES2_INFO, &mut s_m)
            .map_err(|e| OpError::Crypto(format!("HKDF master salt expand failed: {e}")))?;

        // Step 2: PBKDF2-HMAC-SHA256(password = normalized_password, salt = s_m, iterations)
        let mut k_m = [0u8; 32];
        pbkdf2::<Hmac<Sha256>>(
            self.normalized_password.as_bytes(),
            &s_m,
            iterations,
            &mut k_m,
        )
        .map_err(|e| OpError::Crypto(format!("PBKDF2 failed: {e}")))?;

        // Step 3: HKDF-SHA256(salt = account_id, ikm = secret, info = version)
        let hk_secret = Hkdf::<Sha256>::new(
            Some(self.secret_key.account_id.as_bytes()),
            self.secret_key.secret.as_bytes(),
        );
        let mut k_s = [0u8; 32];
        hk_secret
            .expand(self.secret_key.version.as_bytes(), &mut k_s)
            .map_err(|e| OpError::Crypto(format!("HKDF secret key expand failed: {e}")))?;

        // Step 4: XOR
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = k_m[i] ^ k_s[i];
        }

        s_m.zeroize();
        k_m.zeroize();
        k_s.zeroize();

        Ok(DerivedKey(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_is_deterministic_and_nfkd_normalizes() {
        let sk = SecretKey::parse("A3-ABCDEF-123456-789AB-CDEFG-HJKLM-NPQRS").unwrap();
        // 'é' composed (U+00E9) vs decomposed ('e' + U+0301)
        let auk1 = AccountUnlockKey::new("User@Example.com", "caf\u{00e9}", sk.clone());
        let auk2 = AccountUnlockKey::new("user@example.com", "cafe\u{0301} ", sk);
        let salt = b"0123456789abcdef0123456789abcdef";
        let d1 = auk1.derive(salt, 1000).unwrap();
        let d2 = auk2.derive(salt, 1000).unwrap();
        assert_eq!(d1.0, d2.0);
    }
}
