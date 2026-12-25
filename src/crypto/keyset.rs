use crate::crypto::auk::AccountUnlockKey;
use crate::crypto::jwe::{
    AsymEncryptedData, PasswordEncryptedKey, RsaPrivateJwk, SymEncryptedData, SymmetricJwk,
    b64_decode, decrypt_aes256_gcm, decrypt_rsa_oaep, encrypt_aes256_gcm,
};
use crate::error::{OpError, Result};
use rsa::PrivateKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::{Zeroize, Zeroizing};

/// Wire representation of a 1Password Keyset (`encSymKey` can be password-sealed or key-sealed).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeysetResponse {
    pub uuid: String,
    pub encrypted_by: String,
    pub enc_sym_key: EncryptedKeyVariant,
    pub enc_pri_key: SymEncryptedData,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EncryptedKeyVariant {
    Password(PasswordEncryptedKey),
    Symmetric(SymEncryptedData),
    Asymmetric(AsymEncryptedData),
}

impl EncryptedKeyVariant {
    pub fn kid(&self) -> &str {
        match self {
            Self::Password(k) => &k.kid,
            Self::Symmetric(k) => &k.kid,
            Self::Asymmetric(k) => &k.kid,
        }
    }

    pub fn is_password_sealed(&self) -> bool {
        matches!(self, Self::Password(_))
    }
}

/// Unlocked keyring holding symmetric AES-256-GCM keys and RSA-OAEP private keys by `kid`.
#[derive(Default)]
pub struct Keyring {
    sym_keys: HashMap<String, [u8; 32]>,
    pri_keys: HashMap<String, PrivateKey>,
}

impl Drop for Keyring {
    fn drop(&mut self) {
        for v in self.sym_keys.values_mut() {
            v.zeroize();
        }
    }
}

impl Keyring {
    pub fn insert_sym(&mut self, kid: impl Into<String>, key: [u8; 32]) {
        crate::crypto::mlock_best_effort(&key);
        self.sym_keys.insert(kid.into(), key);
    }

    pub fn insert_pri(&mut self, kid: impl Into<String>, key: PrivateKey) {
        self.pri_keys.insert(kid.into(), key);
    }

    pub fn has_sym(&self, kid: &str) -> bool {
        self.sym_keys.contains_key(kid)
    }

    pub fn has_pri(&self, kid: &str) -> bool {
        self.pri_keys.contains_key(kid)
    }

    pub fn can_open(&self, variant: &EncryptedKeyVariant) -> bool {
        match variant {
            EncryptedKeyVariant::Password(_) => false,
            EncryptedKeyVariant::Symmetric(s) => self.sym_keys.contains_key(&s.kid),
            EncryptedKeyVariant::Asymmetric(a) => self.pri_keys.contains_key(&a.kid),
        }
    }

    pub fn decrypt_sym(&self, env: &SymEncryptedData) -> Result<Vec<u8>> {
        let key = self
            .sym_keys
            .get(&env.kid)
            .ok_or_else(|| OpError::Keyset(format!("symmetric key not found: {}", env.kid)))?;
        decrypt_aes256_gcm(key, &env.iv, &env.data)
    }

    pub fn encrypt_sym(&self, kid: &str, cty: &str, plaintext: &[u8]) -> Result<SymEncryptedData> {
        let key = self
            .sym_keys
            .get(kid)
            .ok_or_else(|| OpError::Keyset(format!("symmetric key not found: {kid}")))?;
        encrypt_aes256_gcm(key, kid, cty, plaintext)
    }

    pub fn decrypt_asym(&self, env: &AsymEncryptedData) -> Result<Vec<u8>> {
        let pri = self
            .pri_keys
            .get(&env.kid)
            .ok_or_else(|| OpError::Keyset(format!("private key not found: {}", env.kid)))?;
        decrypt_rsa_oaep(pri, env)
    }

    /// Recursively unlock a set of 1Password keysets starting from the master keyset (`encryptedBy == "mp"`).
    pub fn unlock_keysets(auk: &AccountUnlockKey, keysets: &[KeysetResponse]) -> Result<Self> {
        let master = keysets
            .iter()
            .find(|ks| ks.encrypted_by == "mp")
            .ok_or_else(|| {
                OpError::Keyset("no master keyset (encryptedBy == \"mp\") found".into())
            })?;

        let pw_key = match &master.enc_sym_key {
            EncryptedKeyVariant::Password(p) => p,
            _ => {
                return Err(OpError::Keyset(format!(
                    "master keyset {} is not password-sealed",
                    master.uuid
                )));
            }
        };

        let salt = b64_decode(&pw_key.p2s)?;
        let derived = auk.derive(&salt, pw_key.p2c)?;
        let master_sym_bytes =
            Zeroizing::new(decrypt_aes256_gcm(&derived.0, &pw_key.iv, &pw_key.data)?);

        let mut keyring = Self::default();
        keyring.install_keyset_material(&master_sym_bytes, &master.enc_pri_key)?;

        // Iteratively unlock all reachable child/group keysets until fixed point.
        let mut pending: Vec<&KeysetResponse> = keysets
            .iter()
            .filter(|ks| !ks.enc_sym_key.is_password_sealed())
            .collect();

        loop {
            let mut next_pending = Vec::new();
            let mut progressed = false;

            for ks in pending {
                if keyring.can_open(&ks.enc_sym_key) {
                    let sym_plain = Zeroizing::new(match &ks.enc_sym_key {
                        EncryptedKeyVariant::Symmetric(s) => keyring.decrypt_sym(s)?,
                        EncryptedKeyVariant::Asymmetric(a) => keyring.decrypt_asym(a)?,
                        EncryptedKeyVariant::Password(_) => unreachable!(),
                    });
                    keyring.install_keyset_material(&sym_plain, &ks.enc_pri_key)?;
                    progressed = true;
                } else {
                    next_pending.push(ks);
                }
            }

            pending = next_pending;
            if !progressed || pending.is_empty() {
                break;
            }
        }

        Ok(keyring)
    }

    fn install_keyset_material(
        &mut self,
        sym_jwk_json: &[u8],
        enc_pri_key: &SymEncryptedData,
    ) -> Result<()> {
        let sym_jwk: SymmetricJwk = serde_json::from_slice(sym_jwk_json)?;
        let mut sym_bytes = sym_jwk.key_bytes()?;
        self.insert_sym(sym_jwk.kid.clone(), sym_bytes);
        sym_bytes.zeroize();

        let pri_plain = Zeroizing::new(self.decrypt_sym(enc_pri_key)?);
        let pri_jwk: RsaPrivateJwk = serde_json::from_slice(&pri_plain)?;
        let pri_key = pri_jwk.to_private_key()?;
        self.insert_pri(pri_jwk.kid.clone(), pri_key);
        Ok(())
    }

    /// Decrypt a vault's `encVaultKey` (RSA-OAEP) and add it to the keyring.
    pub fn unlock_vault_key(&mut self, enc_vault_key: &AsymEncryptedData) -> Result<String> {
        let plain = Zeroizing::new(self.decrypt_asym(enc_vault_key)?);
        let jwk: SymmetricJwk = serde_json::from_slice(&plain)?;
        let mut bytes = jwk.key_bytes()?;
        let kid = jwk.kid.clone();
        self.insert_sym(kid.clone(), bytes);
        bytes.zeroize();
        Ok(kid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::jwe::{b64url_encode, encrypt_aes256_gcm, encrypt_rsa_oaep};
    use crate::crypto::secret_key::SecretKey;
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};

    #[test]
    fn unlocks_master_keyset_and_vault_key() {
        let sk = SecretKey::generate();
        let auk = AccountUnlockKey::new("test@example.com", "correct-horse-battery", sk);

        // Generate RSA keypair (2048-bit to fit B5 SymmetricJwk JSON in RSA-OAEP)
        let mut rng = rand::rngs::SysRng;
        let pri = PrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = pri.to_public_key();

        let pri_jwk = RsaPrivateJwk {
            kty: "RSA".into(),
            kid: "master-ks-uuid".into(),
            n: b64url_encode(&pri.n().to_be_bytes_trimmed_vartime()),
            e: b64url_encode(&pri.e().to_be_bytes_trimmed_vartime()),
            d: b64url_encode(&pri.d().to_be_bytes_trimmed_vartime()),
            p: b64url_encode(&pri.primes()[0].to_be_bytes_trimmed_vartime()),
            q: b64url_encode(&pri.primes()[1].to_be_bytes_trimmed_vartime()),
            dp: None,
            dq: None,
            qi: None,
        };

        let master_sym = [42u8; 32];
        let sym_jwk = SymmetricJwk {
            kty: "oct".into(),
            k: b64url_encode(&master_sym),
            kid: "master-ks-uuid".into(),
            alg: Some("A256GCM".into()),
        };

        let salt = b"0123456789abcdef0123456789abcdef";
        let derived = auk.derive(salt, 1000).unwrap();
        let enc_sym = encrypt_aes256_gcm(
            &derived.0,
            "mp",
            "b5+jwk+json",
            &serde_json::to_vec(&sym_jwk).unwrap(),
        )
        .unwrap();
        let enc_pri = encrypt_aes256_gcm(
            &master_sym,
            "master-ks-uuid",
            "b5+jwk+json",
            &serde_json::to_vec(&pri_jwk).unwrap(),
        )
        .unwrap();

        let ks = KeysetResponse {
            uuid: "master-ks-uuid".into(),
            encrypted_by: "mp".into(),
            enc_sym_key: EncryptedKeyVariant::Password(PasswordEncryptedKey {
                kid: enc_sym.kid,
                enc: enc_sym.enc,
                cty: enc_sym.cty,
                iv: enc_sym.iv,
                data: enc_sym.data,
                alg: "PBES2g-HS256".into(),
                p2c: 1000,
                p2s: b64url_encode(salt),
            }),
            enc_pri_key: enc_pri,
        };

        let mut keyring = Keyring::unlock_keysets(&auk, &[ks]).unwrap();
        assert!(keyring.has_sym("master-ks-uuid"));
        assert!(keyring.has_pri("master-ks-uuid"));

        // Vault key sealed to master RSA public key
        let vault_sym = [99u8; 32];
        let vault_jwk = SymmetricJwk {
            kty: "oct".into(),
            k: b64url_encode(&vault_sym),
            kid: "vault-1-uuid".into(),
            alg: Some("A256GCM".into()),
        };
        let enc_vk = encrypt_rsa_oaep(
            &pub_key,
            "master-ks-uuid",
            "RSA-OAEP",
            "b5+jwk+json",
            &serde_json::to_vec(&vault_jwk).unwrap(),
        )
        .unwrap();

        let vkid = keyring.unlock_vault_key(&enc_vk).unwrap();
        assert_eq!(vkid, "vault-1-uuid");
        assert!(keyring.has_sym("vault-1-uuid"));
    }
}
