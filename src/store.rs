use crate::crypto::auk::AccountUnlockKey;
use crate::crypto::jwe::{
    PasswordEncryptedKey, RsaPrivateJwk, SymmetricJwk, b64url_encode, encrypt_aes256_gcm,
    encrypt_rsa_oaep,
};
use crate::crypto::keyset::{EncryptedKeyVariant, KeysetResponse};
use crate::crypto::secret_key::SecretKey;
use crate::error::Result;
use crate::protocol::b5::{EncryptedItem, VaultAccess, VaultAttrs, VaultInfo};
use rand::RngCore;
use rsa::RsaPrivateKey;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;
use zeroize::Zeroize;

/// Self-hosted encrypted B5 vault snapshot stored on disk.
/// Everything inside is encrypted using 1Password's real 2SKD + RSA-OAEP + AES-256-GCM hierarchy.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedSnapshot {
    pub version: u32,
    pub email: String,
    pub account_id: String,
    pub keysets: Vec<KeysetResponse>,
    pub vaults: Vec<VaultInfo>,
    pub items: Vec<EncryptedItem>,
}

impl EncryptedSnapshot {
    pub fn load(path: &Path) -> Result<Self> {
        let data = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&data)?)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_string_pretty(self)?;
        std::fs::write(path, data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Create a cryptographically real B5-encrypted local vault snapshot for self-hosted usage/testing.
    pub fn create_demo(
        email: &str,
        password: &str,
        secret_key: &SecretKey,
        iterations: u32,
    ) -> Result<Self> {
        let auk = AccountUnlockKey::new(email, password, secret_key.clone());
        let mut rng = rand::thread_rng();

        let master_ks_uuid = uuid::Uuid::new_v4().to_string();
        let pri = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|e| crate::error::OpError::Crypto(format!("RSA keygen failed: {e}")))?;
        let pub_key = pri.to_public_key();

        let pri_jwk = RsaPrivateJwk {
            kty: "RSA".into(),
            kid: master_ks_uuid.clone(),
            n: b64url_encode(&pri.n().to_bytes_be()),
            e: b64url_encode(&pri.e().to_bytes_be()),
            d: b64url_encode(&pri.d().to_bytes_be()),
            p: b64url_encode(&pri.primes()[0].to_bytes_be()),
            q: b64url_encode(&pri.primes()[1].to_bytes_be()),
            dp: None,
            dq: None,
            qi: None,
        };

        let mut master_sym = [0u8; 32];
        rng.fill_bytes(&mut master_sym);
        let master_sym_jwk = SymmetricJwk {
            kty: "oct".into(),
            k: b64url_encode(&master_sym),
            kid: master_ks_uuid.clone(),
            alg: Some("A256GCM".into()),
        };

        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let derived = auk.derive(&salt, iterations)?;
        let enc_sym = encrypt_aes256_gcm(
            &derived.0,
            "mp",
            "b5+jwk+json",
            &serde_json::to_vec(&master_sym_jwk)?,
        )?;
        let enc_pri = encrypt_aes256_gcm(
            &master_sym,
            &master_ks_uuid,
            "b5+jwk+json",
            &serde_json::to_vec(&pri_jwk)?,
        )?;

        let master_keyset = KeysetResponse {
            uuid: master_ks_uuid.clone(),
            encrypted_by: "mp".into(),
            enc_sym_key: EncryptedKeyVariant::Password(PasswordEncryptedKey {
                kid: enc_sym.kid,
                enc: enc_sym.enc,
                cty: enc_sym.cty,
                iv: enc_sym.iv,
                data: enc_sym.data,
                alg: "PBES2g-HS256".into(),
                p2c: iterations,
                p2s: b64url_encode(&salt),
            }),
            enc_pri_key: enc_pri,
        };

        // Create a "Dev-Agents" vault
        let vault_uuid = uuid::Uuid::new_v4().to_string();
        let mut vault_key = [0u8; 32];
        rng.fill_bytes(&mut vault_key);
        let vault_jwk = SymmetricJwk {
            kty: "oct".into(),
            k: b64url_encode(&vault_key),
            kid: vault_uuid.clone(),
            alg: Some("A256GCM".into()),
        };

        let enc_vault_key = encrypt_rsa_oaep(
            &pub_key,
            &master_ks_uuid,
            "RSA-OAEP",
            "b5+jwk+json",
            &serde_json::to_vec(&vault_jwk)?,
        )?;
        let enc_attrs = encrypt_aes256_gcm(
            &vault_key,
            &vault_uuid,
            "b5+jwk+json",
            &serde_json::to_vec(&VaultAttrs {
                name: "Dev-Agents".into(),
                desc: "Self-hosted encrypted vault for local CLI & MCP agents".into(),
            })?,
        )?;

        let vault = VaultInfo {
            uuid: vault_uuid.clone(),
            vault_type: "U".into(),
            enc_attrs,
            access: vec![VaultAccess {
                encrypted_by: master_ks_uuid,
                enc_vault_key,
            }],
        };

        // Sample encrypted item
        let item_uuid = uuid::Uuid::new_v4().to_string();
        let overview = json!({
            "title": "GitHub Personal Access Token",
            "url": "https://github.com",
            "tags": ["dev", "ci"]
        });
        let details = json!({
            "fields": [
                { "id": "username", "label": "username", "type": "STRING", "value": "octocat" },
                { "id": "token", "label": "credential", "type": "CONCEALED", "value": "ghp_demo_self_hosted_secret_token_12345" }
            ],
            "notesPlain": "Demo secret encrypted with 1Password B5 2SKD + RSA-OAEP + AES-256-GCM"
        });

        let item = EncryptedItem {
            uuid: item_uuid,
            vault_uuid: vault_uuid.clone(),
            category_uuid: "102".into(),
            enc_overview: encrypt_aes256_gcm(
                &vault_key,
                &vault_uuid,
                "b5+jwk+json",
                &serde_json::to_vec(&overview)?,
            )?,
            enc_details: encrypt_aes256_gcm(
                &vault_key,
                &vault_uuid,
                "b5+jwk+json",
                &serde_json::to_vec(&details)?,
            )?,
        };

        master_sym.zeroize();
        vault_key.zeroize();
        salt.zeroize();

        Ok(Self {
            version: 1,
            email: email.trim().to_lowercase(),
            account_id: secret_key.account_id.clone(),
            keysets: vec![master_keyset],
            vaults: vec![vault],
            items: vec![item],
        })
    }
}
