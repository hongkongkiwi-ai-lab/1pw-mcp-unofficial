use crate::crypto::auk::AccountUnlockKey;
use crate::crypto::jwe::{
    PasswordEncryptedKey, RsaPrivateJwk, SymmetricJwk, b64url_encode, encrypt_aes256_gcm,
    encrypt_rsa_oaep,
};
use crate::crypto::keyset::{EncryptedKeyVariant, KeysetResponse};
use crate::crypto::secret_key::SecretKey;
use crate::error::Result;
use crate::protocol::b5::{EncryptedItem, VaultAccess, VaultAttrs, VaultInfo};
use rand::Rng;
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
        use std::io::Write;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_string_pretty(self)?;
        // Atomic write via sibling temp file created with 0600 permissions from birth (eliminates 0644 TOCTOU window)
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("snapshot"),
            uuid::Uuid::new_v4()
        );
        let tmp_path = path.with_file_name(tmp_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let write_res = (|| -> std::io::Result<()> {
            let mut f = opts.open(&tmp_path)?;
            f.write_all(data.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        std::fs::rename(&tmp_path, path)?;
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
        let mut rng = rand::rng();

        let master_ks_uuid = uuid::Uuid::new_v4().to_string();
        let pri = rsa::PrivateKey::new(&mut rand::rngs::SysRng, 2048)
            .map_err(|e| crate::error::OpError::Crypto(format!("RSA keygen failed: {e}")))?;
        let pub_key = pri.to_public_key();

        let pri_jwk = RsaPrivateJwk {
            kty: "RSA".into(),
            kid: master_ks_uuid.clone(),
            n: b64url_encode(&pri.n().to_be_bytes_trimmed_vartime()),
            e: b64url_encode(&pri.e().to_be_bytes_trimmed_vartime()),
            d: b64url_encode(&pri.d().to_be_bytes_trimmed_vartime()),
            p: b64url_encode(&pri.primes()[0].to_be_bytes_trimmed_vartime()),
            q: b64url_encode(&pri.primes()[1].to_be_bytes_trimmed_vartime()),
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
                { "id": "token", "label": "credential", "type": "CONCEALED", "value": "ghp_demo_self_hosted_secret_token_12345" },
                { "id": "otp", "label": "one-time password", "type": "OTP", "value": "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&digits=6&period=30" }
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

        // Sample Secure Note (category 003)
        let note_overview = json!({
            "title": "Dev Runbook Note",
            "tags": ["dev", "notes"]
        });
        let note_details = json!({
            "fields": [],
            "notesPlain": "Deploy checklist: run cargo test, verify audit log, rotate staging token."
        });
        let note_item = EncryptedItem {
            uuid: uuid::Uuid::new_v4().to_string(),
            vault_uuid: vault_uuid.clone(),
            category_uuid: "003".into(),
            enc_overview: encrypt_aes256_gcm(
                &vault_key,
                &vault_uuid,
                "b5+jwk+json",
                &serde_json::to_vec(&note_overview)?,
            )?,
            enc_details: encrypt_aes256_gcm(
                &vault_key,
                &vault_uuid,
                "b5+jwk+json",
                &serde_json::to_vec(&note_details)?,
            )?,
        };

        // Sample SSH Key (category 114)
        let ssh_overview = json!({
            "title": "Dev SSH Key",
            "tags": ["dev", "ssh"]
        });
        let ssh_details = json!({
            "fields": [
                { "id": "public_key", "label": "public key", "type": "STRING", "value": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoPublicKeyForLocalTestingOnly dev@example.com" },
                { "id": "private_key", "label": "private key", "type": "CONCEALED", "value": "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO_PRIVATE_KEY_MATERIAL\n-----END OPENSSH PRIVATE KEY-----" },
                { "id": "fingerprint", "label": "fingerprint", "type": "STRING", "value": "SHA256:demoFingerprintForLocalTesting123456" },
                { "id": "key_type", "label": "key type", "type": "STRING", "value": "ed25519" }
            ],
            "notesPlain": "Demo ed25519 SSH key for local agent testing"
        });
        let ssh_item = EncryptedItem {
            uuid: uuid::Uuid::new_v4().to_string(),
            vault_uuid: vault_uuid.clone(),
            category_uuid: "114".into(),
            enc_overview: encrypt_aes256_gcm(
                &vault_key,
                &vault_uuid,
                "b5+jwk+json",
                &serde_json::to_vec(&ssh_overview)?,
            )?,
            enc_details: encrypt_aes256_gcm(
                &vault_key,
                &vault_uuid,
                "b5+jwk+json",
                &serde_json::to_vec(&ssh_details)?,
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
            items: vec![item, note_item, ssh_item],
        })
    }
}

/// Atomically write bytes with 0600 permissions (temp file created from birth with 0600).
/// `create_new` + rename is symlink-safe and leaves no 0644 window; `fsync` before rename
/// guarantees the content is on disk when the final path appears.
pub fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            crate::error::OpError::Protocol(format!("failed to create {}: {e}", parent.display()))
        })?;
    }
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("out"),
        uuid::Uuid::new_v4().simple()
    ));
    // Temp filenames include a fresh UUID so create_new collisions are practically
    // impossible; if exclusive creation still fails (pre-existing file), leave that
    // file untouched — this invocation does not own it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut created = false;
        let write_result = (|| -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            created = true;
            f.write_all(bytes)?;
            f.sync_all()
        })();
        if let Err(e) = write_result {
            if created {
                let _ = std::fs::remove_file(&tmp);
            }
            return Err(crate::error::OpError::Protocol(format!(
                "failed to write temp file: {e}"
            )));
        }
    }
    #[cfg(not(unix))]
    {
        // Exclusive creation (no clobber); Windows ACLs inherit the parent dir's user
        // permissions, which is the best available without the windows-rs ACL APIs.
        let mut created = false;
        let write_result = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            created = true;
            f.write_all(bytes)
        })();
        if let Err(e) = write_result {
            if created {
                let _ = std::fs::remove_file(&tmp);
            }
            return Err(crate::error::OpError::Protocol(format!(
                "failed to write temp file: {e}"
            )));
        }
    }
    // Never leave a plaintext temp file behind on a failed finalize.
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(crate::error::OpError::Protocol(format!(
            "failed to finalize {}: {e}",
            path.display()
        )));
    }
    Ok(())
}
