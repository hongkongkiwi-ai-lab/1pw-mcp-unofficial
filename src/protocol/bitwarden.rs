use crate::crypto::bitwarden::{
    BitwardenKdfParams, BitwardenSymKey, DEFAULT_BW_PBKDF2_ITERATIONS, decrypt_cipher_string,
    decrypt_private_key, decrypt_rsa_cipher_string, derive_master_key, derive_master_password_hash,
    encrypt_cipher_string, stretch_key,
};
use crate::error::{OpError, Result};
use crate::protocol::b5::{DecryptedItem, DecryptedVault};
use reqwest::Client;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

/// Resolved Bitwarden cloud (US/EU) or self-hosted / Vaultwarden endpoints.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BitwardenEndpoints {
    pub server_url: String,
    pub identity_url: String,
    pub api_url: String,
}

impl BitwardenEndpoints {
    pub fn resolve(
        server_url: Option<&str>,
        identity_url: Option<&str>,
        api_url: Option<&str>,
    ) -> Self {
        let base = server_url
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://vault.bitwarden.com".to_string());
        let lower = base.to_ascii_lowercase();
        let (default_identity, default_api) =
            if lower == "https://vault.bitwarden.com" || lower == "https://bitwarden.com" {
                (
                    "https://identity.bitwarden.com".to_string(),
                    "https://api.bitwarden.com".to_string(),
                )
            } else if lower == "https://vault.bitwarden.eu" || lower == "https://bitwarden.eu" {
                (
                    "https://identity.bitwarden.eu".to_string(),
                    "https://api.bitwarden.eu".to_string(),
                )
            } else {
                // Self-hosted Bitwarden / Vaultwarden standard reverse-proxy layout
                (format!("{base}/identity"), format!("{base}/api"))
            };
        Self {
            server_url: base,
            identity_url: identity_url
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(default_identity),
            api_url: api_url
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(default_api),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenOrgRef {
    pub id: String,
    pub name: String,
    pub key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenProfile {
    pub id: String,
    pub email: String,
    pub key: String,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub organizations: Vec<BitwardenOrgRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenFolder {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenCipher {
    pub id: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub login: Option<Value>,
    #[serde(default)]
    pub card: Option<Value>,
    #[serde(default)]
    pub identity: Option<Value>,
    #[serde(default)]
    pub ssh_key: Option<Value>,
    #[serde(default)]
    pub fields: Vec<Value>,
    #[serde(default)]
    pub password_history: Vec<Value>,
    #[serde(default)]
    pub collection_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenSyncResponse {
    pub profile: BitwardenProfile,
    #[serde(default)]
    pub folders: Vec<BitwardenFolder>,
    #[serde(default)]
    pub ciphers: Vec<BitwardenCipher>,
}

/// Encrypted local Bitwarden snapshot stored on disk (zero plaintext secrets).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenSnapshot {
    pub version: u32,
    pub server_url: String,
    pub email: String,
    pub kdf: BitwardenKdfParams,
    pub profile: BitwardenProfile,
    #[serde(default)]
    pub folders: Vec<BitwardenFolder>,
    #[serde(default)]
    pub ciphers: Vec<BitwardenCipher>,
}

/// Unlocked Bitwarden keyring (user key + optional RSA key + unwrapped organization keys).
pub struct BitwardenKeyring {
    pub user_key: BitwardenSymKey,
    pub private_key: Option<RsaPrivateKey>,
    pub org_keys: HashMap<String, BitwardenSymKey>,
}

impl BitwardenKeyring {
    pub fn key_for_org(&self, org_id: Option<&str>) -> &BitwardenSymKey {
        org_id
            .and_then(|id| self.org_keys.get(id))
            .unwrap_or(&self.user_key)
    }
}

impl BitwardenSnapshot {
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
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("bw-snapshot"),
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

    pub fn unlock(&self, password: &str) -> Result<BitwardenKeyring> {
        let mk = derive_master_key(&self.email, password, &self.kdf)?;
        let stretched = stretch_key(&mk)?;
        let user_key_bytes = decrypt_cipher_string(&stretched, &self.profile.key)?;
        let user_key = BitwardenSymKey::from_bytes(&user_key_bytes)?;
        let private_key = match self.profile.private_key.as_deref() {
            Some(enc_pri) if !enc_pri.is_empty() => match decrypt_private_key(&user_key, enc_pri) {
                Ok(pk) => Some(pk),
                Err(e) => {
                    tracing::warn!(error = %e, "failed to decrypt Bitwarden private key");
                    None
                }
            },
            _ => None,
        };
        let mut org_keys = HashMap::new();
        if let Some(ref pk) = private_key {
            for org in &self.profile.organizations {
                match decrypt_rsa_cipher_string(pk, &org.key)
                    .and_then(|b| BitwardenSymKey::from_bytes(&b))
                {
                    Ok(k) => {
                        org_keys.insert(org.id.clone(), k);
                    }
                    Err(e) => {
                        tracing::warn!(org = %org.name, error = %e, "skipping undecryptable org key");
                    }
                }
            }
        }
        Ok(BitwardenKeyring {
            user_key,
            private_key,
            org_keys,
        })
    }

    pub fn decrypt_all(
        &self,
        keyring: &BitwardenKeyring,
        account_name: &str,
    ) -> Result<(Vec<DecryptedVault>, Vec<DecryptedItem>)> {
        let mut vaults = Vec::new();
        let no_folder_uuid = "bw-no-folder".to_string();
        for f in &self.folders {
            let name = dec_str(&keyring.user_key, &f.name).unwrap_or_else(|_| f.id.clone());
            vaults.push(DecryptedVault {
                uuid: f.id.clone(),
                vault_type: "bw-folder".into(),
                name,
                description: format!("Bitwarden folder ({})", self.server_url),
                account: Some(account_name.to_string()),
                provider: Some("bitwarden".to_string()),
            });
        }
        let mut has_unfoldered = false;
        let mut items = Vec::new();
        for c in &self.ciphers {
            let key = keyring.key_for_org(c.organization_id.as_deref());
            let title = match dec_str(key, &c.name) {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(cipher = %c.id, error = %e, "skipping undecryptable Bitwarden cipher");
                    continue;
                }
            };
            let vault_uuid = match c.folder_id.as_deref() {
                Some(fid) if !fid.is_empty() && vaults.iter().any(|v| v.uuid == fid) => {
                    fid.to_string()
                }
                _ => {
                    has_unfoldered = true;
                    no_folder_uuid.clone()
                }
            };
            let item = decrypt_cipher_to_item(c, key, title, vault_uuid, account_name);
            items.push(item);
        }
        if has_unfoldered || vaults.is_empty() {
            vaults.push(DecryptedVault {
                uuid: no_folder_uuid,
                vault_type: "bw-folder".into(),
                name: "No Folder".into(),
                description: format!("Bitwarden ungrouped items ({})", self.server_url),
                account: Some(account_name.to_string()),
                provider: Some("bitwarden".to_string()),
            });
        }
        Ok((vaults, items))
    }

    /// Create a cryptographically real Bitwarden-encrypted demo snapshot for offline testing.
    pub fn create_demo(
        email: &str,
        password: &str,
        iterations: u32,
        server_url: &str,
    ) -> Result<Self> {
        let kdf = BitwardenKdfParams {
            kdf: 0,
            kdf_iterations: if iterations == 0 {
                DEFAULT_BW_PBKDF2_ITERATIONS
            } else {
                iterations
            },
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let mk = derive_master_key(email, password, &kdf)?;
        let stretched = stretch_key(&mk)?;
        let user_key = BitwardenSymKey::random();
        let enc_user_key = encrypt_cipher_string(&stretched, &*user_key.to_bytes())?;

        let folder_id = uuid::Uuid::new_v4().to_string();
        let folder = BitwardenFolder {
            id: folder_id.clone(),
            name: encrypt_cipher_string(&user_key, b"Dev-Agents")?,
        };

        let login_cipher = BitwardenCipher {
            id: uuid::Uuid::new_v4().to_string(),
            organization_id: None,
            folder_id: Some(folder_id.clone()),
            cipher_type: 1,
            name: encrypt_cipher_string(&user_key, b"GitLab Self-Hosted")?,
            notes: Some(encrypt_cipher_string(
                &user_key,
                b"Demo Bitwarden login encrypted with AES-256-CBC + HMAC-SHA256",
            )?),
            login: Some(json!({
                "username": encrypt_cipher_string(&user_key, b"ci-bot")?,
                "password": encrypt_cipher_string(&user_key, b"bw_demo_self_hosted_secret_45678")?,
                "totp": encrypt_cipher_string(&user_key, b"otpauth://totp/GitLab:ci-bot?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitLab&digits=6&period=30")?,
                "uris": [{
                    "uri": encrypt_cipher_string(&user_key, b"https://gitlab.example.local")?
                }]
            })),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![json!({
                "name": encrypt_cipher_string(&user_key, b"api_token")?,
                "value": encrypt_cipher_string(&user_key, b"glpat-demo-bw-token-987654")?,
                "type": 1
            })],
            password_history: vec![],
            collection_ids: vec![],
        };

        let note_cipher = BitwardenCipher {
            id: uuid::Uuid::new_v4().to_string(),
            organization_id: None,
            folder_id: Some(folder_id),
            cipher_type: 2,
            name: encrypt_cipher_string(&user_key, b"Bitwarden Ops Notes")?,
            notes: Some(encrypt_cipher_string(
                &user_key,
                b"Remember to rotate staging Vaultwarden API keys quarterly.",
            )?),
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![],
            password_history: vec![],
            collection_ids: vec![],
        };

        Ok(Self {
            version: 1,
            server_url: server_url.to_string(),
            email: email.to_string(),
            kdf,
            profile: BitwardenProfile {
                id: uuid::Uuid::new_v4().to_string(),
                email: email.to_string(),
                key: enc_user_key,
                private_key: None,
                organizations: vec![],
            },
            folders: vec![folder],
            ciphers: vec![login_cipher, note_cipher],
        })
    }
}

fn dec_str(key: &BitwardenSymKey, cs: &str) -> Result<String> {
    let bytes = decrypt_cipher_string(key, cs)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn dec_opt(key: &BitwardenSymKey, v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .and_then(|s| dec_str(key, s).ok())
}

fn bw_type_to_category(t: u8) -> &'static str {
    match t {
        1 => "001", // Login
        2 => "003", // Secure Note
        3 => "002", // Credit Card
        4 => "004", // Identity
        5 => "114", // SSH Key
        _ => "102", // API Credential / generic
    }
}

fn decrypt_cipher_to_item(
    c: &BitwardenCipher,
    key: &BitwardenSymKey,
    title: String,
    vault_uuid: String,
    account_name: &str,
) -> DecryptedItem {
    let mut fields = Vec::new();
    let mut urls = Vec::new();

    if let Some(ref login) = c.login {
        if let Some(u) = dec_opt(key, login.get("username")) {
            fields.push(json!({
                "id": "username",
                "label": "username",
                "type": "STRING",
                "value": u
            }));
        }
        if let Some(p) = dec_opt(key, login.get("password")) {
            fields.push(json!({
                "id": "password",
                "label": "password",
                "type": "CONCEALED",
                "value": p
            }));
        }
        if let Some(t) = dec_opt(key, login.get("totp")) {
            fields.push(json!({
                "id": "one-time password",
                "label": "one-time password",
                "type": "OTP",
                "value": t
            }));
        }
        if let Some(arr) = login.get("uris").and_then(|v| v.as_array()) {
            for u in arr {
                if let Some(url) = dec_opt(key, u.get("uri")) {
                    urls.push(json!({ "href": url }));
                }
            }
        }
    }

    if let Some(ref ssh) = c.ssh_key {
        if let Some(pk) = dec_opt(key, ssh.get("privateKey")) {
            fields.push(json!({
                "id": "private_key",
                "label": "private_key",
                "type": "CONCEALED",
                "value": pk
            }));
        }
        if let Some(pubk) = dec_opt(key, ssh.get("publicKey")) {
            fields.push(json!({
                "id": "public_key",
                "label": "public_key",
                "type": "STRING",
                "value": pubk
            }));
        }
        if let Some(fp) = dec_opt(key, ssh.get("keyFingerprint")) {
            fields.push(json!({
                "id": "fingerprint",
                "label": "fingerprint",
                "type": "STRING",
                "value": fp
            }));
        }
    }

    for f in &c.fields {
        let name = dec_opt(key, f.get("name")).unwrap_or_default();
        let value = dec_opt(key, f.get("value")).unwrap_or_default();
        let ftype = match f.get("type").and_then(|v| v.as_u64()).unwrap_or(0) {
            1 => "CONCEALED",
            2 => "BOOLEAN",
            _ => "STRING",
        };
        if !name.is_empty() {
            fields.push(json!({
                "id": name,
                "label": name,
                "type": ftype,
                "value": value
            }));
        }
    }

    let notes = c
        .notes
        .as_deref()
        .and_then(|n| dec_str(key, n).ok())
        .unwrap_or_default();

    let mut history = Vec::new();
    for h in &c.password_history {
        if let Some(p) = dec_opt(key, h.get("password")) {
            history.push(json!({
                "value": p,
                "time": h.get("lastUsedDate").and_then(|v| v.as_str()).unwrap_or("")
            }));
        }
    }

    let overview = json!({
        "title": title,
        "tags": ["bitwarden"],
        "urls": urls,
    });
    let details = json!({
        "fields": fields,
        "notesPlain": notes,
        "passwordHistory": history,
    });

    DecryptedItem {
        uuid: c.id.clone(),
        vault_uuid,
        category_uuid: bw_type_to_category(c.cipher_type).to_string(),
        title,
        overview,
        details,
        account: Some(account_name.to_string()),
        provider: Some("bitwarden".to_string()),
    }
}

/// Official Bitwarden Cloud (US/EU) and Self-Hosted / Vaultwarden HTTP client.
pub struct BitwardenClient {
    endpoints: BitwardenEndpoints,
    http: Client,
    access_token: Option<Zeroizing<String>>,
}

impl BitwardenClient {
    pub fn new(endpoints: BitwardenEndpoints) -> Self {
        Self {
            endpoints,
            http: Client::builder()
                .user_agent("password-manager-mcp/0.4.0")
                .min_tls_version(reqwest::tls::Version::TLS_1_2)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
                .expect("failed to build Bitwarden HTTP client"),
            access_token: None,
        }
    }

    pub fn endpoints(&self) -> &BitwardenEndpoints {
        &self.endpoints
    }

    pub async fn prelogin(&self, email: &str) -> Result<BitwardenKdfParams> {
        let url = format!("{}/accounts/prelogin", self.endpoints.identity_url);
        let resp = self
            .http
            .post(&url)
            .json(&json!({ "email": email.trim().to_lowercase() }))
            .send()
            .await?
            .error_for_status()?;
        Ok(resp.json::<BitwardenKdfParams>().await?)
    }

    pub async fn login_password(
        &mut self,
        email: &str,
        password: &str,
        kdf: &BitwardenKdfParams,
        device_id: &str,
        two_factor_provider: Option<&str>,
        two_factor_token: Option<&str>,
    ) -> Result<()> {
        let mk = derive_master_key(email, password, kdf)?;
        let hash = derive_master_password_hash(&mk, password);
        let mut form = vec![
            ("grant_type", "password".to_string()),
            ("username", email.trim().to_lowercase()),
            ("password", hash),
            ("scope", "api offline_access".to_string()),
            ("client_id", "cli".to_string()),
            ("deviceType", "14".to_string()),
            ("deviceIdentifier", device_id.to_string()),
            ("deviceName", "password-manager-mcp".to_string()),
        ];
        if let (Some(prov), Some(tok)) = (two_factor_provider, two_factor_token) {
            form.push(("twoFactorProvider", prov.to_string()));
            form.push(("twoFactorToken", tok.to_string()));
            form.push(("twoFactorRemember", "0".to_string()));
        }
        let url = format!("{}/connect/token", self.endpoints.identity_url);
        let resp = self.http.post(&url).form(&form).send().await?;
        let status = resp.status();
        let body: Value = resp.json().await?;
        if !status.is_success() {
            let msg = body
                .get("error_description")
                .or_else(|| body.get("ErrorModel").and_then(|e| e.get("Message")))
                .and_then(|v| v.as_str())
                .unwrap_or("Bitwarden login failed");
            return Err(OpError::Unauthorized(msg.to_string()));
        }
        let token = body
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                OpError::Protocol("missing access_token in Bitwarden response".into())
            })?;
        self.access_token = Some(Zeroizing::new(token.to_string()));
        Ok(())
    }

    pub async fn login_api_key(
        &mut self,
        client_id: &str,
        client_secret: &str,
        device_id: &str,
    ) -> Result<()> {
        let form = vec![
            ("grant_type", "client_credentials".to_string()),
            ("scope", "api".to_string()),
            ("client_id", client_id.trim().to_string()),
            ("client_secret", client_secret.trim().to_string()),
            ("deviceType", "14".to_string()),
            ("deviceIdentifier", device_id.to_string()),
            ("deviceName", "password-manager-mcp".to_string()),
        ];
        let url = format!("{}/connect/token", self.endpoints.identity_url);
        let resp = self.http.post(&url).form(&form).send().await?;
        let status = resp.status();
        let body: Value = resp.json().await?;
        if !status.is_success() {
            return Err(OpError::Unauthorized(
                body.get("error_description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Bitwarden API key login failed")
                    .to_string(),
            ));
        }
        let token = body
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                OpError::Protocol("missing access_token in Bitwarden response".into())
            })?;
        self.access_token = Some(Zeroizing::new(token.to_string()));
        Ok(())
    }

    pub async fn sync(&self) -> Result<BitwardenSyncResponse> {
        let tok = self
            .access_token
            .as_ref()
            .ok_or_else(|| OpError::Unauthorized("Bitwarden client not authenticated".into()))?;
        let url = format!("{}/sync?excludeDomains=true", self.endpoints.api_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(tok.as_str())
            .send()
            .await?
            .error_for_status()?;
        Ok(resp.json::<BitwardenSyncResponse>().await?)
    }

    pub async fn sync_snapshot(
        &self,
        email: &str,
        kdf: BitwardenKdfParams,
    ) -> Result<BitwardenSnapshot> {
        let synced = self.sync().await?;
        Ok(BitwardenSnapshot {
            version: 1,
            server_url: self.endpoints.server_url.clone(),
            email: email.to_string(),
            kdf,
            profile: synced.profile,
            folders: synced.folders,
            ciphers: synced.ciphers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_official_eu_and_self_hosted_endpoints() {
        let us = BitwardenEndpoints::resolve(None, None, None);
        assert_eq!(us.identity_url, "https://identity.bitwarden.com");
        assert_eq!(us.api_url, "https://api.bitwarden.com");

        let eu = BitwardenEndpoints::resolve(Some("https://vault.bitwarden.eu/"), None, None);
        assert_eq!(eu.identity_url, "https://identity.bitwarden.eu");
        assert_eq!(eu.api_url, "https://api.bitwarden.eu");

        let sh = BitwardenEndpoints::resolve(Some("https://vw.home.lan/"), None, None);
        assert_eq!(sh.identity_url, "https://vw.home.lan/identity");
        assert_eq!(sh.api_url, "https://vw.home.lan/api");
    }

    #[test]
    fn demo_snapshot_unlocks_and_decrypts_items() {
        let snap = BitwardenSnapshot::create_demo(
            "demo@bitwarden.local",
            "hunter2-demo",
            1000,
            "https://vault.bitwarden.local",
        )
        .unwrap();
        let kr = snap.unlock("hunter2-demo").unwrap();
        let (vaults, items) = snap.decrypt_all(&kr, "personal-bw").unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].name, "Dev-Agents");
        assert_eq!(vaults[0].provider.as_deref(), Some("bitwarden"));
        assert_eq!(items.len(), 2);
        assert!(items.iter().any(|i| i.title == "GitLab Self-Hosted"));
    }
}
