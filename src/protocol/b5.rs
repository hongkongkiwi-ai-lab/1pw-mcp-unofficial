use crate::crypto::auk::AccountUnlockKey;
use crate::crypto::jwe::{AsymEncryptedData, SymEncryptedData, b64_decode, encrypt_aes256_gcm};
use crate::crypto::keyset::{Keyring, KeysetResponse};
use crate::crypto::mac::SessionKeys;
use crate::crypto::srp::{SrpClient, from_hex};
use crate::error::{OpError, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultAccess {
    pub encrypted_by: String,
    pub enc_vault_key: AsymEncryptedData,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultInfo {
    pub uuid: String,
    #[serde(rename = "type", default)]
    pub vault_type: String,
    pub enc_attrs: SymEncryptedData,
    pub access: Vec<VaultAccess>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedItem {
    pub uuid: String,
    pub vault_uuid: String,
    #[serde(default)]
    pub category_uuid: String,
    pub enc_overview: SymEncryptedData,
    pub enc_details: SymEncryptedData,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultAttrs {
    pub name: String,
    #[serde(default)]
    pub desc: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecryptedVault {
    pub uuid: String,
    pub vault_type: String,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecryptedItem {
    pub uuid: String,
    pub vault_uuid: String,
    pub category_uuid: String,
    pub title: String,
    pub overview: Value,
    pub details: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartSessionResponse {
    #[serde(alias = "sessionID", alias = "sessionId")]
    session_id: String,
    #[serde(default)]
    user_auth: Option<UserAuthParams>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserAuthParams {
    salt: String,
    iterations: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyAuthRequest {
    session_id: String,
    user_a: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_verify_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyAuthResponse {
    #[serde(alias = "serverB")]
    server_b: String,
    #[serde(default)]
    server_verify_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountResponse {
    pub keysets: Vec<KeysetResponse>,
    pub vaults: Vec<VaultInfo>,
}

/// Unofficial 1Password B5 HTTP client (SRP-g-4096 + `X-AgileBits-Session-ID` + `X-AgileBits-MAC`).
pub struct B5Client {
    base_url: String,
    http: Client,
    session: Option<SessionKeys>,
}

impl B5Client {
    pub fn new(base_url: impl Into<String>) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        Self {
            base_url,
            http: Client::builder()
                .user_agent("password-manager-mcp/0.4.0")
                .min_tls_version(reqwest::tls::Version::TLS_1_2)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
                .expect("reqwest client"),
            session: None,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Authenticate with a 1Password B5 server using 2SKD + SRP-g-4096.
    pub async fn authenticate(&mut self, auk: &AccountUnlockKey) -> Result<()> {
        let encoded_email = percent_encode_segment(auk.email());
        let start_path = format!(
            "/api/v2/auth/{}/{}",
            encoded_email,
            auk.secret_key().account_id
        );
        let start_url = format!("{}{}", self.base_url, start_path);

        let start_resp: StartSessionResponse = self
            .http
            .post(&start_url)
            .json(&serde_json::json!({
                "email": auk.email(),
                "accountKeyId": auk.secret_key().account_id,
                "deviceUuid": uuid::Uuid::new_v4().to_string(),
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let auth = start_resp.user_auth.ok_or_else(|| {
            OpError::Protocol("server did not return userAuth SRP parameters".into())
        })?;

        let salt = b64_decode(&auth.salt)?;
        let srp_x = auk.derive(&salt, auth.iterations)?;
        let mut srp = SrpClient::new(&srp_x.0, true);

        let verify_path = "/api/v1/auth/verify";
        let verify_url = format!("{}{}", self.base_url, verify_path);
        let verify_req = VerifyAuthRequest {
            session_id: start_resp.session_id.clone(),
            user_a: srp.ephemeral_public_a_hex(),
            client_verify_hash: None,
        };

        let verify_resp: VerifyAuthResponse = self
            .http
            .post(&verify_url)
            .header("X-AgileBits-Session-ID", &start_resp.session_id)
            .json(&verify_req)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let b = from_hex(&verify_resp.server_b)?;
        let srp_k = srp.process_server_b(b)?;

        // Derive session keys for `X-AgileBits-MAC` & encrypted transport
        let session_keys = SessionKeys::from_srp_key(start_resp.session_id.clone(), &srp_k)?;

        // Send client proof if server requested verification
        if let Some(ref srv_hash) = verify_resp.server_verify_hash {
            let srv_bytes = b64_decode(srv_hash)?;
            if !srp.verify_server_proof(&salt, auk.email(), &srv_bytes)? {
                return Err(OpError::Srp("server proof verification failed".into()));
            }
            let m = srp.compute_m(&salt, auk.email())?;
            let client_proof = srp.compute_client_proof(&m)?;
            let enc_proof = encrypt_aes256_gcm(
                &session_keys.enc_key,
                &session_keys.session_id,
                "b5+jwk+json",
                &client_proof,
            )?;
            let body = serde_json::to_vec(&enc_proof)?;
            let (_, mac_hdr) = session_keys.sign_request("POST", verify_path, &body)?;
            self.http
                .post(&verify_url)
                .header("X-AgileBits-Session-ID", &session_keys.session_id)
                .header("X-AgileBits-MAC", mac_hdr)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await?
                .error_for_status()?;
        }

        self.session = Some(session_keys);
        Ok(())
    }

    /// Fetch account keysets and vault descriptors using signed `X-AgileBits-MAC` request.
    pub async fn fetch_account(&self) -> Result<AccountResponse> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| OpError::Unauthorized("not authenticated".into()))?;
        let path = "/api/v1/account";
        let (_, mac_hdr) = session.sign_request("GET", path, b"")?;
        let url = format!("{}{}", self.base_url, path);

        let resp = self
            .http
            .get(&url)
            .header("X-AgileBits-Session-ID", &session.session_id)
            .header("X-AgileBits-MAC", mac_hdr)
            .send()
            .await?
            .error_for_status()?
            .json::<AccountResponse>()
            .await?;
        Ok(resp)
    }

    /// Fetch encrypted items for a vault.
    pub async fn fetch_vault_items(&self, vault_uuid: &str) -> Result<Vec<EncryptedItem>> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| OpError::Unauthorized("not authenticated".into()))?;
        let path = format!("/api/v1/vault/{vault_uuid}/items");
        let (_, mac_hdr) = session.sign_request("GET", &path, b"")?;
        let url = format!("{}{}", self.base_url, path);

        let resp = self
            .http
            .get(&url)
            .header("X-AgileBits-Session-ID", &session.session_id)
            .header("X-AgileBits-MAC", mac_hdr)
            .send()
            .await?
            .error_for_status()?
            .json::<Vec<EncryptedItem>>()
            .await?;
        Ok(resp)
    }
}

/// Decrypt a `VaultInfo` using an unlocked `Keyring` (installing its vault key into the keyring).
pub fn decrypt_vault(keyring: &mut Keyring, vault: &VaultInfo) -> Result<DecryptedVault> {
    let mut unlocked = false;
    for access in &vault.access {
        if keyring.has_pri(&access.enc_vault_key.kid) {
            keyring.unlock_vault_key(&access.enc_vault_key)?;
            unlocked = true;
            break;
        }
    }
    if !unlocked && !keyring.has_sym(&vault.enc_attrs.kid) {
        return Err(OpError::Keyset(format!(
            "no keyset can open vault {}",
            vault.uuid
        )));
    }

    let attrs_bytes = keyring.decrypt_sym(&vault.enc_attrs)?;
    let attrs: VaultAttrs = serde_json::from_slice(&attrs_bytes)?;
    Ok(DecryptedVault {
        uuid: vault.uuid.clone(),
        vault_type: vault.vault_type.clone(),
        name: attrs.name,
        description: attrs.desc,
        account: None,
        provider: Some("1password".to_string()),
    })
}

/// Decrypt an `EncryptedItem` using an unlocked `Keyring`.
pub fn decrypt_item(keyring: &Keyring, item: &EncryptedItem) -> Result<DecryptedItem> {
    let overview_bytes = Zeroizing::new(keyring.decrypt_sym(&item.enc_overview)?);
    let details_bytes = Zeroizing::new(keyring.decrypt_sym(&item.enc_details)?);
    let overview: Value = serde_json::from_slice(&overview_bytes)?;
    let details: Value = serde_json::from_slice(&details_bytes)?;

    let title = overview
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or(&item.uuid)
        .to_string();

    Ok(DecryptedItem {
        uuid: item.uuid.clone(),
        vault_uuid: item.vault_uuid.clone(),
        category_uuid: item.category_uuid.clone(),
        title,
        overview,
        details,
        account: None,
        provider: Some("1password".to_string()),
    })
}

fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}
