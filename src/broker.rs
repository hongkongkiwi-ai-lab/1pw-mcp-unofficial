use crate::accounts::{AccountSummary, ProviderKind};
use crate::auth::sha256_hex;
use crate::crypto::auk::AccountUnlockKey;
use crate::crypto::keyset::Keyring;
use crate::error::{OpError, Result};
use crate::policy::{PolicyEngine, glob_match_ci};
use crate::protocol::b5::{
    B5Client, DecryptedItem, DecryptedVault, EncryptedItem, decrypt_item, decrypt_vault,
};
use crate::protocol::bitwarden::{BitwardenClient, BitwardenSnapshot};
use crate::store::EncryptedSnapshot;
use jiff::Timestamp;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroize;

/// Input specification for a field when creating a new item.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewFieldSpec {
    pub id: String,
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub concealed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct BrokerStatus {
    pub unlocked: bool,
    pub source: Option<String>,
    pub vault_count: usize,
    pub item_count: usize,
    pub expires_in_secs: Option<u64>,
    pub allowed_vaults: Vec<String>,
}

struct UnlockedState {
    source: String,
    account_name: String,
    provider: ProviderKind,
    keyring: Option<Keyring>,
    vaults: HashMap<String, DecryptedVault>,
    items: HashMap<String, DecryptedItem>,
    snapshot: Option<EncryptedSnapshot>,
    snapshot_path: Option<PathBuf>,
    expires_at: Option<Instant>,
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        self.source.zeroize();
        self.account_name.zeroize();
        for v in self.vaults.values_mut() {
            v.name.zeroize();
            v.description.zeroize();
        }
        for it in self.items.values_mut() {
            it.title.zeroize();
            zeroize_json_value(&mut it.overview);
            zeroize_json_value(&mut it.details);
        }
    }
}

/// Recursively zeroize all string values inside a `serde_json::Value` in-place.
pub fn zeroize_json_value(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(arr) => {
            for elem in arr.iter_mut() {
                zeroize_json_value(elem);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                zeroize_json_value(val);
            }
        }
        _ => {}
    }
}

/// Self-hosted in-memory multi-account secret broker supporting 1Password B5 and Bitwarden
/// (official cloud + self-hosted / Vaultwarden) with TTL, vault allowlist, and zeroize-on-lock.
#[derive(Clone)]
pub struct VaultBroker {
    inner: Arc<RwLock<Option<UnlockedState>>>,
    accounts: Arc<RwLock<HashMap<String, UnlockedState>>>,
    allowed_vaults: Arc<HashSet<String>>,
    allowed_vaults_lower: Arc<HashSet<String>>,
    session_ttl: Option<Duration>,
    policy: PolicyEngine,
}

impl VaultBroker {
    pub fn new(allowed_vaults: Vec<String>, session_ttl: Option<Duration>) -> Self {
        Self::with_policy(
            allowed_vaults,
            session_ttl,
            PolicyEngine::permissive_default(),
        )
    }

    pub fn with_policy(
        allowed_vaults: Vec<String>,
        session_ttl: Option<Duration>,
        policy: PolicyEngine,
    ) -> Self {
        let lower: HashSet<String> = allowed_vaults.iter().map(|v| v.to_lowercase()).collect();
        Self {
            inner: Arc::new(RwLock::new(None)),
            accounts: Arc::new(RwLock::new(HashMap::new())),
            allowed_vaults: Arc::new(allowed_vaults.into_iter().collect()),
            allowed_vaults_lower: Arc::new(lower),
            session_ttl,
            policy,
        }
    }

    pub fn policy(&self) -> &PolicyEngine {
        &self.policy
    }

    pub async fn unlock_from_snapshot(
        &self,
        auk: &AccountUnlockKey,
        snapshot: &EncryptedSnapshot,
        source_label: impl Into<String>,
    ) -> Result<BrokerStatus> {
        self.unlock_from_snapshot_with_path(auk, snapshot, source_label, None)
            .await
    }

    pub async fn unlock_from_snapshot_with_path(
        &self,
        auk: &AccountUnlockKey,
        snapshot: &EncryptedSnapshot,
        source_label: impl Into<String>,
        snapshot_path: Option<PathBuf>,
    ) -> Result<BrokerStatus> {
        let mut keyring = Keyring::unlock_keysets(auk, &snapshot.keysets)?;
        let mut vaults = HashMap::new();
        for v in &snapshot.vaults {
            match decrypt_vault(&mut keyring, v) {
                Ok(dv) => {
                    if self.is_vault_allowed(&dv) {
                        vaults.insert(dv.uuid.clone(), dv);
                    }
                }
                Err(e) => {
                    tracing::warn!(vault_uuid = %v.uuid, error = %e, "skipping undecryptable vault");
                }
            }
        }

        let mut items = HashMap::new();
        for it in &snapshot.items {
            if vaults.contains_key(&it.vault_uuid) {
                match decrypt_item(&keyring, it) {
                    Ok(di) => {
                        items.insert(di.uuid.clone(), di);
                    }
                    Err(e) => {
                        tracing::warn!(item_uuid = %it.uuid, vault_uuid = %it.vault_uuid, error = %e, "skipping undecryptable item");
                    }
                }
            }
        }

        let expires_at = self.session_ttl.map(|ttl| Instant::now() + ttl);
        let source_str = source_label.into();
        let account_name = "default".to_string();
        let unlocked = UnlockedState {
            source: source_str.clone(),
            account_name: account_name.clone(),
            provider: ProviderKind::OnePassword,
            keyring: Some(keyring),
            vaults,
            items,
            snapshot: Some(snapshot.clone()),
            snapshot_path,
            expires_at,
        };
        let mut guard = self.inner.write().await;
        *guard = Some(unlocked);
        drop(guard);
        Ok(self.status().await)
    }

    /// Unlock a named Bitwarden (official cloud or self-hosted / Vaultwarden) account from a snapshot file.
    pub async fn unlock_bitwarden_snapshot(
        &self,
        account_name: &str,
        email: &str,
        password: &str,
        snapshot: &BitwardenSnapshot,
        source_label: impl Into<String>,
    ) -> Result<AccountSummary> {
        let keyring = snapshot.unlock(password)?;
        let (vaults_vec, items_vec) = snapshot.decrypt_all(&keyring, account_name)?;
        let mut vaults = HashMap::new();
        for v in vaults_vec {
            if self.is_vault_allowed(&v) {
                vaults.insert(v.uuid.clone(), v);
            }
        }
        let mut items = HashMap::new();
        for it in items_vec {
            if vaults.contains_key(&it.vault_uuid) {
                items.insert(it.uuid.clone(), it);
            }
        }
        let expires_at = self.session_ttl.map(|ttl| Instant::now() + ttl);
        let source = source_label.into();
        let summary = AccountSummary {
            name: account_name.to_string(),
            provider: ProviderKind::Bitwarden.to_string(),
            unlocked: true,
            email: Some(email.to_string()),
            server_url: Some(snapshot.server_url.clone()),
            source: Some(source.clone()),
            vault_count: vaults.len(),
            item_count: items.len(),
            expires_in_secs: self.session_ttl.map(|d| d.as_secs()),
            is_default: false,
        };
        let state = UnlockedState {
            source,
            account_name: account_name.to_string(),
            provider: ProviderKind::Bitwarden,
            keyring: None,
            vaults,
            items,
            snapshot: None,
            snapshot_path: None,
            expires_at,
        };
        let mut accts = self.accounts.write().await;
        accts.insert(account_name.to_string(), state);
        Ok(summary)
    }

    /// Stable per-account device UUID so the upstream server sees a consistent device across
    /// syncs (1Password/Bitwarden flag devices that change identity on every login).
    fn persistent_device_id(email: &str, server_url: &str) -> String {
        // Persist only under the user's home dir (HOME on Unix, USERPROFILE on Windows);
        // never world-writable /tmp. Without a home dir we degrade to a throwaway UUID.
        // Empty-string HOME must not suppress the USERPROFILE fallback.
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()));
        let Some(home) = home else {
            return uuid::Uuid::new_v4().to_string();
        };
        let dir = std::path::PathBuf::from(home).join(".password-manager-mcp");
        let _ = std::fs::create_dir_all(&dir);
        // Key on normalized email + parsed server ORIGIN (scheme://host[:non-default-port]),
        // so equivalent origins with default ports or irrelevant URL paths share identity
        // while different servers never do.
        let origin = {
            let rest = match server_url.split_once("://") {
                Some((_, after)) => after,
                None => server_url,
            };
            let host_part = rest.split('/').next().unwrap_or(rest);
            let (host, port) = match host_part.rsplit_once(':') {
                Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, p),
                _ => (host_part, ""),
            };
            let default_port = server_url.starts_with("http://") && port == "80"
                || server_url.starts_with("https://") && port == "443";
            let scheme = server_url.split("://").next().unwrap_or("https");
            if port.is_empty() || default_port {
                format!("{scheme}://{}", host.to_ascii_lowercase())
            } else {
                format!("{scheme}://{}:{port}", host.to_ascii_lowercase())
            }
        };
        let digest =
            crate::auth::sha256_hex(&format!("{}|{}", email.trim().to_ascii_lowercase(), origin));
        let file = dir.join(format!("device-{}.uuid", &digest[..16]));
        if let Ok(existing) = std::fs::read_to_string(&file) {
            let trimmed = existing.trim().to_string();
            if trimmed.len() == 36 && trimmed.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return trimmed;
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        // Race-safe exclusive create: concurrent first unlocks converge on the winner's
        // UUID (create_new + fsync; a competitor that observes an in-progress empty file
        // retries the read). A truncated/invalid file is regenerated atomically.
        let valid = |s: &str| {
            let t = s.trim();
            t.len() == 36 && t.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        };
        for _ in 0..3 {
            if let Ok(existing) = std::fs::read_to_string(&file)
                && valid(&existing)
            {
                return existing.trim().to_string();
            }
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&file)
                    .and_then(|mut f| {
                        f.write_all(id.as_bytes())?;
                        f.sync_all()
                    }) {
                    Ok(()) => return id,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        // Creator may not have flushed yet; brief backoff then re-read.
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
            #[cfg(not(unix))]
            {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&file)
                    .and_then(|mut f| {
                        use std::io::Write;
                        f.write_all(id.as_bytes())
                    }) {
                    Ok(()) => return id,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        }
        // Existing file invalid or unwritable: regenerate atomically (rename replaces).
        let _ = crate::store::write_atomic_0600(&file, id.as_bytes());
        id
    }

    /// Unlock a named Bitwarden (official cloud or self-hosted / Vaultwarden) account via live API.
    pub async fn unlock_bitwarden_live(
        &self,
        account_name: &str,
        server_url: Option<&str>,
        email: &str,
        password: &str,
        two_factor_provider: Option<&str>,
        two_factor_token: Option<&str>,
    ) -> Result<(AccountSummary, BitwardenSnapshot)> {
        let endpoints =
            crate::protocol::bitwarden::BitwardenEndpoints::resolve(server_url, None, None);
        let mut client = BitwardenClient::new(endpoints.clone());
        let kdf = client.prelogin(email).await?;
        let device_id = Self::persistent_device_id(email, endpoints.server_url.as_str());
        client
            .login_password(
                email,
                password,
                &kdf,
                &device_id,
                two_factor_provider,
                two_factor_token,
            )
            .await?;
        let snap = client.sync_snapshot(email, kdf).await?;
        let summary = self
            .unlock_bitwarden_snapshot(
                account_name,
                email,
                password,
                &snap,
                format!("bw:{}", endpoints.server_url),
            )
            .await?;
        Ok((summary, snap))
    }

    /// Unlock a named 1Password B5 account from an encrypted snapshot.
    pub async fn unlock_1p_account_snapshot(
        &self,
        account_name: &str,
        auk: &AccountUnlockKey,
        snapshot: &EncryptedSnapshot,
        source_label: impl Into<String>,
        snapshot_path: Option<PathBuf>,
    ) -> Result<AccountSummary> {
        let mut keyring = Keyring::unlock_keysets(auk, &snapshot.keysets)?;
        let mut vaults = HashMap::new();
        for v in &snapshot.vaults {
            if let Ok(mut dv) = decrypt_vault(&mut keyring, v)
                && self.is_vault_allowed(&dv)
            {
                dv.account = Some(account_name.to_string());
                dv.provider = Some("1password".into());
                vaults.insert(dv.uuid.clone(), dv);
            }
        }
        let mut items = HashMap::new();
        for it in &snapshot.items {
            if vaults.contains_key(&it.vault_uuid)
                && let Ok(mut di) = decrypt_item(&keyring, it)
            {
                di.account = Some(account_name.to_string());
                di.provider = Some("1password".into());
                items.insert(di.uuid.clone(), di);
            }
        }
        let expires_at = self.session_ttl.map(|ttl| Instant::now() + ttl);
        let source = source_label.into();
        let summary = AccountSummary {
            name: account_name.to_string(),
            provider: ProviderKind::OnePassword.to_string(),
            unlocked: true,
            email: None,
            server_url: None,
            source: Some(source.clone()),
            vault_count: vaults.len(),
            item_count: items.len(),
            expires_in_secs: self.session_ttl.map(|d| d.as_secs()),
            is_default: false,
        };
        let state = UnlockedState {
            source,
            account_name: account_name.to_string(),
            provider: ProviderKind::OnePassword,
            keyring: Some(keyring),
            vaults,
            items,
            snapshot: Some(snapshot.clone()),
            snapshot_path,
            expires_at,
        };
        let mut accts = self.accounts.write().await;
        accts.insert(account_name.to_string(), state);
        Ok(summary)
    }

    /// List summaries of all unlocked accounts (both primary default and named multi-account backends).
    pub async fn list_accounts(&self) -> Vec<AccountSummary> {
        self.evict_if_expired().await;
        let mut out = Vec::new();
        let guard = self.inner.read().await;
        if let Some(st) = &*guard {
            out.push(AccountSummary {
                name: st.account_name.clone(),
                provider: st.provider.to_string(),
                unlocked: true,
                email: None,
                server_url: None,
                source: Some(st.source.clone()),
                vault_count: st.vaults.len(),
                item_count: st.items.len(),
                expires_in_secs: st
                    .expires_at
                    .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs()),
                is_default: true,
            });
        }
        drop(guard);
        let accts = self.accounts.read().await;
        for (name, st) in accts.iter() {
            out.push(AccountSummary {
                name: name.clone(),
                provider: st.provider.to_string(),
                unlocked: true,
                email: None,
                server_url: None,
                source: Some(st.source.clone()),
                vault_count: st.vaults.len(),
                item_count: st.items.len(),
                expires_in_secs: st
                    .expires_at
                    .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs()),
                is_default: false,
            });
        }
        out.sort_by(|a, b| {
            b.is_default
                .cmp(&a.is_default)
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }

    /// Authenticate against a live 1Password B5 server, unlock keysets, and cache decrypted vaults/items.
    pub async fn unlock_from_b5(
        &self,
        base_url: &str,
        auk: &AccountUnlockKey,
    ) -> Result<(BrokerStatus, EncryptedSnapshot)> {
        let mut client = B5Client::new(base_url);
        client.authenticate(auk).await?;
        let account = client.fetch_account().await?;

        let mut all_items = Vec::new();
        for v in &account.vaults {
            match client.fetch_vault_items(&v.uuid).await {
                Ok(mut v_items) => all_items.append(&mut v_items),
                Err(e) => {
                    tracing::warn!(vault_uuid = %v.uuid, error = %e, "failed to fetch vault items from B5 server");
                }
            }
        }

        let snapshot = EncryptedSnapshot {
            version: 1,
            email: auk.email().to_string(),
            account_id: auk.secret_key().account_id.clone(),
            keysets: account.keysets,
            vaults: account.vaults,
            items: all_items,
        };

        let status = self
            .unlock_from_snapshot(auk, &snapshot, format!("b5:{base_url}"))
            .await?;
        Ok((status, snapshot))
    }

    pub async fn lock(&self) {
        self.lock_by("system").await;
    }

    pub async fn lock_by(&self, caller: &str) {
        let mut guard = self.inner.write().await;
        *guard = None;
        drop(guard);
        let mut accts = self.accounts.write().await;
        accts.clear();
        drop(accts);
        self.policy.on_broker_lock(caller).await;
    }

    /// Resolve a vault UUID to its human-readable vault name (for policy rule matching & audit logs).
    /// Resolve a vault name-or-UUID to its canonical vault NAME so policy rules match
    /// identically whether the caller passed `Dev-Agents` or its UUID.
    pub async fn resolve_vault_name(&self, name_or_uuid: &str) -> Result<String> {
        let items = self.list_vaults().await?;
        if let Some(v) = items
            .iter()
            .find(|v| v.uuid == name_or_uuid || v.name.eq_ignore_ascii_case(name_or_uuid))
        {
            return Ok(v.name.clone());
        }
        Err(OpError::NotFound(format!(
            "vault '{name_or_uuid}' not found or not allowed"
        )))
    }

    pub async fn vault_name_for_uuid(&self, vault_uuid: &str) -> Option<String> {
        let guard = self.inner.read().await;
        if let Some(name) = guard
            .as_ref()
            .and_then(|st| st.vaults.get(vault_uuid).map(|v| v.name.clone()))
        {
            return Some(name);
        }
        drop(guard);
        let accts = self.accounts.read().await;
        for st in accts.values() {
            if let Some(v) = st.vaults.get(vault_uuid) {
                return Some(v.name.clone());
            }
        }
        None
    }

    pub async fn status(&self) -> BrokerStatus {
        self.evict_if_expired().await;
        let guard = self.inner.read().await;
        let accts = self.accounts.read().await;
        let mut allowed_vaults: Vec<String> = self.allowed_vaults.iter().cloned().collect();
        allowed_vaults.sort();

        let extra_vaults: usize = accts.values().map(|s| s.vaults.len()).sum();
        let extra_items: usize = accts.values().map(|s| s.items.len()).sum();

        match &*guard {
            Some(st) => BrokerStatus {
                unlocked: true,
                source: Some(st.source.clone()),
                vault_count: st.vaults.len() + extra_vaults,
                item_count: st.items.len() + extra_items,
                expires_in_secs: st
                    .expires_at
                    .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs()),
                allowed_vaults,
            },
            None if !accts.is_empty() => {
                let first = accts.values().next().unwrap();
                BrokerStatus {
                    unlocked: true,
                    source: Some(format!("multi-account ({} unlocked)", accts.len())),
                    vault_count: extra_vaults,
                    item_count: extra_items,
                    expires_in_secs: first
                        .expires_at
                        .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs()),
                    allowed_vaults,
                }
            }
            None => BrokerStatus {
                unlocked: false,
                source: None,
                vault_count: 0,
                item_count: 0,
                expires_in_secs: None,
                allowed_vaults,
            },
        }
    }

    pub async fn list_vaults(&self) -> Result<Vec<DecryptedVault>> {
        self.list_vaults_for_account(None).await
    }

    pub async fn list_vaults_for_account(
        &self,
        account_filter: Option<&str>,
    ) -> Result<Vec<DecryptedVault>> {
        self.evict_if_expired().await;
        let guard = self.inner.read().await;
        let accts = self.accounts.read().await;
        if guard.is_none() && accts.is_empty() {
            return Err(OpError::Locked);
        }
        let mut list = Vec::new();
        if let Some(st) = &*guard
            && account_filter.is_none_or(|a| a.eq_ignore_ascii_case(&st.account_name))
        {
            list.extend(st.vaults.values().cloned());
        }
        for (name, st) in accts.iter() {
            if account_filter.is_none_or(|a| a.eq_ignore_ascii_case(name)) {
                list.extend(st.vaults.values().cloned());
            }
        }
        list.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.account.cmp(&b.account)));
        Ok(list)
    }

    pub async fn list_items(&self, vault_filter: Option<&str>) -> Result<Vec<DecryptedItem>> {
        self.list_items_for_account(None, vault_filter).await
    }

    pub async fn list_items_for_account(
        &self,
        account_filter: Option<&str>,
        vault_filter: Option<&str>,
    ) -> Result<Vec<DecryptedItem>> {
        self.evict_if_expired().await;
        let guard = self.inner.read().await;
        let accts = self.accounts.read().await;
        if guard.is_none() && accts.is_empty() {
            return Err(OpError::Locked);
        }

        let collect_from = |st: &UnlockedState, out: &mut Vec<DecryptedItem>| {
            let target_vault_uuid = vault_filter.and_then(|vf| {
                st.vaults
                    .values()
                    .find(|v| v.uuid == vf || v.name.eq_ignore_ascii_case(vf))
                    .map(|v| v.uuid.clone())
            });
            for it in st.items.values() {
                let keep = match (&vault_filter, &target_vault_uuid) {
                    (Some(_), Some(vu)) => &it.vault_uuid == vu,
                    (Some(_), None) => false,
                    (None, _) => true,
                };
                if keep {
                    out.push(it.clone());
                }
            }
        };

        let mut list = Vec::new();
        if let Some(st) = &*guard
            && account_filter.is_none_or(|a| a.eq_ignore_ascii_case(&st.account_name))
        {
            collect_from(st, &mut list);
        }
        for (name, st) in accts.iter() {
            if account_filter.is_none_or(|a| a.eq_ignore_ascii_case(name)) {
                collect_from(st, &mut list);
            }
        }
        list.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.uuid.cmp(&b.uuid)));
        Ok(list)
    }

    pub async fn get_item(
        &self,
        id_or_title: &str,
        vault_filter: Option<&str>,
    ) -> Result<DecryptedItem> {
        self.get_item_scoped(id_or_title, vault_filter, &[]).await
    }

    /// Identity-scoped lookup: candidates are restricted to the caller's allowed vaults
    /// (names, UUIDs, or globs) BEFORE matching, so unauthorized vaults are indistinguishable
    /// from missing items (no cross-vault existence oracle). Empty `allowed` means unrestricted.
    pub async fn get_item_scoped(
        &self,
        id_or_title: &str,
        vault_filter: Option<&str>,
        allowed_vaults: &[String],
    ) -> Result<DecryptedItem> {
        let items = self.list_items(vault_filter).await?;
        let filtered: Vec<DecryptedItem> = if allowed_vaults.is_empty() {
            items
        } else {
            let mut out = Vec::new();
            for it in items {
                let name = self.vault_name_for_uuid(&it.vault_uuid).await;
                let ok = allowed_vaults.iter().any(|p| {
                    p == "*" || glob_match_ci(p, &it.vault_uuid) || {
                        name.as_deref().is_some_and(|n| glob_match_ci(p, n))
                    }
                });
                if ok {
                    out.push(it);
                }
            }
            out
        };
        // Exact UUID match always wins unambiguously
        if let Some(exact) = filtered.iter().find(|it| it.uuid == id_or_title) {
            return Ok(exact.clone());
        }
        let matches: Vec<_> = filtered
            .into_iter()
            .filter(|it| it.title.eq_ignore_ascii_case(id_or_title))
            .collect();
        match matches.len() {
            0 => Err(OpError::NotFound(format!("item '{id_or_title}' not found"))),
            1 => Ok(matches.into_iter().next().unwrap()),
            n => {
                let ids: Vec<String> = matches
                    .iter()
                    .map(|m| format!("{} (vault {})", m.uuid, m.vault_uuid))
                    .collect();
                Err(OpError::NotFound(format!(
                    "ambiguous item title '{id_or_title}' matched {n} items: {}; specify --vault or item UUID",
                    ids.join(", ")
                )))
            }
        }
    }

    pub async fn list_items_filtered(
        &self,
        vault_filter: Option<&str>,
        category_filter: Option<&str>,
        tag_filter: Option<&str>,
    ) -> Result<Vec<DecryptedItem>> {
        let items = self.list_items(vault_filter).await?;
        Ok(items
            .into_iter()
            .filter(|it| {
                let cat_ok = match category_filter {
                    Some(cf) if !cf.trim().is_empty() => {
                        crate::policy::category_matches(cf, &it.category_uuid)
                    }
                    _ => true,
                };
                let tag_ok = match tag_filter {
                    Some(tf) if !tf.trim().is_empty() => item_tags(it)
                        .iter()
                        .any(|t| crate::policy::glob_match_ci(tf, t)),
                    _ => true,
                };
                cat_ok && tag_ok
            })
            .collect())
    }

    pub async fn search_items(
        &self,
        query: &str,
        vault_filter: Option<&str>,
    ) -> Result<Vec<DecryptedItem>> {
        self.search_items_filtered(query, vault_filter, None, None)
            .await
    }

    pub async fn search_items_filtered(
        &self,
        query: &str,
        vault_filter: Option<&str>,
        category_filter: Option<&str>,
        tag_filter: Option<&str>,
    ) -> Result<Vec<DecryptedItem>> {
        let q = query.to_lowercase();
        let items = self
            .list_items_filtered(vault_filter, category_filter, tag_filter)
            .await?;
        Ok(items
            .into_iter()
            .filter(|it| {
                it.title.to_lowercase().contains(&q) || json_contains_text(&it.overview, &q)
            })
            .collect())
    }

    /// Create a new encrypted item in an allowed vault, re-encrypting under the vault's AES-256-GCM key
    /// and persisting the snapshot if unlocked from a snapshot file.
    pub async fn create_item(
        &self,
        vault_name_or_uuid: &str,
        title: &str,
        category_uuid: &str,
        fields: Vec<NewFieldSpec>,
        notes: Option<String>,
        tags: Vec<String>,
    ) -> Result<DecryptedItem> {
        self.evict_if_expired().await;
        let mut guard = self.inner.write().await;
        let st = guard.as_mut().ok_or(OpError::Locked)?;

        let vault = st
            .vaults
            .values()
            .find(|v| {
                v.uuid == vault_name_or_uuid || v.name.eq_ignore_ascii_case(vault_name_or_uuid)
            })
            .cloned()
            .ok_or_else(|| {
                OpError::NotFound(format!(
                    "vault '{vault_name_or_uuid}' not found or not allowed"
                ))
            })?;

        let item_uuid = Uuid::new_v4().to_string();
        let overview = json!({
            "title": title,
            "tags": tags,
        });
        let fields_json: Vec<Value> = fields
            .into_iter()
            .map(|f| {
                json!({
                    "id": f.id,
                    "label": f.label,
                    "type": if f.concealed { "CONCEALED" } else { "STRING" },
                    "value": f.value,
                })
            })
            .collect();
        let mut details = json!({
            "fields": fields_json,
        });
        if let Some(n) = notes {
            details["notesPlain"] = Value::String(n);
        }

        let keyring = st.keyring.as_ref().ok_or_else(|| {
            OpError::Protocol("write operations require an active 1Password B5 keyring".into())
        })?;
        let enc_overview =
            keyring.encrypt_sym(&vault.uuid, "b5+jwk+json", &serde_json::to_vec(&overview)?)?;
        let enc_details =
            keyring.encrypt_sym(&vault.uuid, "b5+jwk+json", &serde_json::to_vec(&details)?)?;

        let enc_item = EncryptedItem {
            uuid: item_uuid.clone(),
            vault_uuid: vault.uuid.clone(),
            category_uuid: category_uuid.to_string(),
            enc_overview,
            enc_details,
        };
        let decrypted = DecryptedItem {
            uuid: item_uuid.clone(),
            vault_uuid: vault.uuid.clone(),
            category_uuid: category_uuid.to_string(),
            title: title.to_string(),
            overview,
            details,
            account: Some(st.account_name.clone()),
            provider: Some(st.provider.as_str().to_string()),
        };

        st.items.insert(item_uuid, decrypted.clone());
        if let Some(ref mut snap) = st.snapshot {
            snap.items.push(enc_item);
            if let Some(ref path) = st.snapshot_path {
                snap.save(path)?;
            }
        }
        Ok(decrypted)
    }

    /// Rotate (or update) a field on an existing item, appending the prior value to `passwordHistory`,
    /// re-encrypting `enc_details` with the vault's AES-256-GCM key, and persisting the snapshot if backed by a file.
    pub async fn rotate_field(
        &self,
        id_or_title: &str,
        vault_filter: Option<&str>,
        field_name: &str,
        new_value: Option<String>,
        gen_len: usize,
    ) -> Result<(DecryptedItem, String)> {
        let target = self.get_item(id_or_title, vault_filter).await?;
        let rotated_secret = match new_value {
            Some(v) if !v.is_empty() => v,
            _ => generate_random_secret(gen_len.clamp(16, 128)),
        };

        self.evict_if_expired().await;
        let mut guard = self.inner.write().await;
        let st = guard.as_mut().ok_or(OpError::Locked)?;
        let item = st
            .items
            .get_mut(&target.uuid)
            .ok_or_else(|| OpError::NotFound(format!("item '{}' not found", target.uuid)))?;

        let mut old_value: Option<String> = None;
        let mut updated = false;

        if let Some(fields) = item
            .details
            .get_mut("fields")
            .and_then(|f| f.as_array_mut())
        {
            for f in fields.iter_mut() {
                let matched = ["id", "label", "name", "designation"].iter().any(|k| {
                    f.get(*k)
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case(field_name))
                });
                if matched {
                    old_value = f
                        .get("value")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    if let Some(obj) = f.as_object_mut() {
                        obj.insert("value".into(), Value::String(rotated_secret.clone()));
                    }
                    updated = true;
                    break;
                }
            }
        }

        if !updated
            && let Some(sections) = item
                .details
                .get_mut("sections")
                .and_then(|s| s.as_array_mut())
        {
            'outer: for sec in sections.iter_mut() {
                if let Some(fields) = sec.get_mut("fields").and_then(|f| f.as_array_mut()) {
                    for f in fields.iter_mut() {
                        let matched = ["id", "label", "name", "designation"].iter().any(|k| {
                            f.get(*k)
                                .and_then(|v| v.as_str())
                                .is_some_and(|s| s.eq_ignore_ascii_case(field_name))
                        });
                        if matched {
                            old_value = f
                                .get("value")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            if let Some(obj) = f.as_object_mut() {
                                obj.insert("value".into(), Value::String(rotated_secret.clone()));
                            }
                            updated = true;
                            break 'outer;
                        }
                    }
                }
            }
        }

        if !updated {
            if item.details.get("fields").is_none() {
                item.details["fields"] = json!([]);
            }
            if let Some(arr) = item
                .details
                .get_mut("fields")
                .and_then(|f| f.as_array_mut())
            {
                arr.push(json!({
                    "id": field_name,
                    "label": field_name,
                    "type": "CONCEALED",
                    "value": rotated_secret,
                }));
            }
        }

        if let Some(prev) = old_value
            && !prev.is_empty()
        {
            if item.details.get("passwordHistory").is_none() {
                item.details["passwordHistory"] = json!([]);
            }
            if let Some(hist) = item
                .details
                .get_mut("passwordHistory")
                .and_then(|h| h.as_array_mut())
            {
                hist.push(json!({
                    "time": Timestamp::now().as_second(),
                    "value": prev,
                }));
            }
        }

        let updated_item = item.clone();
        let keyring = st.keyring.as_ref().ok_or_else(|| {
            OpError::Protocol("rotate requires an active 1Password B5 keyring".into())
        })?;
        let enc_overview = keyring.encrypt_sym(
            &updated_item.vault_uuid,
            "b5+jwk+json",
            &serde_json::to_vec(&updated_item.overview)?,
        )?;
        let enc_details = keyring.encrypt_sym(
            &updated_item.vault_uuid,
            "b5+jwk+json",
            &serde_json::to_vec(&updated_item.details)?,
        )?;

        if let Some(ref mut snap) = st.snapshot {
            if let Some(enc) = snap.items.iter_mut().find(|i| i.uuid == updated_item.uuid) {
                enc.enc_overview = enc_overview;
                enc.enc_details = enc_details;
            }
            if let Some(ref path) = st.snapshot_path {
                snap.save(path)?;
            }
        }

        Ok((updated_item, rotated_secret))
    }

    fn is_vault_allowed(&self, v: &DecryptedVault) -> bool {
        if self.allowed_vaults.is_empty() {
            return true;
        }
        self.allowed_vaults.contains(&v.uuid)
            || self.allowed_vaults_lower.contains(&v.name.to_lowercase())
    }

    async fn evict_if_expired(&self) {
        let is_expired = {
            let guard = self.inner.read().await;
            guard
                .as_ref()
                .and_then(|st| st.expires_at)
                .is_some_and(|exp| Instant::now() >= exp)
        };
        if is_expired {
            self.lock().await;
        }
    }
}

/// Extract tags array from a decrypted item's `overview.tags`.
pub fn item_tags(item: &DecryptedItem) -> Vec<String> {
    item.overview
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Match query against string leaf values only (ignoring JSON keys and syntax).
fn json_contains_text(v: &Value, query_lower: &str) -> bool {
    match v {
        Value::String(s) => s.to_lowercase().contains(query_lower),
        Value::Array(arr) => arr.iter().any(|e| json_contains_text(e, query_lower)),
        Value::Object(map) => map.values().any(|val| json_contains_text(val, query_lower)),
        _ => false,
    }
}

/// Generate a cryptographically strong password using a customizable recipe.
pub fn generate_password(
    length: usize,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: bool,
) -> String {
    let mut alphabet = String::new();
    if uppercase {
        alphabet.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    }
    if lowercase {
        alphabet.push_str("abcdefghijklmnopqrstuvwxyz");
    }
    if digits {
        alphabet.push_str("0123456789");
    }
    if symbols {
        alphabet.push_str("!@#$%^&*()-_=+");
    }
    if alphabet.is_empty() {
        alphabet.push_str("abcdefghijklmnopqrstuvwxyz0123456789");
    }
    let bytes = alphabet.as_bytes();
    let len = length.clamp(8, 256);
    let mut rng = rand::rng();
    (0..len)
        .map(|_| bytes[rng.random_range(0..bytes.len())] as char)
        .collect()
}

/// Generate a cryptographically strong numeric PIN.
pub fn generate_pin(digits: usize) -> String {
    let len = digits.clamp(4, 16);
    let mut rng = rand::rng();
    (0..len)
        .map(|_| (b'0' + rng.random_range(0..10)) as char)
        .collect()
}

fn generate_random_secret(len: usize) -> String {
    generate_password(len, true, true, true, true)
}

/// One finding from a vault health scan (never contains secret values).
#[derive(Clone, Debug, serde::Serialize)]
pub struct ItemHealthFinding {
    pub item: String,
    pub vault: String,
    pub uuid: String,
    pub issues: Vec<String>,
    pub score: u8,
}

/// Vault-wide secret health scan: weak secrets, cross-item reuse, and rotation age.
/// Computed entirely inside the broker; results contain titles and issue labels only,
/// never secret values. Reuses the caller's policy authorization for the whole scan.
pub fn health_report(items: &[DecryptedItem]) -> Vec<ItemHealthFinding> {
    use std::collections::HashMap;

    let mut reuse: HashMap<String, Vec<usize>> = HashMap::new();
    let mut secrets: Vec<Option<String>> = Vec::with_capacity(items.len());
    for it in items {
        let secret = extract_primary_secret(it);
        if let Some(secret) = &secret {
            let fp = sha256_hex(secret);
            reuse.entry(fp).or_default().push(secrets.len());
        }
        secrets.push(secret);
    }

    let mut out = Vec::new();
    for (idx, it) in items.iter().enumerate() {
        let mut issues = Vec::new();
        let vault = it
            .overview
            .get("vault")
            .and_then(|v| v.as_str())
            .unwrap_or(&it.vault_uuid)
            .to_string();

        if let Some(secret) = &secrets[idx] {
            let group = &reuse[&sha256_hex(secret)];
            if group.len() > 1 {
                issues.push(format!(
                    "reused in {} items (same secret value appears elsewhere)",
                    group.len()
                ));
            }
        } else {
            issues.push("no secret field found".into());
        }

        if let Some(secret) = &secrets[idx]
            && let Some(weak) = weakness_reasons(secret)
        {
            issues.extend(weak);
        }

        let age = rotation_age_days(it);
        match age {
            Some(days) if days > 365 => {
                issues.push(format!("not rotated in {days} days"));
            }
            _ => {}
        }

        if !issues.is_empty() {
            let mut score = 100u8;
            if issues.iter().any(|i| i.contains("reused")) {
                score = score.saturating_sub(35);
            }
            if issues.iter().any(|i| i.contains("weak")) {
                score = score.saturating_sub(25);
            }
            if issues.iter().any(|i| i.contains("not rotated")) {
                score = score.saturating_sub(15);
            }
            if issues.iter().any(|i| i.contains("no secret")) {
                score = score.saturating_sub(5);
            }
            out.push(ItemHealthFinding {
                item: it.title.clone(),
                vault,
                uuid: it.uuid.clone(),
                issues,
                score,
            });
        }
    }
    out.sort_by_key(|f| f.score);
    out
}

/// The item's primary secret: first CONCEALED field value (password/credential style).
fn extract_primary_secret(it: &DecryptedItem) -> Option<String> {
    // Never treat keys, documents, or OTP seeds as the account password.
    let excluded = |id: &str, label: &str| {
        let l = label.to_ascii_lowercase();
        id.starts_with("pm_document")
            || matches!(id, "totp" | "otp" | "private_key" | "public_key")
            || l.contains("one-time password")
            || l.contains("totp")
    };
    // Accept the secret-bearing types seen in the wild: redacted CONCEALED, native B5 "P",
    // and section k/v fields with no explicit type but a value.
    let concealed_value = |f: &Value| -> Option<String> {
        let t = f.get("type").and_then(|t| t.as_str());
        if !matches!(t, None | Some("CONCEALED") | Some("P")) {
            return None;
        }
        // B5 section fields carry the value under "v"; op-style fields under "value".
        f.get("value")
            .or_else(|| f.get("v"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    // Top-level fields may be absent entirely on sections-only items; do not bail early.
    let empty = Vec::new();
    let fields = it.details.get("fields").and_then(|f| f.as_array());
    let fields = fields.unwrap_or(&empty);
    fn id_of(f: &Value) -> &str {
        f.get("id").and_then(|v| v.as_str()).unwrap_or_default()
    }
    fn label_of(f: &Value) -> &str {
        f.get("label").and_then(|v| v.as_str()).unwrap_or_default()
    }
    fn designation_of(f: &Value) -> &str {
        f.get("designation")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
    }

    // 1. Native B5 password designation.
    if let Some(v) = fields
        .iter()
        .find(|f| designation_of(f) == "PASSWORD" && !excluded(id_of(f), label_of(f)))
        .and_then(concealed_value)
    {
        return Some(v);
    }
    // 2. Conventional password/credential ids and labels. Name-matching candidates that
    // fail type/value checks are skipped so a later valid credential still wins.
    if let Some(v) = fields
        .iter()
        .filter(|f| {
            let id = id_of(f);
            let label = label_of(f).to_ascii_lowercase();
            !excluded(id, &label)
                && (matches!(id, "password" | "credential" | "passphrase")
                    || label.contains("password")
                    || label.contains("passphrase")
                    || label.contains("credential"))
        })
        .find_map(concealed_value)
    {
        return Some(v);
    }
    // 3. Fields nested in sections (B5 section layout: k = label, n = id, v = value).
    if let Some(sections) = it.details.get("sections").and_then(|s| s.as_array()) {
        for section in sections {
            if let Some(section_fields) = section.get("fields").and_then(|f| f.as_array()) {
                for f in section_fields {
                    let id = f
                        .get("n")
                        .or_else(|| f.get("id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let label = f
                        .get("k")
                        .or_else(|| f.get("label"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let value = f
                        .get("v")
                        .or_else(|| f.get("value"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let field_type = f.get("type").and_then(|t| t.as_str()).unwrap_or_default();
                    // B5 section types: "C" = concealed, "P" = password.
                    let secret_typed = matches!(field_type, "" | "C" | "P" | "CONCEALED");
                    if secret_typed
                        && value.is_some()
                        && !excluded(id, &label)
                        && (matches!(id, "password" | "credential")
                            || label.to_ascii_lowercase().contains("password"))
                    {
                        return value;
                    }
                }
            }
        }
    }
    // 4. First remaining non-excluded CONCEALED field as a fallback.
    fields
        .iter()
        .find(|f| {
            let id = id_of(f);
            let label = label_of(f);
            !excluded(id, label) && concealed_value(f).is_some()
        })
        .and_then(concealed_value)
}

/// Weakness heuristics: length and charset variety.
fn weakness_reasons(secret: &str) -> Option<Vec<String>> {
    let mut reasons = Vec::new();
    let has_lower = secret.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = secret.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = secret.chars().any(|c| c.is_ascii_digit());
    let has_symbol = secret.chars().any(|c| !c.is_ascii_alphanumeric());
    let variety = usize::from(has_lower)
        + usize::from(has_upper)
        + usize::from(has_digit)
        + usize::from(has_symbol);
    if secret.chars().count() < 12 {
        reasons.push("weak: shorter than 12 characters".into());
    }
    if variety <= 2 {
        reasons.push("weak: low character variety".into());
    }
    if reasons.is_empty() {
        None
    } else {
        Some(reasons)
    }
}

/// Days since the last rotation recorded in `passwordHistory` (None when unknown).
fn rotation_age_days(it: &DecryptedItem) -> Option<u64> {
    let history = it.details.get("passwordHistory")?.as_array()?;
    let now = jiff::Timestamp::now();
    let last = history
        .iter()
        .filter_map(|h| {
            let updated = h.get("updatedAt").or_else(|| h.get("time"))?;
            // Numeric Unix seconds (native broker rotations) or RFC-3339 strings (exports).
            if let Some(secs) = updated.as_i64() {
                return jiff::Timestamp::from_second(secs).ok();
            }
            updated.as_str()?.parse::<jiff::Timestamp>().ok()
        })
        .max()?;
    let secs = (now - last).as_secs().max(0); // future timestamps clamp to zero days
    Some((secs / 86_400) as u64)
}

#[cfg(test)]
mod health_tests {
    use super::*;
    use serde_json::json;

    fn item(title: &str, secret: &str) -> DecryptedItem {
        DecryptedItem {
            uuid: uuid::Uuid::new_v4().to_string(),
            vault_uuid: "v1".into(),
            category_uuid: "102".into(),
            title: title.into(),
            overview: json!({ "title": title }),
            details: json!({ "fields": [
                { "id": "credential", "type": "CONCEALED", "value": secret }
            ]}),
            account: None,
            provider: None,
        }
    }

    #[test]
    fn flags_weak_reused_and_clean_items() {
        let items = vec![
            item("short", "abc"),
            item("low-variety", "aaaaaaaaaaaaaaaaaaaa"),
            item("strong", "Xk9$mQ2vLp7#RtZ4wYn8"),
        ];
        let report = health_report(&items);
        let titles: Vec<&str> = report.iter().map(|f| f.item.as_str()).collect();
        assert!(titles.contains(&"short"), "short secret must be flagged");
        assert!(
            titles.contains(&"low-variety"),
            "low variety must be flagged"
        );
        assert!(
            !titles.contains(&"strong"),
            "strong unique secret must pass"
        );
        let reused = items;
        let dupes = vec![
            item("a", "same-secret-value-123456"),
            item("b", "same-secret-value-123456"),
        ];
        let report2 = health_report(&dupes);
        assert_eq!(report2.len(), 2, "both reused items flagged");
        assert!(report2[0].issues.iter().any(|i| i.contains("reused")));
        assert!(
            report
                .iter()
                .all(|f| !f.issues.iter().any(|i| i.to_lowercase().contains("xk9"))),
            "no secret values in findings"
        );
        let _ = reused;
    }
}

#[cfg(test)]
mod health_secret_tests {
    use super::*;
    use serde_json::json;

    fn make_item(details: serde_json::Value) -> DecryptedItem {
        DecryptedItem {
            uuid: "u".into(),
            vault_uuid: "v".into(),
            category_uuid: "001".into(),
            title: "t".into(),
            overview: json!({}),
            details,
            account: None,
            provider: None,
        }
    }

    #[test]
    fn prefers_designation_and_excludes_keys_docs_otp() {
        // designation PASSWORD beats an earlier unrelated concealed field.
        let with_designation = make_item(json!({ "fields": [
            { "id": "api_key", "type": "CONCEALED", "value": "sk-first-field" },
            { "id": "password", "type": "CONCEALED", "value": "the-real-password", "designation": "PASSWORD" },
        ]}));
        assert_eq!(
            extract_primary_secret(&with_designation).as_deref(),
            Some("the-real-password")
        );
        // OTP seeds are never treated as the password.
        let with_totp = make_item(json!({ "fields": [
            { "id": "totp", "type": "CONCEALED", "value": "otpauth://totp/x?secret=AAA" },
        ]}));
        assert_eq!(extract_primary_secret(&with_totp), None);
        // Stored documents are never evaluated as passwords.
        let with_doc = make_item(json!({ "fields": [
            { "id": "pm_document_f.txt", "label": "f.txt", "type": "CONCEALED", "value": "aGVsbG8=" },
        ]}));
        assert_eq!(extract_primary_secret(&with_doc), None);
        // Section-nested password fields are found.
        let with_section = make_item(json!({
            "fields": [],
            "sections": [ { "fields": [
                { "id": "password", "label": "password", "type": "CONCEALED", "value": "section-password-value" },
            ]}],
        }));
        assert_eq!(
            extract_primary_secret(&with_section).as_deref(),
            Some("section-password-value")
        );
    }

    #[test]
    fn rotation_age_handles_numeric_and_future_timestamps() {
        let now = jiff::Timestamp::now();
        let stale = now - jiff::Span::new().seconds(400 * 86_400);
        let recent = now - jiff::Span::new().seconds(2 * 86_400);
        let future = now + jiff::Span::new().seconds(2 * 86_400);
        let item = |entries: serde_json::Value| make_item(json!({ "passwordHistory": entries }));
        // Native broker rotations write numeric Unix seconds.
        let numeric = item(json!([
            { "time": stale.as_second() },
            { "time": recent.as_second() },
        ]));
        assert_eq!(
            rotation_age_days(&numeric),
            Some(2),
            "recent numeric rotation wins"
        );
        // Future timestamps clamp to zero days (never wrap to a huge u64).
        let future_item = item(json!([ { "time": future.as_second() } ]));
        assert_eq!(rotation_age_days(&future_item), Some(0));
        // RFC-3339 strings still parse.
        let string_ts = item(json!([ { "updatedAt": stale.to_string() } ]));
        assert_eq!(rotation_age_days(&string_ts), Some(400));
    }
}
