use crate::crypto::auk::AccountUnlockKey;
use crate::crypto::keyset::Keyring;
use crate::error::{OpError, Result};
use crate::policy::PolicyEngine;
use crate::protocol::b5::{B5Client, DecryptedItem, DecryptedVault, decrypt_item, decrypt_vault};
use crate::store::EncryptedSnapshot;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use zeroize::Zeroize;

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
    #[allow(dead_code)]
    keyring: Keyring,
    vaults: HashMap<String, DecryptedVault>,
    items: HashMap<String, DecryptedItem>,
    expires_at: Option<Instant>,
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        self.source.zeroize();
        for (_, v) in self.vaults.iter_mut() {
            v.name.zeroize();
            v.description.zeroize();
        }
        for (_, it) in self.items.iter_mut() {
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
            for (_, val) in map.iter_mut() {
                zeroize_json_value(val);
            }
        }
        _ => {}
    }
}

/// Self-hosted in-memory secret broker with TTL, vault allowlist, and zeroize-on-lock.
#[derive(Clone)]
pub struct VaultBroker {
    inner: Arc<RwLock<Option<UnlockedState>>>,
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
        let mut guard = self.inner.write().await;
        *guard = Some(UnlockedState {
            source: source_label.into(),
            keyring,
            vaults,
            items,
            expires_at,
        });
        drop(guard);
        Ok(self.status().await)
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
        self.policy.on_broker_lock(caller).await;
    }

    /// Resolve a vault UUID to its human-readable vault name (for policy rule matching & audit logs).
    pub async fn vault_name_for_uuid(&self, vault_uuid: &str) -> Option<String> {
        let guard = self.inner.read().await;
        guard
            .as_ref()
            .and_then(|st| st.vaults.get(vault_uuid).map(|v| v.name.clone()))
    }

    pub async fn status(&self) -> BrokerStatus {
        self.evict_if_expired().await;
        let guard = self.inner.read().await;
        let mut allowed_vaults: Vec<String> = self.allowed_vaults.iter().cloned().collect();
        allowed_vaults.sort();
        match &*guard {
            Some(st) => BrokerStatus {
                unlocked: true,
                source: Some(st.source.clone()),
                vault_count: st.vaults.len(),
                item_count: st.items.len(),
                expires_in_secs: st
                    .expires_at
                    .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs()),
                allowed_vaults,
            },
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
        self.evict_if_expired().await;
        let guard = self.inner.read().await;
        let st = guard.as_ref().ok_or(OpError::Locked)?;
        let mut list: Vec<_> = st.vaults.values().cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    pub async fn list_items(&self, vault_filter: Option<&str>) -> Result<Vec<DecryptedItem>> {
        self.evict_if_expired().await;
        let guard = self.inner.read().await;
        let st = guard.as_ref().ok_or(OpError::Locked)?;

        let target_vault_uuid = match vault_filter {
            Some(vf) => st
                .vaults
                .values()
                .find(|v| v.uuid == vf || v.name.eq_ignore_ascii_case(vf))
                .map(|v| v.uuid.clone()),
            None => None,
        };

        let mut list: Vec<_> = st
            .items
            .values()
            .filter(|it| match (&vault_filter, &target_vault_uuid) {
                (Some(_), Some(vu)) => &it.vault_uuid == vu,
                (Some(_), None) => false,
                (None, _) => true,
            })
            .cloned()
            .collect();
        list.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.uuid.cmp(&b.uuid)));
        Ok(list)
    }

    pub async fn get_item(
        &self,
        id_or_title: &str,
        vault_filter: Option<&str>,
    ) -> Result<DecryptedItem> {
        let items = self.list_items(vault_filter).await?;
        // Exact UUID match always wins unambiguously
        if let Some(exact) = items.iter().find(|it| it.uuid == id_or_title) {
            return Ok(exact.clone());
        }
        let matches: Vec<_> = items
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

    pub async fn search_items(
        &self,
        query: &str,
        vault_filter: Option<&str>,
    ) -> Result<Vec<DecryptedItem>> {
        let q = query.to_lowercase();
        let items = self.list_items(vault_filter).await?;
        Ok(items
            .into_iter()
            .filter(|it| {
                it.title.to_lowercase().contains(&q) || json_contains_text(&it.overview, &q)
            })
            .collect())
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

/// Match query against string leaf values only (ignoring JSON keys and syntax).
fn json_contains_text(v: &Value, query_lower: &str) -> bool {
    match v {
        Value::String(s) => s.to_lowercase().contains(query_lower),
        Value::Array(arr) => arr.iter().any(|e| json_contains_text(e, query_lower)),
        Value::Object(map) => map.values().any(|val| json_contains_text(val, query_lower)),
        _ => false,
    }
}
