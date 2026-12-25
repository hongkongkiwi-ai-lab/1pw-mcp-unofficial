use crate::error::{OpError, Result};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const IN_MEMORY_RING_LIMIT: usize = 500;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    AllowAuto,
    LeaseHit,
    CapabilityToken,
    ApprovedOnce,
    ApprovedSession,
    Denied,
    Error,
}

/// Structured, tamper-evident audit entry. NEVER contains raw secret values.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: String,
    pub req_id: String,
    pub caller: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub mode: String,
    pub policy_rule: String,
    pub decision: AuditDecision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_engine: Option<String>,
    pub prev_sha256: String,
    pub entry_sha256: String,
}

#[derive(Serialize)]
struct HashableAuditPayload<'a> {
    ts: &'a str,
    req_id: &'a str,
    caller: &'a str,
    action: &'a str,
    vault: &'a Option<String>,
    item: &'a Option<String>,
    field: &'a Option<String>,
    mode: &'a str,
    policy_rule: &'a str,
    decision: &'a AuditDecision,
    lease_id: &'a Option<String>,
    reason: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_score: &'a Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_level: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_engine: &'a Option<String>,
    prev_sha256: &'a str,
}

fn compute_entry_hash(entry: &AuditEntry) -> String {
    let payload = HashableAuditPayload {
        ts: &entry.ts,
        req_id: &entry.req_id,
        caller: &entry.caller,
        action: &entry.action,
        vault: &entry.vault,
        item: &entry.item,
        field: &entry.field,
        mode: &entry.mode,
        policy_rule: &entry.policy_rule,
        decision: &entry.decision,
        lease_id: &entry.lease_id,
        reason: &entry.reason,
        risk_score: &entry.risk_score,
        risk_level: &entry.risk_level,
        risk_engine: &entry.risk_engine,
        prev_sha256: &entry.prev_sha256,
    };
    let canonical = serde_json::to_vec(&payload).unwrap_or_default();
    hex::encode(Sha256::digest(&canonical))
}

struct AuditState {
    path: Option<PathBuf>,
    last_hash: String,
    recent: VecDeque<AuditEntry>,
}

/// Thread-safe, hash-chained JSONL audit logger with an in-memory tail ring buffer.
#[derive(Clone)]
pub struct AuditLogger {
    inner: Arc<Mutex<AuditState>>,
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl AuditLogger {
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(AuditState {
                path: None,
                last_hash: GENESIS_HASH.to_string(),
                recent: VecDeque::with_capacity(IN_MEMORY_RING_LIMIT),
            })),
        }
    }

    /// Open or create a JSONL audit log file, resuming the SHA-256 chain from the last entry if present.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut last_hash = GENESIS_HASH.to_string();
        let mut recent = VecDeque::with_capacity(IN_MEMORY_RING_LIMIT);

        if path.exists() {
            let file = File::open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<AuditEntry>(trimmed) {
                    Ok(entry) => {
                        if entry.prev_sha256 != last_hash {
                            return Err(OpError::Protocol(format!(
                                "audit log chain broken while opening {}: expected prev_sha256={} got {}",
                                path.display(),
                                last_hash,
                                entry.prev_sha256
                            )));
                        }
                        let recomputed = compute_entry_hash(&entry);
                        if entry.entry_sha256 != recomputed {
                            return Err(OpError::Protocol(format!(
                                "audit log integrity check failed while opening {}: entry hash mismatch",
                                path.display()
                            )));
                        }
                        last_hash = entry.entry_sha256.clone();
                        if recent.len() == IN_MEMORY_RING_LIMIT {
                            recent.pop_front();
                        }
                        recent.push_back(entry);
                    }
                    Err(e) => {
                        return Err(OpError::Protocol(format!(
                            "corrupt audit log line in {}: {e}",
                            path.display()
                        )));
                    }
                }
            }
        }

        Ok(Self {
            inner: Arc::new(Mutex::new(AuditState {
                path: Some(path),
                last_hash,
                recent,
            })),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        req_id: impl Into<String>,
        caller: impl Into<String>,
        action: impl Into<String>,
        vault: Option<String>,
        item: Option<String>,
        field: Option<String>,
        mode: impl Into<String>,
        policy_rule: impl Into<String>,
        decision: AuditDecision,
        lease_id: Option<String>,
        reason: Option<String>,
    ) -> AuditEntry {
        self.record_with_risk(
            req_id,
            caller,
            action,
            vault,
            item,
            field,
            mode,
            policy_rule,
            decision,
            lease_id,
            reason,
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_with_risk(
        &self,
        req_id: impl Into<String>,
        caller: impl Into<String>,
        action: impl Into<String>,
        vault: Option<String>,
        item: Option<String>,
        field: Option<String>,
        mode: impl Into<String>,
        policy_rule: impl Into<String>,
        decision: AuditDecision,
        lease_id: Option<String>,
        reason: Option<String>,
        risk_score: Option<u8>,
        risk_level: Option<String>,
        risk_engine: Option<String>,
    ) -> AuditEntry {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut entry = AuditEntry {
            ts: Timestamp::now().to_string(),
            req_id: req_id.into(),
            caller: caller.into(),
            action: action.into(),
            vault,
            item,
            field,
            mode: mode.into(),
            policy_rule: policy_rule.into(),
            decision,
            lease_id,
            reason,
            risk_score,
            risk_level,
            risk_engine,
            prev_sha256: guard.last_hash.clone(),
            entry_sha256: String::new(),
        };
        entry.entry_sha256 = compute_entry_hash(&entry);

        // Persist to disk BEFORE advancing `last_hash` so a disk write failure never
        // desynchronizes the on-disk SHA-256 hash chain.
        if let Some(ref path) = guard.path
            && let Err(e) = append_jsonl(path, &entry)
        {
            tracing::error!(error = %e, path = %path.display(), "Failed to append audit entry; hash chain not advanced");
            return entry;
        }

        guard.last_hash = entry.entry_sha256.clone();

        if guard.recent.len() == IN_MEMORY_RING_LIMIT {
            guard.recent.pop_front();
        }
        guard.recent.push_back(entry.clone());

        entry
    }

    pub fn tail(&self, limit: usize) -> Vec<AuditEntry> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let n = limit.min(guard.recent.len());
        guard
            .recent
            .iter()
            .skip(guard.recent.len() - n)
            .cloned()
            .collect()
    }
}

fn append_jsonl(path: &Path, entry: &AuditEntry) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let line = serde_json::to_string(entry)?;
    writeln!(file, "{line}")?;
    file.flush()?;
    Ok(())
}

/// Verify the integrity of a hash-chained JSONL audit log file.
/// Returns the total number of verified entries on success, or an error pinpointing the tampered line.
pub fn verify_audit_log(path: &Path) -> Result<usize> {
    let file = File::open(path)?;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0usize;

    for (idx, line) in BufReader::new(file).lines().enumerate() {
        let line_no = idx + 1;
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(trimmed)
            .map_err(|e| OpError::Protocol(format!("audit log corrupt at line {line_no}: {e}")))?;

        if entry.prev_sha256 != expected_prev {
            return Err(OpError::Protocol(format!(
                "audit chain broken at line {line_no}: expected prev_sha256={expected_prev}, found {}",
                entry.prev_sha256
            )));
        }

        let recomputed = compute_entry_hash(&entry);
        if entry.entry_sha256 != recomputed {
            return Err(OpError::Protocol(format!(
                "audit entry tampered at line {line_no}: expected entry_sha256={recomputed}, found {}",
                entry.entry_sha256
            )));
        }

        expected_prev = entry.entry_sha256;
        count += 1;
    }

    Ok(count)
}

/// Read the last `limit` entries directly from an audit JSONL file.
pub fn read_audit_tail(path: &Path, limit: usize) -> Result<Vec<AuditEntry>> {
    let file = File::open(path)?;
    let mut ring = VecDeque::with_capacity(limit.max(1));
    for line in BufReader::new(file).lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(trimmed)?;
        if limit > 0 {
            if ring.len() == limit {
                ring.pop_front();
            }
            ring.push_back(entry);
        }
    }
    Ok(ring.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_verifies_and_detects_tampering() {
        let tmp =
            std::env::temp_dir().join(format!("1pw-audit-test-{}.jsonl", uuid::Uuid::new_v4()));
        let logger = AuditLogger::open(&tmp).unwrap();
        logger.record(
            "req-1",
            "cli",
            "list_vaults",
            None,
            None,
            None,
            "metadata",
            "default",
            AuditDecision::AllowAuto,
            None,
            None,
        );
        logger.record(
            "req-2",
            "mcp-stdio",
            "read_field",
            Some("Dev-Agents".into()),
            Some("GitHub Token".into()),
            Some("credential".into()),
            "blind_inject",
            "dev-blind",
            AuditDecision::LeaseHit,
            Some("lease-1".into()),
            None,
        );

        assert_eq!(verify_audit_log(&tmp).unwrap(), 2);

        // Tamper with line 2
        let content = std::fs::read_to_string(&tmp).unwrap();
        let tampered = content.replace("Dev-Agents", "Production");
        std::fs::write(&tmp, tampered).unwrap();
        assert!(verify_audit_log(&tmp).is_err());

        let _ = std::fs::remove_file(&tmp);
    }
}
