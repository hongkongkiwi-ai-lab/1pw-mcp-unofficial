//! In-process SSH agent (`SSH_AUTH_SOCK` compatible, RFC draft-miller-ssh-agent) that signs
//! challenges with SSH keys stored in the vault **without ever exposing private key bytes**.
//!
//! Protocol support: `SSH2_AGENTC_REQUEST_IDENTITIES` (11) and `SSH2_AGENTC_SIGN_REQUEST` (13)
//! over a mode-`0600` Unix domain socket. Ed25519 and RSA (SHA-256/SHA-512) keys are supported.
//! Every sign request is authorized through the policy engine under `AccessMode::SshSign`.

use crate::broker::VaultBroker;
use crate::error::{OpError, Result};
use crate::mcp::extract_field;
use crate::policy::{AccessMode, AuthzRequest};
use ed25519_dalek::Signer;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::hazmat::PrehashSigner;
use sha2::Digest as _;
use sha2::Sha256 as Sha256Digest;
use sha2::Sha512 as Sha512Digest;
use ssh_key::{PrivateKey, PublicKey};
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENT_RSA_SHA2_256: u32 = 1 << 1;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 1 << 2;

const MAX_MESSAGE_BYTES: usize = 1 << 20; // 1 MiB cap on agent frames

/// A vault SSH key exposed as an agent identity (public material only).
#[derive(Clone, Debug)]
pub struct AgentIdentity {
    pub vault: String,
    pub uuid: String,
    pub title: String,
    pub blob: Vec<u8>,
    pub algorithm: &'static str,
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn read_str(payload: &[u8], offset: &mut usize) -> std::result::Result<Vec<u8>, ()> {
    if payload.len() < *offset + 4 {
        return Err(());
    }
    let len =
        u32::from_be_bytes(payload[*offset..*offset + 4].try_into().map_err(|_| ())?) as usize;
    *offset += 4;
    if payload.len() < *offset + len {
        return Err(());
    }
    let out = payload[*offset..*offset + len].to_vec();
    *offset += len;
    Ok(out)
}

fn read_u32(payload: &[u8], offset: &mut usize) -> std::result::Result<u32, ()> {
    if payload.len() < *offset + 4 {
        return Err(());
    }
    let v = u32::from_be_bytes(payload[*offset..*offset + 4].try_into().map_err(|_| ())?);
    *offset += 4;
    Ok(v)
}

/// Enumerate SSH key identities from the unlocked broker (public material only; `metadata` mode).
pub async fn list_identities(broker: &VaultBroker) -> Result<Vec<AgentIdentity>> {
    let items = broker
        .list_items_filtered(None, Some("ssh_key"), None)
        .await?;
    let mut identities = Vec::new();
    for item in items {
        let vault_name = broker
            .vault_name_for_uuid(&item.vault_uuid)
            .await
            .unwrap_or_default();
        let Some(pub_pem) = extract_field(&item, "public_key") else {
            continue;
        };
        let Ok(pk) = PublicKey::from_openssh(&pub_pem) else {
            continue;
        };
        let Ok(blob) = pk.to_bytes() else {
            continue;
        };
        let algorithm = match pk.algorithm() {
            ssh_key::Algorithm::Ed25519 => "ssh-ed25519",
            ssh_key::Algorithm::Rsa { .. } => "ssh-rsa",
            _ => continue,
        };
        identities.push(AgentIdentity {
            vault: vault_name,
            uuid: item.uuid.clone(),
            title: item.title.clone(),
            blob,
            algorithm,
        });
    }
    Ok(identities)
}

/// Wire-format blob for an OpenSSH public key string (`ssh-ed25519 AAAA...` / `ssh-rsa AAAA...`).
pub fn public_key_blob(pem: &str) -> Option<Vec<u8>> {
    let pk = PublicKey::from_openssh(pem.trim()).ok()?;
    match pk.algorithm() {
        ssh_key::Algorithm::Ed25519 | ssh_key::Algorithm::Rsa { .. } => pk.to_bytes().ok(),
        _ => None,
    }
}

/// Algorithm name for an OpenSSH public key string (`ssh-ed25519` / `ssh-rsa`).
pub fn identity_algorithm(pem: &str) -> Option<&'static str> {
    match PublicKey::from_openssh(pem.trim()).ok()?.algorithm() {
        ssh_key::Algorithm::Ed25519 => Some("ssh-ed25519"),
        ssh_key::Algorithm::Rsa { .. } => Some("ssh-rsa"),
        _ => None,
    }
}

async fn identity_for_blob(
    broker: &VaultBroker,
    blob: &[u8],
) -> Result<(AgentIdentity, crate::protocol::b5::DecryptedItem)> {
    let items = broker
        .list_items_filtered(None, Some("ssh_key"), None)
        .await?;
    for item in items {
        let Some(pub_pem) = extract_field(&item, "public_key") else {
            continue;
        };
        let Ok(pk) = PublicKey::from_openssh(&pub_pem) else {
            continue;
        };
        let Ok(candidate) = pk.to_bytes() else {
            continue;
        };
        if candidate == blob {
            let vault_name = broker
                .vault_name_for_uuid(&item.vault_uuid)
                .await
                .unwrap_or_default();
            let algorithm = match pk.algorithm() {
                ssh_key::Algorithm::Ed25519 => "ssh-ed25519",
                ssh_key::Algorithm::Rsa { .. } => "ssh-rsa",
                _ => "unknown",
            };
            return Ok((
                AgentIdentity {
                    vault: vault_name,
                    uuid: item.uuid.clone(),
                    title: item.title.clone(),
                    blob: candidate,
                    algorithm,
                },
                item,
            ));
        }
    }
    Err(OpError::NotFound("no matching SSH key identity".into()))
}

/// Sign `data` with the vault key matching `blob`, authorizing via the policy engine under
/// `AccessMode::SshSign`. Returns the SSH signature blob (`<string algo><string signature>`).
pub async fn sign_identity(
    broker: &VaultBroker,
    caller: &str,
    capability_token: Option<&str>,
    blob: &[u8],
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>> {
    let (identity, item) = identity_for_blob(broker, blob).await?;
    broker
        .policy()
        .authorize(AuthzRequest {
            caller: caller.to_string(),
            action: "ssh_agent_sign".into(),
            vault: Some(identity.vault.clone()),
            item: Some(item.title.clone()),
            field: Some("private_key".into()),
            category: Some(item.category_uuid.clone()),
            tags: crate::broker::item_tags(&item),
            mode: AccessMode::SshSign,
            capability_token: capability_token.map(str::to_string),
        })
        .await?;

    let Some(priv_pem) = extract_field(&item, "private_key") else {
        return Err(OpError::NotFound(format!(
            "item '{}' has no private_key field",
            item.title
        )));
    };
    let private = PrivateKey::from_openssh(priv_pem.trim())
        .map_err(|e| OpError::Crypto(format!("failed to parse OpenSSH private key: {e}")))?;

    let mut out = Vec::new();
    match private.key_data() {
        ssh_key::private::KeypairData::Ed25519(kp) => {
            let sk = ed25519_dalek::SigningKey::from_bytes(kp.private.as_ref());
            let sig = sk.sign(data);
            put_str(&mut out, b"ssh-ed25519");
            put_str(&mut out, sig.to_bytes().as_slice());
        }
        ssh_key::private::KeypairData::Rsa(kp) => {
            let rsa_key = rsa::PrivateKey::try_from(kp)
                .map_err(|e| OpError::Crypto(format!("failed to load RSA key: {e}")))?;
            // rsa 0.10 exposes prehash signing; hash the challenge with the matching digest.
            let (algo, digest): (&str, Vec<u8>) = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                ("rsa-sha2-512", Sha512Digest::digest(data).to_vec())
            } else {
                ("rsa-sha2-256", Sha256Digest::digest(data).to_vec())
            };
            let signature = match algo {
                "rsa-sha2-512" => {
                    let sk = SigningKey::<sha2::Sha512>::new(rsa_key);
                    sig_bytes(sk.sign_prehash(&digest).map_err(|e| {
                        OpError::Crypto(format!("RSA-SHA512 signature failed: {e}"))
                    })?)
                }
                _ => {
                    let sk = SigningKey::<sha2::Sha256>::new(rsa_key);
                    sig_bytes(sk.sign_prehash(&digest).map_err(|e| {
                        OpError::Crypto(format!("RSA-SHA256 signature failed: {e}"))
                    })?)
                }
            };
            put_str(&mut out, algo.as_bytes());
            put_str(&mut out, &signature);
        }
        _ => {
            return Err(OpError::Crypto(
                "unsupported SSH key algorithm (only Ed25519 and RSA)".into(),
            ));
        }
    }
    Ok(out)
}

/// Signature bytes for a PKCS#1 v1.5 signature (works across `signature` crate versions).
fn sig_bytes(sig: rsa::pkcs1v15::Signature) -> Vec<u8> {
    use rsa::signature::SignatureEncoding;
    sig.to_vec()
}

fn encode_identities(identities: &[AgentIdentity]) -> Vec<u8> {
    let mut out = vec![SSH2_AGENT_IDENTITIES_ANSWER];
    put_u32(&mut out, identities.len() as u32);
    for id in identities {
        put_str(&mut out, &id.blob);
        put_str(&mut out, id.title.as_bytes());
    }
    out
}

async fn handle_agent_message(
    broker: &VaultBroker,
    caller: &str,
    capability_token: Option<&str>,
    msg_type: u8,
    payload: &[u8],
) -> Vec<u8> {
    match msg_type {
        SSH2_AGENTC_REQUEST_IDENTITIES => match list_identities(broker).await {
            Ok(identities) => encode_identities(&identities),
            Err(_) => vec![SSH_AGENT_FAILURE],
        },
        SSH2_AGENTC_SIGN_REQUEST => {
            let mut offset = 0usize;
            let parsed = (|| {
                let blob = read_str(payload, &mut offset)?;
                let data = read_str(payload, &mut offset)?;
                let flags = read_u32(payload, &mut offset)?;
                Ok((blob, data, flags))
            })();
            match parsed {
                Ok((blob, data, flags)) => {
                    match sign_identity(broker, caller, capability_token, &blob, &data, flags).await
                    {
                        Ok(sig_blob) => {
                            let mut out = vec![SSH2_AGENT_SIGN_RESPONSE];
                            put_str(&mut out, &sig_blob);
                            out
                        }
                        Err(_) => vec![SSH_AGENT_FAILURE],
                    }
                }
                Err(()) => vec![SSH_AGENT_FAILURE],
            }
        }
        _ => vec![SSH_AGENT_FAILURE],
    }
}

#[cfg(unix)]
pub async fn run_ssh_agent(
    broker: VaultBroker,
    caller: String,
    capability_token: Option<String>,
    socket_path: &Path,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    unsafe {
        libc::umask(0o077);
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = tokio::net::UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    tracing::info!(
        "SSH agent listening on {} (set SSH_AUTH_SOCK={})",
        socket_path.display(),
        socket_path.display()
    );
    let broker = std::sync::Arc::new(broker);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else {
                    continue;
                };
                let broker = broker.clone();
                let caller = caller.clone();
                let capability_token = capability_token.clone();
                tokio::spawn(async move {
                    loop {
                        let mut len_buf = [0u8; 4];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        if len == 0 || len > MAX_MESSAGE_BYTES {
                            break;
                        }
                        let mut payload = vec![0u8; len];
                        if stream.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        let msg_type = payload[0];
                        let body = payload[1..].to_vec();
                        let response = handle_agent_message(
                            &broker,
                            &caller,
                            capability_token.as_deref(),
                            msg_type,
                            &body,
                        )
                        .await;
                        let mut framed = Vec::with_capacity(4 + response.len());
                        put_u32(&mut framed, response.len() as u32);
                        framed.extend_from_slice(&response);
                        if stream.write_all(&framed).await.is_err() {
                            break;
                        }
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

/// Fuzzing entry point: parse an agent message payload the same way the framing loop does.
/// Returns (blob, data, flags) for sign requests; None for malformed frames.
#[doc(hidden)]
pub fn parse_wire_payload(payload: &[u8]) -> Option<(Vec<u8>, Vec<u8>, u32)> {
    let mut offset = 0usize;
    let blob = read_str(payload, &mut offset).ok()?;
    let data = read_str(payload, &mut offset).ok()?;
    let flags = read_u32(payload, &mut offset).ok()?;
    Some((blob, data, flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_framing_roundtrip() {
        let mut out = Vec::new();
        put_u32(&mut out, 0x0102_0304);
        put_str(&mut out, b"hello");
        let mut offset = 0usize;
        assert_eq!(read_u32(&out, &mut offset), Ok(0x0102_0304));
        assert_eq!(read_str(&out, &mut offset), Ok(b"hello".to_vec()));
        assert!(read_str(&out, &mut offset).is_err());
    }

    #[test]
    fn identities_answer_encodes_count_and_comments() {
        let ids = vec![AgentIdentity {
            vault: "Dev".into(),
            uuid: "u1".into(),
            title: "dev key".into(),
            blob: vec![1, 2, 3],
            algorithm: "ssh-ed25519",
        }];
        let enc = encode_identities(&ids);
        assert_eq!(enc[0], SSH2_AGENT_IDENTITIES_ANSWER);
        assert_eq!(&enc[1..5], &1u32.to_be_bytes());
        assert!(enc.windows(7).any(|w| w == b"dev key"));
    }

    #[test]
    fn mlock_helper_is_noop_safe() {
        crate::crypto::mlock_best_effort(&[1u8, 2, 3]);
        crate::crypto::mlock_best_effort(&[]);
    }
}
