use crate::error::{OpError, Result};
use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2;
use rand::Rng;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Oaep, PrivateKey, PublicKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const BW_KDF_PBKDF2_SHA256: u8 = 0;
pub const BW_KDF_ARGON2ID: u8 = 1;
pub const DEFAULT_BW_PBKDF2_ITERATIONS: u32 = 600_000;
const MAX_BW_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// 32-byte Bitwarden master key derived from password + email via PBKDF2-SHA256 or Argon2id.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BitwardenMasterKey(pub [u8; 32]);

/// 64-byte Bitwarden stretched/symmetric key: 32-byte AES-256-CBC key + 32-byte HMAC-SHA256 key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BitwardenSymKey {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
}

impl BitwardenSymKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(OpError::Crypto(format!(
                "expected 64-byte Bitwarden symmetric key, got {}",
                bytes.len()
            )));
        }
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        enc_key.copy_from_slice(&bytes[..32]);
        mac_key.copy_from_slice(&bytes[32..64]);
        Ok(Self { enc_key, mac_key })
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.enc_key);
        out[32..64].copy_from_slice(&self.mac_key);
        out
    }

    pub fn random() -> Self {
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        rand::rng().fill_bytes(&mut enc_key);
        rand::rng().fill_bytes(&mut mac_key);
        Self { enc_key, mac_key }
    }
}

/// Bitwarden KDF parameters returned by `/identity/accounts/prelogin` or stored in snapshots.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenKdfParams {
    pub kdf: u8,
    pub kdf_iterations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
}

impl Default for BitwardenKdfParams {
    fn default() -> Self {
        Self {
            kdf: BW_KDF_PBKDF2_SHA256,
            kdf_iterations: DEFAULT_BW_PBKDF2_ITERATIONS,
            kdf_memory: None,
            kdf_parallelism: None,
        }
    }
}

/// Derive the 32-byte Bitwarden master key according to `kdf` parameters.
pub fn derive_master_key(
    email: &str,
    password: &str,
    params: &BitwardenKdfParams,
) -> Result<BitwardenMasterKey> {
    let salt_email = email.trim().to_lowercase();
    match params.kdf {
        BW_KDF_PBKDF2_SHA256 => {
            if params.kdf_iterations == 0 || params.kdf_iterations > MAX_BW_PBKDF2_ITERATIONS {
                return Err(OpError::Crypto(format!(
                    "invalid Bitwarden PBKDF2 iteration count: {}",
                    params.kdf_iterations
                )));
            }
            let mut key = [0u8; 32];
            pbkdf2::<HmacSha256>(
                password.as_bytes(),
                salt_email.as_bytes(),
                params.kdf_iterations,
                &mut key,
            )
            .map_err(|e| OpError::Crypto(format!("Bitwarden PBKDF2 failed: {e}")))?;
            Ok(BitwardenMasterKey(key))
        }
        BW_KDF_ARGON2ID => {
            let mem_mb = params.kdf_memory.unwrap_or(64).clamp(16, 1024);
            let t_cost = params.kdf_iterations.clamp(1, 20);
            let p_cost = params.kdf_parallelism.unwrap_or(4).clamp(1, 16);
            // Bitwarden hashes the lowercased email with SHA-256 as the Argon2id salt.
            let salt = Sha256::digest(salt_email.as_bytes());
            let a2_params = Params::new(mem_mb * 1024, t_cost, p_cost, Some(32))
                .map_err(|e| OpError::Crypto(format!("invalid Argon2id params: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
            let mut key = [0u8; 32];
            argon2
                .hash_password_into(password.as_bytes(), &salt, &mut key)
                .map_err(|e| OpError::Crypto(format!("Bitwarden Argon2id failed: {e}")))?;
            Ok(BitwardenMasterKey(key))
        }
        other => Err(OpError::Crypto(format!(
            "unsupported Bitwarden KDF type: {other}"
        ))),
    }
}

/// Bitwarden master password hash sent to `/connect/token`:
/// `Base64(PBKDF2-HMAC-SHA256(password = master_key, salt = password, iterations = 1, dkLen = 32))`.
pub fn derive_master_password_hash(master_key: &BitwardenMasterKey, password: &str) -> String {
    let mut hash = Zeroizing::new([0u8; 32]);
    let _ = pbkdf2::<HmacSha256>(&master_key.0, password.as_bytes(), 1, &mut *hash);
    general_purpose::STANDARD.encode(*hash)
}

/// Bitwarden stretched master key using **HKDF-Expand** (PRK = master_key directly, no Extract):
/// `enc_key = HKDF-SHA256-Expand(master_key, "enc", 32)`
/// `mac_key = HKDF-SHA256-Expand(master_key, "mac", 32)`
pub fn stretch_key(master_key: &BitwardenMasterKey) -> Result<BitwardenSymKey> {
    let hk = Hkdf::<Sha256>::from_prk(&master_key.0)
        .map_err(|e| OpError::Crypto(format!("HKDF from_prk failed: {e}")))?;
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hk.expand(b"enc", &mut enc_key)
        .map_err(|e| OpError::Crypto(format!("HKDF expand 'enc' failed: {e}")))?;
    hk.expand(b"mac", &mut mac_key)
        .map_err(|e| OpError::Crypto(format!("HKDF expand 'mac' failed: {e}")))?;
    Ok(BitwardenSymKey { enc_key, mac_key })
}

/// Encrypt plaintext as a Bitwarden Type 2 CipherString (`2.<iv>|<ct>|<mac>`).
pub fn encrypt_cipher_string(key: &BitwardenSymKey, plaintext: &[u8]) -> Result<String> {
    let mut iv = [0u8; 16];
    rand::rng().fill_bytes(&mut iv);
    let ct =
        Aes256CbcEnc::new(&key.enc_key.into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext);
    let mut mac = HmacSha256::new_from_slice(&key.mac_key).expect("HMAC accepts any key size");
    mac.update(&iv);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();
    Ok(format!(
        "2.{}|{}|{}",
        general_purpose::STANDARD.encode(iv),
        general_purpose::STANDARD.encode(&ct),
        general_purpose::STANDARD.encode(tag)
    ))
}

/// Decrypt a Bitwarden symmetric CipherString (`2.<iv>|<ct>|<mac>` or legacy `0.<iv>|<ct>`).
pub fn decrypt_cipher_string(
    key: &BitwardenSymKey,
    cipher_str: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let (ctype, payload) = cipher_str
        .trim()
        .split_once('.')
        .ok_or_else(|| OpError::Crypto("invalid Bitwarden cipher string (missing '.')".into()))?;
    match ctype {
        "2" => {
            let parts: Vec<&str> = payload.split('|').collect();
            if parts.len() != 3 {
                return Err(OpError::Crypto(
                    "invalid Bitwarden type-2 cipher string (expected iv|ct|mac)".into(),
                ));
            }
            let iv = general_purpose::STANDARD
                .decode(parts[0])
                .map_err(|e| OpError::Crypto(format!("invalid cipher iv base64: {e}")))?;
            let ct = general_purpose::STANDARD
                .decode(parts[1])
                .map_err(|e| OpError::Crypto(format!("invalid cipher ct base64: {e}")))?;
            let mac_bytes = general_purpose::STANDARD
                .decode(parts[2])
                .map_err(|e| OpError::Crypto(format!("invalid cipher mac base64: {e}")))?;
            if iv.len() != 16 {
                return Err(OpError::Crypto(format!(
                    "invalid AES-CBC IV length: {}",
                    iv.len()
                )));
            }
            let mut mac =
                HmacSha256::new_from_slice(&key.mac_key).expect("HMAC accepts any key size");
            mac.update(&iv);
            mac.update(&ct);
            let expected = mac.finalize().into_bytes();
            if !bool::from(expected.as_slice().ct_eq(&mac_bytes)) {
                return Err(OpError::Crypto(
                    "Bitwarden CipherString HMAC verification failed".into(),
                ));
            }
            let iv_arr: aes::cipher::Array<u8, _> = iv
                .as_slice()
                .try_into()
                .map_err(|_| OpError::Crypto("invalid AES-CBC IV length".into()))?;
            let pt = Aes256CbcDec::new(&key.enc_key.into(), &iv_arr)
                .decrypt_padded_vec::<Pkcs7>(&ct)
                .map_err(|_| OpError::Crypto("Bitwarden AES-256-CBC decrypt failed".into()))?;
            Ok(Zeroizing::new(pt))
        }
        "0" => {
            let parts: Vec<&str> = payload.split('|').collect();
            if parts.len() != 2 {
                return Err(OpError::Crypto(
                    "invalid Bitwarden type-0 cipher string (expected iv|ct)".into(),
                ));
            }
            let iv = general_purpose::STANDARD
                .decode(parts[0])
                .map_err(|e| OpError::Crypto(format!("invalid cipher iv base64: {e}")))?;
            let ct = general_purpose::STANDARD
                .decode(parts[1])
                .map_err(|e| OpError::Crypto(format!("invalid cipher ct base64: {e}")))?;
            let iv_arr: aes::cipher::Array<u8, _> = iv
                .as_slice()
                .try_into()
                .map_err(|_| OpError::Crypto("invalid legacy AES-CBC IV length".into()))?;
            let pt = Aes256CbcDec::new(&key.enc_key.into(), &iv_arr)
                .decrypt_padded_vec::<Pkcs7>(&ct)
                .map_err(|_| OpError::Crypto("Bitwarden legacy AES-CBC decrypt failed".into()))?;
            Ok(Zeroizing::new(pt))
        }
        other => Err(OpError::Crypto(format!(
            "unsupported Bitwarden symmetric cipher type: {other}"
        ))),
    }
}

/// Encrypt a symmetric key (or arbitrary bytes) using RSA-2048-OAEP-SHA1 (`4.<ct>`).
pub fn encrypt_rsa_cipher_string(pub_key: &PublicKey, plaintext: &[u8]) -> Result<String> {
    let mut rng = rand::rngs::SysRng;
    let ct = pub_key
        .encrypt(&mut rng, Oaep::<sha1::Sha1>::new(), plaintext)
        .map_err(|e| OpError::Crypto(format!("Bitwarden RSA-OAEP encrypt failed: {e}")))?;
    Ok(format!("4.{}", general_purpose::STANDARD.encode(ct)))
}

/// Decrypt a Bitwarden RSA-OAEP CipherString (`4.<ct>` = SHA-1, `3.<ct>` = SHA-256).
pub fn decrypt_rsa_cipher_string(
    pri_key: &PrivateKey,
    cipher_str: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let (ctype, payload) = cipher_str
        .trim()
        .split_once('.')
        .ok_or_else(|| OpError::Crypto("invalid Bitwarden RSA cipher string".into()))?;
    let ct = general_purpose::STANDARD
        .decode(payload)
        .map_err(|e| OpError::Crypto(format!("invalid RSA cipher base64: {e}")))?;
    let pt = match ctype {
        "4" => pri_key
            .decrypt(Oaep::<sha1::Sha1>::new(), &ct)
            .map_err(|e| OpError::Crypto(format!("Bitwarden RSA-OAEP-SHA1 decrypt failed: {e}")))?,
        "3" => pri_key
            .decrypt(Oaep::<sha2::Sha256>::new(), &ct)
            .map_err(|e| {
                OpError::Crypto(format!("Bitwarden RSA-OAEP-SHA256 decrypt failed: {e}"))
            })?,
        other => {
            return Err(OpError::Crypto(format!(
                "unsupported Bitwarden RSA cipher type: {other}"
            )));
        }
    };
    Ok(Zeroizing::new(pt))
}

/// Decrypt a Bitwarden PKCS#8 DER RSA private key protected by the user's symmetric key.
pub fn decrypt_private_key(sym_key: &BitwardenSymKey, enc_private_key: &str) -> Result<PrivateKey> {
    let der = decrypt_cipher_string(sym_key, enc_private_key)?;
    PrivateKey::from_pkcs8_der(&der)
        .map_err(|e| OpError::Crypto(format!("invalid Bitwarden PKCS#8 RSA key: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::EncodePrivateKey;

    #[test]
    fn pbkdf2_and_hkdf_expand_roundtrip_cipher_string() {
        let params = BitwardenKdfParams {
            kdf: BW_KDF_PBKDF2_SHA256,
            kdf_iterations: 1000,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let mk = derive_master_key("User@Example.com", "correct-horse", &params).unwrap();
        let stretched = stretch_key(&mk).unwrap();
        let user_key = BitwardenSymKey::random();
        let wrapped = encrypt_cipher_string(&stretched, &*user_key.to_bytes()).unwrap();
        assert!(wrapped.starts_with("2."));
        let unwrapped = decrypt_cipher_string(&stretched, &wrapped).unwrap();
        let recovered = BitwardenSymKey::from_bytes(&unwrapped).unwrap();
        assert_eq!(recovered.enc_key, user_key.enc_key);
        assert_eq!(recovered.mac_key, user_key.mac_key);
    }

    #[test]
    fn rejects_tampered_mac() {
        let key = BitwardenSymKey::random();
        let cs = encrypt_cipher_string(&key, b"super-secret").unwrap();
        let mut tampered = cs.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(decrypt_cipher_string(&key, &tampered).is_err());
    }

    #[test]
    fn argon2id_kdf_and_rsa_org_key_unwrap() {
        let params = BitwardenKdfParams {
            kdf: BW_KDF_ARGON2ID,
            kdf_iterations: 1,
            kdf_memory: Some(16),
            kdf_parallelism: Some(1),
        };
        let mk = derive_master_key("alice@example.com", "battery-staple", &params).unwrap();
        let stretched = stretch_key(&mk).unwrap();
        let mut rng = rand::rngs::SysRng;
        let pri = PrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = pri.to_public_key();
        let der = pri.to_pkcs8_der().unwrap();
        let enc_pri = encrypt_cipher_string(&stretched, der.as_bytes()).unwrap();
        let dec_pri = decrypt_private_key(&stretched, &enc_pri).unwrap();

        let org_key = BitwardenSymKey::random();
        let enc_org = encrypt_rsa_cipher_string(&pub_key, &*org_key.to_bytes()).unwrap();
        assert!(enc_org.starts_with("4."));
        let dec_org = decrypt_rsa_cipher_string(&dec_pri, &enc_org).unwrap();
        let recovered = BitwardenSymKey::from_bytes(&dec_org).unwrap();
        assert_eq!(recovered.enc_key, org_key.enc_key);
    }
}
