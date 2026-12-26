use crate::error::{OpError, Result};
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit},
};
use base64::{Engine as _, engine::general_purpose};
use rand::Rng;
use rsa::{BoxedUint, Oaep, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};

/// Decode standard or URL-safe base64 (with or without padding), matching 1Password's JWE/JWK fields.
pub fn b64_decode(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| general_purpose::STANDARD.decode(trimmed))
        .map_err(|e| OpError::Crypto(format!("base64 decode failed: {e}")))
}

pub fn b64url_encode(data: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// 1Password B5 symmetric encrypted envelope (`A256GCM`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymEncryptedData {
    pub kid: String,
    pub enc: String,
    #[serde(default = "default_cty")]
    pub cty: String,
    pub iv: String,
    pub data: String,
}

/// 1Password B5 password-sealed master keyset envelope (`PBES2g-HS256` + `A256GCM`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasswordEncryptedKey {
    pub kid: String,
    pub enc: String,
    #[serde(default = "default_cty")]
    pub cty: String,
    pub iv: String,
    pub data: String,
    pub alg: String,
    pub p2c: u32,
    pub p2s: String,
}

/// 1Password B5 asymmetric encrypted envelope (`RSA-OAEP` / `RSA-OAEP-256`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsymEncryptedData {
    pub kid: String,
    pub enc: String,
    #[serde(default = "default_cty")]
    pub cty: String,
    pub data: String,
}

fn default_cty() -> String {
    "b5+jwk+json".to_string()
}

/// Symmetric JWK (`kty: "oct"`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymmetricJwk {
    pub kty: String,
    pub k: String,
    pub kid: String,
    #[serde(default)]
    pub alg: Option<String>,
}

use zeroize::{Zeroize, ZeroizeOnDrop};

/// RSA Private JWK (`kty: "RSA"`).
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RsaPrivateJwk {
    pub kty: String,
    pub kid: String,
    pub n: String,
    pub e: String,
    pub d: String,
    pub p: String,
    pub q: String,
    #[serde(default)]
    pub dp: Option<String>,
    #[serde(default)]
    pub dq: Option<String>,
    #[serde(default)]
    pub qi: Option<String>,
}

/// RSA Public JWK (`kty: "RSA"`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RsaPublicJwk {
    pub kty: String,
    pub kid: String,
    pub n: String,
    pub e: String,
}

impl SymmetricJwk {
    pub fn key_bytes(&self) -> Result<[u8; 32]> {
        let bytes = b64_decode(&self.k)?;
        if bytes.len() != 32 {
            return Err(OpError::Crypto(format!(
                "expected 32-byte symmetric key, got {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

impl RsaPrivateJwk {
    pub fn to_private_key(&self) -> Result<PrivateKey> {
        let uint = |field: &str| -> Result<BoxedUint> {
            Ok(BoxedUint::from_be_slice_vartime(&b64_decode(field)?))
        };
        let n = uint(&self.n)?;
        let e = uint(&self.e)?;
        let d = uint(&self.d)?;
        let p = uint(&self.p)?;
        let q = uint(&self.q)?;
        PrivateKey::from_components(n, e, d, vec![p, q])
            .map_err(|err| OpError::Crypto(format!("invalid RSA private JWK: {err}")))
    }
}

impl RsaPublicJwk {
    pub fn to_public_key(&self) -> Result<PublicKey> {
        let uint = |field: &str| -> Result<BoxedUint> {
            Ok(BoxedUint::from_be_slice_vartime(&b64_decode(field)?))
        };
        let n = uint(&self.n)?;
        let e = uint(&self.e)?;
        PublicKey::new(n, e)
            .map_err(|err| OpError::Crypto(format!("invalid RSA public JWK: {err}")))
    }
}

pub fn encrypt_aes256_gcm(
    key: &[u8; 32],
    kid: &str,
    cty: &str,
    plaintext: &[u8],
) -> Result<SymEncryptedData> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| OpError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    let mut iv = [0u8; 12];
    rand::rng().fill_bytes(&mut iv);
    let ciphertext = cipher
        .encrypt(&iv.into(), plaintext)
        .map_err(|e| OpError::Crypto(format!("AES-256-GCM encrypt failed: {e}")))?;
    Ok(SymEncryptedData {
        kid: kid.to_string(),
        enc: "A256GCM".to_string(),
        cty: cty.to_string(),
        iv: b64url_encode(&iv),
        data: b64url_encode(&ciphertext),
    })
}

pub fn decrypt_aes256_gcm(key: &[u8; 32], iv_b64: &str, data_b64: &str) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| OpError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    let iv_vec = b64_decode(iv_b64)?;
    if iv_vec.len() != 12 {
        return Err(OpError::Crypto(format!(
            "expected 12-byte GCM IV, got {}",
            iv_vec.len()
        )));
    }
    let iv: [u8; 12] = iv_vec
        .as_slice()
        .try_into()
        .expect("12-byte IV checked above");
    let ciphertext = b64_decode(data_b64)?;
    cipher
        .decrypt(&iv.into(), ciphertext.as_ref())
        .map_err(|e| OpError::Crypto(format!("AES-256-GCM decrypt failed: {e}")))
}

pub fn encrypt_rsa_oaep(
    pub_key: &PublicKey,
    kid: &str,
    enc: &str,
    cty: &str,
    plaintext: &[u8],
) -> Result<AsymEncryptedData> {
    let mut rng = rand::rngs::SysRng;
    let ciphertext = match enc {
        "RSA-OAEP-256" => pub_key.encrypt(&mut rng, Oaep::<sha2::Sha256>::new(), plaintext),
        _ => pub_key.encrypt(&mut rng, Oaep::<sha1::Sha1>::new(), plaintext),
    }
    .map_err(|e| OpError::Crypto(format!("RSA-OAEP encrypt failed: {e}")))?;

    Ok(AsymEncryptedData {
        kid: kid.to_string(),
        enc: enc.to_string(),
        cty: cty.to_string(),
        data: b64url_encode(&ciphertext),
    })
}

pub fn decrypt_rsa_oaep(pri_key: &PrivateKey, env: &AsymEncryptedData) -> Result<Vec<u8>> {
    let ciphertext = b64_decode(&env.data)?;
    match env.enc.as_str() {
        "RSA-OAEP-256" => pri_key
            .decrypt(Oaep::<sha2::Sha256>::new(), &ciphertext)
            .map_err(|e| OpError::Crypto(format!("RSA-OAEP-256 decrypt failed: {e}"))),
        _ => pri_key
            .decrypt(Oaep::<sha1::Sha1>::new(), &ciphertext)
            .or_else(|_| pri_key.decrypt(Oaep::<sha2::Sha256>::new(), &ciphertext))
            .map_err(|e| OpError::Crypto(format!("RSA-OAEP decrypt failed: {e}"))),
    }
}
