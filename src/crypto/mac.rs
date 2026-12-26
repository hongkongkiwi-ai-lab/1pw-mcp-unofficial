use crate::crypto::jwe::b64url_encode;
use crate::error::{OpError, Result};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Session MAC & encryption keys derived from SRP session key `K` (per Token Security's analysis of `X-AgileBits-MAC`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub session_id: String,
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
    #[zeroize(skip)]
    req_counter: AtomicU64,
}

impl SessionKeys {
    /// Derive session encryption key and `X-AgileBits-MAC` HMAC key from SRP `K` and `session_id`.
    pub fn from_srp_key(session_id: impl Into<String>, srp_k: &[u8; 32]) -> Result<Self> {
        let session_id = session_id.into();
        let hk = Hkdf::<Sha256>::new(Some(session_id.as_bytes()), srp_k);
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        hk.expand(
            b"He never wears a Mac, in the pouring rain. Very strange.",
            &mut mac_key,
        )
        .map_err(|e| OpError::Crypto(format!("HKDF mac_key failed: {e}")))?;
        hk.expand(b"session-enc-key", &mut enc_key)
            .map_err(|e| OpError::Crypto(format!("HKDF enc_key failed: {e}")))?;

        Ok(Self {
            session_id,
            enc_key,
            mac_key,
            req_counter: AtomicU64::new(1),
        })
    }

    pub fn next_request_id(&self) -> u64 {
        self.req_counter.fetch_add(1, Ordering::SeqCst)
    }

    /// Build `X-AgileBits-MAC` header value: `v1|<req_id>|<base64url(HMAC-SHA256(mac_key, canonical))>`.
    pub fn sign_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<(u64, String)> {
        let req_id = self.next_request_id();
        let mac = self.compute_mac(req_id, method, path_and_query, body)?;
        Ok((req_id, format!("v1|{req_id}|{mac}")))
    }

    pub fn compute_mac(
        &self,
        req_id: u64,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<String> {
        let mut mac = HmacSha256::new_from_slice(&self.mac_key)
            .map_err(|e| OpError::Crypto(format!("HMAC init failed: {e}")))?;
        mac.update(self.session_id.as_bytes());
        mac.update(b"|");
        mac.update(method.to_ascii_uppercase().as_bytes());
        mac.update(b"|");
        mac.update(path_and_query.as_bytes());
        mac.update(b"|");
        mac.update(req_id.to_string().as_bytes());
        if !body.is_empty() {
            mac.update(b"|");
            mac.update(body);
        }
        let tag = mac.finalize().into_bytes();
        // 1Password uses truncated or full base64url HMAC; full 32-byte tag is standard.
        Ok(b64url_encode(&tag))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_sequential_requests_with_v1_header() {
        let keys = SessionKeys::from_srp_key("sess-1234", &[7u8; 32]).unwrap();
        let (id1, hdr1) = keys.sign_request("GET", "/api/v1/account", b"").unwrap();
        let (id2, hdr2) = keys.sign_request("GET", "/api/v1/account", b"").unwrap();
        assert_eq!(id1, 1);
        assert_eq!(id2, 2);
        assert!(hdr1.starts_with("v1|1|"));
        assert!(hdr2.starts_with("v1|2|"));
        assert_ne!(hdr1, hdr2);
    }
}
