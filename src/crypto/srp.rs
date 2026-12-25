use crate::error::{OpError, Result};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// RFC 5054 4096-bit safe prime modulus `N` (matching `1Password/srp` `RFC5054Group4096`).
pub const RFC5054_4096_N_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08",
    "8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B",
    "302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9",
    "A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6",
    "49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8",
    "FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C",
    "180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D",
    "04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D",
    "B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D226",
    "1AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFC",
    "E0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B26",
    "99C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB",
    "04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127",
    "D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199",
    "FFFFFFFFFFFFFFFF"
);

pub const RFC5054_4096_G: u32 = 5;
pub const RFC5054_4096_EXP_BYTES: usize = 38;

#[derive(Clone, Debug)]
pub struct SrpGroup {
    pub n: BigUint,
    pub g: BigUint,
    pub n_bytes: usize,
    pub exp_bytes: usize,
}

impl SrpGroup {
    pub fn rfc5054_4096() -> Self {
        let n = BigUint::parse_bytes(RFC5054_4096_N_HEX.as_bytes(), 16)
            .expect("valid RFC 5054 4096-bit prime");
        let n_bytes = n.to_bytes_be().len();
        Self {
            n,
            g: BigUint::from(RFC5054_4096_G),
            n_bytes,
            exp_bytes: RFC5054_4096_EXP_BYTES,
        }
    }

    pub fn pad(&self, v: &BigUint) -> Vec<u8> {
        let reduced = v % &self.n;
        let raw = reduced.to_bytes_be();
        if raw.len() >= self.n_bytes {
            raw[raw.len() - self.n_bytes..].to_vec()
        } else {
            let mut out = vec![0u8; self.n_bytes - raw.len()];
            out.extend_from_slice(&raw);
            out
        }
    }

    /// Multiplier `k = H(N || PAD(g))` (RFC 5054) or `H(N || g)` (non-std).
    pub fn compute_k(&self, std_padding: bool) -> BigUint {
        let mut h = Sha256::new();
        h.update(self.n.to_bytes_be());
        if std_padding {
            h.update(self.pad(&self.g));
        } else {
            h.update(self.g.to_bytes_be());
        }
        BigUint::from_bytes_be(&h.finalize())
    }

    pub fn is_public_valid(&self, pub_val: &BigUint) -> bool {
        let rem = pub_val % &self.n;
        rem != BigUint::ZERO
    }
}

/// Format BigUint as lowercase hex with leading zeros trimmed (matches `1Password/srp` `serverStyleHexFromBigInt`).
pub fn server_style_hex(v: &BigUint) -> String {
    let s = hex::encode(v.to_bytes_be());
    let trimmed = s.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn from_hex(s: &str) -> Result<BigUint> {
    let cleaned = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    BigUint::parse_bytes(cleaned.as_bytes(), 16)
        .ok_or_else(|| OpError::Srp(format!("invalid hex integer: {s}")))
}

/// SRP-6a client implementing `1Password/srp` (`SRPg-4096`, SHA-256).
pub struct SrpClient {
    group: SrpGroup,
    std_padding: bool,
    x: BigUint,
    k: BigUint,
    a: BigUint,
    pub_a: BigUint,
    pub_b: Option<BigUint>,
    session_key: Option<[u8; 32]>,
}

impl Drop for SrpClient {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.session_key {
            k.zeroize();
        }
    }
}

impl SrpClient {
    /// Create a new SRP-4096 client from `x` bytes (derived via 2SKD).
    pub fn new(x_bytes: &[u8], std_padding: bool) -> Self {
        let group = SrpGroup::rfc5054_4096();
        let k = group.compute_k(std_padding);
        let x = BigUint::from_bytes_be(x_bytes);
        let mut rng = rand::rng();
        let a = loop {
            let candidate = random_priv(&mut rng, group.exp_bytes);
            if candidate != BigUint::ZERO {
                break candidate;
            }
        };
        let pub_a = group.g.modpow(&a, &group.n);
        Self {
            group,
            std_padding,
            x,
            k,
            a,
            pub_a,
            pub_b: None,
            session_key: None,
        }
    }

    pub fn verifier(&self) -> BigUint {
        self.group.g.modpow(&self.x, &self.group.n)
    }

    pub fn ephemeral_public_a(&self) -> &BigUint {
        &self.pub_a
    }

    pub fn ephemeral_public_a_hex(&self) -> String {
        server_style_hex(&self.pub_a)
    }

    /// Process server's ephemeral public `B` and derive the 32-byte session key `K = SHA256(S)`.
    pub fn process_server_b(&mut self, b: BigUint) -> Result<[u8; 32]> {
        if !self.group.is_public_valid(&b) {
            return Err(OpError::Srp(
                "invalid server public key B (B mod N == 0)".into(),
            ));
        }

        let u = compute_u(&self.group, &self.pub_a, &b, self.std_padding)?;

        // S = (B - k * g^x)^(a + u * x) mod N
        let b_red = &b % &self.group.n;
        let gx = self.group.g.modpow(&self.x, &self.group.n);
        let kgx = (&self.k * &gx) % &self.group.n;
        let base = if b_red >= kgx {
            &b_red - &kgx
        } else {
            &b_red + &self.group.n - &kgx
        };
        let exp = &self.a + (&u * &self.x);
        let s = base.modpow(&exp, &self.group.n);

        let key: [u8; 32] = Sha256::digest(s.to_bytes_be()).into();
        self.pub_b = Some(b);
        self.session_key = Some(key);
        Ok(key)
    }

    /// Compute proof `M = H((H(N) XOR H(g)) || H(username) || salt || A || B || K)` (matches `1Password/srp/proof.go`).
    pub fn compute_m(&self, salt: &[u8], username: &str) -> Result<[u8; 32]> {
        let pub_b = self
            .pub_b
            .as_ref()
            .ok_or_else(|| OpError::Srp("server public B not set".into()))?;
        let key = self
            .session_key
            .ok_or_else(|| OpError::Srp("session key not derived".into()))?;
        Ok(compute_m_proof(
            &self.group,
            salt,
            username,
            &self.pub_a,
            pub_b,
            &key,
        ))
    }

    /// Compute client proof `H(A || M || K)` after verifying server proof `M`.
    pub fn compute_client_proof(&self, m: &[u8; 32]) -> Result<[u8; 32]> {
        let key = self
            .session_key
            .ok_or_else(|| OpError::Srp("session key not derived".into()))?;
        Ok(compute_client_proof(&self.pub_a, m, &key))
    }

    pub fn verify_server_proof(&self, salt: &[u8], username: &str, proof: &[u8]) -> Result<bool> {
        let expected = self.compute_m(salt, username)?;
        Ok(bool::from(expected.ct_eq(proof)))
    }
}

/// SRP-6a server (used for self-hosted mock/testing and verification).
pub struct SrpServer {
    group: SrpGroup,
    std_padding: bool,
    v: BigUint,
    b_priv: BigUint,
    pub_b: BigUint,
    pub_a: Option<BigUint>,
    session_key: Option<[u8; 32]>,
}

impl Drop for SrpServer {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.session_key {
            k.zeroize();
        }
    }
}

/// Uniform SRP private value in `[0, 2^(8*exp_bytes))` drawn from uniform random bytes.
fn random_priv<R: rand::Rng>(rng: &mut R, exp_bytes: usize) -> BigUint {
    let mut buf = vec![0u8; exp_bytes];
    rng.fill_bytes(&mut buf);
    BigUint::from_bytes_le(&buf)
}

impl SrpServer {
    pub fn new(v: BigUint, std_padding: bool) -> Self {
        let group = SrpGroup::rfc5054_4096();
        let k = group.compute_k(std_padding);
        let mut rng = rand::rng();
        let b_priv = loop {
            let candidate = random_priv(&mut rng, group.exp_bytes);
            if candidate != BigUint::ZERO {
                break candidate;
            }
        };
        // B = (k*v + g^b) mod N
        let term1 = (&k * &v) % &group.n;
        let term2 = group.g.modpow(&b_priv, &group.n);
        let pub_b = (&term1 + &term2) % &group.n;
        Self {
            group,
            std_padding,
            v,
            b_priv,
            pub_b,
            pub_a: None,
            session_key: None,
        }
    }

    pub fn ephemeral_public_b(&self) -> &BigUint {
        &self.pub_b
    }

    pub fn process_client_a(&mut self, a: BigUint) -> Result<[u8; 32]> {
        if !self.group.is_public_valid(&a) {
            return Err(OpError::Srp("invalid client public key A".into()));
        }
        let u = compute_u(&self.group, &a, &self.pub_b, self.std_padding)?;
        // S = (A * v^u)^b mod N
        let vu = self.v.modpow(&u, &self.group.n);
        let base = (&a * &vu) % &self.group.n;
        let s = base.modpow(&self.b_priv, &self.group.n);
        let key: [u8; 32] = Sha256::digest(s.to_bytes_be()).into();
        self.pub_a = Some(a);
        self.session_key = Some(key);
        Ok(key)
    }

    pub fn compute_m(&self, salt: &[u8], username: &str) -> Result<[u8; 32]> {
        let pub_a = self
            .pub_a
            .as_ref()
            .ok_or_else(|| OpError::Srp("client public A not set".into()))?;
        let key = self
            .session_key
            .ok_or_else(|| OpError::Srp("session key not derived".into()))?;
        Ok(compute_m_proof(
            &self.group,
            salt,
            username,
            pub_a,
            &self.pub_b,
            &key,
        ))
    }

    pub fn verify_client_proof(&self, m: &[u8; 32], proof: &[u8]) -> Result<bool> {
        let pub_a = self
            .pub_a
            .as_ref()
            .ok_or_else(|| OpError::Srp("client public A not set".into()))?;
        let key = self
            .session_key
            .ok_or_else(|| OpError::Srp("session key not derived".into()))?;
        let expected = compute_client_proof(pub_a, m, &key);
        Ok(bool::from(expected.ct_eq(proof)))
    }
}

fn compute_u(group: &SrpGroup, a: &BigUint, b: &BigUint, std_padding: bool) -> Result<BigUint> {
    let mut h = Sha256::new();
    if std_padding {
        h.update(group.pad(a));
        h.update(group.pad(b));
    } else {
        h.update(a.to_bytes_be());
        h.update(b.to_bytes_be());
    }
    let u = BigUint::from_bytes_be(&h.finalize());
    if u == BigUint::ZERO {
        return Err(OpError::Srp("scrambling parameter u == 0".into()));
    }
    Ok(u)
}

fn compute_m_proof(
    group: &SrpGroup,
    salt: &[u8],
    username: &str,
    a: &BigUint,
    b: &BigUint,
    key: &[u8; 32],
) -> [u8; 32] {
    let n_hash: [u8; 32] = Sha256::digest(group.n.to_bytes_be()).into();
    let g_hash: [u8; 32] = Sha256::digest(group.g.to_bytes_be()).into();
    let mut group_xor = [0u8; 32];
    for i in 0..32 {
        group_xor[i] = n_hash[i] ^ g_hash[i];
    }
    let u_hash: [u8; 32] = Sha256::digest(username.as_bytes()).into();

    let mut h = Sha256::new();
    h.update(group_xor);
    h.update(u_hash);
    h.update(salt);
    h.update(a.to_bytes_be());
    h.update(b.to_bytes_be());
    h.update(key);
    h.finalize().into()
}

fn compute_client_proof(a: &BigUint, m: &[u8; 32], key: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a.to_bytes_be());
    h.update(m);
    h.update(key);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_srp4096_handshake_succeeds() {
        let x_bytes = Sha256::digest(b"test-2skd-derived-secret");
        let mut client = SrpClient::new(&x_bytes, true);
        let verifier = client.verifier();

        let mut server = SrpServer::new(verifier, true);

        let a = client.ephemeral_public_a().clone();
        let b = server.ephemeral_public_b().clone();

        let k_client = client.process_server_b(b).unwrap();
        let k_server = server.process_client_a(a).unwrap();
        assert_eq!(k_client, k_server);

        let salt = b"random-srp-salt-bytes";
        let username = "alice@example.com";
        let server_m = server.compute_m(salt, username).unwrap();
        assert!(
            client
                .verify_server_proof(salt, username, &server_m)
                .unwrap()
        );

        let c_proof = client.compute_client_proof(&server_m).unwrap();
        assert!(server.verify_client_proof(&server_m, &c_proof).unwrap());
    }
}
