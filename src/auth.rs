use crate::error::{OpError, Result};
use crate::policy::AccessMode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const DEFAULT_KEYCHAIN_SERVICE: &str = "1pw-mcp";

/// Named credential slots supported by the OS keychain / credential store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialSlot {
    Password,
    SecretKey,
    ApiToken,
    LeaseSecret,
}

impl CredentialSlot {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::SecretKey => "secret_key",
            Self::ApiToken => "api_token",
            Self::LeaseSecret => "lease_secret",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "password" | "pass" | "mp" => Ok(Self::Password),
            "secret_key" | "secret-key" | "sk" => Ok(Self::SecretKey),
            "api_token" | "api-token" | "token" => Ok(Self::ApiToken),
            "lease_secret" | "lease-secret" => Ok(Self::LeaseSecret),
            other => Err(OpError::Protocol(format!(
                "unknown credential slot '{other}' (expected: password, secret-key, api-token, lease-secret)"
            ))),
        }
    }

    pub fn all() -> &'static [CredentialSlot] {
        &[
            Self::Password,
            Self::SecretKey,
            Self::ApiToken,
            Self::LeaseSecret,
        ]
    }
}

/// Multi-source credential resolution inputs for a single secret.
pub struct SecretResolutionInput<'a> {
    pub label: &'a str,
    pub slot: CredentialSlot,
    pub account: &'a str,
    pub file: Option<&'a Path>,
    pub cmd: Option<&'a str>,
    pub direct: Option<&'a str>,
    pub use_keychain: bool,
    pub keychain_service: &'a str,
    pub prompt_if_missing: bool,
}

/// Resolve a secret using the precedence chain:
/// 1. Secret file (`--*-file` / `OP1_*_FILE`)
/// 2. External command (`--*-cmd` / `OP1_*_CMD`, e.g. `pass`, `gpg`, `sops`, `vault`, `aws`)
/// 3. Direct value / environment variable (`--*` / `OP1_*`)
/// 4. OS Keychain / Secret Service / Windows DPAPI (`--keychain` / `OP1_KEYCHAIN=1`)
/// 5. Interactive hidden TTY prompt (`--prompt` when on a TTY)
pub fn resolve_secret(input: &SecretResolutionInput<'_>) -> Result<Option<Zeroizing<String>>> {
    if let Some(path) = input.file {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            OpError::Protocol(format!(
                "failed to read {} file {}: {e}",
                input.label,
                path.display()
            ))
        })?;
        return Ok(Some(Zeroizing::new(
            raw.trim_end_matches(['\r', '\n']).to_string(),
        )));
    }

    if let Some(cmd) = input.cmd
        && !cmd.trim().is_empty()
    {
        return Ok(Some(run_secret_command(cmd, input.label)?));
    }

    if let Some(val) = input.direct
        && !val.is_empty()
    {
        return Ok(Some(Zeroizing::new(val.to_string())));
    }

    if input.use_keychain
        && let Some(val) = keychain_get(input.keychain_service, input.account, input.slot)?
    {
        return Ok(Some(val));
    }

    if input.prompt_if_missing {
        let prompted = read_hidden_tty_prompt(&format!("Enter {}: ", input.label))?;
        if !prompted.is_empty() {
            return Ok(Some(prompted));
        }
    }

    Ok(None)
}

/// Execute a shell command that prints a secret to stdout (e.g. `pass show ...`, `sops -d ...`).
/// Scrubs all `OP1_*` environment variables before spawning to prevent secret leakage into helper commands.
pub fn run_secret_command(cmd: &str, label: &str) -> Result<Zeroizing<String>> {
    #[cfg(unix)]
    let mut command = {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(cmd);
        c
    };

    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd]);
        c
    };

    for (k, _) in std::env::vars() {
        if k.starts_with("OP1_") {
            command.env_remove(&k);
        }
    }

    let output = command
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| OpError::Protocol(format!("failed to run {label} command: {e}")))?;

    if !output.status.success() {
        return Err(OpError::Protocol(format!(
            "{label} command exited with status {}",
            output.status
        )));
    }
    let val = String::from_utf8(output.stdout)
        .map_err(|_| OpError::Protocol(format!("{label} command output is not valid UTF-8")))?;
    let trimmed = val.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        return Err(OpError::Protocol(format!(
            "{label} command returned empty output"
        )));
    }
    Ok(Zeroizing::new(trimmed))
}

fn keychain_account_key(account: &str, slot: CredentialSlot) -> String {
    let acct = if account.trim().is_empty() {
        "default"
    } else {
        account.trim()
    };
    format!("{acct}:{}", slot.as_str())
}

/// Store a credential in the OS keychain (macOS Keychain, Linux Secret Service, Windows DPAPI).
pub fn keychain_set(service: &str, account: &str, slot: CredentialSlot, value: &str) -> Result<()> {
    if service.contains(['\r', '\n', '\0'])
        || account.contains(['\r', '\n', '\0'])
        || value.contains(['\r', '\n', '\0'])
    {
        return Err(OpError::Protocol(
            "keychain service, account, and value must not contain CR, LF, or NUL bytes".into(),
        ));
    }
    let key = keychain_account_key(account, slot);

    #[cfg(target_os = "macos")]
    {
        // Use `/usr/bin/security -i` (stdin) so the secret never appears in `ps` CLI arguments.
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| OpError::Protocol(format!("failed to spawn macOS security CLI: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            let escaped_svc = escape_security_arg(service);
            let escaped_key = escape_security_arg(&key);
            let escaped_val = escape_security_arg(value);
            let line = Zeroizing::new(format!(
                "add-generic-password -U -s {escaped_svc} -a {escaped_key} -w {escaped_val}\n"
            ));
            stdin
                .write_all(line.as_bytes())
                .map_err(|e| OpError::Protocol(format!("failed writing to security CLI: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| OpError::Protocol(format!("security CLI failed: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(OpError::Protocol(format!(
                "macOS Keychain store failed: {}",
                err.trim()
            )));
        }
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let label = format!("{service} ({key})");
        let mut child = Command::new("secret-tool")
            .args([
                "store", "--label", &label, "service", service, "account", &key,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                OpError::Protocol(format!(
                    "failed to spawn secret-tool (install libsecret-tools): {e}"
                ))
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(value.as_bytes())
                .map_err(|e| OpError::Protocol(format!("failed writing to secret-tool: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| OpError::Protocol(format!("secret-tool failed: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(OpError::Protocol(format!(
                "Linux Secret Service store failed: {}",
                err.trim()
            )));
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        let path = windows_dpapi_path(service, &key)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut child = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$raw = [Console]::In.ReadToEnd(); $sec = ConvertTo-SecureString $raw -AsPlainText -Force; $enc = ConvertFrom-SecureString $sec; Set-Content -Path $env:OP1_DPAPI_PATH -Value $enc -NoNewline",
            ])
            .env("OP1_DPAPI_PATH", &path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| OpError::Protocol(format!("failed to spawn powershell DPAPI: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(value.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(OpError::Protocol(format!(
                "Windows DPAPI store failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }
}

/// Retrieve a credential from the OS keychain. Returns `Ok(None)` if not found.
pub fn keychain_get(
    service: &str,
    account: &str,
    slot: CredentialSlot,
) -> Result<Option<Zeroizing<String>>> {
    let key = keychain_account_key(account, slot);

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("security")
            .args(["find-generic-password", "-s", service, "-a", &key, "-w"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| OpError::Protocol(format!("failed to run macOS security CLI: {e}")))?;
        if !out.status.success() {
            return Ok(None);
        }
        let val = String::from_utf8(out.stdout)
            .map_err(|_| OpError::Protocol("keychain entry is not valid UTF-8".into()))?;
        Ok(Some(Zeroizing::new(
            val.trim_end_matches(['\r', '\n']).to_string(),
        )))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let out = Command::new("secret-tool")
            .args(["lookup", "service", service, "account", &key])
            .stdin(Stdio::null())
            .output();
        let Ok(out) = out else {
            return Ok(None);
        };
        if !out.status.success() {
            return Ok(None);
        }
        let val = String::from_utf8(out.stdout)
            .map_err(|_| OpError::Protocol("secret-tool entry is not valid UTF-8".into()))?;
        let trimmed = val.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(Zeroizing::new(trimmed)))
        }
    }

    #[cfg(windows)]
    {
        let path = windows_dpapi_path(service, &key)?;
        if !path.exists() {
            return Ok(None);
        }
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$enc = Get-Content -Path $env:OP1_DPAPI_PATH -Raw; $sec = ConvertTo-SecureString $enc; $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec); try { [Console]::Out.Write([Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }",
            ])
            .env("OP1_DPAPI_PATH", &path)
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Ok(None);
        }
        let val = String::from_utf8(out.stdout)
            .map_err(|_| OpError::Protocol("DPAPI entry is not valid UTF-8".into()))?;
        Ok(Some(Zeroizing::new(val)))
    }
}

/// Delete a credential from the OS keychain. Returns `true` if removed.
pub fn keychain_delete(service: &str, account: &str, slot: CredentialSlot) -> Result<bool> {
    let key = keychain_account_key(account, slot);

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("security")
            .args(["delete-generic-password", "-s", service, "-a", &key])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| OpError::Protocol(format!("failed to run macOS security CLI: {e}")))?;
        Ok(out.status.success())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let out = Command::new("secret-tool")
            .args(["clear", "service", service, "account", &key])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| OpError::Protocol(format!("failed to run secret-tool: {e}")))?;
        Ok(out.status.success())
    }

    #[cfg(windows)]
    {
        let path = windows_dpapi_path(service, &key)?;
        if path.exists() {
            std::fs::remove_file(path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(target_os = "macos")]
fn escape_security_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' => {}
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(windows)]
fn windows_dpapi_path(service: &str, key: &str) -> Result<std::path::PathBuf> {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| OpError::Protocol("LOCALAPPDATA not set".into()))?;
    let safe_name = hex::encode(Sha256::digest(format!("{service}:{key}").as_bytes()));
    Ok(std::path::PathBuf::from(base)
        .join("1pw-mcp")
        .join("credentials")
        .join(format!("{safe_name}.dpapi")))
}

/// Read a secret interactively from `/dev/tty` with echo disabled (Unix) or hidden stdin.
pub fn read_hidden_tty_prompt(prompt: &str) -> Result<Zeroizing<String>> {
    #[cfg(unix)]
    {
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| OpError::Protocol(format!("no interactive TTY available: {e}")))?;
        write!(tty, "{prompt}")?;
        tty.flush()?;

        // Disable echo via termios with a Drop guard so the terminal is ALWAYS restored,
        // even on early return or panic (never leaves the user's TTY with echo disabled).
        let fd = std::os::fd::AsRawFd::as_raw_fd(&tty);
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(OpError::Protocol("tcgetattr failed".into()));
        }
        let mut no_echo = original;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
            return Err(OpError::Protocol("tcsetattr failed".into()));
        }
        let _echo_guard = TtyEchoRestore {
            fd,
            saved: original,
        };

        let mut reader = std::io::BufReader::new(tty.try_clone()?);
        let mut line = String::new();
        let read_res = reader.read_line(&mut line);

        let _ = writeln!(tty);
        read_res?;
        Ok(Zeroizing::new(
            line.trim_end_matches(['\r', '\n']).to_string(),
        ))
    }

    #[cfg(not(unix))]
    {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(Zeroizing::new(
            line.trim_end_matches(['\r', '\n']).to_string(),
        ))
    }
}

/// RAII guard restoring TTY echo settings on drop (covers panics and early returns).
#[cfg(unix)]
struct TtyEchoRestore {
    fd: std::os::fd::RawFd,
    saved: libc::termios,
}

#[cfg(unix)]
impl Drop for TtyEchoRestore {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

/// Named/scoped API token configuration (usable in `policy.toml` under `[[api_tokens]]`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApiTokenConfig {
    pub name: String,
    /// Preferred: hex-encoded SHA-256 digest of the raw token (so plaintext is never stored on disk).
    #[serde(default)]
    pub sha256: Option<String>,
    /// Optional raw token (for local testing; prefer `sha256` in production).
    #[serde(default)]
    pub token: Option<String>,
    /// Caller identity stamped into audit logs & policy rules when this token authenticates.
    #[serde(default)]
    pub caller: Option<String>,
    /// Optional vault restrictions for this token (empty = inherit broker allowlist).
    #[serde(default)]
    pub allowed_vaults: Vec<String>,
    /// Optional access mode restrictions for this token (empty = all modes permitted by policy).
    #[serde(default)]
    pub allowed_modes: Vec<AccessMode>,
}

/// Authenticated identity resolved from an incoming HTTP/MCP request.
#[derive(Clone, Debug)]
pub struct AuthIdentity {
    pub caller: String,
    pub method: &'static str,
    pub allowed_vaults: Vec<String>,
    pub allowed_modes: Vec<AccessMode>,
    /// SHA-256 fingerprint of the presented credential, bound cryptographically into session
    /// lease identity so `X-OP1-Caller` header spoofing cannot piggyback another client's lease.
    pub credential_fingerprint: Option<String>,
}

/// Multi-method token verifier supporting global Bearer/X-API-Key token + named scoped `[[api_tokens]]`.
#[derive(Clone, Default)]
pub struct TokenVerifier {
    global_hash: Option<[u8; 32]>,
    named: Vec<CompiledToken>,
}

#[derive(Clone)]
struct CompiledToken {
    name: String,
    caller: String,
    hash: [u8; 32],
    allowed_vaults: Vec<String>,
    allowed_modes: Vec<AccessMode>,
}

impl TokenVerifier {
    pub fn new(global_token: Option<&str>, configs: &[ApiTokenConfig]) -> Result<Self> {
        let global_hash = global_token
            .filter(|t| !t.is_empty())
            .map(|t| sha256_bytes(t.as_bytes()));

        let mut named = Vec::with_capacity(configs.len());
        for cfg in configs {
            let hash = if let Some(ref hex_digest) = cfg.sha256 {
                let bytes = hex::decode(hex_digest.trim()).map_err(|e| {
                    OpError::Protocol(format!("invalid sha256 for api_token '{}': {e}", cfg.name))
                })?;
                if bytes.len() != 32 {
                    return Err(OpError::Protocol(format!(
                        "api_token '{}' sha256 must be 64 hex characters",
                        cfg.name
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            } else if let Some(ref raw) = cfg.token {
                sha256_bytes(raw.as_bytes())
            } else {
                return Err(OpError::Protocol(format!(
                    "api_token '{}' must set either 'sha256' or 'token'",
                    cfg.name
                )));
            };
            named.push(CompiledToken {
                name: cfg.name.clone(),
                caller: cfg.caller.clone().unwrap_or_else(|| cfg.name.clone()),
                hash,
                allowed_vaults: cfg.allowed_vaults.clone(),
                allowed_modes: cfg.allowed_modes.clone(),
            });
        }
        Ok(Self { global_hash, named })
    }

    pub fn requires_auth(&self) -> bool {
        self.global_hash.is_some() || !self.named.is_empty()
    }

    /// Verify a raw token in constant time against global and named scoped tokens.
    pub fn verify(&self, raw_token: &str) -> Option<AuthIdentity> {
        let provided = sha256_bytes(raw_token.as_bytes());

        if let Some(expected) = self.global_hash
            && bool::from(provided.ct_eq(&expected))
        {
            return Some(AuthIdentity {
                caller: format!("tok_{}", hex::encode(&provided[..6])),
                method: "bearer",
                allowed_vaults: Vec::new(),
                allowed_modes: Vec::new(),
                credential_fingerprint: Some(hex::encode(&provided[..12])),
            });
        }

        for entry in &self.named {
            if bool::from(provided.ct_eq(&entry.hash)) {
                return Some(AuthIdentity {
                    caller: entry.caller.clone(),
                    method: "scoped_token",
                    allowed_vaults: entry.allowed_vaults.clone(),
                    allowed_modes: entry.allowed_modes.clone(),
                    credential_fingerprint: Some(hex::encode(&provided[..12])),
                });
            }
        }
        None
    }

    pub fn token_count(&self) -> usize {
        self.named.len() + usize::from(self.global_hash.is_some())
    }

    pub fn named_names(&self) -> Vec<String> {
        self.named.iter().map(|n| n.name.clone()).collect()
    }
}

pub fn sha256_hex(input: &str) -> String {
    hex::encode(sha256_bytes(input.as_bytes()))
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(bytes));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_verifier_supports_global_and_scoped_sha256_tokens() {
        let scoped_raw = "op1_tok_ci_runner_12345";
        let cfg = ApiTokenConfig {
            name: "ci-runner".into(),
            sha256: Some(sha256_hex(scoped_raw)),
            token: None,
            caller: Some("github-actions".into()),
            allowed_vaults: vec!["Dev-Agents".into()],
            allowed_modes: vec![AccessMode::BlindInject, AccessMode::Metadata],
        };
        let v = TokenVerifier::new(Some("global-master-tok"), &[cfg]).unwrap();
        assert!(v.requires_auth());
        assert_eq!(v.token_count(), 2);

        let id1 = v.verify("global-master-tok").unwrap();
        assert_eq!(id1.method, "bearer");

        let id2 = v.verify(scoped_raw).unwrap();
        assert_eq!(id2.caller, "github-actions");
        assert_eq!(id2.method, "scoped_token");
        assert_eq!(id2.allowed_vaults, vec!["Dev-Agents"]);
        assert_eq!(id2.allowed_modes.len(), 2);

        assert!(v.verify("wrong-token").is_none());
    }

    #[test]
    fn secret_command_provider_works() {
        let out = run_secret_command("echo secret-from-cmd", "test").unwrap();
        assert_eq!(out.as_str(), "secret-from-cmd");
    }
}
