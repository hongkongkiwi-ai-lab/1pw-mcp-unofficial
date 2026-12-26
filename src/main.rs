use anyhow::{Context, Result, bail};
use clap::{Args, CommandFactory, Parser, Subcommand};
use password_manager_mcp::audit::{AuditLogger, read_audit_tail, verify_audit_log};
use password_manager_mcp::auth::{
    CredentialSlot, DEFAULT_KEYCHAIN_SERVICE, SecretResolutionInput, keychain_delete, keychain_get,
    keychain_set, read_hidden_tty_prompt, resolve_secret, sha256_hex,
};
use password_manager_mcp::broker::{NewFieldSpec, VaultBroker, item_tags};
use password_manager_mcp::client::{DaemonClient, percent_encode};
use password_manager_mcp::crypto::auk::AccountUnlockKey;
use password_manager_mcp::crypto::secret_key::SecretKey;
use password_manager_mcp::mcp::{
    extract_field, extract_note, extract_ssh_key_info, item_summary, redact_concealed,
    resolve_op_uri_with_context, run_stdio,
};
use password_manager_mcp::otp::generate_totp_for_item;
use password_manager_mcp::policy::{
    AccessMode, ApprovalMode, AuthzRequest, PolicyConfig, PolicyEngine, mint_capability_token,
};
use password_manager_mcp::risk::GuardrailProfile;
use password_manager_mcp::server::{AppState, serve};
use password_manager_mcp::service::{
    ServiceConfig, install_service, service_status, uninstall_service,
};
use password_manager_mcp::store::{EncryptedSnapshot, write_atomic_0600};
use password_manager_mcp::tray::run_tray;
use rand::Rng;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "password-manager-mcp",
    version,
    about = "Generic self-hosted password manager (1Password B5 + Bitwarden official & self-hosted/Vaultwarden) MCP secret broker with multi-account support, tiered policy, session leases, webhooks, CLI, MCP stdio, and HTTP/UDS server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Per-user state directory (`~/.password-manager-mcp`) for daemon sockets and revocation files.
fn default_state_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".password-manager-mcp"))
}

#[derive(Args, Clone)]
struct UnlockArgs {
    /// Connect to a running `password-manager-mcp serve` daemon over HTTP or Unix Domain Socket (e.g. `http://127.0.0.1:8787` or `unix:///path/to/password-manager-mcp.sock`)
    #[arg(long, env = "OP1_DAEMON")]
    daemon: Option<String>,
    /// API token used when talking to `--daemon`
    #[arg(long, env = "OP1_API_TOKEN")]
    daemon_token: Option<String>,
    /// Local B5-encrypted snapshot file path
    #[arg(long, env = "OP1_SNAPSHOT")]
    snapshot: Option<PathBuf>,
    /// Live 1Password B5 server base URL (e.g. https://my.1password.com)
    #[arg(long, env = "OP1_SERVER")]
    server: Option<String>,
    /// 1Password account email (required unless using --daemon)
    #[arg(long, env = "OP1_EMAIL", default_value = "")]
    email: String,
    /// 1Password Master password (prefer --keychain, --password-file, --password-cmd, or OP1_PASSWORD)
    #[arg(long, env = "OP1_PASSWORD")]
    password: Option<String>,
    /// Read master password from a file (e.g. Docker/systemd secret)
    #[arg(long, env = "OP1_PASSWORD_FILE")]
    password_file: Option<PathBuf>,
    /// Execute a command that outputs the master password on stdout (e.g. `pass show 1pw/mp`)
    #[arg(long, env = "OP1_PASSWORD_CMD")]
    password_cmd: Option<String>,
    /// 1Password A3 Secret Key (prefer --keychain, --secret-key-file, --secret-key-cmd, or OP1_SECRET_KEY)
    #[arg(long, env = "OP1_SECRET_KEY")]
    secret_key: Option<String>,
    /// Read A3 Secret Key from a file (e.g. Docker/systemd secret)
    #[arg(long, env = "OP1_SECRET_KEY_FILE")]
    secret_key_file: Option<PathBuf>,
    /// Execute a command that outputs the A3 Secret Key on stdout (e.g. `sops -d ...`)
    #[arg(long, env = "OP1_SECRET_KEY_CMD")]
    secret_key_cmd: Option<String>,
    /// Fall back to OS Keychain (macOS Keychain / Linux Secret Service / Windows DPAPI)
    #[arg(long, env = "OP1_KEYCHAIN", default_value_t = false)]
    keychain: bool,
    /// Custom OS keychain service name
    #[arg(long, env = "OP1_KEYCHAIN_SERVICE", default_value = DEFAULT_KEYCHAIN_SERVICE)]
    keychain_service: String,
    /// Prompt interactively on /dev/tty with echo disabled if credentials are missing
    #[arg(long, env = "OP1_PROMPT", default_value_t = false)]
    prompt: bool,
    /// Restrict broker to these vault names or UUIDs (comma-separated or repeated)
    #[arg(long, env = "OP1_ALLOW_VAULTS", value_delimiter = ',')]
    allow_vaults: Vec<String>,
    /// Auto-lock TTL in seconds (0 = no expiry)
    #[arg(long, env = "OP1_TTL_SECS", default_value_t = 3600)]
    ttl_secs: u64,
    /// Path to tiered policy.toml file
    #[arg(long, env = "OP1_POLICY")]
    policy: Option<PathBuf>,
    /// Override approval mode: non-interactive | prompt | native | touchid | webhook
    #[arg(long, env = "OP1_APPROVAL_MODE")]
    approval_mode: Option<String>,
    /// Override guardrail profile: read_only | strict | guarded | auto | full
    #[arg(long, env = "OP1_GUARDRAIL_PROFILE")]
    guardrail_profile: Option<String>,
    /// Optional OpenAI-compatible fast-model endpoint for AI risk analysis (metadata-only, never secrets)
    #[arg(long, env = "OP1_RISK_MODEL_URL")]
    risk_model_url: Option<String>,
    /// Fast model name for AI risk analysis (e.g. gpt-4o-mini, gemini-2.5-flash-lite, llama-3.1-8b-instant)
    #[arg(long, env = "OP1_RISK_MODEL")]
    risk_model: Option<String>,
    /// Optional API key for the AI risk model endpoint
    #[arg(long, env = "OP1_RISK_API_KEY")]
    risk_api_key: Option<String>,
    /// Path to append-only hash-chained JSONL audit log
    #[arg(long, env = "OP1_AUDIT_LOG")]
    audit_log: Option<PathBuf>,
    /// Path persisting revoked capability-token JTIs (survives daemon restarts)
    #[arg(long, env = "OP1_REVOCATION_FILE")]
    revocation_file: Option<PathBuf>,
    /// Signed capability lease token for non-interactive unattended runs
    #[arg(long, env = "OP1_LEASE")]
    lease: Option<String>,
    /// HMAC-SHA256 secret used to verify OP1_LEASE capability tokens & signed webhook callbacks
    #[arg(long, env = "OP1_LEASE_SECRET")]
    lease_secret: Option<String>,
    /// Read OP1_LEASE_SECRET from a file
    #[arg(long, env = "OP1_LEASE_SECRET_FILE")]
    lease_secret_file: Option<PathBuf>,
    /// Execute a command that outputs OP1_LEASE_SECRET on stdout
    #[arg(long, env = "OP1_LEASE_SECRET_CMD")]
    lease_secret_cmd: Option<String>,
    /// Caller identity recorded in audit logs and approval prompts
    #[arg(long, env = "OP1_CALLER", default_value = "cli")]
    caller: String,
}

impl UnlockArgs {
    fn daemon_client(&self) -> Result<Option<DaemonClient>> {
        match &self.daemon {
            Some(ep) => Ok(Some(DaemonClient::new(
                ep,
                self.daemon_token.clone(),
                self.lease.clone(),
                self.caller.clone(),
            )?)),
            None => Ok(None),
        }
    }

    fn resolve_password(&self) -> Result<Zeroizing<String>> {
        let input = SecretResolutionInput {
            label: "1Password master password",
            slot: CredentialSlot::Password,
            account: &self.email,
            file: self.password_file.as_deref(),
            cmd: self.password_cmd.as_deref(),
            direct: self.password.as_deref(),
            use_keychain: self.keychain,
            keychain_service: &self.keychain_service,
            prompt_if_missing: self.prompt,
        };
        resolve_secret(&input)?
            .context("missing master password: provide --password-file, --password-cmd, OP1_PASSWORD, --keychain, or --prompt")
    }

    fn resolve_secret_key(&self) -> Result<SecretKey> {
        let input = SecretResolutionInput {
            label: "1Password A3 secret key",
            slot: CredentialSlot::SecretKey,
            account: &self.email,
            file: self.secret_key_file.as_deref(),
            cmd: self.secret_key_cmd.as_deref(),
            direct: self.secret_key.as_deref(),
            use_keychain: self.keychain,
            keychain_service: &self.keychain_service,
            prompt_if_missing: self.prompt,
        };
        let raw = resolve_secret(&input)?
            .context("missing A3 secret key: provide --secret-key-file, --secret-key-cmd, OP1_SECRET_KEY, --keychain, or --prompt")?;
        SecretKey::parse(&raw).context("invalid A3 secret key")
    }

    fn resolve_lease_secret(&self) -> Result<Option<String>> {
        let input = SecretResolutionInput {
            label: "OP1_LEASE_SECRET",
            slot: CredentialSlot::LeaseSecret,
            account: &self.email,
            file: self.lease_secret_file.as_deref(),
            cmd: self.lease_secret_cmd.as_deref(),
            direct: self.lease_secret.as_deref(),
            use_keychain: self.keychain,
            keychain_service: &self.keychain_service,
            prompt_if_missing: false,
        };
        Ok(resolve_secret(&input)?.map(|z| z.to_string()))
    }

    fn build_policy_engine(&self) -> Result<PolicyEngine> {
        let mut cfg = match &self.policy {
            Some(path) => PolicyConfig::load(path)
                .with_context(|| format!("failed to load policy {}", path.display()))?,
            None => PolicyConfig::default(),
        };
        if let Some(ref mode_str) = self.approval_mode {
            cfg.approval_mode = ApprovalMode::parse_str(mode_str)?;
        }
        if let Some(ref profile_str) = self.guardrail_profile {
            cfg.risk.profile = GuardrailProfile::parse(profile_str)?;
        }
        if let Some(ref url) = self.risk_model_url {
            cfg.risk.model_url = Some(url.clone());
        }
        if let Some(ref m) = self.risk_model {
            cfg.risk.model = Some(m.clone());
        }
        if let Some(ref key) = self.risk_api_key {
            cfg.risk.api_key = Some(key.clone());
        }
        let audit = match &self.audit_log {
            Some(path) => AuditLogger::open(path)
                .with_context(|| format!("failed to open audit log {}", path.display()))?,
            None => AuditLogger::in_memory(),
        };
        let lease_secret = self.resolve_lease_secret()?;
        // Persist revoked capability-token JTIs across daemon restarts (RAM-only when unset).
        if let Some(ref path) = self.revocation_file {
            cfg.revocation_file = Some(path.clone());
        }
        Ok(PolicyEngine::new(cfg, audit, lease_secret))
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Create a cryptographically real B5-encrypted demo vault snapshot for local self-hosted use
    InitDemo {
        #[arg(long, default_value = "vault.1pw.json")]
        out: PathBuf,
        #[arg(long, default_value = "dev@example.com")]
        email: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        secret_key: Option<String>,
        #[arg(long, default_value_t = 100_000)]
        iterations: u32,
    },
    /// Authenticate to a live 1Password B5 server via SRP-4096 and save an encrypted local snapshot
    Sync {
        #[command(flatten)]
        unlock: UnlockArgs,
        #[arg(long, default_value = "vault.1pw.json")]
        out: PathBuf,
    },
    /// List accessible vaults (CLI)
    Vaults {
        #[command(flatten)]
        unlock: UnlockArgs,
    },
    /// List or search items (CLI), optionally filtering by vault, category, or tag
    Items {
        #[command(flatten)]
        unlock: UnlockArgs,
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        query: Option<String>,
        /// Filter by category UUID or friendly name (e.g. login, secure_note, ssh_key, api_credential)
        #[arg(long)]
        category: Option<String>,
        /// Filter by tag glob pattern (e.g. dev, prod, ssh)
        #[arg(long)]
        tag: Option<String>,
    },
    /// Generate a live RFC 6238 TOTP one-time password code for an item (never exposes the TOTP seed)
    Otp {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Item UUID or exact title
        item: String,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Read plaintext notes (Secure Note or item notesPlain)
    Note {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Item UUID or exact title
        item: String,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Read SSH key metadata (public key, fingerprint, type); pass --include-private for private key
    Ssh {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Item UUID or exact title
        item: String,
        #[arg(long)]
        vault: Option<String>,
        /// Also include private_key (subject to RawReveal policy & risk guardrails)
        #[arg(long, default_value_t = false)]
        include_private: bool,
    },
    /// Get a single item or read a specific field (CLI)
    Get {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Item UUID or exact title
        item: String,
        #[arg(long)]
        vault: Option<String>,
        /// Optional field id or label to print raw value
        #[arg(long)]
        field: Option<String>,
        /// Reveal CONCEALED fields in full JSON output
        #[arg(long)]
        reveal: bool,
    },
    /// Run an in-process SSH agent (SSH_AUTH_SOCK) that signs with vault SSH keys without exposing private key bytes
    #[cfg(unix)]
    SshAgent {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Unix socket path to listen on (default ~/.password-manager-mcp/agent.sock)
        #[arg(long, env = "OP1_SSH_AGENT_SOCKET")]
        socket: Option<PathBuf>,
    },
    /// Blind secret injection: resolve `op://<vault>/<item>/<field>` env vars and exec a command
    Run {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Load a .env-style template file; values containing `{{op://...}}` or bare `op://` URIs are resolved before exec
        #[arg(long, env = "OP1_ENV_FILE")]
        env_file: Option<PathBuf>,
        /// Pipe child stdout/stderr through secret redaction (default on; disables raw TTY passthrough)
        #[arg(long, default_value_t = true)]
        mask_output: bool,
        /// Disable output masking (raw inherited stdio)
        #[arg(long, conflicts_with = "mask_output", default_value_t = false)]
        no_mask: bool,
        /// Command and arguments to execute with resolved secrets in environment
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Scan the vault for weak, reused, or stale secrets (results never contain secret values)
    Health {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Output raw JSON (default: pretty JSON anyway; kept for scripting clarity)
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Render a template file, resolving every `{{op://vault/item/field}}` reference, atomically written 0600
    Inject {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Template file containing `{{op://vault/item/field}}` references
        #[arg(long, env = "OP1_TEMPLATE")]
        template: PathBuf,
        /// Output file (atomically written with 0600 permissions)
        #[arg(long, env = "OP1_OUTPUT")]
        out: PathBuf,
    },
    /// Store or fetch an encrypted file attachment inside a vault item (field-backed, 2 MiB cap)
    Document {
        #[command(flatten)]
        unlock: UnlockArgs,
        #[command(subcommand)]
        action: DocumentSubcommand,
    },
    /// Generate a cryptographically strong password or numeric PIN (never let an LLM invent one)
    Generate {
        /// Length in characters (8-256; ignored for --pin, which clamps to 4-12)
        #[arg(long, default_value_t = 32)]
        length: usize,
        /// Exclude uppercase letters
        #[arg(long, default_value_t = false)]
        no_uppercase: bool,
        /// Exclude lowercase letters
        #[arg(long, default_value_t = false)]
        no_lowercase: bool,
        /// Exclude digits
        #[arg(long, default_value_t = false)]
        no_digits: bool,
        /// Exclude symbols
        #[arg(long, default_value_t = false)]
        no_symbols: bool,
        /// Generate a numeric PIN instead of a password
        #[arg(long, default_value_t = false)]
        pin: bool,
    },
    /// Import items from a Bitwarden JSON export into a vault (secrets stay local)
    Import {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Import format (bitwarden-json)
        #[arg(long, default_value = "bitwarden-json")]
        format: String,
        /// Export file to read
        #[arg(long)]
        file: PathBuf,
        /// Target vault (must exist in the snapshot)
        #[arg(long)]
        vault: String,
        /// Preview what would be created without writing
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Print shell completion scripts (bash, zsh, fish, powershell)
    Completions {
        #[arg(long, default_value = "zsh")]
        shell: clap_complete::Shell,
    },
    /// Create a new encrypted item in an allowed vault (requires `write` policy mode)
    Create {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Target vault UUID or name
        #[arg(long)]
        vault: String,
        /// Item title
        #[arg(long)]
        title: String,
        /// Category UUID (default '102' API Credential)
        #[arg(long, default_value = "102")]
        category: String,
        /// Optional plaintext notes
        #[arg(long)]
        notes: Option<String>,
        /// Optional tags (comma-separated or repeated)
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Concealed secret fields in `id=value` format (repeatable)
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Plaintext fields in `id=value` format (repeatable)
        #[arg(long = "field")]
        fields: Vec<String>,
    },
    /// Rotate a secret field on an existing item, saving prior value to passwordHistory (requires `write` policy mode)
    Rotate {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Item UUID or exact title
        item: String,
        /// Field id or label to rotate
        #[arg(long)]
        field: String,
        #[arg(long)]
        vault: Option<String>,
        /// Optional new value (omit to auto-generate a high-entropy secret)
        #[arg(long)]
        value: Option<String>,
        /// Generated secret length when --value is omitted (default 32, range 16-128)
        #[arg(long, default_value_t = 32)]
        length: usize,
    },
    /// Install, uninstall, or check background user service (macOS LaunchAgent / Linux systemd --user)
    Service {
        #[command(subcommand)]
        action: ServiceSubcommand,
    },
    /// Launch lightweight macOS menu bar companion app (polls running daemon for status, pending approvals, leases, and Kill Switch)
    Tray {
        /// Running daemon endpoint (`http://127.0.0.1:8787` or `unix:///path/to/password-manager-mcp.sock`)
        #[arg(long, env = "OP1_DAEMON", default_value = "http://127.0.0.1:8787")]
        endpoint: String,
        #[arg(long, env = "OP1_API_TOKEN")]
        token: Option<String>,
        /// Poll interval in seconds
        #[arg(long, default_value_t = 3)]
        poll_secs: u64,
    },
    /// Run MCP JSON-RPC 2.0 server over stdio (for Claude/Cursor/T3 Code)
    McpStdio {
        #[command(flatten)]
        unlock: UnlockArgs,
    },
    /// Run self-hosted HTTP REST + Streamable HTTP MCP (`/mcp`) + Control Plane UI (`/ui`) server
    Serve {
        #[command(flatten)]
        unlock: UnlockArgs,
        #[arg(long, env = "OP1_BIND", default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
        /// Optional Unix domain socket path (mode 0600, zero network exposure; overrides --bind on Unix)
        #[arg(long, env = "OP1_SOCKET")]
        socket: Option<PathBuf>,
        /// Global admin API token (accepts Bearer or X-API-Key; also supports scoped [[api_tokens]] in policy.toml)
        #[arg(long, env = "OP1_API_TOKEN")]
        token: Option<String>,
        /// Read global API token from a file
        #[arg(long, env = "OP1_API_TOKEN_FILE")]
        token_file: Option<PathBuf>,
        /// Execute a command that outputs the global API token on stdout
        #[arg(long, env = "OP1_API_TOKEN_CMD")]
        token_cmd: Option<String>,
        /// Opt-in trusted reverse proxy user header (e.g. Tailscale-User-Login, Cf-Access-Authenticated-User-Email)
        #[arg(long, env = "OP1_TRUST_PROXY_HEADER")]
        trust_proxy_header: Option<String>,
        /// CIDR allowlist of peers permitted to set the trusted proxy header (comma-separated; defaults to loopback-only)
        #[arg(long, env = "OP1_TRUSTED_PROXY_CIDRS", value_delimiter = ',')]
        trusted_proxy_cidrs: Vec<String>,
        /// Allow binding to a non-loopback interface without any token or proxy auth (unsafe)
        #[arg(long, default_value_t = false)]
        allow_unauthenticated: bool,
    },
    /// Manage OS Keychain credentials (macOS Keychain / Linux Secret Service / Windows DPAPI) and scoped API token hashes
    Auth {
        #[command(subcommand)]
        action: AuthSubcommand,
    },
    /// Manage tiered policy.toml files
    Policy {
        #[command(subcommand)]
        action: PolicySubcommand,
    },
    /// Register, list, rotate, or revoke scoped agent tokens in policy.toml
    Agents {
        #[command(subcommand)]
        action: AgentsSubcommand,
    },
    /// Mint signed OP1_LEASE capability tokens for unattended non-interactive agent runs
    Lease {
        #[command(subcommand)]
        action: LeaseSubcommand,
    },
    /// Inspect and verify tamper-evident hash-chained JSONL audit logs
    Audit {
        #[command(subcommand)]
        action: AuditSubcommand,
    },
    /// Approve a pending request on a running `password-manager-mcp serve` broker
    Approve {
        /// Request ID (e.g. req_...)
        req_id: String,
        #[arg(long, env = "OP1_BROKER_URL", default_value = "http://127.0.0.1:8787")]
        broker_url: String,
        #[arg(long, env = "OP1_API_TOKEN")]
        token: Option<String>,
        /// Approve only this single request (do not mint a session lease)
        #[arg(long, default_value_t = false)]
        once: bool,
        /// Session lease TTL in seconds (when not --once)
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Deny a pending request on a running `password-manager-mcp serve` broker
    Deny {
        /// Request ID (e.g. req_...)
        req_id: String,
        #[arg(long, env = "OP1_BROKER_URL", default_value = "http://127.0.0.1:8787")]
        broker_url: String,
        #[arg(long, env = "OP1_API_TOKEN")]
        token: Option<String>,
    },
    /// Diagnose OS keychain, Touch ID, snapshot permissions, and policy configuration
    Doctor {
        #[arg(long, env = "OP1_EMAIL", default_value = "dev@example.com")]
        email: String,
        #[arg(long, env = "OP1_KEYCHAIN_SERVICE", default_value = DEFAULT_KEYCHAIN_SERVICE)]
        keychain_service: String,
        #[arg(long, env = "OP1_SNAPSHOT")]
        snapshot: Option<PathBuf>,
        #[arg(long, env = "OP1_POLICY")]
        policy: Option<PathBuf>,
    },
    /// Print ready-to-use MCP client configuration JSON (uses --daemon, --keychain, or --password-file; never plaintext secrets)
    InstallMcp {
        /// Target client: claude-desktop | cursor | claude-code | t3-code
        #[arg(long, default_value = "claude-desktop")]
        client: String,
        /// Optional running daemon endpoint (`unix:///path/to/password-manager-mcp.sock` or `http://127.0.0.1:8787`) for shared cross-agent session leases
        #[arg(long, env = "OP1_DAEMON")]
        daemon: Option<String>,
        #[arg(long, env = "OP1_SNAPSHOT", default_value = "/path/to/vault.1pw.json")]
        snapshot: PathBuf,
        #[arg(long, env = "OP1_EMAIL", default_value = "you@example.com")]
        email: String,
        #[arg(long, env = "OP1_POLICY")]
        policy: Option<PathBuf>,
        #[arg(long, env = "OP1_ALLOW_VAULTS", value_delimiter = ',')]
        allow_vaults: Vec<String>,
        /// Use OS Keychain (`--keychain`) instead of secret files
        #[arg(long, default_value_t = true)]
        keychain: bool,
        /// Mint a dedicated scoped API token for this client (strongly recommended with --daemon:
        /// binds session leases to this client instead of sharing the global token)
        #[arg(long, default_value_t = false)]
        mint_token: bool,
        /// Access modes for the minted token (with --mint-token)
        #[arg(long, value_delimiter = ',', default_value = "metadata,blind_inject")]
        token_modes: Vec<String>,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum ServiceSubcommand {
    /// Install and start a user-level background daemon (macOS LaunchAgent / Linux systemd --user)
    Install {
        #[arg(long, env = "OP1_SNAPSHOT")]
        snapshot: PathBuf,
        #[arg(long, env = "OP1_EMAIL")]
        email: String,
        #[arg(long, env = "OP1_POLICY")]
        policy: Option<PathBuf>,
        #[arg(long, env = "OP1_AUDIT_LOG")]
        audit_log: Option<PathBuf>,
        /// Path persisting revoked capability-token JTIs (default ~/.password-manager-mcp/revoked-jtis.json)
        #[arg(long, env = "OP1_REVOCATION_FILE")]
        revocation_file: Option<PathBuf>,
        /// Unix domain socket path (recommended on Unix for zero network exposure)
        #[arg(long, env = "OP1_SOCKET")]
        socket: Option<PathBuf>,
        /// TCP bind address (used when --socket is not set)
        #[arg(long, env = "OP1_BIND")]
        bind: Option<String>,
        #[arg(long, env = "OP1_ALLOW_VAULTS", value_delimiter = ',')]
        allow_vaults: Vec<String>,
        /// Use OS Keychain for credentials (default true)
        #[arg(long, default_value_t = true)]
        keychain: bool,
        #[arg(long, env = "OP1_APPROVAL_MODE")]
        approval_mode: Option<String>,
        /// Print generated service file without installing/starting it
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Stop and remove the user-level background daemon
    Uninstall,
    /// Check whether the background service is installed and active
    Status,
}

#[derive(Subcommand)]
enum AuthSubcommand {
    /// Store a secret in the OS Keychain / Secret Service / Windows DPAPI
    Store {
        /// Slot: password | secret_key | api_token | lease_secret
        #[arg(long)]
        slot: String,
        /// Account identifier (usually your 1Password email)
        #[arg(long, env = "OP1_EMAIL", default_value = "default")]
        email: String,
        #[arg(long, env = "OP1_KEYCHAIN_SERVICE", default_value = DEFAULT_KEYCHAIN_SERVICE)]
        keychain_service: String,
        /// Optional direct value (omit to enter interactively on /dev/tty with hidden echo)
        #[arg(long)]
        value: Option<String>,
        /// Read value from a file
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Delete a secret from the OS Keychain
    Delete {
        /// Slot: password | secret_key | api_token | lease_secret
        #[arg(long)]
        slot: String,
        #[arg(long, env = "OP1_EMAIL", default_value = "default")]
        email: String,
        #[arg(long, env = "OP1_KEYCHAIN_SERVICE", default_value = DEFAULT_KEYCHAIN_SERVICE)]
        keychain_service: String,
    },
    /// Check which credential slots are stored in the OS Keychain (never prints secret values)
    Status {
        #[arg(long, env = "OP1_EMAIL", default_value = "default")]
        email: String,
        #[arg(long, env = "OP1_KEYCHAIN_SERVICE", default_value = DEFAULT_KEYCHAIN_SERVICE)]
        keychain_service: String,
    },
    /// Generate a random high-entropy API token (or hash an existing one) and print a `[[api_tokens]]` TOML snippet
    HashToken {
        /// Name label for this token in policy.toml
        #[arg(long, default_value = "agent-token")]
        name: String,
        /// Optional existing token to hash (omit to generate a fresh 256-bit random token)
        #[arg(long)]
        token: Option<String>,
        /// Allowed vaults (comma-separated)
        #[arg(long, value_delimiter = ',', default_value = "Dev-Agents")]
        vaults: Vec<String>,
        /// Allowed modes (comma-separated)
        #[arg(long, value_delimiter = ',', default_value = "metadata,blind_inject")]
        modes: Vec<String>,
    },
}

#[derive(Subcommand)]
enum PolicySubcommand {
    /// Write a starter 3-tier policy.toml file
    Init {
        #[arg(long, default_value = "policy.toml")]
        out: PathBuf,
    },
    /// Validate a policy.toml and report rules, tokens, webhooks, and security warnings
    Validate {
        /// Path to policy.toml (defaults to --policy / OP1_POLICY)
        #[arg(long, env = "OP1_POLICY")]
        path: Option<PathBuf>,
    },
    /// Dry-run a policy decision without side effects (no prompts, leases, audit, or webhooks)
    Test {
        /// Path to policy.toml (defaults to --policy / OP1_POLICY)
        #[arg(long, env = "OP1_POLICY")]
        path: Option<PathBuf>,
        /// Caller identity to simulate
        #[arg(long, default_value = "simulated-agent")]
        caller: String,
        /// Vault name to simulate
        #[arg(long)]
        vault: String,
        /// Item title to simulate
        #[arg(long)]
        item: String,
        /// Field id or label to simulate (optional)
        #[arg(long)]
        field: Option<String>,
        /// Access mode: metadata | blind_inject | read_field | raw_reveal | write | admin
        #[arg(long, default_value = "read_field")]
        mode: String,
        /// Action label to simulate (e.g. cli_get_field)
        #[arg(long, default_value = "policy_test")]
        action: String,
        /// Tags to simulate (comma-separated)
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
    },
}

#[derive(Subcommand)]
enum DocumentSubcommand {
    /// Store a file as an encrypted field on a new document item (category 006)
    Put {
        /// File to store
        #[arg(long)]
        file: PathBuf,
        /// Target vault
        #[arg(long)]
        vault: String,
        /// Item title (defaults to the file name)
        #[arg(long)]
        title: Option<String>,
        /// Optional plaintext notes
        #[arg(long)]
        notes: Option<String>,
        /// Optional tags
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
    },
    /// Fetch a stored document and write it atomically with 0600 permissions
    Get {
        /// Item UUID or exact title
        #[arg(long)]
        item: String,
        /// Optional vault filter
        #[arg(long)]
        vault: Option<String>,
        /// Document name to select when the item stores several (default: first)
        #[arg(long)]
        name: Option<String>,
        /// Output path
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum AgentsSubcommand {
    /// List registered agent tokens from policy.toml
    List {
        /// Path to policy.toml
        #[arg(long = "policy", env = "OP1_POLICY", default_value = "policy.toml")]
        path: PathBuf,
    },
    /// Register an agent: mint a scoped token, append [[api_tokens]] to policy.toml (token shown once)
    Register {
        /// Agent name (used as [[api_tokens]].name and .caller)
        #[arg(long)]
        name: String,
        /// Path to policy.toml
        #[arg(long = "policy", env = "OP1_POLICY", default_value = "policy.toml")]
        path: PathBuf,
        /// Vault names or globs this agent may access (empty = inherit daemon allowlist)
        #[arg(long, value_delimiter = ',')]
        vault: Vec<String>,
        /// Access modes for this agent (default: metadata,blind_inject)
        #[arg(long, value_delimiter = ',', default_value = "metadata,blind_inject")]
        mode: Vec<String>,
    },
    /// Revoke an agent: remove its [[api_tokens]] block from policy.toml (restart the daemon to apply)
    Revoke {
        /// Agent name to revoke
        #[arg(long)]
        name: String,
        /// Path to policy.toml
        #[arg(long = "policy", env = "OP1_POLICY", default_value = "policy.toml")]
        path: PathBuf,
    },
    /// Rotate an agent: same scope, brand-new token (old token stops working after daemon restart)
    Rotate {
        /// Agent name to rotate
        #[arg(long)]
        name: String,
        /// Path to policy.toml
        #[arg(long = "policy", env = "OP1_POLICY", default_value = "policy.toml")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum LeaseSubcommand {
    /// Mint a signed OP1_LEASE capability token
    Mint {
        /// Vault names or globs (comma-separated or repeated)
        #[arg(long, value_delimiter = ',', default_value = "*")]
        vault: Vec<String>,
        /// Item titles or globs (comma-separated or repeated)
        #[arg(long, value_delimiter = ',', default_value = "*")]
        item: Vec<String>,
        /// Allowed modes: metadata, blind_inject, read_field, raw_reveal, admin
        #[arg(long, value_delimiter = ',', default_value = "blind_inject")]
        mode: Vec<String>,
        /// Token lifetime in seconds
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
        /// Caller label embedded in claims
        #[arg(long, default_value = "unattended-agent")]
        caller: String,
        /// HMAC-SHA256 signing secret (must match broker OP1_LEASE_SECRET)
        #[arg(long, env = "OP1_LEASE_SECRET")]
        lease_secret: String,
    },
}

#[derive(Subcommand)]
enum AuditSubcommand {
    /// Verify the SHA-256 hash chain of a JSONL audit log file
    Verify {
        #[arg(long, env = "OP1_AUDIT_LOG")]
        audit_log: PathBuf,
    },
    /// Show the last N entries from a JSONL audit log file
    Tail {
        #[arg(long, env = "OP1_AUDIT_LOG")]
        audit_log: PathBuf,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

async fn build_unlocked_broker(args: &UnlockArgs) -> Result<VaultBroker> {
    if args.email.trim().is_empty() {
        bail!("--email (or OP1_EMAIL) is required unless connecting via --daemon");
    }
    let sk = args.resolve_secret_key()?;
    let password = args.resolve_password()?;
    let auk = AccountUnlockKey::new(&args.email, &password, sk);
    let ttl = if args.ttl_secs == 0 {
        None
    } else {
        Some(Duration::from_secs(args.ttl_secs))
    };
    let policy = args.build_policy_engine()?;
    let broker = VaultBroker::with_policy(args.allow_vaults.clone(), ttl, policy);

    if let Some(ref snap_path) = args.snapshot {
        let snap = EncryptedSnapshot::load(snap_path)
            .with_context(|| format!("failed to load snapshot {}", snap_path.display()))?;
        broker
            .unlock_from_snapshot_with_path(
                &auk,
                &snap,
                format!("snapshot:{}", snap_path.display()),
                Some(snap_path.clone()),
            )
            .await?;
    } else if let Some(ref server_url) = args.server {
        broker.unlock_from_b5(server_url, &auk).await?;
    } else {
        bail!("must provide either --snapshot <path>, --server <url>, or --daemon <endpoint>");
    }

    Ok(broker)
}

fn parse_kv_fields(raw: &[String], concealed: bool) -> Result<Vec<NewFieldSpec>> {
    let mut out = Vec::new();
    for entry in raw {
        let (id, value) = entry
            .split_once('=')
            .with_context(|| format!("invalid field '{entry}': expected id=value"))?;
        out.push(NewFieldSpec {
            id: id.trim().to_string(),
            label: id.trim().to_string(),
            value: value.to_string(),
            concealed,
        });
    }
    Ok(out)
}

/// Resolve an env value template via the daemon: bare `op://` URIs or `{{op://...}}` interpolations.
async fn resolve_via_daemon(client: &DaemonClient, template: &str) -> Result<Zeroizing<String>> {
    if !template.contains("op://") {
        return Ok(Zeroizing::new(template.to_string()));
    }
    let mut out = String::new();
    let mut rest = template;
    while let Some(pos) = rest.find("{{") {
        out.push_str(&rest[..pos]);
        let after_open = &rest[pos + 2..];
        let Some(end) = after_open.find("}}") else {
            out.push_str(&rest[pos..]);
            break;
        };
        let uri = after_open[..end].trim();
        let secret = client
            .resolve_op_uri(uri)
            .await
            .map_err(|e| anyhow::anyhow!("failed to resolve '{uri}' via daemon: {e}"))?;
        out.push_str(&secret);
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    Ok(Zeroizing::new(out))
}

/// Resolve an env value template against a locally unlocked broker.
async fn resolve_template_local(
    broker: &VaultBroker,
    unlock: &UnlockArgs,
    template: &str,
) -> std::result::Result<Zeroizing<String>, String> {
    if !template.contains("op://") {
        return Ok(Zeroizing::new(template.to_string()));
    }
    let mut out = String::new();
    let mut rest = template;
    while let Some(pos) = rest.find("{{") {
        out.push_str(&rest[..pos]);
        let after_open = &rest[pos + 2..];
        let Some(end) = after_open.find("}}") else {
            out.push_str(&rest[pos..]);
            break;
        };
        let uri = after_open[..end].trim();
        let secret = resolve_op_uri_with_context(
            broker,
            uri,
            &unlock.caller,
            AccessMode::BlindInject,
            unlock.lease.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())?;
        out.push_str(&secret);
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    Ok(Zeroizing::new(out))
}

/// Replace every resolved secret (length >= 8) in a line with `[redacted]`.
fn redact_secrets(line: &str, secrets: &[String]) -> String {
    let mut out = line.to_string();
    for s in secrets.iter().filter(|s| s.len() >= 8) {
        if out.contains(s.as_str()) {
            out = out.replace(s.as_str(), "[redacted]");
        }
    }
    out
}

/// Pump a child output stream through line-wise secret redaction.
async fn masked_pump<R, W>(reader: R, mut writer: W, secrets: Vec<String>)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let _ = writer
            .write_all(redact_secrets(&line, &secrets).as_bytes())
            .await;
        let _ = writer.write_all(b"\n").await;
        let _ = writer.flush().await;
    }
}

fn load_policy_config(path: Option<&PathBuf>) -> Result<PolicyConfig> {
    match path {
        Some(p) => {
            PolicyConfig::load(p).with_context(|| format!("failed to load policy {}", p.display()))
        }
        None => Ok(PolicyConfig::default()),
    }
}

/// Load a policy.toml as an editable TOML document (comments preserved).
fn load_policy_doc(path: &PathBuf) -> Result<toml_edit::DocumentMut> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read policy {}", path.display()))?;
    content
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| anyhow::anyhow!("invalid policy {}: {e}", path.display()))
}

fn agents_doc_to_json(doc: &toml_edit::DocumentMut) -> serde_json::Value {
    let mut out = Vec::new();
    if let Some(items) = doc.get("api_tokens").and_then(|i| i.as_array_of_tables()) {
        for t in items.iter() {
            let get = |k: &str| {
                t.get(k)
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| {
                        t.get(k).and_then(|v| v.as_array()).map(|a| {
                            a.iter()
                                .filter_map(|i| i.as_str().map(str::to_string))
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                    })
            };
            out.push(serde_json::json!({
                "name": get("name").unwrap_or_default(),
                "caller": get("caller").unwrap_or_default(),
                "allowed_vaults": get("allowed_vaults").unwrap_or_else(|| "*".into()),
                "allowed_modes": get("allowed_modes").unwrap_or_default(),
                "sha256_prefix": get("sha256").map(|s| s.chars().take(12).collect::<String>()).unwrap_or_default(),
            }));
        }
    }
    serde_json::Value::Array(out)
}

fn save_policy_doc(path: &std::path::Path, doc: &toml_edit::DocumentMut) -> Result<()> {
    Ok(write_atomic_0600(path, doc.to_string().as_bytes())?)
}

fn run_agents(action: AgentsSubcommand) -> Result<()> {
    match action {
        AgentsSubcommand::List { path } => {
            let doc = load_policy_doc(&path)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&agents_doc_to_json(&doc))?
            );
        }
        AgentsSubcommand::Register {
            name,
            path,
            vault,
            mode,
        } => {
            let raw_token = agents_register(&name, &path, vault, &mode)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "registered": true,
                    "agent": name,
                    "token": raw_token,
                    "note": "Store this token now; it is shown only once. Restart `password-manager-mcp serve` to apply. The policy file records only the SHA-256 digest.",
                }))?
            );
        }
        AgentsSubcommand::Revoke { name, path } => {
            agents_revoke(&name, &path)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "revoked": true,
                    "agent": name,
                    "note": "Restart `password-manager-mcp serve` so the running daemon stops accepting this token.",
                }))?
            );
        }
        AgentsSubcommand::Rotate { name, path } => {
            let raw_token = agents_rotate(&name, &path)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "rotated": true,
                    "agent": name,
                    "token": raw_token,
                    "note": "Store this token now; it is shown only once. Restart `password-manager-mcp serve` to apply.",
                }))?
            );
        }
    }
    Ok(())
}

/// Field id prefix for field-backed document attachments.
const DOCUMENT_FIELD_PREFIX: &str = "pm_document_";
/// 2 MiB raw cap for field-backed documents (base64 inflates ~4/3x into the snapshot).
const DOCUMENT_MAX_BYTES: usize = 2 * 1024 * 1024;

async fn run_document(unlock: &UnlockArgs, action: DocumentSubcommand) -> Result<()> {
    use base64::Engine as _;
    match action {
        DocumentSubcommand::Put {
            file,
            vault,
            title,
            notes,
            tags,
        } => {
            let meta = std::fs::metadata(&file)
                .with_context(|| format!("failed to stat {}", file.display()))?;
            if meta.len() as usize > DOCUMENT_MAX_BYTES {
                bail!(
                    "{} is {} bytes; field-backed documents are capped at {DOCUMENT_MAX_BYTES} bytes",
                    file.display(),
                    meta.len()
                );
            }
            let bytes = std::fs::read(&file)
                .with_context(|| format!("failed to read {}", file.display()))?;
            if bytes.len() > DOCUMENT_MAX_BYTES {
                bail!(
                    "{} is {} bytes; field-backed documents are capped at {DOCUMENT_MAX_BYTES} bytes",
                    file.display(),
                    bytes.len()
                );
            }
            let file_name = file
                .file_name()
                .and_then(|n| n.to_str())
                .context("file has no valid file name")?
                .to_string();
            let item_title = title.unwrap_or_else(|| file_name.clone());
            // Field-backed writes require a local snapshot for persistence; the live-server
            // unlock path has no persistence target and would silently discard the write.
            if unlock.snapshot.is_none() {
                bail!(
                    "document storage requires a local --snapshot for persistence; live --server unlocks are read-only"
                );
            }
            let broker = build_unlocked_broker(unlock).await?;
            // Canonicalize the destination (name or UUID) so vault-scoped rules match
            // identically for both spellings.
            let canonical_vault = broker.resolve_vault_name(&vault).await?;
            broker
                .policy()
                .authorize(AuthzRequest {
                    caller: unlock.caller.clone(),
                    action: "cli_document_put".into(),
                    vault: Some(canonical_vault.clone()),
                    item: Some(item_title.clone()),
                    field: Some(file_name.clone()),
                    category: Some("006".into()),
                    tags: tags.clone(),
                    mode: AccessMode::Write,
                    capability_token: unlock.lease.clone(),
                })
                .await?;
            let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
            let created = broker
                .create_item(
                    &canonical_vault,
                    &item_title,
                    "006",
                    vec![NewFieldSpec {
                        id: format!("{DOCUMENT_FIELD_PREFIX}{file_name}"),
                        label: file_name.clone(),
                        value: encoded,
                        concealed: true,
                    }],
                    notes,
                    tags,
                )
                .await?;
            broker.lock_by(&unlock.caller).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "stored": true,
                    "item": created.title,
                    "uuid": created.uuid,
                    "vault": vault,
                    "file": file_name,
                    "bytes": bytes.len(),
                }))?
            );
        }
        DocumentSubcommand::Get {
            item,
            vault,
            name,
            out,
        } => {
            let broker = build_unlocked_broker(unlock).await?;
            // Resolve the item FIRST so authorization sees the concrete vault, category,
            // and tags — deny rules scoped to a vault/item/tag cannot be dodged by omitting
            // --vault or by using a UUID. Then select the document field (names only, no
            // disclosure) so authorization sees the concrete field being read.
            let it = broker.get_item_scoped(&item, vault.as_deref(), &[]).await?;
            let fields = it
                .details
                .get("fields")
                .and_then(|f| f.as_array())
                .context("item has no fields")?;
            let wanted = name.as_deref();
            let matches: Vec<&serde_json::Value> = fields
                .iter()
                .filter(|f| {
                    let id = f.get("id").and_then(|v| v.as_str()).unwrap_or_default();
                    let label = f.get("label").and_then(|v| v.as_str()).unwrap_or_default();
                    id.starts_with(DOCUMENT_FIELD_PREFIX)
                        && wanted
                            .map(|w| {
                                label == w || id == format!("{DOCUMENT_FIELD_PREFIX}{w}").as_str()
                            })
                            .unwrap_or(true)
                })
                .collect();
            let field = match matches.len() {
                1 => matches[0],
                0 => {
                    return Err(anyhow::anyhow!(
                        "no stored document field on item '{}'",
                        it.title
                    ));
                }
                _ => {
                    return Err(anyhow::anyhow!(
                        "item '{}' stores {} documents; pass --name to select one",
                        it.title,
                        matches.len()
                    ));
                }
            };
            let doc_name = field
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or("document")
                .to_string();
            let resolved_vault = broker
                .vault_name_for_uuid(&it.vault_uuid)
                .await
                .or_else(|| vault.clone());
            broker
                .policy()
                .authorize(AuthzRequest {
                    caller: unlock.caller.clone(),
                    action: "cli_document_get".into(),
                    vault: resolved_vault,
                    item: Some(it.title.clone()),
                    field: Some(doc_name.clone()),
                    category: Some(it.category_uuid.clone()),
                    tags: item_tags(&it),
                    mode: AccessMode::ReadField,
                    capability_token: unlock.lease.clone(),
                })
                .await?;
            let encoded = field
                .get("value")
                .and_then(|v| v.as_str())
                .context("document field has no value")?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .context("document field is not valid base64")?;
            if bytes.len() > DOCUMENT_MAX_BYTES {
                bail!("stored document exceeds the {DOCUMENT_MAX_BYTES}-byte cap");
            }
            broker.lock_by(&unlock.caller).await;
            write_atomic_0600(&out, &bytes)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "written": true,
                    "item": it.title,
                    "document": doc_name,
                    "out": out.display().to_string(),
                    "bytes": bytes.len(),
                }))?
            );
        }
    }
    Ok(())
}

/// Append a `[[api_tokens]]` block for an agent; returns the one-time plaintext token.
fn agents_register(
    name: &str,
    path: &std::path::Path,
    vault: Vec<String>,
    mode: &[String],
) -> Result<String> {
    let mut doc = load_policy_doc(&path.to_path_buf())?;
    let modes: Vec<AccessMode> = mode
        .iter()
        .map(|m| AccessMode::parse_mode(m))
        .collect::<std::result::Result<_, _>>()?;
    if doc
        .get("api_tokens")
        .and_then(|i| i.as_array_of_tables())
        .map(|a| {
            a.iter()
                .any(|t| t.get("name").and_then(|v| v.as_str()) == Some(name))
        })
        .unwrap_or(false)
    {
        bail!("agent '{name}' already registered; use 'agents rotate {name}' instead");
    }
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let raw_token = format!("pm_{}", hex::encode(bytes));
    let mut table = toml_edit::Table::new();
    table.insert("name", toml_edit::value(name.to_string()));
    table.insert("sha256", toml_edit::value(sha256_hex(&raw_token)));
    table.insert("caller", toml_edit::value(name.to_string()));
    if !vault.is_empty() {
        let mut arr = toml_edit::Array::new();
        for v in &vault {
            arr.push(v.as_str());
        }
        table.insert("allowed_vaults", toml_edit::value(arr));
    } // omitted when empty: ApiTokenConfig default inherits the daemon allowlist
    let mut modes_arr = toml_edit::Array::new();
    for m in &modes {
        modes_arr.push(m.as_str());
    }
    table.insert("allowed_modes", toml_edit::value(modes_arr));
    doc["api_tokens"]
        .or_insert(toml_edit::Item::ArrayOfTables(
            toml_edit::ArrayOfTables::new(),
        ))
        .as_array_of_tables_mut()
        .context("api_tokens must be an array of tables")?
        .push(table);
    save_policy_doc(path, &doc)?;
    Ok(raw_token)
}

/// Rotate an agent in a single read-modify-write: replace only the sha256 digest, preserving
/// the stored scope exactly as authored (arrays or scalars), so scope can never be silently
/// rewritten and a failed write cannot leave the agent revoked.
fn agents_rotate(name: &str, path: &std::path::Path) -> Result<String> {
    let mut doc = load_policy_doc(&path.to_path_buf())?;
    let table = doc
        .get_mut("api_tokens")
        .and_then(|i| i.as_array_of_tables_mut())
        .and_then(|a| {
            a.iter_mut()
                .find(|t| t.get("name").and_then(|v| v.as_str()) == Some(name))
        })
        .context(format!("agent '{name}' not found in {}", path.display()))?;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let raw_token = format!("pm_{}", hex::encode(bytes));
    table.insert("sha256", toml_edit::value(sha256_hex(&raw_token)));
    // A hand-maintained legacy block may still carry a plaintext `token` key; rotation
    // must remove it so the old secret cannot keep authenticating after a restart.
    table.remove("token");
    save_policy_doc(path, &doc)?;
    Ok(raw_token)
}

/// Remove an agent's `[[api_tokens]]` block from policy.toml.
fn agents_revoke(name: &str, path: &std::path::Path) -> Result<()> {
    let mut doc = load_policy_doc(&path.to_path_buf())?;
    let mut removed = false;
    if let Some(a) = doc
        .get_mut("api_tokens")
        .and_then(|i| i.as_array_of_tables_mut())
    {
        let before = a.len();
        a.retain(|t: &toml_edit::Table| {
            let keep = t.get("name").and_then(|v| v.as_str()) != Some(name);
            if !keep {
                removed = true;
            }
            keep
        });
        removed = before != a.len() || removed;
    }
    if !removed {
        bail!("agent '{name}' not found in {}", path.display());
    }
    save_policy_doc(path, &doc)?;
    Ok(())
}

async fn run_inject(
    unlock: &UnlockArgs,
    template_path: &std::path::Path,
    out: &std::path::Path,
) -> Result<()> {
    let template = std::fs::read_to_string(template_path)
        .with_context(|| format!("failed to read template {}", template_path.display()))?;
    let rendered = if let Some(client) = unlock.daemon_client()? {
        resolve_via_daemon(&client, &template).await?
    } else {
        let broker = build_unlocked_broker(unlock).await?;
        let rendered = resolve_template_local(&broker, unlock, &template)
            .await
            .map_err(anyhow::Error::msg)?;
        broker.lock_by(&unlock.caller).await;
        rendered
    };
    write_atomic_0600(out, rendered.as_bytes())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "written": true,
            "out": out.display().to_string(),
            "mode": "0600",
            "resolved_refs": rendered.matches("op://").count() == 0,
        }))?
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::InitDemo {
            out,
            email,
            password,
            secret_key,
            iterations,
        } => {
            let sk = match secret_key {
                Some(s) => SecretKey::parse(&s)?,
                None => SecretKey::generate(),
            };
            let snap = EncryptedSnapshot::create_demo(&email, &password, &sk, iterations)?;
            snap.save(&out)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "snapshot": out,
                    "email": email,
                    "secretKey": sk.to_dashed_string(),
                    "vaults": snap.vaults.len(),
                    "items": snap.items.len()
                }))?
            );
        }
        Commands::Sync { unlock, out } => {
            let server_url = unlock
                .server
                .as_deref()
                .context("--server is required for sync")?;
            let sk = unlock.resolve_secret_key()?;
            let password = unlock.resolve_password()?;
            let auk = AccountUnlockKey::new(&unlock.email, &password, sk);
            let policy = unlock.build_policy_engine()?;
            let broker = VaultBroker::with_policy(unlock.allow_vaults.clone(), None, policy);
            let (status, snap) = broker.unlock_from_b5(server_url, &auk).await?;
            snap.save(&out)?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Commands::Vaults { unlock } => {
            if let Some(client) = unlock.daemon_client()? {
                let vaults = client.get_json("/api/v1/vaults").await?;
                println!("{}", serde_json::to_string_pretty(&vaults)?);
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                broker
                    .policy()
                    .authorize(AuthzRequest {
                        caller: unlock.caller.clone(),
                        action: "cli_vaults".into(),
                        vault: None,
                        item: None,
                        field: None,
                        category: None,
                        tags: vec![],
                        mode: AccessMode::Metadata,
                        capability_token: unlock.lease.clone(),
                    })
                    .await?;
                let vaults = broker.list_vaults().await?;
                println!("{}", serde_json::to_string_pretty(&vaults)?);
            }
        }
        Commands::Items {
            unlock,
            vault,
            query,
            category,
            tag,
        } => {
            if let Some(client) = unlock.daemon_client()? {
                let mut qs = Vec::new();
                if let Some(v) = vault.as_deref() {
                    qs.push(format!("vault={}", percent_encode(v)));
                }
                if let Some(q) = query.as_deref() {
                    qs.push(format!("q={}", percent_encode(q)));
                }
                if let Some(c) = category.as_deref() {
                    qs.push(format!("category={}", percent_encode(c)));
                }
                if let Some(t) = tag.as_deref() {
                    qs.push(format!("tag={}", percent_encode(t)));
                }
                let path = if qs.is_empty() {
                    "/api/v1/items".to_string()
                } else {
                    format!("/api/v1/items?{}", qs.join("&"))
                };
                let items = client.get_json(&path).await?;
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                broker
                    .policy()
                    .authorize(AuthzRequest {
                        caller: unlock.caller.clone(),
                        action: "cli_items".into(),
                        vault: vault.clone(),
                        item: None,
                        field: None,
                        category: category.clone(),
                        tags: tag.clone().into_iter().collect(),
                        mode: AccessMode::Metadata,
                        capability_token: unlock.lease.clone(),
                    })
                    .await?;
                let items = match query.as_deref() {
                    Some(q) => {
                        broker
                            .search_items_filtered(
                                q,
                                vault.as_deref(),
                                category.as_deref(),
                                tag.as_deref(),
                            )
                            .await?
                    }
                    None => {
                        broker
                            .list_items_filtered(
                                vault.as_deref(),
                                category.as_deref(),
                                tag.as_deref(),
                            )
                            .await?
                    }
                };
                let summaries: Vec<_> = items.iter().map(item_summary).collect();
                println!("{}", serde_json::to_string_pretty(&summaries)?);
            }
        }
        Commands::Otp {
            unlock,
            item,
            vault,
        } => {
            if let Some(client) = unlock.daemon_client()? {
                let mut path = format!("/api/v1/items/{}/otp", percent_encode(&item));
                if let Some(v) = vault.as_deref() {
                    path.push_str(&format!("?vault={}", percent_encode(v)));
                }
                let resp = client.get_json(&path).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                let it = broker.get_item(&item, vault.as_deref()).await?;
                let resolved_vault = broker.vault_name_for_uuid(&it.vault_uuid).await.or(vault);
                broker
                    .policy()
                    .authorize(AuthzRequest {
                        caller: unlock.caller.clone(),
                        action: "cli_get_otp".into(),
                        vault: resolved_vault,
                        item: Some(it.title.clone()),
                        field: Some("otp".into()),
                        category: Some(it.category_uuid.clone()),
                        tags: item_tags(&it),
                        mode: AccessMode::ReadField,
                        capability_token: unlock.lease.clone(),
                    })
                    .await?;
                let otp = generate_totp_for_item(&it)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "item": it.title,
                        "uuid": it.uuid,
                        "otp": otp
                    }))?
                );
            }
        }
        Commands::Note {
            unlock,
            item,
            vault,
        } => {
            if let Some(client) = unlock.daemon_client()? {
                let mut path = format!("/api/v1/items/{}/note", percent_encode(&item));
                if let Some(v) = vault.as_deref() {
                    path.push_str(&format!("?vault={}", percent_encode(v)));
                }
                let resp = client.get_json(&path).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                let it = broker.get_item(&item, vault.as_deref()).await?;
                let resolved_vault = broker.vault_name_for_uuid(&it.vault_uuid).await.or(vault);
                broker
                    .policy()
                    .authorize(AuthzRequest {
                        caller: unlock.caller.clone(),
                        action: "cli_get_note".into(),
                        vault: resolved_vault,
                        item: Some(it.title.clone()),
                        field: Some("notesPlain".into()),
                        category: Some(it.category_uuid.clone()),
                        tags: item_tags(&it),
                        mode: AccessMode::ReadField,
                        capability_token: unlock.lease.clone(),
                    })
                    .await?;
                let note = extract_note(&it)
                    .with_context(|| format!("no notes found on item '{}'", it.title))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "item": it.title,
                        "uuid": it.uuid,
                        "categoryUuid": it.category_uuid,
                        "tags": item_tags(&it),
                        "notes": note
                    }))?
                );
            }
        }
        Commands::Ssh {
            unlock,
            item,
            vault,
            include_private,
        } => {
            if let Some(client) = unlock.daemon_client()? {
                let mut qs = Vec::new();
                if let Some(v) = vault.as_deref() {
                    qs.push(format!("vault={}", percent_encode(v)));
                }
                if include_private {
                    qs.push("include_private=true".into());
                }
                let path = if qs.is_empty() {
                    format!("/api/v1/items/{}/ssh", percent_encode(&item))
                } else {
                    format!(
                        "/api/v1/items/{}/ssh?{}",
                        percent_encode(&item),
                        qs.join("&")
                    )
                };
                let resp = client.get_json(&path).await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                let it = broker.get_item(&item, vault.as_deref()).await?;
                let resolved_vault = broker.vault_name_for_uuid(&it.vault_uuid).await.or(vault);
                let mode = if include_private {
                    AccessMode::RawReveal
                } else {
                    AccessMode::ReadField
                };
                let field_name = if include_private {
                    "private_key"
                } else {
                    "public_key"
                };
                broker
                    .policy()
                    .authorize(AuthzRequest {
                        caller: unlock.caller.clone(),
                        action: "cli_get_ssh_key".into(),
                        vault: resolved_vault,
                        item: Some(it.title.clone()),
                        field: Some(field_name.into()),
                        category: Some(it.category_uuid.clone()),
                        tags: item_tags(&it),
                        mode,
                        capability_token: unlock.lease.clone(),
                    })
                    .await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&extract_ssh_key_info(&it, include_private))?
                );
            }
        }
        Commands::Get {
            unlock,
            item,
            vault,
            field,
            reveal,
        } => {
            if let Some(client) = unlock.daemon_client()? {
                if let Some(f) = field {
                    let mut path = format!(
                        "/api/v1/items/{}/fields/{}",
                        percent_encode(&item),
                        percent_encode(&f)
                    );
                    if let Some(v) = vault.as_deref() {
                        path.push_str(&format!("?vault={}", percent_encode(v)));
                    }
                    let resp = client.get_json(&path).await?;
                    let val = resp
                        .get("value")
                        .and_then(|v| v.as_str())
                        .context("daemon returned no value")?;
                    println!("{val}");
                } else {
                    let mut qs = Vec::new();
                    if let Some(v) = vault.as_deref() {
                        qs.push(format!("vault={}", percent_encode(v)));
                    }
                    if reveal {
                        qs.push("reveal=true".to_string());
                    }
                    let path = if qs.is_empty() {
                        format!("/api/v1/items/{}", percent_encode(&item))
                    } else {
                        format!("/api/v1/items/{}?{}", percent_encode(&item), qs.join("&"))
                    };
                    let resp = client.get_json(&path).await?;
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                let mut it = broker.get_item(&item, vault.as_deref()).await?;
                let resolved_vault = broker.vault_name_for_uuid(&it.vault_uuid).await.or(vault);
                if let Some(f) = field {
                    broker
                        .policy()
                        .authorize(AuthzRequest {
                            caller: unlock.caller.clone(),
                            action: "cli_get_field".into(),
                            vault: resolved_vault,
                            item: Some(it.title.clone()),
                            field: Some(f.clone()),
                            category: Some(it.category_uuid.clone()),
                            tags: item_tags(&it),
                            mode: AccessMode::ReadField,
                            capability_token: unlock.lease.clone(),
                        })
                        .await?;
                    let val = extract_field(&it, &f)
                        .with_context(|| format!("field '{f}' not found on item '{}'", it.title))?;
                    println!("{val}");
                } else {
                    let mode = if reveal {
                        AccessMode::RawReveal
                    } else {
                        AccessMode::Metadata
                    };
                    broker
                        .policy()
                        .authorize(AuthzRequest {
                            caller: unlock.caller.clone(),
                            action: "cli_get_item".into(),
                            vault: resolved_vault,
                            item: Some(it.title.clone()),
                            field: None,
                            category: Some(it.category_uuid.clone()),
                            tags: item_tags(&it),
                            mode,
                            capability_token: unlock.lease.clone(),
                        })
                        .await?;
                    if !reveal {
                        redact_concealed(&mut it.details);
                    }
                    println!("{}", serde_json::to_string_pretty(&it)?);
                }
            }
        }
        Commands::Run {
            unlock,
            env_file,
            mask_output,
            no_mask,
            command,
        } => {
            let use_mask = mask_output && !no_mask;
            // Gather (key, template) pairs: explicit --env-file entries, then process env vars
            // whose whole value is an op:// URI.
            let mut entries: Vec<(String, String)> = Vec::new();
            if let Some(ref ef) = env_file {
                let content = std::fs::read_to_string(ef)
                    .with_context(|| format!("failed to read env file {}", ef.display()))?;
                for line in content.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let Some((k, v)) = line.split_once('=') else {
                        continue;
                    };
                    let key = k.trim().to_string();
                    let mut val = v.trim().to_string();
                    if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
                        || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
                    {
                        val = val[1..val.len() - 1].to_string();
                    }
                    entries.push((key, val));
                }
            }
            for (k, v) in std::env::vars() {
                if v.contains("op://") {
                    entries.push((k, v));
                }
            }
            let mut resolved_env: Vec<(String, Zeroizing<String>)> = Vec::new();
            let mut resolved_secrets: Vec<String> = Vec::new();
            if let Some(client) = unlock.daemon_client()? {
                for (k, template) in &entries {
                    let secret = resolve_via_daemon(&client, template)
                        .await
                        .with_context(|| format!("failed to resolve env var {k} via daemon"))?;
                    resolved_secrets.push(secret.to_string());
                    resolved_env.push((k.clone(), secret));
                }
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                for (k, template) in &entries {
                    let secret = resolve_template_local(&broker, &unlock, template)
                        .await
                        .map_err(anyhow::Error::msg)
                        .with_context(|| format!("failed to resolve env var {k}"))?;
                    resolved_secrets.push(secret.to_string());
                    resolved_env.push((k.clone(), secret));
                }
                // Lock broker before spawning child process
                broker.lock_by(&unlock.caller).await;
            }
            let (program, args) = command.split_first().context("command cannot be empty")?;
            let mut cmd = tokio::process::Command::new(program);
            cmd.args(args).stdin(std::process::Stdio::inherit());
            // Scrub all OP1_* broker credentials & tokens so child processes NEVER inherit master secrets
            for (k, _) in std::env::vars() {
                if k.starts_with("OP1_") {
                    cmd.env_remove(&k);
                }
            }
            for (k, v) in &resolved_env {
                cmd.env(k, v.as_str());
            }
            if use_mask {
                cmd.stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                let mut child = cmd
                    .spawn()
                    .with_context(|| format!("failed to execute '{program}'"))?;
                let mut handles = Vec::new();
                if let Some(out) = child.stdout.take() {
                    handles.push(tokio::spawn(masked_pump(
                        out,
                        tokio::io::stdout(),
                        resolved_secrets.clone(),
                    )));
                }
                if let Some(err) = child.stderr.take() {
                    handles.push(tokio::spawn(masked_pump(
                        err,
                        tokio::io::stderr(),
                        resolved_secrets.clone(),
                    )));
                }
                let status = child
                    .wait()
                    .await
                    .with_context(|| format!("child '{program}' failed"))?;
                for h in handles {
                    let _ = h.await;
                }
                drop(resolved_env);
                drop(resolved_secrets);
                if !status.success() {
                    std::process::exit(status.code().unwrap_or(1));
                }
            } else {
                cmd.stdout(std::process::Stdio::inherit())
                    .stderr(std::process::Stdio::inherit());
                let status = cmd
                    .status()
                    .await
                    .with_context(|| format!("failed to execute '{program}'"))?;
                drop(resolved_env);
                drop(resolved_secrets);
                if !status.success() {
                    std::process::exit(status.code().unwrap_or(1));
                }
            }
        }
        Commands::Create {
            unlock,
            vault,
            title,
            category,
            notes,
            tags,
            secrets,
            fields,
        } => {
            let mut all_fields = parse_kv_fields(&secrets, true)?;
            all_fields.extend(parse_kv_fields(&fields, false)?);
            if let Some(client) = unlock.daemon_client()? {
                let resp = client
                    .post_json(
                        "/api/v1/items",
                        &json!({
                            "vault": vault,
                            "title": title,
                            "category": category,
                            "notes": notes,
                            "tags": tags,
                            "fields": all_fields,
                        }),
                    )
                    .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                broker
                    .policy()
                    .authorize(AuthzRequest {
                        caller: unlock.caller.clone(),
                        action: "cli_create_item".into(),
                        vault: Some(vault.clone()),
                        item: Some(title.clone()),
                        field: None,
                        category: Some(category.clone()),
                        tags: tags.clone(),
                        mode: AccessMode::Write,
                        capability_token: unlock.lease.clone(),
                    })
                    .await?;
                let created = broker
                    .create_item(&vault, &title, &category, all_fields, notes, tags)
                    .await?;
                println!("{}", serde_json::to_string_pretty(&item_summary(&created))?);
            }
        }
        Commands::Rotate {
            unlock,
            item,
            field,
            vault,
            value,
            length,
        } => {
            if let Some(client) = unlock.daemon_client()? {
                let resp = client
                    .post_json(
                        &format!("/api/v1/items/{}/rotate", percent_encode(&item)),
                        &json!({
                            "field": field,
                            "vault": vault,
                            "value": value,
                            "length": length,
                        }),
                    )
                    .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                let existing = broker.get_item(&item, vault.as_deref()).await?;
                let resolved_vault = broker
                    .vault_name_for_uuid(&existing.vault_uuid)
                    .await
                    .or_else(|| vault.clone());
                broker
                    .policy()
                    .authorize(AuthzRequest {
                        caller: unlock.caller.clone(),
                        action: "cli_rotate_field".into(),
                        vault: resolved_vault,
                        item: Some(existing.title.clone()),
                        field: Some(field.clone()),
                        category: Some(existing.category_uuid.clone()),
                        tags: item_tags(&existing),
                        mode: AccessMode::Write,
                        capability_token: unlock.lease.clone(),
                    })
                    .await?;
                let (updated, _) = broker
                    .rotate_field(&item, vault.as_deref(), &field, value, length)
                    .await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "rotated": true,
                        "uuid": updated.uuid,
                        "title": updated.title,
                        "field": field,
                    }))?
                );
            }
        }
        Commands::Health { unlock, json: _ } => {
            let broker = build_unlocked_broker(&unlock).await?;
            broker
                .policy()
                .authorize(AuthzRequest {
                    caller: unlock.caller.clone(),
                    action: "cli_health_report".into(),
                    vault: None,
                    item: None,
                    field: None,
                    category: None,
                    tags: vec![],
                    mode: AccessMode::ReadField,
                    capability_token: unlock.lease.clone(),
                })
                .await?;
            let items = broker.list_items(None).await?;
            let report = password_manager_mcp::broker::health_report(&items);
            broker.lock_by(&unlock.caller).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::to_value(&report)?)?
            );
        }
        Commands::Inject {
            unlock,
            template,
            out,
        } => {
            run_inject(&unlock, &template, &out).await?;
        }
        Commands::Generate {
            length,
            no_uppercase,
            no_lowercase,
            no_digits,
            no_symbols,
            pin,
        } => {
            let value = if pin {
                use rand::RngExt;
                let n = length.clamp(4, 12);
                let mut rng = rand::rng();
                (0..n)
                    .map(|_| rng.random_range(0..10).to_string())
                    .collect::<String>()
            } else {
                password_manager_mcp::broker::generate_password(
                    length,
                    !no_uppercase,
                    !no_lowercase,
                    !no_digits,
                    !no_symbols,
                )
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "kind": if pin { "pin" } else { "password" },
                    "length": value.len(),
                    "value": value,
                }))?
            );
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(
                shell,
                &mut cmd,
                "password-manager-mcp",
                &mut std::io::stdout(),
            );
        }
        Commands::Service { action } => match action {
            ServiceSubcommand::Install {
                snapshot,
                email,
                policy,
                audit_log,
                revocation_file,
                socket,
                bind,
                allow_vaults,
                keychain,
                approval_mode,
                dry_run,
            } => {
                let bin = std::env::current_exe()
                    .context("failed to determine current password-manager-mcp binary path")?;
                // Default the socket and revocation paths under ~/.password-manager-mcp (0700 dir)
                // instead of world-readable /tmp.
                let socket = socket.or_else(|| default_state_dir().map(|d| d.join("daemon.sock")));
                let revocation_file = revocation_file
                    .or_else(|| default_state_dir().map(|d| d.join("revoked-jtis.json")));
                let cfg = ServiceConfig {
                    binary_path: bin.to_string_lossy().to_string(),
                    snapshot,
                    email,
                    policy,
                    audit_log,
                    revocation_file,
                    socket,
                    bind,
                    allow_vaults,
                    use_keychain: keychain,
                    approval_mode,
                };
                let (path, content) = install_service(&cfg, dry_run)?;
                if dry_run {
                    println!("{content}");
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "installed": true,
                            "path": path,
                        }))?
                    );
                }
            }
            ServiceSubcommand::Uninstall => {
                let path = uninstall_service()?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "uninstalled": true,
                        "path": path,
                    }))?
                );
            }
            ServiceSubcommand::Status => {
                let st = service_status()?;
                println!("{}", serde_json::to_string_pretty(&st)?);
            }
        },
        Commands::Tray {
            endpoint,
            token,
            poll_secs,
        } => {
            run_tray(&endpoint, token.as_deref(), poll_secs)?;
        }
        #[cfg(unix)]
        Commands::SshAgent { unlock, socket } => {
            if unlock.daemon_client()?.is_some() {
                bail!(
                    "--daemon is not supported for ssh-agent; run `password-manager-mcp ssh-agent` with a local --snapshot/--server unlock so key material never leaves this process"
                );
            }
            let broker = build_unlocked_broker(&unlock).await?;
            let default_socket = default_state_dir()
                .unwrap_or_else(|| PathBuf::from("/tmp"))
                .join("agent.sock");
            let socket = socket.unwrap_or(default_socket);
            password_manager_mcp::sshagent::run_ssh_agent(
                broker,
                unlock.caller.clone(),
                unlock.lease.clone(),
                &socket,
            )
            .await?;
        }
        Commands::McpStdio { unlock } => {
            if let Some(client) = unlock.daemon_client()? {
                client.run_mcp_stdio_proxy().await?;
            } else {
                let broker = build_unlocked_broker(&unlock).await?;
                run_stdio(broker, unlock.caller, unlock.lease).await?;
            }
        }
        Commands::Serve {
            unlock,
            bind,
            socket,
            token,
            token_file,
            token_cmd,
            trust_proxy_header,
            trusted_proxy_cidrs,
            allow_unauthenticated,
        } => {
            let resolved_token = resolve_secret(&SecretResolutionInput {
                label: "OP1_API_TOKEN",
                slot: CredentialSlot::ApiToken,
                account: &unlock.email,
                file: token_file.as_deref(),
                cmd: token_cmd.as_deref(),
                direct: token.as_deref(),
                use_keychain: unlock.keychain,
                keychain_service: &unlock.keychain_service,
                prompt_if_missing: false,
            })?
            .map(|z| z.to_string());

            let parsed_cidrs = trusted_proxy_cidrs
                .iter()
                .map(|c| {
                    c.trim().parse::<ipnet::IpNet>().map_err(|e| {
                        anyhow::anyhow!("invalid --trusted-proxy-cidrs entry '{c}': {e}")
                    })
                })
                .collect::<Result<Vec<_>>>()?;

            let broker = build_unlocked_broker(&unlock).await?;
            let has_scoped_tokens = !broker.policy().config().api_tokens.is_empty();
            let state = AppState::new(broker, resolved_token.clone())
                .with_proxy_header(trust_proxy_header.clone())
                .with_trusted_proxy_cidrs(parsed_cidrs);

            if let Some(sock_path) = socket {
                #[cfg(unix)]
                {
                    password_manager_mcp::server::serve_uds(&sock_path, state).await?;
                }
                #[cfg(not(unix))]
                {
                    let _ = sock_path;
                    bail!("--socket is only supported on Unix platforms");
                }
            } else {
                if !bind.ip().is_loopback()
                    && resolved_token.is_none()
                    && !has_scoped_tokens
                    && (trust_proxy_header.is_none() || state.trusted_proxy_cidrs.is_empty())
                    && !allow_unauthenticated
                {
                    bail!(
                        "refusing to bind to non-loopback address {bind} without --token (OP1_API_TOKEN), [[api_tokens]] in policy.toml, or --trust-proxy-header together with --trusted-proxy-cidrs; pass --allow-unauthenticated to override"
                    );
                }
                serve(bind, state).await?;
            }
        }
        Commands::Auth { action } => match action {
            AuthSubcommand::Store {
                slot,
                email,
                keychain_service,
                value,
                file,
            } => {
                let parsed_slot = CredentialSlot::parse(&slot)?;
                let secret = if let Some(path) = file {
                    Zeroizing::new(
                        std::fs::read_to_string(&path)
                            .with_context(|| format!("failed to read {}", path.display()))?
                            .trim_end_matches(['\r', '\n'])
                            .to_string(),
                    )
                } else if let Some(v) = value {
                    Zeroizing::new(v)
                } else {
                    read_hidden_tty_prompt(&format!(
                        "Enter {} for {email}: ",
                        parsed_slot.as_str()
                    ))?
                };
                if secret.is_empty() {
                    bail!("secret value cannot be empty");
                }
                keychain_set(&keychain_service, &email, parsed_slot, &secret)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "stored": true,
                        "service": keychain_service,
                        "account": email,
                        "slot": parsed_slot.as_str()
                    }))?
                );
            }
            AuthSubcommand::Delete {
                slot,
                email,
                keychain_service,
            } => {
                let parsed_slot = CredentialSlot::parse(&slot)?;
                keychain_delete(&keychain_service, &email, parsed_slot)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "deleted": true,
                        "service": keychain_service,
                        "account": email,
                        "slot": parsed_slot.as_str()
                    }))?
                );
            }
            AuthSubcommand::Status {
                email,
                keychain_service,
            } => {
                let mut slots = serde_json::Map::new();
                for s in CredentialSlot::all() {
                    let present = keychain_get(&keychain_service, &email, *s)
                        .ok()
                        .flatten()
                        .is_some();
                    slots.insert(s.as_str().into(), json!(present));
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "service": keychain_service,
                        "account": email,
                        "slots": slots
                    }))?
                );
            }
            AuthSubcommand::HashToken {
                name,
                token,
                vaults,
                modes,
            } => {
                let raw_token = match token {
                    Some(t) => t,
                    None => {
                        let mut bytes = [0u8; 32];
                        rand::rng().fill_bytes(&mut bytes);
                        format!("op1_tok_{}", hex::encode(bytes))
                    }
                };
                let digest = sha256_hex(&raw_token);
                let quote = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into());
                let vaults_toml = vaults
                    .iter()
                    .map(|v| quote(v))
                    .collect::<Vec<_>>()
                    .join(", ");
                let modes_toml = modes
                    .iter()
                    .map(|m| quote(m))
                    .collect::<Vec<_>>()
                    .join(", ");
                let snippet = format!(
                    "[[api_tokens]]\nname = {}\nsha256 = {}\ncaller = {}\nallowed_vaults = [{vaults_toml}]\nallowed_modes = [{modes_toml}]",
                    quote(&name),
                    quote(&digest),
                    quote(&name)
                );
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "token": raw_token,
                        "sha256": digest,
                        "policy_toml_snippet": snippet
                    }))?
                );
            }
        },
        Commands::Policy { action } => match action {
            PolicySubcommand::Init { out } => {
                std::fs::write(&out, PolicyConfig::starter_toml())
                    .with_context(|| format!("failed to write {}", out.display()))?;
                println!("Wrote starter policy to {}", out.display());
            }
            PolicySubcommand::Validate { path } => {
                let cfg = load_policy_config(path.as_ref())?;
                let mut warnings = Vec::new();
                if cfg.risk.profile == GuardrailProfile::Full {
                    warnings.push("guardrail profile is 'full' (unrestricted)".into());
                }
                if !cfg.risk.deny_critical {
                    warnings.push(
                        "deny_critical is false (critical-risk requests not hard-blocked)".into(),
                    );
                }
                if cfg.default_action == password_manager_mcp::policy::PolicyAction::Auto {
                    warnings.push("default_action is 'auto' (requests without a matching rule are auto-allowed)".into());
                }
                for tok in &cfg.api_tokens {
                    if tok.sha256.is_none() && tok.token.is_some() {
                        warnings.push(format!(
                            "api_token '{}' stores a plaintext 'token'; prefer 'sha256' hex digest",
                            tok.name
                        ));
                    }
                }
                for wh in &cfg.webhooks {
                    if !password_manager_mcp::webhook::is_safe_webhook_url(&wh.url) {
                        warnings.push(format!("webhook '{}' targets a non-public URL", wh.name));
                    }
                }
                if cfg.risk.enabled && cfg.risk.model_url.is_none() {
                    warnings.push(
                        "risk.enabled but no --risk-model-url (deterministic scoring only)".into(),
                    );
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "valid": true,
                        "rules": cfg.rules.len(),
                        "api_tokens": cfg.api_tokens.len(),
                        "webhooks": cfg.webhooks.len(),
                        "accounts": cfg.accounts.len(),
                        "default_action": cfg.default_action.as_str(),
                        "guardrail_profile": cfg.risk.profile.as_str(),
                        "revocation_file": cfg.revocation_file.as_ref().map(|p| p.display().to_string()),
                        "warnings": warnings,
                    }))?
                );
            }
            PolicySubcommand::Test {
                path,
                caller,
                vault,
                item,
                field,
                mode,
                action,
                tags,
            } => {
                let cfg = load_policy_config(path.as_ref())?;
                let parsed_mode = AccessMode::parse_mode(&mode)?;
                let engine = PolicyEngine::new(cfg, AuditLogger::in_memory(), None);
                let outcome = engine
                    .evaluate_dry(&AuthzRequest {
                        caller,
                        action,
                        vault: Some(vault),
                        item: Some(item),
                        field,
                        category: None,
                        tags,
                        mode: parsed_mode,
                        capability_token: None,
                    })
                    .await;
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            }
        },
        Commands::Import {
            unlock,
            format,
            file,
            vault,
            dry_run,
        } => {
            if format != "bitwarden-json" {
                bail!("unsupported import format '{format}' (expected bitwarden-json)");
            }
            if !dry_run && unlock.snapshot.is_none() {
                bail!(
                    "import requires a local --snapshot for persistence; live --server unlocks are read-only"
                );
            }
            let broker = build_unlocked_broker(&unlock).await?;
            let canonical_vault = broker.resolve_vault_name(&vault).await?;
            let content = std::fs::read_to_string(&file)
                .with_context(|| format!("failed to read {}", file.display()))?;
            let parsed: serde_json::Value =
                serde_json::from_str(&content).context("export file is not valid JSON")?;
            if parsed.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
                bail!(
                    "this export is password-encrypted; export unencrypted JSON from Bitwarden instead"
                );
            }
            let folders: std::collections::HashMap<String, String> = parsed
                .get("folders")
                .and_then(|f| f.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|f| {
                            Some((
                                f.get("id")?.as_str()?.to_string(),
                                f.get("name")?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let items = parsed
                .get("items")
                .and_then(|i| i.as_array())
                .context("export has no items array")?;
            let mut created = 0usize;
            let mut skipped = 0usize;
            let mut duplicates = 0usize;
            let mut skip_reasons: Vec<serde_json::Value> = Vec::new();
            let mut failed: Vec<serde_json::Value> = Vec::new();
            for item in items {
                let name = item
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("imported item")
                    .to_string();
                let category = match item.get("type").and_then(|v| v.as_i64()) {
                    Some(1) => "001", // login
                    Some(2) => "003", // secure note
                    Some(3) => "002", // card
                    Some(4) => "004", // identity
                    _ => {
                        skipped += 1;
                        skip_reasons.push(json!({ "title": name, "reason": "unsupported type" }));
                        continue;
                    }
                };
                // Type-1 records without a login object would import as empty items.
                if category == "001" && !item.get("login").is_some_and(|l| l.is_object()) {
                    skipped += 1;
                    skip_reasons.push(json!({
                        "title": name,
                        "reason": "login item has no login object (nothing to import)",
                    }));
                    continue;
                }
                let folder_tag = item
                    .get("folderId")
                    .and_then(|v| v.as_str())
                    .and_then(|id| folders.get(id))
                    .map(|f| f.to_string());
                let mut tags: Vec<String> = item
                    .get("favorite")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                    .then(|| "favorite".to_string())
                    .into_iter()
                    .collect();
                if let Some(f) = folder_tag {
                    tags.push(f);
                }
                let mut fields: Vec<NewFieldSpec> = Vec::new();
                // Dedupe: Bitwarden ids are stable across exports. Tag each imported item
                // with its external id and skip records already imported before.
                let external_id = item.get("id").and_then(|v| v.as_str()).unwrap_or_default();
                if !external_id.is_empty() {
                    let already = broker
                        .list_items_filtered(Some(&canonical_vault), None, None)
                        .await
                        .map(|items| {
                            items.iter().any(|it| {
                                it.details
                                    .get("fields")
                                    .and_then(|f| f.as_array())
                                    .is_some_and(|fs| {
                                        fs.iter().any(|f| {
                                            f.get("id").and_then(|v| v.as_str())
                                                == Some("pm_external_id")
                                                && f.get("value").and_then(|v| v.as_str())
                                                    == Some(external_id)
                                        })
                                    })
                            })
                        })
                        .unwrap_or(false);
                    if already {
                        duplicates += 1;
                        skip_reasons.push(json!({
                            "title": name,
                            "reason": format!("already imported (external id {external_id})"),
                        }));
                        continue;
                    }
                    fields.push(NewFieldSpec {
                        id: "pm_external_id".into(),
                        label: "external id".into(),
                        value: external_id.to_string(),
                        concealed: false,
                    });
                }
                match category {
                    "001" => {
                        if let Some(login) = item.get("login") {
                            if let Some(u) = login
                                .get("username")
                                .and_then(|v| v.as_str())
                                .filter(|v| !v.is_empty())
                            {
                                fields.push(NewFieldSpec {
                                    id: "username".into(),
                                    label: "username".into(),
                                    value: u.to_string(),
                                    concealed: false,
                                });
                            }
                            if let Some(p) = login
                                .get("password")
                                .and_then(|v| v.as_str())
                                .filter(|v| !v.is_empty())
                            {
                                fields.push(NewFieldSpec {
                                    id: "credential".into(),
                                    label: "password".into(),
                                    value: p.to_string(),
                                    concealed: true,
                                });
                            }
                            if let Some(t) = login
                                .get("totp")
                                .and_then(|v| v.as_str())
                                .filter(|v| !v.is_empty())
                            {
                                fields.push(NewFieldSpec {
                                    id: "totp".into(),
                                    label: "one-time password".into(),
                                    value: t.to_string(),
                                    concealed: true,
                                });
                            }
                            if let Some(uris) = login.get("uris").and_then(|v| v.as_array()) {
                                let joined: Vec<String> = uris
                                    .iter()
                                    .filter_map(|u| u.get("uri").and_then(|v| v.as_str()))
                                    .map(|v| v.to_string())
                                    .collect();
                                if !joined.is_empty() {
                                    fields.push(NewFieldSpec {
                                        id: "uri".into(),
                                        label: "uri".into(),
                                        value: joined.join("\n"),
                                        concealed: false,
                                    });
                                }
                            }
                        }
                    }
                    "002" => {
                        // Card: number/expiry/cvv as concealed fields, holder/brand as text.
                        if let Some(card) = item.get("card") {
                            // Bitwarden JSON exports use camelCase property names.
                            for (key, id, label, concealed) in [
                                ("cardholderName", "cardholder", "cardholder", false),
                                ("brand", "brand", "brand", false),
                                ("number", "card_number", "card number", true),
                                ("expMonth", "exp_month", "expiry month", false),
                                ("expYear", "exp_year", "expiry year", false),
                                ("code", "cvv", "cvv", true),
                            ] {
                                if let Some(v) = card
                                    .get(key)
                                    .and_then(|v| v.as_str())
                                    .filter(|v| !v.is_empty())
                                {
                                    fields.push(NewFieldSpec {
                                        id: id.into(),
                                        label: label.into(),
                                        value: v.to_string(),
                                        concealed,
                                    });
                                }
                            }
                        }
                    }
                    "004" => {
                        // Identity: flatten scalar identity fields into the notes.
                        if let Some(identity) = item.get("identity") {
                            let mut lines: Vec<String> = Vec::new();
                            for key in [
                                "firstName",
                                "middleName",
                                "lastName",
                                "fullName",
                                "company",
                                "address1",
                                "address2",
                                "address3",
                                "city",
                                "state",
                                "postalCode",
                                "country",
                                "phone",
                                "email",
                                "username",
                                "passportNumber",
                                "licenseNumber",
                                "ssn",
                            ] {
                                if let Some(v) = identity
                                    .get(key)
                                    .and_then(|v| v.as_str())
                                    .filter(|v| !v.is_empty())
                                {
                                    lines.push(format!("{key}: {v}"));
                                }
                            }
                            if !lines.is_empty() {
                                let existing = item
                                    .get("notes")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default()
                                    .to_string();
                                let merged = if existing.is_empty() {
                                    lines.join("\n")
                                } else {
                                    format!("{existing}\n\n{}", lines.join("\n"))
                                };
                                // Replace `notes` below by pushing into it via the notes var.
                                fields.push(NewFieldSpec {
                                    id: "identity_details".into(),
                                    label: "identity details".into(),
                                    value: merged,
                                    concealed: false,
                                });
                            }
                        }
                    }
                    _ => {}
                }
                // Custom fields: name/value pairs (hidden fields stay concealed).
                if let Some(custom) = item.get("fields").and_then(|f| f.as_array()) {
                    for f in custom {
                        let Some(fname) = f.get("name").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        if fname.is_empty() {
                            continue;
                        }
                        let Some(fvalue) = f.get("value").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        // Bitwarden field types: 0 = text, 1 = hidden (concealed), 2 = boolean.
                        let field_type = f.get("type").and_then(|v| v.as_i64()).unwrap_or(0);
                        let hidden = f.get("hidden").and_then(|v| v.as_bool()).unwrap_or(false)
                            || field_type == 1;
                        fields.push(NewFieldSpec {
                            id: format!("custom_{}", fname.replace(" ", "_")),
                            label: fname.to_string(),
                            value: fvalue.to_string(),
                            concealed: hidden,
                        });
                    }
                }
                let notes = item
                    .get("notes")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if dry_run {
                    created += 1;
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "dry_run": true, "title": name, "category": category,
                            "fields": fields.len(),
                        }))?
                    );
                    continue;
                }
                // Per-item authorization so category/tag-scoped deny rules apply to each
                // imported record, not just to the bulk operation.
                // A denied or failed record does NOT abort the whole import: it is
                // reported in `failed` so the committed subset is explicit.
                let item_result = async {
                    broker
                        .policy()
                        .authorize(AuthzRequest {
                            caller: unlock.caller.clone(),
                            action: "cli_import_item".into(),
                            vault: Some(canonical_vault.clone()),
                            item: Some(name.clone()),
                            field: None,
                            category: Some(category.to_string()),
                            tags: tags.clone(),
                            mode: AccessMode::Write,
                            capability_token: unlock.lease.clone(),
                        })
                        .await?;
                    broker
                        .create_item(
                            &canonical_vault,
                            &name,
                            category,
                            fields,
                            notes,
                            tags.clone(),
                        )
                        .await
                }
                .await;
                match item_result {
                    Ok(_) => created += 1,
                    Err(e) => {
                        failed.push(json!({
                            "title": name,
                            "reason": e.to_string(),
                        }));
                    }
                }
            }
            if !dry_run {
                broker.lock_by(&unlock.caller).await;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "imported": created,
                    "skipped": skipped,
                    "duplicates": duplicates,
                    "skipped_items": skip_reasons,
                    "failed": failed,
                    "vault": vault,
                    "dry_run": dry_run,
                }))?
            );
        }
        Commands::Document { unlock, action } => {
            run_document(&unlock, action).await?;
        }
        Commands::Agents { action } => {
            run_agents(action)?;
        }
        Commands::Lease { action } => match action {
            LeaseSubcommand::Mint {
                vault,
                item,
                mode,
                ttl,
                caller,
                lease_secret,
            } => {
                let modes: Vec<AccessMode> = mode
                    .iter()
                    .map(|m| AccessMode::parse_mode(m))
                    .collect::<std::result::Result<_, _>>()?;
                let (token, claims) =
                    mint_capability_token(&lease_secret, caller, vault, item, modes, ttl)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "token": token,
                        "claims": claims
                    }))?
                );
            }
        },
        Commands::Audit { action } => match action {
            AuditSubcommand::Verify { audit_log } => {
                let count = verify_audit_log(&audit_log)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "verified_entries": count,
                        "path": audit_log
                    }))?
                );
            }
            AuditSubcommand::Tail { audit_log, limit } => {
                let entries = read_audit_tail(&audit_log, limit)?;
                println!("{}", serde_json::to_string_pretty(&entries)?);
            }
        },
        Commands::Approve {
            req_id,
            broker_url,
            token,
            once,
            ttl,
        } => {
            let client = DaemonClient::new(&broker_url, token, None, "cli-approve")?;
            let body = client
                .post_json(
                    &format!("/api/v1/approvals/{}/approve", percent_encode(&req_id)),
                    &json!({
                        "session": !once,
                        "ttl_secs": ttl
                    }),
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        Commands::Deny {
            req_id,
            broker_url,
            token,
        } => {
            let client = DaemonClient::new(&broker_url, token, None, "cli-deny")?;
            let body = client
                .post_json(
                    &format!("/api/v1/approvals/{}/deny", percent_encode(&req_id)),
                    &json!({}),
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        Commands::Doctor {
            email,
            keychain_service,
            snapshot,
            policy,
        } => {
            let mut keychain_slots = serde_json::Map::new();
            for s in CredentialSlot::all() {
                let ok = keychain_get(&keychain_service, &email, *s)
                    .ok()
                    .flatten()
                    .is_some();
                keychain_slots.insert(s.as_str().into(), json!(ok));
            }
            let policy_check = match &policy {
                Some(p) => match PolicyConfig::load(p) {
                    Ok(cfg) => json!({
                        "loaded": true,
                        "path": p,
                        "rules": cfg.rules.len(),
                        "webhooks": cfg.webhooks.len(),
                        "api_tokens": cfg.api_tokens.len(),
                        "approval_mode": cfg.approval_mode
                    }),
                    Err(e) => json!({ "loaded": false, "path": p, "error": e.to_string() }),
                },
                None => json!({ "loaded": false, "note": "no --policy / OP1_POLICY provided" }),
            };
            let snapshot_check = match &snapshot {
                Some(p) => {
                    let exists = p.exists();
                    #[cfg(unix)]
                    let mode_octal = std::fs::metadata(p).ok().map(|m| {
                        use std::os::unix::fs::PermissionsExt;
                        format!("{:04o}", m.permissions().mode() & 0o7777)
                    });
                    #[cfg(not(unix))]
                    let mode_octal: Option<String> = None;
                    json!({ "exists": exists, "path": p, "mode": mode_octal })
                }
                None => json!({ "exists": false, "note": "no --snapshot / OP1_SNAPSHOT provided" }),
            };
            let swift_available = std::process::Command::new("swift")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "os": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                    "touchid_swift_available": cfg!(target_os = "macos") && swift_available,
                    "keychain": {
                        "service": keychain_service,
                        "account": email,
                        "slots": keychain_slots
                    },
                    "snapshot": snapshot_check,
                    "policy": policy_check
                }))?
            );
        }
        Commands::InstallMcp {
            client,
            daemon,
            snapshot,
            email,
            policy,
            allow_vaults,
            keychain,
            mint_token,
            token_modes,
        } => {
            let bin = std::env::current_exe()
                .ok()
                .and_then(|p| p.to_str().map(String::from))
                .unwrap_or_else(|| "password-manager-mcp".into());
            let mut env_map = serde_json::Map::new();
            let mut extra: Option<serde_json::Value> = None;
            if let Some(ep) = daemon {
                env_map.insert("OP1_DAEMON".into(), json!(ep));
                env_map.insert("OP1_CALLER".into(), json!(client));
                if mint_token {
                    let mut bytes = [0u8; 32];
                    rand::rng().fill_bytes(&mut bytes);
                    let raw_token = format!("pm_{}", hex::encode(bytes));
                    let mut modes = Vec::new();
                    for m in &token_modes {
                        modes.push(
                            AccessMode::parse_mode(m)
                                .with_context(|| format!("invalid --token-modes entry '{m}'"))?,
                        );
                    }
                    env_map.insert("OP1_API_TOKEN".into(), json!(raw_token));
                    env_map.remove("OP1_CALLER");
                    let toml_block = format!(
                        "[[api_tokens]]\nname = \"{client}\"\nsha256 = \"{}\"\ncaller = \"{client}\"\nallowed_vaults = [{}]\nallowed_modes = [{}]",
                        sha256_hex(&raw_token),
                        allow_vaults
                            .iter()
                            .map(|v| format!("\"{}\"", v.replace('"', "")))
                            .collect::<Vec<_>>()
                            .join(", "),
                        modes
                            .iter()
                            .map(|m| format!("\"{}\"", m.as_str()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    extra = Some(json!({
                        "minted_token": raw_token,
                        "note": "Store this token now; it is shown only once. Paste the policy_addition block into the daemon's policy.toml and restart `password-manager-mcp serve`.",
                        "policy_addition": toml_block,
                    }));
                }
            } else {
                env_map.insert("OP1_SNAPSHOT".into(), json!(snapshot));
                env_map.insert("OP1_EMAIL".into(), json!(email));
                if keychain {
                    env_map.insert("OP1_KEYCHAIN".into(), json!("true"));
                } else {
                    env_map.insert(
                        "OP1_PASSWORD_FILE".into(),
                        json!("/secure/path/password.secret"),
                    );
                    env_map.insert(
                        "OP1_SECRET_KEY_FILE".into(),
                        json!("/secure/path/secret-key.secret"),
                    );
                }
                if let Some(p) = policy {
                    env_map.insert("OP1_POLICY".into(), json!(p));
                }
                if !allow_vaults.is_empty() {
                    env_map.insert("OP1_ALLOW_VAULTS".into(), json!(allow_vaults.join(",")));
                }
            }
            let entry = json!({
                "command": bin,
                "args": ["mcp-stdio"],
                "env": env_map
            });
            let config = json!({
                "client": client,
                "note": "Paste into your MCP client config; credentials are loaded from the background daemon, OS Keychain, or secret files (never plaintext).",
                "mcpServers": {
                    "password-manager-mcp": entry
                },
                "scoped_token": extra,
            });
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::redact_secrets;

    #[test]
    fn redacts_long_secrets_but_keeps_short_values() {
        let secrets = vec!["super-secret-api-key-12345".to_string(), "abc".to_string()];
        assert_eq!(
            redact_secrets("token=super-secret-api-key-12345 ok", &secrets),
            "token=[redacted] ok"
        );
        assert_eq!(redact_secrets("abc is kept", &secrets), "abc is kept");
        assert_eq!(redact_secrets("nothing here", &secrets), "nothing here");
    }
}
