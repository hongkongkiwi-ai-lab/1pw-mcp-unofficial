use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use onepw_mcp::audit::{AuditLogger, read_audit_tail, verify_audit_log};
use onepw_mcp::auth::{
    CredentialSlot, DEFAULT_KEYCHAIN_SERVICE, SecretResolutionInput, keychain_delete, keychain_get,
    keychain_set, read_hidden_tty_prompt, resolve_secret, sha256_hex,
};
use onepw_mcp::broker::VaultBroker;
use onepw_mcp::crypto::auk::AccountUnlockKey;
use onepw_mcp::crypto::secret_key::SecretKey;
use onepw_mcp::mcp::{
    extract_field, item_summary, redact_concealed, resolve_op_uri_with_context, run_stdio,
};
use onepw_mcp::policy::{
    AccessMode, ApprovalMode, AuthzRequest, PolicyConfig, PolicyEngine, mint_capability_token,
};
use onepw_mcp::server::{AppState, serve};
use onepw_mcp::store::EncryptedSnapshot;
use rand::RngCore;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "1pw-mcp",
    version,
    about = "Unofficial self-hosted 1Password (B5 / 2SKD / SRP-4096) client with multi-source auth, OS keychain/Touch ID, tiered policy, session leases, webhooks, CLI, MCP stdio, and HTTP/UDS server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Clone)]
struct UnlockArgs {
    /// Local B5-encrypted snapshot file path
    #[arg(long, env = "OP1_SNAPSHOT")]
    snapshot: Option<PathBuf>,
    /// Live 1Password B5 server base URL (e.g. https://my.1password.com)
    #[arg(long, env = "OP1_SERVER")]
    server: Option<String>,
    /// 1Password account email
    #[arg(long, env = "OP1_EMAIL")]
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
    /// Path to append-only hash-chained JSONL audit log
    #[arg(long, env = "OP1_AUDIT_LOG")]
    audit_log: Option<PathBuf>,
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
        let audit = match &self.audit_log {
            Some(path) => AuditLogger::open(path)
                .with_context(|| format!("failed to open audit log {}", path.display()))?,
            None => AuditLogger::in_memory(),
        };
        let lease_secret = self.resolve_lease_secret()?;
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
    /// List or search items (CLI)
    Items {
        #[command(flatten)]
        unlock: UnlockArgs,
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        query: Option<String>,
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
    /// Blind secret injection: resolve `op://<vault>/<item>/<field>` env vars and exec a command
    Run {
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Command and arguments to execute with resolved secrets in environment
        #[arg(last = true, required = true)]
        command: Vec<String>,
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
    /// Approve a pending request on a running `1pw-mcp serve` broker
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
    /// Deny a pending request on a running `1pw-mcp serve` broker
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
    /// Print ready-to-use MCP client configuration JSON (uses --keychain or --password-file, never plaintext secrets)
    InstallMcp {
        /// Target client: claude-desktop | cursor | claude-code | t3-code
        #[arg(long, default_value = "claude-desktop")]
        client: String,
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
    },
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
            .unlock_from_snapshot(&auk, &snap, format!("snapshot:{}", snap_path.display()))
            .await?;
    } else if let Some(ref server_url) = args.server {
        broker.unlock_from_b5(server_url, &auk).await?;
    } else {
        bail!("must provide either --snapshot <path> or --server <url>");
    }

    Ok(broker)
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
            let broker = build_unlocked_broker(&unlock).await?;
            broker
                .policy()
                .authorize(AuthzRequest {
                    caller: unlock.caller.clone(),
                    action: "cli_vaults".into(),
                    vault: None,
                    item: None,
                    field: None,
                    mode: AccessMode::Metadata,
                    capability_token: unlock.lease.clone(),
                })
                .await?;
            let vaults = broker.list_vaults().await?;
            println!("{}", serde_json::to_string_pretty(&vaults)?);
        }
        Commands::Items {
            unlock,
            vault,
            query,
        } => {
            let broker = build_unlocked_broker(&unlock).await?;
            broker
                .policy()
                .authorize(AuthzRequest {
                    caller: unlock.caller.clone(),
                    action: "cli_items".into(),
                    vault: vault.clone(),
                    item: None,
                    field: None,
                    mode: AccessMode::Metadata,
                    capability_token: unlock.lease.clone(),
                })
                .await?;
            let items = match query.as_deref() {
                Some(q) => broker.search_items(q, vault.as_deref()).await?,
                None => broker.list_items(vault.as_deref()).await?,
            };
            let summaries: Vec<_> = items.iter().map(item_summary).collect();
            println!("{}", serde_json::to_string_pretty(&summaries)?);
        }
        Commands::Get {
            unlock,
            item,
            vault,
            field,
            reveal,
        } => {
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
        Commands::Run { unlock, command } => {
            let broker = build_unlocked_broker(&unlock).await?;
            let mut resolved_env: Vec<(String, Zeroizing<String>)> = Vec::new();
            for (k, v) in std::env::vars() {
                if v.starts_with("op://") {
                    let secret = resolve_op_uri_with_context(
                        &broker,
                        &v,
                        &unlock.caller,
                        AccessMode::BlindInject,
                        unlock.lease.as_deref(),
                    )
                    .await
                    .map_err(anyhow::Error::msg)
                    .with_context(|| format!("failed to resolve env var {k}"))?;
                    resolved_env.push((k, Zeroizing::new(secret)));
                }
            }
            // Lock broker before spawning child process
            broker.lock_by(&unlock.caller).await;
            let (program, args) = command.split_first().context("command cannot be empty")?;
            let mut cmd = tokio::process::Command::new(program);
            cmd.args(args)
                .stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit());
            for (k, v) in &resolved_env {
                cmd.env(k, v.as_str());
            }
            let status = cmd
                .status()
                .await
                .with_context(|| format!("failed to execute '{program}'"))?;
            drop(resolved_env);
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1));
            }
        }
        Commands::McpStdio { unlock } => {
            let broker = build_unlocked_broker(&unlock).await?;
            run_stdio(broker, unlock.caller, unlock.lease).await?;
        }
        Commands::Serve {
            unlock,
            bind,
            socket,
            token,
            token_file,
            token_cmd,
            trust_proxy_header,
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

            let broker = build_unlocked_broker(&unlock).await?;
            let has_scoped_tokens = !broker.policy().config().api_tokens.is_empty();
            let state = AppState::new(broker, resolved_token.clone())
                .with_proxy_header(trust_proxy_header.clone());

            if let Some(sock_path) = socket {
                #[cfg(unix)]
                {
                    onepw_mcp::server::serve_uds(&sock_path, state).await?;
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
                    && trust_proxy_header.is_none()
                    && !allow_unauthenticated
                {
                    bail!(
                        "refusing to bind to non-loopback address {bind} without --token (OP1_API_TOKEN), [[api_tokens]] in policy.toml, or --trust-proxy-header; pass --allow-unauthenticated to override"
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
                        rand::thread_rng().fill_bytes(&mut bytes);
                        format!("op1_tok_{}", hex::encode(bytes))
                    }
                };
                let digest = sha256_hex(&raw_token);
                let vaults_toml = vaults
                    .iter()
                    .map(|v| format!("\"{v}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                let modes_toml = modes
                    .iter()
                    .map(|m| format!("\"{m}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                let snippet = format!(
                    "[[api_tokens]]\nname = \"{name}\"\nsha256 = \"{digest}\"\ncaller = \"{name}\"\nallowed_vaults = [{vaults_toml}]\nallowed_modes = [{modes_toml}]"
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
        },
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
            let url = format!(
                "{}/api/v1/approvals/{}/approve",
                broker_url.trim_end_matches('/'),
                req_id
            );
            let client = reqwest::Client::new();
            let mut req = client.post(&url).json(&json!({
                "session": !once,
                "ttl_secs": ttl
            }));
            if let Some(ref tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await?.error_for_status()?;
            let body: serde_json::Value = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
        }
        Commands::Deny {
            req_id,
            broker_url,
            token,
        } => {
            let url = format!(
                "{}/api/v1/approvals/{}/deny",
                broker_url.trim_end_matches('/'),
                req_id
            );
            let client = reqwest::Client::new();
            let mut req = client.post(&url);
            if let Some(ref tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await?.error_for_status()?;
            let body: serde_json::Value = resp.json().await?;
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
            snapshot,
            email,
            policy,
            allow_vaults,
            keychain,
        } => {
            let bin = std::env::current_exe()
                .ok()
                .and_then(|p| p.to_str().map(String::from))
                .unwrap_or_else(|| "1pw-mcp".into());
            let mut env_map = serde_json::Map::new();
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
            let entry = json!({
                "command": bin,
                "args": ["mcp-stdio"],
                "env": env_map
            });
            let config = json!({
                "client": client,
                "note": "Paste into your MCP client config; credentials are loaded from OS Keychain or secret files (never plaintext).",
                "mcpServers": {
                    "1pw-mcp": entry
                }
            });
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
    }
    Ok(())
}
