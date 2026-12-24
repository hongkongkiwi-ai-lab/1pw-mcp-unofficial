use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use onepw_mcp::audit::{AuditLogger, read_audit_tail, verify_audit_log};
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
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "1pw-mcp",
    version,
    about = "Unofficial self-hosted 1Password (B5 / 2SKD / SRP-4096) client with tiered policy, session leases, webhooks, CLI, MCP stdio, and HTTP/MCP server"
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
    /// 1Password Master password (prefer OP1_PASSWORD env var or --password-file)
    #[arg(long, env = "OP1_PASSWORD")]
    password: Option<String>,
    /// Read master password from a file (e.g. Docker/systemd secret)
    #[arg(long, env = "OP1_PASSWORD_FILE")]
    password_file: Option<PathBuf>,
    /// 1Password A3 Secret Key (prefer OP1_SECRET_KEY env var or --secret-key-file)
    #[arg(long, env = "OP1_SECRET_KEY")]
    secret_key: Option<String>,
    /// Read A3 Secret Key from a file (e.g. Docker/systemd secret)
    #[arg(long, env = "OP1_SECRET_KEY_FILE")]
    secret_key_file: Option<PathBuf>,
    /// Restrict broker to these vault names or UUIDs (comma-separated or repeated)
    #[arg(long, env = "OP1_ALLOW_VAULTS", value_delimiter = ',')]
    allow_vaults: Vec<String>,
    /// Auto-lock TTL in seconds (0 = no expiry)
    #[arg(long, env = "OP1_TTL_SECS", default_value_t = 3600)]
    ttl_secs: u64,
    /// Path to tiered policy.toml file
    #[arg(long, env = "OP1_POLICY")]
    policy: Option<PathBuf>,
    /// Override approval mode: non-interactive | prompt | native | webhook
    #[arg(long, env = "OP1_APPROVAL_MODE")]
    approval_mode: Option<String>,
    /// Path to append-only hash-chained JSONL audit log
    #[arg(long, env = "OP1_AUDIT_LOG")]
    audit_log: Option<PathBuf>,
    /// Signed capability lease token for non-interactive unattended runs
    #[arg(long, env = "OP1_LEASE")]
    lease: Option<String>,
    /// HMAC-SHA256 secret used to verify OP1_LEASE capability tokens
    #[arg(long, env = "OP1_LEASE_SECRET")]
    lease_secret: Option<String>,
    /// Caller identity recorded in audit logs and approval prompts
    #[arg(long, env = "OP1_CALLER", default_value = "cli")]
    caller: String,
}

impl UnlockArgs {
    fn resolve_password(&self) -> Result<Zeroizing<String>> {
        if let Some(ref password_file) = self.password_file {
            let content = std::fs::read_to_string(password_file).with_context(|| {
                format!("failed to read password file {}", password_file.display())
            })?;
            return Ok(Zeroizing::new(
                content.trim_end_matches(['\r', '\n']).to_string(),
            ));
        }
        if let Some(pw) = &self.password {
            return Ok(Zeroizing::new(pw.clone()));
        }
        bail!("must provide --password, OP1_PASSWORD, or --password-file");
    }

    fn resolve_secret_key(&self) -> Result<SecretKey> {
        let raw = if let Some(ref sk_file) = self.secret_key_file {
            Zeroizing::new(
                std::fs::read_to_string(sk_file)
                    .with_context(|| {
                        format!("failed to read secret key file {}", sk_file.display())
                    })?
                    .trim()
                    .to_string(),
            )
        } else if let Some(ref sk) = self.secret_key {
            Zeroizing::new(sk.clone())
        } else {
            bail!("must provide --secret-key, OP1_SECRET_KEY, or --secret-key-file");
        };
        SecretKey::parse(&raw).context("invalid --secret-key")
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
        Ok(PolicyEngine::new(cfg, audit, self.lease_secret.clone()))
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
        /// Bearer token required on all /api/v1/* and /mcp requests (required for non-loopback bind)
        #[arg(long, env = "OP1_API_TOKEN")]
        token: Option<String>,
        /// Allow binding to a non-loopback interface without --token (unsafe; only behind a TLS reverse proxy)
        #[arg(long, default_value_t = false)]
        allow_unauthenticated: bool,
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
            token,
            allow_unauthenticated,
        } => {
            if !bind.ip().is_loopback() && token.is_none() && !allow_unauthenticated {
                bail!(
                    "refusing to bind to non-loopback address {bind} without --token (OP1_API_TOKEN); pass --allow-unauthenticated to override"
                );
            }
            let broker = build_unlocked_broker(&unlock).await?;
            let state = AppState::new(broker, token);
            serve(bind, state).await?;
        }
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
    }
    Ok(())
}
