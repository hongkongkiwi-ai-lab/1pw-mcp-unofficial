# password-manager-mcp

[![CI](https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/actions/workflows/ci.yml)
[![Release](https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/actions/workflows/release.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Self-hosted, multi-provider password manager client and [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) secret broker written in Rust.**

One daemon, many providers, many agents. `password-manager-mcp` speaks **1Password** (undocumented B5 protocol: 2SKD, SRP-4096, AES-256-GCM) and **Bitwarden** (official cloud **and** self-hosted / Vaultwarden), supports **multiple accounts of either**, and replaces repetitive per-shell Touch ID prompts with a single memory-hardened, policy-governed local broker featuring **scoped session leases**, **deterministic + fast-model AI risk guardrails**, **blind secret injection**, **live TOTP / SSH key / Secure Note support**, and **tamper-evident SHA-256 audit logs**.

> **Disclaimer:** This project is **unofficial** and is **not** affiliated with, endorsed by, or supported by 1Password (AgileBits Inc.) or Bitwarden Inc. Read [SECURITY.md](SECURITY.md) before deploying with real credentials.

---

## Why `password-manager-mcp`?

The official `op` desktop-app integration binds authorization to the calling process tree / TTY, so every new AI agent thread or subshell triggers Touch ID again. `password-manager-mcp` solves this with a security-first local broker architecture:

| Capability | Official `op` Desktop Integration | `password-manager-mcp` |
| --- | --- | --- |
| Providers | 1Password only | **1Password (B5) + Bitwarden official cloud + Bitwarden self-hosted / Vaultwarden**, with **multiple accounts** |
| Cross-agent / subshell sessions | Prompts on every new agent thread | **Vault & item-scoped session leases** (approve once per TTL) |
| Blind secret injection | `op run` (prompts per process) | `run` via dedicated `BlindInject` policy mode (LLM never sees raw secret); **UDS-only raw resolution** so blind-scoped tokens can never extract secrets over TCP |
| Risk-aware guardrails | None | **Deterministic + optional fast-model AI risk scoring (0–100)** with monotonic guardrail profiles (`read_only`, `strict`, `guarded`, `auto`, `full`) |
| Unattended / CI agents | Service Accounts only (coarse vault scope) | **HMAC-SHA256 `OP1_LEASE` capability tokens** scoped by vault, item, mode, and expiry + **persistent JTI revocation** (survives daemon restarts) |
| Approval channels | Local desktop dialog only | **macOS Touch ID (`LAContext`)**, native dialog, TTY, **Control Plane Web UI (`/ui`)**, **macOS menu bar tray**, and **two-step signed Slack / Telegram / ntfy / webhook callbacks** |
| Audit trail | Cloud-only (Business/Enterprise) | **Local append-only SHA-256 hash-chained JSONL** (`audit verify`, fail-closed on tamper) with zero secret values; **full SIEM streaming** (`events = ["all"]` covers every decision) |
| Rich item exposure | Full JSON dump | Dedicated least-privilege endpoints & MCP tools for **live RFC 6238 TOTP**, **Secure Notes**, **SSH public/private keys**, and **vault/category/tag/path/account filters** |
| Secret hygiene for agents | None | **`pm_generate_password`** (LLMs never invent passwords), **`pm_http_request`** blind proxy with host allowlist + response scrubbing, **`pm_write_env_file`** / `inject` atomic `0600` materialization, **`run --env-file`** with `{{op://...}}` interpolation and **child output masking** |

---

## Architecture

```mermaid
flowchart LR
  subgraph Clients["AI Agents & Shells"]
    MCP["Claude Desktop / Cursor / T3 Code\n(password-manager-mcp mcp-stdio --daemon ...)"]
    CLI["CLI & Blind Injection\n(run / get / otp / ssh / inject)"]
    CI["Unattended CI\n(OP1_LEASE capability token)"]
  end

  subgraph Broker["password-manager-mcp Local Broker Daemon (UDS 0600 or 127.0.0.1:8787)"]
    Auth["Multi-Method Auth\n(Scoped SHA-256 API Tokens, Lease, Proxy CIDR allowlist, UDS)"]
    Risk["Risk Engine + Guardrails\n(Deterministic + Optional Fast AI Model)"]
    Policy["Tiered Policy Engine\n(Vault / Item / Field / Path / Category / Tag / Account)"]
    Crypto["1Password B5 (2SKD, SRP-4096, AES-256-GCM)\n+ Bitwarden (PBKDF2/Argon2id, AES-CBC-HMAC, RSA-OAEP)"]
    Audit["SHA-256 Hash-Chained Audit Log + SIEM Webhooks"]
  end

  subgraph Approvals["Approval Channels"]
    TouchID["macOS Touch ID / Native Dialog"]
    UI["Control Plane Web UI (/ui) & macOS Tray"]
    Hook["Slack / Telegram / ntfy / Webhooks"]
  end

  Clients --> Auth --> Risk --> Policy --> Crypto
  Policy --> Approvals
  Policy --> Audit
```

---

## Installation

### Homebrew (macOS & Linux — Unified Tap)

```bash
brew install hongkongkiwi-ai-lab/tap/password-manager-mcp
```

### Snap (Linux `amd64` & `arm64`)

```bash
sudo snap install password-manager-mcp
```

### Winget (Windows)

```powershell
winget install HongKongKiwiAiLab.PasswordManagerMcp
```

### Scoop (Windows)

```powershell
scoop bucket add hongkongkiwi https://github.com/hongkongkiwi-ai-lab/homebrew-tap
scoop install password-manager-mcp
```

### Docker (GHCR — `linux/amd64` & `linux/arm64`)

```bash
docker pull ghcr.io/hongkongkiwi-ai-lab/password-manager-mcp:latest
docker run --rm ghcr.io/hongkongkiwi-ai-lab/password-manager-mcp:latest --help
```

### Prebuilt Binaries

Download the archive for your platform from [GitHub Releases](https://github.com/hongkongkiwi-ai-lab/password-manager-mcp/releases) and verify its SHA-256 checksum:

```bash
sha256sum -c SHA256SUMS  # published with every release + build provenance attestation
```

### Build from Source

```bash
git clone https://github.com/hongkongkiwi-ai-lab/password-manager-mcp.git
cd password-manager-mcp
cargo build --release
./target/release/password-manager-mcp --help
```

> Shell completions: `password-manager-mcp completions --shell zsh > ~/.zfunc/_password-manager-mcp` (also `bash`, `fish`, `powershell`).

---

## 60-Second Quickstart

### 1. Create a Local Encrypted Demo Vault (or Sync a Live Account)

```bash
# Creates a real B5-encrypted local snapshot (RSA-2048 + AES-256-GCM + 2SKD) with mode 0600
# Includes sample API Credential (with live TOTP), Secure Note, and SSH Key items
password-manager-mcp init-demo --out vault.1pw.json --email dev@example.com --password 'correct-horse-battery-staple'
```

### 2. Store Credentials in Your OS Keychain (Zero Plaintext Env Vars)

```bash
password-manager-mcp auth store password --email dev@example.com
password-manager-mcp auth store secret_key --email dev@example.com
password-manager-mcp auth status --email dev@example.com
```

### 3. Generate a Policy & Start the Shared Local Daemon

```bash
# Generate a starter 3-tier policy.toml with GuardrailProfile::Guarded
password-manager-mcp policy init --out policy.toml

# Validate it and dry-run decisions without side effects
password-manager-mcp policy validate --path ./policy.toml
password-manager-mcp policy test --path ./policy.toml --vault Production --item "Stripe Key" --mode read_field

# Start the broker daemon over a mode-0600 Unix Domain Socket (zero network exposure)
password-manager-mcp serve \
  --socket "${XDG_RUNTIME_DIR:-$HOME/.local/state}/password-manager-mcp/broker.sock" \
  --snapshot ./vault.1pw.json \
  --email dev@example.com \
  --keychain \
  --policy ./policy.toml \
  --audit-log ./audit-log.jsonl \
  --revocation-file "${XDG_RUNTIME_DIR:-$HOME/.local/state}/password-manager-mcp/revoked-jtis.json"
```

Prefer TCP? `serve --bind 127.0.0.1:8787 --token "$OP1_API_TOKEN" ...`. Exposing beyond loopback requires an API token, `[[api_tokens]]`, or `--trust-proxy-header` **together with** `--trusted-proxy-cidrs` (fail-closed allowlist of peers allowed to set the proxy identity header).

### 4. Query, Generate Live TOTP, and Blind-Inject Secrets

```bash
export OP1_DAEMON="unix://${HOME}/.local/state/password-manager-mcp/broker.sock"

password-manager-mcp vaults
password-manager-mcp items --category ssh_key --tag dev
password-manager-mcp otp "GitHub Personal Access Token"
password-manager-mcp note "Dev Runbook Note"
password-manager-mcp ssh "Dev SSH Key"
password-manager-mcp get "GitHub Personal Access Token" --field credential

# Blind secret injection: resolves op://<vault>/<item>/<field> into child env without printing
password-manager-mcp run -- sh -c 'echo "Token length: ${#GITHUB_TOKEN}"'

# .env templates with {{op://...}} interpolation, child output scrubbed of resolved secrets
password-manager-mcp run --env-file .env.tpl -- node server.js

# Render any template atomically with 0600 permissions
password-manager-mcp inject --template config.yaml.tpl --out /tmp/app/config.yaml

# Never let an LLM invent a password
password-manager-mcp generate --length 32        # cryptographically random password
password-manager-mcp generate --pin --length 6   # numeric PIN
```

### Vault health & fleet operations

```bash
# Weak / reused / stale secret scan (results never contain secret values)
password-manager-mcp health

# Agent lifecycle: register, rotate, revoke scoped tokens in policy.toml
password-manager-mcp agents register --name claude-desktop --vault "Dev-Agents" --mode metadata,blind_inject
password-manager-mcp agents list --policy policy.toml
password-manager-mcp agents rotate --name claude-desktop --policy policy.toml

# Encrypted file storage (2 MiB cap, atomic 0600 retrieval)
password-manager-mcp document put --file kubeconfig.yaml --vault Dev-Agents
password-manager-mcp document get --item kubeconfig.yaml --out /tmp/kubeconfig

# Migrate from Bitwarden (unencrypted JSON export)
password-manager-mcp import --file bitwarden-export.json --vault Dev-Agents --dry-run
```

### 5. SSH Agent (sign with vault keys — never expose private key bytes)

```bash
password-manager-mcp ssh-agent --snapshot ./vault.1pw.json --email dev@example.com --keychain
# in another shell:
export SSH_AUTH_SOCK="$HOME/.password-manager-mcp/agent.sock"
ssh-add -l                        # lists vault SSH keys (public material only)
git push                          # signs with your vault key under ssh_sign policy approval
```

Signing goes through the policy engine under the `ssh_sign` mode: the starter policy grants a
30-minute session lease per key after the first approval, and private key bytes never leave the
broker process. Ed25519 and RSA (SHA-256/SHA-512) are supported.

---

## MCP Client Setup (Claude Desktop, Cursor, Claude Code, T3 Code)

Generate a ready-to-paste MCP configuration that connects to your shared daemon. **Mint a dedicated scoped token per client** so session leases are cryptographically bound to each client (no header spoofing, no lease piggybacking):

```bash
password-manager-mcp install-mcp --client claude-desktop \
  --daemon "unix://${HOME}/.local/state/password-manager-mcp/broker.sock" \
  --mint-token --allow-vaults "Dev-Agents" --token-modes "metadata,blind_inject"
```

Paste the printed `[[api_tokens]]` block into the daemon's `policy.toml` and restart `serve`.

Or install `password-manager-mcp` as a user-level background daemon (`launchd` on macOS, `systemd --user` on Linux) and launch the native macOS menu bar companion app:

```bash
# Install and start background service (defaults to ~/.password-manager-mcp/daemon.sock)
password-manager-mcp service install --snapshot ~/.local/share/password-manager-mcp/vault.1pw.json --email dev@example.com --keychain --policy ~/.config/password-manager-mcp/policy.toml

# macOS menu bar companion (live status, pending approvals with risk scores, one-click Kill Switch)
password-manager-mcp tray --endpoint "unix://${HOME}/.local/state/password-manager-mcp/broker.sock"
```

---

## Multi-Provider & Multi-Account

`password-manager-mcp` is provider-generic. Secrets are addressed with `pm://`, `op://`, or `bw://` URIs (3- or 4-segment, optional `?attribute=otp` / `?ssh-format=openssh`), with optional account scoping:

```toml
# policy.toml
[[accounts]]
provider = "bitwarden_self_hosted"     # bitwarden_cloud | bitwarden_self_hosted | onepassword
id = "home-vaultwarden"
server_url = "https://vaultwarden.home.internal"
email = "you@example.com"
```

```bash
password-manager-mcp accounts                                          # list configured accounts
password-manager-mcp unlock bitwarden --server https://vaultwarden.internal --email you@example.com  # snapshot sync
```

MCP tools `pm_list_accounts`, `op_*`, and URI prefixes `op://`/`bw://`/`pm://` route each request to the right backend; policy rules can scope by account, vault, category, tag, field, and path.

---

## Risk Guardrails, Tiered Policy & Approvals

Every secret request is evaluated through three layers:

1. **Tiered Policy Rules (`policy.toml`)** — fail-closed (`default_action = "deny"`), matching top-to-bottom by `vaults`, `items`, `fields`, canonical `paths` (`op://<vault>/<item>/<field>`), `categories` (`login`, `secure_note`, `ssh_key`, `api_credential`, `database`, or UUIDs), `tags`, `modes` (`metadata`, `blind_inject`, `read_field`, `raw_reveal`, `write`, `admin`), and `max_risk`.
2. **Deterministic + Optional Fast-Model AI Risk Engine (`[risk]`)** — scores every request `0–100` (`low`, `medium`, `high`, `critical`) using metadata only (never raw secrets). An optional OpenAI-compatible fast model (`gpt-4o-mini`, `gemini-2.5-flash-lite`, `llama-3.1-8b-instant`) can **only raise risk or add context** — it can never lower the deterministic floor or bypass a policy deny. Raw `otp`/`totp` field reads (permanent TOTP seeds) are flagged high-risk; live 6-digit code generation stays low-risk.
3. **Monotonic Guardrail Profiles (`--guardrail-profile` / `OP1_GUARDRAIL_PROFILE`)**:
   - `read_only`: Hard-blocks `write`, `raw_reveal`, and `admin`.
   - `strict`: Denies `critical` risk, forces `always` approval on `high` risk / `write` / `raw_reveal`, never allows `auto` for `write`/`raw_reveal`.
   - `guarded` *(default)*: Denies `critical` (configurable via `deny_critical`), escalates `high` risk to `always`, escalates `auto` on `write`/`raw_reveal` to `session`.
   - `auto`: Applies policy rules with risk scoring logged to audit.
   - `full`: Unrestricted policy evaluation with full audit logging.

### Unattended / Non-Interactive Agents (`OP1_LEASE`)

Mint a short-lived HMAC-SHA256 capability token for unattended scripts or CI without granting a global admin token:

```bash
export OP1_LEASE="$(password-manager-mcp lease mint --vault Dev-Agents --mode blind_inject --ttl 14400 --lease-secret "$OP1_LEASE_SECRET" | jq -r .token)"
```

Revocations persist to `--revocation-file` (atomic `0600`), so a daemon restart cannot resurrect a revoked token. Revoke any active session lease or capability token immediately via `POST /api/v1/leases/revoke` (or the Control Plane `/ui` / macOS tray).

Additional hardening shipped in this release:

- **Failed-auth rate limiting** — per-peer sliding window returns `429` after repeated 401s (brute-force mitigation).
- **`Cache-Control: no-store`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`** on every response.
- **Audit chain integrity verified at open** — a tampered or truncated audit log fails closed.
- **Core dumps disabled and debugger attach denied** (`RLIMIT_CORE=0`, `PT_DENY_ATTACH` on macOS) in server/daemon modes.
- **UDS socket** defaults under `~/.password-manager-mcp/` with `umask 0o077` (no `/tmp` exposure, no bind→chmod window).
- **SSRF guards** on webhooks and AI risk model endpoints resolve DNS and block link-local/metadata/CGNAT/unique-local targets (opt-in `allow_private`).

---

## MCP Tools

| Tool | Read-Only | Description |
| --- | --- | --- |
| `pm_list_accounts` | Yes | List configured provider accounts (1Password / Bitwarden, official & self-hosted) |
| `pm_generate_password` | Yes | Cryptographically strong password or PIN (length, charset recipes) |
| `pm_check_policy` | Yes | Dry-run policy evaluation for a hypothetical request (no side effects) |
| `pm_http_request` | No | Blind HTTP proxy: `{{op://...}}` in URL/headers/body never enters LLM context; host allowlist + SSRF checks + response secret scrubbing |
| `pm_write_env_file` | No | Render a `.env` template atomically (`0600`) without exposing values |
| `op_status` | Yes | Broker lock status, vault/item counts, and session TTL |
| `op_list_vaults` | Yes | List accessible decrypted vaults |
| `op_list_items` | Yes | List item summaries filtered by `vault`, `category`, and `tag` (zero secrets) |
| `op_search_items` | Yes | Case-insensitive search across item titles and overview metadata |
| `op_get_item` | Yes | Get item by UUID or title (`reveal=false` redacts concealed fields, OTP seeds, notes, and password history) |
| `op_read_field` | Yes | Read a specific field by id, label, name, or designation (including nested sections); raw `otp` seeds require elevated risk approval |
| `op_get_otp` | Yes | Generate a live RFC 6238 TOTP code without exposing the TOTP seed |
| `op_get_note` | Yes | Read plaintext notes (`notesPlain`) from Secure Notes or items |
| `op_get_ssh_key` | Yes | Read SSH public key, fingerprint, and key type (`include_private=true` subject to `RawReveal` + guardrails) |
| `op_ssh_sign` | Yes | Sign an SSH challenge (SSH-agent signature blob, base64) with a vault key **without exposing private key material** (`ssh_sign` mode) |
| `op_create_item` | No | Create a new encrypted item in an allowed vault (`Write` mode, atomic `0600` persistence) |
| `op_rotate_field` | No | Rotate a secret field, preserving the previous value in `passwordHistory` (`Write` mode) |
| `op_list_leases` | Yes | List active scoped session leases |
| `op_revoke_leases` | No | Revoke a specific lease/capability token JTI or all active leases |
| `op_audit_tail` | Yes | Read recent tamper-evident SHA-256 audit log entries (zero secrets) |
| `pm_health_report` | Yes | Vault health scan (weak/reused/stale secrets); titles and issue labels only, never values |
| `op_lock` | No | Kill Switch: immediately lock broker, zeroize all keys, and revoke all leases |

---

## HTTP REST & Streamable MCP API

`POST /mcp` implements the MCP **2025-06-18** Streamable HTTP profile (version negotiation, `Mcp-Session-Id` sessions, SSE notifications, JSON-RPC batches, `prompts`, metadata-only `resources`, `structuredContent`); older clients (`2024-11-05`, `2025-03-26`) are negotiated down automatically.

All endpoints except `/health`, `/ui`, and signed `/api/v1/approvals/{id}/callback` require authentication via Global Token (`Authorization: Bearer` / `X-API-Key`), Scoped SHA-256 API Token (`[[api_tokens]]`), Standalone Lease (`Authorization: Lease` / `X-OP1-Lease`), opt-in Trusted Reverse Proxy Header (`--trust-proxy-header` + `--trusted-proxy-cidrs`), or local Unix Domain Socket.

| Method & Path | Description |
| --- | --- |
| `GET /health` | Liveness check |
| `GET /readyz` | Readiness check |
| `GET /ui` | Control Plane Web UI (nonce-gated CSP, pending approvals, leases, audit log, Kill Switch) |
| `GET /api/v1/status` | Broker lock state, vault/item counts, TTL |
| `GET /api/v1/accounts` | List provider accounts |
| `POST /api/v1/lock` | Kill Switch: lock broker, zeroize keys, revoke all leases |
| `GET /api/v1/vaults` | List accessible vaults (identity-scoped) |
| `GET /api/v1/items?vault=&q=&category=&tag=` | List or search item summaries (no secrets) |
| `POST /api/v1/items` | Create an encrypted item (`Write` mode) |
| `GET /api/v1/items/{id}?vault=&reveal=false` | Fetch item (concealed fields, OTP seeds, notes, history redacted by default) |
| `GET /api/v1/items/{id}/fields/{field}?vault=` | Fetch a single field value (`ReadField` mode) |
| `GET /api/v1/items/{id}/otp?vault=` | Generate live RFC 6238 TOTP code |
| `GET /api/v1/items/{id}/note?vault=` | Fetch plaintext notes (`notesPlain`) |
| `GET /api/v1/items/{id}/ssh?vault=&include_private=false` | Fetch SSH key metadata (or private key with `RawReveal`) |
| `POST /api/v1/items/{id}/rotate` | Rotate a field value (`Write` mode) |
| `POST /api/v1/inject/resolve` | Blind inject resolution — **UDS-only for `BlindInject` tokens; over TCP requires `read_field` scope** |
| `GET /api/v1/leases` / `POST /api/v1/leases/revoke` | Inspect or revoke active session leases / capability tokens |
| `GET /api/v1/approvals` / `POST /api/v1/approvals/{id}/approve` / `deny` | Inspect and approve/deny pending requests |
| `GET / POST /api/v1/approvals/{id}/callback` | Two-step signed webhook confirmation (`GET` preview, `POST` execute) |
| `GET /api/v1/audit?limit=50` | Tail SHA-256 hash-chained audit entries |
| `POST /mcp` | Streamable HTTP MCP JSON-RPC 2.0 endpoint |
| `GET /mcp` | 2025-06-18 Server-Sent Events notifications stream (requires `Mcp-Session-Id`; pushes approval requests) |
| `DELETE /mcp` | 2025-06-18 client-initiated session termination |
| `GET /metrics` | Prometheus exposition (broker state, leases, pending approvals, auth counters; admin token) |

---

## CLI Reference (Selected)

| Command | Description |
| --- | --- |
| `init-demo` | Create a real B5-encrypted demo vault snapshot |
| `sync` | Live 1Password B5 sync (SRP-4096) to an encrypted local snapshot |
| `vaults` / `items` / `get` / `otp` / `note` / `ssh` | Read paths (category/tag/vault filters) |
| `create` / `rotate` | Write paths (`Write` mode) |
| `run` | Blind injection exec; `--env-file` templates; output masking by default (`--no-mask` for raw stdio) |
| `inject` | Render `{{op://...}}` templates to an atomic `0600` file |
| `generate` | Random password or PIN |
| `policy init` / `validate` / `test` | Generate, lint, and dry-run policy decisions |
| `lease mint` | HMAC-SHA256 capability tokens for CI |
| `auth store/status/delete` | OS Keychain slots (password, secret_key, api_token, lease_secret) |
| `audit verify` / `audit tail` | Verify or inspect the hash-chained audit log |
| `ssh-agent` | In-process SSH agent over `SSH_AUTH_SOCK` (signs with vault keys; `ssh_sign` policy mode) |
| `serve` / `mcp-stdio` / `tray` / `service install` | Daemon, MCP stdio, menu bar, launchd/systemd |
| `agents list/register/rotate/revoke` | Agent token lifecycle in policy.toml (comments preserved, atomic 0600) |
| `health` | Weak / reused / stale secret report (zero secret values) |
| `document put/get` | Encrypted file attachments (field-backed, 2 MiB cap) |
| `import` | Bitwarden unencrypted JSON export migration |
| `install-mcp --mint-token` | Per-client scoped MCP config + token |
| `completions --shell <shell>` | Shell completions (bash, zsh, fish, powershell) |
| `doctor` | Diagnose keychain, Touch ID, snapshots, policy |

---

## Live 1Password B5 Sync

Authenticate against a live 1Password B5 server via SRP-4096 and save an encrypted local snapshot:

```bash
password-manager-mcp sync \
  --server https://my.1password.com \
  --email you@example.com \
  --keychain \
  --allow-vaults Dev-Agents \
  --out vault.1pw.json
```

> **Note:** 1Password's undocumented B5 cloud endpoints (`/api/v2/auth`, `/api/v1/auth/verify`, `X-AgileBits-MAC`, device-trust headers, MFA/SSO) may change without notice. For Bitwarden/Vaultwarden, `bw://` URIs and the `bitwarden_*` account providers cover official cloud and self-hosted servers.

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
password-manager-mcp doctor --email dev@example.com --snapshot ./vault.1pw.json --policy ./policy.toml
```

## Security & License

- See [SECURITY.md](SECURITY.md) for the threat model, cryptographic architecture, memory hygiene, and vulnerability disclosure process.
- Licensed under the [MIT License](LICENSE).
