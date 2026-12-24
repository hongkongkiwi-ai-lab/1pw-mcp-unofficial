# 1pw-mcp

[![CI](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/actions/workflows/ci.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/actions/workflows/ci.yml)
[![Release](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/actions/workflows/release.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Unofficial, self-hosted 1Password client and [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) secret broker written in Rust.**

Stop getting spammed by Touch ID prompts every time an AI coding agent spawns a subshell. `1pw-mcp` runs a single memory-hardened, policy-governed local broker daemon with **scoped session leases**, **deterministic + fast-model AI risk guardrails**, **blind secret injection**, **live TOTP / SSH key / Secure Note support**, and **tamper-evident SHA-256 audit logs**.

> **Disclaimer:** This project is **unofficial** and is **not** affiliated with, endorsed by, or supported by 1Password (AgileBits Inc.). Read [SECURITY.md](SECURITY.md) before deploying with real credentials.

---

## Why `1pw-mcp`?

The official `op` desktop-app integration binds authorization to the calling process tree / TTY, so every new AI agent thread or subshell triggers Touch ID again. `1pw-mcp` solves this with a security-first local broker architecture:

| Capability | Official `op` Desktop Integration | `1pw-mcp` |
| --- | --- | --- |
| Cross-agent / subshell sessions | Prompts on every new agent thread | **Vault & item-scoped session leases** (approve once per TTL) |
| Blind secret injection | `op run` (prompts per process) | `1pw-mcp run` via dedicated `BlindInject` policy mode (LLM never sees raw secret) |
| Risk-aware guardrails | None | **Deterministic + optional fast-model AI risk scoring (0–100)** with monotonic guardrail profiles (`read_only`, `strict`, `guarded`, `auto`, `full`) |
| Unattended / CI agents | Service Accounts only (coarse vault scope) | **HMAC-SHA256 `OP1_LEASE` capability tokens** scoped by vault, item, mode, and expiry + instant JTI revocation |
| Approval channels | Local desktop dialog only | **macOS Touch ID (`LAContext`)**, native dialog, TTY, **Control Plane Web UI (`/ui`)**, **macOS menu bar tray**, and **two-step signed Slack / Telegram / ntfy / webhook callbacks** |
| Audit trail | Cloud-only (Business/Enterprise) | **Local append-only SHA-256 hash-chained JSONL** (`1pw-mcp audit verify`) with zero secret values |
| Rich item exposure | Full JSON dump | Dedicated least-privilege endpoints & MCP tools for **live RFC 6238 TOTP**, **Secure Notes**, **SSH public/private keys**, and **vault/category/tag/path filters** |

---

## Architecture

```mermaid
flowchart LR
  subgraph Clients["AI Agents & Shells"]
    MCP["Claude Desktop / Cursor / T3 Code\n(1pw-mcp mcp-stdio --daemon ...)"]
    CLI["CLI & Blind Injection\n(1pw-mcp run / get / otp / ssh)"]
    CI["Unattended CI\n(OP1_LEASE capability token)"]
  end

  subgraph Broker["1pw-mcp Local Broker Daemon (UDS 0600 or 127.0.0.1:8787)"]
    Auth["Multi-Method Auth\n(Scoped SHA-256 API Tokens, Lease, UDS)"]
    Risk["Risk Engine + Guardrails\n(Deterministic + Optional Fast AI Model)"]
    Policy["Tiered Policy Engine\n(Vault / Item / Field / Path / Category / Tag)"]
    Crypto["Zero-Knowledge B5 Crypto\n(2SKD, SRP-4096, AES-256-GCM, RSA-OAEP)"]
    Audit["SHA-256 Hash-Chained Audit Log"]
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
brew install hongkongkiwi-ai-lab/tap/onepw-mcp
```

### Snap (Linux `amd64` & `arm64`)

```bash
sudo snap install 1pw-mcp
```

### Winget (Windows)

```powershell
winget install HongKongKiwiAiLab.1pwMcp
```

### Scoop (Windows)

Download `1pw-mcp.scoop.json` from the latest [GitHub Release](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases) and install:

```powershell
scoop install ./1pw-mcp.scoop.json
```

### Docker (GHCR — `linux/amd64` & `linux/arm64`)

```bash
docker run --rm -p 127.0.0.1:8787:8787 \
  -v /path/to/vault.1pw.json:/data/vault.1pw.json:ro \
  -e OP1_SNAPSHOT=/data/vault.1pw.json \
  -e OP1_EMAIL=dev@example.com \
  -e OP1_PASSWORD_FILE=/run/secrets/op_password \
  -e OP1_SECRET_KEY_FILE=/run/secrets/op_secret_key \
  -e OP1_API_TOKEN=replace-with-random-token \
  -e OP1_ALLOW_VAULTS=Dev-Agents \
  ghcr.io/hongkongkiwi-ai-lab/1pw-mcp-unofficial:latest
```

### Prebuilt Binaries

Download the archive for your platform from [GitHub Releases](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases) and verify its SHA-256 checksum:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### Build from Source

Requires Rust 1.85+ (Edition 2024):

```bash
git clone https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial.git
cd 1pw-mcp-unofficial
cargo build --release --locked
./target/release/1pw-mcp --help
```

---

## 60-Second Quickstart

### 1. Create a Local Encrypted Demo Vault (or Sync a Live 1Password Account)

```bash
# Creates a real B5-encrypted local snapshot (RSA-2048 + AES-256-GCM + 2SKD) with mode 0600
# Includes sample API Credential (with live TOTP), Secure Note, and SSH Key items
1pw-mcp init-demo --out vault.1pw.json --email dev@example.com --password 'correct-horse-battery-staple'
```

### 2. Store Credentials in Your OS Keychain (Zero Plaintext Env Vars)

```bash
1pw-mcp auth store password --email dev@example.com
1pw-mcp auth store secret_key --email dev@example.com
1pw-mcp auth status --email dev@example.com
```

### 3. Generate a Policy & Start the Shared Local Daemon

```bash
# Generate a starter 3-tier policy.toml with GuardrailProfile::Guarded
1pw-mcp policy init --out policy.toml

# Start the broker daemon over a mode-0600 Unix Domain Socket (zero network exposure)
1pw-mcp serve --socket ~/.local/state/1pw-mcp/broker.sock \
  --snapshot ./vault.1pw.json \
  --email dev@example.com \
  --keychain \
  --policy ./policy.toml \
  --audit-log ./audit-log.jsonl \
  --approval-mode touchid
```

Or bind to loopback HTTP with the built-in Control Plane Web UI at `http://127.0.0.1:8787/ui`:

```bash
export OP1_API_TOKEN="$(openssl rand -hex 32)"
export OP1_LEASE_SECRET="$(openssl rand -hex 32)"
1pw-mcp serve --bind 127.0.0.1:8787 --snapshot ./vault.1pw.json --email dev@example.com --keychain --policy ./policy.toml --audit-log ./audit-log.jsonl
```

### 4. Query, Generate Live TOTP, and Blind-Inject Secrets

```bash
export OP1_DAEMON="unix://${HOME}/.local/state/1pw-mcp/broker.sock"

# List vaults & filter items by category or tag
1pw-mcp vaults
1pw-mcp items --category ssh_key --tag dev

# Live RFC 6238 TOTP (never exposes the underlying TOTP seed)
1pw-mcp otp "GitHub Personal Access Token"

# Read Secure Notes & SSH key metadata (private key requires --include-private + policy approval)
1pw-mcp note "Dev Runbook Note"
1pw-mcp ssh "Dev SSH Key"

# Blind secret injection: resolves op://<vault>/<item>/<field> into child env without printing to stdout
GITHUB_TOKEN="op://Dev-Agents/GitHub Personal Access Token/credential" \
  1pw-mcp run -- sh -c 'echo "Token length: ${#GITHUB_TOKEN}"'
```

---

## MCP Client Setup (Claude Desktop, Cursor, Claude Code, T3 Code)

Generate a ready-to-paste MCP configuration that connects to your shared daemon (so session leases are shared across all agents and shells):

```bash
1pw-mcp install-mcp --client claude-desktop --daemon "unix://${HOME}/.local/state/1pw-mcp/broker.sock"
```

Or install `1pw-mcp` as a user-level background daemon (`launchd` on macOS, `systemd --user` on Linux) and launch the native macOS menu bar companion app:

```bash
# Install and start background service
1pw-mcp service install --snapshot ~/.local/share/1pw-mcp/vault.1pw.json --email dev@example.com --keychain --policy ~/.config/1pw-mcp/policy.toml

# macOS menu bar companion (live status, pending approvals with risk scores, one-click Kill Switch)
1pw-mcp tray --endpoint "unix://${HOME}/.local/state/1pw-mcp/broker.sock"
```

---

## Risk Guardrails, Tiered Policy & Approvals

Every secret request is evaluated through two layers:

1. **Tiered Policy Rules (`policy.toml`)** — fail-closed (`default_action = "deny"`), matching top-to-bottom by `vaults`, `items`, `fields`, canonical `paths` (`op://<vault>/<item>/<field>`), `categories` (`login`, `secure_note`, `ssh_key`, `api_credential`, `database`, or UUIDs), `tags`, `modes` (`metadata`, `blind_inject`, `read_field`, `raw_reveal`, `write`, `admin`), and `max_risk`.
2. **Deterministic + Optional Fast-Model AI Risk Engine (`[risk]`)** — scores every request `0–100` (`low`, `medium`, `high`, `critical`) using metadata only (never raw secrets). An optional OpenAI-compatible fast model (`gpt-4o-mini`, `gemini-2.5-flash-lite`, `llama-3.1-8b-instant`) can **only raise risk or add context**—it can never lower the deterministic floor or bypass a policy deny.
3. **Monotonic Guardrail Profiles (`--guardrail-profile` / `OP1_GUARDRAIL_PROFILE`)**:
   - `read_only`: Hard-blocks `write`, `raw_reveal`, and `admin`.
   - `strict`: Denies `critical` risk, forces `always` approval on `high` risk / `write` / `raw_reveal`, never allows `auto` for `write`/`raw_reveal`.
   - `guarded` *(default)*: Denies `critical` (configurable via `deny_critical`), escalates `high` risk to `always`, escalates `auto` on `write`/`raw_reveal` to `session`.
   - `auto`: Applies policy rules with risk scoring logged to audit.
   - `full`: Unrestricted policy evaluation with full audit logging.

### Unattended / Non-Interactive Agents (`OP1_LEASE`)

Mint a short-lived HMAC-SHA256 capability token for unattended scripts or CI without granting a global admin token:

```bash
export OP1_LEASE="$(1pw-mcp lease mint --vault Dev-Agents --mode blind_inject --ttl 14400 --lease-secret "$OP1_LEASE_SECRET" | jq -r .token)"
```

Revoke any active session lease or capability token immediately via `POST /api/v1/leases/revoke` (or the Control Plane `/ui` / macOS tray).

---

## MCP Tools

| Tool | Read-Only | Description |
| --- | --- | --- |
| `op_status` | Yes | Broker lock status, vault/item counts, and session TTL |
| `op_list_vaults` | Yes | List accessible decrypted vaults |
| `op_list_items` | Yes | List item summaries filtered by `vault`, `category`, and `tag` (zero secrets) |
| `op_search_items` | Yes | Case-insensitive search across item titles and overview metadata |
| `op_get_item` | Yes | Get item by UUID or title (`reveal=false` redacts concealed fields, OTP seeds, notes, and password history) |
| `op_read_field` | Yes | Read a specific field by id, label, name, or designation (including nested sections) |
| `op_get_otp` | Yes | Generate a live RFC 6238 TOTP code without exposing the TOTP seed |
| `op_get_note` | Yes | Read plaintext notes (`notesPlain`) from Secure Notes or items |
| `op_get_ssh_key` | Yes | Read SSH public key, fingerprint, and key type (`include_private=true` subject to `RawReveal` + guardrails) |
| `op_create_item` | No | Create a new encrypted item in an allowed vault (`Write` mode, atomic `0600` persistence) |
| `op_rotate_field` | No | Rotate a secret field, preserving the previous value in `passwordHistory` (`Write` mode) |
| `op_list_leases` | Yes | List active scoped session leases |
| `op_revoke_leases` | No | Revoke a specific lease/capability token JTI or all active leases |
| `op_audit_tail` | Yes | Read recent tamper-evident SHA-256 audit log entries (zero secrets) |
| `op_lock` | No | Kill Switch: immediately lock broker, zeroize all keys, and revoke all leases |

---

## HTTP REST & Streamable MCP API

All endpoints except `/health`, `/ui`, and signed `/api/v1/approvals/{id}/callback` require authentication via Global Token (`Authorization: Bearer` / `X-API-Key`), Scoped SHA-256 API Token (`[[api_tokens]]`), Standalone Lease (`Authorization: Lease` / `X-OP1-Lease`), opt-in Trusted Reverse Proxy Header (`--trust-proxy-header`), or local Unix Domain Socket.

| Method & Path | Description |
| --- | --- |
| `GET /health` | Liveness check |
| `GET /ui` | Control Plane Web UI (nonce-gated CSP, pending approvals, leases, audit log, Kill Switch) |
| `GET /api/v1/status` | Broker lock state, vault/item counts, TTL |
| `POST /api/v1/lock` | Kill Switch: lock broker, zeroize keys, revoke all leases |
| `GET /api/v1/vaults` | List accessible vaults |
| `GET /api/v1/items?vault=&q=&category=&tag=` | List or search item summaries (no secrets) |
| `POST /api/v1/items` | Create an encrypted item (`Write` mode) |
| `GET /api/v1/items/{id}?vault=&reveal=false` | Fetch item (concealed fields, OTP seeds, notes, history redacted by default) |
| `GET /api/v1/items/{id}/fields/{field}?vault=` | Fetch a single field value (`ReadField` mode) |
| `GET /api/v1/items/{id}/otp?vault=` | Generate live RFC 6238 TOTP code |
| `GET /api/v1/items/{id}/note?vault=` | Fetch plaintext notes (`notesPlain`) |
| `GET /api/v1/items/{id}/ssh?vault=&include_private=false` | Fetch SSH key metadata (or private key with `RawReveal`) |
| `POST /api/v1/items/{id}/rotate` | Rotate a field value (`Write` mode) |
| `POST /api/v1/inject/resolve` | Dedicated `BlindInject` endpoint used by `1pw-mcp run --daemon` |
| `GET /api/v1/leases` / `POST /api/v1/leases/revoke` | Inspect or revoke active session leases / capability tokens |
| `GET /api/v1/approvals` / `POST /api/v1/approvals/{id}/approve` / `deny` | Inspect and approve/deny pending requests |
| `GET / POST /api/v1/approvals/{id}/callback` | Two-step signed webhook confirmation (`GET` preview, `POST` execute) |
| `GET /api/v1/audit?limit=50` | Tail SHA-256 hash-chained audit entries |
| `POST /mcp` | Streamable HTTP MCP JSON-RPC 2.0 endpoint |

---

## Live 1Password B5 Sync

Authenticate against a live 1Password B5 server via SRP-4096 and save an encrypted local snapshot:

```bash
1pw-mcp sync \
  --server https://my.1password.com \
  --email you@example.com \
  --keychain \
  --allow-vaults Dev-Agents \
  --out vault.1pw.json
```

> **Note:** 1Password's undocumented B5 cloud endpoints (`/api/v2/auth`, `/api/v1/auth/verify`, `X-AgileBits-MAC`, device-trust headers, MFA/SSO) may change without notice. For production agent fleets, consider syncing an isolated vault or using official 1Password Service Accounts where appropriate.

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
1pw-mcp doctor --email dev@example.com --snapshot ./vault.1pw.json --policy ./policy.toml
```

## Security & License

- See [SECURITY.md](SECURITY.md) for the threat model, cryptographic architecture, memory hygiene, and vulnerability disclosure process.
- Licensed under the [MIT License](LICENSE).
