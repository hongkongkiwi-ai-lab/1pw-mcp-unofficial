# 1pw-mcp

[![CI](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/actions/workflows/ci.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/actions/workflows/ci.yml)
[![Release](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/actions/workflows/release.yml/badge.svg)](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An **unofficial**, self-hosted 1Password client and [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) secret broker written in Rust.

Built to eliminate repetitive desktop Touch ID prompts across multi-agent / subshell workflows by running a single, memory-hardened, TTL-locked secret broker with:
- **CLI** (`vaults`, `items`, `get`, `run` blind secret injection, `sync`, `init-demo`)
- **MCP over stdio** (`1pw-mcp mcp-stdio`) for Claude Desktop, Cursor, T3 Code, and other local MCP clients
- **Self-hosted HTTP REST + Streamable HTTP MCP** (`1pw-mcp serve`, `/mcp` + `/api/v1/*`) with Bearer token auth

> **Disclaimer**: This project is **unofficial** and is not affiliated with, endorsed by, or supported by 1Password (AgileBits Inc.). See [SECURITY.md](SECURITY.md) before deploying with real credentials.

---

## Features & Security Architecture

| Layer | Implementation |
| --- | --- |
| **Secret Key (`A3`)** | Parsing, validation, unbiased random generation, and `A3-XXXXXX-...` formatting |
| **2SKD / AUK** | `NFKD` password normalization + `HKDF-SHA256` (`PBES2g-HS256`) + `PBKDF2-HMAC-SHA256` + XOR |
| **SRP-4096** | `RFC 5054` 4096-bit prime group, `SHA-256`, server proof `M` verification, client proof `H(A \|\| M \|\| K)` |
| **JWE & Keysets** | `AES-256-GCM`, `RSA-OAEP` (`SHA-1` / `SHA-256`), recursive keyset + vault key unlocking |
| **Session MAC** | `X-AgileBits-MAC` (`v1\|req_id\|mac`) with `HKDF-SHA256` session key derivation |
| **Memory Hygiene** | `zeroize` / `Zeroizing` on all keys, AUKs, SRP session keys, JWK buffers, and decrypted vault/item strings; auto-scrubbed on lock, TTL expiry, and `SIGINT`/`SIGTERM` |
| **Vault Allowlist** | `--allow-vaults` / `OP1_ALLOW_VAULTS` restricts decryption strictly to approved vaults |
| **Default Redaction** | Concealed fields (`CONCEALED`, `P`, `PASSWORD`), nested `sections[].fields[]`, and `passwordHistory[]` are redacted unless `reveal=true` |
| **Blind Secret Injection** | `1pw-mcp run -- <cmd>` resolves `op://<vault>/<item>/<field>` env vars into the child process and locks the broker before exec |
| **Tiered Policy & Leases** | `policy.toml` rules (`auto` / `session` / `always` / `deny`) scoped by vault, item, field, canonical `op://vault/item/field` paths, category (`login`, `secure_note`, `ssh_key`, `api_credential`, ...), and tags; approve once per session TTL across all subshells & agents |
| **Risk Analysis & Guardrails** | Every request is risk-scored (0–100) by a deterministic engine + optional fast OpenAI-compatible AI model (metadata-only, never secrets), bounded by monotonic `GuardrailProfile` (`read_only`, `strict`, `guarded`, `auto`, `full`) that can only escalate or deny |
| **Rich Item Exposure** | Live RFC 6238 TOTP generation (`op_get_otp` / `otp` — never exposes the seed), Secure Notes (`op_get_note` / `note`), SSH key metadata + policy-gated private key (`op_get_ssh_key` / `ssh`), and encrypted item create/rotate (`op_create_item`, `op_rotate_field`) |
| **Approvals & Unattended Mode** | macOS Touch ID (`touchid`), native dialog (`native`), TTY (`prompt`), remote webhook queue (`webhook`) with two-step CSRF-safe HMAC callbacks, or headless `non-interactive` with HMAC-SHA256 signed `OP1_LEASE` capability tokens |
| **Daemon Client, Service & Tray** | `--daemon` (`OP1_DAEMON`) client mode over HTTP or `0600` Unix Domain Socket (`--socket`), `1pw-mcp service install` (macOS LaunchAgent / Linux `systemd --user`), and native macOS menu bar companion (`1pw-mcp tray` via `URLSession` + POSIX `AF_UNIX`) |
| **Outgoing Webhooks & Web UI** | Slack, Telegram, ntfy, and HMAC-signed generic webhooks (`X-OP1-Signature`) + built-in Control Plane UI at `/ui` (approvals, leases, audit log, Kill Switch) |
| **Tamper-Evident Audit Log** | Append-only `SHA-256` hash-chained JSONL (`OP1_AUDIT_LOG`, `1pw-mcp audit verify`) that never logs secret values |
| **Network Guardrails** | `serve` binds `127.0.0.1:8787` by default, refuses non-loopback bind without `--token`, and checks Bearer tokens using constant-time `SHA-256` comparison |

---

## Installation

### Prebuilt Binaries

Download the latest release for Linux, macOS, or Windows from the [GitHub Releases](https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial/releases) page and verify its SHA-256 checksum:

```bash
sha256sum -c checksums.txt --ignore-missing
```

### Build from Source

Requires Rust 1.85+ (Edition 2024):

```bash
git clone https://github.com/hongkongkiwi-ai-lab/1pw-mcp-unofficial.git
cd 1pw-mcp-unofficial
cargo build --release
./target/release/1pw-mcp --help
```

### Docker (Self-Hosted HTTP + MCP Server)

```bash
docker build -t 1pw-mcp .
docker run --rm -p 127.0.0.1:8787:8787 \
  -v /path/to/vault.1pw.json:/data/vault.1pw.json:ro \
  -e OP1_SNAPSHOT=/data/vault.1pw.json \
  -e OP1_EMAIL=dev@example.com \
  -e OP1_PASSWORD_FILE=/run/secrets/op_password \
  -e OP1_SECRET_KEY_FILE=/run/secrets/op_secret_key \
  -e OP1_API_TOKEN=replace-with-random-token \
  -e OP1_ALLOW_VAULTS=Dev-Agents \
  1pw-mcp
```

---

## Quickstart

### 1. Create a Local Encrypted Demo Vault

Generate a cryptographically real B5-encrypted snapshot (`RSA-2048` + `AES-256-GCM` + `2SKD`) for local testing:

```bash
1pw-mcp init-demo \
  --out vault.1pw.json \
  --email dev@example.com \
  --password 'correct-horse-battery-staple'
```

This writes `vault.1pw.json` with `0600` permissions and prints the generated `A3` Secret Key.

### 2. Query via CLI

Prefer environment variables or `--password-file` / `--secret-key-file` so secrets do not appear in shell history or `ps`:

```bash
export OP1_SNAPSHOT=./vault.1pw.json
export OP1_EMAIL=dev@example.com
export OP1_PASSWORD='correct-horse-battery-staple'
export OP1_SECRET_KEY='A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX'
export OP1_ALLOW_VAULTS='Dev-Agents'

1pw-mcp vaults
1pw-mcp items --query github
1pw-mcp get "GitHub Personal Access Token"                  # concealed fields redacted
1pw-mcp get "GitHub Personal Access Token" --field credential
```

### 3. Blind Secret Injection (`1pw-mcp run`)

Inject secrets directly into a subprocess without exposing them to LLM chat history or terminal output:

```bash
GITHUB_TOKEN="op://Dev-Agents/GitHub Personal Access Token/credential" \
  1pw-mcp run -- sh -c 'echo "Token length: ${#GITHUB_TOKEN}"'
```

### 4. MCP Server over stdio (Claude Desktop / Cursor / T3 Code)

Add `1pw-mcp` to your MCP client configuration:

```json
{
  "mcpServers": {
    "1pw-mcp": {
      "command": "/usr/local/bin/1pw-mcp",
      "args": ["mcp-stdio"],
      "env": {
        "OP1_SNAPSHOT": "/secure/path/vault.1pw.json",
        "OP1_EMAIL": "dev@example.com",
        "OP1_PASSWORD_FILE": "/secure/path/password.secret",
        "OP1_SECRET_KEY_FILE": "/secure/path/secret-key.secret",
        "OP1_ALLOW_VAULTS": "Dev-Agents",
        "OP1_TTL_SECS": "3600"
      }
    }
  }
}
```

### 5. Self-Hosted HTTP REST + Streamable HTTP MCP (`/mcp`) + Control Plane UI (`/ui`)

```bash
export OP1_API_TOKEN="$(openssl rand -hex 32)"
export OP1_LEASE_SECRET="$(openssl rand -hex 32)"
1pw-mcp policy init --out policy.toml
1pw-mcp serve --bind 127.0.0.1:8787 --policy policy.toml --audit-log audit.jsonl
# Or bind over a local Unix Domain Socket (0600 permissions, zero network exposure):
1pw-mcp serve --socket ~/.local/state/1pw-mcp/broker.sock --policy policy.toml
# Open http://127.0.0.1:8787/ui for pending approvals, active leases, audit log, and Kill Switch
```

#### Server Authentication Methods

`1pw-mcp serve` supports five authentication methods (in priority order):

1. **Global Admin Token**: `Authorization: Bearer <token>` or `X-API-Key: <token>` (`OP1_API_TOKEN`, `--token-file`, `--token-cmd`, or `--keychain`).
2. **Scoped SHA-256 API Tokens** (`[[api_tokens]]` in `policy.toml`): Mint with `1pw-mcp auth hash-token --name ci-bot --vaults Dev-Agents --modes metadata,blind_inject`. Plaintext tokens are never stored on disk; each token is restricted to its configured vaults/modes and cannot call admin endpoints (`/lock`, `/approvals`, `/leases`, `/audit`).
3. **Standalone Capability Lease**: `Authorization: Lease <token>` or `X-OP1-Lease: <token>` (HMAC-SHA256 signed, scoped by vault/item/mode/expiry, works without a global admin token).
4. **Trusted Reverse Proxy Header** (opt-in): `--trust-proxy-header Tailscale-User-Login` (or `Cf-Access-Authenticated-User-Email` / mTLS `X-Client-Cert-CN`) when running behind Tailscale Serve, Cloudflare Access, or Caddy/Nginx.
5. **Local Unix Domain Socket**: `--socket /path/to/broker.sock` (mode `0600`, OS user isolation).

### 6. Flexible Credential Storage & Retrieval (`1pw-mcp auth`)

Credentials (`password`, `secret_key`, `api_token`, `lease_secret`) can be supplied from any combination of sources (highest priority first):

1. **Secret files** (`--password-file`, `--secret-key-file`, `--token-file`, `--lease-secret-file` — ideal for Docker/systemd secrets)
2. **External command providers** (`--password-cmd`, `--secret-key-cmd`, `--token-cmd`, `--lease-secret-cmd` — e.g. `pass show 1pw/mp`, `sops -d ...`, `vault kv get ...`, `aws secretsmanager ...`)
3. **Environment variables / CLI flags** (`OP1_PASSWORD`, `OP1_SECRET_KEY`, `OP1_API_TOKEN`, `OP1_LEASE_SECRET`)
4. **OS Keychain** (`--keychain` / `OP1_KEYCHAIN=1` — macOS Keychain via `security`, Linux Secret Service via `secret-tool`, Windows DPAPI)
5. **Interactive hidden TTY prompt** (`--prompt` / `OP1_PROMPT=1` — reads from `/dev/tty` with echo disabled)

```bash
# Store credentials in OS Keychain (prompts interactively with echo disabled)
1pw-mcp auth store password --email you@example.com
1pw-mcp auth store secret_key --email you@example.com
1pw-mcp auth status --email you@example.com

# Generate a scoped SHA-256 [[api_tokens]] entry for policy.toml
1pw-mcp auth hash-token --name ci-runner --vaults Dev-Agents --modes metadata,blind_inject

# Diagnose OS keychain, Touch ID availability, snapshot permissions, and policy config
1pw-mcp doctor --email you@example.com --snapshot vault.1pw.json --policy policy.toml

# Print ready-to-use MCP client config for Claude Desktop, Cursor, Claude Code, or T3 Code
1pw-mcp install-mcp --client claude-desktop --email you@example.com --snapshot /path/to/vault.1pw.json --keychain
```

### 7. Touch ID, One-Tap Webhook Approvals, Unattended Leases & Audit

- **macOS Touch ID / Apple Watch**: `--approval-mode touchid` uses `LocalAuthentication` (`LAContext`) with automatic fallback to native macOS dialog (`osascript`).
- **One-Tap Webhook Callbacks**: When `public_base_url` and `OP1_LEASE_SECRET` are set, Slack/Telegram/ntfy/generic webhooks include HMAC-SHA256 signed expiring `/api/v1/approvals/{id}/callback` Approve/Deny URLs.

```bash
# Mint a 4-hour scoped capability token for an unattended agent (blind_inject on Dev-Agents only)
export OP1_LEASE="$(1pw-mcp lease mint --vault Dev-Agents --mode blind_inject --ttl 14400 --lease-secret "$OP1_LEASE_SECRET" | jq -r .token)"

# Approve or deny a pending request from another terminal
1pw-mcp approve req_... --ttl 3600
1pw-mcp deny req_...

# Verify tamper-evident SHA-256 audit log chain
1pw-mcp audit verify --audit-log audit.jsonl
1pw-mcp audit tail --audit-log audit.jsonl --limit 20
```

---

## MCP Tools

| Tool | Read-Only | Description |
| --- | --- | --- |
| `op_status` | Yes | Check lock status, source, vault/item counts, and session TTL |
| `op_list_vaults` | Yes | List accessible decrypted vaults |
| `op_list_items` | Yes | List item summaries without concealed secrets (supports `vault`, `category`, `tag` filters) |
| `op_search_items` | Yes | Case-insensitive search across item titles and overview values (supports `vault`, `category`, `tag` filters) |
| `op_get_item` | Yes | Get item by UUID or title (`reveal=false` redacts concealed fields, OTP seeds, `notesPlain`, and `passwordHistory`) |
| `op_read_field` | Yes | Read a specific field by id, label, name, or designation (including sections) |
| `op_get_otp` | Yes | Generate a live RFC 6238 TOTP code without ever revealing the underlying TOTP secret seed |
| `op_get_note` | Yes | Read plaintext notes (`notesPlain`) of a Secure Note or item |
| `op_get_ssh_key` | Yes | Read SSH key metadata (`public_key`, `fingerprint`, `key_type`); private key requires `include_private=true` + `RawReveal` policy |
| `op_create_item` | No | Create a new encrypted item in an allowed vault (`write` policy mode, atomic `0600` persistence) |
| `op_rotate_field` | No | Rotate a secret field (saving prior value to `passwordHistory`, `write` policy mode) |
| `op_list_leases` | Yes | List active scoped session leases in the broker |
| `op_revoke_leases` | No | Revoke a specific session lease or all active leases |
| `op_audit_tail` | Yes | Tail recent hash-chained audit entries (metadata only, zero secrets) |
| `op_lock` | No | Immediately lock broker, zeroize all keys/secrets, and revoke all leases |

---

## Live 1Password B5 Sync

To authenticate against a live 1Password B5 server via SRP-4096 and save an encrypted local snapshot:

```bash
1pw-mcp sync \
  --server https://my.1password.com \
  --email you@example.com \
  --password-file /secure/path/password.secret \
  --secret-key-file /secure/path/secret-key.secret \
  --allow-vaults Dev-Agents \
  --out vault.1pw.json
```

> **Note on Live B5 Endpoints**: 1Password's undocumented B5 cloud endpoints (`/api/v2/auth/...`, `/api/v1/auth/verify`, `X-AgileBits-MAC` canonicalization, device-trust headers, and account-specific MFA/SSO policies) may change without notice. For production agent setups, prefer syncing an isolated vault or using official 1Password Service Accounts where appropriate.

---

## Environment Variables

| Variable | CLI Flag | Description |
| --- | --- | --- |
| `OP1_SNAPSHOT` | `--snapshot` | Path to local B5-encrypted snapshot file |
| `OP1_SERVER` | `--server` | Live 1Password B5 server base URL |
| `OP1_EMAIL` | `--email` | Account email |
| `OP1_PASSWORD` | `--password` | Master password |
| `OP1_PASSWORD_FILE` | `--password-file` | Path to file containing master password |
| `OP1_SECRET_KEY` | `--secret-key` | `A3` Secret Key |
| `OP1_SECRET_KEY_FILE` | `--secret-key-file` | Path to file containing `A3` Secret Key |
| `OP1_ALLOW_VAULTS` | `--allow-vaults` | Comma-separated vault names or UUIDs |
| `OP1_TTL_SECS` | `--ttl-secs` | Auto-lock TTL in seconds (`0` = no expiry, default `3600`) |
| `OP1_BIND` | `--bind` | Listen address for `serve` (default `127.0.0.1:8787`) |
| `OP1_API_TOKEN` | `--token` | Bearer token for `serve` (required on non-loopback bind) |
| `OP1_POLICY` | `--policy` | Path to tiered `policy.toml` file |
| `OP1_APPROVAL_MODE` | `--approval-mode` | `non-interactive`, `prompt`, `native`, or `webhook` |
| `OP1_AUDIT_LOG` | `--audit-log` | Path to append-only SHA-256 hash-chained JSONL audit log |
| `OP1_LEASE` | `--lease` | Signed `OP1_LEASE` capability token for unattended runs |
| `OP1_LEASE_SECRET` | `--lease-secret` | HMAC-SHA256 secret used to sign/verify `OP1_LEASE` tokens |
| `OP1_CALLER` | `--caller` | Caller label recorded in audit logs & approval prompts |
| `RUST_LOG` | — | Tracing log filter (default `info`, logged to `stderr`) |

---

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

[MIT](LICENSE)
