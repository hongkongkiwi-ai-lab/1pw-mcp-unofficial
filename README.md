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

### 5. Self-Hosted HTTP REST + Streamable HTTP MCP (`/mcp`)

```bash
OP1_API_TOKEN="$(openssl rand -hex 32)" \
  1pw-mcp serve --bind 127.0.0.1:8787
```

Endpoints (all except `/health` require `Authorization: Bearer <token>` when `OP1_API_TOKEN` is set):

| Method & Path | Description |
| --- | --- |
| `GET /health` | Liveness check (`{"ok":true,"service":"1pw-mcp"}`) |
| `GET /api/v1/status` | Broker lock state, vault/item counts, TTL remaining |
| `POST /api/v1/lock` | Immediately lock broker and zeroize keys |
| `GET /api/v1/vaults` | List accessible vaults |
| `GET /api/v1/items?vault=&q=` | List or search item summaries (no secrets) |
| `GET /api/v1/items/{id}?vault=&reveal=false` | Fetch item (concealed fields redacted by default) |
| `GET /api/v1/items/{id}/fields/{field}?vault=` | Fetch a single field value |
| `POST /mcp` | Streamable HTTP MCP JSON-RPC 2.0 endpoint |

---

## MCP Tools

| Tool | Read-Only | Description |
| --- | --- | --- |
| `op_status` | Yes | Check lock status, source, vault/item counts, and session TTL |
| `op_list_vaults` | Yes | List accessible decrypted vaults |
| `op_list_items` | Yes | List item summaries without concealed secrets |
| `op_search_items` | Yes | Case-insensitive search across item titles and overview values |
| `op_get_item` | Yes | Get item by UUID or title (`reveal=false` by default) |
| `op_read_field` | Yes | Read a specific field by id, label, name, or designation (including sections) |
| `op_lock` | No | Immediately lock broker and zeroize all keys and secrets from memory |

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
