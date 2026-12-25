# Security Policy

## Scope & Disclaimer

`password-manager-mcp` is an **unofficial**, independent implementation of 1Password's client-side cryptographic protocols (2SKD, SRP-4096, JWE/Keysets; Bitwarden PBKDF2/Argon2id + AES-CBC-HMAC cipherstrings) and a local/self-hosted MCP secret broker. It is not affiliated with, endorsed by, or supported by 1Password (AgileBits Inc.) or Bitwarden Inc.

Because this tool handles Master Passwords, Secret Keys, and decrypted vault items, **treat any deployment as high-privilege infrastructure**.

## Security Architecture

- **Zero-Knowledge Client-Side Cryptography**:
  - Account Unlock Key (AUK) derived via 2SKD (`NFKD` normalization + `HKDF-SHA256` + `PBKDF2-HMAC-SHA256` + XOR).
  - Live authentication via `SRP-4096` (`RFC 5054` 4096-bit group, `SHA-256`) with server proof (`M`) verification and `X-AgileBits-MAC` request signing.
  - Keysets and vaults decrypted locally with `AES-256-GCM` and `RSA-OAEP`.
- **Memory Hygiene**:
  - Secret keys, AUKs, SRP session keys, AES-256-GCM keyrings, intermediate JWK plaintext buffers, and decrypted vault/item strings are wrapped in `zeroize` / `Zeroizing` and scrubbed on `Drop`, `op_lock`, TTL expiry, or `SIGINT`/`SIGTERM`.
  - Debug formatters (`Debug`) on `SecretKey` and `AccountUnlockKey` redact secret material.
- **Least-Privilege Broker Controls**:
  - `--allow-vaults` / `OP1_ALLOW_VAULTS` restricts which vaults are decrypted into memory (non-allowed vaults are never exposed).
  - `--ttl-secs` / `OP1_TTL_SECS` automatically locks and zeroizes the broker after inactivity/expiry (default `3600s`).
  - `op_get_item` and `GET /api/v1/items/{id}` redact all `CONCEALED` / `PASSWORD` fields (including nested `sections[].fields[]` and `passwordHistory[]`) unless `reveal=true` is explicitly requested.
  - The in-process SSH agent (`password-manager-mcp ssh-agent`) signs challenges under the dedicated `ssh_sign` policy mode and returns only signature blobs - private key bytes never leave the broker process, appear in tool output, or enter model context. `/metrics` (Prometheus) requires admin authentication and exposes only counters/gauges (no secrets).
  - `password-manager-mcp run` performs **blind secret injection**: resolves `op://<vault>/<item>/<field>` env vars, locks the broker, and passes secrets directly to the child process without printing them to stdout or LLM chat history. Over HTTP, blind-inject-scoped tokens can only resolve values via the local Unix domain socket; `/api/v1/inject/resolve` over TCP requires `read_field` scope, so blind-only leases can never exfiltrate raw secrets over the network. Child stdout/stderr are scrubbed of resolved secrets (disable with `--no-mask`).
- **Network & File Hardening**:
  - `password-manager-mcp serve` defaults to `127.0.0.1:8787` and **refuses to bind to non-loopback interfaces** without `--token` / `OP1_API_TOKEN` (unless `--allow-unauthenticated` is explicitly passed). The trusted reverse-proxy identity header is only honored from peers inside an explicit `--trusted-proxy-cidrs` allowlist (loopback-only by default). Failed HTTP authentications are rate-limited per peer (429 after repeated 401s), and every response carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`.
  - Bearer token verification compares `SHA-256` digests in constant time (`subtle::ConstantTimeEq`) to prevent timing and length side-channels.
  - Encrypted snapshot files and JSONL audit logs are written with `0o600` permissions on Unix.
  - Credentials can be supplied via `--password-file` / `--secret-key-file` (e.g., Docker/systemd secrets) or environment variables rather than CLI arguments (which appear in `ps`).
- **Risk Analysis & Guardrail Profiles**:
  - Every authorization request is scored `0–100` (`low`, `medium`, `high`, `critical`) by a deterministic baseline engine plus an optional fast OpenAI-compatible AI model (`OP1_RISK_MODEL_URL`, `OP1_RISK_MODEL`) that **only receives non-secret metadata** (caller, action, mode, vault, item title, category, tags, field name).
  - Monotonic guardrail profiles (`read_only`, `strict`, `guarded`, `auto`, `full`) can only escalate or deny actions — neither AI risk scores nor guardrails can ever weaken a policy `deny` or downgrade `always`.
- **Hardened Runtime & Process Controls**:
  - `password-manager-mcp run`, `auth` command providers, macOS `osascript`/`swift`, and `tray` explicitly scrub all `OP1_*` environment variables before spawning child processes and invoke OS utilities via absolute paths. Server and daemon modes disable core dumps (`RLIMIT_CORE=0`) and forbid debugger attach (`PT_DENY_ATTACH` on macOS); the Unix domain socket is created under `~/.password-manager-mcp/` with `umask 0o077` and mode `0600`; interactive TTY prompts restore echo settings via a RAII termios guard even on panic. Webhook and AI risk-model endpoints are SSRF-guarded with full DNS resolution (link-local, cloud metadata, CGNAT, and unique-local targets blocked; opt-in `allow_private` for trusted internal networks).
  - Snapshots (`store.rs`), service unit files (`service.rs`), and audit logs (`audit.rs`) are created atomically with `0o600` permissions on open (no `0644 -> 0600` TOCTOU window).
  - `/ui` Control Plane uses pure DOM construction (`document.createElement` / `textContent`) with per-request CSP nonces (`script-src 'nonce-...'`, no `'unsafe-inline'`).
  - One-tap webhook callbacks use a two-step flow (`GET` renders an HTML-escaped confirmation form, `POST` executes the signed HMAC callback with length-prefixed canonical payloads and policy-derived TTLs) so Slack/Telegram/email link-preview prefetchers cannot auto-approve requests.
  - Outgoing webhooks block non-HTTP(S) schemes, cloud metadata SSRF hosts (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), and redirects.
  - Scoped API tokens (`[[api_tokens]]`) and `OP1_LEASE` capability tokens are strictly enforced across both REST (`/api/v1/*`) and Streamable HTTP MCP (`/mcp`), with dedicated `BlindInject` (`/api/v1/inject/resolve`) isolation. Callers are cryptographically bound to the presented credential (token SHA-256 fingerprint); the client-supplied `X-OP1-Caller` header cannot impersonate another caller or piggyback its session leases. Revoked capability-token JTIs are persisted to an atomic `0600` file so daemon restarts cannot resurrect revoked tokens, and the audit hash chain is verified at startup (tampered logs fail closed). Item lookups are identity-scoped before matching, so tokens cannot probe item existence in unauthorized vaults (no 403/404 existence oracle).
  - `policy.toml` defaults to `default_action = "deny"` (fail-closed) and separates `metadata`, `blind_inject`, `read_field`, `raw_reveal`, and `admin` modes.
  - `session` rules approve once and mint an in-memory scoped lease (revoked automatically on TTL expiry, `POST /api/v1/leases/revoke`, `op_lock`, or `SIGINT`/`SIGTERM`).
  - `OP1_LEASE` capability tokens are HMAC-SHA256 signed (`v1.<payload>.<sig>`) and verified in constant time for unattended non-interactive runs.
  - Outgoing webhooks (Slack, Telegram, ntfy, generic with `X-OP1-Signature`) and the `/ui` Control Plane **never** transmit or render raw secret values.
  - Append-only JSONL audit logs are `SHA-256` hash-chained (`prev_sha256` -> `entry_sha256`) and verifiable via `password-manager-mcp audit verify`. Every authorization decision (including `allow_auto`, `lease_hit`, and `capability_token`) is dispatched to SIEM webhook targets subscribed with `events = ["all"]`.

## Recommended Deployment Practices

1. **Isolate Agent Vaults**: Never grant an AI agent access to your personal or production admin vaults. Create a dedicated vault (e.g. `Dev-Agents`) and enforce `--allow-vaults Dev-Agents`.
2. **Prefer Blind Injection (`password-manager-mcp run`)**: Whenever possible, inject secrets into subprocess environments instead of returning raw secrets into an LLM's context window.
3. **Avoid CLI Flags for Secrets**: Use `--password-file` / `--secret-key-file` or environment variables (`OP1_PASSWORD`, `OP1_SECRET_KEY`) so secrets do not appear in shell history or process listings.
4. **Terminate TLS in Front of `serve`**: If exposing `password-manager-mcp serve` beyond loopback, always place it behind a TLS-terminating reverse proxy (e.g. Caddy, Nginx, Tailscale) and set a high-entropy `OP1_API_TOKEN`.
5. **Never Commit Snapshots**: Keep `*.1pw.json` files outside git repositories (already excluded in `.gitignore`).

## Reporting a Vulnerability

If you discover a security vulnerability in `password-manager-mcp`, please **do not** open a public GitHub issue.

Instead, report it privately via GitHub Security Advisories:
https://github.com/hongkongkiwi-ai-lab/password-manager-mcp-unofficial/security/advisories/new

Include:
- A description of the vulnerability and its potential impact.
- Steps to reproduce or a proof of concept.
- Any suggested mitigations or patches.

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
