use crate::auth::AuthIdentity;
use crate::broker::{NewFieldSpec, VaultBroker, item_tags};
use crate::otp::generate_totp_for_item;
use crate::policy::{AccessMode, AuthzRequest, glob_match_ci};
use crate::protocol::b5::DecryptedItem;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<Value>, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Handle a single MCP JSON-RPC 2.0 request with default caller `"mcp"`.
pub async fn handle_mcp_request(
    broker: &VaultBroker,
    req: JsonRpcRequest,
) -> Option<JsonRpcResponse> {
    handle_mcp_request_with_auth(broker, req, "mcp", None, None).await
}

/// Handle a single MCP JSON-RPC 2.0 request with caller identity and optional `OP1_LEASE` token.
pub async fn handle_mcp_request_with_context(
    broker: &VaultBroker,
    req: JsonRpcRequest,
    caller: &str,
    capability_token: Option<&str>,
) -> Option<JsonRpcResponse> {
    handle_mcp_request_with_auth(broker, req, caller, capability_token, None).await
}

/// Handle a single MCP JSON-RPC 2.0 request with caller identity, optional `OP1_LEASE` token,
/// and optional `AuthIdentity` (enforcing scoped API token / lease vault & mode restrictions).
/// Returns `None` for notifications (no `id`).
pub async fn handle_mcp_request_with_auth(
    broker: &VaultBroker,
    req: JsonRpcRequest,
    caller: &str,
    capability_token: Option<&str>,
    auth_id: Option<&AuthIdentity>,
) -> Option<JsonRpcResponse> {
    if req.jsonrpc != "2.0" {
        return Some(JsonRpcResponse::err(
            req.id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }
    // Per JSON-RPC 2.0, requests without an `id` are notifications and receive no response.
    req.id.as_ref()?;
    let id = req.id.clone();

    let resp = match req.method.as_str() {
        "initialize" => {
            // 2025-06-18 negotiation: echo the client's requested version when supported,
            // otherwise advertise the newest version this server implements.
            const SUPPORTED_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
            let requested = req
                .params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .unwrap_or("2025-06-18");
            let negotiated = if SUPPORTED_VERSIONS.contains(&requested) {
                requested
            } else {
                "2025-06-18"
            };
            JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": true },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "password-manager-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Secret broker for 1Password & Bitwarden. Prefer blind injection tools (pm_write_env_file, pm_http_request, run) over returning raw secrets into model context."
                }),
            )
        }
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let params = req.params.unwrap_or_else(|| json!({}));
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool(broker, name, &args, caller, capability_token, auth_id).await {
                Ok(val) => {
                    // 2025-06-18 structured content: machine-readable mirror of the text payload.
                    let structured = if val.is_object() || val.is_array() {
                        Some(val.clone())
                    } else {
                        None
                    };
                    let mut result = json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
                        }],
                        "isError": false
                    });
                    if let Some(sc) = structured {
                        result["structuredContent"] = sc;
                    }
                    JsonRpcResponse::ok(id, result)
                }
                Err(msg) => JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }),
                ),
            }
        }
        "prompts/list" => JsonRpcResponse::ok(
            id,
            json!({
                "prompts": [
                    {
                        "name": "rotate-a-secret",
                        "description": "Rotate a stored secret and audit the change",
                        "arguments": [
                            { "name": "item", "description": "Item UUID or exact title", "required": true },
                            { "name": "field", "description": "Field to rotate (default: credential)", "required": false }
                        ]
                    },
                    {
                        "name": "inject-env-for-command",
                        "description": "Draft a blind-injection command so secrets never enter model context",
                        "arguments": [
                            { "name": "command", "description": "Command to run with injected secrets", "required": true }
                        ]
                    }
                ]
            }),
        ),
        "prompts/get" => {
            let params = req.params.unwrap_or_else(|| json!({}));
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            match name {
                "rotate-a-secret" => JsonRpcResponse::ok(
                    id,
                    json!({
                        "description": "Rotate a stored secret",
                        "messages": [{
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": "Use the op_rotate_field tool to rotate the requested item's secret field. Generate the new value server-side (omit --value) and report only the item title, new length, and rotation timestamp - never the new secret value."
                            }
                        }]
                    }),
                ),
                "inject-env-for-command" => JsonRpcResponse::ok(
                    id,
                    json!({
                        "description": "Blind-inject secrets into a command",
                        "messages": [{
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": "Compose a `password-manager-mcp run` invocation (or pm_write_env_file tool call) that resolves each needed secret as an op:// URI environment variable. Never print resolved secret values; verify with the tool result only."
                            }
                        }]
                    }),
                ),
                other => JsonRpcResponse::err(id, -32602, format!("Unknown prompt: {other}")),
            }
        }
        "resources/list" => {
            match list_resource_vaults(broker, caller, capability_token, auth_id).await {
                Ok(resources) => JsonRpcResponse::ok(id, json!({ "resources": resources })),
                Err(msg) => JsonRpcResponse::err(id, -32000, msg),
            }
        }
        "resources/templates/list" => JsonRpcResponse::ok(
            id,
            json!({
                "resourceTemplates": [
                    {
                        "uriTemplate": "pm://{vault}",
                        "name": "Vault",
                        "description": "Vault metadata and item summaries (no secret values)",
                        "mimeType": "application/json"
                    },
                    {
                        "uriTemplate": "pm://{vault}/{item}",
                        "name": "Item",
                        "description": "Redacted item summary (concealed values redacted; use tools for fields)",
                        "mimeType": "application/json"
                    }
                ]
            }),
        ),
        "resources/read" => {
            let params = req.params.unwrap_or_else(|| json!({}));
            let uri = params
                .get("uri")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            match read_resource(broker, caller, capability_token, auth_id, &uri).await {
                Ok(contents) => JsonRpcResponse::ok(id, json!({ "contents": [contents] })),
                Err(msg) => JsonRpcResponse::err(id, -32000, msg),
            }
        }
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}")),
    };

    Some(resp)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "pm_list_accounts",
            "description": "List all configured/unlocked password manager accounts across 1Password and Bitwarden (official cloud or self-hosted).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "pm_generate_password",
            "description": "Generate a cryptographically strong password or numeric PIN without touching any vault secret.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "length": { "type": "integer", "description": "Password length (default 24, range 8-256)" },
                    "uppercase": { "type": "boolean", "description": "Include A-Z (default true)" },
                    "lowercase": { "type": "boolean", "description": "Include a-z (default true)" },
                    "digits": { "type": "boolean", "description": "Include 0-9 (default true)" },
                    "symbols": { "type": "boolean", "description": "Include symbols (default true)" },
                    "pin": { "type": "boolean", "description": "Generate a numeric PIN instead of a password (default false)" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "pm_check_policy",
            "description": "Dry-run evaluate whether a secret access would be allowed, escalated, or denied by policy rules and risk guardrails (no side effects).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "vault": { "type": "string", "description": "Vault name or UUID" },
                    "item": { "type": "string", "description": "Item title or UUID" },
                    "field": { "type": "string", "description": "Field name" },
                    "mode": { "type": "string", "description": "Access mode: metadata, blind_inject, read_field, raw_reveal, write, admin" },
                    "category": { "type": "string", "description": "Optional category UUID or alias" }
                },
                "required": ["mode"],
                "additionalProperties": false
            }
        },
        {
            "name": "pm_http_request",
            "description": "Blind HTTP proxy: executes an HTTP(S) request injecting {{op://...}} / {{pm://...}} / {{bw://...}} secret references into headers or body while enforcing proxy_allowed_hosts and SSRF DNS checks, and redacting any secret values from the response.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": { "type": "string", "description": "HTTP method (GET, POST, PUT, PATCH, DELETE)" },
                    "url": { "type": "string", "description": "Target URL (must match proxy_allowed_hosts in policy.toml)" },
                    "headers": { "type": "object", "description": "Request headers (values may contain {{op://...}} / {{pm://...}} / {{bw://...}})" },
                    "body": { "type": "string", "description": "Optional request body (may contain secret references)" }
                },
                "required": ["method", "url"],
                "additionalProperties": false
            }
        },
        {
            "name": "pm_write_env_file",
            "description": "Atomically materialize a .env file (mode 0600) by resolving op://, pm://, or bw:// references under BlindInject policy without returning secret values to the LLM.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Destination .env file path" },
                    "entries": { "type": "object", "description": "Map of ENV_VAR -> value or op:// / pm:// / bw:// URI" }
                },
                "required": ["path", "entries"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_status",
            "description": "Check whether the self-hosted password-manager-mcp vault broker is unlocked, vault/item counts, and session TTL.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "op_list_vaults",
            "description": "List accessible decrypted vaults.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "op_list_items",
            "description": "List item summaries (UUID, vault, category, title, overview) without revealing concealed secrets. Supports filtering by vault, category (e.g. 'ssh_key', 'secure_note', 'login', '102'), and tag.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "vault": { "type": "string", "description": "Optional vault UUID or name" },
                    "category": { "type": "string", "description": "Optional category name or UUID (e.g. 'login', 'secure_note', 'ssh_key', 'api_credential', 'database')" },
                    "tag": { "type": "string", "description": "Optional tag glob filter (e.g. 'dev', 'ci', 'ssh*')" },
                    "limit": { "type": "integer", "description": "Max items to return (max 1000; default 200). Returns an {items,total,offset} envelope when set." },
                    "offset": { "type": "integer", "description": "Skip this many items before applying limit" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "op_search_items",
            "description": "Search decrypted items by title or overview metadata, with optional vault, category, and tag filters.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Case-insensitive search query" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" },
                    "category": { "type": "string", "description": "Optional category name or UUID" },
                    "tag": { "type": "string", "description": "Optional tag glob filter" }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_get_item",
            "description": "Get an item by UUID or title. Concealed fields, OTP seeds, notes, and password history are redacted unless reveal=true.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": { "type": "string", "description": "Item UUID or exact title" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" },
                    "reveal": { "type": "boolean", "description": "Set true to include CONCEALED field values and notes (default false)" }
                },
                "required": ["item"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_read_field",
            "description": "Read a specific field value from an item by field id or label (searches top-level fields and sections).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": { "type": "string", "description": "Item UUID or exact title" },
                    "field": { "type": "string", "description": "Field id, name, or label (e.g. 'username', 'credential', 'password')" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" }
                },
                "required": ["item", "field"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_get_otp",
            "description": "Generate a live RFC 6238 TOTP one-time password code for an item without ever revealing the underlying TOTP secret seed.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": { "type": "string", "description": "Item UUID or exact title" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" }
                },
                "required": ["item"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_get_note",
            "description": "Read the plaintext notes (notesPlain) of a Secure Note or any item containing notes.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": { "type": "string", "description": "Item UUID or exact title" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" }
                },
                "required": ["item"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_get_ssh_key",
            "description": "Read SSH key metadata (public_key, fingerprint, key_type). Private key is omitted unless include_private=true (subject to risk guardrails and RawReveal policy).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": { "type": "string", "description": "SSH Key item UUID or exact title" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" },
                    "include_private": { "type": "boolean", "description": "Set true to also include private_key (default false)" }
                },
                "required": ["item"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_ssh_sign",
            "description": "Sign an SSH challenge (SSH agent protocol signature blob, base64) with a vault SSH key WITHOUT exposing private key material. Requires ssh_sign policy mode.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": { "type": "string", "description": "SSH Key item UUID or exact title" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" },
                    "data": { "type": "string", "description": "Challenge bytes to sign, base64-encoded" },
                    "rsa_sha2_512": { "type": "boolean", "description": "For RSA keys: use rsa-sha2-512 instead of rsa-sha2-256 (default false)" }
                },
                "required": ["item", "data"],
                "additionalProperties": false
            }
        },
        {
            "name": "pm_health_report",
            "description": "Scan the vault for weak, reused, or stale secrets. Results contain item titles and issue labels only - never secret values.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "op_list_leases",
            "description": "List active scoped session leases in the broker.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "op_revoke_leases",
            "description": "Revoke a specific lease by ID, or revoke all active session leases.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Lease ID to revoke (omit to revoke all leases)" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "op_audit_tail",
            "description": "Read recent tamper-evident audit log entries (metadata only, never contains secrets).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "description": "Maximum number of entries to return (default 20)" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "op_create_item",
            "description": "Create a new encrypted item in an allowed vault (requires write policy mode; re-encrypts snapshot on disk if backed by a file).",
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "vault": { "type": "string", "description": "Target vault UUID or name" },
                    "title": { "type": "string", "description": "Item title" },
                    "category": { "type": "string", "description": "Optional category UUID (default '102' API Credential)" },
                    "notes": { "type": "string", "description": "Optional plaintext notes" },
                    "tags": { "type": "array", "items": { "type": "string" }, "description": "Optional tags" },
                    "fields": {
                        "type": "array",
                        "description": "Fields to store on the item",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "label": { "type": "string" },
                                "value": { "type": "string" },
                                "concealed": { "type": "boolean" }
                            },
                            "required": ["id", "value"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["vault", "title"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_rotate_field",
            "description": "Rotate (or generate a new random value for) a secret field on an existing item, saving the prior value to passwordHistory (requires write policy mode).",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": { "type": "string", "description": "Item UUID or exact title" },
                    "field": { "type": "string", "description": "Field id or label to rotate (e.g. 'credential', 'password')" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" },
                    "value": { "type": "string", "description": "Optional new value (omit to auto-generate a high-entropy secret)" },
                    "length": { "type": "integer", "description": "Generated secret length when value is omitted (default 32, range 16-128)" }
                },
                "required": ["item", "field"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_lock",
            "description": "Immediately lock the broker, zeroize all keys from memory, and revoke all leases.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }
    ])
}

/// Allowed vaults of an optional authenticated identity (empty slice = unrestricted).
fn auth_identity_vaults(auth_id: Option<&AuthIdentity>) -> &[String] {
    auth_id.map(|a| a.allowed_vaults.as_slice()).unwrap_or(&[])
}

fn check_auth_scope(
    auth_id: Option<&AuthIdentity>,
    vault: Option<&str>,
    mode: AccessMode,
) -> std::result::Result<(), String> {
    let Some(id) = auth_id else {
        return Ok(());
    };
    if mode == AccessMode::Admin {
        if id.method == "lease" || id.method == "proxy_header" {
            return Err("credential cannot access admin tools".into());
        }
        if id.method == "scoped_token" && !id.allowed_modes.contains(&AccessMode::Admin) {
            return Err("scoped token lacks admin mode".into());
        }
    }
    if !id.allowed_modes.is_empty() && !id.allowed_modes.contains(&mode) {
        return Err(format!("token not authorized for mode '{}'", mode.as_str()));
    }
    if !id.allowed_vaults.is_empty()
        && let Some(v) = vault
        && !id.allowed_vaults.iter().any(|p| glob_match_ci(p, v))
    {
        return Err(format!("token not authorized for vault '{v}'"));
    }
    Ok(())
}

fn vault_allowed_by_identity(
    auth_id: Option<&AuthIdentity>,
    vault_name: &str,
    vault_uuid: &str,
) -> bool {
    let Some(id) = auth_id else {
        return true;
    };
    if id.allowed_vaults.is_empty() {
        return true;
    }
    id.allowed_vaults
        .iter()
        .any(|p| glob_match_ci(p, vault_name) || glob_match_ci(p, vault_uuid))
}

#[allow(clippy::too_many_arguments)]
async fn authorize_tool(
    broker: &VaultBroker,
    caller: &str,
    action: &str,
    vault: Option<String>,
    item: Option<String>,
    field: Option<String>,
    category: Option<String>,
    tags: Vec<String>,
    mode: AccessMode,
    capability_token: Option<&str>,
    auth_id: Option<&AuthIdentity>,
) -> std::result::Result<(), String> {
    check_auth_scope(auth_id, vault.as_deref(), mode)?;
    broker
        .policy()
        .authorize(AuthzRequest {
            caller: caller.to_string(),
            action: action.to_string(),
            vault,
            item,
            field,
            category,
            tags,
            mode,
            capability_token: capability_token.map(|s| s.to_string()),
        })
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn dispatch_tool(
    broker: &VaultBroker,
    name: &str,
    args: &Value,
    caller: &str,
    capability_token: Option<&str>,
    auth_id: Option<&AuthIdentity>,
) -> std::result::Result<Value, String> {
    let vault = args.get("vault").and_then(|v| v.as_str());
    let category = args.get("category").and_then(|v| v.as_str());
    let tag = args.get("tag").and_then(|v| v.as_str());
    match name {
        "pm_list_accounts" => {
            authorize_tool(
                broker,
                caller,
                "pm_list_accounts",
                None,
                None,
                None,
                None,
                vec![],
                AccessMode::Metadata,
                capability_token,
                auth_id,
            )
            .await?;
            Ok(serde_json::to_value(broker.list_accounts().await).unwrap())
        }
        "pm_generate_password" => {
            let pin = args.get("pin").and_then(|v| v.as_bool()).unwrap_or(false);
            let length = args
                .get("length")
                .and_then(|v| v.as_u64())
                .unwrap_or(if pin { 6 } else { 24 }) as usize;
            let secret = if pin {
                crate::broker::generate_pin(length)
            } else {
                crate::broker::generate_password(
                    length,
                    args.get("uppercase")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    args.get("lowercase")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    args.get("digits").and_then(|v| v.as_bool()).unwrap_or(true),
                    args.get("symbols")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                )
            };
            Ok(json!({ "value": secret, "length": secret.len(), "pin": pin }))
        }
        "pm_check_policy" => {
            let mode_str = args
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("metadata");
            let mode = AccessMode::parse_mode(mode_str).map_err(|e| e.to_string())?;
            let risk_ctx = crate::risk::RiskContext {
                caller,
                action: "pm_check_policy",
                mode,
                vault,
                item: args.get("item").and_then(|v| v.as_str()),
                category,
                tags: &[],
                field: args.get("field").and_then(|v| v.as_str()),
            };
            let risk = crate::risk::assess_deterministic(&risk_ctx);
            let policy_cfg = broker.policy().config();
            let (mut action, mut reason) = (
                policy_cfg.default_action,
                Some("default_action".to_string()),
            );
            for rule in &policy_cfg.rules {
                if !rule.modes.is_empty() && !rule.modes.contains(&mode) {
                    continue;
                }
                if !rule.vaults.is_empty()
                    && !vault.is_some_and(|v| rule.vaults.iter().any(|p| glob_match_ci(p, v)))
                {
                    continue;
                }
                action = rule.action;
                reason = Some(format!("matched rule '{}'", rule.name));
                break;
            }
            let (final_action, guardrail_reason) =
                crate::risk::apply_guardrails(&policy_cfg.risk, mode, action, &risk);
            Ok(json!({
                "mode": mode.as_str(),
                "base_action": format!("{:?}", action),
                "effective_action": format!("{:?}", final_action),
                "reason": guardrail_reason.or(reason),
                "risk": {
                    "score": risk.score,
                    "level": risk.level.as_str(),
                    "reasons": risk.reasons,
                }
            }))
        }
        "pm_http_request" => {
            let method = args
                .get("method")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'method'".to_string())?
                .to_ascii_uppercase();
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'url'".to_string())?;
            let (host, _port) = crate::webhook::resolve_and_validate_url(url, false)
                .await
                .map_err(|e| format!("URL blocked: {e}"))?;
            let allowed_hosts = &broker.policy().config().proxy_allowed_hosts;
            if allowed_hosts.is_empty()
                || !allowed_hosts.iter().any(|pat| glob_match_ci(pat, &host))
            {
                return Err(format!(
                    "host '{host}' is not permitted by proxy_allowed_hosts in policy.toml"
                ));
            }
            let mut secrets: Vec<String> = Vec::new();
            let mut resolved_headers = Vec::new();
            if let Some(hdrs) = args.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in hdrs {
                    let raw = v.as_str().unwrap_or_default();
                    let val = resolve_template_refs(
                        broker,
                        raw,
                        caller,
                        capability_token,
                        auth_id,
                        &mut secrets,
                    )
                    .await?;
                    resolved_headers.push((k.clone(), val));
                }
            }
            let resolved_body = match args.get("body").and_then(|v| v.as_str()) {
                Some(b) => Some(
                    resolve_template_refs(
                        broker,
                        b,
                        caller,
                        capability_token,
                        auth_id,
                        &mut secrets,
                    )
                    .await?,
                ),
                None => None,
            };
            let client = reqwest::Client::builder()
                .user_agent("password-manager-mcp/0.4.0")
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(15))
                .build()
                .map_err(|e| format!("http client error: {e}"))?;
            let req_method = reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|_| format!("invalid HTTP method: {method}"))?;
            let mut req = client.request(req_method, url);
            for (k, v) in resolved_headers {
                req = req.header(k, v);
            }
            if let Some(b) = resolved_body {
                req = req.body(b);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("request failed: {e}"))?;
            let status = resp.status().as_u16();
            let mut text = resp.text().await.unwrap_or_default();
            for s in &secrets {
                if s.len() >= 4 {
                    text = text.replace(s, "[REDACTED]");
                }
            }
            if text.len() > 16384 {
                text.truncate(16384);
                text.push_str("...[truncated]");
            }
            Ok(json!({ "status": status, "host": host, "body": text }))
        }
        "pm_write_env_file" => {
            let path_str = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'path'".to_string())?;
            let entries = args
                .get("entries")
                .and_then(|v| v.as_object())
                .ok_or_else(|| "missing required argument 'entries'".to_string())?;
            let mut out = String::new();
            let mut count = 0usize;
            for (k, v) in entries {
                if k.is_empty()
                    || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    || k.contains('\n')
                {
                    return Err(format!("invalid env var name: '{k}'"));
                }
                let raw = v.as_str().unwrap_or_default();
                let resolved = if raw.starts_with("op://")
                    || raw.starts_with("pm://")
                    || raw.starts_with("bw://")
                {
                    resolve_op_uri_with_auth(
                        broker,
                        raw,
                        caller,
                        AccessMode::BlindInject,
                        capability_token,
                        auth_id,
                    )
                    .await?
                } else {
                    raw.to_string()
                };
                if resolved.contains('\n') || resolved.contains('\r') {
                    return Err(format!("value for '{k}' contains newline"));
                }
                out.push_str(&format!("{k}={resolved}\n"));
                count += 1;
            }
            let dest = std::path::Path::new(path_str);
            let tmp = dest.with_file_name(format!(
                ".{}.tmp-{}",
                dest.file_name().and_then(|n| n.to_str()).unwrap_or("env"),
                uuid::Uuid::new_v4()
            ));
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)
                    .map_err(|e| format!("failed to open temp file: {e}"))?;
                f.write_all(out.as_bytes())
                    .map_err(|e| format!("failed to write env file: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("failed to sync env file: {e}"))?;
            }
            #[cfg(not(unix))]
            std::fs::write(&tmp, out.as_bytes())
                .map_err(|e| format!("failed to write env file: {e}"))?;
            std::fs::rename(&tmp, dest).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("failed to move env file into place: {e}")
            })?;
            Ok(json!({ "written": true, "path": path_str, "entries": count, "mode": "0600" }))
        }
        "op_status" | "pm_status" => {
            authorize_tool(
                broker,
                caller,
                "op_status",
                None,
                None,
                None,
                None,
                vec![],
                AccessMode::Metadata,
                capability_token,
                auth_id,
            )
            .await?;
            Ok(serde_json::to_value(broker.status().await).unwrap())
        }
        "op_list_vaults" | "pm_list_vaults" => {
            authorize_tool(
                broker,
                caller,
                "op_list_vaults",
                None,
                None,
                None,
                None,
                vec![],
                AccessMode::Metadata,
                capability_token,
                auth_id,
            )
            .await?;
            let vaults: Vec<_> = broker
                .list_vaults()
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|v| vault_allowed_by_identity(auth_id, &v.name, &v.uuid))
                .collect();
            Ok(serde_json::to_value(vaults).unwrap())
        }
        "op_list_items" | "pm_list_items" => {
            authorize_tool(
                broker,
                caller,
                "op_list_items",
                vault.map(str::to_string),
                None,
                None,
                category.map(str::to_string),
                tag.map(|t| vec![t.to_string()]).unwrap_or_default(),
                AccessMode::Metadata,
                capability_token,
                auth_id,
            )
            .await?;
            let items = broker
                .list_items_filtered(vault, category, tag)
                .await
                .map_err(|e| e.to_string())?;
            // Strict pagination args: negative/fractional values are tool errors, not absences.
            let parse_page = |key: &str| -> std::result::Result<Option<u64>, String> {
                match args.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(v) if v.is_u64() => Ok(v.as_u64()),
                    Some(_) => Err(format!("'{key}' must be a non-negative integer")),
                }
            };
            let offset_req = parse_page("offset")?;
            let limit_req = parse_page("limit")?;
            let paginated = offset_req.is_some() || limit_req.is_some();
            let offset = offset_req.unwrap_or(0) as usize;
            // Schema-documented default page size when paginating without an explicit limit.
            let limit = limit_req.map(|v| v.min(1000) as usize);
            let mut summaries = Vec::new();
            for it in &items {
                let vname = broker
                    .vault_name_for_uuid(&it.vault_uuid)
                    .await
                    .unwrap_or_default();
                if vault_allowed_by_identity(auth_id, &vname, &it.vault_uuid) {
                    summaries.push(item_summary(it));
                }
            }
            let total = summaries.len();
            let mut page: Vec<Value> = summaries
                .into_iter()
                .skip(offset)
                .take(if paginated {
                    limit.unwrap_or(200)
                } else {
                    usize::MAX
                })
                .collect();
            if paginated {
                Ok(json!({
                    "items": page,
                    "total": total,
                    "offset": offset,
                }))
            } else {
                let _ = &mut page;
                Ok(Value::Array(page))
            }
        }
        "op_search_items" | "pm_search_items" => {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'query'".to_string())?;
            authorize_tool(
                broker,
                caller,
                "op_search_items",
                vault.map(str::to_string),
                None,
                None,
                category.map(str::to_string),
                tag.map(|t| vec![t.to_string()]).unwrap_or_default(),
                AccessMode::Metadata,
                capability_token,
                auth_id,
            )
            .await?;
            let items = broker
                .search_items_filtered(query, vault, category, tag)
                .await
                .map_err(|e| e.to_string())?;
            let mut summaries = Vec::new();
            for it in &items {
                let vname = broker
                    .vault_name_for_uuid(&it.vault_uuid)
                    .await
                    .unwrap_or_default();
                if vault_allowed_by_identity(auth_id, &vname, &it.vault_uuid) {
                    summaries.push(item_summary(it));
                }
            }
            Ok(Value::Array(summaries))
        }
        "op_get_item" => {
            let item_id = args
                .get("item")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'item'".to_string())?;
            let reveal = args
                .get("reveal")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mode = if reveal {
                AccessMode::RawReveal
            } else {
                AccessMode::Metadata
            };
            // Pre-check token scope before resolving item to avoid existence oracle
            check_auth_scope(auth_id, vault, mode)?;
            let mut item = broker
                .get_item(item_id, vault)
                .await
                .map_err(|e| e.to_string())?;
            let resolved_vault = broker
                .vault_name_for_uuid(&item.vault_uuid)
                .await
                .or_else(|| vault.map(str::to_string));
            authorize_tool(
                broker,
                caller,
                "op_get_item",
                resolved_vault,
                Some(item.title.clone()),
                None,
                Some(item.category_uuid.clone()),
                item_tags(&item),
                mode,
                capability_token,
                auth_id,
            )
            .await?;
            if !reveal {
                redact_concealed(&mut item.details);
            }
            Ok(serde_json::to_value(item).unwrap())
        }
        "op_read_field" => {
            let item_id = args
                .get("item")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'item'".to_string())?;
            let field_name = args
                .get("field")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'field'".to_string())?;
            check_auth_scope(auth_id, vault, AccessMode::ReadField)?;
            let item = broker
                .get_item(item_id, vault)
                .await
                .map_err(|e| e.to_string())?;
            let resolved_vault = broker
                .vault_name_for_uuid(&item.vault_uuid)
                .await
                .or_else(|| vault.map(str::to_string));
            authorize_tool(
                broker,
                caller,
                "op_read_field",
                resolved_vault,
                Some(item.title.clone()),
                Some(field_name.to_string()),
                Some(item.category_uuid.clone()),
                item_tags(&item),
                AccessMode::ReadField,
                capability_token,
                auth_id,
            )
            .await?;
            let val = extract_field(&item, field_name).ok_or_else(|| {
                format!("field '{field_name}' not found on item '{}'", item.title)
            })?;
            Ok(json!({
                "item": item.title,
                "uuid": item.uuid,
                "field": field_name,
                "value": val
            }))
        }
        "op_get_otp" => {
            let item_id = args
                .get("item")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'item'".to_string())?;
            check_auth_scope(auth_id, vault, AccessMode::ReadField)?;
            let item = broker
                .get_item(item_id, vault)
                .await
                .map_err(|e| e.to_string())?;
            let resolved_vault = broker
                .vault_name_for_uuid(&item.vault_uuid)
                .await
                .or_else(|| vault.map(str::to_string));
            authorize_tool(
                broker,
                caller,
                "op_get_otp",
                resolved_vault,
                Some(item.title.clone()),
                Some("otp".into()),
                Some(item.category_uuid.clone()),
                item_tags(&item),
                AccessMode::ReadField,
                capability_token,
                auth_id,
            )
            .await?;
            let otp = generate_totp_for_item(&item).map_err(|e| e.to_string())?;
            Ok(json!({
                "item": item.title,
                "uuid": item.uuid,
                "otp": otp
            }))
        }
        "op_get_note" => {
            let item_id = args
                .get("item")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'item'".to_string())?;
            check_auth_scope(auth_id, vault, AccessMode::ReadField)?;
            let item = broker
                .get_item(item_id, vault)
                .await
                .map_err(|e| e.to_string())?;
            let resolved_vault = broker
                .vault_name_for_uuid(&item.vault_uuid)
                .await
                .or_else(|| vault.map(str::to_string));
            authorize_tool(
                broker,
                caller,
                "op_get_note",
                resolved_vault,
                Some(item.title.clone()),
                Some("notesPlain".into()),
                Some(item.category_uuid.clone()),
                item_tags(&item),
                AccessMode::ReadField,
                capability_token,
                auth_id,
            )
            .await?;
            let note = extract_note(&item)
                .ok_or_else(|| format!("no notes found on item '{}'", item.title))?;
            Ok(json!({
                "item": item.title,
                "uuid": item.uuid,
                "categoryUuid": item.category_uuid,
                "tags": item_tags(&item),
                "notes": note
            }))
        }
        "pm_health_report" => {
            authorize_tool(
                broker,
                caller,
                "op_health_report",
                None,
                None,
                None,
                None,
                vec![],
                AccessMode::ReadField,
                capability_token,
                auth_id,
            )
            .await?;
            let items = broker.list_items(None).await.map_err(|e| e.to_string())?;
            // Identity vault scope applies: filter BEFORE scanning so scoped tokens only
            // see health findings (titles, reuse correlations, ages) for their own vaults.
            let mut scoped = Vec::new();
            for it in &items {
                let vname = broker
                    .vault_name_for_uuid(&it.vault_uuid)
                    .await
                    .unwrap_or_default();
                if vault_allowed_by_identity(auth_id, &vname, &it.vault_uuid) {
                    scoped.push(it.clone());
                }
            }
            let report = crate::broker::health_report(&scoped);
            Ok(json!({
                "scanned": scoped.len(),
                "findings": report,
            }))
        }
        "op_ssh_sign" => {
            use base64::Engine as _;
            let item_id = args
                .get("item")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'item'".to_string())?;
            let vault = args.get("vault").and_then(|v| v.as_str());
            let data_b64 = args
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'data'".to_string())?;
            let use_512 = args
                .get("rsa_sha2_512")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let data = base64::engine::general_purpose::STANDARD
                .decode(data_b64.trim())
                .map_err(|e| format!("invalid base64 in 'data': {e}"))?;
            let item_obj = broker
                .get_item_scoped(item_id, vault, auth_identity_vaults(auth_id))
                .await
                .map_err(|e| e.to_string())?;
            let pub_pem = extract_field(&item_obj, "public_key")
                .ok_or_else(|| "item has no public_key field".to_string())?;
            let blob = crate::sshagent::public_key_blob(&pub_pem)
                .ok_or_else(|| "item public_key is not a supported SSH public key".to_string())?;
            let flags = if use_512 {
                crate::sshagent::SSH_AGENT_RSA_SHA2_512
            } else {
                crate::sshagent::SSH_AGENT_RSA_SHA2_256
            };
            let sig = crate::sshagent::sign_identity(
                broker,
                caller,
                capability_token,
                &blob,
                &data,
                flags,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(json!({
                "item": item_obj.title,
                "uuid": item_obj.uuid,
                "algorithm": crate::sshagent::identity_algorithm(&pub_pem).unwrap_or("unknown"),
                "signature_blob": base64::engine::general_purpose::STANDARD.encode(&sig),
            }))
        }
        "op_get_ssh_key" => {
            let item_id = args
                .get("item")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'item'".to_string())?;
            let include_private = args
                .get("include_private")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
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
            check_auth_scope(auth_id, vault, mode)?;
            let item = broker
                .get_item(item_id, vault)
                .await
                .map_err(|e| e.to_string())?;
            let resolved_vault = broker
                .vault_name_for_uuid(&item.vault_uuid)
                .await
                .or_else(|| vault.map(str::to_string));
            authorize_tool(
                broker,
                caller,
                "op_get_ssh_key",
                resolved_vault,
                Some(item.title.clone()),
                Some(field_name.into()),
                Some(item.category_uuid.clone()),
                item_tags(&item),
                mode,
                capability_token,
                auth_id,
            )
            .await?;
            Ok(extract_ssh_key_info(&item, include_private))
        }
        "op_list_leases" => {
            authorize_tool(
                broker,
                caller,
                "op_list_leases",
                None,
                None,
                None,
                None,
                vec![],
                AccessMode::Admin,
                capability_token,
                auth_id,
            )
            .await?;
            Ok(serde_json::to_value(broker.policy().list_leases().await).unwrap())
        }
        "op_revoke_leases" => {
            authorize_tool(
                broker,
                caller,
                "op_revoke_leases",
                None,
                None,
                None,
                None,
                vec![],
                AccessMode::Admin,
                capability_token,
                auth_id,
            )
            .await?;
            if let Some(id) = args.get("id").and_then(|v| v.as_str()) {
                let removed = broker.policy().revoke_lease(id).await;
                Ok(json!({ "revoked": removed, "id": id }))
            } else {
                let count = broker.policy().revoke_all_leases().await;
                Ok(json!({ "revoked_all": count }))
            }
        }
        "op_audit_tail" => {
            authorize_tool(
                broker,
                caller,
                "op_audit_tail",
                None,
                None,
                None,
                None,
                vec![],
                AccessMode::Admin,
                capability_token,
                auth_id,
            )
            .await?;
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .min(200) as usize;
            Ok(serde_json::to_value(broker.policy().audit_tail(limit)).unwrap())
        }
        "op_create_item" => {
            let vault_name =
                vault.ok_or_else(|| "missing required argument 'vault'".to_string())?;
            let title = args
                .get("title")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'title'".to_string())?;
            let category = args
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("102");
            let notes = args
                .get("notes")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let tags: Vec<String> = args
                .get("tags")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| e.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let mut fields = Vec::new();
            if let Some(arr) = args.get("fields").and_then(|v| v.as_array()) {
                for f in arr {
                    let id = f
                        .get("id")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "field missing 'id'".to_string())?
                        .to_string();
                    let label = f
                        .get("label")
                        .and_then(|v| v.as_str())
                        .unwrap_or(&id)
                        .to_string();
                    let value = f
                        .get("value")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "field missing 'value'".to_string())?
                        .to_string();
                    let concealed = f.get("concealed").and_then(|v| v.as_bool()).unwrap_or(true);
                    fields.push(NewFieldSpec {
                        id,
                        label,
                        value,
                        concealed,
                    });
                }
            }
            authorize_tool(
                broker,
                caller,
                "op_create_item",
                Some(vault_name.to_string()),
                Some(title.to_string()),
                None,
                Some(category.to_string()),
                tags.clone(),
                AccessMode::Write,
                capability_token,
                auth_id,
            )
            .await?;
            let created = broker
                .create_item(vault_name, title, category, fields, notes, tags)
                .await
                .map_err(|e| e.to_string())?;
            Ok(item_summary(&created))
        }
        "op_rotate_field" => {
            let item_id = args
                .get("item")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'item'".to_string())?;
            let field_name = args
                .get("field")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'field'".to_string())?;
            let new_val = args
                .get("value")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(32) as usize;
            check_auth_scope(auth_id, vault, AccessMode::Write)?;
            let existing = broker
                .get_item(item_id, vault)
                .await
                .map_err(|e| e.to_string())?;
            let resolved_vault = broker
                .vault_name_for_uuid(&existing.vault_uuid)
                .await
                .or_else(|| vault.map(str::to_string));
            authorize_tool(
                broker,
                caller,
                "op_rotate_field",
                resolved_vault,
                Some(existing.title.clone()),
                Some(field_name.to_string()),
                Some(existing.category_uuid.clone()),
                item_tags(&existing),
                AccessMode::Write,
                capability_token,
                auth_id,
            )
            .await?;
            let (updated, _) = broker
                .rotate_field(item_id, vault, field_name, new_val, length)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "rotated": true,
                "uuid": updated.uuid,
                "title": updated.title,
                "field": field_name,
            }))
        }
        "op_lock" | "pm_lock" => {
            authorize_tool(
                broker,
                caller,
                "op_lock",
                None,
                None,
                None,
                None,
                vec![],
                AccessMode::Admin,
                capability_token,
                auth_id,
            )
            .await?;
            broker.lock_by(caller).await;
            Ok(json!({ "locked": true }))
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

pub fn item_summary(it: &DecryptedItem) -> Value {
    let mut obj = json!({
        "uuid": it.uuid,
        "vaultUuid": it.vault_uuid,
        "categoryUuid": it.category_uuid,
        "title": it.title,
        "overview": it.overview,
    });
    if let Some(m) = obj.as_object_mut() {
        if let Some(ref acct) = it.account {
            m.insert("account".into(), json!(acct));
        }
        if let Some(ref prov) = it.provider {
            m.insert("provider".into(), json!(prov));
        }
    }
    obj
}

pub fn extract_note(item: &DecryptedItem) -> Option<String> {
    item.details
        .get("notesPlain")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

pub fn extract_ssh_key_info(item: &DecryptedItem, include_private: bool) -> Value {
    let public_key =
        extract_field(item, "public_key").or_else(|| extract_field(item, "public key"));
    let fingerprint = extract_field(item, "fingerprint");
    let key_type = extract_field(item, "key_type").or_else(|| extract_field(item, "key type"));
    let mut out = json!({
        "item": item.title,
        "uuid": item.uuid,
        "categoryUuid": item.category_uuid,
        "public_key": public_key,
        "fingerprint": fingerprint,
        "key_type": key_type,
    });
    if include_private {
        let private_key =
            extract_field(item, "private_key").or_else(|| extract_field(item, "private key"));
        if let Some(obj) = out.as_object_mut() {
            obj.insert("private_key".into(), json!(private_key));
        }
    }
    out
}

fn is_concealed_field(field: &Value) -> bool {
    let type_secret = field.get("type").and_then(|t| t.as_str()).is_some_and(|t| {
        t.eq_ignore_ascii_case("CONCEALED")
            || t.eq_ignore_ascii_case("P")
            || t.eq_ignore_ascii_case("OTP")
            || t.eq_ignore_ascii_case("ONE_TIME_PASSWORD")
    });
    let kind_secret = field.get("k").and_then(|k| k.as_str()).is_some_and(|k| {
        k.eq_ignore_ascii_case("concealed")
            || k.eq_ignore_ascii_case("password")
            || k.eq_ignore_ascii_case("otp")
    });
    let designation_secret = field
        .get("designation")
        .and_then(|d| d.as_str())
        .is_some_and(|d| d.eq_ignore_ascii_case("PASSWORD"));
    type_secret || kind_secret || designation_secret
}

fn redact_field_array(fields: &mut [Value]) {
    for field in fields.iter_mut() {
        if is_concealed_field(field)
            && let Some(obj) = field.as_object_mut()
        {
            if obj.contains_key("value") {
                obj.insert("value".into(), Value::String("[REDACTED]".into()));
            }
            if obj.contains_key("v") {
                obj.insert("v".into(), Value::String("[REDACTED]".into()));
            }
        }
    }
}

/// Redact all concealed/password/OTP fields in top-level `details.fields[]`, `details.sections[].fields[]`,
/// `details.passwordHistory[]`, and `details.notesPlain` across both modern `op` and native B5 item schemas.
pub fn redact_concealed(details: &mut Value) {
    if let Some(fields) = details.get_mut("fields").and_then(|f| f.as_array_mut()) {
        redact_field_array(fields);
    }
    if let Some(sections) = details.get_mut("sections").and_then(|s| s.as_array_mut()) {
        for section in sections.iter_mut() {
            if let Some(fields) = section.get_mut("fields").and_then(|f| f.as_array_mut()) {
                redact_field_array(fields);
            }
        }
    }
    if let Some(history) = details
        .get_mut("passwordHistory")
        .and_then(|h| h.as_array_mut())
    {
        for entry in history.iter_mut() {
            if let Some(obj) = entry.as_object_mut()
                && obj.contains_key("value")
            {
                obj.insert("value".into(), Value::String("[REDACTED]".into()));
            }
        }
    }
    if let Some(obj) = details.as_object_mut()
        && obj
            .get("notesPlain")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
    {
        obj.insert("notesPlain".into(), Value::String("[REDACTED]".into()));
    }
}

fn match_field_in_slice(fields: &[Value], field_name: &str) -> Option<String> {
    for f in fields {
        let matched = ["id", "label", "name", "t", "n", "designation"]
            .iter()
            .any(|key| {
                f.get(*key)
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case(field_name))
            });
        if matched {
            return f.get("value").or_else(|| f.get("v")).and_then(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            });
        }
    }
    None
}

/// Extract a field value from top-level `details.fields[]` or `details.sections[].fields[]`
/// across both modern `op` (`id`/`label`/`value`) and native B5 (`n`/`t`/`name`/`designation`/`v`) schemas.
pub fn extract_field(item: &DecryptedItem, field_name: &str) -> Option<String> {
    if let Some(fields) = item.details.get("fields").and_then(|f| f.as_array())
        && let Some(val) = match_field_in_slice(fields, field_name)
    {
        return Some(val);
    }
    if let Some(sections) = item.details.get("sections").and_then(|s| s.as_array()) {
        for section in sections {
            if let Some(fields) = section.get("fields").and_then(|f| f.as_array())
                && let Some(val) = match_field_in_slice(fields, field_name)
            {
                return Some(val);
            }
        }
    }
    None
}

/// Resolve an `op://<vault>/<item>/<field>` secret reference against the broker, enforcing policy.
pub async fn resolve_op_uri(broker: &VaultBroker, uri: &str) -> Result<String, String> {
    resolve_op_uri_with_context(broker, uri, "cli-run", AccessMode::BlindInject, None).await
}

pub async fn resolve_op_uri_with_context(
    broker: &VaultBroker,
    uri: &str,
    caller: &str,
    mode: AccessMode,
    capability_token: Option<&str>,
) -> Result<String, String> {
    resolve_op_uri_with_auth(broker, uri, caller, mode, capability_token, None).await
}

async fn resolve_template_refs(
    broker: &VaultBroker,
    input: &str,
    caller: &str,
    capability_token: Option<&str>,
    auth_id: Option<&AuthIdentity>,
    collected_secrets: &mut Vec<String>,
) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let expr = after_open[..end].trim();
        if expr.starts_with("op://") || expr.starts_with("pm://") || expr.starts_with("bw://") {
            let secret = resolve_op_uri_with_auth(
                broker,
                expr,
                caller,
                AccessMode::BlindInject,
                capability_token,
                auth_id,
            )
            .await?;
            collected_secrets.push(secret.clone());
            out.push_str(&secret);
        } else {
            out.push_str("{{");
            out.push_str(expr);
            out.push_str("}}");
        }
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

pub async fn resolve_op_uri_with_auth(
    broker: &VaultBroker,
    uri: &str,
    caller: &str,
    mode: AccessMode,
    capability_token: Option<&str>,
    auth_id: Option<&AuthIdentity>,
) -> Result<String, String> {
    let parsed = crate::accounts::SecretUri::parse(uri).map_err(|e| e.to_string())?;
    let vault = parsed.vault.as_str();
    let item_ref = parsed.item.as_str();
    let field = parsed.field.as_str();
    check_auth_scope(auth_id, Some(vault), mode)?;
    let item = broker
        .get_item(item_ref, Some(vault))
        .await
        .map_err(|e| e.to_string())?;
    let resolved_vault = broker
        .vault_name_for_uuid(&item.vault_uuid)
        .await
        .unwrap_or_else(|| vault.to_string());
    authorize_tool(
        broker,
        caller,
        "resolve_secret_uri",
        Some(resolved_vault),
        Some(item.title.clone()),
        Some(field.to_string()),
        Some(item.category_uuid.clone()),
        item_tags(&item),
        mode,
        capability_token,
        auth_id,
    )
    .await?;
    if parsed.is_otp_attribute() {
        return crate::otp::generate_totp_for_item(&item)
            .map(|o| o.code)
            .map_err(|e| e.to_string());
    }
    extract_field(&item, field).ok_or_else(|| {
        format!(
            "field '{field}' not found on item '{}' in vault '{vault}'",
            item.title
        )
    })
}

/// MCP `resources/list`: expose vaults as metadata-only resources (never secret values).
async fn list_resource_vaults(
    broker: &VaultBroker,
    caller: &str,
    capability_token: Option<&str>,
    auth_id: Option<&AuthIdentity>,
) -> std::result::Result<Value, String> {
    authorize_tool(
        broker,
        caller,
        "mcp_list_resources",
        None,
        None,
        None,
        None,
        vec![],
        AccessMode::Metadata,
        capability_token,
        auth_id,
    )
    .await?;
    let vaults = broker.list_vaults().await.map_err(|e| e.to_string())?;
    let mut resources = Vec::new();
    for v in vaults {
        if !vault_allowed_by_identity(auth_id, &v.name, &v.uuid) {
            continue;
        }
        resources.push(json!({
            "uri": format!("pm://{}", v.name),
            "name": v.name,
            "description": format!("Vault {} (metadata only; secrets via tools)", v.uuid),
            "mimeType": "application/json"
        }));
    }
    Ok(Value::Array(resources))
}

/// MCP `resources/read`: metadata-only contents for `pm://{vault}` and `pm://{vault}/{item}`.
async fn read_resource(
    broker: &VaultBroker,
    caller: &str,
    capability_token: Option<&str>,
    auth_id: Option<&AuthIdentity>,
    uri: &str,
) -> std::result::Result<Value, String> {
    let rest = uri.strip_prefix("pm://").ok_or_else(|| {
        format!(
            "unsupported resource uri '{uri}' (expected pm://{{vault}} or pm://{{vault}}/{{item}})"
        )
    })?;
    let (vault, item) = match rest.split_once('/') {
        Some((v, i)) => (v.to_string(), Some(i.to_string())),
        None => (rest.to_string(), None),
    };
    if vault.is_empty() {
        return Err(format!("invalid resource uri '{uri}'"));
    }
    if !vault_allowed_by_identity(auth_id, &vault, &vault) {
        return Err(format!(
            "resource '{vault}' is not accessible with this credential"
        ));
    }
    authorize_tool(
        broker,
        caller,
        "mcp_read_resource",
        Some(vault.clone()),
        item.clone(),
        None,
        None,
        vec![],
        AccessMode::Metadata,
        capability_token,
        auth_id,
    )
    .await?;
    match item {
        Some(item_ref) => {
            let it = broker
                .get_item_scoped(&item_ref, Some(&vault), auth_identity_vaults(auth_id))
                .await
                .map_err(|e| e.to_string())?;
            let summary = item_summary(&it);
            Ok(json!({
                "uri": uri,
                "mimeType": "application/json",
                "text": serde_json::to_string(&summary).unwrap_or_else(|_| "{}".into())
            }))
        }
        None => {
            let items = broker
                .list_items_filtered(Some(&vault), None, None)
                .await
                .map_err(|e| e.to_string())?;
            let summaries: Vec<Value> = items.iter().map(item_summary).collect();
            Ok(json!({
                "uri": uri,
                "mimeType": "application/json",
                "text": serde_json::to_string(&summaries).unwrap_or_else(|_| "[]".into())
            }))
        }
    }
}

/// Run the MCP server over newline-delimited JSON-RPC 2.0 on stdin/stdout (2 MiB line cap).
pub async fn run_stdio(
    broker: VaultBroker,
    caller: String,
    capability_token: Option<String>,
) -> std::io::Result<()> {
    const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut reader)
            .take((MAX_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_LINE_BYTES {
            let err = JsonRpcResponse::err(None, -32600, "Request line exceeds 2 MiB limit");
            let mut out = serde_json::to_string(&err).unwrap_or_default();
            out.push('\n');
            stdout.write_all(out.as_bytes()).await?;
            stdout.flush().await?;
            // Drain until next newline
            let mut discard = Vec::new();
            let _ = reader.read_until(b'\n', &mut discard).await;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => {
                handle_mcp_request_with_context(&broker, req, &caller, capability_token.as_deref())
                    .await
            }
            Err(e) => Some(JsonRpcResponse::err(
                None,
                -32700,
                format!("Parse error: {e}"),
            )),
        };
        if let Some(r) = resp {
            let mut out = serde_json::to_string(&r).unwrap_or_default();
            out.push('\n');
            stdout.write_all(out.as_bytes()).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}
