use crate::broker::VaultBroker;
use crate::protocol::b5::DecryptedItem;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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

/// Handle a single MCP JSON-RPC 2.0 request. Returns `None` for notifications (no `id`).
pub async fn handle_mcp_request(
    broker: &VaultBroker,
    req: JsonRpcRequest,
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
        "initialize" => JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "1pw-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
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
            match dispatch_tool(broker, name, &args).await {
                Ok(val) => JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
                        }],
                        "isError": false
                    }),
                ),
                Err(msg) => JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": msg
                        }],
                        "isError": true
                    }),
                ),
            }
        }
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}")),
    };

    Some(resp)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "op_status",
            "description": "Check whether the self-hosted 1pw-mcp vault broker is unlocked, vault/item counts, and session TTL.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "op_list_vaults",
            "description": "List accessible decrypted vaults.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "op_list_items",
            "description": "List item summaries (UUID, vault, title, overview) without revealing concealed secrets.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "vault": { "type": "string", "description": "Optional vault UUID or name" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "op_search_items",
            "description": "Search decrypted items by title or overview metadata.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Case-insensitive search query" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_get_item",
            "description": "Get an item by UUID or title. Concealed fields and password history are redacted unless reveal=true.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": { "type": "string", "description": "Item UUID or exact title" },
                    "vault": { "type": "string", "description": "Optional vault UUID or name" },
                    "reveal": { "type": "boolean", "description": "Set true to include CONCEALED field values (default false)" }
                },
                "required": ["item"],
                "additionalProperties": false
            }
        },
        {
            "name": "op_read_field",
            "description": "Read a specific field value from an item by field id or label (searches top-level fields and sections).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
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
            "name": "op_lock",
            "description": "Immediately lock the broker and zeroize all keys and decrypted secrets from memory.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }
    ])
}

async fn dispatch_tool(broker: &VaultBroker, name: &str, args: &Value) -> Result<Value, String> {
    let vault = args.get("vault").and_then(|v| v.as_str());
    match name {
        "op_status" => serde_json::to_value(broker.status().await).map_err(|e| e.to_string()),
        "op_list_vaults" => {
            let vaults = broker.list_vaults().await.map_err(|e| e.to_string())?;
            serde_json::to_value(vaults).map_err(|e| e.to_string())
        }
        "op_list_items" => {
            let items = broker.list_items(vault).await.map_err(|e| e.to_string())?;
            let summaries: Vec<Value> = items.iter().map(item_summary).collect();
            Ok(Value::Array(summaries))
        }
        "op_search_items" => {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument 'query'".to_string())?;
            let items = broker
                .search_items(query, vault)
                .await
                .map_err(|e| e.to_string())?;
            let summaries: Vec<Value> = items.iter().map(item_summary).collect();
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
            let mut item = broker
                .get_item(item_id, vault)
                .await
                .map_err(|e| e.to_string())?;
            if !reveal {
                redact_concealed(&mut item.details);
            }
            serde_json::to_value(item).map_err(|e| e.to_string())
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
            let item = broker
                .get_item(item_id, vault)
                .await
                .map_err(|e| e.to_string())?;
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
        "op_lock" => {
            broker.lock().await;
            Ok(json!({ "locked": true }))
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

pub fn item_summary(it: &DecryptedItem) -> Value {
    json!({
        "uuid": it.uuid,
        "vaultUuid": it.vault_uuid,
        "categoryUuid": it.category_uuid,
        "title": it.title,
        "overview": it.overview,
    })
}

fn is_concealed_field(field: &Value) -> bool {
    let type_secret = field.get("type").and_then(|t| t.as_str()).is_some_and(|t| {
        t.eq_ignore_ascii_case("CONCEALED")
            || t.eq_ignore_ascii_case("P")
            || t.eq_ignore_ascii_case("PASSWORD")
    });
    let kind_secret = field
        .get("k")
        .and_then(|k| k.as_str())
        .is_some_and(|k| k.eq_ignore_ascii_case("CONCEALED") || k.eq_ignore_ascii_case("PASSWORD"));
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

/// Redact all concealed fields in top-level `details.fields[]`, `details.sections[].fields[]`,
/// and `details.passwordHistory[]` across both modern `op` and native B5 wire schemas.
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
}

fn match_field_in_slice(fields: &[Value], field_name: &str) -> Option<String> {
    for f in fields {
        let matched = ["id", "label", "name", "designation", "n", "t"]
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

/// Resolve an `op://<vault>/<item>/<field>` secret reference against the broker.
pub async fn resolve_op_uri(broker: &VaultBroker, uri: &str) -> Result<String, String> {
    let rest = uri
        .strip_prefix("op://")
        .ok_or_else(|| format!("invalid op:// reference: {uri}"))?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(format!(
            "invalid op:// reference '{uri}': expected op://<vault>/<item>/<field>"
        ));
    }
    let (vault, item_ref, field) = (parts[0], parts[1], parts[2]);
    let item = broker
        .get_item(item_ref, Some(vault))
        .await
        .map_err(|e| e.to_string())?;
    extract_field(&item, field).ok_or_else(|| {
        format!(
            "field '{field}' not found on item '{}' in vault '{vault}'",
            item.title
        )
    })
}

/// Run the MCP server over newline-delimited JSON-RPC 2.0 on stdin/stdout.
pub async fn run_stdio(broker: VaultBroker) -> std::io::Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut lines = stdin.lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => handle_mcp_request(&broker, req).await,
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
