use crate::error::{OpError, Result};
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Target endpoint for connecting to a running `password-manager-mcp serve` daemon.
#[derive(Clone, Debug)]
pub enum DaemonEndpoint {
    Http(String),
    #[cfg(unix)]
    UnixSocket(String),
}

impl DaemonEndpoint {
    /// Parse an endpoint string:
    /// - `unix:///path/to/broker.sock` or `/path/to/broker.sock` -> Unix Domain Socket (on Unix)
    /// - `http://...` or `https://...` -> HTTP(S)
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(OpError::Protocol("daemon endpoint cannot be empty".into()));
        }
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                return Ok(Self::UnixSocket(rest.to_string()));
            }
            #[cfg(not(unix))]
            {
                let _ = rest;
                return Err(OpError::Protocol(
                    "Unix domain sockets are only supported on Unix platforms".into(),
                ));
            }
        }
        if trimmed.starts_with('/') {
            #[cfg(unix)]
            {
                return Ok(Self::UnixSocket(trimmed.to_string()));
            }
            #[cfg(not(unix))]
            {
                return Err(OpError::Protocol(
                    "Unix domain sockets are only supported on Unix platforms".into(),
                ));
            }
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            return Ok(Self::Http(trimmed.trim_end_matches('/').to_string()));
        }
        Err(OpError::Protocol(format!(
            "unsupported daemon endpoint '{trimmed}' (expected http://..., https://..., unix:///..., or /path/to/sock)"
        )))
    }
}

/// Client for talking to an already-running `password-manager-mcp serve` daemon over HTTP or Unix Domain Socket.
/// Enables true cross-agent session leases across Claude Desktop, Cursor, T3 Code, and CLI subshells.
#[derive(Clone)]
pub struct DaemonClient {
    endpoint: DaemonEndpoint,
    api_token: Option<String>,
    lease_token: Option<String>,
    caller: String,
    http: reqwest::Client,
}

impl DaemonClient {
    pub fn new(
        endpoint_str: &str,
        api_token: Option<String>,
        lease_token: Option<String>,
        caller: impl Into<String>,
    ) -> Result<Self> {
        let endpoint = DaemonEndpoint::parse(endpoint_str)?;
        let http = reqwest::Client::builder()
            .user_agent("password-manager-mcp-client/0.4.0")
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| OpError::Protocol(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            endpoint,
            api_token: api_token.filter(|s| !s.is_empty()),
            lease_token: lease_token.filter(|s| !s.is_empty()),
            caller: caller.into(),
            http,
        })
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        let (status, body) = self.request("GET", path, None).await?;
        parse_json_response(status, &body)
    }

    pub async fn post_json(&self, path: &str, payload: &Value) -> Result<Value> {
        let body = serde_json::to_vec(payload)?;
        let (status, resp_body) = self.request("POST", path, Some(&body)).await?;
        parse_json_response(status, &resp_body)
    }

    /// Forward a single MCP JSON-RPC 2.0 request to `POST /mcp`.
    /// Returns `Ok(None)` for HTTP 202 Accepted (notifications with no response).
    pub async fn post_mcp_raw(&self, payload: &[u8]) -> Result<Option<String>> {
        let (status, resp_body) = self.request("POST", "/mcp", Some(payload)).await?;
        if status == 202 || resp_body.is_empty() {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(OpError::Protocol(format!(
                "daemon /mcp returned HTTP {status}: {}",
                String::from_utf8_lossy(&resp_body)
            )));
        }
        Ok(Some(String::from_utf8_lossy(&resp_body).trim().to_string()))
    }

    /// Resolve an `op://<vault>/<item>/<field>` reference against the running daemon using `BlindInject` mode.
    pub async fn resolve_op_uri(&self, uri: &str) -> Result<String> {
        let rest = uri
            .strip_prefix("op://")
            .ok_or_else(|| OpError::Protocol(format!("invalid op:// reference: {uri}")))?;
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(OpError::Protocol(format!(
                "invalid op:// reference '{uri}': expected op://<vault>/<item>/<field>"
            )));
        }
        let resp = self
            .post_json("/api/v1/inject/resolve", &serde_json::json!({ "uri": uri }))
            .await?;
        resp.get("value")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| OpError::Protocol(format!("daemon returned no value for {uri}")))
    }

    /// Run a newline-delimited MCP JSON-RPC 2.0 stdio proxy forwarding every line to the daemon's `POST /mcp`.
    pub async fn run_mcp_stdio_proxy(&self) -> std::io::Result<()> {
        let stdin = BufReader::new(tokio::io::stdin());
        let mut stdout = tokio::io::stdout();
        let mut lines = stdin.lines();

        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match self.post_mcp_raw(trimmed.as_bytes()).await {
                Ok(Some(resp)) => {
                    stdout.write_all(resp.as_bytes()).await?;
                    stdout.write_all(b"\n").await?;
                    stdout.flush().await?;
                }
                Ok(None) => {}
                Err(e) => {
                    let err_resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32000, "message": format!("daemon proxy error: {e}") }
                    });
                    let s = serde_json::to_string(&err_resp).unwrap_or_default();
                    stdout.write_all(s.as_bytes()).await?;
                    stdout.write_all(b"\n").await?;
                    stdout.flush().await?;
                }
            }
        }
        Ok(())
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>)> {
        match &self.endpoint {
            DaemonEndpoint::Http(base) => self.request_http(base, method, path, body).await,
            #[cfg(unix)]
            DaemonEndpoint::UnixSocket(sock) => self.request_uds(sock, method, path, body).await,
        }
    }

    async fn request_http(
        &self,
        base: &str,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>)> {
        let url = format!("{base}{path}");
        let m = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| OpError::Protocol(format!("invalid HTTP method: {e}")))?;
        let mut req = self.http.request(m, &url);
        if let Some(ref tok) = self.api_token {
            req = req.bearer_auth(tok);
        }
        if let Some(ref lease) = self.lease_token {
            req = req.header("X-OP1-Lease", lease);
        }
        if !self.caller.is_empty() {
            req = req.header("X-OP1-Caller", &self.caller);
        }
        if let Some(b) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(b.to_vec());
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await?.to_vec();
        Ok((status, bytes))
    }

    #[cfg(unix)]
    async fn request_uds(
        &self,
        sock_path: &str,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>)> {
        use tokio::io::AsyncReadExt;
        use tokio::net::UnixStream;

        let has_crlf = |s: &str| s.contains(['\r', '\n', '\0']);
        if has_crlf(method)
            || has_crlf(path)
            || has_crlf(&self.caller)
            || self.api_token.as_deref().is_some_and(has_crlf)
            || self.lease_token.as_deref().is_some_and(has_crlf)
        {
            return Err(OpError::Protocol(
                "invalid CR/LF/NUL byte in UDS HTTP request header or path".into(),
            ));
        }

        let mut stream = UnixStream::connect(sock_path).await.map_err(|e| {
            OpError::Protocol(format!(
                "failed to connect to Unix socket '{sock_path}': {e}"
            ))
        })?;

        let body_bytes = body.unwrap_or(&[]);
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: password-manager-mcp-client/0.4.0\r\nConnection: close\r\n"
        );
        if let Some(ref tok) = self.api_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(ref lease) = self.lease_token {
            req.push_str(&format!("X-OP1-Lease: {lease}\r\n"));
        }
        if !self.caller.is_empty() {
            req.push_str(&format!("X-OP1-Caller: {}\r\n", self.caller));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await?;
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await?;
        }
        stream.flush().await?;

        const MAX_UDS_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
        let mut raw = Vec::new();
        stream
            .take(MAX_UDS_RESPONSE_BYTES + 1)
            .read_to_end(&mut raw)
            .await?;
        if raw.len() as u64 > MAX_UDS_RESPONSE_BYTES {
            return Err(OpError::Protocol(
                "UDS daemon response exceeded 16 MiB limit".into(),
            ));
        }
        parse_http1_response(&raw)
    }
}

fn parse_json_response(status: u16, body: &[u8]) -> Result<Value> {
    if (200..300).contains(&status) {
        if body.is_empty() {
            return Ok(serde_json::json!({}));
        }
        return serde_json::from_slice(body)
            .map_err(|e| OpError::Protocol(format!("invalid JSON from daemon: {e}")));
    }
    let msg = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_string());
    match status {
        401 | 403 => Err(OpError::Unauthorized(msg)),
        404 => Err(OpError::NotFound(msg)),
        423 => Err(OpError::Locked),
        _ => Err(OpError::Protocol(format!("daemon HTTP {status}: {msg}"))),
    }
}

#[cfg(unix)]
fn parse_http1_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| OpError::Protocol("malformed HTTP response from Unix socket".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| OpError::Protocol("non-UTF8 HTTP headers from Unix socket".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| OpError::Protocol("missing HTTP status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| OpError::Protocol(format!("invalid HTTP status line: {status_line}")))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    let body_raw = &raw[split + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok((status, body))
}

#[cfg(unix)]
fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| OpError::Protocol("malformed chunked HTTP body".into()))?;
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|_| OpError::Protocol("invalid chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| OpError::Protocol(format!("invalid hex chunk size '{size_str}'")))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err(OpError::Protocol("truncated chunked HTTP body".into()));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_and_uds_endpoints() {
        assert!(matches!(
            DaemonEndpoint::parse("http://127.0.0.1:8787/").unwrap(),
            DaemonEndpoint::Http(ref s) if s == "http://127.0.0.1:8787"
        ));
        #[cfg(unix)]
        {
            assert!(matches!(
                DaemonEndpoint::parse("unix:///tmp/1pw.sock").unwrap(),
                DaemonEndpoint::UnixSocket(ref s) if s == "/tmp/1pw.sock"
            ));
            assert!(matches!(
                DaemonEndpoint::parse("/tmp/1pw.sock").unwrap(),
                DaemonEndpoint::UnixSocket(ref s) if s == "/tmp/1pw.sock"
            ));
        }
        assert!(DaemonEndpoint::parse("ftp://bad").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn decodes_chunked_http_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"ok\": \r\n5\r\ntrue}\r\n0\r\n\r\n";
        let (status, body) = parse_http1_response(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{\"ok\": true}");
    }
}
