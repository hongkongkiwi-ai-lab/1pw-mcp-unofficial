# MCP Registry Submission

`server.json` at the repository root follows the MCP server manifest schema
(`https://cdn.jsdelivr.net/npm/@modelcontextprotocol/sdk@latest/schema/mcp-server.json`).

## Submitting to the official MCP registry

1. The manifest must be reachable over HTTPS. The GitHub Pages docs workflow already
   publishes it at:
   `https://hongkongkiwi-ai-lab.github.io/password-manager-mcp/server.json`
2. Submit it:
   ```bash
   curl -X POST https://registry.modelcontextprotocol.io/v0/servers \
     -H "Content-Type: application/json" \
     -d '{"server": {"url": "https://hongkongkiwi-ai-lab.github.io/password-manager-mcp/server.json"}}'
   ```
   The registry fetches the manifest and issues a challenge; re-POST with the returned
   verification token embedded if challenged.
3. Update `server.json` `version` on every release (kept in sync with Cargo.toml by the
   release checklist).

## crates.io

The `Publish` workflow runs `cargo publish --locked` on every GitHub Release when the
`CRATES_IO_TOKEN` repository secret is set (create a token at https://crates.io/settings/tokens
with the publish scope, then `gh secret set CRATES_IO_TOKEN`).
