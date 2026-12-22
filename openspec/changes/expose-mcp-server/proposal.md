# Proposal: expose-mcp-server

## Why

AI coding agents increasingly consume local tools natively through the Model
Context Protocol (MCP) rather than shelling out to CLI commands. Exposing
`mitmproxy-cli` as an MCP server lets MCP-compatible clients (such as desktop
assistants, IDE agents, and multi-agent orchestrators) inspect live HTTP/HTTPS
traffic directly with typed schemas and built-in context-window safeguards,
without requiring custom shell wrappers.

## What Changes

- Add an `mcp` subcommand (`mitmproxy-cli mcp`) implemented on top of the
  official Python MCP SDK (`mcp`), acting as a thin typed adapter over the
  existing `ApiClient` (reusing `--socket`, `--url`, `--token`, `--timeout`,
  and `MITMPROXY_CLI_*` environment variables).
- Support `stdio` transport by default (with `stdout` strictly reserved for
  JSON-RPC frames and diagnostics on `stderr`) and an optional `streamable-http`
  transport defaulting to loopback `127.0.0.1`.
- Expose typed, read-only MCP tools (`get_status`, `list_flows`, `get_flow`,
  `get_flow_body`) and complementary read-only MCP resources
  (`mitmproxy://status`, `mitmproxy://flows/{flow_id}`) that enforce bounded
  body/message sizes and safe binary handling.
- Map `ApiClient` and HTTP API failures into structured MCP tool errors so the
  server stays alive and gives agents actionable diagnostics without leaking
  tokens or secrets.
- Add `mcp` to the `mitmproxy-cli` dependency list and update the `commands`
  manifest, README, and architecture documentation.

## Capabilities

### New Capabilities

- `mcp-server`: MCP server interface adapting the local mitmproxy agent API
  into typed, context-safe tools and resources over `stdio` and
  `streamable-http`.

### Modified Capabilities

- `agent-cli`: Add `mcp` to the documented and self-discovered CLI command set.

## Impact

- New dependency: official Python `mcp` SDK in `pyproject.toml` and `uv.lock`.
- New module package `src/mitmproxy_cli/mcp/` (server wiring, typed tool/resource
  definitions, error mapping) plus `mcp` command registration in
  `src/mitmproxy_cli/cli/main.py`.
- Existing `agent-api` addon endpoints remain unchanged; the MCP server works
  identically across `mitmproxy` (TUI), `mitmweb`, and `mitmdump`.
- Unit and integration tests covering MCP tool/resource schemas, stdio
  handshake, context-window bounds, error mapping, and live mitmproxy sessions.
