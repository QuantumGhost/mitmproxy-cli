# Spec Delta

## Purpose

Expose mitmproxy's captured traffic and session status to MCP-compatible AI
clients over stdio or Streamable HTTP by adapting the local `agent-api` into
typed, context-safe MCP tools and resources.

## ADDED Requirements

### Requirement: MCP server invocation and connection reuse

`mitmproxy-cli mcp` SHALL start an MCP server backed by the existing agent API
client, reusing `--socket`, `--url`, `--token`, `--timeout`, and the
`MITMPROXY_CLI_*` environment variables so it works unchanged against
`mitmproxy` (tui), `mitmweb`, and `mitmdump`.

#### Scenario: Starting the MCP server against the default unix socket

- **WHEN** an MCP client launches `mitmproxy-cli mcp` while mitmproxy runs with
  the addon on its default socket
- **THEN** the server completes the MCP initialization handshake and serves
  requests against that running mitmproxy instance

#### Scenario: Connecting over authenticated HTTP

- **WHEN** `mitmproxy-cli --url http://localhost:18765 --token <psk> mcp` is
  launched
- **THEN** every backend request to the agent API carries the configured bearer
  token

### Requirement: MCP transport modes

The MCP server SHALL default to `stdio` transport with `stdout` reserved
exclusively for MCP JSON-RPC frames and all logs/diagnostics directed to
`stderr`. It SHALL also support `--transport streamable-http` binding to
`127.0.0.1` by default on a configurable `--host` and `--port`, logging a
warning when bound to a non-loopback address.

#### Scenario: Stdio transport keeps stdout protocol-clean

- **WHEN** the server runs with default `stdio` transport and encounters a
  backend connection error or startup warning
- **THEN** diagnostic messages are written only to `stderr` and `stdout` emits
  only valid JSON-RPC frames

#### Scenario: Streamable HTTP transport binds loopback by default

- **WHEN** `mitmproxy-cli mcp --transport streamable-http --port <port>` starts
  without `--host`
- **THEN** the HTTP endpoint listens on `127.0.0.1:<port>` and serves MCP
  requests

### Requirement: Typed inspection tools

The MCP server SHALL expose Pydantic-typed, read-only tools (`get_status`,
`list_flows`, `get_flow`, `get_flow_body`) built with the official Python `mcp`
SDK and annotated with `readOnlyHint=True`, mirroring the `agent-api` query and
response models.

#### Scenario: Listing and inspecting flows through MCP tools

- **WHEN** an MCP client invokes `list_flows` with a mitmproxy filter and then
  invokes `get_flow` with a returned flow id
- **THEN** both calls return structured payloads matching the `FlowList` and
  `FlowDetail` models

#### Scenario: Waiting for matching traffic

- **WHEN** an MCP client invokes `list_flows` with `filter` and `wait`
- **THEN** the tool holds up to the wait duration and returns the first
  matching flow or an empty list on timeout

### Requirement: Read-only MCP resources

The MCP server SHALL expose read-only resources for `mitmproxy://status` and
the resource template `mitmproxy://flows/{flow_id}` returning structured JSON
views using the same default body and message caps as `get_flow`.

#### Scenario: Reading a flow resource by URI

- **WHEN** an MCP client reads `mitmproxy://flows/<flow_id>`
- **THEN** the server returns the JSON representation of that flow with
  bounded bodies and message lists

### Requirement: Context-window protection for MCP results

MCP tools SHALL protect the caller's context window by never inlining bodies in
`list_flows`, capping embedded bodies (`max_body_bytes`) and message lists
(`max_messages`) in `get_flow`, and bounding `get_flow_body` output while
allowing callers to export full or binary bodies to a local `output_file` path
with size and encoding metadata.

#### Scenario: Large or binary body fetched via get_flow_body

- **WHEN** an MCP client calls `get_flow_body` on a binary response larger than
  `max_body_bytes` without `output_file`
- **THEN** the tool returns bounded encoded content or metadata flagged with
  `binary: true` and `truncated: true` instead of dumping unbounded raw bytes

#### Scenario: Exporting a binary body to disk via MCP

- **WHEN** an MCP client calls `get_flow_body` with `output_file` set
- **THEN** the server writes the raw body bytes to that file and returns a
  compact JSON summary with path, size, format, and content type

### Requirement: Structured MCP error mapping

Backend failures (unreachable API, timeout, `401` unauthorized, `404` not
found, `400` invalid filter/parameter) SHALL be returned as MCP tool errors
carrying the stable error code and actionable message without crashing the MCP
server process or exposing tokens, cookies, or private keys.

#### Scenario: Invalid mitmproxy filter in list_flows

- **WHEN** an MCP client calls `list_flows` with an unparseable filter
  expression
- **THEN** the tool returns an MCP error response naming `invalid_filter` and
  the server stays alive for subsequent requests
