# Design: expose-mcp-server

## Context

`mitmproxy-cli` currently consists of two layers:
1. The mitmproxy addon (`src/mitmproxy_cli/api/`), hosting an `aiohttp` API on
   mitmproxy's event loop over a Unix socket or authenticated HTTP.
2. The standalone Click CLI (`src/mitmproxy_cli/cli/`), talking to the addon
   via `ApiClient` (`httpx2`) and shared Pydantic models (`models.py`).

MCP hosts (Claude Desktop, IDE agents, orchestrators) typically spawn a local
MCP server over `stdio`, or connect to a Streamable HTTP endpoint. Embedding
`stdio` inside mitmproxy itself is impossible for `mitmproxy` (TUI) and awkward
for `mitmweb`, whereas a CLI-side adapter cleanly supports all three frontends
and reuses the existing transport, authentication, and model layers.

## Goals / Non-Goals

- **Goals**:
  - Expose read-only mitmproxy traffic inspection as first-class MCP tools and
    resources using the official Python `mcp` SDK (`FastMCP` / typed server).
  - Keep strict `pyrefly` typing (no `Any`/`object` escape hatches), reusing
    existing Pydantic models in `src/mitmproxy_cli/models.py`.
  - Guarantee protocol-clean `stdio` output and context-window safety for
    binary and large payloads.
  - Work identically against `mitmproxy` (TUI), `mitmweb`, and `mitmdump`.
- **Non-Goals**:
  - Embedding MCP directly inside mitmproxy's addon event loop.
  - Implementing traffic mutation tools in this change (tracked separately in
    `expose-flow-mutation`; once flow mutation ships, its tools can be added as
    a small follow-up when `write_enabled` is true).
  - Hand-rolling JSON-RPC 2.0 or MCP SSE/Streamable HTTP framing.

## Decisions

1. **CLI-side adapter (`mitmproxy-cli mcp`) over `ApiClient`**:
   - Reuses `CliContext` (`--socket`, `--url`, `--token`, `--timeout`,
     `MITMPROXY_CLI_*`), so zero new connection configuration is needed.
   - Keeps mitmproxy's event loop isolated from MCP client lifecycles and
     supports `mitmproxy` TUI, `mitmweb`, and `mitmdump` identically.
   - `ApiClient` calls inside async MCP handlers run via `asyncio.to_thread`
     (or a small async wrapper sharing `httpx2.AsyncClient`) so long `--wait`
     calls do not block other concurrent MCP requests. Prefer an async
     `httpx2.AsyncClient` method or shared client factory in `cli/client.py`
     so timeouts and cancellation propagate cleanly.
2. **Official Python `mcp` SDK (`mcp`)**:
   - Follows the project rule to prefer mature third-party libraries over
     hand-rolling protocols.
   - Use `FastMCP` (or `mcp.server.Server` if `FastMCP` decorators introduce
     untyped `Any` signatures under `pyrefly` strict mode; verify during setup
     and isolate any untyped SDK boundary behind a small typed wrapper module).
3. **Tool & Resource surface**:
   - Tools (all annotated with `ToolAnnotations(readOnlyHint=True, openWorldHint=False)`):
     - `get_status() -> StatusView`
     - `list_flows(filter, limit, offset, order, wait) -> FlowList`
     - `get_flow(flow_id, body_format, max_body_bytes, max_messages) -> FlowDetail`
     - `get_flow_body(flow_id, part, format, max_bytes, output_file) -> FlowBodyResult`
       - New Pydantic model `FlowBodyResult` (`size`, `returned_bytes`,
         `format`, `content_type`, `content_encoding`, `binary`, `truncated`,
         `content: str | None`, `output_file: str | None`).
       - When `output_file` is provided, writes raw bytes to disk and sets
         `content=None` so large binaries never enter LLM context.
       - When `output_file` is omitted, caps inline output at `max_bytes`
         (default `DEFAULT_MAX_BODY_BYTES`), safely encoding binary bytes as
         `base64`/`hex` and setting `truncated=True` when exceeded.
   - Resources:
     - `mitmproxy://status` → JSON `StatusView`
     - `mitmproxy://flows/{flow_id}` → JSON `FlowDetail` with default safe caps.
4. **Transport & Security**:
   - `--transport stdio` (default): configure logging strictly to `stderr`;
     never print Click output to `stdout`.
   - `--transport streamable-http`: defaults to `--host 127.0.0.1` and a
     dedicated default port (e.g., `18766`, distinct from the addon's `18765`),
     logging a prominent warning when bound to a non-loopback host.
5. **Error mapping**:
   - Catch `CliError` from `ApiClient` and raise/return an MCP tool error
     carrying `[<code>] <message>` (e.g., `[connection_error] ...`,
     `[unauthorized] ...`, `[invalid_filter] ...`, `[not_found] ...`),
     preserving the actionable hints already tested in `client.py`.

## Risks / Trade-offs

- **Upstream `mcp` SDK typing under `pyrefly` strict**: Some SDK decorators or
  generics may expose `Any` in their stubs. Mitigation: verify `pyrefly check`
  in Task 1.1 right after adding `mcp` and keep any necessary adapter boundary
  minimal and explicitly typed.
- **`output_file` filesystem writes**: Allowing an MCP client to pass
  `output_file` writes to local paths accessible to the user running
  `mitmproxy-cli mcp`. This matches `mitmproxy-cli flow body -O <path>` and
  runs under the local user's permissions; document clearly in tool help.
- **Extra dependency footprint**: Adding `mcp` brings its transitive
  dependencies (Starlette/Uvicorn/AnyIO, several already present via
  `httpx2`/`aiohttp`). Keep it a direct dependency so `mitmproxy-cli mcp`
  works out of the box without extra install flags.
