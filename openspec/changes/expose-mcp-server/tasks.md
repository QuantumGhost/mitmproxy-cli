# Tasks: expose-mcp-server

## 1. Dependencies & Package Scaffolding

- [ ] 1.1 Add the official Python `mcp` SDK to `pyproject.toml`, run `uv sync`,
      and verify `uv run python -c "import mcp"` and `uv run pyrefly check`
      succeed cleanly.
- [ ] 1.2 Add `FlowBodyResult` (and any MCP-specific Pydantic result/config
      models) to `src/mitmproxy_cli/models.py` and verify JSON round-trip unit
      tests and `uv run pyrefly check` pass.

## 2. MCP Server Core & Typed Tools/Resources

- [ ] 2.1 Implement `src/mitmproxy_cli/mcp/server.py` wiring `ApiClient` (with
      async non-blocking execution) to read-only MCP tools (`get_status`,
      `list_flows`, `get_flow`, `get_flow_body`) annotated with
      `readOnlyHint=True`, and verify unit tests cover tool schemas, inputs,
      and outputs against the `ApiHarness`.
- [ ] 2.2 Implement context-window protection in `get_flow_body` (bounded
      `max_bytes`, safe binary encoding with `binary`/`truncated` metadata, and
      `output_file` disk export) and verify unit tests cover text, binary,
      oversized, and file-export cases.
- [ ] 2.3 Register read-only MCP resources (`mitmproxy://status`,
      `mitmproxy://flows/{flow_id}`) and structured `CliError`-to-MCP error
      mapping (preserving error codes without crashing or leaking secrets),
      verified by unit tests in `tests/unit/test_mcp.py`.

## 3. CLI Subcommand, Transports & Documentation

- [ ] 3.1 Add `mitmproxy-cli mcp` (`--transport stdio|streamable-http`,
      `--host`, `--port`) to `src/mitmproxy_cli/cli/main.py` reusing global
      `--socket`/`--url`/`--token`/`--timeout` options, ensuring `stdio` keeps
      `stdout` protocol-clean and logs to `stderr`, and verify `mitmproxy-cli
      commands` manifest tests and unit tests pass.
- [ ] 3.2 Update `README.md`, `architecture.md`, and `AGENTS.md` with MCP
      quickstart configuration (`stdio` and `streamable-http`) and verify
      documented flags match `mitmproxy-cli mcp --help`.

## 4. Integration & Quality Verification

- [ ] 4.1 Add integration tests in `tests/integration/test_mcp.py` spawning a
      real `mitmdump` session and driving `mitmproxy-cli mcp` end to end over
      `stdio` and `streamable-http` (HTTP & HTTPS traffic, auth token, error
      handling), verifying cleanup of processes and sockets.
- [ ] 4.2 Run `uv run ruff check`, `uv run pyrefly check`, and
      `uv run pytest --cov` and verify all tests pass with >= 90% total
      coverage, followed by an independent fresh-context AX/UX check per
      `testing.md`.
