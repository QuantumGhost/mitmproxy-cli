# Tasks: expose-flow-mutation

## 1. Opt-in Write Gate, Models & Endpoints

- [ ] 1.1 Add `agent_api_allow_write` (bool, default `False`) to
      `AgentApiAddon`, expose `write_enabled` on `StatusView`, and add
      `ErrorCode.WRITE_DISABLED` + `ExitCode.FORBIDDEN = 9`; verify unit tests
      in `tests/unit/test_addon.py` and `tests/unit/test_auth.py` confirm
      mutating routes return `403 write_disabled` by default.
- [ ] 1.2 Define endpoint constants in `src/mitmproxy_cli/endpoints.py`,
      Pydantic request/response models in `src/mitmproxy_cli/models.py` (rules,
      intercept config, flow edit patch, flow create/replay responses), and
      extend `ApiEndpointSchema` with `method` and `requires_write`; verify
      schema unit tests and `uv run pyrefly check` pass.

## 2. Declarative Rewrite Rules

- [ ] 2.1 Implement rule listing, addition, replacement, and clearing for
      `modify_headers`, `modify_body`, `map_remote`, `map_local`, and
      `block_list` in `src/mitmproxy_cli/api/mutations.py` and `app.py` (using
      `ctx.options.update`, mapping `OptionsError` to `400 invalid_parameter`,
      and emitting audit logs without secrets); verify with unit tests.
- [ ] 2.2 Add `ApiClient` rule methods and `mitmproxy-cli rules list|add|clear`
      commands with JSON/text rendering and help examples; verify unit tests
      and `mitmproxy-cli commands` manifest tests pass.

## 3. Interception & Flow Lifecycle Controls

- [ ] 3.1 Auto-register mitmproxy's `Intercept` addon when missing (e.g., under
      `mitmdump`) and write mode is enabled, expose `GET`/`PUT /api/v1/intercept`,
      and expose `POST /api/v1/flows/{flow_id}/{resume,kill,revert}` with
      proper `409` conflict handling; verify with unit tests.
- [ ] 3.2 Add `ApiClient` intercept/lifecycle methods and CLI commands
      (`intercept show|set|clear`, `flow resume|kill|revert`) with JSON/text
      output; verify unit tests cover valid transitions and conflict errors.

## 4. HTTP Flow Editing, Duplication & Replay

- [ ] 4.1 Implement `PATCH /api/v1/flows/{flow_id}` (method, URL components,
      headers `set`/`add`/`remove`, encoded body within size cap, status code,
      reason, comment) calling `flow.backup()` and triggering `UpdateHook`,
      rejecting non-HTTP flows with `409` and oversized bodies cleanly; verify
      with unit tests.
- [ ] 4.2 Implement `POST /api/v1/flows/{flow_id}/duplicate`,
      `POST /api/v1/flows` (synthetic HTTP flow creation with optional replay),
      and `POST /api/v1/flows/{flow_id}/replay` via `ClientPlayback`; verify
      with unit tests.
- [ ] 4.3 Add `ApiClient` and CLI commands (`flow edit`, `flow duplicate`,
      `flow create`, `flow replay`) with JSON/text renderers and update
      `README.md`, `architecture.md`, and `AGENTS.md` to document opt-in write
      mode, security caveats, and exit code `9`; verify CLI unit tests pass.

## 5. End-to-End Integration & Verification

- [ ] 5.1 Add integration tests in `tests/integration/test_mutations.py`
      against real `mitmdump`, `mitmweb`, and `mitmproxy` (TUI) processes
      covering default read-only rejection (`403` / exit code `9`), live
      `modify_headers`/`modify_body` rewrites, intercept-edit-resume/kill, and
      duplicate-edit-replay/create over HTTP and HTTPS.
- [ ] 5.2 Run `uv run ruff check`, `uv run pyrefly check`, and
      `uv run pytest --cov` and verify all tests pass with >= 90% total
      coverage, followed by an independent fresh-context AX/UX check per
      `testing.md`.
