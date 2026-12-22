# Proposal: expose-flow-mutation

## Why

Today `mitmproxy-cli` is strictly read-only: agents can observe captured traffic
but cannot use mitmproxy's core request-rewriting, interception, editing, or
replay features to test hypotheses, reproduce bugs, or mock upstream responses.
Exposing mitmproxy's native write and modification capabilities behind an
explicit opt-in gate turns mitmproxy into a safe, programmable debugging tool
for AI agents while preserving read-only-by-default safety.

## What Changes

- Add an opt-in mitmproxy addon option `agent_api_allow_write` (boolean,
  default `false`) and surface its state as `write_enabled` in
  `GET /api/v1/status`; when disabled, all mutating endpoints fail closed with
  HTTP `403` (`write_disabled`) and a dedicated CLI exit code.
- Expose mitmproxy's built-in declarative rewrite rules (`modify_headers`,
  `modify_body`, `map_remote`, `map_local`, `block_list`) for reading, adding,
  replacing, and clearing through the agent API and CLI across `mitmproxy`
  (TUI), `mitmweb`, and `mitmdump`.
- Expose interactive interception (`intercept`, `intercept_active`, ensuring
  the `Intercept` addon is available in `mitmdump` when write mode is enabled)
  and per-flow lifecycle actions (`resume`, `kill`, `revert`).
- Expose HTTP flow editing (request/response headers, body, method, URL parts,
  status code, reason, and flow comment) with mitmproxy backup/revert support
  and live UI notifications (`UpdateHook`).
- Expose flow duplication (`view.flows.duplicate`), synthetic HTTP request
  creation (`view.flows.create`), and client replay (`replay.client`).
- Extend `GET /api/v1/schema` and `mitmproxy-cli commands` so all new write
  endpoints, payloads, commands, and the `write_disabled` exit code remain
  self-discoverable.

## Capabilities

### New Capabilities

- `flow-mutation`: Opt-in traffic modification, declarative rewrite rules,
  flow interception/editing, and request synthesis/replay backed by mitmproxy's
  public addon APIs.

### Modified Capabilities

- `agent-api`: Add write-mode status reporting, mutating HTTP endpoints,
  `write_disabled` (`403`) error responses, and method/body metadata in
  `GET /api/v1/schema`.
- `agent-cli`: Add mutation/rewrite/interception/replay CLI subcommands and a
  documented exit code for `write_disabled`.

## Impact

- Addon layer (`src/mitmproxy_cli/api/`): new `agent_api_allow_write` option,
  write-guard middleware/check, mutation handlers wrapping mitmproxy's
  `ctx.options`, `Intercept`, `ClientPlayback`, `View`, and `UpdateHook`, plus
  extended `schema.py` metadata.
- Shared models & endpoints (`src/mitmproxy_cli/models.py`, `endpoints.py`):
  Pydantic request/response schemas for rules, interception, flow edits, and
  replay/synthesis, plus `ErrorCode.WRITE_DISABLED`.
- CLI layer (`src/mitmproxy_cli/cli/`): new `rules`, `intercept`, and `flow`
  mutation subcommands, `ApiClient` write methods, text renderers, and exit
  code mapping.
- Backward compatible by default: existing read-only deployments remain
  read-only unless `--set agent_api_allow_write=true` is explicitly passed.
