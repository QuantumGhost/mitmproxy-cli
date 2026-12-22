# Design: expose-flow-mutation

## Context

`mitmproxy-cli` currently operates strictly read-only against mitmproxy's
`View` addon. However, mitmproxy ships rich, battle-tested built-in addons in
`default_addons()` (`ModifyHeaders`, `ModifyBody`, `MapRemote`, `MapLocal`,
`BlockList`, `ClientPlayback`, `Core`) plus `Intercept` (loaded in `mitmproxy`
TUI and `mitmweb`). Because our addon runs inside mitmproxy's own `asyncio`
event loop, it can drive these public addon APIs directly without cross-thread
locking and keep all frontends (`mitmproxy`, `mitmweb`, `mitmdump`) in sync.

## Goals / Non-Goals

- **Goals**:
  - Preserve read-only-by-default safety via an explicit `agent_api_allow_write`
    option (`bool`, default `False`).
  - Reuse mitmproxy's own built-in addons and option parsers rather than
    re-implementing header/body/URL rewrite engines.
  - Keep strict `pyrefly` typing (Pydantic request/response models, dataclasses
    for internal state, runtime checks at untyped mitmproxy command boundaries).
  - Support `mitmproxy` (TUI), `mitmweb`, and `mitmdump` consistently,
    including ensuring `Intercept` is registered when missing in `mitmdump`.
- **Non-Goals**:
  - Executing arbitrary Python scripts or hot-loading custom `-s` addons over
    the API (severe RCE risk; out of scope).
  - Modifying non-HTTP flow payloads (TCP/UDP/DNS binary frame editing can be
    considered later; this change targets HTTP flows and mitmproxy's built-in
    rewrite options).
  - Server playback (`replay.server`) or HAR/file loading from arbitrary paths
    (defer to keep initial write surface cohesive and safe).

## Decisions

1. **Fail-closed opt-in write gate (`agent_api_allow_write`)**:
   - New boolean mitmproxy option `agent_api_allow_write`, default `False`.
   - Enforced centrally in `error_middleware` (or a handler decorator) for all
     non-GET/HEAD mutating routes: returns HTTP `403` with
     `ErrorCode.WRITE_DISABLED` (`write_disabled`) and a message pointing at
     `--set agent_api_allow_write=true`.
   - CLI maps `ErrorCode.WRITE_DISABLED` to `ExitCode.FORBIDDEN = 9` (appended
     to `ExitCode`, automatically propagated to `commands` manifest and docs).
   - `StatusView` gains `write_enabled: bool` (additive, backward-compatible).
2. **Reuse mitmproxy's built-in rewrite addons via `ctx.options`**:
   - Expose a single structured `RuleKind` enum: `modify_headers`,
     `modify_body`, `map_remote`, `map_local`, `block_list`.
   - Reading rules reads the current `Sequence[str]` from `ctx.options`.
   - Adding/replacing/clearing rules updates `ctx.options.update(**{kind: ...})`.
     Mitmproxy's `Options.update` synchronously triggers each addon's
     `configure()` hook and raises `exceptions.OptionsError` on malformed specs,
     rolling back cleanly. Map `OptionsError` to HTTP `400` (`invalid_parameter`).
   - Note on `map_local`: mitmproxy itself allows mapping to local files; keep
     it behind `agent_api_allow_write` and log rule additions at `INFO` level.
3. **Interception support across all frontends**:
   - In `mitmproxy` (TUI) and `mitmweb`, `Intercept` is already loaded.
   - In `mitmdump`, `Intercept` is absent by default (just like `View`). When
     `agent_api_allow_write` is `True` and `find_addon(ctx.master.addons, Intercept)`
     is `None`, register `Intercept()` in `running()` / `configure()` using the
     same pattern already proven for `View`.
   - `GET /api/v1/intercept` reports `{filter, active, available}`;
     `PUT /api/v1/intercept` updates `ctx.options.intercept` and
     `ctx.options.intercept_active` (validating filter syntax via
     `flowfilter.parse` first).
   - `FlowSummary` / `FlowDetail` already report `intercepted: bool` (verify
     and include if missing) so agents can filter with `flows list --filter ~i`
     or check intercepted status directly.
4. **HTTP flow editing and lifecycle actions**:
   - Separate module `src/mitmproxy_cli/api/mutations.py` isolating mitmproxy
     flow mutation logic from HTTP routing.
   - `PATCH /api/v1/flows/{flow_id}` accepts a typed `FlowEditRequest` Pydantic
     model with optional `request: HttpRequestPatch`, `response: HttpResponsePatch`,
     and `comment: str | None`.
     - Headers support explicit `set` (replace/add), `add` (append duplicate),
       and `remove` (delete by name) operations so agents can safely edit one
       header without resending every header.
     - Body updates accept `BodyPatch(value: str, encoding: Literal["text", "base64", "hex"])`
       capped at `MAX_MAX_BODY_BYTES` (and aiohttp `client_max_size`).
     - Before mutating, call `flow.backup()` if not already modified so
       `POST /api/v1/flows/{flow_id}/revert` restores the original state.
     - After mutating, trigger `ctx.master.addons.trigger(UpdateHook(flow))` so
       `mitmproxy` TUI and `mitmweb` re-render immediately.
   - Lifecycle action endpoints:
     - `POST /api/v1/flows/{flow_id}/resume` → `flow.resume()` (409 if not
       intercepted or already resumable-invalid).
     - `POST /api/v1/flows/{flow_id}/kill` → `flow.kill()` (409 if not killable).
     - `POST /api/v1/flows/{flow_id}/revert` → `flow.revert()` (409 if not
       modified/backed up).
5. **Duplication, synthesis, and client replay**:
   - `POST /api/v1/flows/{flow_id}/duplicate` → duplicates via `flow.copy()`
     and adds to `View` (mirroring `View.duplicate`), returning the new
     `FlowSummary`.
   - `POST /api/v1/flows` → accepts `FlowCreateRequest(method, url, headers,
     body, replay: bool = False)`, constructs a new `http.HTTPFlow`, adds it
     to `View`, and if `replay=True`, invokes `ClientPlayback.start_replay([f])`.
   - `POST /api/v1/flows/{flow_id}/replay` → finds `ClientPlayback` addon and
     calls `start_replay([found])` (validating HTTP flow type and rejecting
     live/intercepted flows cleanly with `409`).
6. **Schema extension & Audit logging**:
   - Extend `ApiEndpointSchema` in `models.py` with `method: str = "GET"` and
     `requires_write: bool = False` (additive defaults keep existing consumers
     compatible).
   - Emit structured `INFO` logs on each successful mutation naming the action,
     flow id, or rule kind — explicitly omitting header values, cookies,
     request bodies, and tokens.

## Risks / Trade-offs

- **Security of `agent_api_allow_write=true` over HTTP**: Combining write mode
  with non-loopback `http://` allows remote token holders to redirect or alter
  proxied traffic (and `map_local` reads local files). Mitigation: keep
  `agent_api_allow_write=false` by default, enforce mandatory PSK auth on HTTP
  transport, and log a clear warning at startup when write mode is enabled.
- **Untyped `@command.command` boundaries in mitmproxy**: Calling `View` or
  `ClientPlayback` methods directly vs. via `ctx.master.commands.call` — prefer
  calling typed Python methods on the addon instances (`ClientPlayback.start_replay`,
  `flow.backup()`, `flow.resume()`, `flow.kill()`, `flow.revert()`,
  `ctx.options.update(...)`) and isolating any untyped mitmproxy call behind
  narrow, runtime-checked helpers in `mutations.py` to stay clean under
  `pyrefly` strict mode.
- **Concurrency during interception**: An intercepted flow pauses live network
  I/O until resumed or killed. Tests must always resume/kill intercepted flows
  in `finally` blocks so integration tests never hang on teardown.
