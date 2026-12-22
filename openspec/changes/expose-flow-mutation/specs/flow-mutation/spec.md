# Spec Delta

## Purpose

Expose mitmproxy's built-in traffic modification, declarative rewrite rules,
interactive flow interception and editing, and request replay/synthesis to AI
agents behind an explicit opt-in write gate across both the HTTP API and CLI.

## ADDED Requirements

### Requirement: Opt-in write gate

The addon SHALL expose a boolean `agent_api_allow_write` option defaulting to
`false`. While `false`, every mutating endpoint SHALL fail closed with HTTP
`403` and JSON error code `write_disabled` naming `agent_api_allow_write`, and
`GET /api/v1/status` SHALL report `write_enabled` as a boolean.

#### Scenario: Write request rejected by default

- **WHEN** mitmproxy starts with default options and a client sends any
  mutating API request
- **THEN** the API responds with HTTP `403` and error code `write_disabled`
  without altering any mitmproxy option or flow

#### Scenario: Write mode enabled explicitly

- **WHEN** mitmproxy starts with `--set agent_api_allow_write=true`
- **THEN** `GET /api/v1/status` reports `write_enabled: true` and mutating
  endpoints are permitted (subject to token authentication when configured)

### Requirement: Declarative traffic rewrite rules

When write mode is enabled, the addon and CLI SHALL allow listing, adding,
replacing, and clearing mitmproxy's built-in rewrite rules for
`modify_headers`, `modify_body`, `map_remote`, `map_local`, and `block_list`.
Rules SHALL be validated by mitmproxy's own option parsers and take effect
immediately across `mitmproxy` (tui), `mitmweb`, and `mitmdump`.

#### Scenario: Adding a header rewrite rule affects live traffic

- **WHEN** write mode is enabled, the agent adds a `modify_headers` rule
  injecting `X-Agent-Test: 1` for matching requests, and an HTTP request passes
  through mitmproxy
- **THEN** the upstream origin receives `X-Agent-Test: 1` and the captured flow
  records the modified header

#### Scenario: Invalid rule specification is rejected

- **WHEN** the agent submits a malformed `modify_headers` or `map_remote` spec
- **THEN** the API rejects it with HTTP `400` (`invalid_parameter`) without
  corrupting previously active rules

### Requirement: Interception filter and flow control

When write mode is enabled, the addon SHALL ensure mitmproxy's `Intercept`
addon is loaded (including under `mitmdump`) and SHALL allow reading and
setting `intercept` and `intercept_active`, listing intercepted flows, and
invoking `resume`, `kill`, or `revert` on a flow by id.

#### Scenario: Intercepting, editing, and resuming a live request

- **WHEN** the agent enables an `intercept` filter, a matching request arrives
  and pauses, and the agent edits the request and calls `resume`
- **THEN** mitmproxy forwards the edited request to the origin and completes
  the flow

#### Scenario: Killing an intercepted flow

- **WHEN** an intercepted flow is killed via the API or CLI
- **THEN** mitmproxy aborts the flow immediately and records it as killed

### Requirement: HTTP flow editing

When write mode is enabled, the addon and CLI SHALL allow mutating an existing
or intercepted HTTP flow's request or response (method, URL components, HTTP
version, headers, body with `text`/`base64`/`hex` encoding, status code,
reason, and flow comment), taking a backup before the first edit and triggering
mitmproxy's `UpdateHook` so TUI and `mitmweb` reflect edits immediately.

#### Scenario: Editing request headers and reverting

- **WHEN** the agent updates a flow's request header and later invokes `revert`
- **THEN** the edit is visible in `flow show`, and after `revert` the original
  request header is restored

#### Scenario: Editing a non-HTTP flow is rejected

- **WHEN** the agent attempts HTTP request/response edits on a TCP or DNS flow
- **THEN** the API answers with HTTP `409` (`unsupported_flow_type`)

### Requirement: Request replay, duplication, and synthesis

When write mode is enabled, the addon and CLI SHALL support duplicating an
existing flow (`view.flows.duplicate`), creating a new synthetic HTTP flow
(`view.flows.create` with optional headers and body), and replaying a flow to
its upstream server (`replay.client`), returning the affected flow id(s).

#### Scenario: Duplicating, editing, and replaying a captured request

- **WHEN** the agent duplicates a captured HTTP flow, modifies its request
  path or headers, and replays it
- **THEN** mitmproxy sends the modified request to the upstream origin while
  preserving the original captured flow unchanged

#### Scenario: Synthesizing and sending a new HTTP request

- **WHEN** the agent creates a new HTTP flow with method, URL, headers, and
  body and requests replay
- **THEN** the new flow appears in the flow store and receives the origin's
  response

### Requirement: Auditability and safe mutation limits

Mutating endpoints SHALL enforce a bounded request payload size limit, emit
structured addon log entries recording the action type and target flow/rule
kind, and NEVER log bearer tokens, cookies, authorization headers, or raw
secret values in logs or error diagnostics.

#### Scenario: Oversized mutation body is rejected safely

- **WHEN** a client submits a flow edit body exceeding the configured maximum
  payload size
- **THEN** the API rejects the request with HTTP `413` or `400` without
  crashing or logging the payload contents
