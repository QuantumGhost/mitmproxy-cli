# agent-api Specification

## Purpose

Describe the mitmproxy addon that exposes captured flows over a local HTTP API
for AI agents, and the transport, endpoint, and error contract that the
`agent-cli` capability consumes.

## Requirements

### Requirement: Addon activation

The addon SHALL load through mitmproxy's `-s` script mechanism and SHALL work
unchanged in the `mitmproxy` (tui), `mitmweb`, and `mitmdump` frontends by
using only public addon APIs and the shared `View` flow store.

#### Scenario: Loaded under mitmdump

- **WHEN** `mitmdump -s <addon>` starts with default options
- **THEN** the agent API comes up on its default address and captured flows
  become readable through it

#### Scenario: Unavailable flow store in a frontend that lacks one

- **WHEN** the addon starts in a frontend that provides no `View` flow store
- **THEN** the API reports the flow count as zero instead of failing

### Requirement: Transport address configuration

The addon SHALL expose a single `agent_api` option (string) selecting
`unix://<path>` (default `$XDG_RUNTIME_DIR/mitmproxy.sock`, falling back to
`<tempdir>/mitmproxy-<uid>/mitmproxy.sock` in a private `0700` directory;
socket created `0600`), `http://[host][:port]` (defaulting to
`localhost:18765`), or `off`. Invalid values SHALL fail startup with an
`OptionsError` naming the option.

#### Scenario: Default unix socket

- **WHEN** mitmproxy starts without configuring `agent_api`
- **THEN** the API listens on the default unix socket path, and the socket file
  is removed when mitmproxy shuts down

#### Scenario: Refusing a busy socket

- **WHEN** the configured unix socket path is already in use by another live
  listener
- **THEN** the addon logs an error instead of replacing the socket

### Requirement: HTTP endpoints

The API SHALL serve under `/api/v1` with `GET /status`, `GET /flows`,
`GET /flows/{id}`, `GET /flows/{id}/request|response/body`, and `GET /schema`.
Every response SHALL carry an API version header, and errors SHALL return JSON
bodies with a stable error code.

#### Scenario: Unknown flow id

- **WHEN** a request asks for a flow id that does not exist
- **THEN** the API answers with the `not_found` error code and the CLI maps it
  to its not-found exit code

#### Scenario: Invalid filter expression

- **WHEN** `GET /flows` is called with a filter expression mitmproxy cannot
  parse
- **THEN** the API rejects the request with an error that identifies the
  expression

#### Scenario: Self-describing API schema

- **WHEN** a client calls `GET /api/v1/schema`
- **THEN** the API returns a machine-readable schema listing every endpoint and
  its query parameters

### Requirement: Flow listing controls

`GET /flows` SHALL accept a mitmproxy filter expression (the same dialect the
mitmproxy UIs use), `order` (default ascending by creation time),
`offset`/`limit` pagination, and a wait timeout. Defaults SHALL not inline body
bytes into the list.

#### Scenario: Waiting for the first matching flow

- **WHEN** `GET /flows?wait=<seconds>` is called with a filter that matches
  nothing yet
- **THEN** the API polls with a backing-off interval and returns the first
  matching flow within the timeout, or an empty result at the timeout

### Requirement: Message list cap

Flow detail SHALL include at most `max_messages` (default 200) newest
WebSocket/TCP/UDP messages, preserving original message indexes, plus a
`messages_truncated` flag and the total count. `max_messages=0` SHALL return
no messages on every flow kind.

#### Scenario: Capping a long TCP stream

- **WHEN** a TCP flow with 700 messages is fetched with `max_messages=5`
- **THEN** the detail contains the newest 5 messages with their original
  indexes, the total count of 700, and `messages_truncated: true`

### Requirement: HTTP and HTTPS traffic inspection

The addon SHALL capture and expose both plain HTTP and TLS-intercepted HTTPS
flows (requests, responses, headers, timings, connection metadata, and bodies)
consistently across `mitmproxy` (tui), `mitmweb`, and `mitmdump`.

#### Scenario: Inspecting a captured HTTPS flow

- **WHEN** a client sends an HTTPS request through mitmproxy trusting its
  temporary CA and the agent queries `GET /api/v1/flows` and
  `GET /api/v1/flows/{id}`
- **THEN** the decrypted HTTPS request and response metadata, headers, and body
  are returned in the same structured shape as plain HTTP flows

### Requirement: Body encoding, charset detection, and truncation

Embedded bodies in flow details SHALL distinguish textual and binary payloads
using media types and third-party charset detection, decode text bodies into
UTF-8, encode binary bodies safely (or omit them when `body=none`), and enforce
`max_body_bytes` truncation while reporting `available`, `size`,
`content_type`, `encoding`, `binary`, and `truncated` metadata.

#### Scenario: Large binary body is truncated safely

- **WHEN** a flow has a binary response larger than `max_body_bytes`
- **THEN** the embedded body is safely encoded up to the byte cap, `binary` and
  `truncated` are both `true`, and `size` reports the full original byte length

### Requirement: Address formatting robustness

The API SHALL format proxy listen addresses and peer addresses that are either
2-tuples or IPv6 4-tuples without raising, under default (wildcard) listening
as well as IPv6 peers.

#### Scenario: Default listen host

- **WHEN** mitmdump listens on the default (unspecified) address and the agent
  asks for `GET /status`
- **THEN** status succeeds and reports the listen address

### Requirement: Agent API token option

The addon SHALL expose an `agent_api_token` option (string, default empty)
that enables PSK authentication. When `agent_api` selects the HTTP transport,
a token SHALL be required and, if unset, SHALL be generated at startup with a
cryptographically secure random source and delivered to the operator. When
`agent_api` selects a unix socket, the token SHALL be optional and
authentication SHALL stay disabled while unset.

#### Scenario: HTTP transport without a configured token

- **WHEN** mitmproxy starts with `agent_api=http://localhost:18765` and no
  `agent_api_token`
- **THEN** a token is generated, the startup log contains it, and the API
  requires it on every request

#### Scenario: Unix socket without a token

- **WHEN** mitmproxy starts with the default unix socket and no token
- **THEN** the API serves without authentication, as before

### Requirement: Bearer token validation

Requests carrying a token SHALL be validated with a constant-time comparison
against `Bearer mitmproxy-<psk>`; any other or missing value SHALL receive a
`401` JSON error with code `unauthorized`.

#### Scenario: Wrong token

- **WHEN** a request presents a bearer token that does not match
- **THEN** the response is `401` with code `unauthorized` and a message
  pointing to the token source

### Requirement: Streamed body visibility

`GET /status` SHALL report the current `store_streamed_bodies` option value,
and the README SHALL document the `stream_large_bodies` /
`store_streamed_bodies` combination semantics including the memory
trade-off. No default behavior SHALL change.

#### Scenario: Status hints at streamed body readability

- **WHEN** mitmproxy runs with `stream_large_bodies` enabled and
  `store_streamed_bodies` off
- **THEN** `status` reports `store_streamed_bodies: false` and the README
  explains that such bodies read as unavailable
