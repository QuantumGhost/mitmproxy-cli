# agent-api Specification

## Purpose

Describe the mitmproxy addon that exposes captured flows over a local HTTP API
for AI agents, and the transport, endpoint, and error contract that the
`agent-cli` capability consumes.

## Requirements

### Requirement: Addon activation

The addon shall load through mitmproxy's `-s` script mechanism and shall work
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

The addon shall expose a single `agent_api` option (string) that selects the
transport:

- `unix://<path>` (default `$XDG_RUNTIME_DIR/mitmproxy.sock`) — a unix socket
  created with owner-only permissions;
- `http://[host][:port]` — HTTP over TCP, defaulting to `localhost:18765` when
  host or port are omitted;
- `off` — disable the API.

An invalid value shall fail mitmproxy startup with an `OptionsError` naming the
option.

#### Scenario: Default unix socket

- **WHEN** mitmproxy starts without configuring `agent_api`
- **THEN** the API listens on the default unix socket path, and the socket file
  is removed when mitmproxy shuts down

#### Scenario: Refusing a busy socket

- **WHEN** the configured unix socket path is already in use by another live
  listener
- **THEN** the addon logs an error instead of replacing the socket

### Requirement: HTTP endpoints

The API shall serve under the `/api/v1` prefix and shall provide:

- `GET /status` — API address, proxy listen addresses, flow count, active UI
  filter;
- `GET /flows` — filtered, paginated, ordered flow list with optional
  `--wait` polling for the first match;
- `GET /flows/{id}` — full flow detail including request, response, timings,
  and capped message lists;
- `GET /flows/{id}/request|response/body` — raw body bytes with format control;
- `GET /schema` — a self-describing machine-readable schema of the API.

Every response shall carry an API version header, and errors shall be JSON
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

### Requirement: Flow listing controls

`GET /flows` shall accept a mitmproxy filter expression (the same dialect the
mitmproxy UIs use), `order` (default ascending by creation time),
`offset`/`limit` pagination, a wait timeout, a body size cap, and a body
inclusion format. Defaults shall not inline body bytes into the list.

#### Scenario: Waiting for the first matching flow

- **WHEN** `GET /flows?wait=<seconds>` is called with a filter that matches
  nothing yet
- **THEN** the API polls with a backing-off interval and returns the first
  matching flow within the timeout, or an empty result at the timeout

### Requirement: Message list cap

Flow detail shall include at most `max_messages` (default 200) newest
WebSocket/TCP/UDP messages, preserving original message indexes, plus a
`messages_truncated` flag and the total count. `max_messages=0` shall return
no messages on every flow kind.

#### Scenario: Capping a long TCP stream

- **WHEN** a TCP flow with 700 messages is fetched with `max_messages=5`
- **THEN** the detail contains the newest 5 messages with their original
  indexes, the total count of 700, and `messages_truncated: true`

### Requirement: Address formatting robustness

The API shall format proxy listen addresses and peer addresses that are either
2-tuples or IPv6 4-tuples without raising, under default (wildcard) listening
as well as IPv6 peers.

#### Scenario: Default listen host

- **WHEN** mitmdump listens on the default (unspecified) address and the agent
  asks for `GET /status`
- **THEN** status succeeds and reports the listen address
