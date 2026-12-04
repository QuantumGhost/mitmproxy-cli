# agent-api Delta: add-agent-api-auth

## ADDED Requirements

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
