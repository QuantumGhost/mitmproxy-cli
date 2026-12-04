# agent-cli Delta: add-agent-api-auth

## ADDED Requirements

### Requirement: Token authentication options

The CLI SHALL accept `--token` and the `MITMPROXY_CLI_TOKEN` environment
variable; when set, every request SHALL carry
`Authorization: Bearer mitmproxy-<token>` over both the unix socket and HTTP
transports.

#### Scenario: Authenticated request over HTTP

- **WHEN** the API requires a token and the agent passes `--token <psk>`
- **THEN** the command succeeds and sends the Authorization header

### Requirement: Unauthorized exit code

A `401` API response SHALL map to a distinct exit code that is documented in
the `commands` manifest and the README exit-code table.

#### Scenario: Missing or wrong token

- **WHEN** the API answers `401`
- **THEN** the CLI exits with the unauthorized exit code and a diagnostic
  that names the token sources (`--token` / `MITMPROXY_CLI_TOKEN`, startup
  logs)
