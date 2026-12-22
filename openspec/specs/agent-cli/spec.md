# agent-cli Specification

## Purpose

Describe the `mitmproxy-cli` command line interface: its commands, output and
exit code contract, self-discovery, and how it handles binary data so an agent
can consume mitmproxy flows without flooding its context.

## Requirements

### Requirement: Command set

`mitmproxy-cli` SHALL provide the commands `status`, `flows list`, `flow show`,
`flow body`, `commands`, and `schema`, each runnable non-interactively, with
`COMMAND --help` documenting arguments, defaults, and examples.

#### Scenario: Reading a captured flow end to end

- **WHEN** mitmproxy runs with the addon and the agent executes
  `mitmproxy-cli flows list`, then `mitmproxy-cli flow show <id>` with the id
  from the list
- **THEN** both commands succeed and print the flow data

#### Scenario: Inspecting captured HTTPS traffic

- **WHEN** an HTTPS request passes through mitmproxy and the agent inspects it
  with `mitmproxy-cli flows list` and `mitmproxy-cli flow show <id>`
- **THEN** both commands return the decrypted request and response metadata and
  body in structured form

### Requirement: Output contract

Results SHALL go to `stdout` as JSON by default; `--output text` renders a
compact human/agent-readable view. Diagnostics SHALL go to `stderr`. Parser
usage errors SHALL exit 2 with click's plain text; application failures SHALL
exit with defined nonzero codes described in the `commands` manifest.

#### Scenario: Unreachable API

- **WHEN** mitmproxy is not running with the addon and the agent runs any
  command
- **THEN** the command fails with the connection error exit code and a
  diagnostic naming the address it tried

### Requirement: Self-discovery

`mitmproxy-cli commands` SHALL print a machine-readable manifest of every
command (arguments, options, defaults, exit codes) derived from the click
definitions, and `schema` SHALL expose the API's machine-readable schema. The
manifest SHALL not drift from the real interface because it is generated from
the same source.

#### Scenario: Manifest lists a new command

- **WHEN** a new command is added to the click group
- **THEN** the next `mitmproxy-cli commands` output includes it without any
  manual manifest edit

### Requirement: Connection configuration

The CLI SHALL accept `--socket` (unix socket path) and `--url` (HTTP base
URL), also settable through `MITMPROXY_CLI_SOCKET` / `MITMPROXY_CLI_URL`, with
a `--timeout`. Combining both, including via the environment variable, SHALL
fail with a diagnostic naming the conflicting sources.

#### Scenario: Environment conflict

- **WHEN** `MITMPROXY_CLI_URL` is set in the environment and `--socket` is
  passed on the command line
- **THEN** the CLI fails with an error naming both sources

### Requirement: Binary-safe body handling

`flows list` SHALL omit inline body bytes, and `flow show` SHALL inline bodies
only under an explicit format (`auto`, `text`, `base64`, `hex`, `none`) with
`available`, `size`, `binary`, and `truncated` metadata; text mode SHALL
summarize binary bodies with a placeholder. `flow body` SHALL export raw bytes
on demand (`stdout` or `-O <file>`) in `decoded`, `raw`, `text`, `base64`, or
`hex` format.

#### Scenario: Binary response in JSON

- **WHEN** a flow with a binary response body is shown with the default body
  format
- **THEN** the JSON contains an encoded representation flagged as binary with
  its size rather than raw bytes

#### Scenario: Binary response in text mode

- **WHEN** a flow with a binary response body is shown with `--output text`
- **THEN** the output renders a concise placeholder reporting that the body is
  binary and its size rather than raw bytes

#### Scenario: Exporting the raw body

- **WHEN** the agent runs `mitmproxy-cli flow body <id> --part response`
- **THEN** raw body bytes are written to stdout without JSON wrapping

### Requirement: Message list cap control

`flow show` SHALL expose `--max-messages` (default 200; `0` returns none)
matching the API contract, and text output SHALL state when messages were
truncated.

#### Scenario: Zero messages requested

- **WHEN** `flow show <id> --max-messages 0` runs for a 700-message TCP flow
- **THEN** the output contains no messages and reports the total count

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
