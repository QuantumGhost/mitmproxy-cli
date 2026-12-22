# Spec Delta

## MODIFIED Requirements

### Requirement: Command set

`mitmproxy-cli` SHALL provide the commands `status`, `flows list`, `flow show`,
`flow body`, `mcp`, `commands`, and `schema`, each runnable non-interactively,
with `COMMAND --help` documenting arguments, defaults, and examples.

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

#### Scenario: Discovering the mcp subcommand

- **WHEN** an agent runs `mitmproxy-cli commands` or `mitmproxy-cli mcp --help`
- **THEN** the `mcp` subcommand and its transport options are included in the
  output
