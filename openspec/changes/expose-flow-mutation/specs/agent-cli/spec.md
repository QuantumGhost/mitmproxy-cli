# Spec Delta

## ADDED Requirements

### Requirement: Flow mutation and rewrite commands

`mitmproxy-cli` SHALL provide non-interactive subcommands under `rules`
(`list`, `add`, `clear`), `intercept` (`show`, `set`, `clear`), and `flow`
(`edit`, `resume`, `kill`, `revert`, `duplicate`, `replay`, `create`), all
automatically reflected in `mitmproxy-cli commands`. A `403` `write_disabled`
API response SHALL map to a distinct documented exit code.

#### Scenario: Discovering mutation commands

- **WHEN** an agent runs `mitmproxy-cli commands`
- **THEN** the manifest includes the `rules`, `intercept`, and `flow` mutation
  subcommands along with the `write_disabled` exit code

#### Scenario: Calling a mutation command while write mode is off

- **WHEN** the addon runs with `agent_api_allow_write=false` and the agent runs
  `mitmproxy-cli flow replay <id>`
- **THEN** the CLI exits with the `write_disabled` exit code and emits a
  diagnostic naming `agent_api_allow_write=true`
