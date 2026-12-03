# AGENTS.md

This project is a mitmproxy-based CLI designed for AI agents. Commands should be discoverable, runnable unattended, and easy to consume programmatically.

This guide applies throughout the repository. Before editing files in a subdirectory, check for a more specific `AGENTS.md`. Work within the scope the user explicitly requests.

## Development Conventions

- Review the existing entry points, configuration, and tests before deciding where to implement a change. Reuse existing argument parsing, configuration, and output logic. Avoid introducing a general-purpose framework for a single command.
- Command entry points parse arguments, validate inputs, and present results. Keep independently testable logic separate from mitmproxy startup, event callbacks, and shutdown.
- Prefer mitmproxy's built-in options, filters, and flow APIs. When managing proxy processes, listening ports, or temporary files, handle cleanup on normal exit, startup failure, and interruption.

## CLI Interface

- Design commands for non-interactive execution. Accept inputs through documented arguments, flags, files, or `stdin` as appropriate. Return a nonzero exit code when required input is missing or invalid.
- Treat subcommands, arguments, defaults, exit codes, and machine-readable output as compatibility contracts. Describe required inputs and output formats in command help, and update help and usage examples when behavior changes.
- Write command results to `stdout` and diagnostics to `stderr`. Default to JSON for commands that return structured data. Keep JSON fields and types stable and ensure `stdout` can be parsed directly.
- Identify the relevant argument, setting, or resource in error messages. Keep tokens, cookies, and private keys out of logs and error messages.

## OpenSpec

- The [project specifications](openspec/specs/) describe current behavior. The [changes directory](openspec/changes/) contains proposals, designs, and tasks. The [project configuration](openspec/config.yaml) defines the workflow.
- If there is a corresponding OpenSpec change, read its specifications and tasks before implementing it. Update the relevant artifacts when behavior changes during implementation, and check off tasks after verifying them.
- From the repository root, run `openspec list` to see current changes or `openspec validate <change-id> --strict` to validate a specific change.

## Verification

- Prefer checks that directly exercise the change. Invoke the public CLI entry point non-interactively and verify arguments, output parsing, and exit codes, including affected failure paths.
- Prefer local test services, temporary directories, and synthetic traffic for proxy integration tests. Keep tests independent and release resources when they finish.
