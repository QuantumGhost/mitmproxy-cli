# AGENTS.md

mitmproxy-cli is a mitmproxy addon plus a CLI that exposes captured flows to AI
agents: the addon (`src/mitmproxy_cli/api/`, loaded with `-s`) serves a local
HTTP API over a unix socket or TCP, and `mitmproxy-cli` reads it. Commands must
be discoverable, runnable unattended, and easy to consume programmatically.

This guide applies throughout the repository. Before editing files in a
subdirectory, check for a more specific `AGENTS.md`. Work within the scope the
user explicitly requests.

## Project layout

- `src/mitmproxy_cli/api/` — the mitmproxy addon: option handling (`addon.py`),
  HTTP server (`server.py`), routes (`app.py`, `flows.py`, `bodies.py`),
  flow store access (`store.py`), pydantic request/response models
  (`schema.py`), shared paths (`../endpoints.py`).
- `src/mitmproxy_cli/cli/` — the `mitmproxy-cli` entry point: click commands
  (`main.py`), transport client (`client.py`), manifest of commands
  (`manifest.py`), text rendering (`render.py`), exit codes and error mapping
  (`errors.py`).
- `src/mitmproxy_cli/models.py` — shared pydantic serialization models.
- `tests/unit/`, `tests/integration/` — unit tests and integration tests that
  drive real mitmdump / mitmweb / tui processes (marker `integration`).

## Development conventions

- Manage dependencies with `uv` (`pyproject.toml` + `uv.lock`, venv in
  `.venv/`). Do not use pip or other package managers. If PyPI is unreachable,
  export `http_proxy=http://127.0.0.1:1092 https_proxy=http://127.0.0.1:1092`.
- Review existing entry points, options, and tests before deciding where to
  implement a change. Reuse the existing argument parsing, models, and output
  logic. Do not introduce a general-purpose framework for a single command.
- Internal data structures are dataclasses; everything that crosses the wire
  (API requests/responses, CLI output) uses pydantic models. Do not use
  `dict` as a general-purpose data structure or `Any`/`object` to bypass
  typing; the pyrefly config in `pyproject.toml` errors on implicit and
  explicit `Any` (see the notes there on upstream-untyped mitmproxy members).
- Prefer mature third-party libraries over hand-rolling (e.g. charset detection
  via `charset-normalizer`, HTTP client via `httpx2`).
- Command entry points parse arguments, validate inputs, and present results.
  Keep independently testable logic separate from mitmproxy startup, event
  callbacks, and shutdown. Handle cleanup of sockets, processes, and temporary
  files on normal exit, startup failure, and interruption.
- mitmproxy addresses can be 2-tuples or 4-tuples (IPv6); handle both when
  unpacking.

## CLI and API contract

- Design for non-interactive execution. Accept inputs through documented
  arguments, flags, and environment variables. Return a nonzero exit code when
  required input is missing or invalid.
- Subcommands, arguments, defaults, exit codes, JSON fields, and their types
  are compatibility contracts. Update command help, the `commands` manifest,
  the API `schema` endpoint, and the README when behavior changes; the
  manifest is derived from the click definitions so it must not drift.
- Results go to `stdout` (JSON by default, `--output text` for quick reading);
  diagnostics go to `stderr`. Exit 2 (parser usage errors) is click's plain
  text; application errors are JSON. Keep `stdout` directly parseable.
- Binary bodies must not flood agent context: JSON embeds bodies only when
  requested (`--body-format`), with `size`, `binary`, `truncated` metadata;
  message lists are capped (`--max-messages`, default 200, `0` means none).
- Identify the relevant argument, setting, or resource in error messages.
  Keep tokens, cookies, and private keys out of logs and error messages.

## OpenSpec

- The [project specifications](openspec/specs/) describe current behavior
  (capabilities: `agent-api`, `agent-cli`). The [changes
  directory](openspec/changes/) contains proposals, designs, and tasks. The
  [project configuration](openspec/config.yaml) defines the workflow.
- If there is a corresponding OpenSpec change, read its specifications and
  tasks before implementing it. Update the relevant artifacts when behavior
  changes during implementation, and check off tasks after verifying them.
- From the repository root, run `openspec list` to see current changes or
  `openspec validate <change-id> --strict` to validate a specific change.

## Verification

Run from the repository root before committing:

```bash
uv run ruff check
uv run pyrefly check    # strict; coverage gate is enforced by pytest below
uv run pytest --cov     # fails below 90% total coverage
```

- Prefer checks that directly exercise the change. Invoke `mitmproxy-cli`
  non-interactively and verify arguments, output parsing, and exit codes,
  including affected failure paths.
- Integration tests must run against real mitmproxy frontends (mitmdump,
  mitmweb, tui under a pty) using temporary config dirs; HTTPS tests use the
  temporary CA (`<confdir>/mitmproxy-ca-cert.pem`) as the trust root. Tests
  must be independent and release processes, sockets, and temp dirs when they
  finish.
- When adding behavior, add the test next to the feature it covers and keep the
  coverage gate green. See [testing.md](testing.md) for full integration test
  conventions and the independent agent UX evaluation workflow.
