# Testing & Agent Experience Evaluation

This document describes the automated verification gates and the independent
Agent Experience (AX/UX) evaluation workflow for `mitmproxy-cli`.

## Automated verification

Run all three checks from the repository root before committing:

```bash
uv run ruff check
uv run pyrefly check        # strict typing (no implicit/explicit Any)
uv run pytest --cov         # unit + integration tests (enforces >= 90% coverage)
```

For fast iteration during development:

```bash
uv run pytest tests/unit -q
uv run pytest -m integration -q
```

### Unit tests (`tests/unit/`)

Unit tests exercise the addon options, socket binding and server lifecycle,
authentication middleware, flow serialization, body encoding/charset detection,
CLI argument parsing, manifest generation, text rendering, and exit-code
mapping without spawning external mitmproxy processes.

### Integration tests (`tests/integration/`)

Integration tests (`@pytest.mark.integration`) run against real `mitmdump`,
`mitmweb`, and `mitmproxy` (TUI attached to a PTY) processes:

- Each test uses a temporary mitmproxy config directory (`--set confdir=<tmp>`),
  an isolated Unix socket or ephemeral TCP port, and a local HTTP/HTTPS origin
  server.
- HTTPS tests verify TLS end to end by trusting the temporary CA generated in
  `<confdir>/mitmproxy-ca-cert.pem` (plus the local self-signed origin cert
  generated via `openssl`, which must be on `PATH`).
- Every test must be independent and clean up spawned processes, sockets, PTY
  file descriptors, and temporary directories on completion or failure.
- Total statement + branch coverage across unit and integration tests must stay
  at or above **90%** (enforced by `pyproject.toml`).

### Manual HTTPS smoke check

To manually drive HTTPS traffic through a local mitmproxy instance using its
generated CA:

```bash
curl --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem -x http://localhost:8080 https://example.com/
```

## Independent Agent Experience (AX/UX) evaluation

After completing and committing a user-facing change, validate the interface
from a fresh agent's perspective:

1. Spawn an independent agent (using the same model, with **no shared
   conversation context**) acting as an Agent Experience / UX evaluator.
2. Give it a live mitmproxy session with the addon loaded (or let it start one
   in a temporary config directory) and ask it to inspect captured traffic using
   `mitmproxy-cli` without reading the implementation first.
3. Have the evaluator assess three areas and report actionable findings back:
   - **Information completeness (HTTP & HTTPS)**: Can the agent inspect both
     plain HTTP and TLS-intercepted HTTPS traffic end to end with enough
     request, response, header, timing, connection, and body metadata?
   - **CLI usability & self-discovery**: Are commands, flags, defaults, exit
     codes, and error diagnostics discoverable solely via `--help`,
     `mitmproxy-cli commands`, and `mitmproxy-cli schema`? Are command names
     and descriptions clear and unambiguous?
   - **Agent context-window management**: Does output stay bounded so large or
     binary traffic does not flood an agent's context window? For example:
     - `flows list` omits inline bodies by default.
     - Binary bodies are never dumped as raw garbage; JSON uses explicit
       format/truncation metadata and text mode shows a concise binary
       placeholder so the agent fetches raw bytes on demand via `flow body`.
     - Large bodies (`--max-body-bytes`) and long WebSocket/TCP/UDP message
       streams (`--max-messages`) are capped with explicit truncation signals.
4. Synthesize the evaluator's AX/UX and context-management feedback into
   concrete fixes or follow-up OpenSpec changes.
