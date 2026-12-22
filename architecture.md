# Architecture & Technical Reference

This document covers the internal design, transport and authentication model, body encoding rules, HTTP API contract, CLI exit codes, and development workflow for `mitmproxy-cli`.

For a user-oriented overview and quick start, see [README.md](README.md).

## Overview

`mitmproxy-cli` splits traffic capture and inspection into two cooperating pieces:

1. **The mitmproxy addon (`src/mitmproxy_cli/api/`)**: Loaded into `mitmproxy`, `mitmweb`, or `mitmdump` via `-s src/mitmproxy_cli/addon.py`. It hosts an embedded, read-only `aiohttp` HTTP API on mitmproxy's own `asyncio` event loop.
2. **The CLI (`src/mitmproxy_cli/cli/`)**: A standalone Click-based command line tool (`mitmproxy-cli`) that talks to the addon over a Unix domain socket (default) or HTTP using `httpx2`, formatting results as JSON (default) or compact text.

Because the API handlers run inside mitmproxy's event loop, they read directly from mitmproxy's flow store without cross-thread locking and must never block.

### Module layout

- `src/mitmproxy_cli/addon.py` — Entry point script passed to `mitmproxy -s`.
- `src/mitmproxy_cli/api/` — Addon lifecycle and options (`addon.py`), socket binding and `aiohttp` server (`server.py`), routes and middleware (`app.py`, `errors.py`), flow serialization (`flows.py`), body encoding and charset detection (`bodies.py`), flow store adapter (`store.py`), self-describing API schema (`schema.py`).
- `src/mitmproxy_cli/cli/` — Click commands (`main.py`), `httpx2` transport client (`client.py`), Click-derived command manifest (`manifest.py`), JSON/text renderers (`render.py`), exit codes and error mapping (`errors.py`).
- `src/mitmproxy_cli/addressing.py` — Shared address parsing and default socket path resolution.
- `src/mitmproxy_cli/endpoints.py` — Shared URL paths, API version, and header constants.
- `src/mitmproxy_cli/models.py` — Shared Pydantic request/response and CLI output models.

Internal data structures use frozen/slotted `dataclass`es; all wire-crossing payloads (API queries/responses, CLI output) are modeled with Pydantic.

## Flow store & mitmproxy frontends

The addon reads flows through mitmproxy's `View` addon (`ViewFlowSource`), which both `mitmproxy` (TUI) and `mitmweb` already load.

- **`mitmdump` compatibility**: `mitmdump` does not keep flows in memory by default. On startup (`running()`), `AgentApiAddon` checks whether a `View` addon is present and, if not, registers one and replays the current `ctx.options` onto it. Captured flows then stay in memory for the API to query, matching TUI and `mitmweb`.
- **Bounding memory (`view_filter`)**: On long-running captures, restrict what `View` retains with `--set view_filter=<filter expression>`. The active `view_filter` is always reported by `GET /api/v1/status`.
- **Streamed bodies (`stream_large_bodies` / `store_streamed_bodies`)**: When mitmproxy streams large bodies without buffering (`--set stream_large_bodies=3m`), it keeps no bytes for them; the API reports `available: false` on those bodies. Setting `--set store_streamed_bodies=true` trades memory for inspectability so streamed bodies are retained and readable like any other. `status` reports the current `store_streamed_bodies` boolean, and the CLI text renderer prints a hint when it is `false`.

## Addon options, transport & authentication

The addon registers two mitmproxy options:

| Option | Default | Meaning |
| --- | --- | --- |
| `agent_api` | `unix://$XDG_RUNTIME_DIR/mitmproxy.sock` | Listen address: `unix:///absolute/path`, `/absolute/path`, `http://[host][:port]` (host defaults to `localhost`, port to `18765`), or `off` to disable. |
| `agent_api_token` | empty | Pre-shared secret required as `Authorization: Bearer mitmproxy-<token>`. Mandatory for `http://` (auto-generated when empty); optional for Unix sockets (empty allows unauthenticated local access). |

When `XDG_RUNTIME_DIR` is unset, the default socket path falls back to `<tempdir>/mitmproxy-<uid>/mitmproxy.sock` inside a private `0700` directory rather than directly in a shared temp directory.

### Socket & server lifecycle

`ApiServer.bind()` and `ApiServer.stop()` are synchronous so mitmproxy's lifecycle hooks (`configure`, `running`, `done`) can surface startup errors immediately and clean up deterministically; `ApiServer.serve()` attaches the already-bound sockets to the running event loop.

- **Unix sockets**: Created under a `0177` umask (file mode `0600`). Before binding, an existing path is inspected with `lstat`: non-socket files are refused, sockets with a live listener (verified via a short connect probe) are refused, and stale socket files left by crashed processes are unlinked. On shutdown, the socket file is unlinked only if its inode still matches the one created by this server.
- **HTTP sockets**: Binds via `socket.getaddrinfo(..., AI_PASSIVE)` with `SO_REUSEADDR`. Binding a non-loopback address logs a warning.

### Token authentication

Every request passes through `error_middleware`, which validates `Authorization: Bearer mitmproxy-<token>` using constant-time comparison (`hmac.compare_digest`). Missing or invalid tokens return HTTP `401` with error code `unauthorized` (CLI exit code `8`).

- **`agent_api=http://...` without `agent_api_token`**: At startup, the addon generates a 32-byte URL-safe random token (`secrets.token_urlsafe(32)`) and logs `MITMPROXY_CLI_TOKEN=<token>` at mitmproxy's `ALERT` log level (visible in `mitmdump`/`mitmweb` terminal output and the `mitmproxy` TUI log pane).
- **`agent_api=unix://...`**: Unauthenticated by default since file permissions (`0600`) restrict local callers; setting `agent_api_token` enforces bearer auth on Unix sockets as well.
- **Delivery caveats**:
  - `mitmproxy -q` suppresses even `ALERT` logs, so an auto-generated token will not be displayed — set `agent_api_token` explicitly when running quiet.
  - Redirecting stdout/stderr (for example `mitmdump > capture.log`) writes the generated token into that file.

## Body encoding & stream caps

To keep JSON valid and prevent binary payloads or long-lived streams from flooding agent context, bodies and message lists are handled explicitly:

### Embedded bodies (`flow show` / `GET /api/v1/flows/{flow_id}`)

Every body is returned as a structured object with `available`, `size`, `content_type`, `encoding`, `binary`, `truncated`, and `value`.

- **`--body-format` / `body` query parameter**:
  - `auto` (default): `text` for textual bodies, `base64` for binary bodies.
  - `text`, `base64`, `hex`: force a specific encoding.
  - `none`: omit `value` while keeping body metadata.
- **Text vs. binary detection & charset decoding**: Textual media types (`text/*`, common structured subtypes like JSON/XML/YAML/JS/GraphQL/SQL/CSV, and `+json`/`+xml`/`+yaml`/`+text` suffixes) are treated as text; `image/*`, `video/*`, `audio/*`, `font/*` as binary; other types are sampled (up to 64 KiB) with [`charset-normalizer`](https://charset-normalizer.readthedocs.io/). Text decoding uses the charset declared in `Content-Type` if Python recognizes it, falling back to `charset-normalizer` detection and then UTF-8 with replacement characters (`U+FFFD`).
- **Size truncation**: `--max-body-bytes` / `max_body_bytes` caps the encoded payload length; when truncated, `truncated` is `true` while `size` still reports the full byte count.
- **Message truncation**: `--max-messages` / `max_messages` (default `200`; `0` omits all messages) keeps only the newest WebSocket and TCP/UDP messages. `messages_truncated` and message indices indicate omitted entries.

### Raw body export (`flow body` / `GET /api/v1/flows/{flow_id}/{request,response}/body`)

Writes the body bytes directly (not wrapped in a JSON envelope):

- `decoded` (default): HTTP `Content-Encoding` (gzip, brotli, etc.) undone.
- `raw`: exact bytes as sent over the wire, with `Content-Encoding` intact.
- `text`: decoded to UTF-8.
- `base64` / `hex`: decoded bytes rendered as ASCII base64 or hex.

Responses carry metadata headers rather than re-applying transport compression:

- `X-Body-Format`: the requested wire format.
- `X-Body-Size`: byte length of the returned payload.
- `X-Body-Content-Encoding`: original `Content-Encoding` header (included for `raw` when present).

## HTTP API reference

The live schema is served at `GET /api/v1/schema` (and printed by `mitmproxy-cli schema`).

| Endpoint | Query parameters | Purpose |
| --- | --- | --- |
| `GET /api/v1/status` | — | Proxy servers, API address, versions, PID, `flow_count`, `view_filter`, `store_streamed_bodies`. |
| `GET /api/v1/flows` | `filter`, `limit`, `offset`, `order` (`asc`/`desc`), `wait` | List flows matching a mitmproxy filter expression, sorted by creation time. |
| `GET /api/v1/flows/{flow_id}` | `body`, `max_body_bytes`, `max_messages` | Full flow details: request, response, connections, timings, errors, WebSocket/TCP/UDP/DNS messages. |
| `GET /api/v1/flows/{flow_id}/request/body` | `format` | Request body bytes. |
| `GET /api/v1/flows/{flow_id}/response/body` | `format` | Response body bytes. |
| `GET /api/v1/schema` | — | Machine-readable endpoint and parameter description. |

- Every response includes `X-Mitmproxy-Cli-Api-Version`.
- Errors return a JSON envelope `{"error": {"code": ..., "message": ..., "parameter": ...}}` with the corresponding HTTP status (`400`, `401`, `404`, `500`, `503`).
- `wait` polls the flow store on the shared event loop using exponential backoff (starting at 50 ms, doubling up to 500 ms) until at least one flow matches or the deadline expires (returning an empty list with HTTP `200`).

## CLI contract

### Global options & environment variables

| Option | Environment variable | Default |
| --- | --- | --- |
| `--socket PATH` | `MITMPROXY_CLI_SOCKET` | `$XDG_RUNTIME_DIR/mitmproxy.sock` |
| `--url URL` | `MITMPROXY_CLI_URL` | — |
| `--token TOKEN` | `MITMPROXY_CLI_TOKEN` | — |
| `-o`, `--output` | `MITMPROXY_CLI_OUTPUT` | `json` (`json` or `text`) |
| `--timeout SECS` | `MITMPROXY_CLI_TIMEOUT` | `30` |

`--socket` and `--url` are mutually exclusive.

### Self-discovery & streams

- `mitmproxy-cli commands` generates its manifest directly from the Click command definitions (offline, without a running mitmproxy) so help text, options, types, choices, defaults, examples, and exit codes stay in sync.
- Results always go to `stdout`; diagnostics and errors go to `stderr`.
- In JSON mode, application errors are printed to `stderr` as `{"error": {"code": ..., "message": ..., "exit_code": ...}}`. Argument parser usage errors (exit code `2`) are emitted by Click as plain text in both modes.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Unexpected failure inside `mitmproxy-cli`. |
| `2` | Invalid command line (unknown command, missing argument, or malformed value). |
| `3` | Cannot reach the agent API (mitmproxy not running with the addon, or wrong address). |
| `4` | The flow, its response, or its body does not exist. |
| `5` | The API rejected the request (invalid filter expression or parameter). |
| `6` | The API answered with an error or an unexpected response. |
| `7` | The API did not answer in time. |
| `8` | The API requires a token that was missing or wrong (`--token` / `MITMPROXY_CLI_TOKEN`). |

## Development & testing

Run the verification suite from the repository root:

```bash
uv run ruff check
uv run pyrefly check        # strict typing (no implicit/explicit Any)
uv run pytest --cov         # unit + integration tests (enforces >= 90% coverage)
uv run pytest tests/unit -q # fast unit tests only
```

Integration tests (`@pytest.mark.integration`) spawn real `mitmdump`, `mitmweb`, and `mitmproxy` (TUI attached to a PTY) processes using temporary config directories, drive HTTP and HTTPS traffic with `httpx2` trusting each temporary CA (`<confdir>/mitmproxy-ca-cert.pem`), and query the addon through `mitmproxy-cli`. `openssl` must be on `PATH` to generate self-signed certificates for the local HTTPS test origin.

See [testing.md](testing.md) for the full test conventions and the independent fresh-context Agent Experience (AX/UX) evaluation protocol.

To manually send an HTTPS request through a local mitmproxy instance using its generated CA:

```bash
curl --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem -x http://localhost:8080 https://example.com/
```
