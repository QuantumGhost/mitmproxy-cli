# mitmproxy-cli

Expose the traffic [mitmproxy](https://mitmproxy.org) captures to AI agents through a
local API and a self-describing command line tool.

An addon inside mitmproxy serves a read-only HTTP API — over a Unix socket by
default, plain HTTP optionally. A separate CLI, `mitmproxy-cli`, talks to that API
and prints the captured flows as JSON (default, for machines) or compact text (for
a quick look). Agents discover the interface from the tool itself: every command
documents its arguments, options, output and exit codes.

- Works with `mitmproxy` (tui), `mitmweb` and `mitmdump`: the addon only uses
  mitmproxy's common addon API and the flow store all frontends share.
- Results on stdout, diagnostics on stderr, stable exit codes; JSON output can
  be piped and parsed directly.
- Binary bodies never corrupt JSON: the API encodes each body explicitly and
  reports `binary`, `truncated` and the encoding used.

## Install

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). From this repository:

```bash
uv sync                # creates .venv and installs mitmproxy + mitmproxy-cli
```

The addon and the CLI live in the same environment: `mitmdump`, `mitmweb`,
`mitmproxy` and `mitmproxy-cli` are all in `.venv/bin`.

## Run mitmproxy with the addon

Point mitmproxy at the addon script, exactly as with any `-s` addon:

```bash
mitmproxy -s .venv/lib/python3.13/site-packages/mitmproxy_cli/addon.py
mitmweb   -s .venv/lib/python3.13/site-packages/mitmproxy_cli/addon.py
mitmdump  -s .venv/lib/python3.13/site-packages/mitmproxy_cli/addon.py
```

(Any path works as long as the `mitmproxy_cli` package is importable; the one
above is where `uv sync` puts it.)

The addon adds one mitmproxy option:

| Option | Default | Meaning |
| --- | --- | --- |
| `agent_api` | `unix://$XDG_RUNTIME_DIR/mitmproxy.sock` | Where the API listens: `unix:///absolute/path`, `http://[host][:port]` (host defaults to `localhost`, port to `18765`) or `off` to disable. |
| `agent_api_token` | empty | Shared secret the API requires as `Authorization: Bearer mitmproxy-<token>`. Mandatory for `http://` addresses (a random token is generated and logged when left empty); optional for unix sockets, empty means unauthenticated. |

```bash
mitmdump -s .../addon.py --set agent_api=http://localhost:18765
mitmweb  -s .../addon.py --set agent_api=unix:///tmp/agent.sock
```

The socket file is created with mode `0600`, replaced if a crashed process left
it behind, and refused while another live process still serves it. On shutdown
the socket is removed. Binding a non-loopback HTTP address logs a warning.

### Token authentication

The HTTP transport is protected by a pre-shared key: every request must carry
`Authorization: Bearer mitmproxy-<token>`, anything else gets `401` with the
machine-readable error code `unauthorized` (CLI exit code 8, whose message
points at the token's sources).

- `agent_api=http://...` without `agent_api_token`: a random token
  (`secrets.token_urlsafe`) is generated at startup and delivered as a prominent
  `ALERT` log line — the terminal scrollback of `mitmdump`/`mitmweb`, the log
  pane of the `mitmproxy` tui — showing `MITMPROXY_CLI_TOKEN=<token>`.
  Configure `agent_api_token` yourself to avoid the delivery step.
- `agent_api=unix://...`: no token by default (the socket's `0600` mode already
  restricts who can connect); set `agent_api_token` to require one anyway.

Two caveats around the delivery: `mitmproxy -q` silences even `ALERT` records,
so a generated token would never be shown — configure `agent_api_token`
explicitly when you run quiet. And redirected output ends up in a file: if
`mitmdump > capture.log` generated your token, the token is in that file.

The CLI sends the token with `--token` or `MITMPROXY_CLI_TOKEN`.

### Streamed bodies

mitmproxy can forward large bodies without buffering them
(`--set stream_large_bodies=3m`). Bodies streamed that way are not stored, so
the API reports them as `available: false` — mitmproxy holds no bytes for
them, and no CLI option can bring them back. To trade memory for
inspectability, also set `--set store_streamed_bodies=true`: streamed bodies are
then stored and readable like any other. The default stays off; `status`
reports the current value in `store_streamed_bodies`, and the text renderer
adds a hint line whenever it is off.

One memory note: `mitmdump` on its own does not keep flows around, so the addon
installs mitmproxy's `View` addon in that frontend — captured flows then stay in
memory for the API to read, exactly as the tui and mitmweb already do. To bound
that memory on long-running captures, restrict what is stored with
`--set view_filter=<filter expression>` on the mitmproxy side; the API always
reports the active `view_filter` in `status`.

## The CLI

```text
mitmproxy-cli [GLOBAL OPTIONS] COMMAND [ARGS]...

  --socket PATH   Unix socket of the agent API.  Default: $XDG_RUNTIME_DIR/mitmproxy.sock
  --url URL       HTTP URL of the agent API, e.g. http://localhost:18765
  --token TOKEN   Token the agent API requires (mitmproxy's agent_api_token)
  -o, --output    json (default) or text
  --timeout SECS  Seconds to wait for the API to answer (default 30)
```

`--socket`, `--url`, `--token`, `--output` and `--timeout` can also come from
`MITMPROXY_CLI_SOCKET`, `MITMPROXY_CLI_URL`, `MITMPROXY_CLI_TOKEN`,
`MITMPROXY_CLI_OUTPUT` and `MITMPROXY_CLI_TIMEOUT`.

| Command | Purpose |
| --- | --- |
| `status` | Proxy, API and flow store status. |
| `flows list` | List captured flows, with mitmproxy filter expressions, paging, ordering and `--wait` for the first match. Default order is oldest first; use `--order desc` when the newest traffic matters. |
| `flow show FLOW_ID` | One flow in full: request, response, connections, timings, WebSocket / TCP / UDP / DNS messages. |
| `flow body FLOW_ID` | One body as bytes, written to stdout or a file. |
| `commands` | A machine-readable description of the whole CLI: every command, option, output, example and exit code. |
| `schema` | The HTTP API's own endpoint description, for direct API calls. |

`mitmproxy-cli commands` is the entry point for agents: it describes the
interface in JSON, so nothing has to be guessed or scraped from help text.
`mitmproxy-cli COMMAND --help` explains a single command.

### Example session

```bash
$ mitmproxy-cli status
{ "api_version": "1", "pid": 1234, "proxy": [{"mode": "regular", "listen": ["127.0.0.1:8080"]], "flow_count": 3, ... }

$ mitmproxy-cli flows list --filter '~m POST & ~u example.com' --order desc
{ "flows": [ ... one summary per flow ... ], "total": 1, "limit": 100, "offset": 0, "order": "desc", "filter": "~m POST & ~u example.com" }

$ mitmproxy-cli --output text flows list
INDEX  ID                                    METHOD   STATUS       SIZE       TIME  URL
    0  5aa1da6d-b1b0-405e-bd7a-a756172715d9  GET         200         26        4ms  http://127.0.0.1:19001/json
# 1 of 1 flows

$ mitmproxy-cli --output text flow show 5aa1da6d-...
Flow 5aa1da6d-... (http)
Started 2026-12-03T15:58:10.408Z, duration 3ms
Client 127.0.0.1:41716 -> Server 127.0.0.1:19001 (mode regular, TLS no)
--- Request ---
POST /echo HTTP/1.1
Content-Type: application/json

{"x": 1}
--- Response ---
HTTP/1.1 200 OK
Content-Type: application/json

{"x": 1}

$ mitmproxy-cli flow body 5aa1da6d-... > body.bin
```

### Binary bodies

`flow show` embeds bodies as JSON; every body says how it is encoded:

- `--body-format auto` (default): text bodies as `text`, binary bodies as `base64`.
- `text` / `base64` / `hex`: force one encoding; `none`: omit bodies (metadata stays).
- `--max-body-bytes N` truncates long bodies; the body then reports `"truncated": true`
  and its full `size`.
- `--max-messages N` (default 200) keeps only the newest WebSocket and TCP/UDP
  messages, so a long-lived stream cannot blow up the output;
  `"messages_truncated": true` and the message indexes show what was left out.

`flow body` writes one body as raw bytes instead:

- `--format raw`: the bytes as they went over the wire (Content-Encoding intact);
  the wire format headers say `X-Body-Format` and `X-Body-Content-Encoding`.
- `--format decoded` (default): with Content-Encoding (gzip, brotli, ...) undone.
- `--format text`: decoded to UTF-8; `base64` / `hex`: the decoded bytes, encoded.
- `--part request` or `response`; `-O FILE` writes to a file.

Text is decoded with the charset the headers declare; without one,
[charset-normalizer](https://charset-normalizer.readthedocs.io/) detects it.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success. |
| 1 | Unexpected failure inside mitmproxy-cli. |
| 2 | Invalid command line. |
| 3 | Cannot reach the agent API (mitmproxy not running with the addon, wrong address). |
| 4 | The flow, its response or its body does not exist. |
| 5 | The API rejected the request (invalid filter or parameter). |
| 6 | The API answered with an error or an unexpected response. |
| 7 | The API did not answer in time. |
| 8 | The API requires a token that was missing or wrong (`--token` / `MITMPROXY_CLI_TOKEN`). |

Failures are reported on stderr: in JSON mode as a JSON object
(`{"error": {"code": ..., "message": ..., "exit_code": ...}}`), otherwise as plain
text. Command line usage errors (exit code 2: unknown command, missing argument,
invalid value) are the exception — they come from the argument parser itself and
are plain text in both modes.

## The HTTP API

`mitmproxy-cli schema` documents it; the endpoints are:

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/status` | Proxy, API and flow store status. |
| `GET /api/v1/flows` | Flow listing: `filter`, `limit`, `offset`, `order`, `wait`. |
| `GET /api/v1/flows/{flow_id}` | One flow: `body`, `max_body_bytes`. |
| `GET /api/v1/flows/{flow_id}/request/body` | Request body: `format`. |
| `GET /api/v1/flows/{flow_id}/response/body` | Response body: `format`. |
| `GET /api/v1/schema` | This description. |

Every response carries `X-Mitmproxy-Cli-Api-Version`; errors are JSON
(`{"error": {"code": ..., "message": ...}}`) with the matching HTTP status.

### curl through the proxy with mitmproxy's temporary CA

The CA mitmproxy generates on the fly lives in its confdir:

```bash
curl --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem -x http://localhost:8080 https://example.com/
```

## Development

```bash
uv run pytest                    # unit + integration tests, with coverage
uv run pytest tests/unit -q      # fast tests only
uv run mypy                      # strict type check of src and tests
uv run mypy src
```

Integration tests spawn real `mitmdump` / `mitmweb` / `mitmproxy` processes
(the tui on a pty), drive traffic with httpx through the proxy — HTTPS verified
against mitmproxy's temporary CA — and talk to the addon through the CLI. Only
`openssl` is needed on PATH, for the self-signed certificate of the HTTPS test
origin.
