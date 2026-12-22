# mitmproxy-cli

[![CI](https://github.com/QuantumGhost/mitmproxy-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/QuantumGhost/mitmproxy-cli/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/QuantumGhost/mitmproxy-cli/badges/coverage.json)](https://github.com/QuantumGhost/mitmproxy-cli/actions/workflows/ci.yml)

Let AI agents read the network traffic your [mitmproxy](https://mitmproxy.org) session captures.

## Why mitmproxy-cli?

When debugging an app or API with mitmproxy, getting captured traffic into an AI coding assistant usually means hunting for a request in `mitmproxy` or `mitmweb`, copying headers and payloads by hand, and pasting them into chat.

`mitmproxy-cli` removes that manual loop. Load it as a normal `-s` addon in your mitmproxy session, and your AI agent (or shell scripts) can search, filter, wait for, and inspect captured traffic directly from the command line — while you keep using mitmproxy as usual.

## What it does

- **Works with every mitmproxy frontend**: Load the same addon in `mitmproxy` (TUI), `mitmweb`, or `mitmdump`. Keep browsing traffic interactively while your agent queries the exact same session.
- **Read-only by design**: Agents can inspect everything mitmproxy captures, without modifying or interfering with live traffic.
- **Built for AI agents to explore on their own**: Just tell your agent that `mitmproxy-cli` is available. It can discover every command, flag, and option by running `mitmproxy-cli commands`, and gets structured JSON output by default.
- **Readable for humans too**: Pass `--output text` (`-o text`) to any command for a compact table or HTTP-style request/response view.
- **Filter and wait with mitmproxy expressions**: Search captured traffic using the mitmproxy filter syntax you already know (such as `~m POST & ~u /api/`), sort newest-first, or wait until a matching request arrives.
- **Safe with large and binary traffic**: Inspect HTTP requests, responses, timings, and WebSocket / TCP / UDP / DNS messages without flooding context. Large payloads and long message streams are automatically capped, binary bodies are encoded safely instead of corrupting output, and any body can be exported directly to a file.
- **Zero-config local use**: Connects locally on your machine out of the box with no ports to configure. When you do need to connect over HTTP (for example across a container or remote host), token authentication is enabled automatically.

## Quick start

Requires Python 3.15+ and [uv](https://docs.astral.sh/uv/).

### 1. Install

```bash
uv sync
```

This installs `mitmproxy`, `mitmweb`, `mitmdump`, and `mitmproxy-cli` into `.venv/bin` (activate `.venv/bin/activate` or prefix commands with `uv run`).

### 2. Start mitmproxy with the addon

Launch whichever mitmproxy frontend you prefer with `-s src/mitmproxy_cli/addon.py`:

```bash
mitmproxy -s src/mitmproxy_cli/addon.py
# or
mitmweb   -s src/mitmproxy_cli/addon.py
# or
mitmdump  -s src/mitmproxy_cli/addon.py
```

### 3. Inspect captured traffic

Check that `mitmproxy-cli` can see your running session:

```bash
mitmproxy-cli status
```

List recent matching requests (using mitmproxy filter syntax):

```bash
mitmproxy-cli flows list --filter '~m POST & ~u example.com' --order desc
```

Wait up to 30 seconds for the next matching request to arrive:

```bash
mitmproxy-cli flows list --filter '~u /api/login' --wait 30
```

Inspect a single flow in full (or add `--output text` for a quick human-readable view):

```bash
mitmproxy-cli flow show <FLOW_ID>
mitmproxy-cli --output text flow show <FLOW_ID>
```

Save a response (or request) body directly to a file:

```bash
mitmproxy-cli flow body <FLOW_ID> -O response.bin
mitmproxy-cli flow body <FLOW_ID> --part request -O request.bin
```

### Using with an AI agent

Once mitmproxy is running with the addon, simply tell your agent:

> Traffic is being captured in mitmproxy. Use `mitmproxy-cli` to inspect it (run `mitmproxy-cli commands` to see all available commands and options).

## Commands

| Command | What it does |
| --- | --- |
| `mitmproxy-cli status` | Check that mitmproxy is running, see its listen addresses, flow count, and active view filter. |
| `mitmproxy-cli flows list` | List and filter captured flows (`--filter`, `--order desc`, `--limit`, `--offset`, `--wait`). |
| `mitmproxy-cli flow show <FLOW_ID>` | Show full details for one flow: request, response, headers, timings, and WebSocket/TCP/UDP/DNS messages. |
| `mitmproxy-cli flow body <FLOW_ID>` | Export a request or response body to stdout or a file (`--part`, `--format`, `-O`). |
| `mitmproxy-cli commands` | Print a self-describing reference of all CLI commands, flags, and options (ideal for agents). |
| `mitmproxy-cli schema` | Print the endpoints exposed by the addon, if you want to call it directly without the CLI. |

Run `mitmproxy-cli --help` or `mitmproxy-cli <COMMAND> --help` for full option details.

## Common options

### Connecting over HTTP (optional)

Local connections work automatically without extra flags. If your agent runs in another container or on another host, expose the addon over HTTP:

```bash
mitmweb -s src/mitmproxy_cli/addon.py --set agent_api=http://localhost:18765
```

When serving over HTTP, authentication is required. If you do not set `--set agent_api_token=<secret>`, mitmproxy generates a one-time token and prints `MITMPROXY_CLI_TOKEN=...` in its log at startup. Point the CLI at it using flags or environment variables:

```bash
export MITMPROXY_CLI_URL=http://localhost:18765
export MITMPROXY_CLI_TOKEN=<token>
mitmproxy-cli flows list
```

### Practical mitmproxy tips

- **Large streamed bodies**: If you use mitmproxy's `stream_large_bodies` option, streamed bodies are not retained in memory by default. Add `--set store_streamed_bodies=true` if you want those bodies to remain inspectable through `mitmproxy-cli`.
- **Long-running `mitmdump` captures**: To keep memory usage bounded while `mitmdump` retains flows for inspection, restrict what gets stored using mitmproxy's `--set view_filter=<expr>`.

## Architecture and technical reference

For how the addon and CLI work under the hood — including transport and token security, body encoding and truncation rules, HTTP API endpoints, and exit codes — see [architecture.md](architecture.md). For automated verification and independent agent UX evaluation guidelines, see [testing.md](testing.md).
