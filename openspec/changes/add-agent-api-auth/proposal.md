# Proposal: add-agent-api-auth

## Why

The HTTP transport (`agent_api=http://...`) currently accepts any client that
can reach the port. Over TCP this is a real exposure: any local process can
read captured flows (which include cookies, tokens, and bodies). The unix
socket is protected by filesystem permissions, but the HTTP transport needs an
application-level secret.

Also, streamed bodies are currently documented only as "may be unavailable";
mitmproxy's `store_streamed_bodies` option determines whether they can be read
at all, and agents have no signal for it.

## What Changes

1. **PSK authentication** — new mitmproxy option `agent_api_token`:
   - required (and auto-generated at startup, delivered to the user) when
     `agent_api` is an HTTP address;
   - optional for the unix socket transport, disabled by default, validated
     when set.
   - Requests must present `Authorization: Bearer mitmproxy-<psk>`;
     mismatches get a `401` JSON error (`unauthorized`) whose message points
     the agent at the token source. The CLI gains `--token` /
     `MITMPROXY_CLI_TOKEN` and maps `401` to a distinct, documented exit code.
2. **Streamed-body visibility** — `status` reports the current
   `store_streamed_bodies` value; README documents the
   `stream_large_bodies` / `store_streamed_bodies` combination semantics and
   the memory trade-off. No default behavior changes.
3. **Test transport refactor (separate commit)** — integration tests move from
   curl to httpx with the mitmproxy temp CA as the trust store; assertions
   unchanged; coverage gate unchanged.

## Out of scope

- No TLS on the HTTP transport (the token mitigates reading, not sniffing).
- No per-command authorization granularity; the PSK is all-or-nothing.
- No change to `flows list` filtering (already implemented).

## Staged delivery

Stage 1 is the functional work (items 1–2); stage 2 is the test refactor
(item 3). Each stage is committed separately and must pass
`ruff check` + `mypy` (strict) + `pytest --cov` (coverage gate ≥ 90%).
