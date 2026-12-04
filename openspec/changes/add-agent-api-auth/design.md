# Design: add-agent-api-auth

## Context

The addon runs a plain aiohttp app on the mitmproxy event loop. The HTTP
transport is reachable by any local process; the unix socket relies on
filesystem permissions (0600). We add an application-level PSK rather than
TLS because the threat model is "another local process reading captured
flows", not network interception.

## Goals / Non-Goals

- Goals: gate the HTTP transport with a shared secret; make streamed-body
  readability observable; keep the CLI and API contracts documented and
  machine-readable.
- Non-Goals: TLS, per-route authorization, rotating tokens, remote (non-local)
  listeners.

## Decisions

1. **Option, not a separate flag** — `agent_api_token` (str, default empty)
   is the single source of truth. Empty + HTTP transport ⇒ generate with
   `secrets` at startup and log it; empty + unix transport ⇒ auth disabled;
   non-empty ⇒ both transports validate. This keeps the address string as the
   only other option and avoids a boolean + string combination matrix.
2. **Delivery of the generated token** — mitmdump/mitmweb: one prominent log
   line containing the full token (logs are how the operator reads these
   frontends); tui: written to the tui log pane, never stdout. README warns
   that redirected output captures the token.
3. **Comparison and error shape** — constant-time comparison; `401` with the
   existing JSON error body shape and code `unauthorized`. The message
   explicitly names where to find the token so an agent can self-recover.
4. **CLI mapping** — new exit code for `401` (single new row in the existing
   exit-code table; the `commands` manifest and README are regenerated from
   the same source). `--token` / `MITMPROXY_CLI_TOKEN` attach the same
   `Authorization` header for both transports.
5. **Status extension** — add `store_streamed_bodies` (bool) to the status
   payload so agents can decide whether `flow body` on a streamed flow can
   succeed. Purely additive field.
6. **Test refactor in stage 2** — httpx is already a dependency; using
   `verify=<confdir CA>` removes the external curl process and keeps
   HTTP/HTTPS assertions identical. Kept out of stage 1 so the functional
   commit and the test-infra commit are independently revertable.

## Risks / Trade-offs

- A PSK in logs: accepted for local use; documented. The unix transport stays
  token-free by default so the common path gains no friction.
- Generated tokens change on every restart: acceptable; the delivery contract
  is "read it from startup logs".
- `store_streamed_bodies` costs memory when users enable it; documented as an
  explicit trade-off, never auto-enabled.
