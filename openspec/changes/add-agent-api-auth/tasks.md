# Tasks: add-agent-api-auth

## Stage 1 — functionality (commit 1)

- [ ] 1.1 Add the `agent_api_token` option (str, default empty) to the addon;
      generate a random PSK with `secrets` at startup when the transport is
      HTTP and no token was given.
- [ ] 1.2 Reject `Authorization: Bearer mitmproxy-<psk>` mismatches with a
      `401` JSON error (code `unauthorized`) whose message points at the token
      source; constant-time comparison; disabled when the token is empty and
      the transport is a unix socket.
- [ ] 1.3 Deliver the generated token: mitmdump/mitmweb via one prominent log
      line; tui via the tui log pane (never stdout).
- [ ] 1.4 CLI: `--token` / `MITMPROXY_CLI_TOKEN`; attach the Authorization
      header for both transports; map `401` to a new exit code; regenerate the
      `commands` manifest and README exit-code table from the same source.
- [ ] 1.5 `status` payload gains `store_streamed_bodies`; README documents the
      `stream_large_bodies` / `store_streamed_bodies` combination and memory
      trade-off.
- [ ] 1.6 Unit + integration tests: HTTP token required/validated, unix
      optional, 401 → CLI exit code, status field present; ruff + mypy strict
      + `pytest --cov` green (≥ 90%).

## Stage 2 — test transport refactor (commit 2)

- [ ] 2.1 Replace curl subprocesses in integration tests with httpx requests
      using the mitmproxy temp CA as the trust store; keep every assertion's
      semantics (status codes, bodies, truncation, exit codes) unchanged.
- [ ] 2.2 Confirm coverage stays ≥ 90% and the whole suite is green; commit
      separately from stage 1.

## Verification

- Both stages: `uv run ruff check`, `uv run mypy`, `uv run pytest --cov`.
- Independent agent regression per `exp-test.md`, focusing on: 401/token full
  chain, optional unix-socket token, streamed-body docs and status hint,
  httpx-migration equivalence.
