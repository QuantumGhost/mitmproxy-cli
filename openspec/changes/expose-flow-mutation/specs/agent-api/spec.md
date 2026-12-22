# Spec Delta

## ADDED Requirements

### Requirement: Write endpoints and schema discovery

The `/api/v1` API SHALL expose `GET`/`PUT`/`POST`/`DELETE /api/v1/rules`,
`GET`/`PUT /api/v1/intercept`, `PATCH /api/v1/flows/{flow_id}`,
`POST /api/v1/flows/{flow_id}/{resume,kill,revert,duplicate,replay}`, and
`POST /api/v1/flows` gated by `agent_api_allow_write`. `GET /api/v1/status`
SHALL include `write_enabled`, and `GET /api/v1/schema` SHALL include HTTP
methods and request payload descriptions for every endpoint.

#### Scenario: Schema advertises mutating endpoints

- **WHEN** a client calls `GET /api/v1/schema`
- **THEN** the returned schema lists each read and write endpoint with its HTTP
  method, path, parameters, and write-gate requirement

#### Scenario: Write gate enforced before mutation handlers

- **WHEN** `agent_api_allow_write` is `false` and a client calls
  `POST /api/v1/flows/{id}/replay`
- **THEN** the API returns HTTP `403` with error code `write_disabled` and
  `X-Mitmproxy-Cli-Api-Version` header
