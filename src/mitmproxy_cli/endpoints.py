"""Paths of the agent API, shared by the server and the CLI."""

from __future__ import annotations

from urllib.parse import quote

API_VERSION = "1"
API_PREFIX = f"/api/v{API_VERSION}"
VERSION_HEADER = "X-Mitmproxy-Cli-Api-Version"

STATUS_PATH = f"{API_PREFIX}/status"
FLOWS_PATH = f"{API_PREFIX}/flows"
FLOW_PATH = f"{API_PREFIX}/flows/{{flow_id}}"
REQUEST_BODY_PATH = f"{API_PREFIX}/flows/{{flow_id}}/request/body"
RESPONSE_BODY_PATH = f"{API_PREFIX}/flows/{{flow_id}}/response/body"
SCHEMA_PATH = f"{API_PREFIX}/schema"


def flow_path(flow_id: str) -> str:
    return FLOW_PATH.format(flow_id=quote(flow_id, safe=""))


def request_body_path(flow_id: str) -> str:
    return REQUEST_BODY_PATH.format(flow_id=quote(flow_id, safe=""))


def response_body_path(flow_id: str) -> str:
    return RESPONSE_BODY_PATH.format(flow_id=quote(flow_id, safe=""))
