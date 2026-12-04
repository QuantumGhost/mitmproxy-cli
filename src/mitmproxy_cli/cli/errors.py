"""Failures of the CLI and the exit codes they map to.

Exit codes are part of the interface: scripts branch on them.
"""

from __future__ import annotations

from enum import IntEnum

from mitmproxy_cli.models import ApiModel


class ExitCode(IntEnum):
    OK = 0
    INTERNAL_ERROR = 1
    USAGE = 2
    CONNECTION = 3
    NOT_FOUND = 4
    INVALID_REQUEST = 5
    API_ERROR = 6
    TIMEOUT = 7
    UNAUTHORIZED = 8


EXIT_CODE_DESCRIPTIONS: tuple[tuple[ExitCode, str], ...] = (
    (ExitCode.OK, "Success."),
    (ExitCode.INTERNAL_ERROR, "Unexpected failure inside mitmproxy-cli."),
    (
        ExitCode.USAGE,
        "Invalid command line: unknown command, missing argument or malformed value.",
    ),
    (
        ExitCode.CONNECTION,
        "Cannot reach the agent API: mitmproxy is not running with the addon, "
        "or the address is wrong.",
    ),
    (ExitCode.NOT_FOUND, "The flow, its response or its body does not exist."),
    (
        ExitCode.INVALID_REQUEST,
        "The API rejected the request: invalid filter expression or parameter.",
    ),
    (ExitCode.API_ERROR, "The API answered with an error or an unexpected response."),
    (ExitCode.TIMEOUT, "The API did not answer in time."),
    (
        ExitCode.UNAUTHORIZED,
        "The API requires a token that was missing or wrong (--token / MITMPROXY_CLI_TOKEN).",
    ),
)


class CliErrorBody(ApiModel):
    code: str
    message: str
    exit_code: int


class CliErrorOutput(ApiModel):
    """What the CLI writes to stderr in JSON mode when a command fails."""

    error: CliErrorBody


class CliError(Exception):
    """A failure that is reported to the user and ends the process with ``exit_code``."""

    def __init__(self, message: str, exit_code: ExitCode, code: str) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code
        self.code = code

    def to_output(self) -> CliErrorOutput:
        return CliErrorOutput(
            error=CliErrorBody(code=self.code, message=self.message, exit_code=int(self.exit_code))
        )
