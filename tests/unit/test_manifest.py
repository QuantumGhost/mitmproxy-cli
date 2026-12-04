"""The machine-readable CLI description."""

from __future__ import annotations

import click

from mitmproxy_cli.cli.main import cli
from mitmproxy_cli.cli.manifest import PROG_NAME
from mitmproxy_cli.cli.manifest import AgentCommand
from mitmproxy_cli.cli.manifest import build_manifest


def test_manifest_covers_the_real_interface() -> None:
    manifest = build_manifest(cli)
    assert manifest.name == PROG_NAME
    assert manifest.version
    assert manifest.output_formats == ["json", "text"]

    documented = {command.name for command in manifest.commands}
    assert documented == {
        "commands",
        "flow body",
        "flow show",
        "flows list",
        "schema",
        "status",
    }
    assert all(command.usage.startswith(f"{PROG_NAME} ") for command in manifest.commands)
    assert all(command.summary for command in manifest.commands)


def test_manifest_documents_every_command_option() -> None:
    manifest = build_manifest(cli)
    listed = next(c for c in manifest.commands if c.name == "flows list")
    names = {name for option in listed.options for name in option.names}
    assert {"-f", "--filter", "-n", "--limit", "--offset", "--order", "--wait"} <= names
    limit = next(o for o in listed.options if "--limit" in o.names)
    assert limit.type == "integer"
    assert limit.default == "100"
    assert (limit.minimum, limit.maximum) == (1.0, 1000.0)
    order = next(o for o in listed.options if "--order" in o.names)
    assert order.choices == ["asc", "desc"]
    wait = next(o for o in listed.options if "--wait" in o.names)
    assert wait.type == "number"
    assert (wait.minimum, wait.maximum) == (0.0, 300.0)

    body = next(c for c in manifest.commands if c.name == "flow body")
    assert [a.name for a in body.arguments] == ["flow_id"]
    assert body.arguments[0].required


def test_manifest_documents_global_options_and_environment() -> None:
    manifest = build_manifest(cli)
    names = {name for option in manifest.global_options for name in option.names}
    assert {"--socket", "--url", "--token", "-o", "--output", "--timeout"} <= names

    environment = {var.name for var in manifest.environment}
    assert environment == {
        "MITMPROXY_CLI_SOCKET",
        "MITMPROXY_CLI_URL",
        "MITMPROXY_CLI_TOKEN",
        "MITMPROXY_CLI_OUTPUT",
        "MITMPROXY_CLI_TIMEOUT",
    }
    for var in manifest.environment:
        assert var.description
    assert all(code.description for code in manifest.exit_codes)


def test_manifest_commands_describe_output_and_examples() -> None:
    for name in ("status", "flows list", "flow show", "flow body", "commands", "schema"):
        command = next(c for c in build_manifest(cli).commands if c.name == name)
        assert command.output, name
        assert command.examples, name


def test_manifest_is_json_round_trippable() -> None:
    assert build_manifest(cli).model_dump_json()


def test_agent_command_builds_a_click_epilog() -> None:
    command = AgentCommand(
        "demo",
        callback=lambda: None,
        params=[],
        help="Demo command.",
        output="Nothing.",
        examples=("demo --flag",),
    )
    assert command.examples == ("demo --flag",)
    assert command.epilog == "Examples:\n  demo --flag"


def test_agent_command_epilog_is_none_without_examples() -> None:
    command = AgentCommand("demo", callback=lambda: None, params=[], help="Demo.")
    assert command.epilog is None


def test_unknown_param_types_fall_back_to_their_name() -> None:
    @cli.command("probe", cls=AgentCommand, help="Probe with exotic options.", output="Nothing.")
    @click.option("--when", type=click.DateTime(), help="Point in time.")
    @click.option("--loud", is_flag=True, default=True, help="Be loud by default.")
    @click.pass_context
    def probe(
        ctx: click.Context, when: object, loud: bool
    ) -> None:  # pragma: no cover - manifest only
        """Never executed; the command exists for the manifest test."""

    command = next(c for c in build_manifest(cli).commands if c.name == "probe")
    when = next(o for o in command.options if "--when" in o.names)
    assert when.type == "datetime"
    loud = next(o for o in command.options if "--loud" in o.names)
    assert loud.type == "boolean"
    assert loud.default == "true"

    del cli.commands["probe"]  # keep the real interface clean for the other tests


def test_help_flag_and_version() -> None:
    from mitmproxy_cli.cli.main import main

    assert main(["--help"]) == 0
    assert main(["--version"]) == 0
