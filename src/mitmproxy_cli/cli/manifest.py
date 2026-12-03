"""Machine-readable description of the command line interface.

Agents should not have to guess: ``mitmproxy-cli commands`` prints every
command with its arguments, options, output and exit codes.  The description is
derived from the same click definitions that parse the command line, so it
cannot drift from the real interface.
"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Sequence

import click

from mitmproxy_cli import __version__
from mitmproxy_cli.cli.errors import EXIT_CODE_DESCRIPTIONS
from mitmproxy_cli.models import ApiModel

PROG_NAME = "mitmproxy-cli"

_UNSET = getattr(click.core, "UNSET", None)
"""click 8.5 marks options without a default with this sentinel instead of None."""


class OptionDoc(ApiModel):
    names: list[str]
    type: str
    required: bool
    default: str | None
    choices: list[str]
    minimum: float | None
    maximum: float | None
    envvar: str | None
    help: str


class ArgumentDoc(ApiModel):
    name: str
    type: str
    required: bool
    help: str


class CommandDoc(ApiModel):
    name: str
    summary: str
    description: str
    usage: str
    arguments: list[ArgumentDoc]
    options: list[OptionDoc]
    output: str
    examples: list[str]


class ExitCodeDoc(ApiModel):
    code: int
    name: str
    description: str


class EnvironmentDoc(ApiModel):
    name: str
    description: str


class Manifest(ApiModel):
    """Everything an agent needs to drive the CLI."""

    name: str
    version: str
    summary: str
    usage: str
    output_formats: list[str]
    global_options: list[OptionDoc]
    commands: list[CommandDoc]
    exit_codes: list[ExitCodeDoc]
    environment: list[EnvironmentDoc]


class AgentCommand(click.Command):
    """A click command that also documents what it prints and how to call it."""

    def __init__(
        self,
        name: str,
        callback: Callable[..., object],
        params: list[click.Parameter],
        help: str | None = None,
        *,
        output: str = "",
        examples: Sequence[str] = (),
    ) -> None:
        super().__init__(
            name,
            callback=callback,
            params=params,
            help=help,
            epilog=_epilog(examples),
        )
        self.output = output
        self.examples = tuple(examples)


def _epilog(examples: Sequence[str]) -> str | None:
    if not examples:
        return None
    return "Examples:\n" + "\n".join(f"  {example}" for example in examples)


def _type_name(param: click.Parameter) -> str:
    param_type = param.type
    if isinstance(param_type, click.IntRange):
        return "integer"
    if isinstance(param_type, click.FloatRange):
        return "number"
    if isinstance(param_type, click.Choice):
        return "string"
    if isinstance(param_type, click.Path):
        return "path"
    return {"text": "string", "float": "number"}.get(param_type.name, param_type.name)


def _default(value: object) -> str | None:
    if value is None or value is False or (_UNSET is not None and value is _UNSET):
        return None
    if value is True:
        return "true"
    return str(value)


def _names(param: click.Option) -> str:
    return "/".join(param.opts)


def _envvar(param: click.Option) -> str | None:
    envvar = param.envvar
    if isinstance(envvar, str):
        return envvar
    return envvar[0] if envvar else None


def _option_doc(param: click.Option) -> OptionDoc:
    param_type = param.type
    choices = (
        [str(choice) for choice in param_type.choices]
        if isinstance(param_type, click.Choice)
        else []
    )
    minimum: float | None = None
    maximum: float | None = None
    if isinstance(param_type, click.IntRange | click.FloatRange):
        minimum, maximum = param_type.min, param_type.max
    return OptionDoc(
        names=[*param.opts, *param.secondary_opts],
        type="boolean" if param.is_flag else _type_name(param),
        required=param.required,
        default=_default(param.default),
        choices=choices,
        minimum=minimum,
        maximum=maximum,
        envvar=_envvar(param),
        help=param.help or "",
    )


def _argument_doc(param: click.Argument) -> ArgumentDoc:
    return ArgumentDoc(
        name=param.name,
        type=_type_name(param),
        required=param.required,
        help=param.help or "",
    )


def _summary(command: click.Command) -> str:
    return command.get_short_help_str(limit=200).replace("\n", " ")


def _usage(path: tuple[str, ...], command: click.Command) -> str:
    pieces = [PROG_NAME, *path, command.options_metavar or "[OPTIONS]"]
    for param in command.params:
        if isinstance(param, click.Argument):
            metavar = param.metavar or (param.name or "arg").upper()
            pieces.append(metavar if param.required else f"[{metavar}]")
    return " ".join(pieces)


def _command_doc(path: tuple[str, ...], command: click.Command) -> CommandDoc:
    return CommandDoc(
        name=" ".join(path),
        summary=_summary(command),
        description=command.help or "",
        usage=_usage(path, command),
        arguments=[
            _argument_doc(param) for param in command.params if isinstance(param, click.Argument)
        ],
        options=[_option_doc(param) for param in command.params if isinstance(param, click.Option)],
        output=command.output if isinstance(command, AgentCommand) else "",
        examples=list(command.examples) if isinstance(command, AgentCommand) else [],
    )


def _command_docs(group: click.Group, prefix: tuple[str, ...]) -> list[CommandDoc]:
    docs: list[CommandDoc] = []
    for name in sorted(group.commands):
        command = group.commands[name]
        path = (*prefix, name)
        if isinstance(command, click.Group):
            docs.extend(_command_docs(command, path))
        else:
            docs.append(_command_doc(path, command))
    return docs


def build_manifest(root: click.Group) -> Manifest:
    """Describe the CLI rooted at ``root``."""
    global_options = [param for param in root.params if isinstance(param, click.Option)]
    return Manifest(
        name=root.name or PROG_NAME,
        version=__version__,
        summary=_summary(root),
        usage=f"{PROG_NAME} [GLOBAL OPTIONS] COMMAND [ARGS]...",
        output_formats=["json", "text"],
        global_options=[_option_doc(param) for param in global_options],
        commands=_command_docs(root, ()),
        exit_codes=[
            ExitCodeDoc(code=int(code), name=code.name.lower(), description=description)
            for code, description in EXIT_CODE_DESCRIPTIONS
        ],
        environment=[
            EnvironmentDoc(
                name=envvar,
                description=f"Default for {_names(param)}: {param.help or ''}",
            )
            for param in global_options
            if (envvar := _envvar(param)) is not None
        ],
    )
