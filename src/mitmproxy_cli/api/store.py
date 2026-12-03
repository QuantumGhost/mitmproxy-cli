"""Access to the flows mitmproxy has captured."""

from __future__ import annotations

from typing import Protocol

from mitmproxy import flow
from mitmproxy.addonmanager import AddonManager
from mitmproxy.addons.view import View


class FlowSource(Protocol):
    """The captured flows, in the order mitmproxy recorded them."""

    def all(self) -> list[flow.Flow]: ...

    def get(self, flow_id: str) -> flow.Flow | None: ...

    def count(self) -> int: ...


def find_addon[T](addons: AddonManager, kind: type[T]) -> T | None:
    """First addon of the given kind in mitmproxy's addon chain."""
    for addon in addons.chain:
        if isinstance(addon, kind):
            return addon
    return None


def _resolve(view: View, spec: str) -> list[flow.Flow]:
    # View.resolve is wrapped in mitmproxy's untyped @command.command decorator, so its
    # signature is invisible to type checkers.  Check the result instead of trusting it.
    flows: list[flow.Flow] = []
    for item in view.resolve(spec):
        if isinstance(item, flow.Flow):
            flows.append(item)
    return flows


class ViewFlowSource:
    """Reads flows from mitmproxy's ``View`` addon, which tui and mitmweb both use."""

    def __init__(self, view: View) -> None:
        self._view = view

    def all(self) -> list[flow.Flow]:
        return _resolve(self._view, "@all")

    def get(self, flow_id: str) -> flow.Flow | None:
        return self._view.get_by_id(flow_id)

    def count(self) -> int:
        return len(self.all())
