"""Reading flows from mitmproxy's View addon."""

from __future__ import annotations

from mitmproxy.addons.proxyserver import Proxyserver
from mitmproxy.addons.view import View
from mitmproxy.test import taddons
from mitmproxy.test import tflow
import pytest

from mitmproxy_cli.api.store import ViewFlowSource
from mitmproxy_cli.api.store import find_addon


def test_find_addon() -> None:
    with taddons.context() as tctx:
        view = View()
        tctx.master.addons.add(view)
        assert find_addon(tctx.master.addons, View) is view
        assert find_addon(tctx.master.addons, Proxyserver) is None


def test_view_flow_source() -> None:
    view = View()
    first = tflow.tflow(resp=True)
    second = tflow.ttcpflow()
    view.add([first, second])

    source = ViewFlowSource(view)
    assert [f.id for f in source.all()] == [first.id, second.id]
    assert source.get(first.id) is first
    assert source.get("missing") is None
    assert source.count() == 2


def test_view_flow_source_ignores_unexpected_resolve_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    view = View()
    expected = tflow.tflow()
    view.add([expected])

    # View.resolve is untyped upstream; make sure a wrong result cannot leak through.
    def mixed_resolve(spec: str) -> list[object]:
        return [expected, "junk", 42]

    monkeypatch.setattr(view, "resolve", mixed_resolve)
    assert ViewFlowSource(view).all() == [expected]
