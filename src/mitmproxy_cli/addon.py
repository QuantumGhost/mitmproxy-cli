"""mitmproxy addon entry point.

Load it with ``mitmproxy -s /path/to/mitmproxy_cli/addon.py``; tui, mitmweb and
mitmdump all use the same addon loader.  The package must be importable from
mitmproxy's Python environment.
"""

from mitmproxy_cli.api.addon import AgentApiAddon

addons = [AgentApiAddon()]
