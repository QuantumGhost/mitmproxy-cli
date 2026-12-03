"""``python -m mitmproxy_cli.cli`` runs the CLI."""

import sys

from mitmproxy_cli.cli.main import main

if __name__ == "__main__":
    sys.exit(main())  # pragma: no cover - executes only as `python -m`
