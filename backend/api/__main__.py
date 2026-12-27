"""Run the Core API server (Day 19).

    python -m backend.api [--host 127.0.0.1] [--port 8000]

Compared with calling ``uvicorn`` directly:

* **Proxy headers are off.** ``X-Forwarded-*`` is believed only from the addresses in
  ``FORWARDED_ALLOW_IPS``; uvicorn's own default also believes every local process.
* **Logs** use ``LOG_LEVEL`` and ``LOG_FORMAT`` from the first line.
* **Configuration errors** exit with code 2 and one line without values, so a supervisor
  can tell them from a crash.
"""

import argparse
import contextlib
import sys
from collections.abc import Sequence
from typing import Any

import uvicorn
from pydantic import ValidationError

from backend.common.config import Settings, describe_settings_error, get_settings
from backend.common.production import UnsafeConfigurationError

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CONFIG = 2


def server_options(settings: Settings) -> dict[str, Any]:
    """The uvicorn options that matter for security and logging."""
    forwarders = settings.forwarded_allow_ips_list
    return {
        "proxy_headers": bool(forwarders),
        "forwarded_allow_ips": forwarders,
        "server_header": False,
        "log_config": None,  # configured by configure_api_logging
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.api", description="Run the Core API.")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    try:
        settings = get_settings()
        from backend.api.main import app, configure_api_logging  # builds the application
    except ValidationError as exc:
        print(describe_settings_error(exc), file=sys.stderr)
        return EXIT_CONFIG
    except UnsafeConfigurationError as exc:
        print(f"configuration error: {'; '.join(exc.problems)}", file=sys.stderr)
        return EXIT_CONFIG
    configure_api_logging(settings)
    server = uvicorn.Server(
        uvicorn.Config(app, host=args.host, port=args.port, **server_options(settings))
    )
    # uvicorn re-raises SIGINT after its graceful shutdown.
    with contextlib.suppress(KeyboardInterrupt):
        server.run()
    return EXIT_OK if server.started else EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
