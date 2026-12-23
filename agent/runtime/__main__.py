"""Run the Scanner Agent: ``python -m agent.runtime [--once | --health-check]``.

Configuration comes from ``DPDPA_AGENT_*`` environment variables (see
``agent.runtime.config``).

Exit codes (a supervisor should not restart on 2 or 3; see ``infrastructure/``):

* 0: stopped normally (SIGINT/SIGTERM, or ``--once`` finished);
* 1: unexpected error (logged by exception class only), or ``--health-check`` unhealthy;
* 2: configuration error (missing or unsafe files, invalid settings, expired
  certificate); the message names the setting, never its value;
* 3: rejected by the Core (unknown, inactive or revoked agent).

``--health-check`` only reads ``DPDPA_AGENT_STATUS_FILE``; it needs no certificates and
makes no network call.
"""

import argparse
import logging
import os
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from types import FrameType

from agent.runtime.bootstrap import build_runtime, startup_checks
from agent.runtime.config import PREFIX, AgentRuntimeConfig
from agent.runtime.engine import RunResult
from agent.runtime.errors import RuntimeConfigurationError
from agent.runtime.observability import configure_logging
from agent.runtime.status import SERVICE, AgentStatus, health_check

logger = logging.getLogger("agent.runtime")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CONFIG = 2
EXIT_UNAUTHORIZED = 3


def _health(max_age: float | None) -> int:
    raw = os.environ.get(PREFIX + "STATUS_FILE", "").strip()
    if not raw:
        print(f"unhealthy: {PREFIX}STATUS_FILE is not set")
        return EXIT_ERROR
    healthy, reason = health_check(Path(raw), max_age=max_age)
    print(f"{'healthy' if healthy else 'unhealthy'}: {reason}")
    return EXIT_OK if healthy else EXIT_ERROR


def _run(once: bool) -> int:
    try:
        config = AgentRuntimeConfig.from_env()
        not_after = startup_checks(config)
        status = None
        if config.status_file is not None:
            status = AgentStatus(
                config.status_file,
                poll_seconds=config.poll_seconds,
                request_timeout_seconds=config.request_timeout_seconds,
                client_cert_not_after=not_after,
            )
        runtime = build_runtime(config, observer=status, checked=True)
    except RuntimeConfigurationError as exc:
        logger.error("Configuration error: %s", exc)
        return EXIT_CONFIG

    def stop(signum: int, frame: FrameType | None) -> None:
        runtime.request_stop()

    signal.signal(signal.SIGINT, stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop)
    logger.info("Agent starting%s", " (one task)" if once else "")
    if once:
        result = runtime.run_forever(max_tasks=1, stop_when_idle=True)
    else:
        result = runtime.run_forever()
    logger.info("Agent stopped (%s)", result.value)
    return EXIT_UNAUTHORIZED if result is RunResult.UNAUTHORIZED else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DPDPA Scanner Agent runtime")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--once",
        action="store_true",
        help="one claim attempt: process a task if one is available, then exit",
    )
    mode.add_argument(
        "--health-check",
        action="store_true",
        help="exit 0 if the status file shows a live, healthy agent, else 1",
    )
    parser.add_argument(
        "--max-age",
        type=float,
        default=None,
        help="--health-check: maximum status age in seconds (default: the agent's own)",
    )
    args = parser.parse_args(argv)
    if args.health_check:
        return _health(args.max_age)
    log_format = os.environ.get(PREFIX + "LOG_FORMAT", "").strip().lower()
    configure_logging(log_format if log_format == "json" else "text", service=SERVICE)
    try:
        return _run(args.once)
    except Exception as exc:  # never print a traceback: it can carry local values
        logger.error("Agent failed unexpectedly (%s)", type(exc).__name__)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
