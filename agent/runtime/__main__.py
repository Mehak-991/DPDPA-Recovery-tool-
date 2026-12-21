"""Run the Scanner Agent: ``python -m agent.runtime [--once]``.

Configuration comes from ``DPDPA_AGENT_*`` environment variables (see
``agent.runtime.config``). Exit codes: 0 stopped normally, 2 configuration error,
3 rejected by the Core (unknown, inactive or revoked agent).
"""

import argparse
import logging
import signal
import sys
from collections.abc import Sequence
from types import FrameType

from agent.runtime.bootstrap import build_runtime
from agent.runtime.config import AgentRuntimeConfig
from agent.runtime.engine import RunResult
from agent.runtime.errors import RuntimeConfigurationError

logger = logging.getLogger("agent.runtime")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DPDPA Scanner Agent runtime")
    parser.add_argument(
        "--once",
        action="store_true",
        help="one claim attempt: process a task if one is available, then exit",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        config = AgentRuntimeConfig.from_env()
        runtime = build_runtime(config)
    except RuntimeConfigurationError as exc:
        logger.error("Configuration error: %s", exc)
        return 2

    def stop(signum: int, frame: FrameType | None) -> None:
        runtime.request_stop()

    signal.signal(signal.SIGINT, stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop)
    if args.once:
        result = runtime.run_forever(max_tasks=1, stop_when_idle=True)
    else:
        result = runtime.run_forever()
    logger.info("Agent stopped (%s)", result.value)
    return 3 if result is RunResult.UNAUTHORIZED else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
