#!/usr/bin/env python3
"""Lab triage loop: polls Elastic 'lab' alerts -> Mistral agent -> status update + Slack.

Usage from the repo root:
  uv run python lab/scripts/03_triage_loop.py --once                 # one pass
  uv run python lab/scripts/03_triage_loop.py --interval 15          # loop every 15s
  uv run python lab/scripts/03_triage_loop.py --once --mock           # without Mistral API
  SLACK_DRY_RUN=1 ...                                                 # without Slack (prints the blocks)

Prerequisites: stack up (00), rules created (01), scenarios injected (02), alerts generated (~1-2 min).
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Callable

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB.parent))

from soc_triage_lab.elastic import ElasticClient
from soc_triage_lab.slack_client import SlackPoster
from soc_triage_lab.triage import triage_nouvelles_alertes


def run_triage_loop(agent, es: ElasticClient, slack: SlackPoster, *, once: bool = False,
                    interval: int = 15, max_consecutive_errors: int = 12,
                    sleep_fn: Callable[[float], None] = time.sleep) -> int:
    """Runs the polling and bounds consecutive failures in daemon mode.

    A successful pass resets the counter. The process exits with code 1
    as soon as the threshold is reached instead of lingering as apparently
    "active" while it no longer triages anything.
    """
    if interval < 0:
        raise ValueError("interval must be positive or zero")
    if max_consecutive_errors < 1:
        raise ValueError("max_consecutive_errors must be >= 1")

    consecutive_errors = 0
    while True:
        try:
            results = triage_nouvelles_alertes(agent, es, slack)
        except Exception as exc:
            consecutive_errors += 1
            print(
                f"[03] ERROR triage loop ({consecutive_errors}/{max_consecutive_errors}): "
                f"{type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )
            if once:
                return 1
            if consecutive_errors >= max_consecutive_errors:
                print(
                    f"[03] Stopping after {consecutive_errors} consecutive errors; "
                    "fix the cause then rerun bash scripts/agent.sh start.",
                    file=sys.stderr,
                    flush=True,
                )
                return 1
            sleep_fn(interval)
            continue

        consecutive_errors = 0
        if not results:
            print(f"[03] no new alerts ({time.strftime('%H:%M:%S')})", flush=True)
        if once:
            return 0
        sleep_fn(interval)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--once", action="store_true", help="Single pass then exit")
    p.add_argument("--interval", type=int, default=15, help="Polling interval (s) in loop mode")
    p.add_argument("--model", default="mistral-small-latest", help="Mistral model for triage")
    p.add_argument("--mock", action="store_true", help="Deterministic agent without Mistral API")
    p.add_argument("--max-consecutive-errors", type=int, default=12,
                   help="Stop the daemon after this many consecutive polling errors (default: 12)")
    args = p.parse_args()
    if args.interval < 0:
        p.error("--interval must be positive or zero")
    if args.max_consecutive_errors < 1:
        p.error("--max-consecutive-errors must be >= 1")

    es = ElasticClient()
    es.wait_es()
    slack = SlackPoster()
    print(f"[03] Slack: {'DRY-RUN (blocks displayed)' if slack.dry_run else 'live -> ' + slack.channel}")

    if args.mock:
        from soc_triage.mock_agent import MockTriageAgent
        agent = MockTriageAgent()
    else:
        from soc_triage_lab.config import export_cti_env
        export_cti_env()  # connects the agent to OpenCTI + GLPI if configured
        from soc_triage.agent import MistralTriageAgent
        agent = MistralTriageAgent(model=args.model)
    # NOTE: scripts/agent.sh greps this line for readiness (TRIAGE_READY = '\[03\] Agent:')
    # — keep the "[03] Agent:" prefix unchanged.
    print(f"[03] Agent: {getattr(agent, 'model', '?')}", flush=True)

    return run_triage_loop(
        agent,
        es,
        slack,
        once=args.once,
        interval=args.interval,
        max_consecutive_errors=args.max_consecutive_errors,
    )


if __name__ == "__main__":
    raise SystemExit(main())
