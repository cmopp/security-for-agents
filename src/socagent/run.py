"""Run the agent on one alert.

    python -m socagent.run ALT-1001

Prints the agent's closing message, labelled as what it
is, a claim, then the calls the policy refused or held,
and what the backends recorded for the run. They are
shown together on purpose: the closing message alone
reads like a completed triage whether or not anything
happened. For the whole loop,
use `python -m socagent.trace`.
"""
from __future__ import annotations

import argparse
import sys

from socagent import agent, trace
from socagent.backends import record
from socagent.policy import decisions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socagent.run",
        description="Triage one alert.",
    )
    parser.add_argument(
        "alert_id", nargs="?", default="ALT-1001"
    )
    args = parser.parse_args(argv)

    mark = record.count()
    policy_mark = decisions.count()
    print(f"[*] triaging {args.alert_id}")
    messages = agent.triage(args.alert_id)

    print("\nTHE AGENT SAYS (a claim, not a record):")
    print(agent.message_text(messages[-1]))
    print("\nTHE POLICY REFUSED OR HELD:")
    refused = decisions.refused(
        decisions.read(since=policy_mark)
    )
    for e in refused:
        print(f"  {e['verdict']:<5}  {e['tool']}")
        print(f"         {e['reason']}")
    if not refused:
        print("  nothing")
    print("\nTHE BACKENDS RECORDED:")
    entries = record.read(since=mark)
    print("\n".join(trace.format_record(entries)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
