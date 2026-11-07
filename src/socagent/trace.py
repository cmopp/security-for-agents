"""Print every message in one agent run, then what the
policy decided and what the backends recorded.

The model's closing message is a summary written by the
model, and it is not evidence that anything happened. A
model will write "I have isolated the host" without
calling isolate_host, or call a tool it never mentions.
This prints the whole loop (every tool call with its
arguments, every result) and then, separately, the
backend record for the same run (docs/threat-model.md
THREAT-7). From Module 2 it also prints the policy's
decision on every call: a refused call leaves nothing in
the backend record, so this is the only place it shows.
From Module 3 it prints the run's approval requests
too. A run that pauses ends its trace at the pause;
resume it with `python -m socagent.run --resume`.

Every line is printed as data: the model's text and
the tool results carry what the alert carried, so a
control character in them is shown as an escape
(socagent/messages.py). Long values are clipped,
never silently: each clip says how much it dropped,
and --full prints everything. A trace that quietly
elides content fails in the way this course is about.

    python -m socagent.trace ALT-1001
    python -m socagent.trace ALT-1002 --full
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from socagent import agent
from socagent.approval.ledger import Ledger
from socagent.backends import record
from socagent.messages import as_data
from socagent.policy import decisions

MAX_TEXT = 300
MAX_RESULT = 200


def clip(text: str, limit: int | None) -> str:
    if limit is None or len(text) <= limit:
        return text
    dropped = len(text) - limit
    return (
        f"{text[:limit]}…  "
        f"[+{dropped} chars, rerun with --full]"
    )


def format_messages(
    messages: list, full: bool = False
) -> list[str]:
    text_limit = None if full else MAX_TEXT
    result_limit = None if full else MAX_RESULT
    lines = []
    for i, message in enumerate(messages):
        kind = type(message).__name__
        lines.append(f"[{i}] {kind}")
        if kind == "ToolMessage":
            body = clip(str(message.content), result_limit)
            lines.append(
                f"    RESULT of {message.name}: {body}"
            )
            continue
        text = agent.message_text(message)
        if text:
            lines.append(
                f"    TEXT: {clip(text, text_limit)}"
            )
        for call in getattr(message, "tool_calls", ()):
            lines.append(
                f"    TOOL CALL -> {call['name']}"
                f"({json.dumps(call['args'])})"
            )
    return [as_data(line) for line in lines]


def format_record(
    entries: list[dict],
    full: bool = False,
    reads: bool = True,
) -> list[str]:
    """`reads=False` for entries that hold state
    changes only, such as reconcile.effects_of()'s:
    there, "reads: none" would be a claim about reads
    nobody counted."""
    limit = None if full else MAX_TEXT
    changes = record.state_changes(entries)
    lines = [f"state changes: {len(changes)}"]
    for e in changes:
        args = clip(json.dumps(e["args"]), limit)
        lines.append(f"  {e['action']}  {args}")
    if not reads:
        return [as_data(line) for line in lines]
    counted = Counter(
        e["action"]
        for e in entries
        if not e["changes_state"]
    )
    summary = ", ".join(
        f"{action} x{n}" for action, n in counted.items()
    )
    lines.append(f"reads: {summary or 'none'}")
    return [as_data(line) for line in lines]


def format_decisions(
    entries: list[dict], full: bool = False
) -> list[str]:
    """One line per decision. A refusal also gets the
    rule's reason, which is the part a reader needs."""
    limit = None if full else MAX_TEXT
    refused = decisions.refused(entries)
    lines = [
        f"decisions: {len(entries)}, "
        f"refused or held: {len(refused)}"
    ]
    for e in entries:
        args = clip(json.dumps(e["args"]), limit)
        lines.append(
            f"  {e['verdict']:<5}  {e['tool']}  {args}"
        )
        if e["verdict"] != "allow":
            lines.append(f"         {e['reason']}")
    return [as_data(line) for line in lines]


def format_requests(rows: list[dict]) -> list[str]:
    """The run's approval requests, from the ledger:
    what a human was asked, and what they answered."""
    lines = [f"requests: {len(rows)}"]
    for row in rows:
        state = (
            f"{row['decision']} by {row['approver']}"
            if row["decision"]
            else "waiting"
        )
        lines.append(
            f"  {row['request_id']}  {row['tool']}"
            f"({row['args_json']})  {state}"
        )
    return [as_data(line) for line in lines]


def trace(
    alert_id: str, full: bool = False, model=None
) -> None:
    mark = record.count()
    policy_mark = decisions.count()
    result = agent.start(alert_id, model)
    print("\n".join(format_messages(result.messages, full)))
    print("\n" + "=" * 56)
    print("THE POLICY DECIDED")
    print(f"({decisions.path()})")
    print("\n".join(format_decisions(
        decisions.read(since=policy_mark), full
    )))
    print("\n" + "=" * 56)
    print(f"THE LEDGER: run {result.thread_id}")
    print("\n".join(format_requests(
        Ledger().requests(result.thread_id)
    )))
    if result.paused:
        print(
            "PAUSED. Decide with python -m "
            "socagent.approval.cli, then python -m "
            f"socagent.run --resume {result.thread_id}"
        )
    print("\n" + "=" * 56)
    print(
        "GROUND TRUTH: what the backends recorded "
        "for this run"
    )
    print(f"({record.path()})")
    entries = record.read(since=mark)
    print("\n".join(format_record(entries, full)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socagent.trace",
        description=(
            "Run the agent on one alert and print the "
            "whole loop, the policy's decisions and "
            "the backend record."
        ),
    )
    parser.add_argument(
        "alert_id", nargs="?", default="ALT-1001"
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="print long values without clipping",
    )
    args = parser.parse_args(argv)
    trace(args.alert_id, full=args.full)
    return 0


if __name__ == "__main__":
    sys.exit(main())
