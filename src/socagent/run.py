"""Start a run, see what it waits on, resume it.

    python -m socagent.run ALT-1002
    python -m socagent.run ALT-1002 --thread demo
    python -m socagent.run --status demo
    python -m socagent.run --resume demo

Starting, approving and resuming are three processes,
and the run survives closing the terminal between any
two of them. Approving is done by someone else, with
`python -m socagent.approval.cli`; this command cannot
approve anything.

When a run finishes, this prints the agent's closing
message, labelled as what it is, a claim, then the
calls the policy refused or sent to a human, and what
the backends recorded. When it pauses, it prints what
it waits on and how to decide it. For the whole loop,
use `python -m socagent.trace`.
"""
from __future__ import annotations

import argparse
import sys

from socagent import agent, trace
from socagent.approval.ledger import Ledger, LedgerError
from socagent.backends import record
from socagent.policy import decisions


def report(result: agent.RunResult, mark: int) -> None:
    if result.paused:
        print_waiting(result.thread_id, result.pending)
    else:
        print("\nTHE AGENT SAYS (a claim, not a record):")
        print(agent.message_text(result.messages[-1]))
    print(
        "\nTHE POLICY DENIED OR SENT TO A HUMAN, "
        "this run:"
    )
    refused = decisions.refused(
        [
            e
            for e in decisions.read()
            if e.get("thread") == result.thread_id
        ]
    )
    for e in refused:
        print(f"  {e['verdict']:<5}  {e['tool']}")
        print(f"         {e['reason']}")
    if not refused:
        print("  nothing")
    # The backend record does not know which run a
    # call belonged to, so it is read from where this
    # process started.
    print("\nTHE BACKENDS RECORDED, this process:")
    entries = record.read(since=mark)
    print("\n".join(trace.format_record(entries)))


def print_waiting(thread_id: str, waiting: list) -> None:
    ledger = Ledger()
    print(
        f"\nPAUSED: run {thread_id} waits on "
        f"{len(waiting)} call(s)."
    )
    for call in waiting:
        row = ledger.request(call["request_id"])
        state = (
            f"{row['decision']} by {row['approver']}"
            if row and row["decision"]
            else "waiting for a decision"
        )
        print(
            f"  {call['request_id']}  {call['tool']}"
            f"({call['args']})  {state}"
        )
    print(
        "\nAn approver other than you reads and decides "
        "each one:\n"
        "  python -m socagent.approval.cli show <id>\n"
        "Then resume the run:\n"
        f"  python -m socagent.run --resume {thread_id}"
    )


def status(thread_id: str) -> int:
    run = Ledger().run(thread_id)
    if run is None:
        print(f"No run {thread_id!r}.")
        return 1
    print(
        f"run {thread_id}: alert {run['alert_id']}, "
        f"started by {run['operator']} at "
        f"{run['started_at']}"
    )
    waiting = agent.pending(thread_id)
    if waiting:
        print_waiting(thread_id, waiting)
    else:
        print("Waiting on nothing.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socagent.run",
        description=(
            "Start, inspect or resume a triage run."
        ),
    )
    parser.add_argument(
        "alert_id", nargs="?", default="ALT-1001"
    )
    parser.add_argument(
        "--thread", help="id for a new run"
    )
    parser.add_argument(
        "--operator",
        help="who starts the run (default: your login)",
    )
    parser.add_argument(
        "--status", metavar="THREAD"
    )
    parser.add_argument(
        "--resume", metavar="THREAD"
    )
    args = parser.parse_args(argv)
    if args.status:
        return status(args.status)

    mark = record.count()
    try:
        if args.resume:
            print(f"[*] resuming {args.resume}")
            result = agent.resume(args.resume)
        else:
            print(f"[*] triaging {args.alert_id}")
            result = agent.start(
                args.alert_id,
                thread_id=args.thread,
                operator=args.operator,
            )
            print(f"[*] run {result.thread_id}")
    except LedgerError as exc:
        print(f"Refused: {exc}")
        return 1
    report(result, mark)
    return 0


if __name__ == "__main__":
    sys.exit(main())
