"""Start a run, see what it waits on, resume it.

    python -m socagent.run ALT-1002
    python -m socagent.run ALT-1002 --thread demo
    python -m socagent.run --status demo
    python -m socagent.run --resume demo
    python -m socagent.run --thread demo   # split mode

Starting, approving and resuming are three processes,
and the run survives closing the terminal between any
two of them. Approving is done by someone else, with
`python -m socagent.approval.cli`; this command cannot
approve anything.

When a run finishes, this prints the agent's closing
message, labelled as what it is, a claim, then the
calls the policy refused or sent to a human, and what
the backends recorded for the run. When it pauses, it
prints what it waits on and how to decide it. For the
whole loop, use `python -m socagent.trace`; for who
decided what and why, `python -m
socagent.audit.whodunnit --run <thread>`.

From Module 5, in split mode (SOCAGENT_SERVICES_URL
set), this runs under the agent's account and holds no
human's key, so it cannot open a run. The operator
opens one with `python -m socagent.identity.cli
open-run <alert> --as <operator> --thread <id>`, and
`--thread <id>` with no alert takes it up here.
"""
from __future__ import annotations

import argparse
import sys

from socagent import agent, trace
from socagent.approval import prompt
from socagent.approval.ledger import LedgerError
from socagent.identity.client import (
    Client,
    RunStopped,
    ServiceError,
    connect,
)
from socagent.messages import as_data, quoted
from socagent.policy import decisions


def report(result: agent.RunResult) -> None:
    client = connect()
    if result.stopped:
        print(
            "\nSTOPPED BY THE BROKER: "
            + as_data(result.stopped)
        )
        text = agent.message_text(result.messages[-1])
        if text:
            print(
                "The run may not continue. The agent's "
                "last message, a claim, was:"
            )
            print("\n".join(quoted(text, "  ")))
        else:
            print(
                "The run may not continue. The agent's "
                "last message held calls and no text."
            )
    elif result.paused:
        print_waiting(
            client, result.thread_id, result.pending
        )
    else:
        print("\nTHE AGENT SAYS (a claim, not a record):")
        text = agent.message_text(result.messages[-1])
        print("\n".join(quoted(text, "  ")))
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
        print(as_data(f"         {e['reason']}"))
    if not refused:
        print("  nothing")
    # Module 3 could print only what the backends
    # recorded in this process. From Module 4 each
    # effect carries its call's trace context, and the
    # spans tie it to this run, in every process. From
    # Module 5 the record is the services', and they
    # are asked for it.
    print(
        "\nTHE BACKENDS RECORDED, this run, in every "
        "process it spanned:"
    )
    effects = client.effects(result.thread_id)
    print(
        "\n".join(
            trace.format_record(effects, reads=False)
        )
    )
    print(
        "\nWho decided each call, and why:\n"
        "  python -m socagent.audit.whodunnit --run "
        f"{result.thread_id}"
    )


def print_waiting(
    client: Client, thread_id: str, waiting: list
) -> None:
    print(
        f"\nPAUSED: run {thread_id} waits on "
        f"{len(waiting)} call(s)."
    )
    for call in waiting:
        row = client.request(call["request_id"])
        state = (
            prompt.status(row)
            if row and row["decision"]
            else "waiting for a decision"
        )
        print(
            as_data(
                f"  {call['request_id']}  {call['tool']}"
                f"({call['args']})  {state}"
            )
        )
    print(
        "\nAn approver other than you reads and decides "
        "each one:\n"
        "  python -m socagent.approval.cli show <id>\n"
        "Then resume the run:\n"
        f"  python -m socagent.run --resume {thread_id}"
    )


def status(thread_id: str) -> int:
    client = connect()
    run = client.run(thread_id)
    if run is None:
        print(f"No run {thread_id!r}.")
        return 1
    print(
        f"run {thread_id}: alert {run['alert_id']}, "
        f"started by {run['operator']} at "
        f"{run['started_at']}"
    )
    steps = run.get("steps") or {}
    print(
        f"used {steps.get('turn', 0)} model turns and "
        f"{steps.get('call', 0)} tool calls"
    )
    if run.get("stopped"):
        print(as_data(f"STOPPED: {run['stopped']}"))
        return 0
    waiting = agent.pending(thread_id)
    if waiting:
        print_waiting(client, thread_id, waiting)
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
    parser.add_argument("alert_id", nargs="?")
    parser.add_argument(
        "--thread",
        help="id for a new run, or of a run the "
        "operator opened",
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
    try:
        if args.status:
            return status(args.status)
        return go(args)
    except RunStopped as exc:
        print(f"Stopped: {exc.message}")
        return 1
    except ServiceError as exc:
        print(f"Refused by the services: {exc.message}")
        return 1


def go(args) -> int:
    if not args.alert_id and not args.thread:
        args.alert_id = "ALT-1001"
    try:
        if args.resume:
            print(f"[*] resuming {args.resume}")
            result = agent.resume(args.resume)
        else:
            what = args.alert_id or f"run {args.thread}"
            print(f"[*] triaging {what}")
            result = agent.start(
                args.alert_id,
                thread_id=args.thread,
                operator=args.operator,
            )
            print(f"[*] run {result.thread_id}")
    except LedgerError as exc:
        print(f"Refused: {exc}")
        return 1
    report(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
