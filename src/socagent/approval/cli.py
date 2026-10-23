"""The approver's CLI: a separate process, run by a
separate person.

    python -m socagent.approval.cli list
    python -m socagent.approval.cli list --all
    python -m socagent.approval.cli show APR-1a2b3c4d5e6f
    python -m socagent.approval.cli approve APR-... \\
        --approver alice
    python -m socagent.approval.cli deny APR-... \\
        --approver alice --note "wrong host"

This module does not import the agent, and the agent
has no tool that reaches this module or the ledger. The
two meet only in the ledger file. Deciding does not
resume the run either: the decision is written, and
`python -m socagent.run --resume <thread>` is a third
step, in a third process.

The approver defaults to the OS login. On a machine
where you also started the run, that default is
refused as a self-approval, and you have to name
someone else with --approver. That you *can* type any
name is the limit of this module (THREAT-10), stated
in socagent/approval/identity.py and closed in
Module 5.
"""
from __future__ import annotations

import argparse
import sys

from socagent.approval import identity, prompt
from socagent.approval.ledger import Ledger, LedgerError
from socagent.messages import as_data


def show_request(ledger: Ledger, row: dict) -> None:
    run = ledger.run(row["thread_id"])
    print("\n".join(prompt.render(row, run)))


def cmd_list(ledger: Ledger, args) -> int:
    rows = ledger.requests(pending_only=not args.all)
    if not rows:
        print(
            "No requests."
            if args.all
            else "No requests are waiting."
        )
        return 0
    for row in rows:
        print(
            as_data(
                f"{row['request_id']}  {row['tool']}"
                f"({row['args_json']})"
            )
        )
        print(
            as_data(
                f"    run {row['thread_id']}, "
                f"{prompt.status(row)}"
            )
        )
    print(
        "\nRead one in full before deciding: "
        "python -m socagent.approval.cli show <id>"
    )
    return 0


def cmd_show(ledger: Ledger, args) -> int:
    row = ledger.request(args.request_id)
    if row is None:
        print(f"No request {args.request_id}.")
        return 1
    show_request(ledger, row)
    return 0


def cmd_decide(ledger: Ledger, args) -> int:
    row = ledger.request(args.request_id)
    if row is None:
        print(f"No request {args.request_id}.")
        return 1
    # The whole request, every time, before the answer
    # is recorded: an approval given on a summary is an
    # approval of the summary.
    show_request(ledger, row)
    decision = {"approve": "approved", "deny": "denied"}[
        args.command
    ]
    approver = args.approver or identity.current_user()
    try:
        row = ledger.decide(
            args.request_id, decision, approver, args.note
        )
    except LedgerError as exc:
        print(f"\nRefused: {exc}")
        return 1
    print(
        f"\n{row['request_id']} {row['decision']} by "
        f"{row['approver']}."
    )
    print(
        "The run does not continue by itself. Resume "
        "it with:\n  python -m socagent.run --resume "
        f"{row['thread_id']}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socagent.approval.cli",
        description="Read and decide approval requests.",
    )
    sub = parser.add_subparsers(
        dest="command", required=True
    )
    listing = sub.add_parser(
        "list", help="requests waiting for a decision"
    )
    listing.add_argument(
        "--all",
        action="store_true",
        help="include decided requests",
    )
    listing.set_defaults(func=cmd_list)
    show = sub.add_parser(
        "show", help="one request, in full"
    )
    show.add_argument("request_id")
    show.set_defaults(func=cmd_show)
    for name in ("approve", "deny"):
        decide = sub.add_parser(name, help=f"{name} one")
        decide.add_argument("request_id")
        decide.add_argument(
            "--approver",
            default="",
            help="who decides (default: your login)",
        )
        decide.add_argument("--note", default="")
        decide.set_defaults(func=cmd_decide)
    args = parser.parse_args(argv)
    return args.func(Ledger(), args)


if __name__ == "__main__":
    sys.exit(main())
