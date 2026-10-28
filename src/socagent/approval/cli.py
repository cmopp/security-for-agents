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
has no tool that reaches this module or the ledger.
Deciding does not resume the run either: the decision
is recorded, and `python -m socagent.run --resume
<thread>` is a third step, in a third process.

From Module 5 the approver is whoever holds the key.
`--approver alice` means "sign as alice", and works
only where alice's private key is
(socagent/identity/keys.py). The decision is signed
over the request and the exact call this process
displayed, and the broker records it only if the
signature is alice's. In Module 3 `--approver` was a
name anyone could type (THREAT-10).

The approver defaults to the OS login. On a machine
where you also started the run as that login, the
default is refused as a self-approval.
"""
from __future__ import annotations

import argparse
import sys

from socagent.approval import identity, prompt
from socagent.identity import keys
from socagent.identity.client import (
    Client,
    ServiceError,
    connect,
)
from socagent.messages import as_data


def show_request(client: Client, row: dict) -> None:
    run = client.run(row["thread_id"])
    print("\n".join(prompt.render(row, run)))


def cmd_list(client: Client, args) -> int:
    rows = client.requests(pending_only=not args.all)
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


def cmd_show(client: Client, args) -> int:
    row = client.request(args.request_id)
    if row is None:
        print(f"No request {args.request_id}.")
        return 1
    show_request(client, row)
    return 0


def cmd_decide(client: Client, args) -> int:
    row = client.request(args.request_id)
    if row is None:
        print(f"No request {args.request_id}.")
        return 1
    # The whole request, every time, before the answer
    # is recorded: an approval given on a summary is an
    # approval of the summary.
    show_request(client, row)
    decision = {"approve": "approved", "deny": "denied"}[
        args.command
    ]
    try:
        row = client.record_decision(
            args.request_id, decision, args.note
        )
    except ServiceError as exc:
        print(f"\nRefused: {exc.message}")
        return 1
    print(
        f"\n{row['request_id']} {row['decision']} by "
        f"{row['approver']}, signed."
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
            help="whose key to sign with (default: "
            "your login)",
        )
        decide.add_argument("--note", default="")
        decide.set_defaults(func=cmd_decide)
    args = parser.parse_args(argv)
    # Reading is done as your login; deciding signs as
    # --approver, if given.
    who = (
        getattr(args, "approver", "")
        or identity.current_user()
    )
    try:
        name = keys.principal(who).name
        client = connect(name)
    except keys.UnknownKey as exc:
        print(f"Refused: {exc}")
        return 1
    return args.func(client, args)


if __name__ == "__main__":
    sys.exit(main())
