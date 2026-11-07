"""The kill switch: a human stops one run, or every
run, and the record says who, when and why.

    python -m socagent.limits.cli kill demo \\
        --as carlos --note "wrong alert"
    python -m socagent.limits.cli halt \\
        --as carlos --note "the agent is misbehaving"
    python -m socagent.limits.cli release 3 --as carlos
    python -m socagent.limits.cli status

`kill` stops one run for good. Its waiting requests
are cancelled, the broker refuses it every turn, call
and redemption from then on, and the backends refuse
any token minted for it, a live one included. The
agent's process, if one is running the run, ends it
at its next contact with the broker.

`halt` stops every run, and the opening of new ones,
until a human releases it. Use it when the problem is
the agent, not one alert.

Every halt and release is signed with the human's own
key (`--as`, default your login), recorded by the
broker, written to the audit log and anchored at once.
The note is required: an auditor's first question
about a kill is why.

This is not the strongest form of a kill switch. It is
enforced by the services, which run on the same
machine as the agent; it stops the agent's authority,
not its process. docs/agent-security-controls.md
places it among the stronger forms.
"""
from __future__ import annotations

import argparse
import sys

from socagent.approval import identity
from socagent.identity import keys
from socagent.identity.client import (
    ServiceError,
    connect,
)
from socagent.messages import as_data


def cmd_kill(client, args) -> int:
    halt = client.kill(args.thread, args.note)
    print(
        f"Run {args.thread} killed by "
        f"{halt['halted_by']} at {halt['halted_at']}."
    )
    if halt.get("cancelled"):
        print(
            "Cancelled, undecided: "
            + ", ".join(halt["cancelled"])
        )
    return 0


def cmd_halt(client, args) -> int:
    halt = client.halt(args.note)
    print(
        f"Every run halted by {halt['halted_by']} at "
        f"{halt['halted_at']} (halt {halt['id']}).\n"
        "Release it with: python -m "
        f"socagent.limits.cli release {halt['id']}"
    )
    return 0


def cmd_release(client, args) -> int:
    halt = client.release(args.halt_id)
    print(
        f"Halt {halt['id']} released by "
        f"{halt['released_by']} at "
        f"{halt['released_at']}."
    )
    return 0


def cmd_status(client, args) -> int:
    halts = client.halts()
    if not halts:
        print("No halts on record.")
        return 0
    for h in halts:
        scope = (
            "every run"
            if h["scope"] == "*"
            else f"run {h['scope']}"
        )
        state = "IN FORCE" if h["in_force"] else (
            f"released by {h['released_by']} at "
            f"{h['released_at']}"
        )
        print(
            as_data(
                f"{h['id']:>3}  {scope}, by "
                f"{h['halted_by']} at {h['halted_at']}"
                f": {h['note']}"
            )
        )
        print(f"     {state}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socagent.limits.cli",
        description="The kill switch.",
    )
    sub = parser.add_subparsers(
        dest="command", required=True
    )
    kill = sub.add_parser("kill", help="stop one run")
    kill.add_argument("thread")
    kill.set_defaults(func=cmd_kill)
    halt = sub.add_parser("halt", help="stop every run")
    halt.set_defaults(func=cmd_halt)
    for p in (kill, halt):
        p.add_argument("--note", required=True)
    release = sub.add_parser(
        "release", help="lift a halt of every run"
    )
    release.add_argument("halt_id", type=int)
    release.set_defaults(func=cmd_release)
    status = sub.add_parser(
        "status", help="every halt on record"
    )
    status.set_defaults(func=cmd_status)
    for p in (kill, halt, release, status):
        p.add_argument(
            "--as",
            dest="who",
            default="",
            help="whose key to sign with (default: "
            "your login)",
        )
    args = parser.parse_args(argv)
    who = args.who or identity.current_user()
    try:
        client = connect(keys.principal(who).name)
        return args.func(client, args)
    except keys.UnknownKey as exc:
        print(f"Refused: {exc}")
    except ServiceError as exc:
        print(f"Refused: {exc.message}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
