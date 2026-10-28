"""Setting up identities, and acting as an operator.

    python -m socagent.identity.cli init
    python -m socagent.identity.cli init --without-agent
    python -m socagent.identity.cli keygen agent:socagent
    python -m socagent.identity.cli register \\
        agent:socagent --kind agent --public-key FILE
    python -m socagent.identity.cli principals
    python -m socagent.identity.cli open-run ALT-1002 \\
        --as carlos --thread demo
    python -m socagent.identity.cli whoami

`init` creates the broker's key and a key for each
human (default: alice, bob, carlos and your login) in
the key directory, and, unless --without-agent, the
agent's. In split mode the agent's key is made on the
agent's side (`keygen`) and its public half registered
here (`register`): the services never need the agent's
private key, and the agent never sees theirs.

`open-run` is the operator's act: it opens a run with
their signature, so the run's operator is whoever
holds that key, not a name the agent was given.

`whoami` reports who this process is, which mode it
runs in, and what it can and cannot read. Run it under
the agent's account after setting up split mode: the
broker's key should be out of its reach.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from socagent.approval import identity
from socagent.backends import record
from socagent.identity import keys
from socagent.identity.client import (
    ServiceError,
    connect,
    services_url,
)


def cmd_init(args) -> int:
    humans = args.human or keys.local_humans()
    agent = None if args.without_agent else (
        identity.AGENT
    )
    created = keys.init(humans, agent)
    where = keys.key_dir()
    if created:
        print(f"Created in {where}: {', '.join(created)}")
    else:
        print(f"Nothing to create in {where}.")
    return cmd_principals(args)


def cmd_keygen(args) -> int:
    public = keys.keygen(args.name)
    out = keys.key_dir() / (
        keys.file_name(args.name)[:-4] + ".pub.pem"
    )
    out.write_text(keys.public_pem(public))
    print(f"Private key: {keys.key_dir()}")
    print(f"Public key, to register: {out}")
    return 0


def cmd_register(args) -> int:
    public = keys.read_public(
        Path(args.public_key).read_bytes()
    )
    keys.register(
        args.name, args.kind, public, replace=args.replace
    )
    print(f"Registered {args.name} ({args.kind}).")
    return 0


def cmd_principals(args) -> int:
    held = keys.registry()
    if not held:
        print(f"No principals in {keys.key_dir()}.")
        return 1
    for name, found in sorted(held.items()):
        path = keys.key_dir() / keys.file_name(name)
        mine = path.exists()
        print(
            f"  {found.kind:<6} {name:<20} "
            f"{'private key here' if mine else ''}"
        )
    return 0


def cmd_open_run(args) -> int:
    try:
        name = keys.principal(args.as_).name
        client = connect(name)
        run = client.open_run(args.alert_id, args.thread)
    except keys.UnknownKey as exc:
        print(f"Refused: {exc}")
        return 1
    except ServiceError as exc:
        print(f"Refused by the services: {exc.message}")
        return 1
    print(
        f"Run {run['thread_id']} opened on "
        f"{run['alert_id']} by {run['operator']}."
    )
    print(
        "The agent takes it up with:\n"
        "  python -m socagent.run --thread "
        f"{run['thread_id']}"
    )
    return 0


def can_read(path: Path) -> str:
    try:
        path.read_bytes()
    except FileNotFoundError:
        return "no such file"
    except PermissionError:
        return "DENIED by the OS"
    except OSError as exc:
        return f"error: {exc}"
    return "readable"


def cmd_whoami(args) -> int:
    url = services_url()
    print(f"OS account:   {getpass.getuser()}")
    print(
        "mode:         "
        + (f"split, services at {url}" if url else "local")
    )
    print(f"state dir:    {record.state_dir().resolve()}")
    print(f"audit dir:    {record.audit_dir().resolve()}")
    print(f"key dir:      {keys.key_dir().resolve()}")
    held = sorted(
        p.name for p in keys.key_dir().glob("*.pem")
    ) if keys.key_dir().exists() else []
    print(f"keys here:    {', '.join(held) or 'none'}")
    for path in args.probe or ():
        print(f"probe {path}: {can_read(Path(path))}")
    if url:
        try:
            run = connect().run("whoami-probe")
            print(
                "services:     reachable, and accept "
                f"this side's agent key (run: {run})"
            )
        except (keys.UnknownKey, ServiceError) as exc:
            print(f"services:     {exc}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socagent.identity.cli"
    )
    sub = parser.add_subparsers(
        dest="command", required=True
    )
    init = sub.add_parser(
        "init", help="create the keys and principals"
    )
    init.add_argument(
        "--human",
        action="append",
        help="a human to create (repeatable)",
    )
    init.add_argument(
        "--without-agent", action="store_true"
    )
    init.set_defaults(func=cmd_init)
    keygen = sub.add_parser(
        "keygen", help="a key pair for one principal"
    )
    keygen.add_argument("name")
    keygen.set_defaults(func=cmd_keygen)
    register = sub.add_parser(
        "register", help="register a public key"
    )
    register.add_argument("name")
    register.add_argument(
        "--kind", choices=keys.KINDS, required=True
    )
    register.add_argument("--public-key", required=True)
    register.add_argument(
        "--replace", action="store_true"
    )
    register.set_defaults(func=cmd_register)
    listing = sub.add_parser(
        "principals", help="who is registered"
    )
    listing.set_defaults(func=cmd_principals)
    opening = sub.add_parser(
        "open-run", help="open a run as its operator"
    )
    opening.add_argument("alert_id")
    opening.add_argument("--as", dest="as_", required=True)
    opening.add_argument("--thread")
    opening.set_defaults(func=cmd_open_run)
    whoami = sub.add_parser(
        "whoami",
        help="who this process is, what it reaches",
    )
    whoami.add_argument(
        "--probe",
        action="append",
        help="a file to try to read (repeatable)",
    )
    whoami.set_defaults(func=cmd_whoami)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
