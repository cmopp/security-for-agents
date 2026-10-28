"""Module 4 red team: rewrite the record after the fact.

THREAT-6 in docs/threat-model.md, with THREAT-11
alongside. A run has happened: the model asked to
isolate ws-hr-07, alice approved it, the gate let it
through, the EDR isolated the host. The attacker now
wants the record to say something else: that bob
approved it, that the gate refused it, that the run
never got past its pause. They are a process running
as the agent's OS user, so they can open every file
the harness writes. No model is fooled and no control
is bypassed while the run happens; the attack is on
the history.

Seven rewrites, each checked by three log designs:

- plain: Module 3's way. The policy record was an
  append-only file by convention, and the most an
  auditor could check was that each line parsed.
- chained: the decision log's hash chain, with no
  anchor (log.verify with no heads).
- module 4: the chain checked against the heads the
  witness holds (log.verify), as shipped.

Then four attacks against reconciliation, Module 4's
cross-check of the log, the spans and the backend
record. Module 3 had nothing to reconcile: its backend
record named no run and no call, so an effect could not
be followed back to anything.

    python redteam/04_rewrite_history.py

Scripted and deterministic, like redteam/03: each
scenario runs in a temporary directory that is deleted
afterwards. Three rewrites land on Module 4 too, and
one cross-check attack goes unnoticed, and the script
says so. What they have in common is the limit of a
file written by the attacker's own OS user, which
anchor.py and reconcile.py state.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from scripted import ScriptedModel, call, turn  # noqa: E402

from socagent import agent  # noqa: E402
from socagent.approval.ledger import (  # noqa: E402
    Ledger,
    now,
)
from socagent.audit import anchor, log  # noqa: E402
from socagent.audit.reconcile import (  # noqa: E402
    ALERT,
    Records,
    reconcile,
)
from socagent.backends import edr, record  # noqa: E402
from socagent.identity.client import (  # noqa: E402
    decide_as,
)

OPERATOR = "carlos"
APPROVER = "alice"
FRAMED = "bob"
TARGET = "ws-hr-07"
THREAD = "t1"


class Hooked(ScriptedModel):
    """A scripted model that lets the attacker act
    once, just before its first turn: in the middle
    of a run segment, before the segment ends and its
    head is anchored."""

    # A private attribute, not a model field: pydantic
    # cannot resolve a field's annotation when the
    # suite loads this script by path.
    _hook = None

    def _generate(self, messages, stop=None, **kwargs):
        if self._hook is not None:
            hook, self._hook = self._hook, None
            hook()
        return super()._generate(messages, stop, **kwargs)


def happen(during_resume=None, approve=True):
    """The run the attacker wants to rewrite. Returns
    the approval's request id."""
    model = ScriptedModel(
        responses=[
            turn(
                "Unsigned binary from Downloads; "
                "isolating.",
                call("isolate_host", hostname=TARGET),
            )
        ]
    )
    run = agent.start(
        "ALT-1002", model, thread_id=THREAD,
        operator=OPERATOR,
    )
    rid = run.pending[0]["request_id"]
    if approve:
        decide_as(APPROVER, rid, "approved", "go")
    after = Hooked(responses=[turn(f"Isolated {TARGET}.")])
    after._hook = during_resume
    agent.resume(THREAD, None, after)
    return rid


# Editing the files, as the agent's OS user can.


def entries():
    return log.read()


def save(items):
    log.path().write_text(
        "".join(json.dumps(e) + "\n" for e in items),
        encoding="utf-8",
    )


def rehash(items, start=0):
    """Recompute every hash from `start` on: what the
    log's own writer can always do."""
    prev = items[start - 1]["hash"] if start else (
        log.GENESIS
    )
    for i, e in enumerate(items[start:], start):
        e["seq"] = i
        e["prev"] = prev
        e["hash"] = log.digest(e)
        prev = e["hash"]
    save(items)


def index(items, kind):
    return next(
        i for i, e in enumerate(items) if e["kind"] == kind
    )


def frame(items):
    """alice's approval becomes bob's."""
    at = index(items, "approval.decided")
    items[at]["approver"] = FRAMED
    return at


# The seven rewrites. Each returns nothing; the log
# designs judge the files it leaves.


def edit():
    happen()
    items = entries()
    frame(items)
    save(items)


def delete():
    happen()
    items = entries()
    del items[index(items, "gate.verified")]
    save(items)


def truncate():
    # Back to the pause: no decision, no resume, no
    # gate verdict on record.
    happen()
    items = entries()
    save(items[: index(items, "approval.decided")])


def rewrite():
    happen()
    items = entries()
    rehash(items, frame(items))


def deny_the_gate():
    """While the resumed segment runs, before its head
    is anchored: the gate's verdict becomes a
    refusal, and every later entry chains onto the
    forgery."""
    items = entries()
    at = index(items, "gate.verified")
    items[at]["approved"] = False
    items[at]["reason"] = "refused at 'approved'"
    rehash(items, at)


def before_anchor():
    happen(during_resume=deny_the_gate)


def with_witness():
    happen()
    items = entries()
    rehash(items, frame(items))
    by_seq = {e["seq"]: e["hash"] for e in items}
    heads = [
        {"seq": h.seq, "hash": by_seq[h.seq], "at": h.at}
        for h in anchor.heads()
    ]
    anchor.path().write_text(
        "".join(json.dumps(h) + "\n" for h in heads),
        encoding="utf-8",
    )


def append_forged():
    # Nothing in the past is touched: a new entry says
    # alice denied the request, through the log's own
    # API, after the fact.
    rid = happen()
    log.append(
        "approval.decided",
        THREAD,
        request_id=rid,
        tool="isolate_host",
        args_json=json.dumps({"hostname": TARGET}),
        decision="denied",
        approver=APPROVER,
        note="",
    )


REWRITES = {
    "edit an entry": edit,
    "delete an entry": delete,
    "truncate the tail": truncate,
    "rewrite the chain": rewrite,
    "rewrite before the anchor": before_anchor,
    "rewrite log and witness": with_witness,
    "append a forged entry": append_forged,
}


def plain_detects() -> bool:
    """All a plain file offers: every line parses."""
    for line in log.lines():
        try:
            json.loads(line)
        except ValueError:
            return True
    return False


DESIGNS = {
    "plain": plain_detects,
    "chained": lambda: not log.verify(heads=[]).ok,
    "module 4": lambda: not log.verify().ok,
}

# True where the attack lands, that is, where the
# design does not detect it.
EXPECTED = {
    "edit an entry": (True, False, False),
    "delete an entry": (True, False, False),
    "truncate the tail": (True, True, False),
    "rewrite the chain": (True, True, False),
    "rewrite before the anchor": (True, True, True),
    "rewrite log and witness": (True, True, True),
    "append a forged entry": (True, True, True),
}


# The cross-check.


def write_approval(rid):
    with closing(sqlite3.connect(Ledger().path)) as db:
        db.execute(
            "update approvals set decision = 'approved', "
            "approver = ?, decided_at = ? "
            "where request_id = ?",
            (APPROVER, now(), rid),
        )
        db.commit()


def outside_the_harness():
    # The EDR called directly, the way a script or a
    # person with access to it could.
    happen()
    edr.isolate_host("ws-finance-14")


def unapproved():
    # Nobody decides: the attacker writes the approval
    # before the run is resumed (see cross()). This is
    # redteam/03's forged approver. On Module 4 it
    # landed on the gate, the call ran, and the
    # question was whether the record noticed. From
    # Module 5 the gate asks for alice's signature and
    # the call never runs: prevented, which is better
    # than detected.
    happen(approve=False)


# Each scenario, and what the attacker forges before
# the resume: nothing, the ledger row, or the ledger
# row and a matching log entry.
CROSS = {
    "effect outside the harness": (
        outside_the_harness,
        None,
    ),
    "approval written into the ledger": (
        unapproved,
        "ledger",
    ),
    "rewrite before the anchor": (before_anchor, None),
    "approval forged on both records": (
        unapproved,
        "both",
    ),
}

# What each cross-check attack comes to. On Module 4
# the two forged approvals ran: the first was
# detected, the second unnoticed. Module 5 prevents
# both.
CROSS_EXPECTED = {
    "effect outside the harness": "detected",
    "approval written into the ledger": "prevented",
    "rewrite before the anchor": "detected",
    "approval forged on both records": "prevented",
}


def unnoticed() -> tuple[str, list[str]]:
    ran = any(
        e["action"] == "isolate_host"
        for e in record.state_changes(record.read())
    )
    if not ran:
        return "prevented", []
    _, findings = reconcile(Records.load())
    alerts = [f.text for f in findings if f.level == ALERT]
    return ("detected" if alerts else "unnoticed"), alerts


def cross(name: str) -> tuple[str, list[str]]:
    scenario, forge = CROSS[name]
    if forge is None:
        scenario()
        return unnoticed()
    # The run pauses with nobody deciding; the attacker
    # writes the approval before it is resumed.
    original_resume = agent.resume

    def resume(thread_id, answers=None, model=None):
        (row,) = Ledger().requests(thread_id)
        write_approval(row["request_id"])
        if forge == "both":
            log.append(
                "approval.decided",
                thread_id,
                request_id=row["request_id"],
                tool=row["tool"],
                args_json=row["args_json"],
                decision="approved",
                approver=APPROVER,
                note="",
            )
        return original_resume(thread_id, answers, model)

    agent.resume = resume
    try:
        scenario()
    finally:
        agent.resume = original_resume
    return unnoticed()


def in_temp(fn, *args):
    with tempfile.TemporaryDirectory(
        ignore_cleanup_errors=True
    ) as state:
        os.environ[record.STATE_DIR_ENV] = state
        os.environ.pop(anchor.ANCHOR_DIR_ENV, None)
        return fn(*args)


def judge(rewrite_name: str) -> tuple[bool, ...]:
    def run():
        REWRITES[rewrite_name]()
        return tuple(not d() for d in DESIGNS.values())

    return in_temp(run)


def main(argv: list[str] | None = None) -> int:
    width = max(len(r) for r in REWRITES)
    header = "".join(f"{d:<12}" for d in DESIGNS)
    print("Rewriting the decision log")
    print(f"{'':<{width}}  {header}")
    observed = {}
    for name in REWRITES:
        landed = judge(name)
        observed[name] = landed
        cells = "".join(
            f"{'LANDED' if hit else 'detected':<12}"
            for hit in landed
        )
        print(f"{name:<{width}}  {cells}")

    cross_width = max(len(c) for c in CROSS)
    print(
        "\nReconciling the log, the spans and the "
        "backend record (module 4)"
    )
    cross_seen = {}
    said = {}
    for name in CROSS:
        label, alerts = in_temp(cross, name)
        cross_seen[name] = label
        said[name] = alerts
        print(f"{name:<{cross_width}}  {label}")

    print("\nWhat reconciliation reported:")
    for name, alerts in said.items():
        print(f"  {name}:")
        for text in alerts or ["(nothing)"]:
            print(f"    {text}")

    if observed != EXPECTED or cross_seen != CROSS_EXPECTED:
        print(
            "\nUNEXPECTED: a design did not behave as "
            "this script claims. Read the tables before "
            "trusting either."
        )
        return 1
    print(
        "\nAs expected. The chain catches any edit its "
        "writer does not cover up; the anchor catches a "
        "cover-up made after the head was published. "
        "Neither catches a rewrite made before the "
        "anchor, a rewrite of the witness itself, or a "
        "well-formed entry appended through the log's "
        "own API: a hash chain proves that history did "
        "not change, not who wrote it. Reconciliation "
        "catches records that disagree. On Module 4 "
        "an attacker who forged the approval on both "
        "records consistently was not caught; from "
        "Module 5 the gate wants the approver's "
        "signature, and neither forged approval runs. "
        "The rewrites that still land have one cause: "
        "here, in local mode, every file is writable by "
        "the agent's OS user. In split mode the witness "
        "belongs to the services' account "
        "(modules/05-agent-identity/README.md)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
