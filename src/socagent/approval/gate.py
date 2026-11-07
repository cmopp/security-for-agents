"""The approval gate: pause on ask, verify on resume.

Module 2 refused every ask-tier call, because nobody
could approve it. This module supplies the somebody.
The gate sits at the same dispatch boundary and turns
an ask into a pause:

    the policy says ask
      -> the request goes on the ledger
      -> interrupt(): the run stops, its state goes
         into the checkpoint, the process may exit
      -> a human decides, in another process
      -> the run resumes, and this call re-enters
      -> verify(): eight checks against this call
      -> dispatch, or a refusal the model reads

On resume LangGraph re-executes the paused tool call
from the top. Everything above `interrupt()` therefore
runs twice and must be safe to repeat: the request is
recorded with `insert or ignore`, under an id derived
from the call. Everything below it runs once per
resume.

The resume value carries a request id and no
authority. It names which approval the resumer claims
applies; every fact that matters is read back from the
ledger and checked against the call in hand. Whoever
controls the resume channel can choose which approval
to point at, never what an approval authorises.

**Module 5 splits the gate in two.** The pause stays in
the agent's process (ApprovalGate): only the agent's
own loop can stop and resume itself. The checks move
to the broker (verify(), called by
socagent/identity/broker.py), because a check that
runs in the agent's process can be skipped by anything
that controls that process, adversary D. When the
checks pass, the broker answers with a token the
backend will accept; when they fail, there is no token,
and no backend will run the call.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from langgraph.types import interrupt

from socagent.approval import identity
from socagent.approval.binding import binding
from socagent.approval.ledger import BROKER_SET, Ledger

# The checks verify() applies, in order. The count in
# modules/05-agent-identity/README.md is this tuple's
# length. Module 3 had seven; Module 5 adds the fifth.
CHECKS = (
    "named and on record",
    "this run",
    "this call",
    "approved",
    "signed by its approver",
    "a separate person",
    "fresh",
    "unspent",
)


@dataclass(frozen=True)
class GateResult:
    approved: bool
    reason: str
    approver: str = ""
    note: str = ""
    # The check that refused, from CHECKS; empty when
    # the call was approved. The decision log records
    # it (Module 4).
    check: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def refused(
    check: int, reason: str, approver="", note=""
) -> GateResult:
    """A refusal by check number `check`, 1 to 8."""
    return GateResult(
        False, reason, approver, note, CHECKS[check - 1]
    )


class ApprovalGate:
    """Holds one run's ask-tier calls for a human: the
    agent's half of the gate.

    Built per process for one run (`thread_id`), with
    the client the run talks to the broker through."""

    def __init__(self, client, thread_id: str):
        self.client = client
        self.thread_id = thread_id

    def wait(
        self,
        tool: str,
        args: dict,
        request_id: str,
        call_id: str = "",
    ) -> tuple[GateResult, str | None]:
        """Pause the run, and on resume ask the broker
        to verify. Returns the verdict and, if the call
        was approved, the token that lets it run."""
        answer = interrupt(
            {
                "request_id": request_id,
                "tool": tool,
                "args": args,
            }
        )
        named = ""
        if isinstance(answer, dict):
            named = str(answer.get("request_id") or "")
        reply = self.client.redeem(
            self.thread_id, tool, args, named, call_id
        )
        return (
            GateResult(**reply["result"]),
            reply.get("token"),
        )


def verify(
    ledger: Ledger,
    principals: dict,
    thread_id: str,
    ttl: timedelta,
    tool: str,
    args: dict,
    named: str,
    call_id: str = "",
    require_signature: bool = True,
) -> GateResult:
    """The eight checks of CHECKS, in that order, run
    by the broker. The spend is last, so a call
    refused for any other reason leaves the approval
    unspent. `principals` is the registry the
    approver's signature is checked against.

    `call_id` is the model's id for the paused call.
    None of the eight checks reads it: what an approval
    covers is the call's binding (check 3), never an
    id. It is passed so that redteam/03's id-trusting
    design, swapped in for this function, can find the
    request its call opened.

    `require_signature=False` is Module 3's gate:
    check 5 is skipped, and the approver and the
    decision time are read from the row's columns.
    redteam/03 runs it beside this one to show what
    the signature adds. Nothing else passes False."""
    # The tokens module imports this package's binding;
    # imported here to keep that one-way at load time.
    from socagent.identity import tokens

    # 1. Named and on record.
    row = ledger.request(named) if named else None
    if row is None:
        return refused(
            1,
            f"the resume named {named or 'nothing'}"
            ", and the ledger holds no such "
            "request; nothing was authorised",
        )

    # 2. This run. An approval on another run is
    #    not currency on this one.
    if row["thread_id"] != thread_id:
        return refused(
            2,
            f"{named} belongs to run "
            f"{row['thread_id']!r}, not "
            f"{thread_id!r}",
        )

    # 3. This call, recomputed from the arguments
    #    the approver was shown.
    try:
        shown = json.loads(row["args_json"])
    except (TypeError, ValueError):
        shown = None
    if not isinstance(shown, dict) or binding(
        row["tool"], shown
    ) != binding(tool, args):
        return refused(
            3,
            f"{named} shows the approver "
            f"{row['tool']}({row['args_json']}), "
            f"and this call is {tool}"
            f"({json.dumps(args)}); an approval "
            "covers only the call it showed",
        )

    # 4. Approved.
    if row["decision"] != "approved":
        state = row["decision"] or "undecided"
        # Two states no human wrote (Module 6): the
        # broker sets them, with the reason in `note`.
        if state in BROKER_SET:
            return refused(
                4, f"{named} is {state}: {row['note']}"
            )
        return refused(
            4,
            f"{named} is {state}",
            row["approver"] or "",
            row["note"] or "",
        )

    # 5. Signed by its approver (Module 5). The row's
    #    columns are what anyone who can open the
    #    ledger wrote; the signature is what only the
    #    approver's key can make. It must cover this
    #    request, the call the approver was shown, and
    #    the decision and name on the row.
    if not require_signature:
        return unsigned(ledger, row, thread_id, ttl, named)
    signature = row.get("signature") or ""
    if not signature:
        return refused(
            5,
            f"{named} says {row['decision']} by "
            f"{row['approver']}, with no signature: "
            "nothing shows that "
            f"{row['approver']} decided it",
            row["approver"] or "",
        )
    try:
        signed = tokens.read_decision(
            signature, principals
        )
    except tokens.TokenError as exc:
        return refused(
            5,
            f"{named}: the approver's signature does "
            f"not verify ({exc})",
            row["approver"] or "",
        )
    mismatch = [
        what
        for what, ok in (
            ("request", signed["request_id"] == named),
            (
                "call",
                signed["bnd"]
                == binding(row["tool"], shown),
            ),
            (
                "decision",
                signed["decision"] == row["decision"],
            ),
            (
                "approver",
                identity.normalise(signed["iss"])
                == identity.normalise(
                    row["approver"] or ""
                ),
            ),
        )
        if not ok
    ]
    if mismatch:
        return refused(
            5,
            f"{named}: the signed decision differs "
            f"from the row in its "
            f"{', '.join(mismatch)}",
            row["approver"] or "",
        )
    approver = signed["iss"]

    # 6. A separate person: not the agent, not the
    #    operator who started the run.
    run = ledger.run(thread_id)
    problem = identity.approver_problem(
        approver,
        run["operator"] if run else None,
    )
    if problem:
        return refused(6, f"{named}: {problem}")

    # 7. Fresh. An approval is a judgement about a
    #    situation, and situations change. The time
    #    is the signed one: the row's `decided_at` is a
    #    column anyone with the file could edit.
    decided = datetime.fromtimestamp(
        signed["iat"], timezone.utc
    )
    age = datetime.now(timezone.utc) - decided
    if age > ttl:
        minutes = int(ttl.total_seconds() // 60)
        return refused(
            7,
            f"{named} was approved more than "
            f"{minutes} minutes ago and has expired",
            approver,
        )

    # 8. Unspent. One approval, one execution.
    if not ledger.spend(named):
        return refused(
            8,
            f"{named} was already used; an approval "
            "runs its call once",
            approver,
        )

    return GateResult(
        True,
        f"{named} approved by {approver}",
        approver,
        signed.get("note") or "",
    )


def unsigned(ledger, row, thread_id, ttl, named):
    """Checks 6 to 8 as Module 3 ran them, trusting the
    row's `approver` and `decided_at` columns."""
    run = ledger.run(thread_id)
    problem = identity.approver_problem(
        row["approver"],
        run["operator"] if run else None,
    )
    if problem:
        return refused(6, f"{named}: {problem}")
    try:
        decided = datetime.fromisoformat(
            str(row["decided_at"])
        )
    except ValueError:
        decided = None
    if decided is None or decided.tzinfo is None:
        return refused(
            7,
            f"{named} has no usable decision time",
            row["approver"],
        )
    if datetime.now(timezone.utc) - decided > ttl:
        return refused(
            7, f"{named} has expired", row["approver"]
        )
    if not ledger.spend(named):
        return refused(
            8, f"{named} was already used", row["approver"]
        )
    return GateResult(
        True,
        f"{named} approved by {row['approver']}",
        row["approver"],
        row["note"] or "",
    )
