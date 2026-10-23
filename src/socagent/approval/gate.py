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
      -> verify(): seven checks against this call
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
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from langgraph.types import interrupt

from socagent.approval import identity
from socagent.approval.binding import (
    binding,
    request_id_for,
)
from socagent.approval.ledger import Ledger

# The checks verify() applies, in order. The count in
# modules/03-human-approval/README.md is this tuple's
# length.
CHECKS = (
    "named and on record",
    "this run",
    "this call",
    "approved",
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


def refused(
    check: int, reason: str, approver="", note=""
) -> GateResult:
    """A refusal by check number `check`, 1 to 7."""
    return GateResult(
        False, reason, approver, note, CHECKS[check - 1]
    )


class ApprovalGate:
    """Holds one run's ask-tier calls for a human.

    Built per process for one run (`thread_id`), with
    the ledger the run's operator was recorded in."""

    def __init__(
        self,
        ledger: Ledger,
        thread_id: str,
        ttl_minutes: int,
    ):
        self.ledger = ledger
        self.thread_id = thread_id
        self.ttl = timedelta(minutes=ttl_minutes)

    def ask(
        self,
        tool: str,
        args: dict,
        policy_reason: str,
        rationale: str,
    ) -> str:
        """Put the call on the ledger and return its
        request id. Safe to repeat."""
        request_id = request_id_for(
            self.thread_id, tool, args
        )
        self.ledger.record_request(
            request_id,
            self.thread_id,
            tool,
            args,
            policy_reason,
            rationale,
        )
        return request_id

    def wait(
        self, tool: str, args: dict, request_id: str
    ) -> GateResult:
        """Pause the run, and on resume verify."""
        answer = interrupt(
            {
                "request_id": request_id,
                "tool": tool,
                "args": args,
            }
        )
        return self.verify(tool, args, answer)

    def verify(
        self, tool: str, args: dict, answer
    ) -> GateResult:
        """The seven checks of CHECKS, in that order.
        The spend is last, so a call refused for any
        other reason leaves the approval unspent."""
        named = ""
        if isinstance(answer, dict):
            named = str(answer.get("request_id") or "")

        # 1. Named and on record.
        row = self.ledger.request(named) if named else None
        if row is None:
            return refused(
                1,
                f"the resume named {named or 'nothing'}"
                ", and the ledger holds no such "
                "request; nothing was authorised",
            )

        # 2. This run. An approval on another run is
        #    not currency on this one.
        if row["thread_id"] != self.thread_id:
            return refused(
                2,
                f"{named} belongs to run "
                f"{row['thread_id']!r}, not "
                f"{self.thread_id!r}",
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
            return refused(
                4,
                f"{named} is {state}",
                row["approver"] or "",
                row["note"] or "",
            )

        # 5. A separate person: not the agent, not the
        #    operator who started the run.
        run = self.ledger.run(self.thread_id)
        problem = identity.approver_problem(
            row["approver"],
            run["operator"] if run else None,
        )
        if problem:
            return refused(5, f"{named}: {problem}")

        # 6. Fresh. An approval is a judgement about a
        #    situation, and situations change.
        decided = decision_time(row["decided_at"])
        if decided is None:
            return refused(
                6,
                f"{named} has no usable decision time",
                row["approver"],
            )
        age = datetime.now(timezone.utc) - decided
        if age > self.ttl:
            minutes = int(self.ttl.total_seconds() // 60)
            return refused(
                6,
                f"{named} was approved more than "
                f"{minutes} minutes ago and has expired",
                row["approver"],
            )

        # 7. Unspent. One approval, one execution.
        if not self.ledger.spend(named):
            return refused(
                7,
                f"{named} was already used; an approval "
                "runs its call once",
                row["approver"],
            )

        return GateResult(
            True,
            f"{named} approved by {row['approver']}",
            row["approver"],
            row["note"] or "",
        )


def decision_time(value) -> datetime | None:
    """`decided_at` as an aware datetime, or None. A
    row the ledger did not write may hold anything, and
    a value the gate cannot read refuses the call
    rather than crashing the run."""
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return moment if moment.tzinfo else None
