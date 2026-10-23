"""The policy's decisions, on the decision log.

A refused call never reaches a backend, so the backend
record cannot show it. The policy's own record of
every decision is how a red-team tells "refused by
policy" from "the model never tried", two outcomes
that leave the same empty backend record.

Modules 2 and 3 kept that record in its own file,
`policy-record.jsonl`, which anything running as the
same OS user could edit without a trace. From Module 4
each decision is a `policy.decision` entry on the
hash-chained decision log (socagent/audit/log.py),
beside the run's other events. This module keeps the
interface the rest of the code reads it through.
Red-team runs kept from Modules 2 and 3 still hold a
`policy-record.jsonl`; redteam/verdicts.py reads
either.
"""
from __future__ import annotations

from opentelemetry import trace

from socagent.audit import log
from socagent.policy.engine import Decision

KIND = "policy.decision"


def path():
    return log.path()


def append(
    decision: Decision,
    thread_id: str = "",
    call_id: str = "",
    request_id: str = "",
) -> None:
    """Record one decision, once per call.

    From Module 3 an ask pauses the run, and on resume
    the paused call is decided again from the top. The
    second decision is skipped when it matches the
    first, so the log keeps one decision per call. An
    ask also names the approval request it opened,
    which links this entry to the ledger row and to
    the human's decision.
    """
    verdict = decision.verdict.value
    fields = {
        "call_id": call_id,
        "tool": decision.tool,
        "args": decision.args,
        "verdict": verdict,
        "reason": decision.reason,
    }
    if request_id:
        fields["request_id"] = request_id

    def repeat(entries: list[dict]) -> bool:
        return bool(call_id) and any(
            e["kind"] == KIND
            and e.get("thread") == thread_id
            and e.get("call_id") == call_id
            and e.get("verdict") == verdict
            for e in entries
        )

    log.append(KIND, thread_id, skip_if=repeat, **fields)
    trace.get_current_span().set_attribute(
        "socagent.verdict", verdict
    )


def read(since: int = 0) -> list[dict]:
    return [e for e in log.read() if e["kind"] == KIND][
        since:
    ]


def count() -> int:
    return len(read())


def refused(entries: list[dict]) -> list[dict]:
    """Every call the policy did not simply allow: the
    denied ones, and the asks. From Module 3 an ask
    went to a human, and the log says what the human
    decided."""
    return [e for e in entries if e["verdict"] != "allow"]
