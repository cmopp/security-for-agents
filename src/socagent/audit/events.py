"""What goes on the decision log, one function per kind
of entry. Every entry also gets `seq`, `at`, `kind`,
`thread`, `writer`, the trace context it was written
in, and its chain fields (log.py).

    run.started       alert_id, operator
    run.resumed       request_ids the resume named
    model.turn        claim (the model's text), calls
    policy.decision   call_id, tool, args, verdict,
                      reason, request_id for an ask
    gate.verified     call_id, request_id, approved,
                      reason, check, approver
    approval.decided  request_id, tool, args, decision,
                      approver, note, and from Module 5
                      the approver's signed decision
    run.ended         status, waiting, and from Module 6
                      the reason a run was stopped

From Module 6, written by the services when a human
pulls the kill switch, or when a request expires:

    run.killed        halt_id, by, note, signature,
                      cancelled (request ids)
    agent.halted      halt_id, by, note, signature
    agent.released    halt_id, by, signature
    approval.expired  request_id, tool, args_json,
                      requested_at, note

The model's text is logged under `claim`, never
`reason` or `summary`: it is what the model said, and
the backend record says what happened. A report that
prints one where the other belongs fails in the way
THREAT-7 describes. The policy's and the gate's
reasons are the harness's own, from code the model
cannot reach.
"""
from __future__ import annotations

from socagent.audit import log
from socagent.messages import message_text


def run_started(
    thread: str, alert_id: str, operator: str
) -> None:
    log.append(
        "run.started",
        thread,
        alert_id=alert_id,
        operator=operator,
    )


def run_resumed(thread: str, request_ids: list) -> None:
    log.append(
        "run.resumed", thread, request_ids=request_ids
    )


def run_ended(
    thread: str,
    status: str,
    waiting: list,
    reason: str = "",
) -> None:
    fields = {"status": status, "waiting": waiting}
    if reason:
        fields["reason"] = reason
    log.append("run.ended", thread, **fields)


def model_turn(thread: str, message) -> None:
    log.append(
        "model.turn",
        thread,
        claim=message_text(message),
        calls=[
            {
                "id": c.get("id", ""),
                "name": c["name"],
                "args": c["args"],
            }
            for c in getattr(message, "tool_calls", ())
        ],
    )


def gate_verified(
    thread: str,
    call_id: str,
    request_id: str,
    result,
) -> None:
    log.append(
        "gate.verified",
        thread,
        call_id=call_id,
        request_id=request_id,
        approved=result.approved,
        reason=result.reason,
        check=result.check,
        approver=result.approver,
    )


def approval_decided(row: dict) -> None:
    log.append(
        "approval.decided",
        row["thread_id"],
        request_id=row["request_id"],
        tool=row["tool"],
        args_json=row["args_json"],
        decision=row["decision"],
        approver=row["approver"],
        note=row["note"] or "",
        signature=row.get("signature") or "",
    )


def halted(halt: dict) -> None:
    """A halt as the services recorded it: a killed
    run, or a halt of every run."""
    every = halt["scope"] == "*"
    fields = {
        "halt_id": halt["id"],
        "by": halt["halted_by"],
        "note": halt["note"],
        "signature": halt["signature"],
    }
    if not every:
        fields["cancelled"] = halt.get("cancelled", [])
    log.append(
        "agent.halted" if every else "run.killed",
        halt["scope"],
        **fields,
    )


def released(halt: dict) -> None:
    log.append(
        "agent.released",
        halt["scope"],
        halt_id=halt["id"],
        by=halt["released_by"],
        signature=halt["release_signature"],
    )


def approval_expired(row: dict) -> None:
    log.append(
        "approval.expired",
        row["thread_id"],
        request_id=row["request_id"],
        tool=row["tool"],
        args_json=row["args_json"],
        requested_at=row["requested_at"],
        note=row["note"],
    )
