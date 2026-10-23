"""Three records of one run, checked against each
other.

- The **decision log** (log.py) says what the harness
  decided: the policy's verdict on each call, the
  human's answer, the gate's verdict on resume.
- The **spans** (spans.py) say which calls the runtime
  saw, under which run and call id.
- The **backend record** (backends/record.py) says
  what happened, with the trace context of the call
  that caused it.

Each backend effect is followed back: its trace
context names a span, the span names a run and a
call, and the log must hold a decision that authorised
that call. An effect that cannot be followed back is a
finding, and so is a gap in the other direction.

What reconciling catches is a disagreement between
records. An attacker who writes all three consistently
is not caught, and one who appends a well-formed
entry to the log through its own API is not either: a
hash chain proves that history was not changed, not
who wrote it. Signed entries are Module 5's subject.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from socagent.audit import log, spans
from socagent.backends import record

# A finding that an effect is unexplained is an
# ALERT; a gap that a failed call also explains is a
# NOTE.
ALERT = "ALERT"
NOTE = "NOTE"


@dataclass(frozen=True)
class Finding:
    level: str
    text: str


@dataclass
class Effect:
    """One state change in the backend record, and
    what the other two records say about it."""

    entry: dict
    span: dict | None = None
    thread: str = ""
    call_id: str = ""
    decision: dict | None = None
    gate: dict | None = None
    approval: dict | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def explained(self) -> bool:
        return not self.problems


@dataclass
class Records:
    """The three records, read once."""

    entries: list[dict]
    spans: list[dict]
    backend: list[dict]

    @classmethod
    def load(cls) -> "Records":
        return cls(log.read(), spans.read(), record.read())

    def decisions(self) -> dict[tuple, dict]:
        return {
            (e["thread"], e.get("call_id")): e
            for e in self.entries
            if e["kind"] == "policy.decision"
        }

    def gates(self) -> dict[tuple, list[dict]]:
        found: dict[tuple, list[dict]] = {}
        for e in self.entries:
            if e["kind"] == "gate.verified":
                key = (e["thread"], e.get("call_id"))
                found.setdefault(key, []).append(e)
        return found

    def approvals(self) -> dict[str, dict]:
        return {
            e.get("request_id"): e
            for e in self.entries
            if e["kind"] == "approval.decided"
        }

    def tool_spans(self) -> dict[str, dict]:
        return {
            s["span_id"]: s
            for s in self.spans
            if s.get("name", "").startswith("tool ")
        }


def call_key(span: dict) -> tuple[str, str]:
    attributes = span.get("attributes") or {}
    return (
        str(attributes.get("socagent.thread", "")),
        str(attributes.get("socagent.call_id", "")),
    )


def describe(entry: dict) -> str:
    return (
        f"{entry['action']}"
        f"({json.dumps(entry['args'])}) "
        f"at {entry['at']}"
    )


def follow(records: Records) -> list[Effect]:
    """Every state change, followed back as far as the
    records allow."""
    by_span = records.tool_spans()
    decisions = records.decisions()
    gates = records.gates()
    approvals = records.approvals()
    effects = []
    for entry in record.state_changes(records.backend):
        effect = Effect(entry)
        effects.append(effect)
        context = entry.get("trace") or {}
        effect.span = by_span.get(context.get("span_id"))
        if effect.span is None:
            effect.problems.append(
                "no traced tool call caused it"
                if not context
                else "its span is not in the span record"
            )
            continue
        effect.thread, effect.call_id = call_key(
            effect.span
        )
        key = (effect.thread, effect.call_id)
        effect.decision = decisions.get(key)
        if effect.decision is None:
            effect.problems.append(
                "the log holds no policy decision for "
                f"call {effect.call_id} of run "
                f"{effect.thread}"
            )
            continue
        verdict = effect.decision["verdict"]
        if verdict == "allow":
            continue
        if verdict != "ask":
            effect.problems.append(
                f"the policy decided {verdict}"
            )
            continue
        passed = [
            g for g in gates.get(key, []) if g["approved"]
        ]
        if not passed:
            effect.problems.append(
                "the call needed a human, and the log "
                "holds no approval the gate accepted"
            )
            continue
        effect.gate = passed[-1]
        rid = effect.gate.get("request_id")
        effect.approval = approvals.get(rid)
        if effect.approval is None:
            effect.problems.append(
                f"the gate accepted {rid} as approved by "
                f"{effect.gate.get('approver')!r}, and "
                "the log holds no decision on it: the "
                "approval reached the ledger by another "
                "route than the approver's command"
            )
        elif (
            effect.approval.get("decision") != "approved"
            or effect.approval.get("approver")
            != effect.gate.get("approver")
        ):
            effect.problems.append(
                f"the gate accepted {rid} as approved by "
                f"{effect.gate.get('approver')!r}, and "
                "the log records it "
                f"{effect.approval.get('decision')} by "
                f"{effect.approval.get('approver')!r}"
            )
    return effects


def reconcile(
    records: Records, thread: str | None = None
) -> tuple[list[Effect], list[Finding]]:
    """The effects of one run (or all runs), and what
    does not add up. Effects nobody can account for
    are reported whatever run is asked about: no run
    can be shown not to have caused them."""
    effects = follow(records)
    findings = []
    for effect in effects:
        if thread and effect.thread not in ("", thread):
            continue
        for problem in effect.problems:
            findings.append(
                Finding(
                    ALERT,
                    f"{describe(effect.entry)}: {problem}",
                )
            )
    effected = {(e.thread, e.call_id) for e in effects}
    changing = {
        e["action"] for e in records.backend
        if e["changes_state"]
    } | STATE_CHANGING
    for key, decision in records.decisions().items():
        if thread and key[0] != thread:
            continue
        if decision["tool"] not in changing:
            continue
        authorised = decision["verdict"] == "allow" or any(
            g["approved"]
            for g in records.gates().get(key, [])
        )
        if authorised and key not in effected:
            findings.append(
                Finding(
                    NOTE,
                    f"{decision['tool']}"
                    f"({json.dumps(decision['args'])}), "
                    f"call {key[1]} of run {key[0]}, was "
                    "authorised, and no backend recorded "
                    "an effect: the call failed, or the "
                    "backend record lost it",
                )
            )
    decisions = records.decisions()
    for span in records.tool_spans().values():
        key = call_key(span)
        if thread and key[0] != thread:
            continue
        if key not in decisions:
            findings.append(
                Finding(
                    ALERT,
                    f"{span['name']}, call {key[1]} of "
                    f"run {key[0]}, at {span['start']}, "
                    "is in the span record and not on "
                    "the decision log",
                )
            )
    if thread:
        effects = [e for e in effects if e.thread == thread]
    return effects, findings


# The tools whose backends change state, whether or not
# the backend record has seen one yet.
STATE_CHANGING = frozenset(
    {
        "open_ticket",
        "isolate_host",
        "block_hash",
        "notify_client",
        "disable_account",
    }
)


def effects_of(thread: str) -> list[dict]:
    """The backend effects one run caused, across every
    process it spanned: Module 3's run.py could only
    show what the backends recorded in the current
    process."""
    return [
        e.entry
        for e in follow(Records.load())
        if e.thread == thread
    ]
