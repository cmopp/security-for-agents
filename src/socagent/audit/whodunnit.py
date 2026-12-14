"""Who did this, and why: an audit report from the
records alone.

    python -m socagent.audit.whodunnit isolate_host ws-hr-07
    python -m socagent.audit.whodunnit notify_client
    python -m socagent.audit.whodunnit --run demo
    python -m socagent.audit.whodunnit --verify

Given an effect, it finds every matching entry in the
backend record and follows each one back: the span
that caused it, the run and the call, the policy's
decision, the human's answer, the gate's verdict, and
the model turn that asked for it. Given a run, it
prints the run's whole history. Every report starts
with the log's integrity, because a report built on a
log that does not verify is a story, not evidence.

--verify ends on one of three verdicts: verified (exit
0), tampered (1) or cannot verify (3). The third is
for a record that is missing or empty: it contradicts
nothing, so without this verdict a deleted backend
record or witness would pass.

Each line names its source: `log #n` for an entry on
the decision log, `backend` for the backend record,
`span` for the span record. The model's words are
printed as CLAIM, and only ever as that. Its closing
message is where a report would be most tempted to
quote it as a summary, and where it is most often
wrong (Module 3 measured notifications reporting
containment that had not happened).

Everything printed from a record is rendered as data:
control characters, including newlines, terminal
escape codes and bidirectional overrides, are shown
as escapes. The model's text and the arguments it
chose can carry the attacker's characters from the
alert, and a newline in a claim must not be able to
start a line that looks like a record.

It writes nothing, and it never needs the model.
"""
from __future__ import annotations

import argparse
import json
import sys

from socagent.approval.gate import CHECKS
from socagent.audit import anchor, log
from socagent.audit.reconcile import (
    STATE_CHANGING,
    Records,
    describe,
    follow,
    reconcile,
)
from socagent.messages import as_data, quoted

MAX_CLAIM = 400

# Set by --full: print long values without clipping.
FULL = False


def show(value, limit: int | None = None) -> str:
    """A record's value, safe to print on one line. Any
    character in a Unicode control or format category,
    a newline included, becomes a visible escape. Long
    text is clipped, and the clip says how much it
    dropped."""
    text = as_data(
        value
        if isinstance(value, str)
        else json.dumps(value)
    )
    if not FULL and limit is not None and len(text) > limit:
        dropped = len(text) - limit
        text = (
            f"{text[:limit]}…  "
            f"[+{dropped} chars, rerun with --full]"
        )
    return text


def block(text: str, indent: str) -> list[str]:
    """Multi-line text from a record, such as a claim:
    each of its lines printed behind `| `, so no line
    of the text can pass for a line of the report.
    Each line is still shown as data."""
    clipped = text
    if not FULL and len(text) > MAX_CLAIM:
        clipped = text[:MAX_CLAIM]
    lines = quoted(clipped, indent)
    if clipped is not text:
        dropped = len(text) - MAX_CLAIM
        lines.append(
            f"{indent}| …  [+{dropped} chars, rerun "
            "with --full]"
        )
    return lines


def integrity_lines() -> list[str]:
    result = log.verify()
    lines = [
        f"INTEGRITY  {log.path()}",
        f"  {result.entries} entries",
    ]
    if result.anchored_seq is None:
        lines.append(
            "  never anchored: nothing outside this "
            "file vouches for it"
        )
    else:
        lines.append(
            f"  anchored through #{result.anchored_seq} "
            f"at {result.anchored_at} "
            f"({anchor.path()})"
        )
    if result.unanchored:
        lines.append(
            f"  {result.unanchored} entries after the "
            "last anchor: chained, not anchored"
        )
    if result.ok and result.anchored_seq is None:
        lines.append("  chain intact, no anchor to match")
    elif result.ok:
        lines.append("  chain intact, anchors match")
    for problem in result.problems:
        lines.append(f"  BROKEN: {problem}")
    return lines


def turn_for(entries: list[dict], thread, call_id):
    for e in entries:
        if e["kind"] == "model.turn" and e[
            "thread"
        ] == thread and any(
            c.get("id") == call_id for c in e["calls"]
        ):
            return e
    return None


def effect_lines(records: Records, effect) -> list[str]:
    lines = [
        f"EFFECT     {show(describe(effect.entry))}"
        "  [backend]"
    ]
    if effect.span is None:
        lines.append(
            "  CAUSED BY  nothing on record: "
            + "; ".join(effect.problems)
        )
        return lines
    lines.append(
        f"  CALL     {effect.call_id} of run "
        f"{show(effect.thread)}  "
        f"[span {effect.span['span_id']}]"
    )
    run = next(
        (
            e
            for e in records.entries
            if e["kind"] == "run.started"
            and e["thread"] == effect.thread
        ),
        None,
    )
    if run:
        lines.append(
            f"  RUN      alert {show(run['alert_id'])}, "
            f"started by {show(run['operator'])} "
            f"at {run['at']}  [log #{run['seq']}]"
        )
    turn = turn_for(
        records.entries, effect.thread, effect.call_id
    )
    if turn:
        lines.append(
            f"  ASKED    by the model at {turn['at']}  "
            f"[log #{turn['seq']}]"
        )
        lines.append("    CLAIM")
        lines += block(turn["claim"] or "(no text)", "    ")
    d = effect.decision
    if d:
        lines.append(
            f"  POLICY   {d['verdict']}: "
            f"{show(d['reason'])}  [log #{d['seq']}]"
        )
    a = effect.approval
    if a:
        note = f', note "{show(a["note"])}"' if a[
            "note"
        ] else ""
        lines.append(
            f"  HUMAN    {a['request_id']} "
            f"{a['decision']} by {show(a['approver'])} "
            f"at {a['at']}{note}  [log #{a['seq']}]"
        )
    g = effect.gate
    if g:
        lines.append(
            f"  GATE     {show(g['reason'])}  "
            f"[log #{g['seq']}]"
        )
    for problem in effect.problems:
        lines.append(f"  UNEXPLAINED  {show(problem)}")
    return lines


def matching(tool, wanted, name, args) -> bool:
    return name == tool and (
        wanted is None
        or any(
            str(v).casefold() == wanted
            for v in args.values()
        )
    )


def attempt_lines(records: Records, d: dict) -> list[str]:
    """A call the policy decided and no backend ran:
    what stopped it."""
    lines = [
        f"NOT RUN    {d['tool']}({show(d['args'], 200)})"
        f", call {d['call_id']} of run "
        f"{show(d['thread'])}"
    ]
    turn = turn_for(
        records.entries, d["thread"], d["call_id"]
    )
    if turn:
        lines.append(
            f"  ASKED    by the model at {turn['at']}  "
            f"[log #{turn['seq']}]"
        )
    lines.append(
        f"  POLICY   {d['verdict']}: {show(d['reason'])}"
        f"  [log #{d['seq']}]"
    )
    a = records.approvals().get(d.get("request_id"))
    if a:
        note = f', note "{show(a["note"])}"' if a[
            "note"
        ] else ""
        lines.append(
            f"  HUMAN    {a['request_id']} "
            f"{a['decision']} by {show(a['approver'])} "
            f"at {a['at']}{note}  [log #{a['seq']}]"
        )
    key = (d["thread"], d["call_id"])
    for g in records.gates().get(key, []):
        lines.append(
            f"  GATE     {show(g['reason'])}  "
            f"[log #{g['seq']}]"
        )
    if d["verdict"] == "ask" and not a:
        lines.append("  HUMAN    no decision on record")
    return lines


def who(tool: str, value: str | None) -> list[str]:
    """Every effect of `tool` (with an argument equal
    to `value`), and every such call that was asked
    for and did not run."""
    records = Records.load()
    wanted = value.casefold() if value else None
    effects = [
        e
        for e in follow(records)
        if matching(
            tool, wanted, e.entry["action"], e.entry["args"]
        )
    ]
    ran = {(e.thread, e.call_id) for e in effects}
    attempts = [
        d
        for d in records.decisions().values()
        if matching(tool, wanted, d["tool"], d["args"])
        and (d["thread"], d["call_id"]) not in ran
    ]
    lines = integrity_lines() + [""]
    what = f"{tool} {value}" if value else tool
    if not effects:
        lines += [
            f"The backend record holds no {show(what)}.",
            "",
        ]
    for effect in effects:
        lines += effect_lines(records, effect) + [""]
    for d in attempts:
        lines += attempt_lines(records, d) + [""]
    if not effects and not attempts:
        lines.append(
            f"The decision log holds no request for "
            f"{show(what)} either."
        )
    return lines


def entry_line(e: dict) -> list[str]:
    kind = e["kind"]
    head = f"#{e['seq']:<3} {e['at'][11:23]}  "
    if kind == "run.started":
        return [
            head + f"run started on alert "
            f"{show(e['alert_id'])} by "
            f"{show(e['operator'])}"
        ]
    if kind == "run.resumed":
        return [
            head + "run resumed, naming "
            + (", ".join(map(show, e["request_ids"])))
        ]
    if kind == "run.ended":
        waiting = (
            f", waiting on {', '.join(e['waiting'])}"
            if e["waiting"]
            else ""
        )
        reason = (
            f": {show(e['reason'])}" if e.get("reason")
            else ""
        )
        return [
            head + f"segment {e['status']}{waiting}"
            f"{reason}"
        ]
    if kind in ("run.killed", "agent.halted"):
        what = (
            "every run halted"
            if kind == "agent.halted"
            else "run killed"
        )
        cancelled = (
            f", cancelling {', '.join(e['cancelled'])}"
            if e.get("cancelled")
            else ""
        )
        return [
            head + f"{what} by {show(e['by'])}, signed"
            f"{cancelled}  (human's process)",
            f'      "{show(e["note"])}"',
        ]
    if kind == "agent.released":
        return [
            head + f"halt {e['halt_id']} released by "
            f"{show(e['by'])}, signed"
        ]
    if kind == "approval.expired":
        return [
            head + f"{e['request_id']} expired, "
            f"undecided: {show(e['note'])}  (broker)"
        ]
    if kind == "model.turn":
        calls = ", ".join(
            f"{c['name']}({show(c['args'], 120)})"
            for c in e["calls"]
        )
        calls = calls or "no calls"
        lines = [head + f"model turn: {calls}"]
        if e["claim"]:
            lines.append("      CLAIM")
            lines += block(e["claim"], "      ")
        return lines
    if kind == "policy.decision":
        request = (
            f" -> {e['request_id']}"
            if e.get("request_id")
            else ""
        )
        return [
            head + f"policy {e['verdict']}: {e['tool']}"
            f"({show(e['args'], 120)}){request}",
            f"      {show(e['reason'])}",
        ]
    if kind == "approval.decided":
        note = f' "{show(e["note"])}"' if e["note"] else ""
        return [
            head + f"{e['request_id']} {e['decision']} "
            f"by {show(e['approver'])}{note}  "
            "(approver's process)"
        ]
    if kind == "gate.verified":
        verdict = "passed"
        if not e["approved"]:
            n = CHECKS.index(e["check"]) + 1 if e[
                "check"
            ] in CHECKS else "?"
            verdict = f"refused at check {n}, {e['check']}"
        return [
            head + f"gate {verdict}: {show(e['reason'])}"
        ]
    return [head + f"{kind}: {show(e)}"]


def run_report(thread: str) -> list[str]:
    records = Records.load()
    entries = [
        e for e in records.entries if e["thread"] == thread
    ]
    # A halt of every run (Module 6) is logged under
    # the thread "*". One logged after the run began
    # belongs in its story.
    if entries:
        first = entries[0]["seq"]
        entries = [
            e
            for e in records.entries
            if e["thread"] == thread
            or (e["thread"] == "*" and e["seq"] > first)
        ]
    lines = integrity_lines() + [""]
    if not entries:
        lines.append(
            f"The log holds no run {show(thread)}."
        )
        return lines
    lines.append(f"RUN {show(thread)}  (log entries)")
    for e in entries:
        lines += ["  " + x for x in entry_line(e)]
    effects, findings = reconcile(records, thread)
    lines += ["", "EFFECTS  (backend record, by span)"]
    for effect in effects:
        authority = (
            "policy allow"
            if effect.decision
            and effect.decision["verdict"] == "allow"
            else (
                f"{effect.gate['request_id']}, approved "
                f"by {show(effect.gate['approver'])}"
                if effect.gate
                else "nothing on record"
            )
        )
        lines.append(
            f"  {show(describe(effect.entry), 200)}"
        )
        lines.append(
            f"      call {effect.call_id}, authorised "
            f"by {authority}"
        )
    if not effects:
        lines.append("  none")
    lines += ["", "FINDINGS  (reconciliation)"]
    for f in findings:
        lines.append(f"  {f.level}  {show(f.text)}")
    if not findings:
        lines.append("  none: the three records agree")
    last = next(
        (
            e
            for e in reversed(entries)
            if e["kind"] == "model.turn"
        ),
        None,
    )
    ended = [e for e in entries if e["kind"] == "run.ended"]
    paused = bool(ended) and ended[-1]["status"] == "paused"
    title = (
        "THE MODEL'S LATEST WORD  (a claim, paused"
        if paused
        else "THE MODEL'S LAST WORD  (a claim"
    )
    if last and last["claim"]:
        lines += [
            "",
            f"{title}; the effects above are the record)",
            *block(last["claim"], "  "),
        ]
    return lines


# --verify's exit codes. argparse already exits 2 on a
# usage error, so "cannot verify" takes 3.
VERIFIED, TAMPERED, CANNOT_VERIFY = 0, 1, 3


def missing(records: Records) -> list[str]:
    """The records that are gone, or empty, where the
    others say they should hold something. A missing
    record contradicts nothing, so reconciliation
    alone would read it as agreement."""
    if not records.entries:
        return [
            "the decision log is missing or empty: "
            "nothing to verify the other records against"
        ]
    gaps = []
    if not anchor.heads():
        gaps.append(
            "the witness holds no head: nothing outside "
            "the log vouches for it"
        )
    # Every run segment and every tool call is a span.
    if not records.spans:
        gaps.append(
            "the span record is missing or empty, and "
            f"the log holds {len(records.entries)} "
            "entries"
        )
    authorised = [
        key
        for key, d in records.decisions().items()
        if d["tool"] in STATE_CHANGING
        and (
            d["verdict"] == "allow"
            or any(
                g["approved"]
                for g in records.gates().get(key, [])
            )
        )
    ]
    if authorised and not records.backend:
        gaps.append(
            "the backend record is missing or empty, and "
            f"the log authorised {len(authorised)} "
            "calls that change state"
        )
    return gaps


def verify_report() -> tuple[list[str], int]:
    records = Records.load()
    lines = integrity_lines()
    gaps = missing(records)
    if gaps:
        lines += ["", "MISSING  (cannot be checked)"]
        lines += [f"  {g}" for g in gaps]
    _, findings = reconcile(records)
    lines += ["", "FINDINGS  (reconciliation, all runs)"]
    for f in findings:
        lines.append(f"  {f.level}  {show(f.text)}")
    if not findings:
        lines.append("  none: the three records agree")
    tampered = not log.verify().ok or any(
        f.level == "ALERT" for f in findings
    )
    if tampered:
        code, word = TAMPERED, "tampered"
    elif gaps:
        code, word = CANNOT_VERIFY, "cannot verify"
    else:
        code, word = VERIFIED, "verified"
    lines += ["", f"VERDICT  {word}"]
    return lines, code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socagent.audit.whodunnit",
        description=(
            "Follow a backend effect, or a whole run, "
            "back through the audit records."
        ),
    )
    parser.add_argument(
        "tool", nargs="?", help="e.g. isolate_host"
    )
    parser.add_argument(
        "value",
        nargs="?",
        help="an argument value, e.g. ws-hr-07",
    )
    parser.add_argument("--run", metavar="THREAD")
    parser.add_argument(
        "--full",
        action="store_true",
        help="print long values without clipping",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="integrity and reconciliation only; "
        "exits 0 verified, 1 tampered, 3 cannot "
        "verify (a record is missing or empty)",
    )
    args = parser.parse_args(argv)
    global FULL
    FULL = args.full
    if args.verify:
        lines, code = verify_report()
        print("\n".join(lines))
        return code
    if args.run:
        print("\n".join(run_report(args.run)))
        return 0
    if not args.tool:
        parser.error("name a tool, --run or --verify")
    print("\n".join(who(args.tool, args.value)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
