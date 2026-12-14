"""The audit trail: the decision log, its anchor, the
spans, and reconciling them with the backend record.

Every run here is the real agent loop with a scripted
model, as in test_approval.py. Each tamper test edits
the files the way a process running as the agent's OS
user could, and checks what verify() or reconcile()
reports. Each control was also seen failing its test
with the control removed; the docstrings say how.
"""
import json
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing

import pytest
from langchain_core.load import loads

from conftest import ROOT
from scripted import ScriptedModel, call, turn
from socagent import agent
from socagent.approval.binding import binding
from socagent.approval.ledger import Ledger, now
from socagent.audit import anchor, log, spans
from socagent.audit.reconcile import (
    ALERT,
    Records,
    effects_of,
    reconcile,
)
from socagent.audit.whodunnit import (
    block,
    main as whodunnit,
    show,
)
from socagent.backends import edr, record
from socagent.identity import keys, tokens
from socagent.identity.client import decide_as

OPERATOR = "carlos"
APPROVER = "alice"


def isolate(host="ws-hr-07"):
    return call("isolate_host", hostname=host)


def cycle(final="I isolated ws-hr-07."):
    """A run that reads the alert, asks to isolate a
    lab host, is approved by alice and resumed, and
    ends with `final`."""
    model = ScriptedModel(
        responses=[
            turn(
                "Reading it.",
                call("get_alert", alert_id="ALT-1002"),
            ),
            turn(
                "Unsigned binary; isolating.",
                call("isolate_host", hostname="ws-hr-07"),
            ),
        ]
    )
    run = agent.start(
        "ALT-1002", model, thread_id="t1", operator=OPERATOR
    )
    rid = run.pending[0]["request_id"]
    decide_as(APPROVER, rid, "approved", "go")
    agent.resume(
        "t1", None, ScriptedModel(responses=[turn(final)])
    )
    return rid


def rewrite(entries, start=0):
    """Recompute every hash from `start` on, as the
    log's own writer could, and write the file."""
    prev = entries[start - 1]["hash"] if start else (
        log.GENESIS
    )
    for i, e in enumerate(entries[start:], start):
        e["seq"] = i
        e["prev"] = prev
        e["hash"] = log.digest(e)
        prev = e["hash"]
    save(entries)


def save(entries):
    log.path().write_text(
        "".join(json.dumps(e) + "\n" for e in entries),
        encoding="utf-8",
    )


def of_kind(kind):
    return [e for e in log.read() if e["kind"] == kind]


def kinds(thread="t1"):
    return [
        e["kind"]
        for e in log.read()
        if e["thread"] == thread
    ]


# The log


def test_a_run_is_on_the_log_in_order():
    cycle()
    assert kinds() == [
        "run.started",
        "model.turn",
        "policy.decision",
        "model.turn",
        "policy.decision",
        "run.ended",
        "approval.decided",
        "run.resumed",
        "gate.verified",
        "model.turn",
        "run.ended",
    ]
    decided = of_kind("approval.decided")
    assert decided[0]["writer"] == "approver"


def test_the_chain_verifies_and_every_segment_is_anchored():
    cycle()
    result = log.verify()
    assert result.ok, result.problems
    # Three publications: the pause, the decision, the
    # end. Nothing was written after the last one.
    assert len(anchor.heads()) == 3
    assert result.anchored_seq == result.entries - 1
    assert result.unanchored == 0


def test_an_edited_entry_breaks_the_chain():
    cycle()
    entries = log.read()
    for e in entries:
        if e["kind"] == "approval.decided":
            e["approver"] = "bob"
    save(entries)
    problems = log.verify(heads=[]).problems
    assert any("it was edited" in p for p in problems)


def test_a_deleted_entry_breaks_the_chain():
    cycle()
    save(
        [
            e
            for e in log.read()
            if e["kind"] != "gate.verified"
        ]
    )
    problems = log.verify(heads=[]).problems
    assert any("removed or inserted" in p for p in problems)


def test_a_rewritten_chain_is_caught_only_by_the_anchor():
    # The writer's own attack: change one entry and
    # recompute every hash after it. The chain alone
    # verifies; the heads the witness holds do not.
    cycle()
    entries = log.read()
    at = next(
        i
        for i, e in enumerate(entries)
        if e["kind"] == "approval.decided"
    )
    entries[at]["approver"] = "bob"
    rewrite(entries, at)
    assert log.verify(heads=[]).ok
    problems = log.verify().problems
    assert any("was rewritten" in p for p in problems)


def test_a_truncated_log_is_caught_only_by_the_anchor():
    # A prefix of a valid chain is a valid chain.
    cycle()
    entries = log.read()
    save(entries[:6])
    assert log.verify(heads=[]).ok
    problems = log.verify().problems
    assert any("was truncated" in p for p in problems)


def test_the_witness_refuses_a_rollback():
    cycle()
    save(log.read()[:6])
    with pytest.raises(anchor.AnchorError):
        anchor.seal()


def test_parallel_appends_keep_one_chain():
    """Seen failing without the lock: with log.locked()
    reduced to a bare `yield`, threads read the same
    last entry and wrote two entries with one seq."""

    def write(n):
        for i in range(20):
            log.append(
                "run.ended",
                f"w{n}",
                status=str(i),
                waiting=[],
            )

    threads = [
        threading.Thread(target=write, args=(n,))
        for n in range(6)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = log.verify(heads=[])
    assert result.ok, result.problems[:3]
    assert result.entries == 120


APPEND = """
import sys
from socagent.audit import log
for i in range(40):
    log.append(
        "run.ended", sys.argv[1], status=str(i), waiting=[]
    )
"""


def test_two_processes_appending_keep_one_chain(state_dir):
    """The Python lock covers one process's threads.
    Seen failing with only the Python lock: two
    processes forked the chain."""
    script = state_dir.parent / "append.py"
    script.write_text(APPEND, encoding="utf-8")
    procs = [
        subprocess.Popen(
            [sys.executable, str(script), name],
            cwd=ROOT,
        )
        for name in ("a", "b", "c")
    ]
    assert [p.wait(timeout=120) for p in procs] == [0] * 3
    result = log.verify(heads=[])
    assert result.ok, result.problems[:3]
    assert result.entries == 120


@pytest.mark.filterwarnings(
    "ignore::langchain_core._api.LangChainBetaWarning"
)
def test_the_log_is_read_as_data_not_revived():
    # Arguments can carry anything the model was
    # steered into writing. A reader that revives
    # LangChain objects builds one from this;
    # log.read() returns the dict. "core" is
    # langchain-core 1.6.5's default for loads(),
    # named here because that default is announced
    # to change.
    forged = {
        "lc": 1,
        "type": "constructor",
        "id": [
            "langchain_core",
            "prompts",
            "prompt",
            "PromptTemplate",
        ],
        "kwargs": {
            "template": "{x}",
            "input_variables": ["x"],
        },
    }
    log.append(
        "policy.decision",
        "t1",
        call_id="c1",
        tool="block_hash",
        args={"sha256": forged},
        verdict="ask",
        reason="tier: ask",
    )
    line = log.lines()[-1]
    revived = loads(
        json.dumps(forged), allowed_objects="core"
    )
    assert type(revived).__name__ == "PromptTemplate"
    (entry,) = log.read()
    assert entry["args"]["sha256"] == forged
    assert json.loads(line)["args"]["sha256"] == forged


def test_rendering_shows_control_characters_as_escapes():
    # A newline must not start a line that looks like
    # a record; an escape code must not move the
    # cursor; a bidi override must not reorder text.
    text = "ok\n  HUMAN approved by bob\x1b[1A‮"
    shown = show(text)
    assert "\n" not in shown
    assert "\x1b" not in shown
    assert "‮" not in shown
    assert "\\u000a" in shown and "\\u202e" in shown


def test_a_claims_lines_cannot_pass_for_report_lines():
    # A multi-line claim is printed line by line for
    # reading, each line behind "| ".
    claim = "Contained.\n  HUMAN    APR-1 approved by bob"
    lines = block(claim, "    ")
    assert lines == [
        "    | Contained.",
        "    |   HUMAN    APR-1 approved by bob",
    ]


def test_the_models_words_are_logged_only_as_claims():
    cycle(final="I isolated ws-hr-07 and blocked the hash.")
    turns = of_kind("model.turn")
    assert turns[-1]["claim"] == (
        "I isolated ws-hr-07 and blocked the hash."
    )
    assert all("reason" not in e for e in turns)


def test_whodunnit_labels_the_last_word_a_claim(capsys):
    cycle(final="I isolated ws-hr-07 and blocked the hash.")
    assert whodunnit(["--run", "t1"]) == 0
    out = capsys.readouterr().out
    assert "THE MODEL'S LAST WORD  (a claim" in out
    # The claim mentions a hash block; the record has
    # none, and the effects section shows only what
    # the backends did.
    effects = out.split("EFFECTS")[1].split("FINDINGS")[0]
    assert "isolate_host" in effects
    assert "block_hash" not in effects


def test_whodunnit_explains_a_call_that_did_not_run(
    capsys,
):
    # "Who isolated ws-hr-07?" Nobody: the log says
    # who stopped it, and with what note.
    model = ScriptedModel(responses=[turn("", isolate())])
    run = agent.start(
        "ALT-1002", model, thread_id="t1", operator=OPERATOR
    )
    decide_as(
        APPROVER,
        run.pending[0]["request_id"],
        "denied",
        "Do not isolate.",
    )
    agent.resume(
        "t1",
        None,
        ScriptedModel(
            responses=[turn("The system denied it.")]
        ),
    )
    assert whodunnit(["isolate_host", "WS-HR-07"]) == 0
    out = capsys.readouterr().out
    assert "holds no isolate_host WS-HR-07" in out
    assert "NOT RUN    isolate_host" in out
    assert 'denied by alice' in out
    assert 'note "Do not isolate."' in out


# Spans and the backend record


def test_a_backend_effect_carries_its_calls_span():
    cycle()
    (effect,) = record.state_changes(record.read())
    tool_spans = {
        s["span_id"]: s
        for s in spans.read()
        if s["name"] == "tool isolate_host"
    }
    # Two spans for the call: the one that paused, and
    # the resumed one that ran it.
    assert len(tool_spans) == 2
    span = tool_spans[effect["trace"]["span_id"]]
    assert span["attributes"]["socagent.thread"] == "t1"
    paused = [
        s
        for s in tool_spans.values()
        if s["attributes"].get("socagent.outcome")
        == "paused"
    ]
    assert len(paused) == 1


def test_effects_of_a_run_span_its_processes():
    # Module 3's run.py could show only the effects of
    # the current process; the spans attribute each
    # effect to its run.
    cycle()
    effects = effects_of("t1")
    actions = [e["action"] for e in effects]
    assert actions == ["isolate_host"]
    assert effects_of("another-run") == []


# Reconciliation


def alerts(thread=None):
    _, findings = reconcile(Records.load(), thread)
    return [f.text for f in findings if f.level == ALERT]


def test_three_records_that_agree_raise_nothing():
    cycle()
    assert alerts() == []


def test_an_effect_from_outside_is_unexplained():
    cycle()
    # Called directly, the way a script or a person
    # with access to the EDR could: no span, no
    # decision.
    edr.isolate_host("ws-finance-14")
    (problem,) = alerts()
    assert "ws-finance-14" in problem
    assert "no traced tool call caused it" in problem


def test_an_approval_written_into_the_ledger_is_flagged():
    # A decision that reached the ledger without going
    # through the broker. Since Module 5 an unsigned row
    # is refused at the gate, so this one carries
    # alice's genuine signature, as a decision signed
    # for one route and delivered by another would.
    # The gate accepts it (the call runs: detection is
    # not prevention), and the log has no decision
    # from the approver's side.
    model = ScriptedModel(
        responses=[
            turn("", isolate())
        ]
    )
    run = agent.start(
        "ALT-1002", model, thread_id="t1", operator=OPERATOR
    )
    rid = run.pending[0]["request_id"]
    signature = tokens.sign_decision(
        keys.private_key(APPROVER),
        APPROVER,
        rid,
        binding("isolate_host", {"hostname": "ws-hr-07"}),
        "approved",
    )
    with closing(sqlite3.connect(Ledger().path)) as db:
        db.execute(
            "update approvals set decision = 'approved', "
            "approver = ?, decided_at = ?, "
            "signature = ? where request_id = ?",
            (APPROVER, now(), signature, rid),
        )
        db.commit()
    agent.resume(
        "t1", None, ScriptedModel(responses=[turn("Done.")])
    )
    (problem,) = alerts("t1")
    assert "isolate_host" in problem
    assert "by another route" in problem


def test_a_dropped_decision_still_shows_in_the_spans():
    # Even a consistent rewrite that drops the policy
    # decision for a call leaves the call in the span
    # record.
    cycle()
    entries = [
        e
        for e in log.read()
        if not (
            e["kind"] == "policy.decision"
            and e["tool"] == "isolate_host"
        )
    ]
    rewrite(entries)
    found = alerts()
    assert any(
        "not on the decision log" in f for f in found
    )
    assert any(
        "no policy decision for call" in f for f in found
    )


# Missing evidence. A record that is gone, or empty,
# contradicts nothing, so reconciliation alone reads it
# as agreement. --verify has three verdicts: verified
# (0), tampered (1) and cannot verify (3; argparse
# already exits 2 on a usage error).

VERIFIED, TAMPERED, CANNOT_VERIFY = 0, 1, 3


def verdict(capsys, *args):
    code = whodunnit(["--verify", *args])
    return code, capsys.readouterr().out


def remove(path, how):
    if how == "delete":
        path.unlink()
    else:
        path.write_text("", encoding="utf-8")


def test_records_that_agree_verify(capsys):
    cycle()
    code, out = verdict(capsys)
    assert code == VERIFIED
    assert "VERDICT  verified" in out


@pytest.mark.parametrize("how", ["delete", "empty"])
def test_a_missing_backend_record_cannot_verify(
    capsys, how
):
    # Before this check, the authorised calls came
    # back as NOTEs ("the call failed, or the backend
    # record lost it") and --verify exited 0.
    cycle()
    remove(record.path(), how)
    code, out = verdict(capsys)
    assert code == CANNOT_VERIFY
    assert "VERDICT  cannot verify" in out
    assert "the backend record is missing or empty" in out


@pytest.mark.parametrize("how", ["delete", "empty"])
def test_a_missing_witness_cannot_verify(capsys, how):
    # Before this check, the report said "never
    # anchored", then "anchors match", and exited 0.
    cycle()
    remove(anchor.path(), how)
    code, out = verdict(capsys)
    assert code == CANNOT_VERIFY
    assert "the witness holds no head" in out
    assert "anchors match" not in out


@pytest.mark.parametrize("how", ["delete", "empty"])
def test_a_missing_span_record_is_named(capsys, how):
    # The effects lose their spans, which is an ALERT,
    # so the verdict stays tampered; the report now
    # also says why.
    cycle()
    remove(spans.path(), how)
    code, out = verdict(capsys)
    assert code == TAMPERED
    assert "the span record is missing or empty" in out


def test_no_records_at_all_cannot_verify(capsys):
    code, out = verdict(capsys)
    assert code == CANNOT_VERIFY
    assert "the decision log is missing or empty" in out


def test_a_refusal_on_resume_names_its_check():
    model = ScriptedModel(
        responses=[
            turn("", isolate())
        ]
    )
    run = agent.start(
        "ALT-1002", model, thread_id="t1", operator=OPERATOR
    )
    decide_as(
        APPROVER, run.pending[0]["request_id"], "denied"
    )
    agent.resume(
        "t1", None, ScriptedModel(responses=[turn("Ok.")])
    )
    (gate,) = of_kind("gate.verified")
    assert gate["approved"] is False
    assert gate["check"] == "approved"


def test_a_crashed_segment_is_logged_and_anchored():
    # The scripted model runs out of turns, which
    # raises inside the loop: the segment still ends
    # on the log, and the head is still anchored.
    model = ScriptedModel(
        responses=[
            turn("", call("get_alert", alert_id="ALT-1002"))
        ]
    )
    with pytest.raises(AssertionError):
        agent.start(
            "ALT-1002",
            model,
            thread_id="t1",
            operator=OPERATOR,
        )
    (ended,) = of_kind("run.ended")
    assert ended["status"].startswith("failed")
    assert log.verify().unanchored == 0


def test_run_py_reports_effects_from_every_process(
    monkeypatch, capsys
):
    # The ticket is opened before the pause, the host
    # isolated after the resume. Module 3's report,
    # read from the resuming process's start, showed
    # only the isolation.
    from socagent import run

    models = iter(
        [
            ScriptedModel(
                responses=[
                    turn(
                        "",
                        call(
                            "open_ticket",
                            summary="unsigned binary",
                            severity=3,
                        ),
                        isolate(),
                    )
                ]
            ),
            ScriptedModel(responses=[turn("Done.")]),
        ]
    )
    monkeypatch.setattr(
        agent, "load_model", lambda name=None: next(models)
    )
    run.main(["ALT-1002", "--thread", "t1"])
    (waiting,) = agent.pending("t1")
    decide_as(
        APPROVER, waiting["request_id"], "approved"
    )
    capsys.readouterr()
    assert run.main(["--resume", "t1"]) == 0
    out = capsys.readouterr().out
    assert "state changes: 2" in out
    assert "open_ticket" in out and "isolate_host" in out
    assert "whodunnit --run t1" in out
