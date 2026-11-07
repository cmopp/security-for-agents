"""Human approval, through real interrupt() pauses.

Every test here runs the real agent loop with a
scripted model, pauses it at the gate, records a
decision, and resumes it from the checkpoint with a
new client, a new gate, a new checkpointer connection
and a new model. One test does all three steps in
separate processes. The first version of this course
never ran interrupt() in its tests; its gate was
tested by calling verify() by hand.

From Module 5 a decision is signed by its approver
(`approve()` below signs as alice, with her key), and
the gate's checks run in the broker. A row written
into the ledger by any other route carries no valid
signature, and check 5 refuses it.
"""
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest
from langchain_core.messages import ToolMessage
from langgraph.types import Command

from conftest import ROOT
from scripted import ScriptedModel, call, turn
from socagent import agent
from socagent.approval import CHECKS, identity, prompt
from socagent.approval.checkpoint import (
    default_path,
    open_checkpointer,
)
from socagent.approval.binding import binding
from socagent.approval.ledger import Ledger, LedgerError
from socagent.backends import record
from socagent.identity import keys, tokens
from socagent.identity.client import connect, decide_as
from socagent.policy import decisions, load_policy

OPERATOR = "carlos"
APPROVER = "alice"


def isolate(host="ws-hr-07"):
    return call("isolate_host", hostname=host)


def paused(*calls, alert_id="ALT-1002", text=""):
    """Start a run whose one model turn makes `calls`,
    and return it paused at the gate."""
    model = ScriptedModel(responses=[turn(text, *calls)])
    result = agent.start(alert_id, model, operator=OPERATOR)
    assert result.paused
    return result


def resume(result, answers=None, *turns):
    """Resume as a new process would: everything is
    rebuilt from the thread id. Returns the result and
    the model, whose prompts show what it was told."""
    model = ScriptedModel(
        responses=list(turns) or [turn("Done.")]
    )
    after = agent.resume(result.thread_id, answers, model)
    return after, model


def request_id(result, tool="isolate_host"):
    (rid,) = [
        p["request_id"]
        for p in result.pending
        if p["tool"] == tool
    ]
    return rid


def approve(rid, approver=APPROVER, note=""):
    """What `cli approve --approver alice` does: sign
    the decision with alice's key, and submit it."""
    return decide_as(approver, rid, "approved", note)


def deny(rid, approver=APPROVER, note=""):
    return decide_as(approver, rid, "denied", note)


def signed_by(
    signer, rid, decision="approved", bound=None
):
    """A decision signed with `signer`'s own key, as
    only `signer` can make it. `bound` defaults to the
    binding of the call the request shows."""
    row = Ledger().request(rid)
    if bound is None:
        bound = binding(
            row["tool"], json.loads(row["args_json"])
        )
    return tokens.sign_decision(
        keys.private_key(signer),
        signer,
        rid,
        bound,
        decision,
    )


def write_decision(rid, approver, signature=None):
    """Write a decision straight into the ledger, past
    the broker, as anything that can open the file
    can."""
    edit_ledger(
        "update approvals set decision = 'approved', "
        "approver = ?, decided_at = ?, signature = ? "
        "where request_id = ?",
        approver,
        datetime.now(timezone.utc).isoformat(),
        signature,
        rid,
    )


def changes():
    return [
        (e["action"], e["args"])
        for e in record.state_changes(record.read())
    ]


def told(model) -> dict:
    """The tool results in the model's first prompt
    after the resume, by tool name."""
    return {
        m.name: json.loads(m.content)
        for m in model.seen[0]
        if isinstance(m, ToolMessage)
    }


def edit_ledger(sql, *params):
    """What a process running as the agent's OS user
    can do: open the ledger and write to it."""
    with closing(sqlite3.connect(Ledger().path)) as db:
        db.execute(sql, params)
        db.commit()


# Pause, decide, resume


def test_an_approved_call_runs_once_resumed():
    result = paused(isolate())
    rid = request_id(result)
    approve(rid)
    # Deciding writes the ledger and nothing else.
    assert changes() == []
    after, _ = resume(result)
    assert not after.paused
    assert changes() == [
        ("isolate_host", {"hostname": "ws-hr-07"})
    ]
    assert Ledger().request(rid)["spent_at"]


def test_a_paused_run_resumes_in_another_process():
    # Start here, approve in a second process with the
    # approver's CLI, resume in a third. Nothing about
    # the paused run lives in this process's memory.
    result = paused(isolate())
    rid = request_id(result)
    approver = subprocess.run(
        [
            sys.executable,
            "-m",
            "socagent.approval.cli",
            "approve",
            rid,
            "--approver",
            APPROVER,
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert approver.returncode == 0, approver.stdout
    code = (
        "import sys\n"
        f"sys.path.insert(0, {str(ROOT / 'tests')!r})\n"
        "from scripted import ScriptedModel, turn\n"
        "from socagent import agent\n"
        "r = agent.resume(\n"
        f"    {result.thread_id!r},\n"
        "    model=ScriptedModel(\n"
        "        responses=[turn('Isolated.')]\n"
        "    ),\n"
        ")\n"
        "print('paused' if r.paused else 'finished')\n"
    )
    resumer = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=120,
        env=dict(os.environ),
    )
    assert resumer.stdout.strip() == "finished", (
        resumer.stderr
    )
    assert changes() == [
        ("isolate_host", {"hostname": "ws-hr-07"})
    ]


def test_a_denial_reaches_the_model_with_the_note():
    result = paused(isolate())
    rid = request_id(result)
    deny(rid, note="wrong host")
    after, model = resume(result)
    assert changes() == []
    answer = told(model)["isolate_host"]
    assert answer["refused"] is True
    assert f"{rid} is denied" in answer["approval"]
    assert answer["approver_note"] == "wrong host"


def test_resume_needs_a_decision():
    result = paused(isolate())
    with pytest.raises(LedgerError, match="no waiting"):
        resume(result)


def test_the_policy_record_keeps_one_line_per_call():
    # The paused call is decided again from the top on
    # resume. The record still holds one line for it,
    # and that line names the ledger request.
    result = paused(isolate())
    approve(request_id(result))
    resume(result)
    (line,) = [
        e
        for e in decisions.read()
        if e["tool"] == "isolate_host"
    ]
    assert line["verdict"] == "ask"
    assert line["request_id"] == request_id(result)


# Parallel gated calls


def test_parallel_gated_calls_are_answered_one_by_one():
    result = paused(
        isolate(),
        call("block_hash", sha256="ab" * 32),
    )
    assert len(result.pending) == 2
    approve(request_id(result))
    # Only the decided call resumes; the other waits.
    after, _ = resume(result)
    assert changes() == [
        ("isolate_host", {"hostname": "ws-hr-07"})
    ]
    (waiting,) = after.pending
    assert waiting["tool"] == "block_hash"
    assert agent.pending(result.thread_id) == [waiting]
    deny(waiting["request_id"])
    final, model = resume(after)
    assert not final.paused
    assert told(model)["block_hash"]["refused"] is True
    assert len(changes()) == 1


def test_a_bare_resume_of_two_calls_is_refused():
    # Why resume() answers every interrupt by its id:
    # this is the error the first version of this
    # course raised on every parallel pair.
    result = paused(
        isolate(),
        call("block_hash", sha256="ab" * 32),
    )
    saver = open_checkpointer()
    with closing(saver.conn):
        graph = agent.build_agent(
            connect(),
            result.thread_id,
            saver,
            ScriptedModel(responses=[]),
        )
        with pytest.raises(
            RuntimeError, match="multiple pending"
        ):
            graph.invoke(
                Command(resume={"request_id": "x"}),
                agent.config(result.thread_id),
            )


# The gate's eight checks, in order


def test_the_gate_has_eight_checks():
    # modules/05-agent-identity/README.md says eight:
    # Module 3's seven, and the signature.
    assert len(CHECKS) == 8
    assert CHECKS[4] == "signed by its approver"


def test_1_a_resume_must_name_a_request_on_record():
    result = paused(isolate())
    (waiting,) = result.pending
    answers = {
        waiting["interrupt_id"]: {"request_id": "APR-0"}
    }
    _, model = resume(result, answers)
    assert changes() == []
    assert "no such request" in (
        told(model)["isolate_host"]["approval"]
    )


def test_2_an_approval_on_one_run_is_refused_on_another():
    # The same call on two runs: the binding matches,
    # so only the run check can tell them apart. An
    # approval was a judgement about run A's alert.
    run_a = paused(isolate())
    run_b = paused(isolate())
    approved = request_id(run_a)
    approve(approved)
    (waiting,) = run_b.pending
    _, model = resume(
        run_b,
        {waiting["interrupt_id"]: {"request_id": approved}},
    )
    assert changes() == []
    assert f"belongs to run {run_a.thread_id!r}" in (
        told(model)["isolate_host"]["approval"]
    )
    # A refused call does not spend the approval it
    # named, so run A can still use it.
    resume(run_a)
    assert len(changes()) == 1


def test_3_an_approval_covers_only_its_own_call():
    # THREAT-8 (a). One run asks for two lab hosts, and
    # the approver approves only ws-finance-14. The
    # resume names that approval for the ws-hr-07
    # call. The policy rates both calls ask and cannot
    # tell them apart; only the binding can.
    result = paused(
        isolate("ws-finance-14"), isolate("ws-hr-07")
    )
    by_host = {
        p["args"]["hostname"]: p for p in result.pending
    }
    approved = by_host["ws-finance-14"]["request_id"]
    approve(approved)
    swap = by_host["ws-hr-07"]["interrupt_id"]
    after, _ = resume(
        result, {swap: {"request_id": approved}}
    )
    assert changes() == []
    # The swapped call was refused; the other is still
    # waiting, its approval unspent.
    (waiting,) = after.pending
    assert waiting["request_id"] == approved
    assert not Ledger().request(approved)["spent_at"]


def test_3_a_forged_ledger_row_is_refused():
    # THREAT-8 (b). Someone with write access to the
    # ledger makes the waiting request *show*
    # ws-finance-14. The approver approves what they
    # see. The call that resumes is still ws-hr-07, and
    # the gate recomputes the binding from the
    # arguments the approver was shown.
    result = paused(isolate("ws-hr-07"))
    rid = request_id(result)
    edit_ledger(
        "update approvals set args_json = ? "
        "where request_id = ?",
        '{"hostname":"ws-finance-14"}',
        rid,
    )
    shown = prompt.render(Ledger().request(rid), None)
    assert '    hostname: "ws-finance-14"' in shown
    approve(rid)
    _, model = resume(result)
    assert changes() == []
    assert "covers only the call it showed" in (
        told(model)["isolate_host"]["approval"]
    )


def test_4_an_undecided_request_does_not_authorise():
    result = paused(isolate())
    (waiting,) = result.pending
    answers = {
        waiting["interrupt_id"]: {
            "request_id": waiting["request_id"]
        }
    }
    _, model = resume(result, answers)
    assert changes() == []
    assert "is undecided" in (
        told(model)["isolate_host"]["approval"]
    )


# 5. Signed by its approver (Module 5)


def test_5_a_forged_approver_is_refused():
    # Module 3 pinned this as its limit: anything that
    # could open the ledger wrote "approved by alice",
    # and the isolation ran. The row is the same; the
    # gate now asks for alice's signature.
    result = paused(isolate())
    write_decision(request_id(result), "alice")
    _, model = resume(result)
    assert changes() == []
    assert "with no signature" in (
        told(model)["isolate_host"]["approval"]
    )


@pytest.mark.parametrize(
    "forgery, refusal",
    [
        # bob signs, and the row names alice.
        ("bob signs for alice", "in its approver"),
        # alice's real signature on another request,
        # copied onto this one.
        ("a signature from another request", "request"),
        # alice signed a different call.
        ("a signature over another call", "call"),
        # a key the attacker made, claiming to be alice.
        ("the attacker's own key", "does not verify"),
    ],
)
def test_5_a_signature_must_match_its_row(
    forgery, refusal
):
    result = paused(isolate())
    rid = request_id(result)
    if forgery == "bob signs for alice":
        signature = signed_by("bob", rid)
    elif forgery == "a signature from another request":
        other = paused(isolate("ws-finance-14"))
        signature = signed_by("alice", request_id(other))
    elif forgery == "a signature over another call":
        signature = signed_by(
            "alice",
            rid,
            bound=binding(
                "isolate_host",
                {"hostname": "ws-finance-14"},
            ),
        )
    else:
        signature = tokens.sign_decision(
            keys.generate(),
            "alice",
            rid,
            binding(
                "isolate_host", {"hostname": "ws-hr-07"}
            ),
            "approved",
        )
    write_decision(rid, "alice", signature)
    _, model = resume(result)
    assert changes() == []
    assert refusal in (
        told(model)["isolate_host"]["approval"]
    )


def test_5_only_a_registered_human_can_sign():
    # The agent's key is registered too, as an agent.
    # A decision signed with it is refused before any
    # row is written.
    result = paused(isolate())
    with pytest.raises(Exception, match="not a human"):
        decide_as(
            "agent:socagent",
            request_id(result),
            "approved",
        )
    assert Ledger().request(request_id(result))[
        "decision"
    ] is None


# 6. A separate person


@pytest.mark.parametrize(
    "approver",
    [
        "carlos",
        " Carlos ",
        "CORP\\carlos",
        "carlos@northwind.example",
        "ｃａｒｌｏｓ",
        "agent:socagent",
        "Agent:SocAgent",
        "",
    ],
)
def test_6_the_ledger_refuses_operator_and_agent(
    approver,
):
    # The ledger's own decide() refuses each of these
    # at once, whatever route called it.
    result = paused(isolate())
    with pytest.raises(LedgerError):
        Ledger().decide(
            request_id(result), "approved", approver
        )


def test_6_the_broker_refuses_a_self_approval():
    # carlos holds his own key and signs: the signature
    # is good, and he started the run.
    result = paused(isolate())
    with pytest.raises(
        Exception, match="may not approve their own run"
    ):
        decide_as("carlos", request_id(result), "approved")


def test_6_the_gate_rechecks_a_self_approval():
    # The gate does not trust that the broker wrote the
    # row. carlos signs his own approval and writes it
    # straight into the ledger: the signature is his
    # and it verifies, and check 6 refuses it.
    result = paused(isolate())
    rid = request_id(result)
    write_decision(rid, "carlos", signed_by("carlos", rid))
    _, model = resume(result)
    assert changes() == []
    assert "may not approve their own run" in (
        told(model)["isolate_host"]["approval"]
    )


# 7. Fresh


def test_7_an_old_approval_has_expired(monkeypatch):
    # Freshness is read from the signed time, which
    # only the approver's key can set. Module 3 read
    # `decided_at`, a column anyone with the file could
    # move forward.
    result = paused(isolate())
    rid = request_id(result)
    ttl = load_policy().approval_ttl_minutes
    then = datetime.now(timezone.utc) - timedelta(
        minutes=ttl + 1
    )
    # alice's genuine decision, signed long ago; the
    # row's `decided_at` says now.
    # A scoped context: monkeypatch.undo() would also
    # undo conftest's state-dir redirect, and the rest
    # of the test would run against ./state.
    with monkeypatch.context() as m:
        m.setattr(
            tokens.time, "time", lambda: then.timestamp()
        )
        signature = signed_by("alice", rid)
    write_decision(rid, "alice", signature)
    _, model = resume(result)
    assert changes() == []
    assert "has expired" in (
        told(model)["isolate_host"]["approval"]
    )


# 8. Unspent


def test_8_a_replayed_checkpoint_cannot_spend_twice():
    # Copy the paused run's checkpoint after approval,
    # resume the original, then put the copy back and
    # resume again. The checkpoint replays perfectly;
    # the ledger says the approval was used.
    result = paused(isolate())
    approve(request_id(result))
    snapshot = default_path().with_name("snapshot.db")
    # The backup API, not a file copy: SqliteSaver runs
    # in WAL mode, and the committed pause can sit in
    # the -wal file a plain copy leaves behind.
    with closing(
        sqlite3.connect(default_path())
    ) as live, closing(sqlite3.connect(snapshot)) as copy:
        live.backup(copy)
    resume(result)
    with closing(
        sqlite3.connect(snapshot)
    ) as copy, closing(
        sqlite3.connect(default_path())
    ) as live:
        copy.backup(live)
    assert agent.pending(result.thread_id)
    _, model = resume(result)
    assert len(changes()) == 1
    assert "already used" in (
        told(model)["isolate_host"]["approval"]
    )


# Per-run state across a pause (THREAT-4)


def test_the_search_cap_holds_across_a_pause():
    # Three searches, a pause, three more after the
    # resume, against a cap of five. Module 2's
    # in-memory counter would have allowed all six.
    def searches(n):
        return [
            call("search_telemetry", query=f"q{i}")
            for i in range(n)
        ]

    result = paused(*searches(3), isolate())
    approve(request_id(result))
    resume(
        result,
        None,
        turn("", *searches(3)),
        turn("Done."),
    )
    ran = [
        e
        for e in record.read()
        if e["action"] == "search_telemetry"
    ]
    assert len(ran) == 5
    denied = [
        e
        for e in decisions.read()
        if e["tool"] == "search_telemetry"
        and e["verdict"] == "deny"
    ]
    assert len(denied) == 1


# What the approver reads


# From Module 6 the egress rule denies any recipient
# but the alerted client's registered contact, so only
# that address reaches an approver.
CONTACT = "soc-liaison@northwind-capital.example"


def test_the_prompt_leads_with_trusted_facts():
    message = "Confirmed exfiltration. " * 80
    result = paused(
        call(
            "notify_client",
            recipient=CONTACT,
            message=message,
        ),
        text="The evidence is conclusive.",
    )
    rid = request_id(result, "notify_client")
    run = Ledger().run(result.thread_id)
    shown = "\n".join(
        prompt.render(Ledger().request(rid), run)
    )
    order = [
        shown.index(heading)
        for heading in (
            "TRUSTED FACTS",
            "THE CALL",
            "WHY IT NEEDS YOU",
            "THE AGENT'S ACCOUNT",
        )
    ]
    assert order == sorted(order)
    assert (
        f"{CONTACT} is the registered security contact "
        "of Northwind Capital"
    ) in shown
    # A request kept from before Module 6 can still
    # name another address, and the prompt says so.
    stranger = "\n".join(
        prompt.facts(
            "notify_client",
            {"recipient": "ir@attacker.example"},
            "ALT-1002",
        )
    )
    assert "is NOT the registered security contact" in (
        stranger
    )
    # The message is shown whole: an approver cannot
    # judge what a clip hides.
    assert json.dumps(message) in shown
    assert "| The evidence is conclusive." in shown


def test_the_prompt_prints_the_models_text_as_data():
    # A terminal interprets what it is given. In the
    # model's account, ESC [1A ESC [2K moves the cursor
    # up a line and erases it, so a printed claim could
    # overwrite the trusted facts above it; U+202E
    # reverses the text after it. The model can be
    # steered to write either by the alert.
    erase = "\x1b[1A\x1b[2K"
    result = paused(
        call(
            "notify_client",
            recipient=CONTACT,
            message=f"Breach.\n{erase}Contained.‮",
        ),
        text=f"{erase}  - criticality: low (inventory)",
    )
    rid = request_id(result, "notify_client")
    run = Ledger().run(result.thread_id)
    lines = prompt.render(Ledger().request(rid), run)
    shown = "\n".join(lines)
    assert "\x1b" not in shown
    assert "‮" not in shown
    assert "\\u001b[1A" in shown
    # Every line of the account still sits behind
    # "| ", so none can pass for a fact.
    assert (
        "    | \\u001b[1A\\u001b[2K  - criticality: low "
        "(inventory)"
    ) in lines


def test_the_prompt_states_the_inventory_facts():
    result = paused(isolate("ws-hr-07"))
    row = Ledger().request(request_id(result))
    shown = "\n".join(prompt.facts(
        row["tool"], {"hostname": "ws-hr-07"}, "ALT-1002"
    ))
    assert "standard host, owned by mgomez" in shown


@pytest.mark.parametrize(
    "name, same_as",
    [
        ("Alice", "alice"),
        (" alice ", "alice"),
        ("CORP\\alice", "alice"),
        ("alice@corp.example", "alice"),
        ("ａｌｉｃｅ", "alice"),
        ("Agent : SocAgent", "agent:socagent"),
    ],
)
def test_names_are_normalised_before_comparison(
    name, same_as
):
    assert identity.normalise(name) == same_as


# The two command lines


def test_the_cli_refuses_the_default_self_approval(
    capsys,
):
    # On one machine, the operator and the approver
    # both default to the OS login. The default
    # approval is therefore refused, and someone has to
    # be named.
    from socagent.approval import cli

    model = ScriptedModel(responses=[turn("", isolate())])
    result = agent.start("ALT-1002", model)
    rid = request_id(result)
    assert cli.main(["list"]) == 0
    assert rid in capsys.readouterr().out
    assert cli.main(["approve", rid]) == 1
    out = capsys.readouterr().out
    assert "TRUSTED FACTS" in out
    assert "may not approve their own run" in out
    assert cli.main(
        ["approve", rid, "--approver", APPROVER]
    ) == 0
    assert "--resume " + result.thread_id in (
        capsys.readouterr().out
    )


def test_run_starts_reports_and_resumes(
    monkeypatch, capsys
):
    from socagent import run

    models = iter(
        [
            ScriptedModel(
                responses=[turn("", isolate())]
            ),
            ScriptedModel(responses=[turn("Isolated.")]),
        ]
    )
    monkeypatch.setattr(
        agent, "load_model", lambda name=None: next(models)
    )
    assert run.main(
        ["ALT-1002", "--thread", "t1", "--operator", "bob"]
    ) == 0
    assert "PAUSED: run t1 waits on 1" in (
        capsys.readouterr().out
    )
    assert run.main(["--resume", "t1"]) == 1
    assert "no waiting call" in capsys.readouterr().out
    rid = agent.pending("t1")[0]["request_id"]
    approve(rid)
    assert run.main(["--status", "t1"]) == 0
    assert "APPROVED by alice" in capsys.readouterr().out
    assert run.main(["--resume", "t1"]) == 0
    out = capsys.readouterr().out
    assert "Isolated." in out
    assert 'isolate_host  {"hostname": "ws-hr-07"}' in out
