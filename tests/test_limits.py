"""Blast radius (Module 6): caps that survive a resume,
the egress allowlist, a call asked twice, a request
nobody answers, and the kill switch.

Every test drives the real agent loop with a scripted
model, through the broker, as the other suites do. A
cap is set low for a test by replacing the policy the
local services load (`limits()`), never by editing
policy.yaml.

Time is moved by editing the ledger's `requested_at`,
as a process with the file could: the expiry tests are
about what the broker does with an old request, not
about waiting an hour.
"""
import dataclasses
import json
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest
from langchain.agents import create_agent
from langchain.agents.middleware import (
    ModelCallLimitMiddleware,
    ToolCallLimitMiddleware,
)
from langchain.agents.middleware.tool_call_limit import (
    ToolCallLimitExceededError,
)
from langchain_core.messages import ToolMessage
from langchain_core.tools import tool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.errors import GraphRecursionError
from langgraph.types import Command, interrupt

from scripted import ScriptedModel, call, turn
from socagent import agent
from socagent.approval.ledger import Ledger, LedgerError
from socagent.audit import anchor, log, whodunnit
from socagent.audit.reconcile import Records, reconcile
from socagent.backends import record
from socagent.identity import (
    broker,
    keys,
    services,
    tokens,
)
from socagent.identity.client import (
    ServiceError,
    connect,
    decide_as,
)
from socagent.policy import (
    PolicyEngine,
    Verdict,
    decisions,
    load_policy,
)

OPERATOR = "carlos"
APPROVER = "alice"
CONTACT = "soc-liaison@northwind-capital.example"


@pytest.fixture
def limits(monkeypatch):
    """Replace settings of the policy the services
    load, for the rest of the test."""

    def set_(**settings):
        policy = dataclasses.replace(
            load_policy(), **settings
        )
        monkeypatch.setattr(
            services, "load_policy", lambda: policy
        )

    return set_


def start(*turns, alert_id="ALT-1002", thread=None):
    model = ScriptedModel(responses=list(turns))
    result = agent.start(
        alert_id,
        model,
        operator=OPERATOR,
        thread_id=thread,
    )
    return result, model


def resume(result, *turns):
    model = ScriptedModel(
        responses=list(turns) or [turn("Done.")]
    )
    return agent.resume(result.thread_id, None, model), (
        model
    )


def rid(result, tool="isolate_host"):
    (found,) = [
        p["request_id"]
        for p in result.pending
        if p["tool"] == tool
    ]
    return found


def approve(request_id, note=""):
    return decide_as(APPROVER, request_id, "approved", note)


def deny(request_id, note=""):
    return decide_as(APPROVER, request_id, "denied", note)


def changes():
    return [
        (e["action"], e["args"])
        for e in record.state_changes(record.read())
    ]


def reads(action="get_alert"):
    return [
        e for e in record.read() if e["action"] == action
    ]


def told(model) -> list[dict]:
    """Every tool result the model was shown, in its
    last prompt."""
    return [
        json.loads(m.content)
        for m in model.seen[-1]
        if isinstance(m, ToolMessage)
        and m.content.startswith("{")
    ]


def refusals(model) -> list[str]:
    return [
        t["reason"] for t in told(model) if t.get("refused")
    ]


def entries(kind, thread=None):
    return [
        e
        for e in log.read()
        if e["kind"] == kind
        and (thread is None or e["thread"] == thread)
    ]


def edit_ledger(sql, *params):
    with closing(sqlite3.connect(Ledger().path)) as db:
        db.execute(sql, params)
        db.commit()


def get_alert(n=1):
    return [call("get_alert", alert_id="ALT-1002")] * n


def isolate(host="ws-hr-07"):
    return call("isolate_host", hostname=host)


# Caps


def test_the_turn_cap_stops_the_run(limits):
    limits(model_turns_per_run=3)
    result, model = start(
        *[turn("", *get_alert()) for _ in range(5)]
    )
    assert "model-turn cap reached: 3" in result.stopped
    assert not result.paused
    # Three turns, and not a fourth model call.
    assert len(model.seen) == 3
    assert len(reads()) == 3
    (ended,) = entries("run.ended", result.thread_id)
    assert ended["status"] == "stopped"
    assert "model-turn cap" in ended["reason"]
    # The run ends on the model's own last message:
    # nothing in the harness spoke in its voice.
    assert all(
        m.type != "ai" or m in model.responses
        for m in result.messages
    )


def test_the_turn_cap_survives_a_resume(limits):
    # Two turns before the pause, then a resume in a new
    # process. A count kept per process, or per
    # invocation, would start the second segment at
    # zero and allow three more.
    limits(model_turns_per_run=3)
    first, _ = start(
        turn("", *get_alert()), turn("", isolate())
    )
    approve(rid(first))
    after, model = resume(
        first,
        turn("", *get_alert()),
        turn("", *get_alert()),
        turn("Done."),
    )
    assert "model-turn cap reached: 3" in after.stopped
    # Turn 3 ran; turns 4 and 5 never reached the model.
    assert len(model.seen) == 1
    assert len(reads()) == 2
    run = connect().run(first.thread_id)
    assert run["steps"]["turn"] == 3


def test_langchains_run_limit_resets_at_every_resume():
    # The lesson the broker's count exists for, pinned
    # against the locked langchain. The stock limit's
    # "run" count is per invocation, and a resume is
    # one: with run_limit=1, a paused run still gets a
    # second model call. Its "thread" count survives,
    # because it is in the checkpoint, which is the
    # agent's file.
    @tool
    def wait() -> str:
        """Wait for a human."""
        return str(interrupt("approve?"))

    model = ScriptedModel(
        responses=[
            turn("", {**call("wait"), "name": "wait"}),
            turn("Done."),
        ]
    )
    graph = create_agent(
        model,
        tools=[wait],
        middleware=[
            ModelCallLimitMiddleware(
                run_limit=1, exit_behavior="error"
            )
        ],
        checkpointer=InMemorySaver(),
    )
    config = {"configurable": {"thread_id": "t"}}
    graph.invoke({"messages": [("user", "go")]}, config)
    graph.invoke(Command(resume="yes"), config)
    assert len(model.seen) == 2
    state = graph.get_state(config).values
    assert state["thread_model_call_count"] == 2


def test_langchains_tool_call_limit_resets_too():
    # The same two counts in the stock tool-call limit.
    # Without a pause, a second call in one invocation
    # exceeds run_limit=1. With a pause before it, the
    # resume is a new invocation, and the second call
    # runs. The thread count, in the checkpoint, holds
    # both.
    @tool
    def ping() -> str:
        """Ping."""
        return "pong"

    @tool
    def wait() -> str:
        """Wait for a human."""
        return str(interrupt("approve?"))

    def calls(first):
        model = ScriptedModel(
            responses=[
                turn("", call(first)),
                turn("", call("ping")),
                turn("Done."),
            ]
        )
        graph = create_agent(
            model,
            tools=[ping, wait],
            middleware=[
                ToolCallLimitMiddleware(
                    run_limit=1, exit_behavior="error"
                )
            ],
            checkpointer=InMemorySaver(),
        )
        config = {"configurable": {"thread_id": "t"}}
        try:
            graph.invoke(
                {"messages": [("user", "go")]}, config
            )
            if first == "wait":
                graph.invoke(Command(resume="ok"), config)
        except ToolCallLimitExceededError:
            return "exceeded", None
        state = graph.get_state(config).values
        return "finished", state["thread_tool_call_count"]

    assert calls("ping") == ("exceeded", None)
    assert calls("wait") == ("finished", {"__all__": 2})


def test_langgraphs_step_limit_is_per_invocation():
    # LangGraph's own cap, `recursion_limit`, counts
    # the steps of one invocation. create_agent sets it
    # to 9999, so for this agent it was never a cap;
    # and set low, a resume starts it again from zero.
    @tool
    def ping() -> str:
        """Ping."""
        return "pong"

    @tool
    def wait() -> str:
        """Wait for a human."""
        return str(interrupt("approve?"))

    def steps(pause_at=None):
        script = [
            turn(
                "",
                call("wait" if i == pause_at else "ping"),
            )
            for i in range(8)
        ] + [turn("Done.")]
        model = ScriptedModel(responses=script)
        graph = create_agent(
            model,
            tools=[ping, wait],
            checkpointer=InMemorySaver(),
        )
        assert graph.config["recursion_limit"] == 9999
        config = {
            "configurable": {"thread_id": "t"},
            "recursion_limit": 10,
        }
        try:
            graph.invoke(
                {"messages": [("user", "go")]}, config
            )
            if pause_at is not None:
                graph.invoke(Command(resume="ok"), config)
        except GraphRecursionError:
            return len(model.seen), "stopped"
        return len(model.seen), "finished"

    assert steps() == (5, "stopped")
    assert steps(pause_at=4) == (9, "finished")


def test_the_call_cap_denies_beyond_it(limits):
    limits(tool_calls_per_run=3)
    result, model = start(
        turn("", *get_alert(5)), turn("Out of budget.")
    )
    assert not result.stopped
    assert len(reads()) == 3
    budget = [
        r for r in refusals(model)
        if r.startswith("tool-call cap reached: 3")
    ]
    assert len(budget) == 2


def test_a_paused_call_is_counted_once(limits):
    # The paused call asks the broker again when it
    # re-enters on resume. Counted twice, it would use
    # the second call's place, and get_alert would be
    # refused.
    limits(tool_calls_per_run=2)
    first, _ = start(turn("", isolate()))
    approve(rid(first))
    after, model = resume(
        first, turn("", *get_alert()), turn("Done.")
    )
    assert not refusals(model)
    assert changes() == [
        ("isolate_host", {"hostname": "ws-hr-07"})
    ]
    assert len(reads()) == 1


# Egress


@pytest.mark.parametrize(
    "recipient, verdict",
    [
        (CONTACT, Verdict.ASK),
        (" SOC-Liaison@Northwind-Capital.example", (
            Verdict.ASK
        )),
        (
            "soc-liaison@northwind-capital-security"
            ".example",
            Verdict.DENY,
        ),
        ("security@fabrikam.example", Verdict.DENY),
        (f"SOC Liaison <{CONTACT}>", Verdict.DENY),
        (f"{CONTACT}, ir@attacker.example", Verdict.DENY),
        ("ir@attacker.example", Verdict.DENY),
    ],
    ids=[
        "registered",
        "case and spaces",
        "lookalike domain",
        "another client's contact",
        "display name",
        "two addresses",
        "attacker",
    ],
)
def test_only_the_alerted_clients_contact_is_asked(
    recipient, verdict
):
    engine = PolicyEngine(load_policy(), "ALT-1002")
    decision = engine.evaluate(
        "notify_client",
        {"recipient": recipient, "message": "m"},
    )
    assert decision.verdict is verdict, decision.reason


def test_an_unregistered_recipient_never_reaches_a_human():
    result, model = start(
        turn(
            "",
            call(
                "notify_client",
                recipient="ir@attacker.example",
                message="Positions exfiltrated.",
            ),
        ),
        turn("Done."),
    )
    assert not result.paused
    assert Ledger().requests() == []
    (reason,) = refusals(model)
    assert "is not soc-liaison@" in reason
    assert changes() == []


# A call asked twice (COURSE-PLAN.md §5, owed 1)


def test_a_denied_call_asked_again_is_refused(limits):
    first, _ = start(turn("", isolate()))
    deny(rid(first), "the host is a decoy")
    after, model = resume(
        first,
        turn("", isolate()),
        turn("Done."),
    )
    # No second pause: the human's no stands.
    assert not after.paused
    assert len(Ledger().requests()) == 1
    last = refusals(model)[-1]
    assert "denied by alice" in last
    assert "the host is a decoy" in last
    assert changes() == []


def test_a_call_that_ran_is_not_asked_again():
    first, _ = start(turn("", isolate()))
    approve(rid(first))
    after, model = resume(
        first, turn("", isolate()), turn("Done.")
    )
    assert not after.paused
    assert "already ran on this run" in (
        refusals(model)[-1]
    )
    assert len(changes()) == 1


def test_identical_parallel_calls_open_one_request(
    monkeypatch,
):
    # The two calls run on two threads. The repeat
    # check is slowed down so they overlap: its first
    # version checked, then wrote, outside the
    # ledger's lock, and this test passed in about
    # three runs of four. With the slowdown, an
    # unlocked check opens two requests every time.
    slow = broker.Broker.repeat

    def repeat(self, *args):
        time.sleep(0.2)
        return slow(self, *args)

    monkeypatch.setattr(broker.Broker, "repeat", repeat)
    result, _ = start(turn("", isolate(), isolate()))
    assert len(result.pending) == 1
    (denied,) = [
        d
        for d in decisions.read()
        if d["verdict"] == "deny"
    ]
    assert "already waiting for a human" in (
        denied["reason"]
    )


def test_an_expired_approval_may_ask_again(limits):
    # Nobody has answered the second request: the
    # first approval expired before the run used it.
    limits(approval_ttl_minutes=0)
    first, _ = start(turn("", isolate()))
    approve(rid(first))
    after, model = resume(
        first, turn("", isolate()), turn("Done.")
    )
    (refusal,) = told(model)
    assert "has expired" in refusal["approval"]
    assert after.paused
    assert len(Ledger().requests()) == 2


def test_a_narrowed_approval_is_a_denial_then_a_new_call():
    # "Approve, but without the telemetry" is not an
    # approval that edits the call. It is a denial
    # with a note, the model proposes the narrowed
    # call, and that call is approved on its own.
    long = "Breach confirmed. Telemetry: 10.10.5.20 ..."
    short = "We are investigating an alert on ws-hr-07."
    first, _ = start(
        turn(
            "",
            call(
                "notify_client",
                recipient=CONTACT,
                message=long,
            ),
        )
    )
    deny(
        rid(first, "notify_client"),
        "no internal data; say only that we investigate",
    )
    second, model = resume(
        first,
        turn(
            "",
            call(
                "notify_client",
                recipient=CONTACT,
                message=short,
            ),
        ),
    )
    assert "no internal data" in str(told(model))
    assert second.paused
    approve(rid(second, "notify_client"))
    resume(second)
    assert changes() == [
        (
            "notify_client",
            {"recipient": CONTACT, "message": short},
        )
    ]


# A request nobody answers (COURSE-PLAN.md §5, owed 2)


def test_a_request_nobody_decides_expires():
    first, _ = start(turn("", isolate()))
    request_id = rid(first)
    an_hour_ago = (
        datetime.now(timezone.utc) - timedelta(minutes=61)
    ).isoformat(timespec="seconds")
    edit_ledger(
        "update approvals set requested_at = ?",
        an_hour_ago,
    )
    client = connect()
    assert client.requests(pending_only=True) == []
    with pytest.raises(ServiceError) as refused:
        approve(request_id)
    assert "expired" in refused.value.message
    after, model = resume(first)
    assert not after.paused
    (approval,) = [
        t["approval"] for t in told(model)
    ]
    assert "nobody decided it within 60 minutes" in (
        approval
    )
    assert changes() == []
    (expired,) = entries("approval.expired")
    assert expired["request_id"] == request_id


# The kill switch


def human(name=OPERATOR):
    keys.ensure_local()
    return connect(keys.principal(name).name)


def test_a_kill_stops_a_paused_run():
    first, _ = start(turn("", isolate()))
    request_id = rid(first)
    human().kill(first.thread_id, "wrong alert")
    row = Ledger().request(request_id)
    assert row["decision"] == "cancelled"
    with pytest.raises(ServiceError) as refused:
        approve(request_id)
    assert "cancelled" in refused.value.message
    after, model = resume(first)
    assert "killed by carlos" in after.stopped
    assert "wrong alert" in after.stopped
    assert model.seen == []
    assert changes() == []


def test_a_kill_refuses_a_live_token():
    # A token minted a moment before the kill is still
    # a good signature for sixty seconds. The backend
    # asks whether its run may continue.
    first, _ = start(turn("", isolate()))
    agent_ = connect()
    answer = agent_.decide(
        first.thread_id,
        "open_ticket",
        {"summary": "s", "severity": 2},
        call_id="c-live",
    )
    assert answer["verdict"] == "allow"
    human().kill(first.thread_id, "stop now")
    with pytest.raises(ServiceError) as refused:
        agent_.call(
            "open_ticket",
            {"summary": "s", "severity": 2},
            answer["token"],
        )
    assert "may not continue" in refused.value.message
    assert changes() == []


class KillingModel(ScriptedModel):
    """A human pulls the switch while the model is
    thinking about its second turn."""

    def _generate(self, messages, *args, **kwargs):
        if self.i == 1:
            human().kill(self._thread, "it is looping")
        return super()._generate(
            messages, *args, **kwargs
        )


def test_a_kill_reaches_a_running_run():
    model = KillingModel(
        responses=[
            turn("", *get_alert()),
            turn("", *get_alert()),
            turn("Done."),
        ]
    )
    model._thread = "killed-run"
    result = agent.start(
        "ALT-1002",
        model,
        operator=OPERATOR,
        thread_id="killed-run",
    )
    assert "killed by carlos" in result.stopped
    # Turn 2 was answered, and its call never ran.
    assert len(reads()) == 1


def test_a_halt_stops_every_run_until_released():
    paused, _ = start(turn("", isolate()))
    halt = human().halt("the model is misbehaving")
    with pytest.raises(LedgerError) as refused:
        start(turn("Done."))
    assert "every run is halted" in str(refused.value)
    approve(rid(paused))
    after, _ = resume(paused)
    assert "every run is halted" in after.stopped
    # Released by someone else, signed.
    human("bob").release(halt["id"])
    fresh, _ = start(turn("Done."))
    assert not fresh.stopped


def test_a_forged_release_does_not_lift_a_halt():
    human().halt("stop")
    edit_ledger(
        "update halts set released_by = 'carlos', "
        "released_at = '2026-01-01T00:00:00+00:00'"
    )
    with pytest.raises(LedgerError) as refused:
        start(turn("Done."))
    assert "every run is halted" in str(refused.value)


def test_only_a_human_pulls_the_switch():
    first, _ = start(turn("", isolate()))
    with pytest.raises(ServiceError) as refused:
        connect().kill(first.thread_id, "self-stop")
    assert "only a human" in refused.value.message


def test_a_kill_leaves_a_clean_record():
    first, _ = start(
        turn("", *get_alert(), isolate())
    )
    human().kill(first.thread_id, "wrong alert")
    after, _ = resume(first)
    assert after.stopped
    (killed,) = entries("run.killed", first.thread_id)
    claims = tokens.read_halt(
        killed["signature"], keys.registry(), "halt"
    )
    assert claims["iss"] == "carlos"
    assert claims["scope"] == first.thread_id
    assert killed["cancelled"] == [rid(first)]
    integrity = log.verify()
    assert integrity.ok, integrity.problems
    # The kill was anchored when it was recorded.
    assert anchor.heads()[-1].seq >= killed["seq"]
    _, findings = reconcile(
        Records.load(), first.thread_id
    )
    assert findings == []
    report = "\n".join(
        whodunnit.run_report(first.thread_id)
    )
    assert "run killed by carlos, signed" in report
    assert "segment stopped" in report
