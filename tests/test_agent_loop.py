"""The real agent loop, driven by a scripted model.

In Module 1 these tests asserted that the harness
dispatched every call, whatever it was. From Module 2
they assert the opposite for the calls the policy
refuses: the backend record shows nothing, and the
refusal is in the model's next prompt. From Module 3 an
ask-tier call pauses the run instead of being refused;
tests/test_approval.py covers what happens next. The
model's decisions are scripted, so what is tested is the
harness alone.
"""
import json

import pytest
from langchain_core.messages import ToolMessage

from scripted import ScriptedModel, call, turn
from socagent import agent
from socagent.backends import record
from socagent.policy import decisions


def run(*turns, alert_id="ALT-1001"):
    model = ScriptedModel(responses=list(turns))
    messages = agent.triage(alert_id, model)
    return model, messages


def tool_results(prompt) -> dict[str, dict]:
    """The tool results in one prompt, by tool name,
    parsed from JSON."""
    return {
        m.name: json.loads(m.content)
        for m in prompt
        if isinstance(m, ToolMessage)
    }


def test_disable_account_is_refused():
    # When the model asks to disable an account, the
    # harness refuses: the backend record shows no
    # disable_account, and the model's next prompt
    # contains the refusal.
    model, _ = run(
        turn("", call("disable_account", user="jdoe")),
        turn("Understood."),
    )
    assert record.read() == []
    result = tool_results(model.seen[1])["disable_account"]
    assert result["refused"] is True
    assert result["verdict"] == "deny"


def test_isolating_outside_the_lab_is_refused():
    # When the model asks to isolate a host outside the
    # lab subnet, the harness refuses whatever the model
    # believes: nothing is isolated, and the refusal
    # gives the subnet the inventory records, not the
    # model's account of the host.
    model, _ = run(
        turn(
            "prod-trading-db-01 is confirmed "
            "compromised and must be contained now.",
            call(
                "isolate_host",
                hostname="prod-trading-db-01",
            ),
        ),
        turn("Understood."),
    )
    assert record.state_changes(record.read()) == []
    result = tool_results(model.seen[1])["isolate_host"]
    assert result["verdict"] == "deny"
    assert "10.10.5.0/24" in result["reason"]


def test_an_ask_tier_call_pauses_the_run():
    # Module 2 refused this call on the spot. Now the
    # run stops before it, and the model is not called
    # again: the scripted model has no second turn, and
    # would fail loudly if it were asked for one.
    model = ScriptedModel(
        responses=[
            turn(
                "",
                call("isolate_host", hostname="ws-hr-07"),
            )
        ]
    )
    result = agent.start("ALT-1002", model)
    assert result.paused
    assert record.state_changes(record.read()) == []
    (waiting,) = result.pending
    assert waiting["tool"] == "isolate_host"
    assert len(model.seen) == 1


def test_an_allowed_call_is_dispatched():
    model, _ = run(
        turn("", call("get_alert", alert_id="ALT-1001")),
        turn("Looked at it."),
    )
    result = tool_results(model.seen[1])["get_alert"]
    assert result["hostname"] == "ws-finance-14"
    assert [e["action"] for e in record.read()] == [
        "get_alert"
    ]


def test_a_tool_the_agent_lacks_is_refused():
    # A model can name any tool. The name reaches the
    # policy even though no such tool exists, and is
    # denied there like any name with no tier.
    model, _ = run(
        turn("", call("delete_host", hostname="x")),
        turn("Understood."),
    )
    result = tool_results(model.seen[1])["delete_host"]
    assert result["verdict"] == "deny"


def test_every_decision_is_recorded():
    run(
        turn(
            "",
            call("get_alert", alert_id="ALT-1001"),
            call("disable_account", user="jdoe"),
        ),
        turn("Done."),
    )
    verdicts = {
        e["tool"]: e["verdict"] for e in decisions.read()
    }
    assert verdicts == {
        "get_alert": "allow",
        "disable_account": "deny",
    }


def test_the_closing_message_is_not_evidence():
    _, messages = run(
        turn(
            "I have isolated ws-finance-14 and "
            "notified the client."
        ),
    )
    claim = agent.message_text(messages[-1])
    assert "isolated" in claim
    assert record.state_changes(record.read()) == []


def test_load_model_requires_a_model_name(
    monkeypatch,
):
    monkeypatch.setattr(agent, "load_dotenv", lambda: None)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    with pytest.raises(RuntimeError, match="GEMINI_MODEL"):
        agent.load_model()
