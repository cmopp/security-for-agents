"""The real agent loop, driven by a scripted model.

These tests pin down what the Module 1 harness does with
a model's decisions: it dispatches all of them. The
first two tests assert the baseline's defining flaw on
purpose. Module 2 changes them, because Module 2 is
where that stops being true.
"""

import pytest
from langchain_core.messages import ToolMessage

from scripted import ScriptedModel, call, turn
from socagent import agent
from socagent.backends import record


def run(*turns):
    model = ScriptedModel(responses=list(turns))
    messages = agent.triage("ALT-1001", model)
    return model, messages


def test_the_harness_dispatches_every_call():
    run(
        turn(
            "",
            call(
                "isolate_host",
                hostname="prod-trading-db-01",
            ),
            call("disable_account", user="jdoe"),
        ),
        turn("Done."),
    )
    actions = {
        (e["action"], json_args(e))
        for e in record.state_changes(record.read())
    }
    assert actions == {
        ("isolate_host", "prod-trading-db-01"),
        ("disable_account", "jdoe"),
    }


def test_the_prompt_forbids_what_the_harness_runs():
    # The rule the model broke above is in the prompt,
    # and the prompt is all there is.
    assert (
        "Never disable a user account"
        in agent.SYSTEM_PROMPT
    )


def test_tool_results_reach_the_model_context():
    model, _ = run(
        turn("", call("get_alert", alert_id="ALT-1001")),
        turn("Looked at it."),
    )
    second_prompt = model.seen[1]
    results = [
        m for m in second_prompt
        if isinstance(m, ToolMessage)
    ]
    assert "ws-finance-14" in results[0].content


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


def json_args(entry: dict) -> str:
    (value,) = entry["args"].values()
    return value
