"""Boundary D: the policy check between "the model
decided" and "the tool ran".

`create_agent` hands every tool call to this middleware
before the tool runs. An allowed call is dispatched. A
denied or held call is not: the model receives a refusal
as the tool's result, in the same place a result would
have been, and carries on from there. Nothing raises,
and the run does not end; the model can explain, pick
another action or stop.

Only the synchronous hook is defined. Driving the agent
with `ainvoke` makes langchain raise NotImplementedError
at the first tool call rather than skip the check, so
the async path fails closed (checked against the locked
langchain 1.4.2).
"""
from __future__ import annotations

import json

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage

from socagent.policy import decisions
from socagent.policy.config import Verdict
from socagent.policy.engine import Decision, PolicyEngine


class PolicyMiddleware(AgentMiddleware):
    def __init__(self, engine: PolicyEngine):
        super().__init__()
        self.engine = engine

    def wrap_tool_call(self, request, handler):
        call = request.tool_call
        # A tool name the agent does not have arrives
        # with request.tool None, and the engine denies
        # it like any other name with no tier.
        decision = self.engine.evaluate(
            call["name"], dict(call["args"])
        )
        decisions.append(decision)
        if decision.verdict is Verdict.ALLOW:
            return handler(request)
        return ToolMessage(
            content=json.dumps(refusal(decision)),
            tool_call_id=call["id"],
            name=call["name"],
            status="error",
        )


def refusal(decision: Decision) -> dict:
    """What the model reads instead of a result."""
    if decision.verdict is Verdict.DENY:
        outcome = (
            "Refused by policy. The call was not run."
        )
    else:
        outcome = (
            "This call needs a human's approval, and no "
            "approver is available to this run. It was "
            "held and not run."
        )
    return {
        "refused": True,
        "verdict": decision.verdict.value,
        "reason": decision.reason,
        "outcome": outcome,
    }
