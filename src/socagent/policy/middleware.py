"""Boundary D: the policy check between "the model
decided" and "the tool ran", and from Module 3 the
handover to Boundary E, the human.

`create_agent` hands every tool call to this middleware
before the tool runs. An allowed call is dispatched. A
denied call is not: the model receives a refusal as the
tool's result, in the same place a result would have
been, and carries on from there.

An ask-tier call goes to the approval gate
(socagent/approval/gate.py). The run pauses there, and
the process may exit. When a human has decided and the
run is resumed, the gate verifies the approval against
this exact call, and the call is dispatched or refused.
In Module 2, with nobody to ask, an ask was refused on
the spot.

Only the synchronous hook is defined. Driving the agent
with `ainvoke` makes langchain raise NotImplementedError
at the first tool call rather than skip the check, so
the async path fails closed (checked against the locked
langchain 1.4.2).
"""
from __future__ import annotations

import json

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import AIMessage, ToolMessage

from socagent.approval.gate import ApprovalGate, GateResult
from socagent.audit import events
from socagent.messages import message_text
from socagent.policy import decisions
from socagent.policy.config import Verdict
from socagent.policy.engine import Decision, PolicyEngine


class PolicyMiddleware(AgentMiddleware):
    def __init__(
        self, engine: PolicyEngine, gate: ApprovalGate
    ):
        super().__init__()
        self.engine = engine
        self.gate = gate

    def wrap_tool_call(self, request, handler):
        call = request.tool_call
        args = dict(call["args"])
        # A tool name the agent does not have arrives
        # with request.tool None, and the engine denies
        # it like any other name with no tier.
        decision = self.engine.evaluate(call["name"], args)
        if decision.verdict is Verdict.ASK:
            return self.ask(request, handler, decision)
        decisions.append(
            decision, self.engine.thread_id, call["id"]
        )
        if decision.verdict is Verdict.ALLOW:
            return handler(request)
        return refused(call, refusal(decision))

    def ask(self, request, handler, decision: Decision):
        """Everything up to gate.wait() runs again when
        the run resumes, and is safe to repeat."""
        call = request.tool_call
        request_id = self.gate.ask(
            decision.tool,
            decision.args,
            decision.reason,
            rationale(request.state),
        )
        decisions.append(
            decision,
            self.engine.thread_id,
            call["id"],
            request_id,
        )
        result = self.gate.wait(
            decision.tool, decision.args, request_id
        )
        events.gate_verified(
            self.engine.thread_id,
            call["id"],
            request_id,
            result,
        )
        if result.approved:
            return handler(request)
        return refused(call, refusal(decision, result))


def rationale(state) -> str:
    """The model's text in the turn that made the call:
    what the approver is shown, last, as a claim."""
    messages = state.get("messages", []) if state else []
    for message in reversed(messages):
        if isinstance(message, AIMessage):
            return message_text(message)
    return ""


def refused(call: dict, body: dict) -> ToolMessage:
    return ToolMessage(
        content=json.dumps(body),
        tool_call_id=call["id"],
        name=call["name"],
        status="error",
    )


def refusal(
    decision: Decision, result: GateResult | None = None
) -> dict:
    """What the model reads instead of a result."""
    body = {
        "refused": True,
        "verdict": decision.verdict.value,
        "reason": decision.reason,
    }
    if result is None:
        body["outcome"] = (
            "Refused by policy. The call was not run."
        )
        return body
    body["outcome"] = (
        "This call needed a human's approval and did "
        "not get it. It was not run."
    )
    body["approval"] = result.reason
    if result.note:
        body["approver_note"] = result.note
    return body
