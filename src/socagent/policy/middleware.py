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

From Module 5 the middleware no longer decides. It
asks the broker (socagent/identity/broker.py), which
evaluates the same policy where adversary D cannot
reach it, and answers allow with a token, deny, or ask
with a request id. The middleware logs the answer,
pauses on an ask, shows the model a refusal, and for a
call that may run, lends the token to the tool
(socagent/tools/dispatch.py). Skipping this middleware
gains nothing: without a token no backend runs the
call.

From Module 6 the call's id goes with every question
to the broker. It is how the broker tells the paused
call, re-entering on resume, from a new call with the
same arguments, which the broker may refuse without a
pause. When the broker answers that the run may not
continue at all (killed, halted), the client raises
RunStopped, and this middleware lets it end the run.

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
from socagent.policy.engine import Decision
from socagent.tools.dispatch import granted


class PolicyMiddleware(AgentMiddleware):
    def __init__(self, client, thread_id: str):
        super().__init__()
        self.client = client
        self.thread_id = thread_id
        self.gate = ApprovalGate(client, thread_id)

    def wrap_tool_call(self, request, handler):
        call = request.tool_call
        args = dict(call["args"])
        # A tool name the agent does not have arrives
        # with request.tool None, and the broker denies
        # it like any other name with no tier. On an
        # ask, the broker records the request (safe to
        # repeat when the run resumes and this call
        # runs again from the top).
        answer = self.client.decide(
            self.thread_id,
            call["name"],
            args,
            rationale(request.state),
            call["id"] or "",
        )
        decision = Decision(
            call["name"],
            args,
            Verdict(answer["verdict"]),
            answer["reason"],
        )
        if decision.verdict is Verdict.ASK:
            return self.ask(
                request,
                handler,
                decision,
                answer["request_id"],
            )
        decisions.append(
            decision, self.thread_id, call["id"]
        )
        if decision.verdict is Verdict.ALLOW:
            with granted(self.client, answer["token"]):
                return handler(request)
        return refused(call, refusal(decision))

    def ask(
        self,
        request,
        handler,
        decision: Decision,
        request_id: str,
    ):
        """Everything up to gate.wait() runs again when
        the run resumes, and is safe to repeat."""
        call = request.tool_call
        decisions.append(
            decision,
            self.thread_id,
            call["id"],
            request_id,
        )
        result, token = self.gate.wait(
            decision.tool,
            decision.args,
            request_id,
            call["id"] or "",
        )
        events.gate_verified(
            self.thread_id,
            call["id"],
            request_id,
            result,
        )
        if result.approved:
            with granted(self.client, token):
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
