"""The audit layer in the agent loop: a span around
every tool call, and every model turn on the log.

It is the outermost middleware, so its span is open
while the policy decides and while the tool runs: the
policy's log entry and the backend's record both carry
this span's id. A call that pauses for a human ends
its span with the outcome "paused". On resume the call
runs again in a new process, under a new span with the
same call id.
"""
from __future__ import annotations

from langchain.agents.middleware import AgentMiddleware
from langgraph.errors import GraphInterrupt

from socagent.audit import events, spans


class AuditMiddleware(AgentMiddleware):
    def __init__(self, thread_id: str):
        super().__init__()
        self.thread_id = thread_id

    def after_model(self, state, runtime):
        events.model_turn(
            self.thread_id, state["messages"][-1]
        )
        return None

    def wrap_tool_call(self, request, handler):
        call = request.tool_call
        with spans.tracer().start_as_current_span(
            f"tool {call['name']}",
            attributes={
                "socagent.thread": self.thread_id,
                "socagent.call_id": call["id"],
                "socagent.tool": call["name"],
            },
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            try:
                return handler(request)
            except GraphInterrupt:
                span.set_attribute(
                    "socagent.outcome", "paused"
                )
                raise
