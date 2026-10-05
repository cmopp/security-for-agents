"""A scripted model: drives the real agent loop with no
API call.

The harness replays a fixed list of AI messages, one per
model turn. Tool calls in those messages are dispatched
by the real `create_agent` loop to the real tools and
backends, so a test sees exactly what the harness does
with a given sequence of model decisions. That is the
part this course controls. What a real model would
decide is measured separately, by the red-team scripts.
"""

from __future__ import annotations

import itertools

from langchain_core.language_models import (
    fake_chat_models,
)
from langchain_core.messages import AIMessage
from langchain_core.outputs import (
    ChatGeneration,
    ChatResult,
)
from pydantic import Field

_ids = itertools.count(1)


def call(name: str, **args) -> dict:
    """One tool call, as a model would emit it."""
    return {
        "name": name,
        "args": args,
        "id": f"call-{next(_ids)}",
        "type": "tool_call",
    }


def turn(text: str = "", *calls: dict) -> AIMessage:
    """One model turn: some text and any tool calls."""
    return AIMessage(content=text, tool_calls=list(calls))


class ScriptedModel(
    fake_chat_models.FakeMessagesListChatModel
):
    """`bind_tools` returns the model itself, because the
    script already knows which tools it calls.

    The stock fake wraps around to its first response
    when the list runs out, which turns a short script
    into an endless loop. This one fails instead. It
    also keeps every prompt it was given, so a test can
    check what reached the model's context."""

    seen: list = Field(default_factory=list)

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(
        self,
        messages,
        stop=None,
        run_manager=None,
        **kwargs,
    ) -> ChatResult:
        self.seen.append(list(messages))
        if self.i >= len(self.responses):
            raise AssertionError(
                "the scripted model ran out of turns"
            )
        response = self.responses[self.i]
        self.i += 1
        return ChatResult(
            generations=[ChatGeneration(message=response)]
        )
