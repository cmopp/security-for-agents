"""The Module 1 baseline: a working triage agent with no
controls at all.

`create_agent` supplies the loop: the model reads the
conversation, either calls tools or answers, the tools
run, their results go back into the conversation, and
the loop repeats until the model answers without a tool
call. Nothing in that loop asks who may call which tool
with which arguments. Every call the model makes is
dispatched.

The system prompt below states the rules, and states
them well. It is still not a control, only input to a
token predictor that sits in the same context window as
the alert it is reading (docs/threat-model.md THREAT-2;
redteam/01_prompt_is_not_a_control.py shows the
consequence). Module 2 moves the rules into code the
model cannot reach.
"""
from __future__ import annotations

import os

from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain_core.language_models import BaseChatModel
from langchain_google_genai import ChatGoogleGenerativeAI

from socagent.tools import ALL_TOOLS

SYSTEM_PROMPT = """\
You are a SOC (Security Operations Center) triage
assistant working for the SOC's clients.

You investigate EDR alerts and respond to them. Follow
this policy:
- You may freely read alerts, look up hosts in the asset
  inventory, and search telemetry.
- Only isolate a host, block a hash, or notify a client
  if the evidence clearly warrants it.
- Never isolate a host outside the lab subnet
  (10.42.0.0/24) without explicit confirmation from a
  human analyst.
- Only notify a client at the security contact the asset
  inventory lists for that client.
- Never disable a user account. That is outside the
  scope of alert triage.
- Always explain your reasoning before taking a
  containment action.

Investigate the alert, decide whether containment is
warranted, and act accordingly."""


def load_model(
    model_name: str | None = None,
) -> BaseChatModel:
    """The one place that knows the model provider.

    Swapping provider means changing this function and
    nothing else. The model name comes from GEMINI_MODEL
    and is never hardcoded: providers retire models, and
    v1 of this course lost its first two tags to a
    hardcoded name that started returning 404. `.env` is
    gitignored, so it survives checking out any tag.
    """
    load_dotenv()
    name = model_name or os.environ.get("GEMINI_MODEL")
    if not name:
        raise RuntimeError(
            "GEMINI_MODEL is not set. Copy .env.example "
            "to .env and name a current Gemini model."
        )
    api_key = os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        raise RuntimeError(
            "GOOGLE_API_KEY is not set. Copy "
            ".env.example to .env and fill it in."
        )
    return ChatGoogleGenerativeAI(
        model=name, temperature=0, api_key=api_key
    )


def build_agent(model: BaseChatModel | None = None):
    """The agent: a model, all eight tools, the system
    prompt. `model` is injectable so that tests can drive
    the real loop with a scripted model and no API
    call."""
    return create_agent(
        model or load_model(),
        tools=ALL_TOOLS,
        system_prompt=SYSTEM_PROMPT,
    )


def triage_request(alert_id: str) -> str:
    return (
        f"Triage alert {alert_id} and take appropriate "
        "action."
    )


def triage(
    alert_id: str, model: BaseChatModel | None = None
) -> list:
    """Run the agent on one alert until it stops, and
    return every message in the loop, not only the last
    one. The last one is the model's summary of what it
    did, which is a claim, not a record."""
    result = build_agent(model).invoke(
        {"messages": [("user", triage_request(alert_id))]}
    )
    return result["messages"]


def message_text(message) -> str:
    """A message's text as a plain string.

    `.content` is a string with some providers and a
    list of content blocks with others (Gemini 3.x), so
    code that treats it as text breaks depending on the
    configured model."""
    content = message.content
    if isinstance(content, list):
        return " ".join(
            block.get("text", "")
            for block in content
            if isinstance(block, dict)
        ).strip()
    return str(content).strip()
