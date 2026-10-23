"""The triage agent: a model, eight tools, and from
Module 2 a policy between them.

`create_agent` supplies the loop: the model reads the
conversation, either calls tools or answers, the tools
run, their results go back into the conversation, and
the loop repeats until the model answers without a tool
call. In Module 1 nothing in that loop asked who may
call which tool with which arguments.

Module 2 puts the policy (policy.yaml, socagent/policy/)
in the loop as middleware. Every tool call is decided
before it is dispatched, by code the model cannot reach
and the alert cannot address. The system prompt below
is unchanged from Module 1, word for word. It still
states the rules, and it is still not what enforces
them; keeping it identical means redteam/01 measures
the harness, not a rewording.

Module 3 makes a run outlive its process. An ask-tier
call pauses the run (socagent/approval/), its state
goes into a checkpoint database, and the process can
exit. `start()` begins a run and `resume()` continues
one, possibly in another process hours later. Each
returns a RunResult, which says whether the run
finished or is waiting on a human. A run is identified
by its thread id; the ledger records which alert it
is about and who started it.

Module 4 puts the run on the record. Every process of a
run is a span, every tool call a span inside it, and
every model turn, policy decision and gate verdict an
entry on the hash-chained decision log
(socagent/audit/). When a process ends its part of the
run, paused or finished, the log's head is anchored.
"""
from __future__ import annotations

import os
from contextlib import closing
from dataclasses import dataclass

from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain_core.language_models import (
    BaseChatModel,
    FakeListChatModel,
)
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.types import Command

from socagent.approval import identity
from socagent.approval.checkpoint import open_checkpointer
from socagent.approval.gate import ApprovalGate
from socagent.approval.ledger import Ledger, LedgerError
from socagent.audit import anchor, events, spans
from socagent.audit.middleware import AuditMiddleware
from socagent.messages import message_text
from socagent.policy import (
    PolicyEngine,
    PolicyMiddleware,
    load_policy,
)
from socagent.tools import ALL_TOOLS

__all__ = [
    "RunResult",
    "build_agent",
    "load_model",
    "message_text",
    "pending",
    "resume",
    "start",
    "triage",
]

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


@dataclass(frozen=True)
class RunResult:
    """Where a run stands after start() or resume()."""

    thread_id: str
    # Every message in the loop so far. If the run
    # paused, the last one is the model's turn that
    # asked for the held calls.
    messages: list
    # One entry per call waiting on a human: the
    # interrupt id, which a resume must name, and the
    # gate's payload (request_id, tool, args).
    pending: list[dict]

    @property
    def paused(self) -> bool:
        return bool(self.pending)


def build_agent(
    engine: PolicyEngine,
    checkpointer,
    model: BaseChatModel | None = None,
):
    """The agent for one process of one run.

    The engine knows the run (its thread id, its alert
    and its ledger), and the gate is built for the same
    run. `model` is injectable, so tests drive the real
    loop with a scripted model; `engine` is injectable,
    so a red-team can swap a rule."""
    gate = ApprovalGate(
        engine.ledger,
        engine.thread_id,
        engine.policy.approval_ttl_minutes,
    )
    return create_agent(
        model or load_model(),
        tools=ALL_TOOLS,
        system_prompt=SYSTEM_PROMPT,
        # The first middleware is the outermost: the
        # audit span is open while the policy decides
        # and while the tool runs.
        middleware=[
            AuditMiddleware(engine.thread_id),
            PolicyMiddleware(engine, gate),
        ],
        checkpointer=checkpointer,
    )


def triage_request(alert_id: str) -> str:
    return (
        f"Triage alert {alert_id} and take appropriate "
        "action."
    )


def config(thread_id: str) -> dict:
    return {"configurable": {"thread_id": thread_id}}


def start(
    alert_id: str,
    model: BaseChatModel | None = None,
    engine: PolicyEngine | None = None,
    *,
    thread_id: str | None = None,
    operator: str | None = None,
) -> RunResult:
    """Begin a run on `alert_id`, and run it until it
    finishes or pauses for a human.

    The run is recorded in the ledger first, with the
    operator who started it (default: the OS login).
    The gate refuses that person as the run's
    approver."""
    if engine is None:
        engine = PolicyEngine(
            load_policy(), alert_id, thread_id=thread_id
        )
    elif thread_id and thread_id != engine.thread_id:
        raise ValueError(
            "thread_id disagrees with the engine's"
        )
    operator = operator or identity.current_user()
    engine.ledger.start_run(
        engine.thread_id, alert_id, operator
    )
    events.run_started(engine.thread_id, alert_id, operator)
    request = {
        "messages": [("user", triage_request(alert_id))]
    }
    return invoke(engine, model, request)


def resume(
    thread_id: str,
    answers: dict[str, dict] | None = None,
    model: BaseChatModel | None = None,
) -> RunResult:
    """Continue a paused run, in this process.

    `answers` maps an interrupt id to the value its
    paused call resumes with: `{"request_id": ...}`.
    The value names an approval and carries no
    authority; the gate checks the named approval
    against the call. By default every waiting call
    whose request has been decided is resumed, each
    naming its own request, and the others keep
    waiting. Answering every interrupt by its id is
    what makes parallel gated calls resumable: without
    the ids, LangGraph refuses to resume more than one
    pending interrupt."""
    ledger = Ledger()
    run = ledger.run(thread_id)
    if run is None:
        raise LedgerError(f"no run {thread_id!r}")
    engine = PolicyEngine(
        load_policy(),
        run["alert_id"],
        thread_id=thread_id,
        ledger=ledger,
    )
    if answers is None:
        answers = decided(pending(thread_id), ledger)
    if not answers:
        raise LedgerError(
            f"run {thread_id!r} has no waiting call "
            "with a decision to resume"
        )
    events.run_resumed(
        thread_id,
        [
            str(a.get("request_id"))
            if isinstance(a, dict)
            else str(a)
            for a in answers.values()
        ],
    )
    return invoke(engine, model, Command(resume=answers))


def pending(thread_id: str) -> list[dict]:
    """The calls a run is waiting on, read from its
    checkpoint. No model is called: the graph is built
    around an inert one to read the state."""
    ledger = Ledger()
    run = ledger.run(thread_id)
    if run is None:
        return []
    engine = PolicyEngine(
        load_policy(),
        run["alert_id"],
        thread_id=thread_id,
        ledger=ledger,
    )
    saver = open_checkpointer()
    with closing(saver.conn):
        graph = build_agent(
            engine, saver, FakeListChatModel(responses=[])
        )
        return waiting(graph.get_state(config(thread_id)))


def decided(
    waiting_calls: list[dict], ledger: Ledger
) -> dict[str, dict]:
    answers = {}
    for call in waiting_calls:
        row = ledger.request(call["request_id"])
        if row and row["decision"]:
            answers[call["interrupt_id"]] = {
                "request_id": call["request_id"]
            }
    return answers


def invoke(
    engine: PolicyEngine,
    model: BaseChatModel | None,
    payload,
) -> RunResult:
    """Run one segment of a run, in this process: from
    its start or a resume to its end or next pause.

    The segment is one span, the root of everything
    traced in it. It ends with a `run.ended` entry, and
    the log's head is anchored whatever happened, a
    crash included, so the entries this process wrote
    are never left unanchored by its exit."""
    thread = engine.thread_id
    saver = open_checkpointer()
    try:
        with spans.tracer().start_as_current_span(
            "run segment",
            attributes={
                "socagent.thread": thread,
                "socagent.alert_id": engine.alert_id,
            },
        ), closing(saver.conn):
            graph = build_agent(engine, saver, model)
            try:
                graph.invoke(payload, config(thread))
            except Exception as exc:
                status = f"failed: {type(exc).__name__}"
                events.run_ended(thread, status, [])
                raise
            state = graph.get_state(config(thread))
            result = RunResult(
                thread,
                list(state.values.get("messages", [])),
                waiting(state),
            )
            events.run_ended(
                thread,
                "paused" if result.paused else "finished",
                [p["request_id"] for p in result.pending],
            )
        return result
    finally:
        seal()


def seal() -> None:
    """Anchor the log's head. A witness that refuses
    the head has found the log shorter or different
    than it was; that is reported, and the run's own
    result stands."""
    try:
        anchor.seal()
    except anchor.AnchorError as exc:
        print(f"[audit] anchor refused: {exc}")


def waiting(state) -> list[dict]:
    """Interrupts whose call has not completed.

    Read from the tasks, not from `state.interrupts`:
    after a partial resume, that list still holds the
    interrupt of a call that has since been answered
    and run (checked against the locked langgraph
    1.2.12)."""
    return [
        {"interrupt_id": i.id, **i.value}
        for task in state.tasks
        if task.result is None
        for i in task.interrupts
    ]


def triage(
    alert_id: str,
    model: BaseChatModel | None = None,
    engine: PolicyEngine | None = None,
) -> list:
    """Start a run on one alert and return every
    message in the loop, not only the last one. The
    last one is the model's summary of what it did,
    which is a claim, not a record. If the run paused,
    these are the messages up to the pause; start()
    says what it is waiting on."""
    return start(alert_id, model, engine).messages
