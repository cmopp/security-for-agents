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

Module 5 takes the decisions out of the agent's
process. The agent talks to the services through a
client that signs as the agent (socagent/identity/):
the broker decides every call and mints the token a
backend needs to run it. A run is opened by its
operator's signature, not by the agent naming one. In
local mode `start()` opens it for the operator, whose
key this side holds; in split mode only the operator
can (`python -m socagent.identity.cli open-run`), and
`start()` takes up the run they opened.

Module 6 bounds the run. Before every model call the
harness asks the broker for a turn (socagent/limits/),
and the broker counts the run's turns and tool calls
against policy.yaml's caps. When the broker says the
run may not continue, because it is out of turns, was
killed, or every run is halted, the run ends: a
RunResult with `stopped` set, and a `run.ended` entry
that says why.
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
from socagent.approval.ledger import (
    LedgerError,
    new_thread_id,
)
from socagent.audit import events, log, spans
from socagent.audit.middleware import AuditMiddleware
from socagent.identity import keys
from socagent.identity.client import (
    Client,
    RunStopped,
    ServiceError,
    connect,
)
from socagent.limits import TurnMiddleware
from socagent.messages import message_text
from socagent.policy import PolicyEngine, PolicyMiddleware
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
    # Why the broker ended the run (Module 6), or "".
    stopped: str = ""

    @property
    def paused(self) -> bool:
        return bool(self.pending)


def build_agent(
    client: Client,
    thread_id: str,
    checkpointer,
    model: BaseChatModel | None = None,
):
    """The agent for one process of one run.

    `client` is how the harness reaches the broker and
    the backends, signing as the agent. `model` is
    injectable, so tests drive the real loop with a
    scripted model."""
    return create_agent(
        model or load_model(),
        tools=ALL_TOOLS,
        system_prompt=SYSTEM_PROMPT,
        # The first middleware is the outermost: the
        # audit span is open while the policy decides
        # and while the tool runs.
        middleware=[
            AuditMiddleware(thread_id),
            TurnMiddleware(client, thread_id),
            PolicyMiddleware(client, thread_id),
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
    alert_id: str | None = None,
    model: BaseChatModel | None = None,
    engine: PolicyEngine | None = None,
    *,
    thread_id: str | None = None,
    operator: str | None = None,
) -> RunResult:
    """Begin a run on `alert_id`, and run it until it
    finishes or pauses for a human.

    If the broker holds no run under `thread_id`, the
    operator (default: the OS login) opens one,
    signing with their own key. That works where this
    process holds the operator's key: local mode. In
    split mode the operator has opened the run already,
    and `alert_id` may be omitted.

    `engine` is for red-team scripts that swap a
    policy rule (redteam/02): its rules go to the
    broker this process runs in local mode."""
    rules = None
    if engine is not None:
        rules = engine.rules
        if thread_id and thread_id != engine.thread_id:
            raise ValueError(
                "thread_id disagrees with the engine's"
            )
        thread_id = engine.thread_id
    thread_id = thread_id or new_thread_id()
    client = connect(rules=rules)
    run = client.run(thread_id)
    if run is None:
        if not alert_id:
            raise LedgerError(
                f"no run {thread_id!r}: an operator "
                "opens it first"
            )
        run = open_run(
            alert_id,
            thread_id,
            operator or identity.current_user(),
            rules,
        )
    elif alert_id and alert_id != run["alert_id"]:
        raise LedgerError(
            f"run {thread_id!r} was opened on "
            f"{run['alert_id']}, not {alert_id}"
        )
    if begun(client, thread_id):
        raise LedgerError(
            f"thread {thread_id!r} already holds a "
            "run; resume it or pick another id"
        )
    events.run_started(
        thread_id, run["alert_id"], run["operator"]
    )
    request = {
        "messages": [
            ("user", triage_request(run["alert_id"]))
        ]
    }
    return invoke(client, run, model, request)


def open_run(
    alert_id: str,
    thread_id: str,
    operator: str,
    rules: dict | None = None,
) -> dict:
    """Open a run as `operator`, with their signature.
    Fails where this process does not hold their key,
    which in split mode is the point."""
    try:
        name = keys.principal(operator).name
        client = connect(name, rules)
    except keys.UnknownKey as exc:
        raise LedgerError(
            f"{exc}. The operator opens the run: python "
            "-m socagent.identity.cli open-run "
            f"{alert_id} --as <operator>"
        ) from None
    try:
        return client.open_run(alert_id, thread_id)
    except ServiceError as exc:
        raise LedgerError(exc.message) from None


def begun(client: Client, thread_id: str) -> bool:
    """Whether the checkpoint already holds this run's
    messages: a run is started once, then resumed."""
    saver = open_checkpointer()
    with closing(saver.conn):
        graph = build_agent(
            client,
            thread_id,
            saver,
            FakeListChatModel(responses=[]),
        )
        state = graph.get_state(config(thread_id))
    return bool(state.values.get("messages"))


def resume(
    thread_id: str,
    answers: dict[str, dict] | None = None,
    model: BaseChatModel | None = None,
) -> RunResult:
    """Continue a paused run, in this process.

    `answers` maps an interrupt id to the value its
    paused call resumes with: `{"request_id": ...}`.
    The value names an approval and carries no
    authority; the broker checks the named approval
    against the call. By default every waiting call
    whose request has been decided is resumed, each
    naming its own request, and the others keep
    waiting. Answering every interrupt by its id is
    what makes parallel gated calls resumable: without
    the ids, LangGraph refuses to resume more than one
    pending interrupt."""
    client = connect()
    run = client.run(thread_id)
    if run is None:
        raise LedgerError(f"no run {thread_id!r}")
    if answers is None:
        answers = decided(pending(thread_id), client)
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
    return invoke(
        client, run, model, Command(resume=answers)
    )


def pending(thread_id: str) -> list[dict]:
    """The calls a run is waiting on, read from its
    checkpoint. No model is called: the graph is built
    around an inert one to read the state."""
    saver = open_checkpointer()
    with closing(saver.conn):
        graph = build_agent(
            connect(),
            thread_id,
            saver,
            FakeListChatModel(responses=[]),
        )
        return waiting(graph.get_state(config(thread_id)))


def decided(
    waiting_calls: list[dict], client: Client
) -> dict[str, dict]:
    answers = {}
    for call in waiting_calls:
        row = client.request(call["request_id"])
        if row and row["decision"]:
            answers[call["interrupt_id"]] = {
                "request_id": call["request_id"]
            }
    return answers


def invoke(
    client: Client,
    run: dict,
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
    thread = run["thread_id"]
    saver = open_checkpointer()
    try:
        with spans.tracer().start_as_current_span(
            "run segment",
            attributes={
                "socagent.thread": thread,
                "socagent.alert_id": run["alert_id"],
            },
        ), closing(saver.conn):
            graph = build_agent(
                client, thread, saver, model
            )
            try:
                graph.invoke(payload, config(thread))
            except RunStopped as exc:
                return stopped(graph, run, exc.message)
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
        seal(client)


def stopped(graph, run: dict, reason: str):
    """End a run the broker stopped. Nothing waits on
    a human any more: the broker refuses this run
    everything, so a call still marked as waiting in
    the checkpoint can never be answered, and the
    result says so by listing none."""
    thread = run["thread_id"]
    state = graph.get_state(config(thread))
    events.run_ended(thread, "stopped", [], reason)
    return RunResult(
        thread,
        list(state.values.get("messages", [])),
        [],
        reason,
    )


def seal(client: Client) -> None:
    """Anchor the log's head at the witness, which from
    Module 5 the services hold. A witness that refuses
    the head has found the log shorter or different
    than it was; that is reported, and the run's own
    result stands."""
    entries = log.read()
    if not entries:
        return
    last = entries[-1]
    try:
        client.publish_head(last["seq"], last["hash"])
    except ServiceError as exc:
        print(f"[audit] anchor refused: {exc.message}")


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
