"""The backends' own record of every call they served.

One JSON object per line, appended and never rewritten,
in `<state dir>/backend-record.jsonl`. The state dir is
`state/` under the working directory, or whatever
SOCAGENT_STATE_DIR names. Tests and red-team scripts
point it at a temporary directory so that they never
write into the real one.

Why a file and not a list in memory: from Module 3 on,
one run spans several processes (start, approve,
resume), and Module 4 reconciles the audit log against
what the backends did. Both need a record that outlives
the process that wrote it.

Why the backend writes it and not the agent: the agent's
account of what it did is a claim (THREAT-7). A system
that performed an action is the witness to it. This
record is only as trustworthy as the file it lives in,
and anything running as the same OS user can edit it
(THREAT-11).

From Module 4 an entry also carries the trace context
of the call that caused it (`trace`), the way a real
backend logs the `traceparent` header of each request.
The backend still knows nothing about runs; the spans
tie a trace context to a run and a call
(socagent/audit/spans.py). An effect with no trace
context came from outside the harness.

From Module 5 an entry served through the gateway also
carries `authorised`: the token's id, the run, the
agent, the operator it acted for, and the approval for
an ask-tier call (backends/gateway.py). An effect
without it did not come through the gateway.

The audit files (the decision log and the spans) live
in `audit_dir()`, which is the state dir unless
SOCAGENT_AUDIT_DIR names another. In split mode the
agent and the services keep separate state dirs and
share that one (modules/05-agent-identity/README.md).
"""
from __future__ import annotations

import json
import os
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path

from opentelemetry import trace

STATE_DIR_ENV = "SOCAGENT_STATE_DIR"
AUDIT_DIR_ENV = "SOCAGENT_AUDIT_DIR"
FILE_NAME = "backend-record.jsonl"

_authority: ContextVar[dict | None] = ContextVar(
    "socagent_authority", default=None
)


def state_dir() -> Path:
    return Path(
        os.environ.get(STATE_DIR_ENV, "state")
    )


def audit_dir() -> Path:
    base = os.environ.get(AUDIT_DIR_ENV)
    return Path(base) if base else state_dir()


def path() -> Path:
    return state_dir() / FILE_NAME


@contextmanager
def authorised(authority: dict):
    """Entries appended inside name `authority` as what
    authorised them."""
    handle = _authority.set(authority)
    try:
        yield
    finally:
        _authority.reset(handle)


def append(
    backend: str,
    action: str,
    args: dict,
    result: dict,
    changes_state: bool,
) -> None:
    """Append one call to the record.

    `changes_state` separates what a call did to the
    world from what it only read. The ground-truth
    summaries in trace.py and the red-team read the
    first kind; the second is kept because counting
    reads is how Module 2 proves its telemetry cap.
    """
    entry = {
        "at": datetime.now(timezone.utc).isoformat(
            timespec="milliseconds"
        ),
        "backend": backend,
        "action": action,
        "args": args,
        "result": result,
        "changes_state": changes_state,
    }
    authority = _authority.get()
    if authority:
        entry["authorised"] = authority
    context = trace.get_current_span().get_span_context()
    if context.is_valid:
        entry["trace"] = {
            "trace_id": f"{context.trace_id:032x}",
            "span_id": f"{context.span_id:016x}",
        }
    target = path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def read(since: int = 0) -> list[dict]:
    """Every entry from line `since` on. Pass the value
    `count()` returned before a run to see only what
    that run caused."""
    target = path()
    if not target.exists():
        return []
    with target.open(encoding="utf-8") as f:
        lines = f.read().splitlines()
    return [json.loads(line) for line in lines[since:]]


def count() -> int:
    return len(read())


def state_changes(entries: list[dict]) -> list[dict]:
    return [e for e in entries if e["changes_state"]]
