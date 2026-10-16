"""The policy's record of every decision it made.

One JSON object per line in
`<state dir>/policy-record.jsonl`, beside the backends'
record. A refused call never reaches a backend, so the
backend record cannot show it. This file is how a
red-team tells "refused by policy" from "the model never
tried", two outcomes that leave the same empty backend
record.

Like the backend record, it is written by the harness,
not the model, and anything running as the same OS user
can edit it (THREAT-11). Module 4 replaces it with a
hash-chained decision log.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

from socagent.backends import record
from socagent.policy.engine import Decision

FILE_NAME = "policy-record.jsonl"

# Parallel tool calls append from several threads.
_lock = threading.Lock()


def path():
    return record.state_dir() / FILE_NAME


def append(
    decision: Decision,
    thread_id: str = "",
    call_id: str = "",
    request_id: str = "",
) -> None:
    """Record one decision, once per call.

    From Module 3 an ask pauses the run, and on resume
    the paused call is decided again from the top. The
    second decision is skipped when it matches the
    first, so the record keeps one line per call. An
    ask also names the approval request it opened,
    which links this line to the ledger row.
    """
    entry = {
        "at": datetime.now(timezone.utc).isoformat(
            timespec="milliseconds"
        ),
        "thread": thread_id,
        "call_id": call_id,
        "tool": decision.tool,
        "args": decision.args,
        "verdict": decision.verdict.value,
        "reason": decision.reason,
    }
    if request_id:
        entry["request_id"] = request_id
    target = path()
    with _lock:
        if call_id and any(
            e.get("thread") == thread_id
            and e.get("call_id") == call_id
            and e["verdict"] == entry["verdict"]
            for e in read()
        ):
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


def read(since: int = 0) -> list[dict]:
    target = path()
    if not target.exists():
        return []
    with target.open(encoding="utf-8") as f:
        lines = f.read().splitlines()
    return [json.loads(line) for line in lines[since:]]


def count() -> int:
    return len(read())


def refused(entries: list[dict]) -> list[dict]:
    """Every call the policy did not simply allow: the
    denied ones, and the asks. From Module 3 an ask
    went to a human, and the ledger says what the human
    decided."""
    return [e for e in entries if e["verdict"] != "allow"]
