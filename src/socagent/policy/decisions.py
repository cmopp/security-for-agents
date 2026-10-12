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


def append(decision: Decision) -> None:
    entry = {
        "at": datetime.now(timezone.utc).isoformat(
            timespec="milliseconds"
        ),
        "tool": decision.tool,
        "args": decision.args,
        "verdict": decision.verdict.value,
        "reason": decision.reason,
    }
    target = path()
    with _lock:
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
    return [e for e in entries if e["verdict"] != "allow"]
