"""The checkpoint database is an input, so its
deserializer is configured rather than inherited.

A checkpoint lets a run pause for hours and resume in
another process. The run's whole state (messages,
pending tool calls, the interrupt itself) leaves the
process, sits in a file, and is turned back into Python
objects on resume. Whoever can write that file chooses
what gets built in the agent's process. LangGraph's own
docstring for JsonPlusSerializer says so: "If an
attacker can write directly to your checkpoint
database, they may be able to trigger code execution
when data is deserialized" (docs/threat-model.md
THREAT-11).

There are two ways out of a checkpoint blob, and each
has its own setting. Measured against the locked
langgraph 1.2.12, langgraph-checkpoint 4.2.0 and
langchain-core 1.6.5; tests/test_checkpoint_serde.py
fails if a release changes either answer.

1. msgpack, the format every checkpoint is written in.
   `allowed_msgpack_modules` defaults to True unless
   LANGGRAPH_STRICT_MSGPACK is set: any type named in
   the blob is rebuilt, with a log warning and nothing
   else. A forged blob naming a function calls it.
   None restricts revival to langgraph's built-in
   safe list, which holds every type a paused run of
   this agent stores (checked by resuming real paused
   runs in tests/test_approval.py).

2. lc:1 JSON, a legacy format. Nothing this agent
   writes uses it, but whoever writes the row picks the
   format, so it is reachable. It goes through a
   module-level `Reviver(allowed_objects="core")`,
   which rebuilds RunnableSequence and PromptTemplate:
   executable pipeline pieces. No constructor argument
   reaches it, so `_reviver` is overridden to use the
   "messages" tier, the one langchain-core documents
   as safe for untrusted input. Setting only the
   msgpack allowlist leaves this path open (checked).

`pickle_fallback` stays False. Unpickling attacker-
written bytes runs code, and no allowlist changes that.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from langchain_core.load.load import Reviver
from langgraph.checkpoint.serde.jsonplus import (
    JsonPlusSerializer,
)
from langgraph.checkpoint.sqlite import SqliteSaver

from socagent.backends import record

FILE_NAME = "checkpoints.db"


class HardenedSerializer(JsonPlusSerializer):
    """JsonPlusSerializer with both revival paths
    narrowed to what this agent stores."""

    LC1_REVIVER = Reviver(allowed_objects="messages")

    def __init__(self):
        super().__init__(
            pickle_fallback=False,
            allowed_json_modules=None,
            allowed_msgpack_modules=None,
        )

    def _reviver(self, value: dict):
        if value.get("lc") == 2:
            return super()._reviver(value)
        return self.LC1_REVIVER(value)


def default_path() -> Path:
    return record.state_dir() / FILE_NAME


def open_checkpointer(
    path: Path | str | None = None,
) -> SqliteSaver:
    """Open the checkpoint database with the hardened
    serializer. The caller closes `saver.conn`: a
    paused run outlives the process that wrote it, so
    each process opens the file for as long as it
    needs it."""
    target = Path(path or default_path())
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(target), check_same_thread=False
    )
    return SqliteSaver(conn, serde=HardenedSerializer())
