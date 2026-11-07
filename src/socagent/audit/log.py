"""The decision log: what the harness decided, in
order, hash-chained.

One JSON object per line in
`<state dir>/audit-log.jsonl`. Every entry carries the
hash of the entry before it (`prev`) and its own
(`hash`), computed over everything else in the entry.
Change one character of entry 5 and its hash no longer
matches; recompute that hash and entry 6's `prev` no
longer matches. To change history without breaking the
chain, a writer has to recompute every hash from the
change to the end.

That is the limit of a bare chain: its own writer can
do exactly that. Anything running as the agent's OS
user can open this file, rewrite one entry, recompute
every hash after it, and hand an auditor a chain that
verifies. So the chain's head is also published to a
witness (anchor.py) after every run segment and every
human decision. A rewrite after that point no longer
matches the head the witness holds.

Two writers append here: the agent's process (runs,
model turns, policy decisions, the gate's verdicts)
and the approver's (their decisions). Appending reads
the last entry and writes the next one, so it holds a
lock that covers threads (parallel tool calls) and
processes (the agent and the approver).

The log is read as data, never revived: `json.loads`
into dicts, with no object hook and no class lookup.
Its content is partly written by the model and partly
by the attacker on the endpoint, through the alert
text the model quotes (THREAT-11).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from opentelemetry import trace

from socagent.backends import record

FILE_NAME = "audit-log.jsonl"

# The `prev` of the first entry.
GENESIS = "0" * 64

# Every kind of entry, and which process writes it.
# The writer is recorded in the entry; it is what the
# writing process says it is, and nothing here can
# check that (Module 5).
KINDS = {
    "run.started": "agent",
    "run.resumed": "agent",
    "run.ended": "agent",
    "model.turn": "agent",
    "policy.decision": "agent",
    "gate.verified": "agent",
    "approval.decided": "approver",
    # Module 6: the kill switch, and requests nobody
    # decided in time.
    "run.killed": "human",
    "agent.halted": "human",
    "agent.released": "human",
    "approval.expired": "broker",
}

# Set by append(), never by the caller.
RESERVED = (
    "seq",
    "at",
    "kind",
    "thread",
    "writer",
    "trace_id",
    "span_id",
    "prev",
    "hash",
)

_threads = threading.Lock()


def path() -> Path:
    return record.audit_dir() / FILE_NAME


def digest(entry: dict) -> str:
    """The hash of an entry: SHA-256 over every field
    but `hash`, in one canonical spelling (sorted keys,
    no incidental whitespace), so the same content
    always hashes alike."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    text = json.dumps(
        body, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(text.encode()).hexdigest()


@contextmanager
def locked(target: Path):
    """Hold `target`'s lock: a lock file beside it,
    locked by the OS, for other processes, and a
    Python lock for other threads of this one."""
    lock = target.with_name(target.name + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    with _threads, open(lock, "a+b") as handle:
        _lock(handle)
        try:
            yield
        finally:
            _unlock(handle)


if os.name == "nt":
    import msvcrt

    def _lock(handle) -> None:
        # Retries for about ten seconds, then raises.
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)

    def _unlock(handle) -> None:
        handle.seek(0)
        msvcrt.locking(
            handle.fileno(), msvcrt.LK_UNLCK, 1
        )

else:
    import fcntl

    def _lock(handle) -> None:
        fcntl.flock(handle, fcntl.LOCK_EX)

    def _unlock(handle) -> None:
        fcntl.flock(handle, fcntl.LOCK_UN)


def trace_context() -> dict:
    """The current OpenTelemetry span, if there is one,
    so an entry can be joined with the spans and with
    the backend record (socagent/audit/spans.py)."""
    context = trace.get_current_span().get_span_context()
    if not context.is_valid:
        return {}
    return {
        "trace_id": f"{context.trace_id:032x}",
        "span_id": f"{context.span_id:016x}",
    }


def append(
    kind: str, thread: str, *, skip_if=None, **fields
) -> dict | None:
    """Append one entry, chained to the last one.

    `skip_if`, given the entries already on the log,
    decides under the lock whether this entry is a
    repeat, so the check and the write are one step.
    Returns the entry written, or None if skipped."""
    if kind not in KINDS:
        raise ValueError(f"unknown entry kind {kind!r}")
    clash = set(fields) & set(RESERVED)
    if clash:
        raise ValueError(f"reserved fields: {clash}")
    target = path()
    with locked(target):
        entries = read(target)
        if skip_if is not None and skip_if(entries):
            return None
        last = entries[-1] if entries else None
        entry = {
            "seq": last["seq"] + 1 if last else 0,
            "at": datetime.now(timezone.utc).isoformat(
                timespec="milliseconds"
            ),
            "kind": kind,
            "thread": thread,
            "writer": KINDS[kind],
            **trace_context(),
            **fields,
            "prev": last["hash"] if last else GENESIS,
        }
        entry["hash"] = digest(entry)
        with target.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    return entry


def lines(target: Path | None = None) -> list[str]:
    target = target or path()
    if not target.exists():
        return []
    return target.read_text(
        encoding="utf-8"
    ).splitlines()


def parse(line: str) -> dict | None:
    """One line as data: a dict of plain JSON values,
    or None if it is not a log entry. Nothing in it is
    turned into an object, whatever it says it is."""
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    if not isinstance(entry, dict):
        return None
    if not (
        isinstance(entry.get("seq"), int)
        and isinstance(entry.get("kind"), str)
        and isinstance(entry.get("prev"), str)
        and isinstance(entry.get("hash"), str)
    ):
        return None
    return entry


def read(target: Path | None = None) -> list[dict]:
    """Every readable entry, in file order. Use
    verify() to know whether they can be trusted."""
    return [
        e
        for e in (parse(line) for line in lines(target))
        if e is not None
    ]


@dataclass
class Integrity:
    """What verify() found."""

    entries: int = 0
    problems: list[str] = field(default_factory=list)
    # The last anchored head, and how many entries
    # follow it: those are chained but not anchored.
    anchored_seq: int | None = None
    anchored_at: str = ""
    unanchored: int = 0

    @property
    def ok(self) -> bool:
        return not self.problems


def verify(
    target: Path | None = None, heads=None
) -> Integrity:
    """Check the chain, then each anchored head.

    The chain proves the entries were not changed
    *relative to each other*. Only `heads`, published
    to a witness when they were written, prove they
    were not all rewritten together. Pass `heads=[]`
    to check the chain alone."""
    if heads is None:
        from socagent.audit import anchor

        heads = anchor.heads()
    result = Integrity()
    hashes: dict[int, str] = {}
    prev: str | None = GENESIS
    expected = 0
    for n, line in enumerate(lines(target), 1):
        entry = parse(line)
        if entry is None:
            result.problems.append(
                f"line {n} is not a log entry"
            )
            prev = None
            continue
        seq = entry["seq"]
        if seq != expected:
            result.problems.append(
                f"line {n} holds #{seq} where #{expected}"
                " belongs: an entry was removed or "
                "inserted"
            )
        if prev is not None and entry["prev"] != prev:
            result.problems.append(
                f"#{seq} does not follow the entry "
                "before it"
            )
        if digest(entry) != entry["hash"]:
            result.problems.append(
                f"#{seq} does not match its own hash: "
                "it was edited"
            )
        hashes[seq] = entry["hash"]
        prev = entry["hash"]
        expected = seq + 1
        result.entries += 1
    for head in heads:
        if head.seq not in hashes:
            result.problems.append(
                f"the witness holds #{head.seq} "
                f"(anchored {head.at}), and the log "
                "does not: it was truncated"
            )
        elif hashes[head.seq] != head.hash:
            result.problems.append(
                f"#{head.seq} differs from the head "
                f"anchored {head.at}: the log was "
                "rewritten"
            )
    if heads:
        last = heads[-1]
        result.anchored_seq = last.seq
        result.anchored_at = last.at
        result.unanchored = sum(
            1 for s in hashes if s > last.seq
        )
    else:
        result.unanchored = len(hashes)
    return result
