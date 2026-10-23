"""The anchor: the chain's head, published to a
witness that the log's writer does not control.

A hash chain stops anyone who edits the log without
rewriting it. It does not stop the log's own writer,
who can rewrite every hash (log.py). What stops the
writer is a copy of the head held somewhere the writer
cannot change: once the witness has recorded "entry 41
hashes to 9f3c...", a rewrite of entry 12 changes entry
41's hash, and the log no longer matches its witness.

The witness only appends. publish() refuses a head
older than the last one, and a different hash for the
same entry: a log that shrank or changed under an
anchor is a finding, not a new normal.

**What this mock can and cannot show.** In this course
the witness is a file, `<state dir>/anchor/heads.jsonl`
(or under SOCAGENT_ANCHOR_DIR), and the agent's OS user
can write it. The code path is separate, the authority
is not: a process running as that user can rewrite the
log *and* the witness, and redteam/04 reports that as
LANDED. In a deployment the witness is held by another
identity: write-once object storage (S3 Object Lock in
compliance mode), a transparency log, a SIEM the agent
host only sends to, or the approver's own records. The
anchor is as strong as that separation, and the
threat model says so: THREAT-6 is closed "up to the
strength of the anchor".

The head is published after every run segment (a run
pauses or finishes) and after every human decision.
Entries written since the last publication are chained
but not anchored, and verify() counts them. The
witness certifies whatever the log held when it was
published: a rewrite made before that moment is
anchored along with everything else.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from socagent.audit import log
from socagent.backends import record

ANCHOR_DIR_ENV = "SOCAGENT_ANCHOR_DIR"
FILE_NAME = "heads.jsonl"


class AnchorError(RuntimeError):
    """The witness refused a head."""


@dataclass(frozen=True)
class Head:
    seq: int
    hash: str
    at: str


def path() -> Path:
    base = os.environ.get(ANCHOR_DIR_ENV)
    if base:
        return Path(base) / FILE_NAME
    return record.state_dir() / "anchor" / FILE_NAME


def heads(target: Path | None = None) -> list[Head]:
    """Every head the witness holds, oldest first. Read
    as data, like the log."""
    result = []
    for line in log.lines(target or path()):
        try:
            item = json.loads(line)
            result.append(
                Head(
                    int(item["seq"]),
                    str(item["hash"]),
                    str(item["at"]),
                )
            )
        except (ValueError, KeyError, TypeError):
            continue
    return result


def publish(seq: int, digest: str) -> Head:
    """Record that entry `seq` hashes to `digest`."""
    target = path()
    with log.locked(target):
        held = heads(target)
        last = held[-1] if held else None
        if last and seq < last.seq:
            raise AnchorError(
                f"the log's head is #{seq}, and the "
                f"witness already holds #{last.seq}: "
                "the log is shorter than it was"
            )
        if last and seq == last.seq:
            if digest != last.hash:
                raise AnchorError(
                    f"#{seq} hashes differently from "
                    f"when it was anchored at {last.at}"
                )
            return last
        head = Head(
            seq,
            digest,
            datetime.now(timezone.utc).isoformat(
                timespec="milliseconds"
            ),
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as f:
            f.write(json.dumps(head.__dict__) + "\n")
        return head


def seal() -> Head | None:
    """Publish the log's current head. Returns it, or
    None if the log is empty."""
    entries = log.read()
    if not entries:
        return None
    last = entries[-1]
    return publish(last["seq"], last["hash"])
