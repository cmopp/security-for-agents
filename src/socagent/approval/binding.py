"""What an approval is about: one call, exactly.

An approval is not a boolean. It is a statement about
one call: this tool, these arguments, on this run. The
binding is a hash of the tool name and the arguments,
and the gate computes it twice, from the call it is
about to dispatch and from the arguments the approver
was shown, and dispatches only if the two agree
(docs/threat-model.md THREAT-8).

There is no stored binding. The first version of this
course kept one in a ledger column, and its gate
compared the call with that column, never with the
arguments the approver had read. A row that displayed
`ws-finance-14` while carrying the binding for
`ws-hr-07` was approved, and `ws-hr-07` was isolated.
Recomputing from the displayed arguments gives the
display and the authority one source.
"""
from __future__ import annotations

import hashlib
import json


def canonical_args(args: dict) -> str:
    """Arguments as one exact string: sorted keys, no
    incidental whitespace. Two equal calls give equal
    strings, so `{"a": 1, "b": 2}` and
    `{"b": 2, "a": 1}` bind alike. A value JSON cannot
    represent raises rather than being converted: a
    call whose arguments cannot be shown exactly cannot
    be approved exactly."""
    return json.dumps(
        args,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def binding(tool: str, args: dict) -> str:
    """The hash an approval is bound to. The tool name
    is part of it, so an approval for
    `open_ticket(...)` cannot match `isolate_host` with
    the same arguments."""
    text = f"{tool}\n{canonical_args(args)}"
    return hashlib.sha256(text.encode()).hexdigest()


def request_id_for(
    thread_id: str, tool: str, args: dict
) -> str:
    """A deterministic id for one call on one run.

    Deterministic because a resumed run re-executes the
    paused tool call from the top, and asks again. A
    random id would open a new request on every resume;
    this one finds the request already on record.

    The consequence: a later identical call on the same
    run maps to the same request, even after it was
    denied or spent. COURSE-PLAN.md §5 (Module 6,
    "owed") keeps that question open on purpose.
    """
    text = f"{thread_id}\n{binding(tool, args)}"
    digest = hashlib.sha256(text.encode()).hexdigest()
    return f"APR-{digest[:12]}"
