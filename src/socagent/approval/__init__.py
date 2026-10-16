"""Module 3: human approval that holds across
processes.

- binding.py: what an approval is about, one call
  exactly.
- ledger.py: runs, approval requests and decisions,
  and the run's search count, in one SQLite file.
- gate.py: pauses an ask-tier call with interrupt()
  and verifies the approval on resume.
- identity.py: who may approve, and how far that
  check reaches.
- prompt.py: what the approver reads, trusted facts
  first.
- checkpoint.py: the checkpoint database, with a
  hardened deserializer.
- cli.py: the approver's command line.
"""
from socagent.approval.binding import (
    binding,
    canonical_args,
    request_id_for,
)
from socagent.approval.gate import (
    CHECKS,
    ApprovalGate,
    GateResult,
)
from socagent.approval.ledger import (
    Ledger,
    LedgerError,
    new_thread_id,
)

__all__ = [
    "CHECKS",
    "ApprovalGate",
    "GateResult",
    "Ledger",
    "LedgerError",
    "binding",
    "canonical_args",
    "new_thread_id",
    "request_id_for",
]
