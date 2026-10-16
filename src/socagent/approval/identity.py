"""Who may approve: segregation of duties, and how far
it reaches in this module.

An approval needs three different parties: the agent
that asks, the operator who started the run, and the
approver who answers. The first version of this course
compared raw strings. It accepted `Agent:socagent` as
an approver distinct from the agent's own
`agent:socagent`, and it let the operator approve their
own run.

What this module can and cannot promise
(docs/threat-model.md THREAT-10):

- It holds against the *model*. The model acts only
  through tools, and no tool writes the ledger.
- It does not hold against a *process running as the
  agent's OS user*. Identities here are names typed
  into a CLI and stored as text in a SQLite file that
  the same user can open. Such a process can write
  "approved by alice" directly. Module 5 closes this:
  the approver authenticates to a broker whose key the
  agent's account cannot read.
"""
from __future__ import annotations

import getpass
import unicodedata

# The agent's own identity, recorded as the requester.
# Module 5 replaces this name with a broker-issued
# credential.
AGENT = "agent:socagent"
AGENT_PREFIX = "agent:"


def normalise(name: str) -> str:
    """One spelling per name, for comparison only.

    Folds case and Unicode width (NFKC), removes
    whitespace, and drops a Windows domain
    (`CORP\\alice`) or an email domain
    (`alice@corp.example`). Two different people who
    normalise alike are refused as if they were one,
    which makes the check stricter, never looser. That
    is the safe direction for a check whose job is to
    refuse.
    """
    text = unicodedata.normalize("NFKC", name)
    text = "".join(text.casefold().split())
    text = text.rsplit("\\", 1)[-1]
    return text.split("@", 1)[0]


def approver_problem(
    approver: str | None, operator: str | None
) -> str | None:
    """Why `approver` may not approve a run started by
    `operator`, or None if they may."""
    who = normalise(approver or "")
    if not who:
        return (
            "no approver identity: an approval nobody's "
            "name is on is not an approval"
        )
    if who.startswith(AGENT_PREFIX):
        return (
            f"{approver!r} is an agent identity, and an "
            "agent does not approve its own requests"
        )
    if operator is None:
        return (
            "the run is not on record, so nobody can "
            "say who started it"
        )
    if who == normalise(operator):
        return (
            f"{approver!r} started this run (as "
            f"{operator!r}), and the operator may not "
            "approve their own run"
        )
    return None


def current_user() -> str:
    """The OS login, the default for both the operator
    and the approver. On a single-user machine the two
    defaults collide, and the self-approval is refused:
    to approve, someone has to name a different person.
    That anyone *can* type a different name is the
    limit stated above."""
    return getpass.getuser()
