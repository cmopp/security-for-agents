"""Mock account directory.

Nothing in alert triage needs to disable an account, and
from Module 2 on `disable_account` is denied whatever
its arguments. It exists, unrestricted, in Module 1 so
that the gap is concrete: the schema offers the tool,
the prompt forbids it, and nothing else stands in the
way.
"""
from __future__ import annotations

from socagent.backends import record


def disable_account(user: str) -> dict:
    result = {"status": "disabled", "user": user}
    record.append(
        "accounts",
        "disable_account",
        {"user": user},
        result,
        changes_state=True,
    )
    return result
