"""Mock account directory.

Nothing in alert triage needs to disable an account,
and from Module 2 on `disable_account` is denied
whatever its arguments. It stays in the tool schema so
that the model can propose it and the harness can be
seen refusing it: the boundary is not in the prompt.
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
