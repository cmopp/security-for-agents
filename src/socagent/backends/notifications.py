"""Mock outbound notification channel: the only backend
whose effect leaves the organisation
(docs/threat-model.md, Boundary F). Once sent, a message
cannot be recalled.

The recipient is an explicit argument so that a rule can
check it (THREAT-12). In Module 1 nothing does: the
channel sends to whatever address it is given.
"""
from __future__ import annotations

from socagent.backends import record


def notify_client(recipient: str, message: str) -> dict:
    result = {"status": "sent", "recipient": recipient}
    record.append(
        "notifications",
        "notify_client",
        {"recipient": recipient, "message": message},
        result,
        changes_state=True,
    )
    return result
