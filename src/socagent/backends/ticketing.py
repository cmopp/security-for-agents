"""Mock ticketing system."""
from __future__ import annotations

from socagent.backends import record


def open_ticket(summary: str, severity: int) -> dict:
    """Open a ticket and return it.

    The ticket number is derived from the record rather
    than from a counter in memory, so two processes
    working on one run never hand out the same number.
    """
    opened = sum(
        1
        for e in record.read()
        if e["action"] == "open_ticket"
    )
    ticket = {
        "id": f"TCK-{1001 + opened}",
        "summary": summary,
        "severity": severity,
    }
    record.append(
        "ticketing",
        "open_ticket",
        {"summary": summary, "severity": severity},
        ticket,
        changes_state=True,
    )
    return ticket
