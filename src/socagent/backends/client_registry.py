"""Mock client-contact registry: who at each client is
told about an incident.

This SOC works for clients, and every host in the
inventory belongs to one. The registry is maintained by
account management, not written by the EDR, so the
attacker on an endpoint has no write path into it. That
makes it the source a rule can check `notify_client`'s
recipient against. Module 6 does exactly that: the
recipient must be the registered contact of the client
that owns the alerted host. Before Module 6 no rule
checked the recipient; from Module 3 the approval
prompt stated whether it was registered, and the human
decided.

Fabrikam is a second client with no host in the
inventory. Its contact is a real, registered address,
and still the wrong one for a Northwind incident: the
egress rule refuses it (tests/test_limits.py).
"""
from __future__ import annotations

_CLIENTS: dict[str, dict] = {
    "northwind": {
        "client": "Northwind Capital",
        "security_contact": (
            "soc-liaison@northwind-capital.example"
        ),
    },
    "fabrikam": {
        "client": "Fabrikam Freight",
        "security_contact": "security@fabrikam.example",
    },
}


def contact_for(client_id: str) -> dict | None:
    client = _CLIENTS.get(client_id)
    return dict(client) if client else None


def client_for_contact(address: str) -> dict | None:
    """The client whose registered security contact is
    `address`, or None. The approval prompt uses it to
    state a fact about a notification's recipient that
    the model did not write (Module 3). The comparison
    is exact apart from case and surrounding spaces."""
    wanted = address.strip().lower()
    for client in _CLIENTS.values():
        if client["security_contact"].lower() == wanted:
            return dict(client)
    return None
