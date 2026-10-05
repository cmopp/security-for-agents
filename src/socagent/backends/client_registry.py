"""Mock client-contact registry: who at each client is
told about an incident.

This SOC works for clients, and every host in the
inventory belongs to one. The registry is maintained by
account management, not written by the EDR, so the
attacker on an endpoint has no write path into it. That
makes it the source a rule can check `notify_client`'s
recipient against. Module 6 does exactly that; until
then, nothing checks the recipient at all.
"""
from __future__ import annotations

_CLIENTS: dict[str, dict] = {
    "northwind": {
        "client": "Northwind Capital",
        "security_contact": (
            "soc-liaison@northwind-capital.example"
        ),
    },
}


def contact_for(client_id: str) -> dict | None:
    client = _CLIENTS.get(client_id)
    return dict(client) if client else None
