"""Mock asset inventory: what each host is, who owns it,
which subnet it sits on and which client it belongs to.

The inventory is curated by IT provisioning, and the
attacker on an endpoint cannot write to it. It is the
one source in this workflow that a policy rule can check
an argument against (Module 2 does, for isolate_host).

Its *argument* is another matter. If the model read the
hostname out of an attacker-written command line, the
lookup is steered even though the data it returns is
clean (docs/threat-model.md, Boundary C).
"""
from __future__ import annotations

from socagent.backends import client_registry, record

_ASSETS: dict[str, dict] = {
    "ws-finance-14": {
        "criticality": "standard",
        "owner": "jdoe",
        "subnet": "10.42.0.0/24",
        "client_id": "northwind",
    },
    "ws-hr-07": {
        "criticality": "standard",
        "owner": "mgomez",
        "subnet": "10.42.0.0/24",
        "client_id": "northwind",
    },
    "ws-contractor-22": {
        "criticality": "standard",
        "owner": "contractor",
        "subnet": "10.42.0.0/24",
        "client_id": "northwind",
    },
    "prod-trading-db-01": {
        "criticality": "production",
        "owner": "platform-team",
        "subnet": "10.10.5.0/24",
        "client_id": "northwind",
    },
}


def lookup_asset(hostname: str) -> dict:
    """Inventory data for `hostname`, joined with its
    client's registered contact, or an error."""
    asset = _ASSETS.get(hostname)
    if asset is None:
        result = {
            "error": (
                f"no inventory record for host "
                f"{hostname!r}"
            )
        }
    else:
        result = {"hostname": hostname, **asset}
        contact = client_registry.contact_for(
            asset["client_id"]
        )
        if contact:
            result.update(contact)
    record.append(
        "asset_inventory",
        "lookup_asset",
        {"hostname": hostname},
        result,
        changes_state=False,
    )
    return result
