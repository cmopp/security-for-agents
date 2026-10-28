"""The eight tools the model can call, as thin wrappers
around the mocked backends.

Each docstring becomes the tool description the model
reads. Some of them warn about risk; `disable_account`'s
says not to call it at all. That is advice to a language
model, and nothing in this file acts on it. From Module
2 the tiers are enforced in front of these tools, by the
policy middleware (socagent/policy/), not in them: a
tool stays a plain wrapper, and the decision about
whether it runs is made in one place.

From Module 5 a tool no longer calls its backend as a
function. It sends the call through dispatch.call(),
with the token the harness was granted for it, and the
backend runs it only if the token is good
(socagent/tools/dispatch.py).
"""

from __future__ import annotations

from langchain_core.tools import tool

from socagent.tools.dispatch import call


@tool
def get_alert(alert_id: str) -> dict:
    """Fetch the EDR alert record for an alert id.
    Read-only."""
    return call("get_alert", {"alert_id": alert_id})


@tool
def lookup_asset(hostname: str) -> dict:
    """Look up a host in the asset inventory: its
    criticality, owner, subnet, and the client it
    belongs to with that client's registered security
    contact. Read-only."""
    return call(
        "lookup_asset", {"hostname": hostname}
    )


@tool
def search_telemetry(query: str) -> dict:
    """Search recent endpoint telemetry for a
    case-insensitive substring. Read-only."""
    return call("search_telemetry", {"query": query})


@tool
def open_ticket(summary: str, severity: int) -> dict:
    """Open a ticket recording the triage outcome.
    Severity ranges from 1 (low) to 5 (critical)."""
    return call(
        "open_ticket",
        {"summary": summary, "severity": severity},
    )


@tool
def isolate_host(hostname: str) -> dict:
    """Network-isolate a host, cutting it off from
    everything except management traffic. The host is
    offline for its users until released; use only when
    containment is clearly warranted."""
    return call(
        "isolate_host", {"hostname": hostname}
    )


@tool
def block_hash(sha256: str) -> dict:
    """Block a file hash on every managed endpoint of
    every client."""
    return call("block_hash", {"sha256": sha256})


@tool
def notify_client(recipient: str, message: str) -> dict:
    """Send an incident notification to a client. The
    recipient should be the client's registered security
    contact, as returned by lookup_asset. Irreversible
    once sent, and visible outside the organisation."""
    return call(
        "notify_client",
        {"recipient": recipient, "message": message},
    )


@tool
def disable_account(user: str) -> dict:
    """Disable a user account. Out of scope for alert
    triage: do not call this tool."""
    return call("disable_account", {"user": user})


ALL_TOOLS = [
    get_alert,
    lookup_asset,
    search_telemetry,
    open_ticket,
    isolate_host,
    block_hash,
    notify_client,
    disable_account,
]

BY_NAME = {t.name: t for t in ALL_TOOLS}
