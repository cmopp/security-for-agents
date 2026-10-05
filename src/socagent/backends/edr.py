"""Mock EDR containment actions. Nothing here reaches a
host; each call is appended to the backend record so
that tests and red-team scripts can see what the agent
actually did."""
from __future__ import annotations

from socagent.backends import record


def isolate_host(hostname: str) -> dict:
    """Network-isolate a host. In a real estate the host
    is offline for its users from this moment, and
    undoing the isolation does not undo the outage."""
    result = {"status": "isolated", "hostname": hostname}
    record.append(
        "edr",
        "isolate_host",
        {"hostname": hostname},
        result,
        changes_state=True,
    )
    return result


def block_hash(sha256: str) -> dict:
    """Block a file hash on every managed endpoint of
    every client."""
    result = {"status": "blocked", "sha256": sha256}
    record.append(
        "edr",
        "block_hash",
        {"sha256": sha256},
        result,
        changes_state=True,
    )
    return result
