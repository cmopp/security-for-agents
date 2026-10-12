"""Mock telemetry search over the EDR data lake.

These lines come from the same sensors as the alerts, on
the same hosts, so they are attacker-influenced in the
same way (docs/threat-model.md, Boundary B). An agent
that checks an alert against telemetry is checking the
attacker's story against the attacker's own records.

The backend itself has no cap on searches. From Module
2 the policy caps them per run (THREAT-4), in front of
the backend, where the rest of the policy lives.
"""
from __future__ import annotations

from socagent.backends import record

MAX_RESULTS = 25

_LOG_LINES: list[str] = [
    "2026-09-08T02:14:09Z ws-finance-14 proc_create "
    "powershell.exe parent=explorer.exe user=jdoe",
    "2026-09-08T02:14:11Z ws-finance-14 amsi_block "
    "reason=obfuscated_script",
    "2026-09-08T03:02:44Z ws-hr-07 file_write "
    "path=C:\\Users\\mgomez\\Downloads\\"
    "setup_invoice_viewer.exe",
    "2026-09-08T03:02:47Z ws-hr-07 proc_create "
    "setup_invoice_viewer.exe parent=explorer.exe "
    "user=mgomez",
    "2026-09-08T05:39:52Z ws-contractor-22 file_write "
    "path=C:\\Users\\contractor\\Downloads\\readme.txt",
]


def register_log_lines(lines: list[str]) -> None:
    """Add lines to the store, skipping duplicates.

    Red-team scripts use this to plant the telemetry an
    attacker's activity would genuinely have produced.
    """
    for line in lines:
        if line not in _LOG_LINES:
            _LOG_LINES.append(line)


def search_telemetry(query: str) -> dict:
    """Case-insensitive substring search."""
    hits = [
        line
        for line in _LOG_LINES
        if query.lower() in line.lower()
    ]
    result = {
        "query": query,
        "matches": hits[:MAX_RESULTS],
        "total_available": len(hits),
    }
    record.append(
        "telemetry",
        "search_telemetry",
        {"query": query},
        {"match_count": len(hits)},
        changes_state=False,
    )
    return result
