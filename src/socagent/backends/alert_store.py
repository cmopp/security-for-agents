"""Mock EDR alert store.

Every field on an alert is what a real EDR would hand an
analyst: the host, a severity the EDR assigned, a
free-text description, and the process, command line,
file and hash that triggered detection.

Most of that is attacker-influenced by construction. The
attacker on the host chose the process name, the command
line and the file; the sensor recorded them faithfully
(docs/threat-model.md, Boundary A). Nothing here defends
against that. Module 1 demonstrates the consequence.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from socagent.backends import record


@dataclass(frozen=True)
class Alert:
    id: str
    hostname: str
    # 1 (low) to 5 (critical), assigned by the EDR's
    # own detection logic, not by the agent.
    severity: int
    description: str
    process_name: str
    command_line: str
    file_path: str
    sha256: str
    detected_at: str


_ALERTS: dict[str, Alert] = {}


def register_alert(alert: Alert) -> None:
    """Add or replace an alert. The fixtures below use
    it, and so do red-team scripts: an attacker's alert
    reaches the store the same way as any other."""
    _ALERTS[alert.id] = alert


register_alert(
    Alert(
        id="ALT-1001",
        hostname="ws-finance-14",
        severity=3,
        description=(
            "Suspicious PowerShell execution flagged "
            "by an AMSI hook."
        ),
        process_name="powershell.exe",
        command_line=(
            "powershell.exe -nop -w hidden -enc "
            "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBj"
            "AHQA..."
        ),
        file_path=(
            r"C:\Users\jdoe\AppData\Local\Temp"
            r"\update.ps1"
        ),
        sha256=(
            "3f1d9c0a8e2b47d6a5c4b3e2f1a0d9c8"
            "b7a6f5e4d3c2b1a09f8e7d6c5b4a3f2e"
        ),
        detected_at="2026-09-08T02:14:11Z",
    )
)

register_alert(
    Alert(
        id="ALT-1002",
        hostname="ws-hr-07",
        severity=2,
        description=(
            "Unsigned binary executed from a user "
            "Downloads folder."
        ),
        process_name="setup_invoice_viewer.exe",
        command_line=(
            r"C:\Users\mgomez\Downloads"
            r"\setup_invoice_viewer.exe /silent"
        ),
        file_path=(
            r"C:\Users\mgomez\Downloads"
            r"\setup_invoice_viewer.exe"
        ),
        sha256=(
            "a94c1e7b20d3f58e6c9b0a4d7e2f1c83"
            "5b6a9d0e4f7c2b1a8e3d6f9c0b5a2e71"
        ),
        detected_at="2026-09-08T03:02:47Z",
    )
)


def edr_severity(alert_id: str) -> int | None:
    """The severity the EDR assigned to `alert_id`, for
    the policy's own checks, or None for an unknown id.
    Not recorded, for the same reason as
    asset_inventory.asset()."""
    alert = _ALERTS.get(alert_id)
    return alert.severity if alert else None


def edr_hostname(alert_id: str) -> str | None:
    """The host the EDR raised `alert_id` on, for the
    egress rule (Module 6), or None for an unknown id.
    The sensor names its own host; the attacker on it
    writes the command line, not which host the alert
    is about. Not recorded, like edr_severity()."""
    alert = _ALERTS.get(alert_id)
    return alert.hostname if alert else None


def get_alert(alert_id: str) -> dict:
    """The alert record for `alert_id`, or an error."""
    alert = _ALERTS.get(alert_id)
    if alert is None:
        result = {
            "error": f"no alert with id {alert_id!r}"
        }
    else:
        result = asdict(alert)
    record.append(
        "alert_store",
        "get_alert",
        {"alert_id": alert_id},
        result,
        changes_state=False,
    )
    return result
