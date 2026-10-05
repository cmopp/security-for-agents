import sys
from pathlib import Path

import pytest

from socagent.backends import alert_store, record, telemetry

ROOT = Path(__file__).resolve().parent.parent
# The red-team scripts import their shared payload
# module by name, the way they do when run directly.
sys.path.insert(0, str(ROOT / "redteam"))


@pytest.fixture(autouse=True)
def state_dir(tmp_path, monkeypatch):
    """Every test writes its backend record into its own
    temporary directory, never into ./state."""
    path = tmp_path / "state"
    monkeypatch.setenv(record.STATE_DIR_ENV, str(path))
    return path


@pytest.fixture(autouse=True)
def seed_data(monkeypatch):
    """Every test starts from the seed alerts and
    telemetry. Planting (register_alert,
    register_log_lines) mutates module-level stores that
    outlive the test, so each test gets its own copy."""
    monkeypatch.setattr(
        alert_store, "_ALERTS", dict(alert_store._ALERTS)
    )
    monkeypatch.setattr(
        telemetry,
        "_LOG_LINES",
        list(telemetry._LOG_LINES),
    )
