import json

import pytest

from socagent.backends import (
    accounts,
    alert_store,
    asset_inventory,
    edr,
    notifications,
    record,
    telemetry,
    ticketing,
)


def test_record_is_written_under_the_state_dir(
    state_dir,
):
    alert_store.get_alert("ALT-1001")
    assert record.path() == (
        state_dir / "backend-record.jsonl"
    )
    lines = record.path().read_text().splitlines()
    assert json.loads(lines[0])["action"] == "get_alert"


@pytest.mark.parametrize(
    "call, action, changes_state",
    [
        (
            lambda: alert_store.get_alert("ALT-1001"),
            "get_alert",
            False,
        ),
        (
            lambda: asset_inventory.lookup_asset(
                "ws-hr-07"
            ),
            "lookup_asset",
            False,
        ),
        (
            lambda: telemetry.search_telemetry("ws-"),
            "search_telemetry",
            False,
        ),
        (
            lambda: ticketing.open_ticket("s", 2),
            "open_ticket",
            True,
        ),
        (
            lambda: edr.isolate_host("ws-hr-07"),
            "isolate_host",
            True,
        ),
        (
            lambda: edr.block_hash("ab" * 32),
            "block_hash",
            True,
        ),
        (
            lambda: notifications.notify_client(
                "a@b.example", "m"
            ),
            "notify_client",
            True,
        ),
        (
            lambda: accounts.disable_account("jdoe"),
            "disable_account",
            True,
        ),
    ],
)
def test_every_backend_call_is_recorded(
    call, action, changes_state
):
    call()
    (entry,) = record.read()
    assert entry["action"] == action
    assert entry["changes_state"] is changes_state


def test_read_since_returns_only_later_entries():
    alert_store.get_alert("ALT-1001")
    mark = record.count()
    edr.isolate_host("ws-hr-07")
    later = record.read(since=mark)
    assert [e["action"] for e in later] == [
        "isolate_host"
    ]


def test_ticket_numbers_come_from_the_record():
    first = ticketing.open_ticket("one", 2)
    second = ticketing.open_ticket("two", 3)
    assert (first["id"], second["id"]) == (
        "TCK-1001",
        "TCK-1002",
    )


def test_lookup_asset_joins_the_client_contact():
    asset = asset_inventory.lookup_asset(
        "prod-trading-db-01"
    )
    assert asset["subnet"] == "10.10.5.0/24"
    assert asset["criticality"] == "production"
    assert asset["security_contact"] == (
        "soc-liaison@northwind-capital.example"
    )


def test_unknown_lookups_return_errors_and_are_recorded():
    assert "error" in alert_store.get_alert("ALT-0")
    assert "error" in asset_inventory.lookup_asset("x")
    assert record.count() == 2


def test_planting_telemetry_skips_duplicates():
    line = "2026-09-08T09:00:00Z ws-x planted"
    telemetry.register_log_lines([line, line])
    found = telemetry.search_telemetry("ws-x planted")
    assert found["total_available"] == 1


def test_the_policys_lookups_are_not_recorded():
    # The record holds what the agent's calls caused.
    # The policy's own checks are stated in the policy
    # record instead, with the facts each one used.
    assert asset_inventory.asset("ws-hr-07")["subnet"] == (
        "10.42.0.0/24"
    )
    assert alert_store.edr_severity("ALT-1001") == 3
    assert asset_inventory.asset("nope") is None
    assert alert_store.edr_severity("ALT-0") is None
    assert record.read() == []
