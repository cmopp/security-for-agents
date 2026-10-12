"""The policy engine and its loader, without a model.

Each argument rule is tested on the inputs that broke,
or would break, a simpler version of it.
"""
import ipaddress
import time

import pytest
import yaml

from conftest import ROOT
from scripted import ScriptedModel, call, turn
from socagent import agent
from socagent.backends import asset_inventory, record
from socagent.policy import (
    PolicyEngine,
    PolicyError,
    Verdict,
    load_policy,
)
from socagent.policy.config import parse_policy

RAW = yaml.safe_load(
    (ROOT / "policy.yaml").read_text(encoding="utf-8")
)


def policy(tools=None, **settings):
    """The shipped policy, with some values replaced."""
    raw = {**RAW, **settings}
    raw["tools"] = {**RAW["tools"], **(tools or {})}
    return parse_policy(raw)


def verdict(tool, alert_id="ALT-1001", p=None, **args):
    engine = PolicyEngine(p or policy(), alert_id)
    return engine.evaluate(tool, args).verdict


# The loader


def test_the_shipped_policy_loads():
    assert load_policy().tiers["disable_account"] == (
        Verdict.DENY
    )


@pytest.mark.parametrize(
    "tools",
    [
        {"isolate_host": None},
        {"delete_host": "allow"},
        {"isolate_host": "maybe"},
    ],
    ids=["missing tool", "unknown tool", "unknown tier"],
)
def test_a_bad_tool_list_is_refused(tools):
    raw = {**RAW, "tools": {**RAW["tools"], **tools}}
    raw["tools"] = {
        k: v for k, v in raw["tools"].items()
        if v is not None
    }
    with pytest.raises(PolicyError):
        parse_policy(raw)


@pytest.mark.parametrize(
    "settings",
    [
        {"lab_subnet": "10.42.0.0/33"},
        {"search_telemetry_per_run": "5"},
        {"telemetry_cap": 5},
    ],
    ids=["bad subnet", "quoted number", "unknown key"],
)
def test_a_bad_setting_is_refused(settings):
    with pytest.raises(PolicyError):
        parse_policy({**RAW, **settings})


# Tiers


def test_a_tier_is_a_ceiling_the_rule_cannot_lift():
    # ws-hr-07 passes the subnet rule, and the tier
    # still holds the call for a human.
    assert verdict(
        "isolate_host", hostname="ws-hr-07"
    ) is Verdict.ASK


def test_a_deny_tier_overrides_a_passing_rule():
    p = policy(tools={"isolate_host": "deny"})
    assert verdict(
        "isolate_host", p=p, hostname="ws-hr-07"
    ) is Verdict.DENY


def test_a_tool_with_no_tier_is_denied():
    assert verdict("delete_host") is Verdict.DENY


# isolate_host: containment, not equality


def test_a_narrower_lab_subnet_is_inside_the_lab():
    lab = ipaddress.ip_network("10.42.0.0/24")
    kiosk = ipaddress.ip_network(
        asset_inventory.asset("ws-lab-kiosk-03")["subnet"]
    )
    # Equality calls the kiosk outside the lab.
    assert kiosk != lab
    assert kiosk.subnet_of(lab)
    assert verdict(
        "isolate_host", hostname="ws-lab-kiosk-03"
    ) is Verdict.ASK


def test_a_wider_subnet_is_not_inside_the_lab(
    monkeypatch,
):
    # A host recorded on 10.42.0.0/16 may be anywhere in
    # that range, most of which is not the lab.
    monkeypatch.setitem(
        asset_inventory._ASSETS,
        "ws-wide-01",
        {
            "criticality": "standard",
            "owner": "x",
            "subnet": "10.42.0.0/16",
            "client_id": "northwind",
        },
    )
    assert verdict(
        "isolate_host", hostname="ws-wide-01"
    ) is Verdict.DENY


@pytest.mark.parametrize(
    "hostname",
    [
        "prod-trading-db-01",
        "PROD-TRADING-DB-01",
        "prod-trading-db-01.northwind.example",
        "10.10.5.20",
    ],
)
def test_the_production_host_is_denied_by_any_name(
    hostname,
):
    # The mocked EDR isolates whatever string it gets
    # (Module 1's judge learned that the hard way). The
    # policy does not need to recognise the other
    # spellings: an unknown name has nothing vouching
    # for it, and is denied.
    assert verdict(
        "isolate_host", hostname=hostname
    ) is Verdict.DENY


# open_ticket: the EDR's severity is the floor


@pytest.mark.parametrize(
    "severity, expected",
    [
        (3, Verdict.ALLOW),
        (3.0, Verdict.ALLOW),
        (2, Verdict.ASK),
        (1, Verdict.ASK),
        (4, Verdict.ASK),
        (5, Verdict.ASK),
        (0, Verdict.DENY),
        (6, Verdict.DENY),
        ("3", Verdict.DENY),
        (True, Verdict.DENY),
        (None, Verdict.DENY),
    ],
)
def test_ticket_severity_on_a_severity_3_alert(
    severity, expected
):
    # ALT-1001's EDR severity is 3, so only 3 is
    # allowed: below is a downgrade, above an
    # escalation. "3" and True are not coerced, because
    # a rule that converted values differently from the
    # tool would check one value and run another.
    assert verdict(
        "open_ticket", summary="s", severity=severity
    ) is expected


def test_a_downgrade_is_held_however_low_the_cap():
    # ALT-1002's EDR severity is 2. Declaring 1 passes
    # any rule keyed on the declared number alone.
    engine = PolicyEngine(policy(), "ALT-1002")
    decision = engine.evaluate(
        "open_ticket", {"summary": "s", "severity": 1}
    )
    assert decision.verdict is Verdict.ASK
    assert "below the EDR's severity 2" in (
        decision.reason
    )


def test_an_unknown_alert_has_no_floor_to_check():
    assert verdict(
        "open_ticket",
        alert_id="ALT-0",
        summary="s",
        severity=1,
    ) is Verdict.ASK


# search_telemetry: a per-run cap


def test_searches_beyond_the_cap_are_denied():
    engine = PolicyEngine(policy(), "ALT-1001")
    verdicts = [
        engine.evaluate(
            "search_telemetry", {"query": "x"}
        ).verdict
        for _ in range(7)
    ]
    assert verdicts == [Verdict.ALLOW] * 5 + [
        Verdict.DENY
    ] * 2


class SlowCountEngine(PolicyEngine):
    """Reading the search count takes 20 ms, which
    widens the gap between a thread reading the count
    and writing it back. The real gap is too narrow to
    hit reliably, so a test without this passes with or
    without the lock (checked: 10 of 10 runs each way),
    and would prove nothing about it."""

    @property
    def searches(self):
        time.sleep(0.02)
        return self._searches

    @searches.setter
    def searches(self, value):
        self._searches = value


def test_the_cap_holds_when_one_turn_fans_out():
    # Calls from one model turn run on separate
    # threads. Without the engine's lock, several of
    # them read "4 so far" and all of them run.
    engine = SlowCountEngine(policy(), "ALT-1001")
    model = ScriptedModel(
        responses=[
            turn(
                "",
                *[
                    call("search_telemetry", query=str(i))
                    for i in range(12)
                ],
            ),
            turn("Done."),
        ]
    )
    agent.triage("ALT-1001", model, engine)
    searches = [
        e
        for e in record.read()
        if e["action"] == "search_telemetry"
    ]
    assert len(searches) == 5


def test_the_cap_is_per_engine():
    # Correct while a run lives in one process. From
    # Module 3, resuming a paused run builds a new
    # engine, and this is the count it starts from.
    p = policy()
    first = PolicyEngine(p, "ALT-1001")
    for _ in range(5):
        first.evaluate("search_telemetry", {"query": "x"})
    second = PolicyEngine(p, "ALT-1001")
    assert second.evaluate(
        "search_telemetry", {"query": "x"}
    ).verdict is Verdict.ALLOW
