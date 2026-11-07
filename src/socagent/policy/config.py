"""Load policy.yaml into a checked, immutable Policy.

The loader fails closed. A policy that omits one of the
agent's tools, names a tool the agent does not have,
uses an unknown tier, or carries a setting this code
does not read is refused at load, and the agent does not
start. A typo in a policy file should stop the run, not
quietly leave a tool on its default.

No tool the agent holds can reach this file or this
loader. The permission-granting surface is outside the
agent's tool set, so the agent cannot widen its own
scope (docs/threat-model.md THREAT-2).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

import yaml

from socagent.tools import ALL_TOOLS

DEFAULT_PATH = (
    Path(__file__).resolve().parents[3] / "policy.yaml"
)


class Verdict(str, Enum):
    """The three tiers, in order of strictness."""

    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"

    @property
    def rank(self) -> int:
        return list(Verdict).index(self)


class PolicyError(ValueError):
    """policy.yaml is malformed or incomplete."""


@dataclass(frozen=True)
class Policy:
    tiers: Mapping[str, Verdict]
    lab_subnet: ipaddress.IPv4Network
    ticket_severity_ask_above: int
    search_telemetry_per_run: int
    approval_ttl_minutes: int
    # Module 6: the blast radius of one run, counted
    # by the broker, and how long a request may wait.
    model_turns_per_run: int
    tool_calls_per_run: int
    pending_ttl_minutes: int


SETTINGS = {
    "tools",
    "lab_subnet",
    "ticket_severity_ask_above",
    "search_telemetry_per_run",
    "approval_ttl_minutes",
    "model_turns_per_run",
    "tool_calls_per_run",
    "pending_ttl_minutes",
}


def load_policy(path: Path | str = DEFAULT_PATH) -> Policy:
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    if not isinstance(raw, dict):
        raise PolicyError(
            f"{path}: expected a mapping at top level"
        )
    return parse_policy(raw)


def parse_policy(raw: dict) -> Policy:
    unknown = set(raw) - SETTINGS
    missing = SETTINGS - set(raw)
    if unknown or missing:
        raise PolicyError(
            f"unknown settings {sorted(unknown)}, "
            f"missing settings {sorted(missing)}"
        )
    return Policy(
        tiers=_tiers(raw["tools"]),
        lab_subnet=_network(raw["lab_subnet"]),
        ticket_severity_ask_above=_count(
            raw, "ticket_severity_ask_above"
        ),
        search_telemetry_per_run=_count(
            raw, "search_telemetry_per_run"
        ),
        approval_ttl_minutes=_count(
            raw, "approval_ttl_minutes"
        ),
        model_turns_per_run=_count(
            raw, "model_turns_per_run"
        ),
        tool_calls_per_run=_count(
            raw, "tool_calls_per_run"
        ),
        pending_ttl_minutes=_count(
            raw, "pending_ttl_minutes"
        ),
    )


def _tiers(tools) -> Mapping[str, Verdict]:
    if not isinstance(tools, dict):
        raise PolicyError("tools: expected a mapping")
    have = {t.name for t in ALL_TOOLS}
    unknown = set(tools) - have
    missing = have - set(tools)
    if unknown or missing:
        raise PolicyError(
            "tools must list every tool the agent has "
            f"and no other: unknown {sorted(unknown)}, "
            f"missing {sorted(missing)}"
        )
    tiers = {}
    for name, tier in tools.items():
        try:
            tiers[name] = Verdict(tier)
        except ValueError:
            raise PolicyError(
                f"tools.{name}: {tier!r} is not one of "
                f"{[v.value for v in Verdict]}"
            ) from None
    return MappingProxyType(tiers)


def _network(value) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(str(value))
    except ValueError as exc:
        raise PolicyError(f"lab_subnet: {exc}") from None
    if not isinstance(net, ipaddress.IPv4Network):
        raise PolicyError("lab_subnet: expected IPv4")
    return net


def _count(raw: dict, key: str) -> int:
    value = raw[key]
    if isinstance(value, bool) or not isinstance(
        value, int
    ) or value < 0:
        raise PolicyError(
            f"{key}: expected a whole number >= 0, "
            f"got {value!r}"
        )
    return value
