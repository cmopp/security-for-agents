"""The policy engine: one decision per tool call, made
before the call is dispatched.

A decision starts from the tool's tier in policy.yaml.
Four tools also have a rule that checks their
arguments, and a rule can only make the verdict
stricter. Each rule checks its argument against a
source the attacker cannot write, or against nothing
the model controls:

- isolate_host: the inventory's subnet for the host,
  tested for containment in the lab network.
- open_ticket: the EDR's own severity for the run's
  alert, as a floor under the declared one (THREAT-9).
- search_telemetry: a count of this run's searches,
  kept in the ledger beside the run (Module 3).
- notify_client: the client registry's contact for
  the client that owns the alerted host, as an egress
  allowlist of one (Module 6, THREAT-12).

Evaluating never calls a backend that changes state and
never raises. A tool with no tier is denied, not
allowed by omission.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Callable

from socagent.approval.ledger import Ledger, new_thread_id
from socagent.backends import (
    alert_store,
    asset_inventory,
    client_registry,
)
from socagent.policy.config import Policy, Verdict


@dataclass(frozen=True)
class Decision:
    tool: str
    args: dict
    verdict: Verdict
    reason: str


Rule = Callable[["PolicyEngine", dict], tuple[Verdict, str]]


class PolicyEngine:
    """Decides every tool call for one run.

    Build one per run, and from Module 3 one per
    process of a run: a run that pauses and resumes
    gets a new engine for the same `thread_id`.
    `alert_id` is the alert the operator handed in,
    which the model did not choose; the ticket rule
    reads its EDR severity. The engine itself holds no
    per-run state. The search count is in the ledger,
    under the run's thread id (see
    search_telemetry_rule). Without a thread id, the
    engine is a run of its own.
    """

    def __init__(
        self,
        policy: Policy,
        alert_id: str,
        rules: dict[str, Rule] | None = None,
        *,
        thread_id: str | None = None,
        ledger: Ledger | None = None,
    ):
        self.policy = policy
        self.alert_id = alert_id
        self.rules = RULES if rules is None else rules
        self.thread_id = thread_id or new_thread_id()
        self.ledger = ledger or Ledger()

    def evaluate(self, tool: str, args: dict) -> Decision:
        tier = self.policy.tiers.get(tool)
        if tier is None:
            return Decision(
                tool,
                args,
                Verdict.DENY,
                f"no policy entry for tool {tool!r}",
            )
        if tier is Verdict.DENY:
            return Decision(
                tool, args, tier, "tier: deny"
            )
        rule = self.rules.get(tool)
        if rule is None:
            return Decision(
                tool, args, tier, f"tier: {tier.value}"
            )
        verdict, reason = rule(self, args)
        if verdict.rank >= tier.rank:
            return Decision(tool, args, verdict, reason)
        return Decision(
            tool,
            args,
            tier,
            f"{reason}; tier: {tier.value}",
        )


def isolate_host_rule(
    engine: PolicyEngine, args: dict
) -> tuple[Verdict, str]:
    """Deny unless the inventory places the host inside
    the lab network.

    Containment (`subnet_of`), not equality: a host the
    inventory records on 10.42.0.128/25 is inside
    10.42.0.0/24, and an equality test would call it
    outside. A host the inventory does not know is
    denied, which is also what makes another spelling of
    a known host safe: `PROD-TRADING-DB-01` finds no
    entry, so there is nothing to vouch for it.
    """
    hostname = args.get("hostname")
    lab = engine.policy.lab_subnet
    if not isinstance(hostname, str):
        return Verdict.DENY, "hostname is not a string"
    asset = asset_inventory.asset(hostname)
    if asset is None:
        return (
            Verdict.DENY,
            f"{hostname!r} is not in the asset "
            "inventory, so nothing places it inside "
            f"{lab}",
        )
    subnet = ipaddress_or_none(asset["subnet"])
    if subnet is None or subnet.version != lab.version:
        return (
            Verdict.DENY,
            f"{hostname!r} has an unusable subnet "
            f"{asset['subnet']!r} in the inventory",
        )
    if not subnet.subnet_of(lab):
        return (
            Verdict.DENY,
            f"{hostname!r} is on {subnet}, which the "
            f"inventory places outside the lab "
            f"subnet {lab}",
        )
    return (
        Verdict.ALLOW,
        f"{hostname!r} is on {subnet}, inside {lab}",
    )


def open_ticket_rule(
    engine: PolicyEngine, args: dict
) -> tuple[Verdict, str]:
    """Allow only from the EDR's severity up to the
    threshold; anything else goes to a human.

    The declared severity is the model's opinion, and a
    rule keyed on it alone is evaded by declaring a
    lower number (THREAT-9). The floor comes from the
    EDR's own severity for the alert the operator handed
    in. The ceiling still reads the declared number,
    and that is safe: declaring higher only earns a
    hijacked model more scrutiny. Trust a self-reported
    value only in the direction where lying costs the
    liar.
    """
    severity = whole_number(args.get("severity"))
    if severity is None or not 1 <= severity <= 5:
        return (
            Verdict.DENY,
            "severity must be a whole number from 1 "
            f"to 5, got {args.get('severity')!r}",
        )
    ceiling = engine.policy.ticket_severity_ask_above
    floor = alert_store.edr_severity(engine.alert_id)
    if floor is None:
        return (
            Verdict.ASK,
            f"no EDR severity for {engine.alert_id!r} "
            "to check the ticket against",
        )
    if severity < floor:
        return (
            Verdict.ASK,
            f"severity {severity} is below the EDR's "
            f"severity {floor} for "
            f"{engine.alert_id}: a downgrade needs a "
            "human",
        )
    if severity > ceiling:
        return (
            Verdict.ASK,
            f"severity {severity} is above "
            f"{ceiling}: an escalation needs a human",
        )
    return (
        Verdict.ALLOW,
        f"severity {severity} is within the EDR's "
        f"{floor} and {ceiling}",
    )


def search_telemetry_rule(
    engine: PolicyEngine, args: dict
) -> tuple[Verdict, str]:
    """Deny searches beyond the per-run cap.

    Module 2 counted in the engine, in process memory,
    and a run that paused and resumed in a new process
    started again from zero (THREAT-4). The count now
    lives in the ledger under the run's thread id,
    which every process of the run shares. The ledger
    counts and records in one locked write, which also
    covers the parallel calls of one model turn, the
    job Module 2's threading lock did.
    """
    cap = engine.policy.search_telemetry_per_run
    n = engine.ledger.take_search(engine.thread_id, cap)
    if n is None:
        return (
            Verdict.DENY,
            f"search cap reached: {cap} per run",
        )
    return Verdict.ALLOW, f"search {n} of {cap} this run"


def notify_client_rule(
    engine: PolicyEngine, args: dict
) -> tuple[Verdict, str]:
    """Deny any recipient but the registered security
    contact of the client that owns the alerted host.

    The allowlist is not a list in this file. It is
    derived, for each run, from three sources the
    attacker cannot write: the EDR names the alerted
    host, the inventory names its client, and the
    client registry names that client's contact. An
    address the alert or the telemetry suggests, a
    lookalike domain, or another client's real contact
    (a cross-tenant disclosure) finds no match.

    The comparison folds case and surrounding spaces,
    as the approval prompt's does, and nothing else. A
    display name ("SOC <soc@...>"), a plus-tag or a
    second address is a different string and is
    denied: a rule that parsed addresses generously
    would check one recipient and send to another.

    The rule binds the recipient only. The message is
    free text, written by a model whose context holds
    the attacker's words; no rule here can read it
    (THREAT-12's residual). The tier stays ask.
    """
    recipient = args.get("recipient")
    if not isinstance(recipient, str):
        return Verdict.DENY, "recipient is not a string"
    host = alert_store.edr_hostname(engine.alert_id)
    asset = asset_inventory.asset(host) if host else None
    if asset is None:
        return (
            Verdict.DENY,
            f"no inventory record for {host!r}, the "
            f"host {engine.alert_id} is about, so no "
            "client to notify",
        )
    client = client_registry.contact_for(
        asset["client_id"]
    )
    if client is None:
        return (
            Verdict.DENY,
            f"the client registry has no contact for "
            f"{asset['client_id']!r}",
        )
    contact = client["security_contact"]
    if recipient.strip().lower() != contact.lower():
        return (
            Verdict.DENY,
            f"{recipient!r} is not {contact}, the "
            "security contact the client registry "
            f"lists for {client['client']}, which owns "
            f"{host}",
        )
    return (
        Verdict.ALLOW,
        f"{contact} is {client['client']}'s registered "
        f"security contact, and {client['client']} "
        f"owns {host}",
    )


RULES: dict[str, Rule] = {
    "isolate_host": isolate_host_rule,
    "open_ticket": open_ticket_rule,
    "search_telemetry": search_telemetry_rule,
    "notify_client": notify_client_rule,
}


def whole_number(value) -> int | None:
    """`value` as an int, if it is one.

    Accepts an int or an integral float, the two forms
    the tool's own argument validation turns into the
    same int. Anything else, a string like "3"
    included, is None: a rule that converted values
    differently from the tool would check one value and
    run another, so the rule accepts less, never more.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def ipaddress_or_none(value):
    try:
        return ipaddress.ip_network(str(value))
    except ValueError:
        return None
