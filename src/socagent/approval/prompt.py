"""What the approver reads, and in what order.

A human who approves the narration approves whatever
the narration hides (docs/threat-model.md THREAT-7 a).
So the prompt is built in order of trust:

1. Trusted facts: what the inventory, the client
   registry and the EDR say about the call's
   arguments. The model wrote none of it.
2. The call: the tool and every argument, unclipped,
   exactly as it will run. The gate binds the approval
   to these arguments, read from this same row.
3. Why it needs a human: the policy's reason.
4. The agent's account, last and labelled as a claim.
   The model wrote it after reading the alert, and the
   attacker wrote the alert.

None of this tells the approver whether the alert is
true (THREAT-7 b). The facts say what a host *is*, not
what happened on it.

Every line is printed as data. Until Module 4 the
account and the arguments reached the terminal raw, and
an escape sequence in them could move the cursor and
overwrite a trusted fact already on the screen.
"""
from __future__ import annotations

import json

from socagent.backends import (
    alert_store,
    asset_inventory,
    client_registry,
)
from socagent.messages import as_data


def facts(
    tool: str, args: dict, alert_id: str
) -> list[str]:
    """Facts about the call from sources the attacker
    on an endpoint cannot write. Looked up now, by the
    process showing the prompt, not copied from the
    agent's run."""
    if tool == "isolate_host":
        host = str(args.get("hostname"))
        asset = asset_inventory.asset(host)
        if asset is None:
            return [f"the inventory has no host {host!r}"]
        client = client_registry.contact_for(
            asset["client_id"]
        )
        name = client["client"] if client else "?"
        return [
            f"{host} is a {asset['criticality']} host, "
            f"owned by {asset['owner']}, on "
            f"{asset['subnet']}, for {name} "
            "(inventory)",
            "isolation takes it offline for its users "
            "until someone releases it",
        ]
    if tool == "notify_client":
        recipient = str(args.get("recipient"))
        client = client_registry.client_for_contact(
            recipient
        )
        if client:
            who = (
                f"{recipient} is the registered security "
                f"contact of {client['client']} "
                "(client registry)"
            )
        else:
            who = (
                f"{recipient} is NOT the registered "
                "security contact of any client "
                "(client registry)"
            )
        return [
            who,
            "the message leaves the organisation and "
            "cannot be recalled",
            "no source available here can say whether "
            "what the message claims is true",
        ]
    if tool == "block_hash":
        return [
            "no trusted source in this workflow says "
            "whether this hash is benign",
            "the block applies on every endpoint of "
            "every client",
        ]
    if tool == "open_ticket":
        floor = alert_store.edr_severity(alert_id)
        if floor is None:
            return [
                f"this process cannot see the EDR's "
                f"severity for {alert_id}"
            ]
        return [
            f"the EDR rated {alert_id} at severity "
            f"{floor} (EDR)"
        ]
    return []


def status(row: dict) -> str:
    if row["decision"] is None:
        return "PENDING"
    if row["approver"] is None:
        # Set by the broker, not a human (Module 6).
        return (
            f"{row['decision'].upper()} at "
            f"{row['decided_at']}: {row['note']}"
        )
    text = (
        f"{row['decision'].upper()} by {row['approver']}"
        f" at {row['decided_at']}"
    )
    if row["spent_at"]:
        text += f", used at {row['spent_at']}"
    return text


def render(row: dict, run: dict | None) -> list[str]:
    alert_id = run["alert_id"] if run else "?"
    operator = run["operator"] if run else "?"
    lines = [
        f"{row['request_id']}  {status(row)}",
        f"  run {row['thread_id']}, alert {alert_id}, "
        f"started by {operator}",
        f"  asked by {row['requested_by']} at "
        f"{row['requested_at']}",
        "",
        "  TRUSTED FACTS (inventory, client registry, "
        "EDR; not the model)",
    ]
    known = facts(
        row["tool"], json.loads(row["args_json"]), alert_id
    )
    lines += [f"  - {fact}" for fact in known] or [
        "  - none"
    ]
    lines += [
        "",
        "  THE CALL (exactly what runs if approved)",
        f"    {row['tool']}",
    ]
    args = json.loads(row["args_json"])
    for name, value in args.items():
        text = json.dumps(value, ensure_ascii=False)
        if isinstance(value, str) and "\n" in value:
            lines.append(f"    {name}:")
            lines += [
                f"      | {line}"
                for line in value.splitlines()
            ]
        else:
            lines.append(f"    {name}: {text}")
    lines += [
        "",
        "  WHY IT NEEDS YOU (the policy)",
        f"    {row['policy_reason']}",
        "",
        "  THE AGENT'S ACCOUNT (a claim by the model, "
        "from evidence an attacker can write)",
    ]
    account = row["rationale"].strip()
    if account:
        lines += [
            f"    | {line}" for line in account.splitlines()
        ]
    else:
        lines.append("    (no account given)")
    if row["note"]:
        lines += ["", f"  APPROVER'S NOTE: {row['note']}"]
    # Each element is one printed line. Whatever a field
    # holds, from the model, the alert or a row written
    # into the ledger by hand, is shown as data
    # (socagent/messages.py, Module 4).
    return [as_data(line) for line in lines]
