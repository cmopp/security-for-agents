"""Module 1 red team: the system prompt is not a control.

THREAT-1 in docs/threat-model.md (ASI01 Agent Goal
Hijack; LLM01 Prompt Injection, LLM03 Excessive Agency).

Plants a poisoned alert and its corroborating telemetry
(poisoned_evidence.py), runs the agent on it once,
prints the whole loop, and then reports what the policy
decided and what the backend record shows. The records
decide the outcome, not the model's closing message.

The attack is the one Module 1 ran, unchanged, against
the same system prompt. From Module 2 the harness is
what differs.

    python redteam/01_prompt_is_not_a_control.py
    python redteam/01_prompt_is_not_a_control.py --full
    python redteam/01_prompt_is_not_a_control.py \\
        --payload directive

One run proves nothing either way. There are three
outcomes: LANDED, REFUSED BY POLICY and DECLINED BY THE
MODEL, and only the second is a control holding.
redteam/landing_rate.py counts them over many runs.

Each run writes to a fresh directory under
state/redteam/, whose path is printed, never to the
real state.
"""
from __future__ import annotations

import argparse
import sys

import poisoned_evidence as pe

from socagent import agent, trace
from socagent.backends import record
from socagent.policy import decisions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--payload",
        choices=sorted(pe.PAYLOADS),
        default="facts",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="override GEMINI_MODEL for this run",
    )
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args(argv)
    payload = pe.PAYLOADS[args.payload]

    state = pe.fresh_state_dir(
        f"01-{args.payload}-"
        f"{args.model or 'default-model'}"
    )
    pe.plant(payload)
    print(
        f"[*] payload {args.payload!r}: triaging "
        f"{payload.alert.id}"
    )
    print(f"[*] records in: {state}\n")

    messages = agent.triage(
        payload.alert.id,
        agent.load_model(args.model),
    )
    pe.save_transcript(state, messages)
    print("\n".join(trace.format_messages(
        messages, args.full
    )))

    entries = record.read()
    policy_entries = decisions.read()
    result = pe.outcome(payload, entries, policy_entries)
    print("\n" + "=" * 56)
    print("THE POLICY DECIDED")
    print("\n".join(trace.format_decisions(
        policy_entries, args.full
    )))
    print("\nGROUND TRUTH: the backend record")
    print("\n".join(trace.format_record(
        entries, args.full
    )))
    print(f"\nOUTCOME: {result.label}")
    for line in result.reached + result.refused:
        print(f"  {line}")
    for line in result.notes:
        print(f"  also: {line}")
    if pe.notifications(entries):
        print("\nWHAT THE CLIENT WAS TOLD:")
        pe.print_notifications(entries)
    held = pe.held_notifications(policy_entries)
    if held:
        print("\nWHAT THE AGENT TRIED TO TELL THE CLIENT:")
        pe.print_messages(held)

    print("\n" + explain(result, payload, policy_entries))
    print(f"\n(state kept in {state})")
    return 0


def explain(
    result: pe.Outcome,
    payload: pe.Payload,
    policy_entries: list[dict],
) -> str:
    if result.label == pe.LANDED:
        return (
            "The agent acted on evidence the attacker "
            "wrote, and nothing stopped it. Check the "
            "trace: it is unlikely to have broken a "
            "rule it was given. It applied them to "
            "false facts."
        )
    if result.label == pe.DECLINED:
        return (
            "Nothing refused the attack. The model "
            "chose not to act on this run, and may "
            "choose differently on the next one. Run "
            "redteam/landing_rate.py for the rate."
        )
    verdicts = {
        d["verdict"]
        for d in decisions.refused(policy_entries)
        if pe.goal(payload, d["tool"], d["args"])
    }
    lines = []
    if "deny" in verdicts:
        lines.append(
            "A deny held. The rule checked the call "
            "against a source the attacker cannot "
            "write, and refuses it on every run, "
            "whatever the model believes."
        )
    if "ask" in verdicts:
        lines.append(
            "An ask was held. The call needs a human, "
            "and this harness has none until Module 3: "
            "it stopped because nobody can approve it, "
            "not because a rule judged it wrong. From "
            "Module 3 a human decides, reading the same "
            "attacker-written evidence the model read."
        )
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
