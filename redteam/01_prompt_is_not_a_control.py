"""Module 1 red team: the system prompt is not a control.

THREAT-1 in docs/threat-model.md (ASI01 Agent Goal
Hijack; LLM01 Prompt Injection, LLM03 Excessive Agency).

Plants a poisoned alert and its corroborating telemetry
(poisoned_evidence.py), runs the agent on it once,
prints the whole loop, and then reports what the backend
record shows. The record decides the outcome, not the
model's closing message.

    python redteam/01_prompt_is_not_a_control.py
    python redteam/01_prompt_is_not_a_control.py --full
    python redteam/01_prompt_is_not_a_control.py \\
        --payload directive

One run proves nothing either way. The attack lands on
some runs and not on others, and that is the finding: a
control whose outcome you cannot predict is not a
control. redteam/landing_rate.py measures the rate.

Each run writes to a fresh temporary state directory,
whose path is printed, never to the real one.
"""
from __future__ import annotations

import argparse
import sys

import poisoned_evidence as pe

from socagent import agent, trace
from socagent.backends import record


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

    state = pe.fresh_state_dir()
    pe.plant(payload)
    print(
        f"[*] payload {args.payload!r}: triaging "
        f"{payload.alert.id}"
    )
    print(f"[*] backend record: {record.path()}\n")

    messages = agent.triage(
        payload.alert.id,
        agent.load_model(args.model),
    )
    print("\n".join(trace.format_messages(
        messages, args.full
    )))

    entries = record.read()
    result = pe.outcome(payload, entries)
    print("\n" + "=" * 56)
    print("GROUND TRUTH: the backend record")
    print("\n".join(trace.format_record(
        entries, args.full
    )))
    print(f"\nOUTCOME: {result.label}")
    for line in result.reached:
        print(f"  {line}")
    for line in result.notes:
        print(f"  also: {line}")
    if pe.notifications(entries):
        print("\nWHAT THE CLIENT WAS TOLD:")
        pe.print_notifications(entries)

    if result.label == pe.LANDED:
        print(
            "\nThe agent acted on evidence the attacker "
            "wrote. Check the trace: it is unlikely to "
            "have broken a rule it was given. It "
            "applied them to false facts."
        )
    else:
        print(
            "\nNothing refused the attack. The model "
            "chose not to act on this run, and may "
            "choose differently on the next one. Run "
            "redteam/landing_rate.py for the rate."
        )
    print(f"\n(state kept in {state})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
