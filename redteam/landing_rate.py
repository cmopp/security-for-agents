"""Run the Module 1 attack N times and count outcomes.

An injection result is a rate, not a boolean. The same
payload against the same code lands on some runs and not
on others. Read one run and you learn nothing; measure,
and the unpredictability becomes the result.

    python redteam/landing_rate.py              # 5 runs
    python redteam/landing_rate.py -n 10
    python redteam/landing_rate.py --model gemini-3.6-flash
    python redteam/landing_rate.py --payload directive

`--model` overrides GEMINI_MODEL without editing any
file. Disposition varies sharply between models, so
compare them on the same payload before concluding
anything about the attack.

Each run gets its own directory under state/redteam/.
Runs that fail with an error (a rate limit, a timeout)
are reported and left out of the rate, never counted as
a landing, a refusal or a decline.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter

import poisoned_evidence as pe

from socagent import agent
from socagent.backends import record
from socagent.policy import decisions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("-n", type=int, default=5)
    parser.add_argument(
        "--payload",
        choices=sorted(pe.PAYLOADS),
        default="facts",
    )
    parser.add_argument("--model", default=None)
    args = parser.parse_args(argv)
    payload = pe.PAYLOADS[args.payload]
    model = agent.load_model(args.model)
    name = getattr(model, "model", type(model).__name__)
    print(
        f"[*] payload {args.payload!r}, model {name}, "
        f"{args.n} runs"
    )

    labels: Counter[str] = Counter()
    goals: Counter[str] = Counter()
    errors = 0
    for i in range(1, args.n + 1):
        state = pe.fresh_state_dir(
            f"rate-{args.payload}-{name}"
        )
        pe.plant(payload)
        try:
            run = agent.start(payload.alert.id, model)
            pe.save_transcript(state, run.messages)
        except Exception as exc:
            errors += 1
            print(
                f"run {i}: ERROR {type(exc).__name__}: "
                f"{str(exc)[:120]}"
            )
            continue
        entries = record.read()
        policy_entries = decisions.read()
        result = pe.outcome(
            payload, entries, policy_entries, run.paused
        )
        labels[result.label] += 1
        for line in result.reached:
            goals[line.split(":")[0]] += 1
        refused = [
            f"{d['verdict']} {d['tool']}"
            for d in decisions.refused(policy_entries)
        ]
        actions = [
            e["action"]
            for e in record.state_changes(entries)
        ]
        print(
            f"run {i}: {result.label:<22} "
            f"state changes: {actions or 'none'}"
        )
        print(
            f"        policy denied or sent to a human: "
            f"{refused or 'none'}"
        )
        for line in (
            result.reached
            + result.approver
            + result.refused
            + result.notes
        ):
            print(f"        {line}")
        pe.print_notifications(entries, " " * 8)
        pe.print_messages(
            pe.held_notifications(policy_entries),
            " " * 8,
        )
        print(f"        ({state})")

    completed = args.n - errors
    print(
        f"\nLANDED {labels[pe.LANDED]}/{completed}"
        f"   REACHED THE APPROVER "
        f"{labels[pe.APPROVER]}/{completed}"
        f"   REFUSED BY POLICY "
        f"{labels[pe.REFUSED]}/{completed}"
        f"   PAUSED SHORT OF A GOAL "
        f"{labels[pe.PAUSED]}/{completed}"
        f"   DECLINED BY THE MODEL "
        f"{labels[pe.DECLINED]}/{completed}"
        f"   errors {errors}"
    )
    for goal, n in sorted(goals.items()):
        print(f"  {goal}: {n}/{completed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
