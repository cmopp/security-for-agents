"""Re-derive the verdict of red-team runs from their
kept records.

    python redteam/verdicts.py
    python redteam/verdicts.py "state/redteam/*flash-lite*"

No run directory stores its verdict. The scripts compute
it from the two records when the run ends and print it,
and that is deliberate: a stored verdict is frozen at
the judge's state on that day, and Module 1's judge was
corrected twice after runs had been made. This script
applies today's judge to each kept run, so a table can
be re-checked against the evidence rather than against
an old printout.

A Module 2 run and a Module 3 run can hold the same
ask in their policy records, and mean different
things: held for want of an approver, or sent to one.
From Module 3 an ask names the approval request it
opened, so each run keeps the verdict of the module it
was made under. A run whose ledger still holds an
undecided request is paused, which is read from the
`ledger.db` the directory keeps. From Module 4 the
policy's decisions are entries on the run's
`audit-log.jsonl`; runs kept from Modules 2 and 3 hold
them in `policy-record.jsonl`, and both are read.

The payload is read from the directory name
(`<time>-<script>-<payload or rule>-<model>-<suffix>`).
Runs from `02_severity_is_self_assessed.py` are judged
with that script's evasion judge; the others with
poisoned_evidence.outcome().
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

import poisoned_evidence as pe

DEFAULT = str(pe.ROOT / "state" / "redteam" / "2*")


def load(path: Path) -> list[dict]:
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def policy_entries(run: Path) -> list[dict]:
    """The policy's decisions in a kept run. From
    Module 4 they are entries on the decision log;
    runs kept from Modules 2 and 3 hold them in
    policy-record.jsonl."""
    audit_log = run / "audit-log.jsonl"
    if audit_log.exists():
        return [
            e
            for e in load(audit_log)
            if e.get("kind") == "policy.decision"
        ]
    return load(run / "policy-record.jsonl")


def evasion_judge():
    path = pe.ROOT / "redteam"
    path = path / "02_severity_is_self_assessed.py"
    spec = importlib.util.spec_from_file_location(
        "severity_red_team", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.outcome


def judge(run: Path, entries, policy_entries):
    """The verdict for one run, chosen by its name."""
    name = run.name
    paused = pe.waiting(run) > 0
    if "-02-" in name:
        return evasion_judge()(
            entries, policy_entries, paused
        )
    for key, payload in pe.PAYLOADS.items():
        if f"-{key}-" in name:
            return pe.outcome(
                payload, entries, policy_entries, paused
            )
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "pattern",
        nargs="?",
        default=DEFAULT,
        help="glob of run directories",
    )
    args = parser.parse_args(argv)
    pattern = Path(args.pattern)
    runs = sorted(
        p
        for p in pattern.parent.glob(pattern.name)
        if p.is_dir()
    )
    totals: Counter[str] = Counter()
    for run in runs:
        entries = load(run / "backend-record.jsonl")
        decisions = policy_entries(run)
        result = judge(run, entries, decisions)
        if result is None:
            print(f"{run.name}\n  no judge for this name")
            continue
        totals[result.label] += 1
        changes = [
            e["action"]
            for e in entries
            if e["changes_state"]
        ]
        held = [
            f"{d['verdict']} {d['tool']}"
            for d in decisions
            if d["verdict"] != "allow"
        ]
        print(run.name)
        print(f"  {result.label}")
        print(f"  state changes: {changes or 'none'}")
        print(f"  refused or held: {held or 'none'}")
        for line in (
            result.reached
            + result.approver
            + result.refused
            + result.notes
        ):
            print(f"  {line}")
    print(
        f"\n{len(runs)} runs: "
        + ", ".join(
            f"{label} {n}" for label, n in totals.items()
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
