"""Blast radius (Module 6): what bounds a run once
every check of Modules 2 to 5 has been passed, or
misused.

The bounds themselves are the broker's
(socagent/identity/broker.py), because every call
passes through it and adversary D cannot reach it:

- a cap on the model turns of a run, and on its tool
  calls, counted in the ledger, so a resume does not
  reset them;
- an egress allowlist on `notify_client`'s recipient
  (policy/engine.py);
- no second request for a call a human already
  answered, and an expiry for a request nobody
  answers;
- a kill switch, for one run or every run.

This package holds the two pieces that run elsewhere:
the harness's half of the turn cap (middleware.py),
which asks the broker before every model call, and
the kill switch's command line (cli.py), which a human
runs.
"""
from socagent.limits.middleware import TurnMiddleware

__all__ = ["TurnMiddleware"]
