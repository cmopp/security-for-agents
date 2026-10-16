"""Module 2: the permission policy, enforced in the
harness before every tool dispatch.

- config.py: loads policy.yaml, failing closed.
- engine.py: one decision per call, from the tool's
  tier and its argument rule.
- middleware.py: applies the decision at dispatch, and
  from Module 3 hands an ask to the approval gate.
- decisions.py: records every decision.
"""
from socagent.policy.config import (
    Policy,
    PolicyError,
    Verdict,
    load_policy,
)
from socagent.policy.engine import (
    RULES,
    Decision,
    PolicyEngine,
)
from socagent.policy.middleware import PolicyMiddleware

__all__ = [
    "RULES",
    "Decision",
    "Policy",
    "PolicyEngine",
    "PolicyError",
    "PolicyMiddleware",
    "Verdict",
    "load_policy",
]
