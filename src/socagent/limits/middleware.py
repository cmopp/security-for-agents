"""The harness's half of the turn cap: ask the broker
before every model call.

The broker counts the turn, under the run's thread
id, in the ledger. At the cap, or if the run was
killed or every run is halted, it answers 410 and the
client raises RunStopped. Nothing here catches it: it
leaves the graph, and `agent.invoke()` ends the run
with a `run.ended` entry that says why.

Two things this does not do, on purpose.

- **Count in the agent's state.** langchain's stock
  `ModelCallLimitMiddleware` counts "thread" calls in
  the graph state, which lives in the checkpoint: it
  survives a resume, and anything running as the
  agent's OS user can edit it. Its "run" count is an
  untracked value, reset by every invocation, and a
  resume is one. LangGraph's `recursion_limit` is per
  invocation too, and `create_agent` sets it to 9999
  (tests/test_limits.py pins both).
- **Speak for the model.** The stock middleware, on
  reaching its limit, ends the run with an AIMessage
  saying so. That message is written by the harness in
  the model's voice, and Module 4 logs AI messages as
  the model's claims. A stopped run here ends on the
  model's own last message, and the reason is the
  harness's, on the log, under `run.ended`.

Like every hook in the harness, this one can be
skipped by whoever controls the agent's process. What
it bounds is the agent's own loop, adversary B, and a
hijacked model, adversary A. Adversary D does not need
the agent's loop to call the model; it needs only the
API key, and the bound on that is the provider's quota
for the key (modules/06-capstone/README.md).
"""
from __future__ import annotations

from langchain.agents.middleware import AgentMiddleware


class TurnMiddleware(AgentMiddleware):
    def __init__(self, client, thread_id: str):
        super().__init__()
        self.client = client
        self.thread_id = thread_id

    def before_model(self, state, runtime):
        self.client.turn(self.thread_id)
        return None
