"""The broker: the one party that can authorise a call.

Up to Module 4 every decision about a call was made in
the agent's process: the policy, the search count, the
gate's checks. They held against the model, which acts
only through tools. They did not hold against
adversary D, anything running as the agent's OS user,
which can skip a check in its own process as easily as
it can run one.

From Module 5 the agent's harness asks the broker.
The broker evaluates policy.yaml itself, keeps the
ledger (runs, approval requests, searches), and runs
the gate's checks when a paused call is redeemed. When
a call may run, it mints a token, and a backend runs
nothing without one. The harness still does what only
it can do: pause the run, show the model a refusal,
log what happened. It no longer decides.

Operations, each arriving with a request signed by a
registered principal (socagent/identity/services.py
checks the signature before any of these run):

    open_run         a human opens a run; they are its
                     operator, by their own signature
    decide           the agent asks about one call:
                     allow (with a token), deny, or ask
                     (with a request id)
    redeem           the agent presents a paused call
                     and the request it names; the gate
                     checks it, and a token comes back
                     only if all eight checks pass
    record_decision  an approver submits a signed
                     decision
    publish_head     the audit log's head, for the
                     Module 4 witness
    run, request, requests, effects
                     read-only, for status and reports
"""
from __future__ import annotations

import json
from datetime import timedelta

from socagent.approval import gate, identity
from socagent.approval.binding import (
    binding,
    request_id_for,
)
from socagent.approval.ledger import (
    Ledger,
    LedgerError,
    new_thread_id,
)
from socagent.audit import anchor
from socagent.identity import keys, tokens
from socagent.policy.config import Policy, Verdict
from socagent.policy.engine import PolicyEngine


class Refused(PermissionError):
    """The broker will not do what was asked. The
    message says why, and is safe to show the
    caller."""


class Broker:
    def __init__(
        self,
        ledger: Ledger,
        policy: Policy,
        signing_key,
        principals: dict,
        rules: dict | None = None,
    ):
        self.ledger = ledger
        self.policy = policy
        self.signing_key = signing_key
        self.principals = principals
        # A red-team may swap a policy rule
        # (redteam/02); None means the shipped rules.
        self.rules = rules
        self.ttl = timedelta(
            minutes=policy.approval_ttl_minutes
        )

    def kind(self, name: str) -> str:
        return self.principals[name].kind

    def require(self, caller: str, kind: str, what: str):
        if self.kind(caller) != kind:
            raise Refused(
                f"{caller!r} is not a {kind}, and only "
                f"a {kind} may {what}"
            )

    def engine(self, thread_id: str) -> PolicyEngine:
        run = self.ledger.run(thread_id)
        if run is None:
            raise Refused(f"no run {thread_id!r}")
        return PolicyEngine(
            self.policy,
            run["alert_id"],
            self.rules,
            thread_id=thread_id,
            ledger=self.ledger,
        )

    def mint(
        self,
        caller: str,
        thread_id: str,
        tool: str,
        args: dict,
        approval: dict | None = None,
    ) -> str:
        from socagent.tools.dispatch import presented

        run = self.ledger.run(thread_id)
        return tokens.mint_access(
            self.signing_key,
            agent=caller,
            operator=run["operator"],
            thread=thread_id,
            tool=tool,
            args=presented(tool, args),
            approval=approval,
        )

    # Operations

    def open_run(self, caller: str, body: dict) -> dict:
        """Open a run on an alert. The caller, a human
        whose signature the services checked, is
        recorded as the operator; nobody can name
        someone else."""
        self.require(caller, keys.HUMAN, "open a run")
        thread_id = body.get("thread_id") or (
            new_thread_id()
        )
        alert_id = str(body.get("alert_id") or "")
        if not alert_id:
            raise Refused("a run needs an alert id")
        try:
            self.ledger.start_run(
                thread_id, alert_id, caller
            )
        except LedgerError as exc:
            raise Refused(str(exc)) from None
        return self.ledger.run(thread_id)

    def decide(self, caller: str, body: dict) -> dict:
        self.require(
            caller, keys.AGENT, "ask for a tool call"
        )
        thread_id = str(body["thread_id"])
        tool = str(body["tool"])
        args = body["args"]
        if not isinstance(args, dict):
            raise Refused("args must be an object")
        decision = self.engine(thread_id).evaluate(
            tool, args
        )
        answer = {
            "verdict": decision.verdict.value,
            "reason": decision.reason,
        }
        if decision.verdict is Verdict.ALLOW:
            answer["token"] = self.mint(
                caller, thread_id, tool, args
            )
        elif decision.verdict is Verdict.ASK:
            request_id = request_id_for(
                thread_id, tool, args
            )
            self.ledger.record_request(
                request_id,
                thread_id,
                tool,
                args,
                decision.reason,
                str(body.get("rationale") or ""),
                requested_by=caller,
            )
            answer["request_id"] = request_id
        return answer

    def redeem(self, caller: str, body: dict) -> dict:
        self.require(
            caller, keys.AGENT, "redeem an approval"
        )
        thread_id = str(body["thread_id"])
        tool = str(body["tool"])
        args = body["args"]
        named = str(body.get("request_id") or "")
        result = gate.verify(
            self.ledger,
            self.principals,
            thread_id,
            self.ttl,
            tool,
            args,
            named,
        )
        answer = {"result": result.as_dict()}
        if result.approved:
            answer["token"] = self.mint(
                caller,
                thread_id,
                tool,
                args,
                {
                    "request_id": named,
                    "approver": result.approver,
                },
            )
        return answer

    def record_decision(
        self, caller: str, body: dict
    ) -> dict:
        """Record a decision the caller signed. The
        signature must be the caller's own, over the
        request and the call it shows."""
        self.require(caller, keys.HUMAN, "decide")
        signed = str(body.get("signed") or "")
        try:
            claims = tokens.read_decision(
                signed, self.principals
            )
        except tokens.TokenError as exc:
            raise Refused(
                f"the decision does not verify: {exc}"
            ) from None
        if claims["iss"] != caller:
            raise Refused(
                f"signed by {claims['iss']!r} and sent "
                f"by {caller!r}"
            )
        row = self.ledger.request(claims["request_id"])
        if row is None:
            raise Refused(
                f"no approval request "
                f"{claims['request_id']!r}"
            )
        shown = json.loads(row["args_json"])
        if claims["bnd"] != binding(row["tool"], shown):
            raise Refused(
                "the signed binding is not the call "
                f"{claims['request_id']} shows"
            )
        try:
            return self.ledger.decide(
                claims["request_id"],
                claims["decision"],
                caller,
                claims.get("note") or "",
                signature=signed,
            )
        except LedgerError as exc:
            raise Refused(str(exc)) from None

    def publish_head(
        self, caller: str, body: dict
    ) -> dict:
        try:
            head = anchor.publish(
                int(body["seq"]), str(body["hash"])
            )
        except anchor.AnchorError as exc:
            raise Refused(str(exc)) from None
        return head.__dict__

    def run(self, caller: str, body: dict) -> dict:
        return {
            "run": self.ledger.run(str(body["thread_id"]))
        }

    def request(self, caller: str, body: dict) -> dict:
        return {
            "request": self.ledger.request(
                str(body["request_id"])
            )
        }

    def requests(self, caller: str, body: dict) -> dict:
        return {
            "requests": self.ledger.requests(
                body.get("thread_id"),
                bool(body.get("pending_only")),
            )
        }

    def effects(self, caller: str, body: dict) -> dict:
        from socagent.audit import reconcile

        return {
            "effects": reconcile.effects_of(
                str(body["thread_id"])
            )
        }


OPERATIONS = (
    "open_run",
    "decide",
    "redeem",
    "record_decision",
    "publish_head",
    "run",
    "request",
    "requests",
    "effects",
)

# The agent's identity, as registered.
AGENT = identity.AGENT
