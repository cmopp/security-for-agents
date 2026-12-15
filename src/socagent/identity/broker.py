"""The broker: the one party that can authorise a call.

Up to Module 4 every decision about a call was made in
the agent's process: the policy, the search count, the
gate's checks. They held against the model, which acts
only through tools. They did not hold against
adversary D, anything running as the agent's OS user,
which can skip a check in its own process as easily as
it can run one.

From Module 5 the agent's harness asks the broker.
The broker evaluates policy.yaml itself, when the
agent asks about a call and again when a paused call
is redeemed, keeps
the ledger (runs, approval requests, searches), and
runs the gate's checks at redemption. When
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
                     and the request it names; the
                     policy must still allow the call,
                     the gate checks it, and a token
                     comes back only if all eight
                     checks pass
    record_decision  an approver submits a signed
                     decision
    publish_head     the audit log's head, for the
                     Module 4 witness
    run, request, requests, effects
                     read-only, for status and reports

Module 6 bounds what a run can do once every check
above has been passed, or misused. The broker is where
those bounds go, because every call passes through it:

    turn             the agent asks before each model
                     call; the run stops at its cap
    kill             a human stops one run, by signature
    halt, release    a human stops every run, and lets
                     them go again
    halts            read-only, for the kill switch's
                     status

and `decide` gains three rules of its own: a cap on the
tool calls of a run, an egress allowlist (a policy rule,
policy/engine.py), and no second request for a call
that a human already answered (`repeat()`). A request
nobody decides in time expires (`sweep()`).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from socagent.approval import gate, identity
from socagent.approval.binding import (
    binding,
    request_id_for,
)
from socagent.approval.ledger import (
    EVERY_RUN,
    Ledger,
    LedgerError,
    new_thread_id,
)
from socagent.audit import anchor, events
from socagent.identity import keys, tokens
from socagent.policy.config import Policy, Verdict
from socagent.policy.engine import PolicyEngine


class Refused(PermissionError):
    """The broker will not do what was asked. The
    message says why, and is safe to show the
    caller."""


class Stopped(Refused):
    """The run may not continue at all: it was killed,
    every run is halted, or it is out of model turns
    (Module 6). The agent's harness ends the run on
    this answer, where a Refused call only becomes a
    refusal the model reads."""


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
        self.pending_ttl = timedelta(
            minutes=policy.pending_ttl_minutes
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
        self.live(thread_id)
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
        call_id = str(body.get("call_id") or "")
        if not isinstance(args, dict):
            raise Refused("args must be an object")
        self.live(thread_id)
        engine = self.engine(thread_id)
        request_id = request_id_for(
            thread_id, call_id, tool, args
        )
        # A paused call re-entering on resume finds its
        # own request, and was counted when it first
        # asked. Every other call counts, whatever its
        # verdict: a model that keeps proposing denied
        # calls is spending the run's budget too.
        reentry = self.ledger.request(request_id)
        if reentry is None:
            cap = self.policy.tool_calls_per_run
            if self.ledger.take_step(
                thread_id, "call", cap
            ) is None:
                return {
                    "verdict": Verdict.DENY.value,
                    "reason": (
                        f"tool-call cap reached: {cap} "
                        "per run. Nothing more runs on "
                        "this run; end it."
                    ),
                }
        decision = engine.evaluate(tool, args)
        answer = {
            "verdict": decision.verdict.value,
            "reason": decision.reason,
        }
        if decision.verdict is Verdict.ALLOW:
            answer["token"] = self.mint(
                caller, thread_id, tool, args
            )
        elif decision.verdict is Verdict.ASK:
            # A new call may not open a request while
            # an identical one stands; the check and
            # the insert are one locked write.
            earlier = self.ledger.record_request(
                request_id,
                thread_id,
                tool,
                args,
                decision.reason,
                str(body.get("rationale") or ""),
                requested_by=caller,
                unless=None
                if reentry
                else lambda rows: self.repeat(
                    rows, tool, args
                ),
            )
            if earlier:
                return {
                    "verdict": Verdict.DENY.value,
                    "reason": earlier,
                }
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
        self.live(thread_id)
        # The policy again, here: an approval is a
        # human's judgement of a call the policy allowed
        # them to make, and the inventory or policy.yaml
        # may have changed since. On resume the harness
        # asks `decide` first and is denied, but code
        # running as the agent can skip that and come
        # straight here.
        #
        # This runs before the gate, so for any tool
        # name: evaluating search_telemetry takes a
        # search from the run's cap. That gives the
        # caller nothing `decide` does not, since it
        # evaluates the same way.
        decision = self.engine(thread_id).evaluate(
            tool, args
        )
        if decision.verdict is Verdict.DENY:
            raise Refused(
                "the policy now denies this call: "
                f"{decision.reason}"
            )
        result = gate.verify(
            self.ledger,
            self.principals,
            thread_id,
            self.ttl,
            tool,
            args,
            named,
            call_id=str(body.get("call_id") or ""),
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
        """The run, with what Module 6 adds to its
        status: why it may not continue, if it may
        not, and the turns and calls it has used."""
        thread_id = str(body["thread_id"])
        run = self.ledger.run(thread_id)
        if run is not None:
            run["stopped"] = self.halt_reason(thread_id)
            run["steps"] = self.ledger.step_counts(
                thread_id
            )
        return {"run": run}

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


    # Module 6: the blast radius

    def turn(self, caller: str, body: dict) -> dict:
        """Count one model turn of the run, before the
        harness calls the model. Past the cap the run
        stops: a model that cannot be asked cannot
        decide anything more.

        The count is the broker's, per run, so it
        survives a resume. LangGraph's own step limit
        (`recursion_limit`) and langchain's stock
        model-call limit count per invocation, and
        every resume of a paused run is a new one
        (modules/06-capstone/README.md)."""
        self.require(
            caller, keys.AGENT, "take a model turn"
        )
        thread_id = str(body["thread_id"])
        self.live(thread_id)
        cap = self.policy.model_turns_per_run
        n = self.ledger.take_step(thread_id, "turn", cap)
        if n is None:
            raise Stopped(
                f"model-turn cap reached: {cap} turns "
                "per run"
            )
        return {"turn": n, "cap": cap}

    def repeat(
        self, rows: list[dict], tool: str, args: dict
    ) -> str | None:
        """Why a new ask-tier call may not open a
        request, given the run's requests (`rows`), or
        None if it may. The ledger calls it under its
        write lock (Ledger.record_request).

        The call is identical to one this run already
        put to a human, and that request is still
        standing: denied, run, waiting, or approved
        and not yet run. A human's no stands for the
        run; asking again until someone says yes is the
        approval fatigue ASI09 describes, and the
        operator's way past a no is a new run. A call
        runs once per run. An identical call whose
        request expired, undecided or unused, may ask
        again: nobody has answered it."""
        wanted = binding(tool, args)
        for row in rows:
            shown = json.loads(row["args_json"])
            if binding(row["tool"], shown) != wanted:
                continue
            rid = row["request_id"]
            if row["decision"] == "denied":
                note = (
                    f' Their note: "{row["note"]}".'
                    if row["note"]
                    else ""
                )
                return (
                    f"an identical call on this run was "
                    f"denied by {row['approver']} "
                    f"({rid}), and a human's answer "
                    f"stands for the run.{note} Propose "
                    "a different call if the situation "
                    "calls for one."
                )
            if row["spent_at"]:
                return (
                    f"an identical call already ran on "
                    f"this run ({rid}, approved by "
                    f"{row['approver']}): a call runs "
                    "once per run"
                )
            if row["decision"] is None:
                return (
                    f"an identical call is already "
                    f"waiting for a human ({rid})"
                )
            if row["decision"] == "approved" and (
                not self.stale(row)
            ):
                return (
                    f"an identical call was approved "
                    f"({rid}) and has not run yet"
                )
        return None

    def stale(self, row: dict) -> bool:
        """Whether an approved row is past its TTL.
        Read from the row's `decided_at`: it decides
        only whether an identical call may ask a human
        again, never whether anything runs."""
        try:
            decided = datetime.fromisoformat(
                str(row["decided_at"])
            )
        except ValueError:
            return True
        return datetime.now(timezone.utc) - decided > (
            self.ttl
        )

    def sweep(self) -> None:
        """Expire every request nobody decided within
        the pending TTL. Run before every operation,
        so whoever looks next, the approver or the
        resuming run, finds it expired. Each expiry
        goes on the audit log, anchored."""
        before = (
            datetime.now(timezone.utc) - self.pending_ttl
        ).isoformat(timespec="seconds")
        minutes = self.policy.pending_ttl_minutes
        rows = self.ledger.expire_pending(
            before,
            f"nobody decided it within {minutes} "
            "minutes, and the call did not run",
        )
        for row in rows:
            events.approval_expired(row)
        if rows:
            anchor.seal()

    def halt_reason(self, thread_id: str) -> str:
        """Why `thread_id` may not continue, from the
        halts in force, or "" if it may.

        A halt counts whatever its signature says: a
        forged halt can only stop things. A release
        counts only if it verifies as the signed
        release of that halt by a registered human, so
        a row edited to look released is still in
        force."""
        for halt in self.ledger.halts(thread_id):
            if halt["released_at"] and self.released(
                halt
            ):
                continue
            if halt["scope"] == EVERY_RUN:
                return (
                    f"every run is halted, by "
                    f"{halt['halted_by']} at "
                    f"{halt['halted_at']}: {halt['note']}"
                )
            return (
                f"run {thread_id} was killed by "
                f"{halt['halted_by']} at "
                f"{halt['halted_at']}: {halt['note']}"
            )
        return ""

    def released(self, halt: dict) -> bool:
        try:
            claims = tokens.read_halt(
                halt["release_signature"] or "",
                self.principals,
                "release",
            )
        except tokens.TokenError:
            return False
        return (
            claims.get("halt_id") == halt["id"]
            and claims["iss"] == halt["released_by"]
        )

    def live(self, thread_id: str) -> None:
        reason = self.halt_reason(thread_id)
        if reason:
            raise Stopped(reason)

    def switch(
        self, caller: str, body: dict, action: str
    ) -> dict:
        """The claims of the caller's own signed halt
        or release."""
        self.require(caller, keys.HUMAN, f"{action} runs")
        try:
            claims = tokens.read_halt(
                str(body.get("signed") or ""),
                self.principals,
                action,
            )
        except tokens.TokenError as exc:
            raise Refused(
                f"the {action} does not verify: {exc}"
            ) from None
        if claims["iss"] != caller:
            raise Refused(
                f"signed by {claims['iss']!r} and sent "
                f"by {caller!r}"
            )
        return claims

    def kill(self, caller: str, body: dict) -> dict:
        """Stop one run, for good. Its waiting requests
        are cancelled, the broker refuses it everything
        from now on, and the backends refuse any token
        minted for it, a live one included."""
        claims = self.switch(caller, body, "halt")
        scope = claims["scope"]
        if scope == EVERY_RUN:
            raise Refused(
                "a kill names one run; to stop every "
                "run, halt"
            )
        if self.ledger.run(scope) is None:
            raise Refused(f"no run {scope!r}")
        if any(
            h["scope"] == scope
            for h in self.ledger.halts(scope)
        ):
            raise Refused(f"run {scope} is already killed")
        return self.record_halt(caller, claims, body)

    def halt(self, caller: str, body: dict) -> dict:
        """Stop every run, and the opening of new ones,
        until a human releases the halt."""
        claims = self.switch(caller, body, "halt")
        if claims["scope"] != EVERY_RUN:
            raise Refused(
                "a halt covers every run; to stop one "
                "run, kill it"
            )
        return self.record_halt(caller, claims, body)

    def record_halt(self, caller, claims, body) -> dict:
        halt = self.ledger.halt(
            claims["scope"],
            caller,
            str(claims.get("note") or ""),
            str(body["signed"]),
        )
        events.halted(halt)
        anchor.seal()
        return halt

    def release(self, caller: str, body: dict) -> dict:
        """Lift a halt of every run. A killed run stays
        killed: what it was doing is over, and the
        operator opens a new run."""
        claims = self.switch(caller, body, "release")
        halt_id = claims.get("halt_id")
        found = [
            h
            for h in self.ledger.halts()
            if h["id"] == halt_id
        ]
        if not found or found[0]["scope"] != EVERY_RUN:
            raise Refused(
                f"no halt of every run with id "
                f"{halt_id!r}; a killed run is not "
                "released"
            )
        try:
            halt = self.ledger.release(
                halt_id, caller, str(body["signed"])
            )
        except LedgerError as exc:
            raise Refused(str(exc)) from None
        events.released(halt)
        anchor.seal()
        return halt

    def halts(self, caller: str, body: dict) -> dict:
        found = self.ledger.halts()
        for halt in found:
            halt["in_force"] = not (
                halt["released_at"] and self.released(halt)
            )
        return {"halts": found}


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
    "turn",
    "kill",
    "halt",
    "release",
    "halts",
)

# The agent's identity, as registered.
AGENT = identity.AGENT
