"""The client: how a process talks to the services, as
one principal.

A client holds one principal's name and private key,
and signs every broker request with it. The agent's
harness is a client as `agent:socagent`; the approver's
CLI is a client as the approver; the operator's
`open-run` is a client as the operator.

Two transports, chosen by SOCAGENT_SERVICES_URL:

- unset: **local**. The services run in this process,
  over this process's state and key directories
  (Services.local()). Modules 1-4 ran this way, and so
  do the tests and redteam/01-04.
- set, e.g. `http://127.0.0.1:8765`: **split**. The
  services run in another process (server.py), in
  this course under another Windows account.

The requests are built and signed the same way in
both. Only how they travel differs.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from opentelemetry.propagate import inject

from socagent.approval import identity
from socagent.approval.binding import binding
from socagent.identity import keys, tokens

SERVICES_URL_ENV = "SOCAGENT_SERVICES_URL"


class ServiceError(RuntimeError):
    """The services refused a request, or could not be
    reached."""

    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message


class RunStopped(ServiceError):
    """The broker says the run may not continue: it was
    killed, every run is halted, or it is out of model
    turns (Module 6, status 410). The harness ends the
    run, rather than handing the model a refusal."""


STOPPED = 410


def services_url() -> str:
    return os.environ.get(SERVICES_URL_ENV, "").rstrip("/")


def local_transport(services):
    def send(path, payload, headers):
        reply = services.handle(path, payload, headers)
        return reply.status, reply.body

    return send


def http_transport(url: str):
    def send(path, payload, headers):
        request = urllib.request.Request(
            url + path,
            data=json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                **headers,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=30
            ) as response:
                return response.status, json.load(
                    response
                )
        except urllib.error.HTTPError as exc:
            try:
                body = json.load(exc)
            except ValueError:
                body = {"error": exc.reason}
            return exc.code, body
        except urllib.error.URLError as exc:
            raise ServiceError(
                0,
                f"cannot reach the services at {url} "
                f"({exc.reason}). Are they running?",
            ) from None

    return send


class Client:
    def __init__(self, principal: str, key, send):
        self.principal = principal
        self.key = key
        self.send = send

    def broker(self, op: str, body: dict) -> dict:
        payload = {
            "assertion": tokens.assertion(
                self.key, self.principal, op, body
            ),
            "body": body,
        }
        status, reply = self.send(
            f"/broker/{op}", payload, {}
        )
        if status == STOPPED:
            raise RunStopped(
                status, str(reply.get("error"))
            )
        if status != 200:
            raise ServiceError(
                status, str(reply.get("error"))
            )
        return reply

    def call(
        self, tool: str, args: dict, token: str | None
    ) -> dict:
        """One backend call. The current trace context
        goes with it as a `traceparent` header, the way
        an instrumented HTTP client sends it, so the
        backend's record names the span that caused
        the effect (Module 4)."""
        headers: dict = {}
        inject(headers)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        status, reply = self.send(
            "/backends/call",
            {"tool": tool, "args": args},
            headers,
        )
        if status != 200:
            raise ServiceError(
                status, str(reply.get("error"))
            )
        return reply["result"]

    # The operations, by name

    def open_run(
        self, alert_id: str, thread_id: str | None = None
    ) -> dict:
        body = {"alert_id": alert_id}
        if thread_id:
            body["thread_id"] = thread_id
        return self.broker("open_run", body)

    def decide(
        self,
        thread_id: str,
        tool: str,
        args: dict,
        rationale: str = "",
        call_id: str = "",
    ) -> dict:
        return self.broker(
            "decide",
            {
                "thread_id": thread_id,
                "tool": tool,
                "args": args,
                "rationale": rationale,
                "call_id": call_id,
            },
        )

    def redeem(
        self,
        thread_id: str,
        tool: str,
        args: dict,
        request_id: str,
        call_id: str = "",
    ) -> dict:
        return self.broker(
            "redeem",
            {
                "thread_id": thread_id,
                "tool": tool,
                "args": args,
                "request_id": request_id,
                "call_id": call_id,
            },
        )

    def record_decision(
        self, request_id: str, decision: str, note=""
    ) -> dict:
        """Sign a decision on `request_id`, over the
        call this process was shown, and submit it."""
        row = self.request(request_id)
        if row is None:
            raise ServiceError(
                404, f"no approval request {request_id}"
            )
        shown = json.loads(row["args_json"])
        signed = tokens.sign_decision(
            self.key,
            self.principal,
            request_id,
            binding(row["tool"], shown),
            decision,
            note,
        )
        return self.broker(
            "record_decision", {"signed": signed}
        )

    def publish_head(self, seq: int, digest: str):
        return self.broker(
            "publish_head", {"seq": seq, "hash": digest}
        )

    def run(self, thread_id: str) -> dict | None:
        return self.broker(
            "run", {"thread_id": thread_id}
        )["run"]

    def request(self, request_id: str) -> dict | None:
        return self.broker(
            "request", {"request_id": request_id}
        )["request"]

    def requests(
        self,
        thread_id: str | None = None,
        pending_only: bool = False,
    ) -> list[dict]:
        return self.broker(
            "requests",
            {
                "thread_id": thread_id,
                "pending_only": pending_only,
            },
        )["requests"]

    def effects(self, thread_id: str) -> list[dict]:
        return self.broker(
            "effects", {"thread_id": thread_id}
        )["effects"]

    # Module 6

    def turn(self, thread_id: str) -> dict:
        return self.broker(
            "turn", {"thread_id": thread_id}
        )

    def kill(self, thread_id: str, note: str) -> dict:
        """Kill one run, signing as this principal."""
        return self.switch("kill", thread_id, note)

    def halt(self, note: str) -> dict:
        """Halt every run, signing as this principal."""
        return self.switch("halt", "*", note)

    def switch(self, op: str, scope: str, note: str):
        signed = tokens.sign_halt(
            self.key, self.principal, "halt", scope, note
        )
        return self.broker(op, {"signed": signed})

    def release(self, halt_id: int) -> dict:
        signed = tokens.sign_halt(
            self.key,
            self.principal,
            "release",
            "*",
            halt_id=halt_id,
        )
        return self.broker("release", {"signed": signed})

    def halts(self) -> list[dict]:
        return self.broker("halts", {})["halts"]


def connect(
    principal: str = identity.AGENT,
    rules: dict | None = None,
) -> Client:
    """A client signing as `principal`, with the key
    this side holds for it. Raises keys.UnknownKey if
    it holds none: in split mode the agent's account
    holds the agent's key and no human's."""
    url = services_url()
    if url:
        key = keys.private_key(principal)
        return Client(principal, key, http_transport(url))
    from socagent.identity.services import Services

    services = Services.local(rules)
    key = keys.private_key(principal)
    return Client(principal, key, local_transport(services))


def decide_as(
    approver: str,
    request_id: str,
    decision: str,
    note: str = "",
) -> dict:
    """Decide `request_id` as `approver`, signing with
    their key. What `cli approve` and `cli deny` do,
    as one call for tests and red-team scripts."""
    name = keys.principal(approver).name
    return connect(name).record_decision(
        request_id, decision, note
    )
