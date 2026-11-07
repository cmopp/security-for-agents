"""The services: everything the agent's harness talks
to, behind one front door.

Two kinds of request arrive here:

    /broker/<operation>   a JSON body and an assertion
                          signed by a registered
                          principal (tokens.assertion)
    /backends/call        a tool name, its arguments,
                          and an access token in the
                          Authorization header

`handle()` is the only entry point, and both modes go
through it. In local mode the client calls it as a
function, in the same process. In split mode the HTTP
server (server.py) calls it for each request it
receives, in a process running as another OS user. The
checks are the same code either way; what split mode
adds is that the caller cannot reach around them.

Every refusal is an answer, never a crash: a status
and a reason the caller can show. From Module 6 one
status has a meaning of its own: 410 says the run may
not continue at all (killed, halted, or out of model
turns), and the agent's harness ends the run on it.
"""
from __future__ import annotations

from dataclasses import dataclass

from socagent.approval.ledger import Ledger
from socagent.backends.gateway import Gateway
from socagent.identity import keys, tokens
from socagent.identity.broker import (
    OPERATIONS,
    Broker,
    Refused,
    Stopped,
)
from socagent.policy.config import load_policy

# The run may not continue (Module 6).
STOPPED = 410


@dataclass
class Reply:
    status: int
    body: dict


class Services:
    def __init__(self, broker: Broker, gateway: Gateway):
        self.broker = broker
        self.gateway = gateway

    @classmethod
    def local(cls, rules: dict | None = None):
        """The services over this process's state dir
        and key dir. Keys are created on first use
        (keys.ensure_local)."""
        keys.ensure_local()
        ledger = Ledger()
        broker = Broker(
            ledger,
            load_policy(),
            keys.broker_key(),
            keys.registry(),
            rules,
        )
        gateway = Gateway(
            keys.broker_public(),
            halted=broker.halt_reason,
        )
        return cls(broker, gateway)

    def handle(
        self, path: str, payload: dict, headers: dict
    ) -> Reply:
        # Header names are case-insensitive in HTTP, and
        # urllib sends `Traceparent` for `traceparent`.
        headers = {k.lower(): v for k, v in headers.items()}
        try:
            if path == "/backends/call":
                return self.backend(payload, headers)
            if path.startswith("/broker/"):
                return self.operation(
                    path[len("/broker/"):], payload
                )
            return Reply(404, {"error": "no such path"})
        except tokens.TokenError as exc:
            return Reply(401, {"error": str(exc)})
        except Stopped as exc:
            return Reply(STOPPED, {"error": str(exc)})
        except Refused as exc:
            return Reply(403, {"error": str(exc)})
        except (KeyError, TypeError, ValueError) as exc:
            return Reply(
                400,
                {"error": f"malformed request: {exc!r}"},
            )
        except Exception as exc:
            # Anything else is the services' own fault,
            # reported, not raised into the caller's
            # process or the HTTP server's thread.
            return Reply(
                500,
                {
                    "error": "internal error: "
                    f"{type(exc).__name__}: {exc}"
                },
            )

    def operation(self, op: str, payload: dict) -> Reply:
        if op not in OPERATIONS:
            return Reply(404, {"error": f"no {op!r}"})
        body = payload.get("body")
        if not isinstance(body, dict):
            return Reply(400, {"error": "no body"})
        claims = tokens.read_assertion(
            str(payload.get("assertion") or ""),
            self.broker.principals,
            op,
            body,
        )
        if not self.broker.ledger.use_assertion(
            claims["jti"]
        ):
            raise tokens.TokenError(
                "this signed request was already "
                "received: a replay"
            )
        self.broker.sweep()
        result = getattr(self.broker, op)(
            claims["iss"], body
        )
        return Reply(200, result or {})

    def backend(self, payload: dict, headers: dict):
        auth = headers.get("authorization") or ""
        token = (
            auth[len("Bearer "):]
            if auth.startswith("Bearer ")
            else ""
        )
        tool = str(payload["tool"])
        args = payload["args"]
        if not isinstance(args, dict):
            return Reply(400, {"error": "args"})
        result = self.gateway.serve(token, tool, args)
        return Reply(200, {"result": result})
