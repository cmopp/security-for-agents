"""The services as an HTTP server, for split mode.

    python -m socagent.identity.server
    python -m socagent.identity.server --port 8765

Run it under the account that holds the broker's key,
the ledger and the witness, not under the agent's. It
listens on 127.0.0.1 only. Every request carries its
own proof (a signed assertion or a token), so the port
being reachable by other local users grants them
nothing.

Plain HTTP on the loopback interface is a course
simplification. A deployment puts TLS in front, and
often binds the client to its TLS certificate (mTLS,
RFC 8705), so that a token stolen from the agent is
useless from another machine.
"""
from __future__ import annotations

import argparse
import json
import sys
from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer,
)

from opentelemetry import context
from opentelemetry.propagate import extract

from socagent.identity import keys
from socagent.identity.services import Services

DEFAULT_PORT = 8765
# A request body larger than this is refused unread.
MAX_BODY = 1_000_000


def handler_for(services: Services):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                size = int(
                    self.headers.get("Content-Length")
                    or 0
                )
            except ValueError:
                size = -1
            # A negative length would read until the
            # client hangs up.
            if size < 0:
                return self.refuse(400, "bad length")
            if size > MAX_BODY:
                return self.refuse(413, "too big")
            try:
                payload = json.loads(self.rfile.read(size))
            except ValueError:
                return self.refuse(400, "not JSON")
            if not isinstance(payload, dict):
                return self.refuse(400, "not JSON")
            headers = {
                k.lower(): v
                for k, v in self.headers.items()
            }
            # The caller's span, so that the backend's
            # record names it (Module 4).
            token = context.attach(extract(headers))
            try:
                reply = services.handle(
                    self.path, payload, headers
                )
            finally:
                context.detach(token)
            self.reply(reply.status, reply.body)

        def refuse(self, status: int, error: str):
            self.reply(status, {"error": error})

        def reply(self, status: int, body: dict):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header(
                "Content-Type", "application/json"
            )
            self.send_header(
                "Content-Length", str(len(data))
            )
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):
            sys.stderr.write(
                f"[services] {self.address_string()} "
                f"{fmt % args}\n"
            )

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socagent.identity.server"
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT
    )
    args = parser.parse_args(argv)
    if not keys.registry_path().exists():
        print(
            f"No principals in {keys.key_dir()}. Run "
            "`python -m socagent.identity.cli init` "
            "first."
        )
        return 1
    services = Services.local()
    server = ThreadingHTTPServer(
        ("127.0.0.1", args.port), handler_for(services)
    )
    print(
        f"[services] listening on "
        f"http://127.0.0.1:{args.port}\n"
        f"[services] keys:  {keys.key_dir()}\n"
        "[services] Ctrl+C to stop"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
