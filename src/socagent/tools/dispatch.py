"""How a tool reaches its backend, from Module 5.

Up to Module 4 a tool called its backend as a Python
function, in the agent's own process. Anything that
controlled that process could call the same function
and skip the harness entirely.

From Module 5 a backend runs only a call that carries
a token the broker minted for it. The policy
middleware obtains the token (an allow from the
broker, or an approval redeemed at the gate) and lends
it to the tool for the length of one call, through
`granted()`. The tool sends the call and the token
through the client; the backend checks the token. A
tool run without a grant sends no token, and the
backend refuses it: the check is the backend's, not
this module's.

The token travels in a context variable, never in the
tool's arguments or result. Arguments and results go
into the conversation, and the conversation goes into
the checkpoint; a bearer token there would outlive the
call it was minted for.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar

_grant: ContextVar[tuple | None] = ContextVar(
    "socagent_grant", default=None
)


@contextmanager
def granted(client, token: str | None):
    """Lend `token` to the tool call made inside."""
    handle = _grant.set((client, token))
    try:
        yield
    finally:
        _grant.reset(handle)


def call(tool: str, args: dict) -> dict:
    """Send one call to its backend, with the token
    lent for it, if any. A backend's refusal comes
    back as the tool's result, so the model reads it
    in the place a result would have been."""
    from socagent.identity.client import (
        ServiceError,
        connect,
    )

    grant = _grant.get()
    client, token = grant if grant else (connect(), None)
    try:
        return client.call(tool, args, token)
    except ServiceError as exc:
        return {
            "error": "the backend refused the call",
            "reason": exc.message,
        }


def presented(tool: str, args: dict) -> dict:
    """`args` as the tool will receive them: validated
    and coerced by the tool's own schema. A model may
    send `severity` as 3.0; the tool receives 3. The
    token binds this form, so the binding the broker
    signs and the one the backend recomputes from the
    arguments it is sent agree. Arguments the schema
    rejects are returned unchanged: the tool will
    refuse them before any backend is called."""
    from pydantic import ValidationError

    from socagent.tools.definitions import BY_NAME

    found = BY_NAME.get(tool)
    schema = getattr(found, "args_schema", None)
    if schema is None:
        return dict(args)
    try:
        model = schema.model_validate(args)
    except ValidationError:
        return dict(args)
    return {k: getattr(model, k) for k in args}
