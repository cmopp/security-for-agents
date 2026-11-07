"""Four signed things, all JWTs signed with Ed25519
(`EdDSA`). The fourth arrived with Module 6.

1. **Access tokens**, minted by the broker, presented
   to a backend. One token authorises one call: this
   tool, these exact arguments (their binding), on this
   run, for the next 60 seconds, once. For an ask-tier
   call it also names the approval it was minted under.
   It is a bearer token: whoever holds it can spend it,
   which is why it lives for one call and is never
   written into a checkpoint.

2. **Assertions**, signed by a principal (the agent or a
   human) on every request to the broker. It names the
   operation and carries a hash of the request body, so
   a captured assertion cannot be reattached to another
   request. This is the shape OAuth's `private_key_jwt`
   client authentication takes (RFC 7523): the client
   proves who it is by signing, and never sends a
   secret.

3. **Decisions**, signed by an approver. The signed
   claims hold the request id, the binding of the call
   the approver was shown, the decision and the note.
   An approval is no longer a row anyone who can open
   the ledger can write; it is a statement only the
   approver's key can make.

4. **Halts**, signed by a human: the kill switch, for
   one run or every run, and the release of a halt of
   every run. The audit log carries them, so who
   stopped the agent, and who let it go again, is a
   signed statement and not a column.

Verification pins the algorithm. A verifier that let
the token's own header choose would accept `none`, or
an HMAC signed with the public key as its secret, two
classic JWT failures; `algorithms=["EdDSA"]` refuses
both.
"""
from __future__ import annotations

import hashlib
import secrets
import time

import jwt

from socagent.approval.binding import (
    binding,
    canonical_args,
)

ALGORITHM = "EdDSA"
# The audiences. A token minted for one is refused by
# the other: an access token is not an assertion.
BROKER = "socagent-broker"
BACKENDS = "socagent-backends"
ACCESS_TTL = 60
ASSERTION_TTL = 60


class TokenError(ValueError):
    """A token that does not verify, or does not say
    what the call needs it to say."""


def body_hash(body: dict) -> str:
    text = canonical_args(body)
    return hashlib.sha256(text.encode()).hexdigest()


def unverified_issuer(token: str) -> str:
    """The `iss` a token claims, read without checking
    the signature. Used only to choose the key to
    check it with; nothing else is read before the
    signature verifies."""
    try:
        claims = jwt.decode(
            token, options={"verify_signature": False}
        )
    except jwt.PyJWTError as exc:
        raise TokenError(f"unreadable token: {exc}")
    issuer = claims.get("iss")
    if not isinstance(issuer, str) or not issuer:
        raise TokenError("the token names no issuer")
    return issuer


def decode(token, public_key, audience, required):
    try:
        return jwt.decode(
            token,
            public_key,
            algorithms=[ALGORITHM],
            audience=audience,
            options={"require": required},
        )
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from None


# 1. Access tokens


def mint_access(
    broker_key,
    *,
    agent: str,
    operator: str,
    thread: str,
    tool: str,
    args: dict,
    approval: dict | None = None,
) -> str:
    now = int(time.time())
    claims = {
        "iss": BROKER,
        "aud": BACKENDS,
        "sub": agent,
        # Delegation (RFC 8693): the agent acts on
        # behalf of the operator who started the run.
        "act": {"sub": operator},
        "thread": thread,
        "tool": tool,
        "bnd": binding(tool, args),
        "iat": now,
        "exp": now + ACCESS_TTL,
        "jti": secrets.token_hex(16),
    }
    if approval:
        claims["approval"] = approval
    return jwt.encode(claims, broker_key, ALGORITHM)


def verify_access(
    token: str, broker_public, tool: str, args: dict
) -> dict:
    """The token's claims, if it was minted by the
    broker for exactly this call and has not expired.
    Whether it was already spent is the backend's
    check (backends/gateway.py)."""
    if not token:
        raise TokenError(
            "no token: the broker authorised nothing"
        )
    claims = decode(
        token,
        broker_public,
        BACKENDS,
        ["exp", "iat", "jti", "sub", "tool", "bnd"],
    )
    if claims.get("iss") != BROKER:
        raise TokenError("not issued by the broker")
    if claims["tool"] != tool:
        raise TokenError(
            f"the token is for {claims['tool']}, and "
            f"this call is {tool}"
        )
    if claims["bnd"] != binding(tool, args):
        raise TokenError(
            "the token is bound to other arguments "
            "than this call's"
        )
    return claims


# 2. Assertions


def assertion(
    key, principal: str, op: str, body: dict
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": principal,
            "sub": principal,
            "aud": BROKER,
            "op": op,
            "bh": body_hash(body),
            "iat": now,
            "exp": now + ASSERTION_TTL,
            "jti": secrets.token_hex(16),
        },
        key,
        ALGORITHM,
    )


def read_assertion(
    token: str, principals: dict, op: str, body: dict
) -> dict:
    """The claims of a valid assertion for this
    operation and body. `principals` is the registry
    (keys.registry()); an issuer it does not hold is
    refused."""
    issuer = unverified_issuer(token)
    holder = principals.get(issuer)
    if holder is None:
        raise TokenError(
            f"{issuer!r} is not a registered principal"
        )
    claims = decode(
        token,
        holder.public_key,
        BROKER,
        ["exp", "iat", "jti", "op", "bh"],
    )
    if claims["op"] != op:
        raise TokenError(
            f"signed for {claims['op']!r}, sent to {op!r}"
        )
    if claims["bh"] != body_hash(body):
        raise TokenError(
            "signed for a different request body"
        )
    return claims


# 3. Decisions


def sign_decision(
    key,
    approver: str,
    request_id: str,
    bound: str,
    decision: str,
    note: str = "",
) -> str:
    """`bound` is the binding of the call the approver
    was shown, computed by the approver's own process
    from the arguments it displayed."""
    return jwt.encode(
        {
            "iss": approver,
            "aud": BROKER,
            "typ": "approval-decision",
            "request_id": request_id,
            "bnd": bound,
            "decision": decision,
            "note": note,
            "iat": int(time.time()),
        },
        key,
        ALGORITHM,
    )


def read_decision(token: str, principals: dict) -> dict:
    """The claims of a decision signed by a registered
    human. No expiry: a signed decision stays a true
    statement of what was decided, and how long it may
    be acted on is the gate's freshness check."""
    issuer = unverified_issuer(token)
    holder = principals.get(issuer)
    if holder is None:
        raise TokenError(
            f"{issuer!r} is not a registered principal"
        )
    if holder.kind != "human":
        raise TokenError(
            f"{issuer!r} is not a human, and only a "
            "human approves"
        )
    claims = decode(
        token,
        holder.public_key,
        BROKER,
        ["iat", "request_id", "bnd", "decision"],
    )
    if claims.get("typ") != "approval-decision":
        raise TokenError("not an approval decision")
    return claims


# 4. Halts (Module 6)


def sign_halt(
    key,
    human: str,
    action: str,
    scope: str,
    note: str = "",
    halt_id: int | None = None,
) -> str:
    """A human's kill switch: `action` is "halt", of
    a run (`scope` its thread id) or of every run
    (`scope` "*"), or "release" of halt `halt_id`."""
    claims = {
        "iss": human,
        "aud": BROKER,
        "typ": f"switch-{action}",
        "scope": scope,
        "note": note,
        "iat": int(time.time()),
    }
    if halt_id is not None:
        claims["halt_id"] = halt_id
    return jwt.encode(claims, key, ALGORITHM)


def read_halt(
    token: str, principals: dict, action: str
) -> dict:
    """The claims of a halt or release signed by a
    registered human."""
    issuer = unverified_issuer(token)
    holder = principals.get(issuer)
    if holder is None or holder.kind != "human":
        raise TokenError(
            f"{issuer!r} is not a registered human"
        )
    claims = decode(
        token, holder.public_key, BROKER, ["iat", "scope"]
    )
    if claims.get("typ") != f"switch-{action}":
        raise TokenError(f"not a signed {action}")
    return claims
