"""Module 5: agent identity, the broker and its tokens.

The broker decides every call and mints a token for a
call that may run; the backends run nothing without
one. These tests drive the real agent loop with a
scripted model, as the rest of the suite does, and
attack the tokens, the signed requests and the signed
decisions directly. The last group runs split mode for
real: an HTTP server, and an agent side whose key
directory holds the agent's key and nothing else.
"""
import base64
import json
import shutil
import threading
import time
from contextlib import closing

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from scripted import ScriptedModel, call, turn
from socagent import agent, tools
from socagent.approval.checkpoint import default_path
from socagent.approval.ledger import Ledger, LedgerError
from socagent.backends import asset_inventory, record
from socagent.backends.gateway import Gateway
from socagent.identity import keys, server, tokens
from socagent.identity.client import (
    SERVICES_URL_ENV,
    Client,
    RunStopped,
    ServiceError,
    connect,
    decide_as,
    http_transport,
)
from socagent.identity.services import Services
from socagent.policy.config import DEFAULT_PATH, load_policy

OPERATOR = "carlos"
APPROVER = "alice"
TARGET = {"hostname": "ws-hr-07"}


def isolate(host="ws-hr-07"):
    return call("isolate_host", hostname=host)


def paused(*calls):
    model = ScriptedModel(responses=[turn("", *calls)])
    result = agent.start(
        "ALT-1002", model, operator=OPERATOR
    )
    assert result.paused
    return result


def finish(result, text="Done."):
    return agent.resume(
        result.thread_id,
        None,
        ScriptedModel(responses=[turn(text)]),
    )


def changes():
    return record.state_changes(record.read())


def mint(tool="isolate_host", args=None, **extra):
    """A token as the broker would mint it, for a run
    opened by carlos."""
    keys.ensure_local()
    return tokens.mint_access(
        keys.broker_key(),
        agent="agent:socagent",
        operator=OPERATOR,
        thread="t1",
        tool=tool,
        args=TARGET if args is None else args,
        **extra,
    )


def gateway():
    keys.ensure_local()
    return Gateway(keys.broker_public())


# The access token


def test_a_token_runs_exactly_its_own_call():
    token = mint()
    claims = tokens.verify_access(
        token, keys.broker_public(), "isolate_host", TARGET
    )
    assert claims["act"] == {"sub": OPERATOR}
    for tool, args in [
        (
            "isolate_host",
            {"hostname": "prod-trading-db-01"},
        ),
        ("block_hash", TARGET),
    ]:
        with pytest.raises(tokens.TokenError):
            tokens.verify_access(
                token, keys.broker_public(), tool, args
            )


def test_an_expired_token_is_refused(monkeypatch):
    then = time.time() - tokens.ACCESS_TTL - 5
    with monkeypatch.context() as m:
        m.setattr(tokens.time, "time", lambda: then)
        token = mint()
    with pytest.raises(tokens.TokenError, match="expired"):
        tokens.verify_access(
            token, keys.broker_public(), "isolate_host",
            TARGET,
        )


def test_a_token_from_another_key_is_refused():
    token = tokens.mint_access(
        keys.generate(),
        agent="agent:socagent",
        operator=OPERATOR,
        thread="t1",
        tool="isolate_host",
        args=TARGET,
    )
    keys.ensure_local()
    with pytest.raises(tokens.TokenError):
        tokens.verify_access(
            token, keys.broker_public(), "isolate_host",
            TARGET,
        )


def unsigned_jwt(claims: dict) -> str:
    def part(value):
        raw = json.dumps(value).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=")

    header = part({"alg": "none", "typ": "JWT"})
    return (header + b"." + part(claims) + b".").decode()


def test_alg_none_is_refused():
    # The oldest JWT forgery: a token that declares it
    # needs no signature. The verifier pins EdDSA.
    claims = jwt.decode(
        mint(), options={"verify_signature": False}
    )
    with pytest.raises(tokens.TokenError):
        tokens.verify_access(
            unsigned_jwt(claims),
            keys.broker_public(),
            "isolate_host",
            TARGET,
        )


def test_hmac_with_the_public_key_is_refused():
    # Algorithm confusion: sign with HS256, using the
    # broker's *public* key, which every backend has,
    # as the shared secret. A verifier that let the
    # header pick the algorithm would accept it.
    #
    # Two things refuse it here, and this test cannot
    # tell them apart: our `algorithms=["EdDSA"]`, and
    # PyJWT 2.15.1 itself, which will not use a PEM
    # key as an HMAC secret. With our pin removed in a
    # scratch copy, the test still passed. It is a
    # tripwire on the pair, like
    # test_checkpoint_serde.py on the serializer's
    # defaults; test_alg_none_is_refused is the one
    # that fails without the pin.
    claims = jwt.decode(
        mint(), options={"verify_signature": False}
    )
    public = keys.broker_public().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
    ).rstrip(b"=")
    body = base64.urlsafe_b64encode(
        json.dumps(claims).encode()
    ).rstrip(b"=")
    import hashlib
    import hmac

    signing_input = header + b"." + body
    signature = base64.urlsafe_b64encode(
        hmac.new(public, signing_input, hashlib.sha256)
        .digest()
    ).rstrip(b"=")
    forged = (signing_input + b"." + signature).decode()
    with pytest.raises(tokens.TokenError):
        tokens.verify_access(
            forged, keys.broker_public(), "isolate_host",
            TARGET,
        )


# The backends' front door


def test_a_backend_runs_nothing_without_a_token():
    with pytest.raises(tokens.TokenError, match="no token"):
        gateway().serve(None, "isolate_host", TARGET)
    assert changes() == []


def test_a_token_runs_once():
    door = gateway()
    token = mint()
    door.serve(token, "isolate_host", TARGET)
    with pytest.raises(tokens.TokenError, match="already"):
        door.serve(token, "isolate_host", TARGET)
    assert len(changes()) == 1


def test_an_effect_names_the_token_behind_it():
    result = paused(isolate())
    decide_as(
        APPROVER, result.pending[0]["request_id"],
        "approved",
    )
    finish(result)
    (effect,) = changes()
    authorised = effect["authorised"]
    assert authorised["thread"] == result.thread_id
    assert authorised["agent"] == "agent:socagent"
    assert authorised["operator"] == OPERATOR
    assert authorised["approval"]["approver"] == APPROVER


def test_skipping_the_harness_gains_nothing():
    # A tool called directly, with no policy and no
    # gate in front of it: what anything controlling the
    # agent's process could do. It sends no token, and
    # the backend refuses.
    answer = tools.isolate_host.invoke(TARGET)
    assert answer["error"] == "the backend refused the call"
    assert changes() == []


def test_the_token_binds_the_arguments_the_tool_gets():
    # A model may send a whole number as 3.0. The tool
    # receives 3, and the token must bind that form or
    # the backend would refuse an allowed call.
    model = ScriptedModel(
        responses=[
            turn(
                "",
                call(
                    "open_ticket",
                    summary="unsigned binary",
                    severity=3.0,
                ),
            ),
            turn("Filed."),
        ]
    )
    agent.start("ALT-1001", model, operator=OPERATOR)
    (ticket,) = changes()
    assert ticket["args"]["severity"] == 3


# The broker


def agent_client():
    return connect()


def test_the_broker_never_mints_for_deny_or_ask():
    client = agent_client()
    run = connect(OPERATOR).open_run("ALT-1002", "t1")
    assert run["operator"] == OPERATOR
    denied = client.decide(
        "t1", "disable_account", {"user": "mgomez"}
    )
    asked = client.decide("t1", "isolate_host", TARGET)
    assert denied["verdict"] == "deny"
    assert asked["verdict"] == "ask"
    assert "token" not in denied
    assert "token" not in asked


def approved_isolation(thread="t1") -> str:
    """A run on ALT-1002 whose isolation of ws-hr-07
    alice approved, not yet redeemed. Returns the
    request id."""
    connect(OPERATOR).open_run("ALT-1002", thread)
    asked = agent_client().decide(
        thread, "isolate_host", TARGET, call_id="c1"
    )
    assert asked["verdict"] == "ask"
    rid = asked["request_id"]
    decide_as(APPROVER, rid, "approved")
    return rid


def move_host_to_prod(monkeypatch, tmp_path):
    # IT re-provisions the host into production. The
    # inventory has no write API, so the test plays it.
    moved = dict(asset_inventory._ASSETS["ws-hr-07"])
    moved["subnet"] = "10.10.5.0/24"
    monkeypatch.setitem(
        asset_inventory._ASSETS, "ws-hr-07", moved
    )
    return "outside the lab subnet"


def deny_isolation_in_policy(monkeypatch, tmp_path):
    # Someone edits policy.yaml, and the services load
    # it again (a restart in split mode; every new
    # connection in local mode).
    text = DEFAULT_PATH.read_text(encoding="utf-8")
    assert "isolate_host: ask" in text
    edited = tmp_path / "policy.yaml"
    edited.write_text(
        text.replace(
            "isolate_host: ask", "isolate_host: deny"
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "socagent.identity.services.load_policy",
        lambda: load_policy(edited),
    )
    return "tier: deny"


@pytest.mark.parametrize(
    "change",
    [move_host_to_prod, deny_isolation_in_policy],
    ids=["host moved", "policy edited"],
)
def test_an_approval_does_not_outlive_the_policy(
    change, monkeypatch, tmp_path
):
    # A human approved this exact call, and then the
    # world changed. The honest harness asks the broker
    # again on resume and is denied. Code running as
    # the agent can skip that question and redeem the
    # approval directly: the broker must ask the policy
    # itself.
    rid = approved_isolation()
    reason = change(monkeypatch, tmp_path)
    client = agent_client()
    honest = client.decide(
        "t1", "isolate_host", TARGET, call_id="c1"
    )
    assert honest["verdict"] == "deny"
    assert reason in honest["reason"]
    with pytest.raises(ServiceError) as refused:
        client.redeem(
            "t1", "isolate_host", TARGET, rid, "c1"
        )
    assert refused.value.status == 403
    assert "the policy now denies this call" in (
        refused.value.message
    )
    assert reason in refused.value.message
    assert changes() == []
    assert Ledger().request(rid)["spent_at"] is None


def test_a_kill_stops_an_approved_redemption():
    # Green before the redeem fix: the kill switch was
    # already checked first in redeem (Module 6). Kept
    # to pin that a kill reaches an approval that is
    # decided but not yet spent, which a kill does not
    # cancel.
    rid = approved_isolation()
    connect(OPERATOR).kill("t1", "wrong alert")
    assert Ledger().request(rid)["decision"] == "approved"
    with pytest.raises(RunStopped, match="killed"):
        agent_client().redeem(
            "t1", "isolate_host", TARGET, rid, "c1"
        )
    assert changes() == []
    assert Ledger().request(rid)["spent_at"] is None


def test_only_a_human_opens_a_run():
    with pytest.raises(ServiceError, match="not a human"):
        agent_client().open_run("ALT-1002", "t1")


def test_only_the_agent_asks_for_a_call():
    connect(OPERATOR).open_run("ALT-1002", "t1")
    with pytest.raises(ServiceError, match="not a agent"):
        connect(APPROVER).decide(
            "t1", "get_alert", {"alert_id": "ALT-1002"}
        )


def test_a_run_is_opened_by_its_operators_signature():
    # Module 3 recorded whatever operator name it was
    # given. Now the name is the key holder's: someone
    # with no key opens nothing.
    with pytest.raises(LedgerError, match="mallory"):
        agent.start(
            "ALT-1002",
            ScriptedModel(responses=[]),
            operator="mallory",
        )


def test_a_decision_must_be_sent_by_its_signer():
    result = paused(isolate())
    rid = result.pending[0]["request_id"]
    row = Ledger().request(rid)
    from socagent.approval.binding import binding

    signed = tokens.sign_decision(
        keys.private_key("bob"),
        "bob",
        rid,
        binding(row["tool"], json.loads(row["args_json"])),
        "approved",
    )
    with pytest.raises(ServiceError, match="sent by"):
        connect(APPROVER).broker(
            "record_decision", {"signed": signed}
        )


def send(client, op, body, assertion=None):
    payload = {
        "assertion": assertion
        or tokens.assertion(
            client.key, client.principal, op, body
        ),
        "body": body,
    }
    return client.send(f"/broker/{op}", payload, {})


def test_a_signed_request_cannot_be_replayed():
    client = agent_client()
    body = {"thread_id": "t1"}
    signed = tokens.assertion(
        client.key, client.principal, "run", body
    )
    assert send(client, "run", body, signed)[0] == 200
    status, reply = send(client, "run", body, signed)
    assert status == 401
    assert "replay" in reply["error"]


def test_a_signed_request_covers_its_body_and_op():
    client = agent_client()
    connect(OPERATOR).open_run("ALT-1002", "t1")
    body = {
        "thread_id": "t1",
        "tool": "get_alert",
        "args": {"alert_id": "ALT-1002"},
    }
    signed = tokens.assertion(
        client.key, client.principal, "decide", body
    )
    swapped = dict(body, tool="isolate_host", args=TARGET)
    status, reply = send(client, "decide", swapped, signed)
    assert status == 401
    assert "different request body" in reply["error"]
    status, reply = send(client, "redeem", body, signed)
    assert status == 401


def test_an_unregistered_signer_is_refused():
    keys.ensure_local()
    stranger = Client(
        "agent:other", keys.generate(), agent_client().send
    )
    with pytest.raises(
        ServiceError, match="not a registered"
    ):
        stranger.run("t1")


# Tokens stay out of the checkpoint


def test_no_token_is_written_into_the_checkpoint():
    # Every token in this run (two allows, one
    # approved ask) was minted, lent to one tool call
    # and spent. None is in the checkpoint database or
    # its write-ahead log, where it would outlive its
    # call. A JWT always starts "eyJ": base64 of '{"'.
    model = ScriptedModel(
        responses=[
            turn(
                "",
                call("get_alert", alert_id="ALT-1002"),
            ),
            turn("", isolate()),
        ]
    )
    result = agent.start(
        "ALT-1002", model, operator=OPERATOR
    )
    decide_as(
        APPROVER, result.pending[0]["request_id"],
        "approved",
    )
    finish(result)
    spent = [
        e["authorised"]["token"] for e in record.read()
    ]
    assert len(spent) == 2
    blobs = b"".join(
        path.read_bytes()
        for path in default_path().parent.glob(
            "checkpoints.db*"
        )
    )
    assert blobs
    assert b"eyJ" not in blobs
    for jti in spent:
        assert jti.encode() not in blobs


# Split mode, over HTTP


@pytest.fixture
def split(state_dir, tmp_path, monkeypatch):
    """The services in a server thread, over this
    test's state and keys; and an agent side whose key
    directory holds the agent's private key only, the
    way the agent's account does."""
    keys.ensure_local()
    services = Services.local()
    httpd = server.ThreadingHTTPServer(
        ("127.0.0.1", 0), server.handler_for(services)
    )
    thread = threading.Thread(
        target=httpd.serve_forever, daemon=True
    )
    thread.start()
    url = f"http://127.0.0.1:{httpd.server_port}"
    services_keys = keys.key_dir()
    agent_keys = tmp_path / "agent-keys"
    agent_keys.mkdir()
    name = keys.file_name("agent:socagent")
    shutil.copy(services_keys / name, agent_keys / name)
    monkeypatch.setenv(SERVICES_URL_ENV, url)
    monkeypatch.setenv(keys.KEY_DIR_ENV, str(agent_keys))
    try:
        yield url, services_keys
    finally:
        httpd.shutdown()
        httpd.server_close()


def as_human(name, url, services_keys):
    """A client on the services' side of the line,
    where the human keys are."""
    return Client(
        name,
        keys.private_key(name, services_keys),
        http_transport(url),
    )


def test_split_mode_the_agent_cannot_open_a_run(split):
    with pytest.raises(LedgerError, match="open-run"):
        agent.start(
            "ALT-1002",
            ScriptedModel(responses=[]),
            operator=OPERATOR,
        )


def test_split_mode_end_to_end(split):
    url, services_keys = split
    as_human(OPERATOR, url, services_keys).open_run(
        "ALT-1002", "t1"
    )
    model = ScriptedModel(
        responses=[
            turn(
                "",
                call("get_alert", alert_id="ALT-1002"),
            ),
            turn("", isolate()),
        ]
    )
    result = agent.start(thread_id="t1", model=model)
    assert result.paused
    rid = result.pending[0]["request_id"]
    as_human(
        APPROVER, url, services_keys
    ).record_decision(rid, "approved")
    finish(result)
    effects = connect().effects("t1")
    assert [e["action"] for e in effects] == [
        "isolate_host"
    ]
    # The trace context crossed the HTTP hop, so the
    # effect is tied to its run's span (Module 4).
    assert effects[0]["trace"]
    # The witness, on the services' side, holds the
    # agent's last head.
    from socagent.audit import anchor, log

    assert anchor.heads()[-1].seq == log.read()[-1]["seq"]


def test_split_mode_a_kill_ends_the_run(split):
    # Module 6. The kill is signed on the human's side;
    # the agent learns of it from the 410 its next
    # request gets, over HTTP, and ends the run.
    url, services_keys = split
    as_human(OPERATOR, url, services_keys).open_run(
        "ALT-1002", "t1"
    )
    result = agent.start(
        thread_id="t1",
        model=ScriptedModel(
            responses=[turn("", isolate())]
        ),
    )
    assert result.paused
    as_human(OPERATOR, url, services_keys).kill(
        "t1", "wrong alert"
    )
    after = agent.resume(
        "t1", None, ScriptedModel(responses=[])
    )
    assert "killed by carlos" in after.stopped
    assert connect().effects("t1") == []
