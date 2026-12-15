"""Switch one safeguard off, and see which tests go red.

The tables in the Module 3 to 6 READMEs say, for each
safeguard, which tests fail without it. This plugin
reproduces them. It is loaded with `-p`:

    $env:PYTHONPATH = "tests\\plugins"
    .venv\\Scripts\\python -m pytest -p switchoff `
        --switch-off m06.egress

How it switches a safeguard off: before any test module
is imported, it copies `src/` (and `policy.yaml`, which
`policy/config.py` finds three folders above itself)
into a temporary folder, makes one exact edit in the
copy, and puts the copy first on `sys.path` and on
`PYTHONPATH`. The code under test is the copy, in this
process and in every subprocess a test starts (the
two-process lock test, the approver in a second
process, split mode over HTTP). Nothing in `src/` is
touched.

Each switch was written against one tag's code. If its
snippet is not in the code under test, the run stops
and says so, rather than running the suite unchanged
and reporting a safeguard that "did not matter".

    python tests/plugins/switchoff.py

lists the switches. Which tests each one turns red is
in the module READMEs, not here: predict first, then
run.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest


@dataclass(frozen=True)
class Edit:
    file: str  # under src/socagent/
    old: str
    new: str


@dataclass(frozen=True)
class Switch:
    name: str
    tag: str
    what: str
    edits: tuple[Edit, ...]


def off(condition: str) -> str:
    """`condition` (an `if` line) made never true."""
    return condition.replace("if ", "if False and ", 1)


GATE3 = "approval/gate.py"
LOG = "audit/log.py"
WHO = "audit/whodunnit.py"
GATE = "backends/gateway.py"
TOKENS = "identity/tokens.py"
SERVICES = "identity/services.py"
DISPATCH = "tools/dispatch.py"
BROKER = "identity/broker.py"
LEDGER = "approval/ledger.py"

# The redeem path's policy check, added on main after
# m06-capstone.
REDEEM_POLICY = (
    "        if decision.verdict is Verdict.DENY:\n"
    "            raise Refused(\n"
    '                "the policy now denies this call: "\n'
)

SWITCHES = (
    # Module 3: the gate's seven checks, one by one.
    Switch(
        "m03.check-1",
        "m03-approval",
        "check 1, named and on record",
        (
            Edit(
                GATE3,
                "        if row is None:\n",
                "        if False:\n",
            ),
        ),
    ),
    Switch(
        "m03.check-2",
        "m03-approval",
        "check 2, this run",
        (
            Edit(
                GATE3,
                'if row["thread_id"] != self.thread_id:',
                "if False:",
            ),
        ),
    ),
    Switch(
        "m03.check-3",
        "m03-approval",
        "check 3, this call",
        (
            Edit(
                GATE3,
                "if not isinstance(shown, dict) or "
                "binding(",
                "if False and binding(",
            ),
        ),
    ),
    Switch(
        "m03.check-4",
        "m03-approval",
        "check 4, approved",
        (
            Edit(
                GATE3,
                'if row["decision"] != "approved":',
                "if False:",
            ),
        ),
    ),
    Switch(
        "m03.check-5",
        "m03-approval",
        "check 5, a separate person",
        (
            Edit(
                GATE3,
                "        if problem:\n"
                "            return GateResult(False, "
                'f"{named}: {problem}")',
                "        if False:\n"
                "            return GateResult(False, "
                'f"{named}: {problem}")',
            ),
        ),
    ),
    Switch(
        "m03.check-6",
        "m03-approval",
        "check 6, fresh",
        (
            Edit(
                GATE3,
                "if age > self.ttl:",
                "if False:",
            ),
        ),
    ),
    Switch(
        "m03.check-7",
        "m03-approval",
        "check 7, unspent",
        (
            Edit(
                GATE3,
                "if not self.ledger.spend(named):",
                "if False:",
            ),
        ),
    ),
    # Module 4: the audit log's two locks.
    Switch(
        "m04.no-lock",
        "m04-audit",
        "the log's lock, both halves",
        (
            Edit(
                LOG,
                "    with _threads, open(lock, \"a+b\") "
                "as handle:\n"
                "        _lock(handle)\n"
                "        try:\n"
                "            yield\n"
                "        finally:\n"
                "            _unlock(handle)\n",
                "    yield\n",
            ),
        ),
    ),
    Switch(
        "m04.python-lock-only",
        "m04-audit",
        "the log's OS file lock (the Python lock "
        "stays)",
        (
            Edit(
                LOG,
                "        _lock(handle)\n"
                "        try:\n"
                "            yield\n"
                "        finally:\n"
                "            _unlock(handle)\n",
                "        yield\n",
            ),
        ),
    ),
    # Module 4, added on main after m06-capstone: the
    # verifier's four checks for a missing or empty
    # record. The tests delete the evidence; these
    # switches ask whether the tests notice a verifier
    # that no longer looks.
    Switch(
        "m04.verify-log",
        "main",
        "--verify's check for an empty decision log",
        (
            Edit(
                WHO,
                "    if not records.entries:\n",
                off("    if not records.entries:\n"),
            ),
        ),
    ),
    Switch(
        "m04.verify-witness",
        "main",
        "--verify's check for a witness with no head",
        (
            Edit(
                WHO,
                "    if not anchor.heads():\n",
                off("    if not anchor.heads():\n"),
            ),
        ),
    ),
    Switch(
        "m04.verify-spans",
        "main",
        "--verify's check for an empty span record",
        (
            Edit(
                WHO,
                "    if not records.spans:\n",
                off("    if not records.spans:\n"),
            ),
        ),
    ),
    Switch(
        "m04.verify-backend",
        "main",
        "--verify's check for an empty backend record",
        (
            Edit(
                WHO,
                "    if authorised and not "
                "records.backend:\n",
                "    if False and authorised and not "
                "records.backend:\n",
            ),
        ),
    ),
    # Module 5: authority outside the agent.
    Switch(
        "m05.signature",
        "m05-identity",
        "check 5, the approver's signature",
        (
            Edit(
                GATE3,
                "    if not require_signature:\n",
                "    if True:\n",
            ),
        ),
    ),
    Switch(
        "m05.gateway-token",
        "m05-identity",
        "the gateway's token check (every call is "
        "served, with any token or none)",
        (
            Edit(
                GATE,
                "        claims = tokens.verify_access(\n"
                '            token or "", '
                "self.broker_public, tool, args\n"
                "        )\n",
                "        import secrets\n"
                "\n"
                '        claims = {"jti": '
                "secrets.token_hex(16)}\n",
            ),
        ),
    ),
    Switch(
        "m05.spend-once",
        "m05-identity",
        "spending a token once",
        (
            Edit(
                GATE,
                'if not self.spend(claims["jti"]):',
                'if False and self.spend(claims["jti"]):',
            ),
        ),
    ),
    Switch(
        "m05.token-in-result",
        "m05-identity",
        "lending the token through a context "
        "variable (the token is copied into the "
        "tool's result instead)",
        (
            Edit(
                DISPATCH,
                "        return client.call(tool, args, "
                "token)\n",
                "        return {\n"
                "            **client.call(tool, args, "
                "token),\n"
                '            "token": token,\n'
                "        }\n",
            ),
        ),
    ),
    Switch(
        "m05.replay",
        "m05-identity",
        "refusing a replayed signed request",
        (
            Edit(
                SERVICES,
                "if not self.broker.ledger.use_assertion(",
                off(
                    "if not self.broker.ledger."
                    "use_assertion("
                ),
            ),
        ),
    ),
    Switch(
        "m05.body-hash",
        "m05-identity",
        "the body hash in a signed request",
        (
            Edit(
                TOKENS,
                'if claims["bh"] != body_hash(body):',
                "if False:",
            ),
        ),
    ),
    Switch(
        "m05.algorithms",
        "m05-identity",
        'the pin algorithms=["EdDSA"] (the token\'s '
        "header picks the algorithm instead: none "
        "skips the signature, HS256 uses the public "
        "key as its secret)",
        (
            Edit(
                TOKENS,
                "    try:\n"
                "        return jwt.decode(\n"
                "            token,\n"
                "            public_key,\n"
                "            algorithms=[ALGORITHM],\n"
                "            audience=audience,\n"
                '            options={"require": '
                "required},\n"
                "        )\n",
                "    from cryptography.hazmat.primitives "
                "import (\n"
                "        serialization as s,\n"
                "    )\n"
                "\n"
                "    try:\n"
                "        alg = jwt.get_unverified_header("
                "token)\n"
                '        alg = alg.get("alg")\n'
                "        key = public_key\n"
                '        if alg == "HS256":\n'
                "            key = key.public_bytes(\n"
                "                s.Encoding.PEM,\n"
                "                s.PublicFormat."
                "SubjectPublicKeyInfo,\n"
                "            )\n"
                '        if alg == "none":\n'
                "            key = None\n"
                "        return jwt.api_jwt.PyJWT(\n"
                "            options={\n"
                '                "enforce_minimum_key_'
                'length": False\n'
                "            }\n"
                "        ).decode(\n"
                "            token,\n"
                "            key,\n"
                "            algorithms=[alg],\n"
                "            audience=audience,\n"
                "            options={\n"
                '                "require": required,\n'
                '                "verify_signature": '
                'alg != "none",\n'
                "            },\n"
                "        )\n",
            ),
        ),
    ),
    Switch(
        "m05.redeem-policy",
        "main",
        "the policy's second look at redemption",
        (
            Edit(
                BROKER,
                REDEEM_POLICY,
                off(REDEEM_POLICY),
            ),
        ),
    ),
    # Module 6: blast radius and the kill switch.
    Switch(
        "m06.turn-hook",
        "m06-capstone",
        "the harness asking for a turn",
        (
            Edit(
                "limits/middleware.py",
                "        self.client.turn(self.thread_id)"
                "\n",
                "",
            ),
        ),
    ),
    Switch(
        "m06.turn-per-process",
        "m06-capstone",
        "the turn count in the ledger (counted in "
        "the broker object's memory instead)",
        (
            Edit(
                BROKER,
                "        n = self.ledger.take_step("
                'thread_id, "turn", cap)\n',
                "        turns = self.__dict__.setdefault"
                '("_turns", {})\n'
                "        n = turns.get(thread_id, 0) + 1\n"
                "        turns[thread_id] = n\n"
                "        n = n if n <= cap else None\n",
            ),
        ),
    ),
    Switch(
        "m06.call-cap",
        "m06-capstone",
        "the tool-call cap",
        (
            Edit(
                BROKER,
                "            if self.ledger.take_step(\n"
                '                thread_id, "call", cap\n',
                "            if False and "
                "self.ledger.take_step(\n"
                '                thread_id, "call", cap\n',
            ),
        ),
    ),
    Switch(
        "m06.count-reentry",
        "m06-capstone",
        "not counting the paused call again on "
        "re-entry",
        (
            Edit(
                BROKER,
                "        if reentry is None:\n"
                "            cap",
                "        if True:\n"
                "            cap",
            ),
        ),
    ),
    Switch(
        "m06.egress",
        "m06-capstone",
        "the egress rule",
        (
            Edit(
                "policy/engine.py",
                '    "notify_client": notify_client_rule,'
                "\n",
                "",
            ),
        ),
    ),
    Switch(
        "m06.repeat",
        "m06-capstone",
        "the repeat rule",
        (
            Edit(
                BROKER,
                "else lambda rows: self.repeat(",
                "else lambda rows: None and "
                "self.repeat(",
            ),
        ),
    ),
    Switch(
        "m06.repeat-unlocked",
        "m06-capstone",
        "the repeat rule's write lock (the rule "
        "reads the requests, then the insert takes "
        "the lock)",
        (
            Edit(
                BROKER,
                "            earlier = "
                "self.ledger.record_request(\n",
                "            earlier = None if reentry "
                "else self.repeat(\n"
                "                self.ledger.requests("
                "thread_id), tool, args\n"
                "            )\n"
                "            earlier = earlier or "
                "self.ledger.record_request(\n",
            ),
            Edit(
                BROKER,
                "                unless=None\n"
                "                if reentry\n",
                "                unless=None\n"
                "                if True\n",
            ),
        ),
    ),
    Switch(
        "m06.sweep",
        "m06-capstone",
        "the sweep that expires pending requests",
        (
            Edit(
                BROKER,
                "    def sweep(self) -> None:\n",
                "    def sweep(self) -> None:\n"
                "        return\n",
            ),
        ),
    ),
    Switch(
        "m06.gateway-halt",
        "m06-capstone",
        "the gateway's halt check",
        (
            Edit(
                GATE,
                "self.halted = halted or ",
                "self.halted = None or ",
            ),
        ),
    ),
    Switch(
        "m06.broker-halt",
        "m06-capstone",
        "the broker's halt check",
        (
            Edit(
                BROKER,
                "    def live(self, thread_id: str) -> "
                "None:\n"
                "        reason = "
                "self.halt_reason(thread_id)\n",
                "    def live(self, thread_id: str) -> "
                "None:\n"
                '        reason = ""\n',
            ),
        ),
    ),
    Switch(
        "m06.release-signature",
        "m06-capstone",
        "verifying a release's signature",
        (
            Edit(
                BROKER,
                "    def released(self, halt: dict) -> "
                "bool:\n",
                "    def released(self, halt: dict) -> "
                "bool:\n"
                "        return True\n",
            ),
        ),
    ),
    Switch(
        "m06.human-only",
        "m06-capstone",
        "only a human pulls the switch",
        (
            Edit(
                BROKER,
                "        self.require(caller, keys.HUMAN, "
                'f"{action} runs")\n',
                "",
            ),
            Edit(
                BROKER,
                '                f"the {action} does not '
                'verify: {exc}"\n'
                "            ) from None\n"
                '        if claims["iss"] != caller:\n',
                '                f"the {action} does not '
                'verify: {exc}"\n'
                "            ) from None\n"
                "        if False:\n",
            ),
        ),
    ),
)

BY_NAME = {s.name: s for s in SWITCHES}


def pytest_addoption(parser):
    parser.addoption(
        "--switch-off",
        metavar="NAME",
        help="the safeguard to switch off (see "
        "python tests/plugins/switchoff.py)",
    )


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(early_config):
    """Runs before conftest.py and every test module
    are imported: the last moment to decide which
    `socagent` they will import."""
    name = early_config.known_args_namespace.switch_off
    if not name:
        return
    switch = BY_NAME.get(name)
    if switch is None:
        raise pytest.UsageError(
            f"no switch {name!r}; list them with "
            "python tests/plugins/switchoff.py"
        )
    if "socagent" in sys.modules:
        raise pytest.UsageError(
            "socagent was imported before the switch "
            "could be applied"
        )
    root = Path(early_config.rootpath)
    copy = Path(tempfile.mkdtemp(prefix="switchoff-"))
    early_config.stash[COPY] = copy
    shutil.copytree(
        root / "src",
        copy / "src",
        ignore=shutil.ignore_patterns(
            "__pycache__", "*.egg-info"
        ),
    )
    shutil.copy2(root / "policy.yaml", copy)
    try:
        for edit in switch.edits:
            apply(copy / "src" / "socagent", edit, switch)
    except pytest.UsageError:
        # pytest_unconfigure does not run after an
        # error this early.
        shutil.rmtree(copy, ignore_errors=True)
        raise
    src = str(copy / "src")
    sys.path.insert(0, src)
    os.environ["PYTHONPATH"] = os.pathsep.join(
        p
        for p in (src, os.environ.get("PYTHONPATH"))
        if p
    )
    early_config.stash[SWITCH] = switch


def apply(package: Path, edit: Edit, switch: Switch):
    path = package / edit.file
    text = path.read_text(encoding="utf-8")
    # Git may check files out with CRLF; the snippets
    # are written with LF.
    text = text.replace("\r\n", "\n")
    found = text.count(edit.old)
    if found != 1:
        raise pytest.UsageError(
            f"{switch.name} was written for "
            f"{switch.tag}, and its snippet occurs "
            f"{found} times in src/socagent/{edit.file}"
            " here (it must occur once). This code is "
            "not the code the switch knows."
        )
    path.write_text(
        text.replace(edit.old, edit.new),
        encoding="utf-8",
    )


COPY = pytest.StashKey[Path]()
SWITCH = pytest.StashKey[Switch]()


def pytest_report_header(config):
    switch = config.stash.get(SWITCH, None)
    if switch is None:
        return None
    return (
        f"switched off: {switch.what} ({switch.name},"
        f" written for {switch.tag}); code under "
        f"test: {config.stash[COPY] / 'src'}"
    )


def pytest_unconfigure(config):
    copy = config.stash.get(COPY, None)
    if copy is not None:
        shutil.rmtree(copy, ignore_errors=True)


if __name__ == "__main__":
    for s in SWITCHES:
        print(f"{s.name:24} {s.tag:14} {s.what}")
