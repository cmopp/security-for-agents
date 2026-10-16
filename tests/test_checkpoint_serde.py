"""The checkpoint serializer is a security control, so
it is tested like one (docs/threat-model.md THREAT-11).

These tests assert the *difference* between the stock
serializer and the hardened one, so they double as a
tripwire. If a langgraph or langchain-core release
changes either default, a test here fails, and the note
in src/socagent/approval/checkpoint.py needs rewriting.
A control that silently stops being needed is
harmless; one that silently stops working is not, and
from outside the two look the same.

Carried over from the first version of this course and
re-run against the locked langgraph 1.2.12,
langgraph-checkpoint 4.2.0 and langchain-core 1.6.5.
"""
import json

import ormsgpack
import pytest
from langchain_core.messages import (
    AIMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langgraph.checkpoint.serde.jsonplus import (
    EXT_CONSTRUCTOR_SINGLE_ARG,
    JsonPlusSerializer,
    _msgpack_enc,
)

from socagent.approval.checkpoint import (
    HardenedSerializer,
    open_checkpointer,
)

EXECUTED = []


def marker(text):
    """Stands in for whatever an attacker would rather
    run. Reviving a blob that names this function calls
    it, and os.system is one name away."""
    EXECUTED.append(text)
    return text


def forged_msgpack(module, name, argument):
    """A checkpoint blob naming a callable and its
    argument, as someone who can write the checkpoint
    database would craft it. Nothing the agent writes
    looks like this; the attacker writes the row, so
    the attacker picks the payload."""
    return (
        "msgpack",
        ormsgpack.packb(
            ormsgpack.Ext(
                EXT_CONSTRUCTOR_SINGLE_ARG,
                _msgpack_enc((module, name, argument)),
            ),
            option=(
                ormsgpack.OPT_PASSTHROUGH_DATACLASS
                | ormsgpack.OPT_PASSTHROUGH_DATETIME
                | ormsgpack.OPT_NON_STR_KEYS
            ),
        ),
    )


def forged_lc1(path, kwargs):
    """The legacy JSON path. The agent never writes it,
    but the attacker chooses the type tag, so
    hardening only the format you write hardens the
    wrong half."""
    blob = {
        "lc": 1,
        "type": "constructor",
        "id": list(path),
        "kwargs": kwargs,
    }
    return ("json", json.dumps(blob).encode())


def lc1(*path, **kwargs):
    return {
        "lc": 1,
        "type": "constructor",
        "id": list(path),
        "kwargs": kwargs,
    }


PIPELINE = forged_lc1(
    (
        "langchain_core",
        "runnables",
        "base",
        "RunnableSequence",
    ),
    {
        "first": lc1(
            "langchain_core",
            "prompts",
            "prompt",
            "PromptTemplate",
            template="{x}",
            input_variables=["x"],
        ),
        "last": lc1(
            "langchain_core",
            "output_parsers",
            "string",
            "StrOutputParser",
        ),
    },
)


@pytest.fixture(autouse=True)
def clear_marker():
    EXECUTED.clear()


def test_the_stock_serializer_runs_a_forged_type():
    blob = forged_msgpack(__name__, "marker", "ran")
    JsonPlusSerializer().loads_typed(blob)
    assert EXECUTED == ["ran"]


def test_the_hardened_serializer_does_not():
    blob = forged_msgpack(__name__, "marker", "ran")
    revived = HardenedSerializer().loads_typed(blob)
    assert EXECUTED == []
    # Refused into inert data rather than raising: a
    # checkpoint that cannot be read at all would deny
    # every legitimate resume.
    assert revived == "ran"


def test_the_stock_lc1_path_builds_a_pipeline():
    revived = JsonPlusSerializer().loads_typed(PIPELINE)
    assert type(revived).__name__ == "RunnableSequence"


def test_the_msgpack_allowlist_alone_leaves_lc1_open():
    # Why checkpoint.py overrides _reviver: the msgpack
    # setting does not reach this path.
    serde = JsonPlusSerializer(allowed_msgpack_modules=None)
    revived = serde.loads_typed(PIPELINE)
    assert type(revived).__name__ == "RunnableSequence"


def test_the_hardened_lc1_path_refuses_a_pipeline():
    with pytest.raises(ValueError, match="not allowed"):
        HardenedSerializer().loads_typed(PIPELINE)


def test_pickle_stays_off():
    serde = HardenedSerializer()
    assert serde.pickle_fallback is False
    with pytest.raises(NotImplementedError):
        serde.loads_typed(("pickle", b"anything"))


@pytest.mark.parametrize(
    "message",
    [
        HumanMessage(content="triage ALT-1001"),
        AIMessage(content="looks malicious"),
        SystemMessage(content="you are a SOC agent"),
        ToolMessage(content="{}", tool_call_id="c1"),
    ],
)
def test_messages_still_round_trip(message):
    # Real paused runs resume through this serializer
    # in tests/test_approval.py; this pins the message
    # types one by one.
    serde = HardenedSerializer()
    revived = serde.loads_typed(serde.dumps_typed(message))
    assert type(revived) is type(message)
    assert revived.content == message.content


def test_the_run_uses_the_hardened_serializer():
    saver = open_checkpointer()
    saver.conn.close()
    assert isinstance(saver.serde, HardenedSerializer)
