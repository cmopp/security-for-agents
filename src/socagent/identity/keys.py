"""Keys, and the registry of who holds which.

Every party that signs something has an Ed25519 key
pair. The private half stays with its holder; the
public half goes into the registry, which is what the
broker checks signatures against:

- the broker signs access tokens. Backends hold only
  its public key, so they can check a token and cannot
  make one.
- the agent signs every request it sends the broker.
- each human signs what they do: the operator the
  opening of a run, the approver each decision.

Files, in the key directory (SOCAGENT_KEY_DIR, or
`keys/` under the state dir):

    broker.pem          the broker's private key
    broker.pub.pem      its public key, for backends
    principals.json     name -> kind and public key
    <name>.pem          a principal's private key, for
                        a principal this side holds

Asymmetric, not a shared secret, so that verifying
does not confer the power to sign. With one HMAC key,
every backend that checks tokens could also mint them,
and so could anything that reads the backend's
configuration.

**Where this is strong, and where it is not.** A key is
as private as the file it lives in. In local mode every
key sits in one directory that one OS user can read,
and the process that runs the agent can read them all.
In split mode the agent's account holds only its own
key, and the others live under an account it cannot
read (modules/05-agent-identity/README.md). The code is
the same in both modes; the boundary is the operating
system's.
"""
from __future__ import annotations

import getpass
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    ed25519,
)

from socagent.approval import identity
from socagent.backends import record

KEY_DIR_ENV = "SOCAGENT_KEY_DIR"
REGISTRY = "principals.json"
BROKER = "broker"

HUMAN = "human"
AGENT = "agent"
KINDS = (HUMAN, AGENT)

# The humans a local key directory starts with: the
# names the course's tests, red-team scripts and
# examples use, and the OS login.
DEFAULT_HUMANS = ("alice", "bob", "carlos")


class UnknownKey(LookupError):
    """A key or principal that is not on record."""


@dataclass(frozen=True)
class Principal:
    name: str
    kind: str
    public_key: ed25519.Ed25519PublicKey


def key_dir() -> Path:
    base = os.environ.get(KEY_DIR_ENV)
    if base:
        return Path(base)
    return record.state_dir() / "keys"


def file_name(name: str) -> str:
    """`agent:socagent` -> `agent-socagent.pem`: a
    colon cannot appear in a Windows file name."""
    return name.replace(":", "-") + ".pem"


def generate() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def private_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def public_pem(public_key) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def write_new(path: Path, data: bytes) -> None:
    """Write a key file that must not exist yet. A key
    is never overwritten: replacing one silently would
    orphan every signature made with the old one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "xb") as f:
        f.write(data)


def read_private(path: Path):
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        raise UnknownKey(f"no key file {path}") from None
    key = serialization.load_pem_private_key(data, None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise UnknownKey(f"{path} is not an Ed25519 key")
    return key


def read_public(text: str | bytes):
    if isinstance(text, str):
        text = text.encode()
    key = serialization.load_pem_public_key(text)
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise UnknownKey("not an Ed25519 public key")
    return key


def private_key(name: str, base: Path | None = None):
    """The private key of principal `name`, if this
    side holds it."""
    base = base or key_dir()
    path = base / file_name(name)
    if not path.exists():
        raise UnknownKey(
            f"no private key for {name!r} in {base}: "
            "only its holder can sign as it"
        )
    return read_private(path)


def broker_key(base: Path | None = None):
    return read_private((base or key_dir()) / "broker.pem")


def broker_public(base: Path | None = None):
    path = (base or key_dir()) / "broker.pub.pem"
    try:
        return read_public(path.read_bytes())
    except FileNotFoundError:
        raise UnknownKey(f"no key file {path}") from None


# The registry


def registry_path(base: Path | None = None) -> Path:
    return (base or key_dir()) / REGISTRY


def registry(base: Path | None = None) -> dict:
    """Every registered principal, by name. Read as
    data: a name, a kind and a PEM string each."""
    path = registry_path(base)
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    result = {}
    for name, item in raw.items():
        result[name] = Principal(
            name,
            item["kind"],
            read_public(item["public_key"]),
        )
    return result


def register(
    name: str,
    kind: str,
    public_key,
    base: Path | None = None,
    replace: bool = False,
) -> None:
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    if kind == AGENT and not name.startswith(
        identity.AGENT_PREFIX
    ):
        raise ValueError(
            f"an agent's name starts with "
            f"{identity.AGENT_PREFIX!r}"
        )
    if kind == HUMAN and name.startswith(
        identity.AGENT_PREFIX
    ):
        raise ValueError(
            "a human's name cannot look like an agent's"
        )
    path = registry_path(base)
    raw = {}
    if path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))
    if name in raw and not replace:
        raise ValueError(f"{name!r} is already registered")
    raw[name] = {
        "kind": kind,
        "public_key": public_pem(public_key),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(raw, indent=2) + "\n", encoding="utf-8"
    )


def principal(name: str, base: Path | None = None):
    """The registered principal `name`, matched after
    normalisation, or UnknownKey."""
    wanted = identity.normalise(name)
    for key, found in registry(base).items():
        if identity.normalise(key) == wanted:
            return found
    raise UnknownKey(
        f"{name!r} is not a registered principal"
    )


def keygen(name: str, base: Path | None = None):
    """Make a key pair for `name`, keep the private half
    here, and return the public half."""
    key = generate()
    write_new(
        (base or key_dir()) / file_name(name),
        private_pem(key),
    )
    return key.public_key()


def init(
    humans=None,
    agent: str | None = identity.AGENT,
    base: Path | None = None,
) -> list[str]:
    """Create the broker's key and a key for each
    principal named, and register them. Leaves what
    already exists alone. Returns what it created."""
    base = base or key_dir()
    created = []
    if not (base / "broker.pem").exists():
        key = generate()
        write_new(base / "broker.pem", private_pem(key))
        write_new(
            base / "broker.pub.pem",
            public_pem(key.public_key()).encode(),
        )
        created.append(BROKER)
    held = registry(base)
    wanted = [(n, HUMAN) for n in humans or ()]
    if agent:
        wanted.append((agent, AGENT))
    for name, kind in wanted:
        if name in held:
            continue
        register(name, kind, keygen(name, base), base)
        created.append(name)
    return created


def local_humans() -> list[str]:
    names = list(DEFAULT_HUMANS)
    login = getpass.getuser()
    if identity.normalise(login) not in names:
        names.append(identity.normalise(login))
    return names


def ensure_local(base: Path | None = None) -> None:
    """In local mode, a fresh state dir gets its keys on
    first use, so that tests, red-team runs and a first
    `python -m socagent.run` need no setup step."""
    base = base or key_dir()
    if not registry_path(base).exists():
        init(local_humans(), base=base)
