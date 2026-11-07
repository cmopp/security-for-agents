"""The backends' front door, from Module 5.

A real EDR, ticketing system or mail relay is a service
with its own API and its own authentication. It does
not run inside the agent's process and it does not
take the agent's word for anything. This module plays
that part for the mocks: every call arrives with a
token, and the gateway checks it before any backend
function runs.

- **Minted by the broker.** The gateway holds the
  broker's *public* key only. It can tell a broker
  token from any other, and it cannot make one.
- **For exactly this call.** The token names the tool
  and binds the exact arguments (tokens.verify_access).
  A token minted for `get_alert` does not isolate a
  host, and one minted for `isolate_host(ws-hr-07)`
  does not isolate `prod-trading-db-01`.
- **Once.** Every token's id is spent here, in the
  gateway's own store (`spent-tokens.db`), with the
  same one-statement test-and-write the ledger uses
  for approvals. A token copied out of the agent's
  memory and replayed after the agent used it is
  refused.
- **Before it expires.** Sixty seconds from minting.
- **While its run may continue** (Module 6). A token
  minted before a human pulled the kill switch is
  still a good signature for up to sixty seconds. The
  gateway asks the broker's halts about the token's
  run before serving, so a kill stops a live token
  too, not only the next one.

The record of each effect names the token behind it:
the run, the agent, the operator it acted for, and for
an ask-tier call the approval and its approver. Before
Module 5 the record could say what happened; now it
also says who authorised it, in claims nobody without
the broker's key could have written.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from socagent.backends import (
    accounts,
    alert_store,
    asset_inventory,
    edr,
    notifications,
    record,
    telemetry,
    ticketing,
)
from socagent.identity import tokens

SPENT = "spent-tokens.db"

BACKENDS = {
    "get_alert": alert_store.get_alert,
    "lookup_asset": asset_inventory.lookup_asset,
    "search_telemetry": telemetry.search_telemetry,
    "open_ticket": ticketing.open_ticket,
    "isolate_host": edr.isolate_host,
    "block_hash": edr.block_hash,
    "notify_client": notifications.notify_client,
    "disable_account": accounts.disable_account,
}


class Gateway:
    def __init__(
        self,
        broker_public,
        spent: Path | None = None,
        halted=None,
    ):
        self.broker_public = broker_public
        # The broker's halt_reason(thread): why a run
        # may not continue, or "" (Module 6).
        self.halted = halted or (lambda thread: "")
        self.spent = spent or record.state_dir() / SPENT
        self.spent.parent.mkdir(
            parents=True, exist_ok=True
        )
        with closing(sqlite3.connect(self.spent)) as db:
            db.execute(
                "create table if not exists spent ("
                "jti text primary key, at text not null)"
            )
            db.commit()

    def serve(
        self, token: str | None, tool: str, args: dict
    ) -> dict:
        """Run one call, if its token is good. Raises
        TokenError, with the reason, if it is not."""
        from socagent.tools.dispatch import presented

        backend = BACKENDS.get(tool)
        if backend is None:
            raise tokens.TokenError(
                f"no backend serves {tool!r}"
            )
        args = presented(tool, args)
        claims = tokens.verify_access(
            token or "", self.broker_public, tool, args
        )
        stopped = self.halted(str(claims.get("thread")))
        if stopped:
            raise tokens.TokenError(
                f"the token's run may not continue: "
                f"{stopped}"
            )
        if not self.spend(claims["jti"]):
            raise tokens.TokenError(
                "this token was already used: a token "
                "runs one call, once"
            )
        with record.authorised(authority(claims)):
            return backend(**args)

    def spend(self, jti: str) -> bool:
        with closing(
            sqlite3.connect(self.spent, timeout=10)
        ) as db:
            try:
                db.execute(
                    "insert into spent values "
                    "(?, datetime('now'))",
                    (jti,),
                )
                db.commit()
            except sqlite3.IntegrityError:
                return False
        return True


def authority(claims: dict) -> dict:
    """What the record keeps of a token: who and what,
    never the token itself."""
    found = {
        "token": claims["jti"],
        "thread": claims.get("thread"),
        "agent": claims.get("sub"),
        "operator": (claims.get("act") or {}).get("sub"),
    }
    if claims.get("approval"):
        found["approval"] = claims["approval"]
    return found
