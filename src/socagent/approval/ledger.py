"""The harness's ledger: who started each run, what it
asked, who answered, and what it has spent.

One SQLite file, `<state dir>/ledger.db`, beside the
checkpoint database rather than inside it. The
checkpoint holds the agent's state; the ledger holds
decisions *about* that state, and the run's spending.
Kept apart, a checkpoint copied back from a backup
replays the run but not its approvals: the ledger
still says the approval was spent, and the gate
refuses it (redteam/03).

Three tables:

- `runs`: one row per run, written when it starts.
  The operator recorded here is the person refused as
  the run's approver.
- `approvals`: one row per held call. The arguments
  stored are the ones the approver is shown, and the
  gate recomputes the binding from them.
- `searches`: one row per telemetry search a run was
  allowed. Module 2 counted these in process memory,
  and a run that pauses and resumes in a new process
  started again from zero (THREAT-4).
- `assertions`: from Module 5, the id of every signed
  request the broker accepted, so that a captured
  request cannot be sent twice.

Every connection is opened for one operation and
closed after it, and every write runs inside
`begin immediate`, which takes SQLite's write lock
before reading. Parallel tool calls run on separate
threads and, from this module, runs span processes, so
a check-then-write has to be one locked step. A
Python lock would cover the threads of one process
only.

Nothing here stops a process running as the same OS
user from editing the file (THREAT-10, THREAT-11).
From Module 5 the ledger belongs to the broker, not to
the agent. In split mode it lives under an account the
agent's cannot read, and in either mode a decision row
counts only if it carries the approver's signature
(`signature`, checked by the gate).
"""
from __future__ import annotations

import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from socagent.approval import identity
from socagent.approval.binding import canonical_args
from socagent.audit import anchor, events
from socagent.backends import record

FILE_NAME = "ledger.db"

SCHEMA = """
create table if not exists runs (
    thread_id  text primary key,
    alert_id   text not null,
    operator   text not null,
    started_at text not null
);
create table if not exists approvals (
    request_id    text primary key,
    thread_id     text not null,
    tool          text not null,
    args_json     text not null,
    policy_reason text not null,
    rationale     text not null,
    requested_by  text not null,
    requested_at  text not null,
    decision      text,
    approver      text,
    note          text,
    decided_at    text,
    spent_at      text,
    signature     text
);
create table if not exists searches (
    thread_id text not null,
    at        text not null
);
create table if not exists assertions (
    jti text primary key,
    at  text not null
);
"""

DECISIONS = ("approved", "denied")


class LedgerError(ValueError):
    """A decision the ledger refuses to record."""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )


def new_thread_id() -> str:
    return f"run-{secrets.token_hex(4)}"


def default_path() -> Path:
    return record.state_dir() / FILE_NAME


class Ledger:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path or default_path())
        self.path.parent.mkdir(
            parents=True, exist_ok=True
        )
        with self.connect() as conn:
            conn.executescript(SCHEMA)
            migrate(conn)

    @contextmanager
    def connect(self, write: bool = False):
        conn = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        conn.row_factory = sqlite3.Row
        try:
            if write:
                conn.execute("begin immediate")
            yield conn
            if write:
                conn.execute("commit")
        except BaseException:
            if conn.in_transaction:
                conn.execute("rollback")
            raise
        finally:
            conn.close()

    # Runs

    def start_run(
        self, thread_id: str, alert_id: str, operator: str
    ) -> None:
        if not identity.normalise(operator):
            raise LedgerError(
                "a run needs an operator: someone has "
                "to have started it"
            )
        with self.connect(write=True) as conn:
            try:
                conn.execute(
                    "insert into runs values (?, ?, ?, ?)",
                    (thread_id, alert_id, operator, now()),
                )
            except sqlite3.IntegrityError:
                raise LedgerError(
                    f"thread {thread_id!r} already holds "
                    "a run; resume it or pick another id"
                ) from None

    def run(self, thread_id: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute(
                "select * from runs where thread_id = ?",
                (thread_id,),
            ).fetchone()
        return dict(row) if row else None

    # Searches

    def take_search(
        self, thread_id: str, cap: int
    ) -> int | None:
        """Count one more search for the run, if it is
        under `cap`. Returns the search's number, or
        None when the cap is reached. The count and the
        insert happen under one write lock."""
        with self.connect(write=True) as conn:
            n = self.searches(conn, thread_id)
            if n >= cap:
                return None
            conn.execute(
                "insert into searches values (?, ?)",
                (thread_id, now()),
            )
            return n + 1

    def searches(self, conn, thread_id: str) -> int:
        return conn.execute(
            "select count(*) from searches "
            "where thread_id = ?",
            (thread_id,),
        ).fetchone()[0]

    # Signed requests (Module 5)

    def use_assertion(self, jti: str) -> bool:
        """Record a signed request's id. False if it
        was seen before: a replay."""
        with self.connect(write=True) as conn:
            try:
                conn.execute(
                    "insert into assertions values (?, ?)",
                    (jti, now()),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    # Approvals: the agent's side

    def record_request(
        self,
        request_id: str,
        thread_id: str,
        tool: str,
        args: dict,
        policy_reason: str,
        rationale: str,
        requested_by: str = identity.AGENT,
    ) -> None:
        """Register a held call. A resumed run asks
        again with the same id, and the request already
        on record, decided or not, is left as it is."""
        with self.connect(write=True) as conn:
            conn.execute(
                "insert or ignore into approvals ("
                "request_id, thread_id, tool, "
                "args_json, policy_reason, rationale, "
                "requested_by, requested_at) "
                "values (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    request_id,
                    thread_id,
                    tool,
                    canonical_args(args),
                    policy_reason,
                    rationale,
                    requested_by,
                    now(),
                ),
            )

    def spend(self, request_id: str) -> bool:
        """Mark an approval used, once. The test and
        the write are one statement, so two resumes
        racing on one approval cannot both win."""
        with self.connect(write=True) as conn:
            cursor = conn.execute(
                "update approvals set spent_at = ? "
                "where request_id = ? "
                "and decision = 'approved' "
                "and spent_at is null",
                (now(), request_id),
            )
            return cursor.rowcount == 1

    # Approvals: the approver's side

    def request(self, request_id: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute(
                "select * from approvals "
                "where request_id = ?",
                (request_id,),
            ).fetchone()
        return dict(row) if row else None

    def requests(
        self,
        thread_id: str | None = None,
        pending_only: bool = False,
    ) -> list[dict]:
        query = "select * from approvals where 1 = 1"
        params: list = []
        if thread_id is not None:
            query += " and thread_id = ?"
            params.append(thread_id)
        if pending_only:
            query += " and decision is null"
        query += " order by requested_at, request_id"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def decide(
        self,
        request_id: str,
        decision: str,
        approver: str,
        note: str = "",
        signature: str = "",
    ) -> dict:
        """Record a human's answer, once.

        From Module 5 the broker calls this after
        checking the approver's signature, and stores
        the signed decision with the row. A decision
        written without one is recorded, and the gate
        refuses to act on it.

        Segregation of duties is checked here, so the
        CLI refuses a self-approval at once, and again
        at the gate, which does not trust that this
        method was the one that wrote the row."""
        if decision not in DECISIONS:
            raise LedgerError(
                f"decision must be one of {DECISIONS}, "
                f"got {decision!r}"
            )
        with self.connect(write=True) as conn:
            row = conn.execute(
                "select a.*, r.operator from approvals a "
                "left join runs r using (thread_id) "
                "where a.request_id = ?",
                (request_id,),
            ).fetchone()
            if row is None:
                raise LedgerError(
                    f"no approval request {request_id!r}"
                )
            if row["decision"] is not None:
                raise LedgerError(
                    f"{request_id} was already "
                    f"{row['decision']} by "
                    f"{row['approver']}"
                )
            problem = identity.approver_problem(
                approver, row["operator"]
            )
            if problem:
                raise LedgerError(problem)
            conn.execute(
                "update approvals set decision = ?, "
                "approver = ?, note = ?, decided_at = ?, "
                "signature = ? where request_id = ?",
                (
                    decision,
                    approver,
                    note,
                    now(),
                    signature or None,
                    request_id,
                ),
            )
        row = self.request(request_id)
        # The decision goes on the audit log, from the
        # approver's process, and the log's head is
        # anchored at once (Module 4). A row written
        # into this file by any other route has no such
        # entry, and reconciliation reports the gap.
        events.approval_decided(row)
        anchor.seal()
        return row


def migrate(conn) -> None:
    """Bring a ledger written by Modules 3-4 up to this
    schema: add the `signature` column. Old rows keep a
    null there, and the gate refuses them."""
    columns = {
        row[1]
        for row in conn.execute(
            "pragma table_info(approvals)"
        )
    }
    if "signature" not in columns:
        conn.execute(
            "alter table approvals "
            "add column signature text"
        )
