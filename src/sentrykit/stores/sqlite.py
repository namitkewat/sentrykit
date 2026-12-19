"""SQLite backends: an audit sink whose database orders the chain, a grant store, and a
counter store.

All are built on the standard library's :mod:`sqlite3` and nothing else, and all exist for
the deployment the file-backed and in-memory stores stop short of: **several worker processes
on one host**.
:class:`~sentrykit.stores.jsonl.JsonlAuditSink` coordinates its writers with an advisory lock
beside the log, and :class:`~sentrykit.stores.jsonfile.JsonFileGrantStore` replaces a whole
document and can lose one of two concurrent grants. Here the database does the ordering:

* **The tail is read and the next record appended inside one transaction.**
  :meth:`SqliteAuditSink.exclusive` is ``BEGIN IMMEDIATE`` followed by a read of the last
  row, and the write made inside it is the ``INSERT`` and the ``COMMIT``. SQLite admits one
  writer at a time, so two processes cannot both chain onto the same tail, and the primary
  key on ``sequence`` refuses the second record even from a writer that skips the protocol.
  This is the model a networked database backend would follow, with its own transaction in
  place of SQLite's.
* **A record is durable when :meth:`SqliteAuditSink.write` returns.** The commit happens in
  the write rather than when the exclusive block ends, because that is what the
  :class:`~sentrykit.stores.base.AuditSink` contract promises and what a fan-out's error
  policy is wrapped around. ``synchronous=FULL`` is the default, so the commit reaches the
  disk before it is acknowledged: an audit record that was acknowledged survives a power
  cut. That costs a disk sync per record; ``synchronous="normal"`` trades it away and keeps
  only what the JSONL sink offers by default, survival of a process crash.
* **Write-ahead logging where the filesystem allows it.** Readers then never block the writer
  and the writer never blocks them. Where the filesystem cannot support it SQLite stays in
  its rollback-journal mode, which is slower under contention and exactly as correct.
* **One connection per object, behind a lock.** A transaction belongs to a connection, so two
  threads sharing one must not interleave statements inside it; a lock states that directly,
  and is a fair, cheap queue for the threads of one process. SQLite's own file lock, with a
  busy timeout so a writer waits rather than fails, is what orders *processes* and separate
  objects over one file. A connection per thread would have made the threads of one process
  contend through that timeout instead, which retries on a sleep and has no queue.
* **Nothing torn to repair.** An append interrupted by a crash is rolled back by SQLite's
  journal the next time the file is opened, so there is no half-written record to set aside.

The counter store rests on the first of those points alone. A budget charge is a read, a
comparison and a write, and :meth:`SqliteCounterStore.charge` makes all three inside one
``BEGIN IMMEDIATE`` transaction, so two workers racing for the last unit of a budget are
ordered by the database and exactly one of them is told it has room.

One database file may hold the audit table, the grant tables and the counter table; each
object creates only its own tables, and ``PRAGMA user_version`` versions the file as a whole.
While it is open in write-ahead mode the database is three files — the one named, plus
``-wal`` and ``-shm`` beside it — so it is copied with SQLite's backup command, or after every
writer has closed it, never by copying the named file alone.

Two limits, stated here because they are easy to assume away. This is a **local file**: the
locking that orders writers is the operating system's, and it is not reliable on a network
filesystem. And a connection must not cross a ``fork``: an object built in a parent process
will not use its connection in a child — a write is refused, and so is a grant store's read —
so each worker builds its own.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Generator, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Final, Literal, NamedTuple, TypeVar

from sentrykit.audit import (
    GENESIS_HASH,
    AuthzAuditRecord,
    ChainVerdict,
    canonical_json,
    verify_chain,
)
from sentrykit.budgets import BudgetCharge, ChargeResult, decimal_text, spend
from sentrykit.cedar import Entity, EntityRef
from sentrykit.context import Principal
from sentrykit.errors import AuditUnavailable, ConfigurationError, CounterUnavailable
from sentrykit.registry import DSN, register_counter_store
from sentrykit.stores.base import AuditWindow, GrantRecord, GrantSpec

# The two decoders the JSON grant store reads its document with. Imported rather than
# restated so that a stored grant and a stored entity mean the same thing in both stores.
from sentrykit.stores.jsonfile import _decode_entities, _decode_grants
from sentrykit.stores.memory import InMemoryGrantStore, check_grant

__all__ = [
    "SCHEMA_VERSION",
    "SqliteAuditSink",
    "SqliteCounterStore",
    "SqliteGrantStore",
    "Synchronous",
]

_LOGGER: Final = logging.getLogger("sentrykit.stores.sqlite")

_T = TypeVar("_T")

SCHEMA_VERSION: Final = 1
"""The schema version stamped into ``PRAGMA user_version``, and the newest one this reader opens.

A file stamped with a later version is refused rather than read: a newer sentrykit may keep
something in it this one would not know to preserve.
"""

Synchronous = Literal["full", "normal"]
"""How hard a commit is pushed to disk. ``full`` survives a power cut; ``normal`` survives a
process crash and may lose the last commits to a power cut, without corrupting the file."""

_SYNCHRONOUS: Final[Mapping[str, str]] = {
    "full": "PRAGMA synchronous=FULL",
    "normal": "PRAGMA synchronous=NORMAL",
}
"""The pragma for each setting. A pragma takes no bound parameter, so the statement is chosen
from this table and never assembled from what a caller passed."""

_DEFAULT_TIMEOUT: Final = 10.0
"""Seconds a writer waits for another writer before giving up.

A writer holds the database for one record or one grant. Waiting this long means something is
wrong with the holder, and an authorization decision should not hang behind it indefinitely.
"""

_RETRY_PAUSE: Final = 0.005
"""Seconds between attempts at the few statements SQLite's busy timeout does not cover."""

_BATCH: Final = 500
"""How many audit rows one read fetches. A read holds no lock between batches."""

_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


# --- opening a database -------------------------------------------------------------------


def _database_path(path: str | Path, owner: str) -> Path:
    """Read a constructor's ``path`` argument, refusing the one spelling that is not a file.

    Raises:
        ConfigurationError: For ``:memory:``. A database that lives inside one connection is
            not a log or a store another process, or even another connection, can see.
    """
    if str(path).strip() == ":memory:":
        raise ConfigurationError(
            f"{owner} cannot use ':memory:'; a SQLite backend is a file other writers can "
            "open, and memory:// is the in-process backend"
        )
    return Path(path)


def _is_contention(error: sqlite3.Error) -> bool:
    """Whether ``error`` says another connection was in the way, rather than that it failed."""
    code = getattr(error, "sqlite_errorcode", None)
    return isinstance(code, int) and code & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


def _waiting_out(operation: Callable[[], _T], deadline: float) -> _T:
    """Run ``operation``, retrying while another connection is in its way.

    SQLite's busy timeout covers an ordinary statement. It does not cover the switch into
    write-ahead mode, which several workers starting together all attempt at once and which
    reports the collision immediately, so that step is waited out here for the same bounded
    time.

    Raises:
        sqlite3.Error: Whatever ``operation`` last raised, once ``deadline`` has passed.
    """
    while True:
        try:
            return operation()
        except sqlite3.Error as exc:
            if not _is_contention(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(_RETRY_PAUSE)


def _rollback(connection: sqlite3.Connection) -> None:
    """Abandon the open transaction, if there is one, releasing the write lock."""
    if not connection.in_transaction:
        return
    try:
        connection.execute("ROLLBACK")
    except sqlite3.Error as exc:
        # SQLite has usually rolled back by itself when this fails; either way nothing of
        # the abandoned transaction can be committed by the statement that follows.
        _LOGGER.warning("Could not roll back an abandoned transaction", extra={"error": str(exc)})


class _Opened(NamedTuple):
    """A connection, and what opening it found and did.

    Attributes:
        connection: The open connection.
        created: Names of the schema objects this open created.
        found: Names of every object the file held before that.
    """

    connection: sqlite3.Connection
    created: tuple[str, ...]
    found: frozenset[str]


def _open(
    path: Path,
    *,
    owner: str,
    timeout: float,
    synchronous: str,
    schema: Mapping[str, str],
    seed: Sequence[str] = (),
) -> _Opened:
    """Open ``path``, put it in the journal mode and at the schema this module expects.

    Args:
        path: The database file. Parent directories are created.
        owner: How to name the caller in an error, such as ``audit sink 'sqlite'``.
        timeout: Seconds to wait on another writer.
        synchronous: A key of the synchronous-pragma table.
        schema: The caller's own tables, triggers and indexes, by name. Only the ones the
            file does not already hold are created, so opening an existing database to read
            it takes no write lock.
        seed: Statements run whenever anything in ``schema`` is created.

    Returns:
        The connection, in autocommit mode and usable from any thread behind the caller's
        lock, with the names of the schema objects that were created and of those found.

    Raises:
        ConfigurationError: If the file cannot be opened, is not a SQLite database, or was
            written at a schema version later than :data:`SCHEMA_VERSION`.
    """
    pragma = _SYNCHRONOUS.get(synchronous)
    if pragma is None:
        known = " or ".join(sorted(_SYNCHRONOUS))
        raise ConfigurationError(f"{owner} synchronous is {synchronous!r}; expected {known}")
    if timeout < 0:
        raise ConfigurationError(f"{owner} timeout is {timeout!r}; expected zero or more seconds")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ConfigurationError(f"{owner} cannot create {str(path.parent)!r}: {exc}") from exc

    try:
        # ``isolation_level=None`` leaves every BEGIN and COMMIT to this module, which is the
        # only way to say BEGIN IMMEDIATE. ``check_same_thread=False`` because the object that
        # owns the connection serializes every use of it on its own lock.
        connection = sqlite3.connect(
            str(path), timeout=timeout, isolation_level=None, check_same_thread=False
        )
    except sqlite3.Error as exc:
        raise ConfigurationError(f"{owner} cannot open {str(path)!r}: {exc}") from exc

    deadline = time.monotonic() + timeout
    try:
        _journal(connection, path, owner, deadline)
        connection.execute(pragma)
        created, found = _migrate(connection, path, owner, schema, seed, deadline)
    except sqlite3.Error as exc:
        _rollback(connection)
        connection.close()
        raise ConfigurationError(f"{owner} cannot open {str(path)!r}: {exc}") from exc
    except ConfigurationError:
        _rollback(connection)
        connection.close()
        raise
    return _Opened(connection, created, found)


def _journal(connection: sqlite3.Connection, path: Path, owner: str, deadline: float) -> None:
    """Switch the database to write-ahead logging, accepting the mode SQLite settles on."""

    def switch() -> str:
        current = connection.execute("PRAGMA journal_mode").fetchone()
        if current is not None and str(current[0]).lower() == "wal":
            return "wal"
        changed = connection.execute("PRAGMA journal_mode=WAL").fetchone()
        return str(changed[0]).lower() if changed is not None else ""

    mode = _waiting_out(switch, deadline)
    if mode != "wal":
        # Not an error. Some filesystems cannot share the memory write-ahead logging needs,
        # and SQLite answers by staying as it was; transactions are as atomic and as durable
        # in that mode, and readers and writers simply wait for each other.
        _LOGGER.warning(
            "Write-ahead logging is unavailable for this database; readers and writers will "
            "block each other",
            extra={"owner": owner, "path": str(path), "journal_mode": mode},
        )


def _migrate(
    connection: sqlite3.Connection,
    path: Path,
    owner: str,
    schema: Mapping[str, str],
    seed: Sequence[str],
    deadline: float,
) -> tuple[tuple[str, ...], frozenset[str]]:
    """Refuse a file from a later version, and create what this caller needs and lacks.

    Returns:
        The names of the objects created, and the names the file already held.
    """
    version = _user_version(connection)
    if version > SCHEMA_VERSION:
        raise ConfigurationError(
            f"{owner} cannot open {str(path)!r}: it is at schema version {version}, and "
            f"this sentrykit reads up to version {SCHEMA_VERSION}"
        )
    found = _objects(connection)
    if version == SCHEMA_VERSION and all(name in found for name in schema):
        return (), found

    _waiting_out(lambda: connection.execute("BEGIN IMMEDIATE"), deadline)
    # Read again now that no other writer can be part-way through the same step.
    found = _objects(connection)
    created = tuple(name for name in schema if name not in found)
    for name in created:
        connection.execute(schema[name])
    for statement in seed:
        connection.execute(statement)
    if _user_version(connection) == 0:
        # Module constant, not a parameter: a pragma takes none.
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    connection.execute("COMMIT")
    return created, found


def _objects(connection: sqlite3.Connection) -> frozenset[str]:
    """The names of every table, index and trigger the database holds."""
    return frozenset(str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master"))


def _user_version(connection: sqlite3.Connection) -> int:
    """Read ``PRAGMA user_version``; a file nothing has stamped reads as zero."""
    row = connection.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row is not None else 0


def _text(value: str) -> str:
    """Make a string storable in a text column, whatever it holds.

    A ``str`` can hold a lone surrogate, which UTF-8 cannot encode and SQLite will not bind.
    It is written as the escape it came from — the spelling
    :func:`~sentrykit.audit.canonical_json` gives it in the record itself — so an identifier
    made of malformed text fails neither the write nor the decision the record describes.
    """
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


# --- the audit sink -----------------------------------------------------------------------

_AUDIT_SCHEMA: Final[Mapping[str, str]] = {
    "audit_records": """
        CREATE TABLE IF NOT EXISTS audit_records (
            sequence     INTEGER PRIMARY KEY,
            record_id    TEXT    NOT NULL UNIQUE,
            timestamp_us INTEGER NOT NULL,
            kind         TEXT    NOT NULL,
            principal    TEXT    NOT NULL,
            action       TEXT    NOT NULL,
            resource     TEXT    NOT NULL,
            decision     TEXT    NOT NULL,
            prev_hash    TEXT    NOT NULL,
            record_hash  TEXT    NOT NULL,
            payload      BLOB    NOT NULL
        )""",
    "audit_records_no_update": """
        CREATE TRIGGER IF NOT EXISTS audit_records_no_update
        BEFORE UPDATE ON audit_records
        BEGIN
            SELECT RAISE(ABORT, 'audit_records is append-only: a record is never updated');
        END""",
    "audit_records_no_delete": """
        CREATE TRIGGER IF NOT EXISTS audit_records_no_delete
        BEFORE DELETE ON audit_records
        BEGIN
            SELECT RAISE(ABORT, 'audit_records is append-only: a record is never deleted');
        END""",
    # The three filters a report narrows by first. ``decision`` and ``kind`` hold two values
    # each, which an index cannot usefully split, and an action is matched by its suffix.
    "audit_records_by_time": """
        CREATE INDEX IF NOT EXISTS audit_records_by_time ON audit_records (timestamp_us)""",
    "audit_records_by_principal": """
        CREATE INDEX IF NOT EXISTS audit_records_by_principal ON audit_records (principal)""",
    "audit_records_by_resource": """
        CREATE INDEX IF NOT EXISTS audit_records_by_resource ON audit_records (resource)""",
}
"""The audit table, by object name.

``sequence`` is the primary key, so it is unique by construction and the tail is one index
lookup. ``payload`` is the exact bytes the record's hash was computed over; ``record_hash`` is
kept beside it rather than inside it, because the hash does not cover itself. Every other
column is a copy of a field of the payload, kept so that a window can be narrowed in SQL.
"""

_AUDIT_GUARDS: Final = ("audit_records_no_update", "audit_records_no_delete")
"""The two triggers that make the audit table append-only."""

_INSERT: Final = """
    INSERT INTO audit_records (
        sequence, record_id, timestamp_us, kind, principal, action, resource, decision,
        prev_hash, record_hash, payload
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""

_SELECT: Final = """
    SELECT sequence, record_id, timestamp_us, kind, principal, action, resource, decision,
           prev_hash, record_hash, payload
    FROM audit_records"""

_TAIL: Final = "SELECT sequence, record_hash FROM audit_records ORDER BY sequence DESC LIMIT 1"


class _Row(NamedTuple):
    """One row of ``audit_records``, as read."""

    sequence: int
    record_id: object
    timestamp_us: object
    kind: object
    principal: object
    action: object
    resource: object
    decision: object
    prev_hash: object
    record_hash: object
    payload: object


def _micros(moment: datetime) -> int:
    """Microseconds since the epoch, reading a naive timestamp as UTC.

    An integer rather than ISO text so that a time window is one exact comparison, with no
    dependence on how a timestamp happened to be spelled. Naive-as-UTC matches
    :meth:`~sentrykit.stores.base.AuditWindow.matches`.
    """
    aware = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    return (aware - _EPOCH) // timedelta(microseconds=1)


def _columns(record: AuthzAuditRecord) -> tuple[object, ...]:
    """The indexed columns of ``record``: the copies a query narrows by."""
    return (
        record.sequence,
        _text(record.record_id),
        _micros(record.timestamp),
        record.kind,
        _text(record.principal.uid),
        _text(record.action),
        _text(record.resource),
        record.decision,
        record.prev_hash,
    )


def _record_of(row: _Row) -> AuthzAuditRecord:
    """Rebuild the record a row holds.

    Raises:
        ValueError: If the payload is not the bytes of a readable audit record.
    """
    payload, stored_hash = row.payload, row.record_hash
    if not isinstance(payload, bytes) or not isinstance(stored_hash, str):
        raise ValueError("the row does not hold a record as this sink writes one")
    return AuthzAuditRecord.model_validate_json(payload).model_copy(
        update={"record_hash": stored_hash}
    )


def _damage(row: _Row, record: AuthzAuditRecord) -> str | None:
    """Say what is wrong with a readable row, or ``None`` when it is as it was written.

    Two checks the chain walk does not make. The stored bytes are re-hashed as they stand,
    so the comparison is with what was written rather than with a re-rendering of it. And the
    indexed columns are compared with the record, because a query narrows by them: a row
    whose ``principal`` column was changed would otherwise drop out of every report about
    that principal while its record still verified.
    """
    payload = row.payload
    if isinstance(payload, bytes) and hashlib.sha256(payload).hexdigest() != row.record_hash:
        return "Record hash does not match its content"
    if tuple(row[:9]) != _columns(record):
        return "The row's indexed columns do not match the record it holds"
    return None


def _pushdown(window: AuditWindow) -> tuple[list[str], list[object]]:
    """Turn a window into SQL conditions that admit every record the window matches.

    A superset, not the answer: :meth:`~sentrykit.stores.base.AuditWindow.matches` is still
    applied to each record read, so the window means here exactly what it means for every
    other sink. Only fixed text is joined into the statement; every value is a parameter.
    """
    conditions: list[str] = []
    parameters: list[object] = []
    if window.start is not None:
        conditions.append("timestamp_us >= ?")
        parameters.append(_micros(window.start))
    if window.end is not None:
        conditions.append("timestamp_us < ?")
        parameters.append(_micros(window.end))
    for column, wanted in (
        ("principal = ?", window.principal),
        ("resource = ?", window.resource),
        ("decision = ?", window.decision),
        ("kind = ?", window.kind),
    ):
        if wanted is not None:
            conditions.append(column)
            parameters.append(_text(wanted))
    if window.action is not None:
        # A window names an action by its full uid or by its bare id, and a bare id is the
        # quoted tail of the uid that was recorded.
        tail = _text(f'::"{window.action}"')
        conditions.append("(action = ? OR substr(action, ?) = ?)")
        parameters.extend((_text(window.action), -len(tail), tail))
    return conditions, parameters


class SqliteAuditSink:
    """Audit records in a SQLite table that is only ever appended to.

    Several sinks, in one process or in many, may share one database and produce one chain:
    :class:`~sentrykit.audit.AuditTrail` enters :meth:`exclusive`, reads the tail this sink
    reports, chains the record on it and calls :meth:`write`, and the database admits one
    such writer at a time. An acknowledged write has been committed.

    **Append-only, and what that is worth.** Two triggers abort any ``UPDATE`` or ``DELETE``
    against the table, so nothing in this library and no stray statement can rewrite history.
    That is a guard against accidents, not against an adversary: anyone who can write the
    file can drop a trigger, replace a row through ``INSERT OR REPLACE``, or edit the file
    directly. The hash chain is what *detects* that, and :meth:`verify` is how. As with any
    log that carries its own chain, records removed from the **end** leave nothing behind to
    notice; detecting that takes a tail hash kept somewhere else.

    A closed sink refuses a write and can still be queried and verified.

    Args:
        path: The database file. Parent directories are created if they are missing.
        name: Short name for this sink, used in fan-out error reporting.
        synchronous: ``"full"`` forces every commit to disk before the write is acknowledged.
            ``"normal"`` leaves that to the operating system, which is much cheaper per
            record and can lose the last few to a power cut.
        timeout: Seconds a write waits for another writer before it fails.

    Raises:
        ConfigurationError: If the file cannot be opened, is not a SQLite database, or is at
            a later schema version than this sentrykit reads.

    Example:
        ```python
        with SqliteAuditSink("./var/sentrykit.db") as sink:
            trail = AuditTrail(sink)
        ```
    """

    __slots__ = (
        "_closed",
        "_connection",
        "_depth",
        "_lock",
        "_name",
        "_owner",
        "_path",
        "_tail_hash",
        "_tail_sequence",
        "_timeout",
    )

    def __init__(
        self,
        path: str | Path,
        *,
        name: str = "sqlite",
        synchronous: Synchronous = "full",
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        self._name = name
        self._path = _database_path(path, f"audit sink {name!r}")
        self._timeout = timeout
        # Re-entrant: the trail holds :meth:`exclusive` around the write it then makes.
        self._lock = threading.RLock()
        self._depth = 0
        self._closed = False
        opened = _open(
            self._path,
            owner=f"audit sink {name!r}",
            timeout=timeout,
            synchronous=synchronous,
            schema=_AUDIT_SCHEMA,
        )
        self._connection = opened.connection
        self._owner = os.getpid()
        restored = [guard for guard in _AUDIT_GUARDS if guard in opened.created]
        if restored and "audit_records" in opened.found:
            # The table was there and a guard on it was not. Putting the guard back is right,
            # and doing so silently would discard the one sign that somebody removed it.
            _LOGGER.warning(
                "An append-only trigger was missing from an existing audit table and has "
                "been restored; verify the log",
                extra={"sink": name, "path": str(self._path), "triggers": restored},
            )
        try:
            self._tail_hash, self._tail_sequence = self._read_tail()
        except sqlite3.Error as exc:
            self._connection.close()
            raise ConfigurationError(
                f"audit sink {name!r} cannot read {str(self._path)!r}: {exc}"
            ) from exc

    @classmethod
    def from_dsn(cls, dsn: DSN) -> SqliteAuditSink:
        """Build from ``sqlite://<path>?synchronous=normal&timeout=10``.

        The path follows the rule every file-backed DSN here follows: what comes after
        ``sqlite://`` is the path as the operating system would read it, so
        ``sqlite://./var/audit.db`` is relative, ``sqlite:///var/lib/audit.db`` is absolute
        and ``sqlite://D:/var/audit.db`` is a Windows drive path.

        Args:
            dsn: The parsed address.

        Returns:
            The sink.

        Raises:
            ConfigurationError: If the DSN names no file, or an option is not one it takes.
        """
        if not dsn.target.strip():
            raise ConfigurationError(f"{dsn.raw!r} names no database file")
        return cls(
            dsn.target,
            name=dsn.scheme,
            synchronous=_synchronous_option(dsn),
            timeout=_timeout_option(dsn),
        )

    @property
    def name(self) -> str:
        """Short name for this sink, used in fan-out error reporting."""
        return self._name

    @property
    def path(self) -> Path:
        """The database file this sink appends to."""
        return self._path

    def tail_sequence(self) -> int:
        """The sequence number of the last record in the log, or ``-1`` when it is empty.

        Current as of the last :meth:`exclusive` or :meth:`write`. Inside :meth:`exclusive`,
        before its write, it is current outright: it was read in the transaction that holds
        every other writer out.
        """
        return self._tail_sequence

    def tail_hash(self) -> str:
        """The last record's hash, or :data:`~sentrykit.audit.GENESIS_HASH` for an empty log.

        Read from the database, so it is correct across a restart and across processes. See
        :meth:`tail_sequence` for when it is current.
        """
        return self._tail_hash

    @contextlib.contextmanager
    def exclusive(self) -> Generator[None, None, None]:
        """Hold the database against every other writer, with the tail brought up to date.

        The critical section a chain needs, as a transaction: ``BEGIN IMMEDIATE`` takes the
        write lock, the tail is read under it, and the caller builds the next record on that
        tail and calls :meth:`write`, which commits. Leaving the block without having written
        rolls the transaction back, which releases the lock and changes nothing.

        The block holds the database until its write commits. A second write inside the same
        block is its own transaction and reads the tail again.

        Re-entrant within a thread, so :meth:`write` can be called inside it.

        Raises:
            AuditUnavailable: If the sink is closed, or the write lock could not be taken
                before the timeout.
        """
        with self._lock:
            if self._depth == 0:
                self._begin()
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0 and not self._closed:
                    _rollback(self._connection)

    def write(self, record: AuthzAuditRecord) -> None:
        """Append one record, already masked and already chained, and commit it.

        Takes :meth:`exclusive` itself when the caller has not. It does not re-chain: a
        caller that wants the record to extend the *current* tail chains it inside
        :meth:`exclusive`, which is what :class:`~sentrykit.audit.AuditTrail` does.

        Args:
            record: The record to persist.

        Raises:
            AuditUnavailable: If the record was not committed — the sink is closed, another
                writer held the database past the timeout, the disk is full, or the log
                already holds this sequence number or record id. Under ``fail_mode="closed"``
                the governed call is then refused: an action nobody can prove happened is an
                action that should not have happened.
        """
        with self.exclusive():
            connection = self._connection
            if not connection.in_transaction:
                # An earlier write in this block committed the transaction the block opened.
                self._begin()
            try:
                connection.execute(
                    _INSERT,
                    (*_columns(record), record.record_hash, canonical_json(record.payload())),
                )
                tail = self._read_tail()
                connection.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                _rollback(connection)
                raise AuditUnavailable(
                    self._name,
                    f"{str(self._path)!r} already holds sequence {record.sequence} or this "
                    f"record id, so another writer got there first: {exc}",
                ) from exc
            except (sqlite3.Error, TypeError, ValueError, OverflowError) as exc:
                _rollback(connection)
                raise AuditUnavailable(self._name, str(exc) or repr(exc)) from exc
            # Only once the commit has returned: a write that failed leaves the tail where
            # the transaction found it, which is where the database still is.
            self._tail_hash, self._tail_sequence = tail

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Read back the records matching ``window``, oldest first.

        Lazy: rows are fetched a batch at a time through a connection opened for that batch,
        so a long log is never held in memory, a caller with a ``limit`` stops paying at the
        limit, and an iterator left half-read holds no lock and no handle. The window's
        equality and time filters run in SQL against the indexed columns, and the window
        itself is then applied to each record, so a row cannot be returned by a column that
        disagrees with its record.

        Args:
            window: The filter.

        Returns:
            An iterator over the matching records.

        Raises:
            AuditUnavailable: If the database cannot be read, or holds a row that is not a
                readable audit record. A damaged row is tamper evidence, so it is surfaced
                rather than skipped past.
        """
        return self._replay(window)

    def verify(self, *, whole: bool = True) -> ChainVerdict:
        """Re-read the table and verify the hash chain.

        Every row is checked three ways: the bytes that were written still hash to the hash
        stored beside them, the indexed columns still agree with the record, and the record
        still links to the one before it with no gap in the sequence.

        An intact verdict does not say the log is complete at its *end*. Records removed from
        the tail leave nothing behind to notice; see :func:`~sentrykit.audit.verify_chain`.

        Args:
            whole: Whether the table is the entire log, so that it must begin at the first
                record. That is what detects records deleted from the front. Pass ``False``
                for a table an earlier part of the log was archived out of, whose first
                record legitimately links to something no longer here.

        Returns:
            The verdict, naming the sequence of the first row that fails. A row that cannot
            be read is itself a broken chain rather than an exception: :meth:`verify` is what
            an operator runs *because* they suspect the file, so it has to survive a damaged
            one.

        Raises:
            AuditUnavailable: If the database cannot be read at all.
        """
        damaged: list[ChainVerdict] = []

        def intact() -> Iterator[AuthzAuditRecord]:
            for row in self._rows((), ()):
                try:
                    record = _record_of(row)
                except ValueError:
                    damaged.append(
                        ChainVerdict(
                            ok=False,
                            broken_at=row.sequence,
                            reason=f"row {row.sequence} is not a readable audit record",
                        )
                    )
                    return
                problem = _damage(row, record)
                if problem is not None:
                    damaged.append(ChainVerdict(ok=False, broken_at=row.sequence, reason=problem))
                    return
                yield record

        # The chain walk stops at the first broken link, and the generator stops at the first
        # damaged row; whichever comes first in the log is the verdict.
        verdict = verify_chain(intact(), whole=whole)
        return damaged[0] if verdict.ok and damaged else verdict

    def close(self) -> None:
        """Release the connection. Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if os.getpid() != self._owner:
                # Inherited across a fork. The connection is the parent's to close.
                return
            try:
                _rollback(self._connection)
                self._connection.close()
            except sqlite3.Error as exc:  # pragma: no cover - closing rarely fails
                _LOGGER.warning(
                    "Audit sink failed to close cleanly",
                    extra={"sink": self._name, "path": str(self._path), "error": str(exc)},
                )

    def __enter__(self) -> SqliteAuditSink:
        """Return the sink, so it can be used as a context manager."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the sink on the way out of the block."""
        self.close()

    def _begin(self) -> None:
        """Take the write lock and read the tail under it.

        Raises:
            AuditUnavailable: If the sink cannot be written to, or the lock was not free
                within the timeout.
        """
        if self._closed:
            raise AuditUnavailable(self._name, f"the sink over {str(self._path)!r} is closed")
        if os.getpid() != self._owner:
            raise AuditUnavailable(
                self._name,
                f"the sink over {str(self._path)!r} was opened in another process; a SQLite "
                "connection cannot follow a fork, so each worker builds its own sink",
            )
        connection = self._connection
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._tail_hash, self._tail_sequence = self._read_tail()
        except sqlite3.Error as exc:
            _rollback(connection)
            raise AuditUnavailable(
                self._name, f"cannot begin a write to {str(self._path)!r}: {exc}"
            ) from exc

    def _read_tail(self) -> tuple[str, int]:
        """Read the last record's hash and sequence through the writing connection."""
        row = self._connection.execute(_TAIL).fetchone()
        if row is None:
            return GENESIS_HASH, -1
        return (row[1] if isinstance(row[1], str) and row[1] else GENESIS_HASH), int(row[0])

    def _replay(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Yield the records matching ``window``, stopping at its limit."""
        conditions, parameters = _pushdown(window)
        yielded = 0
        for row in self._rows(conditions, parameters):
            try:
                record = _record_of(row)
            except ValueError as exc:
                raise AuditUnavailable(
                    self._name,
                    f"row {row.sequence} of {str(self._path)!r} is not a readable audit "
                    f"record: {exc}",
                ) from exc
            if not window.matches(record):
                continue
            yield record
            yielded += 1
            if window.limit is not None and yielded >= window.limit:
                return

    def _rows(self, conditions: Sequence[str], parameters: Sequence[object]) -> Iterator[_Row]:
        """Yield the rows meeting ``conditions`` in sequence order, a batch at a time.

        Each batch is one statement over its own short-lived connection, continued from the
        last sequence read. Nothing is held between batches, so a slow consumer cannot keep a
        writer waiting, and reading works on a sink that has been closed. A database file
        that is not there reads as an empty log, and is not created by being read.

        Raises:
            AuditUnavailable: If the database cannot be read.
        """
        after: int | None = None
        while True:
            # Fixed fragments only; every value travels as a parameter.
            clauses = [*conditions, *(("sequence > ?",) if after is not None else ())]
            statement = _SELECT
            if clauses:
                statement += " WHERE " + " AND ".join(clauses)
            statement += " ORDER BY sequence LIMIT ?"
            bound = [*parameters, *((after,) if after is not None else ()), _BATCH]
            if not self._path.is_file():
                return
            try:
                with contextlib.closing(
                    sqlite3.connect(str(self._path), timeout=self._timeout)
                ) as connection:
                    connection.execute("PRAGMA query_only=ON")
                    batch = [_Row(*row) for row in connection.execute(statement, bound)]
            except sqlite3.Error as exc:
                raise AuditUnavailable(
                    self._name, f"cannot read {str(self._path)!r}: {exc}"
                ) from exc
            yield from batch
            if len(batch) < _BATCH:
                return
            after = batch[-1].sequence


def _synchronous_option(dsn: DSN) -> Synchronous:
    """Read ``?synchronous=`` from a DSN, defaulting to ``full``.

    Raises:
        ConfigurationError: If the value is neither setting. A typo in a durability option
            must not quietly mean the weaker one.
    """
    requested = (dsn.option("synchronous") or "full").strip().lower()
    if requested == "full":
        return "full"
    if requested == "normal":
        return "normal"
    raise ConfigurationError(
        f"option 'synchronous' in {dsn.raw!r} is {requested!r}; expected full or normal"
    )


def _timeout_option(dsn: DSN) -> float:
    """Read ``?timeout=`` from a DSN as whole seconds, defaulting to the module default."""
    seconds = dsn.integer("timeout")
    return _DEFAULT_TIMEOUT if seconds is None else float(seconds)


# --- the grant store ----------------------------------------------------------------------

_GRANT_SCHEMA: Final[Mapping[str, str]] = {
    "grants": """
        CREATE TABLE IF NOT EXISTS grants (
            position INTEGER PRIMARY KEY AUTOINCREMENT,
            id       TEXT NOT NULL UNIQUE,
            record   TEXT NOT NULL
        )""",
    "grant_entities": """
        CREATE TABLE IF NOT EXISTS grant_entities (
            position INTEGER PRIMARY KEY AUTOINCREMENT,
            type     TEXT NOT NULL,
            id       TEXT NOT NULL,
            entity   TEXT NOT NULL,
            UNIQUE (type, id)
        )""",
    "grant_changes": """
        CREATE TABLE IF NOT EXISTS grant_changes (
            id       INTEGER PRIMARY KEY CHECK (id = 1),
            revision INTEGER NOT NULL
        )""",
    # One trigger per table and kind of change, each advancing the one counter a reader
    # watches. In the schema rather than in the store's code so that a row changed by hand,
    # or by anything else that can open the file, is seen by every running process too.
    "grants_changed_on_insert": """
        CREATE TRIGGER IF NOT EXISTS grants_changed_on_insert AFTER INSERT ON grants
        BEGIN
            UPDATE grant_changes SET revision = revision + 1 WHERE id = 1;
        END""",
    "grants_changed_on_update": """
        CREATE TRIGGER IF NOT EXISTS grants_changed_on_update AFTER UPDATE ON grants
        BEGIN
            UPDATE grant_changes SET revision = revision + 1 WHERE id = 1;
        END""",
    "grants_changed_on_delete": """
        CREATE TRIGGER IF NOT EXISTS grants_changed_on_delete AFTER DELETE ON grants
        BEGIN
            UPDATE grant_changes SET revision = revision + 1 WHERE id = 1;
        END""",
    "grant_entities_changed_on_insert": """
        CREATE TRIGGER IF NOT EXISTS grant_entities_changed_on_insert
        AFTER INSERT ON grant_entities
        BEGIN
            UPDATE grant_changes SET revision = revision + 1 WHERE id = 1;
        END""",
    "grant_entities_changed_on_update": """
        CREATE TRIGGER IF NOT EXISTS grant_entities_changed_on_update
        AFTER UPDATE ON grant_entities
        BEGIN
            UPDATE grant_changes SET revision = revision + 1 WHERE id = 1;
        END""",
    "grant_entities_changed_on_delete": """
        CREATE TRIGGER IF NOT EXISTS grant_entities_changed_on_delete
        AFTER DELETE ON grant_entities
        BEGIN
            UPDATE grant_changes SET revision = revision + 1 WHERE id = 1;
        END""",
}
"""The grant tables, by object name.

``record`` and ``entity`` hold the same JSON the JSON grant store writes for one grant and
one seeded entity, and are the only columns that carry meaning; ``position`` keeps the order
grants were made in, which "oldest first" and "a later attribute grant wins" both rest on.
"""

_GRANT_SEED: Final = ("INSERT OR IGNORE INTO grant_changes (id, revision) VALUES (1, 0)",)


class SqliteGrantStore(InMemoryGrantStore):
    """Grants held in a SQLite database, shared between processes and durable across restarts.

    Everything :class:`~sentrykit.stores.memory.InMemoryGrantStore` does, plus a database —
    the same arrangement as :class:`~sentrykit.stores.jsonfile.JsonFileGrantStore`, and for
    the same reason: materialization, expiry, revocation and the check a grant must pass at
    the write are *the same code*, so the three stores cannot disagree about what a set of
    grants means.

    What the database changes is the write. **Every mutation is one transaction** that
    inserts or updates one row, so two processes granting at the same moment both land;
    neither replaces the other's view of the whole. A mutation that fails is rolled back and
    did not happen.

    Reads stay cheap. The grants are held in memory and a counter in the database, advanced
    by a trigger on every change, says whether they are still current — so
    :meth:`get_principal`, which is on the path of every governed call, costs one single-row
    read when nothing changed and re-reads the tables when something did. That makes this a
    store for the grants of a service, held in each process, rather than for a table too
    large to keep in memory.

    A row that cannot be read is refused rather than skipped, because a skipped grant may be
    the one that restricted something. A constraint grant that reads but carries no usable
    constraint materializes as a rule nothing satisfies, as it does in every store.

    A closed store refuses a write and still answers a read, through a connection opened for
    that read.

    Args:
        path: The database file. It and any missing parent directories are created when the
            store is opened.
        name: Short name for this store, used for namespace routing and audit provenance.
        namespace: The namespace this store answers for, when a
            :class:`~sentrykit.stores.composite.CompositeGrantStore` routes by namespace
            rather than merging by precedence. ``None`` means it takes part in merging.
        timeout: Seconds a write waits for another writer before it fails.

    Raises:
        ConfigurationError: If the file cannot be opened, is not a SQLite database, is at a
            later schema version than this sentrykit reads, or holds a grant that cannot be
            read.

    Example:
        ```python
        store = SqliteGrantStore("./var/sentrykit.db")
        store.grant(GrantSpec(principal=EntityRef("User", "alice"), kind="role",
                              subject="support"))
        # another process, same file
        SqliteGrantStore("./var/sentrykit.db").get_principal("alice")
        ```
    """

    __slots__ = ("_closed", "_connection", "_owner", "_path", "_revision", "_timeout")

    def __init__(
        self,
        path: str | Path,
        *,
        name: str = "sqlite",
        namespace: str | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        super().__init__(name=name, namespace=namespace)
        self._path = _database_path(path, f"grant store {name!r}")
        self._timeout = timeout
        self._closed = False
        # ``None`` means "not known to be current", which makes the next read a full one.
        self._revision: int | None = None
        # Always ``synchronous=FULL``: a grant is a rare administrative event, so the disk
        # sync that an audit sink may reasonably decline per record is cheap here.
        self._connection = _open(
            self._path,
            owner=f"grant store {name!r}",
            timeout=timeout,
            synchronous="full",
            schema=_GRANT_SCHEMA,
            seed=_GRANT_SEED,
        ).connection
        self._owner = os.getpid()
        try:
            self._refresh(self._connection)
        except ConfigurationError:
            self._connection.close()
            raise

    @classmethod
    def from_dsn(cls, dsn: DSN) -> SqliteGrantStore:
        """Build from ``sqlite://./var/sentrykit.db?name=…&namespace=…&timeout=10``.

        Args:
            dsn: The parsed address. The target is the file path, read as every file-backed
                DSN here reads one: ``sqlite://./var/grants.db`` is relative and
                ``sqlite:///var/lib/grants.db`` is absolute.

        Returns:
            The store.

        Raises:
            ConfigurationError: If the DSN names no path, or the named file cannot be opened.
        """
        if not dsn.target.strip():
            raise ConfigurationError(f"{dsn.raw!r} names no database file")
        namespace = dsn.option("namespace") or None
        return cls(
            dsn.target,
            name=dsn.option("name") or namespace or dsn.scheme,
            namespace=namespace,
            timeout=_timeout_option(dsn),
        )

    @property
    def path(self) -> Path:
        """The database file this store persists to."""
        return self._path

    # --- the database ---------------------------------------------------------------------

    def reload(self) -> None:
        """Re-read the tables, discarding the in-memory state.

        Unconditional, unlike the refresh every read performs. Every change made through
        SQL advances the counter a read watches, so this is for the change that did not go
        through SQL: a database file restored from a backup underneath a running process.

        Raises:
            ConfigurationError: If the database cannot be read or holds an unreadable grant.
        """
        with self._lock:
            self._revision = None
            self._current()

    def close(self) -> None:
        """Release the connection and refuse further writes. Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if os.getpid() != self._owner:
                # Inherited across a fork. The connection is the parent's to close.
                return
            try:
                _rollback(self._connection)
                self._connection.close()
            except sqlite3.Error as exc:  # pragma: no cover - closing rarely fails
                _LOGGER.warning(
                    "Grant store failed to close cleanly",
                    extra={"store": self.name, "path": str(self._path), "error": str(exc)},
                )

    # --- writes ---------------------------------------------------------------------------

    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        """Confer a grant, in one transaction.

        Args:
            spec: What to confer.
            now: The grant timestamp. Defaults to the current UTC time.

        Returns:
            The stored record, carrying the id needed to revoke it.

        Raises:
            ConfigurationError: If the spec is inconsistent — refused before the database is
                touched — or the store is closed, or the row could not be committed, in
                which case nothing was granted.
        """
        spec = check_grant(spec)
        with self._lock, self._mutation() as connection:
            record = super().grant(spec, now=now)
            connection.execute(
                "INSERT INTO grants (id, record) VALUES (?, ?)",
                (record.id, self._render(record.model_dump(mode="json", exclude_unset=True))),
            )
            return record

    def revoke(
        self,
        grant_id: str,
        *,
        revoked_by: str | None = None,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> GrantRecord:
        """Withdraw a grant, in one transaction.

        The row is marked, never deleted, so "who had what, when" survives in the database
        as well as in memory. Revoking an already-revoked grant returns it unchanged and
        writes nothing.

        Args:
            grant_id: The id returned by :meth:`grant`.
            revoked_by: The actor withdrawing it.
            reason: Why.
            now: The revocation timestamp. Defaults to the current UTC time.

        Returns:
            The updated record.

        Raises:
            ConfigurationError: If no such grant exists, the store is closed, or the change
                could not be committed.
        """
        with self._lock, self._mutation() as connection:
            before = self._grants.get(grant_id)
            record = super().revoke(grant_id, revoked_by=revoked_by, reason=reason, now=now)
            if record is not before:
                changed = connection.execute(
                    "UPDATE grants SET record = ? WHERE id = ?",
                    (self._render(record.model_dump(mode="json", exclude_unset=True)), grant_id),
                )
                if changed.rowcount != 1:
                    raise ConfigurationError(
                        f"grant store {self.name!r} holds no row for grant id {grant_id!r} "
                        f"in {str(self._path)!r}"
                    )
            return record

    def add_entity(self, entity: Entity) -> None:
        """Seed one node of the stable entity graph, in one transaction.

        Args:
            entity: The node — a role, team, or project a parent edge points at. Principals
                do not belong here; they are materialized per request. Seeding replaces any
                entity already held under the same uid.

        Raises:
            ConfigurationError: If the store is closed, or the row could not be committed.
        """
        with self._lock, self._mutation() as connection:
            super().add_entity(entity)
            connection.execute(
                "INSERT INTO grant_entities (type, id, entity) VALUES (?, ?, ?) "
                "ON CONFLICT (type, id) DO UPDATE SET entity = excluded.entity",
                (_text(entity.uid.type), _text(entity.uid.id), self._render(entity.as_json())),
            )

    # --- reads ----------------------------------------------------------------------------

    def get_principal(
        self,
        principal: str | EntityRef,
        *,
        now: datetime | None = None,
    ) -> Principal | None:
        """Materialize a principal from their active grants, checking the database first.

        The check is what makes a grant made in one process visible to a decision in another
        without either of them coordinating, and it is one single-row read when nothing has
        changed.

        Args:
            principal: The principal id (assumed type ``User``) or a full reference.
            now: The moment to evaluate expiries against. Defaults to the current UTC time.

        Returns:
            The principal, or ``None`` when the store holds neither a grant nor a seeded
            entity for them.

        Raises:
            ConfigurationError: If the database cannot be read or holds an unreadable grant.
        """
        with self._lock:
            self._current()
            return super().get_principal(principal, now=now)

    def grants_for(
        self,
        principal: str | EntityRef,
        *,
        include_inactive: bool = False,
    ) -> tuple[GrantRecord, ...]:
        """List the grants held by ``principal``, oldest first, checking the database first.

        Args:
            principal: The principal id or reference.
            include_inactive: Whether to include revoked and expired grants.

        Returns:
            The grants, in the order they were made.

        Raises:
            ConfigurationError: If the database cannot be read or holds an unreadable grant.
        """
        with self._lock:
            self._current()
            return super().grants_for(principal, include_inactive=include_inactive)

    def all_grants(self, *, include_inactive: bool = False) -> tuple[GrantRecord, ...]:
        """List every grant in the database, oldest first, checking the database first.

        Args:
            include_inactive: Whether to include revoked and expired grants.

        Returns:
            The grants, in the order they were made.

        Raises:
            ConfigurationError: If the database cannot be read or holds an unreadable grant.
        """
        with self._lock:
            self._current()
            return super().all_grants(include_inactive=include_inactive)

    def entities(self) -> tuple[Entity, ...]:
        """Return the stable entities this store contributes, checking the database first.

        Returns:
            The seeded nodes and the nodes the grant edges point at, exactly as the in-memory
            store derives them.

        Raises:
            ConfigurationError: If the database cannot be read or holds an unreadable grant.
        """
        with self._lock:
            self._current()
            return super().entities()

    # --- internals ------------------------------------------------------------------------

    def _owned(self) -> None:
        """Refuse to use a connection that was opened in another process.

        Raises:
            ConfigurationError: If this store was built before a fork and is being used
                after it.
        """
        if os.getpid() != self._owner:
            raise ConfigurationError(
                f"grant store {self.name!r} over {str(self._path)!r} was opened in another "
                "process; a SQLite connection cannot follow a fork, so each worker builds "
                "its own store"
            )

    @contextlib.contextmanager
    def _mutation(self) -> Generator[sqlite3.Connection, None, None]:
        """Run one mutation as one transaction, on in-memory state that is current.

        ``BEGIN IMMEDIATE`` takes the write lock, and the refresh under it brings the
        in-memory state level with the database at a moment nothing else can change it. The
        caller then applies its change to both. On any failure the transaction is rolled
        back and the in-memory state is marked stale, so the next read takes it from the
        database again and a change that did not commit is never served.

        Yields:
            The connection, inside the transaction.

        Raises:
            ConfigurationError: If the store is closed, or the transaction could not be
                begun or committed.
        """
        if self._closed:
            raise ConfigurationError(
                f"grant store {self.name!r} over {str(self._path)!r} is closed"
            )
        self._owned()
        connection = self._connection
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._refresh(connection)
            yield connection
            revision = _revision(connection)
            connection.execute("COMMIT")
        except BaseException as exc:
            _rollback(connection)
            self._revision = None
            if isinstance(exc, sqlite3.Error):
                raise ConfigurationError(
                    f"grant store {self.name!r} cannot write {str(self._path)!r}: {exc}"
                ) from exc
            raise
        # The counter as this transaction left it, so the store's own write is not mistaken
        # for somebody else's on the next read.
        self._revision = revision

    def _current(self) -> None:
        """Bring the in-memory state level with the database, if it is not already.

        An open store asks through its own connection. A closed one opens a connection for
        the question and releases it, so a read after :meth:`close` is as current as any
        other; a database file that is no longer there reads as an empty store.

        Raises:
            ConfigurationError: If the database cannot be read or holds an unreadable grant.
        """
        self._owned()
        if not self._closed:
            self._refresh(self._connection)
            return
        if not self._path.is_file():
            self._install((), (), None)
            return
        try:
            with contextlib.closing(
                sqlite3.connect(str(self._path), timeout=self._timeout)
            ) as connection:
                connection.execute("PRAGMA query_only=ON")
                self._refresh(connection)
        except sqlite3.Error as exc:
            raise ConfigurationError(
                f"grant store {self.name!r} cannot read {str(self._path)!r}: {exc}"
            ) from exc

    def _refresh(self, connection: sqlite3.Connection) -> None:
        """Re-read the tables if — and only if — the change counter moved since the last read.

        Raises:
            ConfigurationError: If the database cannot be read or holds an unreadable grant.
        """
        try:
            # Counter first, rows second. A change landing between the two leaves the
            # recorded counter older than the rows, so the next read re-reads needlessly;
            # the reverse order could record a newer counter for older rows and miss a
            # change entirely.
            revision = _revision(connection)
            if revision is not None and revision == self._revision:
                return
            grants = connection.execute("SELECT record FROM grants ORDER BY position").fetchall()
            entities = connection.execute(
                "SELECT entity FROM grant_entities ORDER BY position"
            ).fetchall()
        except sqlite3.Error as exc:
            raise ConfigurationError(
                f"grant store {self.name!r} cannot read {str(self._path)!r}: {exc}"
            ) from exc
        self._install(
            _decode_grants(self._parsed(grants, "grant"), self._path, self.name),
            _decode_entities(self._parsed(entities, "entity"), self._path, self.name),
            revision,
        )

    def _install(
        self,
        grants: Sequence[GrantRecord],
        entities: Sequence[Entity],
        revision: int | None,
    ) -> None:
        """Replace the inherited in-memory state with what the database holds.

        Writes straight into the base class's own structures, as the JSON grant store does:
        reusing its materializer means reusing the structures it materializes *from*.

        Raises:
            ConfigurationError: If two rows carry one grant id, which would make
                ``grants_for`` report it twice and ``revoke`` ambiguous.
        """
        self._grants.clear()
        self._by_principal.clear()
        self._entities.clear()
        # Until the rebuild below completes, the state is not known to match any revision.
        self._revision = None
        for record in grants:
            if record.id in self._grants:
                raise ConfigurationError(
                    f"grant store {self.name!r} cannot read {str(self._path)!r}: "
                    f"it holds grant id {record.id!r} more than once"
                )
            self._grants[record.id] = record
            self._by_principal.setdefault(record.spec.principal, []).append(record.id)
        for entity in entities:
            self._entities[entity.uid] = entity
        self._revision = revision

    def _parsed(self, rows: Sequence[tuple[object, ...]], what: str) -> list[object]:
        """Parse the JSON text of each row, naming the row that will not parse.

        Raises:
            ConfigurationError: If a row does not hold JSON text.
        """
        parsed: list[object] = []
        for position, (text,) in enumerate(rows, start=1):
            try:
                if not isinstance(text, str):
                    raise TypeError(f"it holds a {type(text).__name__}, not JSON text")
                parsed.append(json.loads(text))
            except (TypeError, ValueError) as exc:
                raise ConfigurationError(
                    f"grant store {self.name!r} cannot read {what} {position} of "
                    f"{str(self._path)!r}: {exc}"
                ) from exc
        return parsed

    def _render(self, document: object) -> str:
        """Render one grant or entity as the JSON text a row holds.

        ASCII-only, with every other character escaped, so that text SQLite could not bind —
        a lone surrogate — is stored as the escape it reads back from.

        Raises:
            ConfigurationError: If the document cannot be rendered as JSON.
        """
        try:
            return json.dumps(document, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"grant store {self.name!r} cannot render a row for {str(self._path)!r}: {exc}"
            ) from exc


def _revision(connection: sqlite3.Connection) -> int | None:
    """Read the grant change counter, or ``None`` when the database has lost it.

    ``None`` is never equal to a remembered revision, so a database without its counter is
    re-read on every call: slower, and never stale.
    """
    row = connection.execute("SELECT revision FROM grant_changes WHERE id = 1").fetchone()
    return int(row[0]) if row is not None and isinstance(row[0], int) else None


# --- the counter store --------------------------------------------------------------------

_COUNTER_SCHEMA: Final[Mapping[str, str]] = {
    "budget_counters": """
        CREATE TABLE budget_counters (
            budget TEXT NOT NULL,
            subject TEXT NOT NULL,
            window_start INTEGER NOT NULL,
            window_end INTEGER NOT NULL,
            used TEXT NOT NULL,
            PRIMARY KEY (budget, subject, window_start)
        ) WITHOUT ROWID
    """,
    "budget_counters_by_end": """
        CREATE INDEX budget_counters_by_end ON budget_counters (window_end)
    """,
}
"""The counter table: one row per budget, per subject, per window.

``used`` is text. A usage is a decimal number, SQLite's own numbers are binary floating
point, and a sum kept in one would drift; the digits are stored as written and added in
Python.
"""

_COUNTER_READ: Final = (
    "SELECT used FROM budget_counters WHERE budget = ? AND subject = ? AND window_start = ?"
)

_COUNTER_WRITE: Final = """
    INSERT INTO budget_counters (budget, subject, window_start, window_end, used)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (budget, subject, window_start) DO UPDATE SET used = excluded.used
"""

_COUNTER_PRUNE: Final = "DELETE FROM budget_counters WHERE window_end <= ?"


@register_counter_store("sqlite")
class SqliteCounterStore:
    """Budget usage in a SQLite table, shared by every worker process on one host.

    A charge is one transaction. :meth:`charge` takes the database's write lock, reads the
    usage of every budget the call is counted against, and writes all of them or none before
    it commits — so however many workers charge at once, a budget of ``M`` admits ``M`` and
    refuses the rest. The windows that have ended are deleted in the same transaction, so the
    table holds the windows still open and nothing older.

    A charge is durable when :meth:`charge` returns. With ``synchronous="normal"`` the last
    few commits can be lost to a power cut, which for a counter means spending that was
    allowed and is no longer counted.

    This is a local file, on the terms the other SQLite backends state: its locking is the
    operating system's and is not reliable on a network filesystem, and a store built before
    a ``fork`` refuses to charge in the child, so each worker builds its own. Instances that
    share no disk need a counter store the host supplies.

    Args:
        path: The database file. Parent directories are created if they are missing. It may
            be the file an audit sink or a grant store uses.
        name: Short name for this store, used in error reporting.
        synchronous: ``"full"`` forces every commit to disk before the charge is
            acknowledged. ``"normal"`` leaves that to the operating system.
        timeout: Seconds a charge waits for another writer before it fails.

    Raises:
        ConfigurationError: If the file cannot be opened, is not a SQLite database, or is at
            a later schema version than this sentrykit reads.

    Example:
        ```python
        install(policy_source="file://./policies", counters="sqlite://./var/sentrykit.db")
        ```
    """

    __slots__ = ("_closed", "_connection", "_lock", "_name", "_owner", "_path", "_timeout")

    def __init__(
        self,
        path: str | Path,
        *,
        name: str = "sqlite",
        synchronous: Synchronous = "full",
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        self._name = name
        self._path = _database_path(path, f"counter store {name!r}")
        self._timeout = timeout
        self._lock = threading.Lock()
        self._closed = False
        self._connection = _open(
            self._path,
            owner=f"counter store {name!r}",
            timeout=timeout,
            synchronous=synchronous,
            schema=_COUNTER_SCHEMA,
        ).connection
        self._owner = os.getpid()

    @classmethod
    def from_dsn(cls, dsn: DSN) -> SqliteCounterStore:
        """Build from ``sqlite://<path>?synchronous=normal&timeout=10``.

        The path is read as every file-backed DSN here reads it: what comes after
        ``sqlite://`` is the path as the operating system would read it.

        Args:
            dsn: The parsed address.

        Returns:
            The store.

        Raises:
            ConfigurationError: If the DSN names no file, or an option is not one it takes.
        """
        if not dsn.target.strip():
            raise ConfigurationError(f"{dsn.raw!r} names no database file")
        return cls(
            dsn.target,
            name=dsn.option("name") or dsn.scheme,
            synchronous=_synchronous_option(dsn),
            timeout=_timeout_option(dsn),
        )

    @property
    def name(self) -> str:
        """Short name for this store, used in error reporting."""
        return self._name

    @property
    def path(self) -> Path:
        """The database file this store counts in."""
        return self._path

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        """Spend every charge, or none of them, in one transaction.

        Args:
            charges: The budgets one call is counted against.
            now: The moment the call was decided at. Windows that ended at or before it are
                deleted when the charge is applied.

        Returns:
            Whether the charges were applied, and each window's usage: including this call
            when they were, as it stood when they were not.

        Raises:
            CounterUnavailable: If the store is closed or was opened in another process, if
                another writer held the database past the timeout, or if the database could
                not be read or written. Nothing was spent.
        """
        moment = (now if now.tzinfo is not None else now.replace(tzinfo=UTC)).timestamp()
        with self._lock:
            connection = self._usable()
            try:
                connection.execute("BEGIN IMMEDIATE")
                # Worked out before anything is written, so a charge that does not fit
                # leaves the table as it was. Two charges against one counter add up.
                pending: dict[tuple[str, str, int], tuple[Decimal, int]] = {}
                found: list[Decimal] = []
                fits = True
                for charge in charges:
                    key = (_text(charge.key), _text(charge.subject), charge.window_start)
                    stored = self._stored(connection, key)
                    found.append(stored)
                    held = pending.get(key)
                    total = spend(held[0] if held is not None else stored, charge.amount)
                    fits = fits and total <= charge.limit
                    pending[key] = (total, charge.window_end)
                if not fits:
                    _rollback(connection)
                    return ChargeResult(False, tuple(found))
                for (budget, subject, start), (total, end) in pending.items():
                    connection.execute(
                        _COUNTER_WRITE, (budget, subject, start, end, decimal_text(total))
                    )
                connection.execute(_COUNTER_PRUNE, (moment,))
                connection.execute("COMMIT")
            except (sqlite3.Error, OverflowError) as exc:
                _rollback(connection)
                raise CounterUnavailable(self._name, str(exc) or repr(exc)) from exc
            except BaseException:
                _rollback(connection)
                raise
            return ChargeResult(
                True,
                tuple(
                    pending[(_text(charge.key), _text(charge.subject), charge.window_start)][0]
                    for charge in charges
                ),
            )

    def usage(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        """Read each window's current usage, changing nothing.

        Args:
            charges: The budgets to read.

        Returns:
            One number per charge, in order; zero for a window nothing has been spent in.

        Raises:
            CounterUnavailable: If the store is closed or was opened in another process, or
                the database could not be read.
        """
        with self._lock:
            connection = self._usable()
            try:
                return tuple(
                    self._stored(
                        connection,
                        (_text(charge.key), _text(charge.subject), charge.window_start),
                    )
                    for charge in charges
                )
            except (sqlite3.Error, OverflowError) as exc:
                raise CounterUnavailable(self._name, str(exc) or repr(exc)) from exc

    def close(self) -> None:
        """Release the connection. Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if os.getpid() != self._owner:
                # Inherited across a fork. The connection is the parent's to close.
                return
            try:
                _rollback(self._connection)
                self._connection.close()
            except sqlite3.Error as exc:  # pragma: no cover - closing rarely fails
                _LOGGER.warning(
                    "Counter store failed to close cleanly",
                    extra={"store": self._name, "path": str(self._path), "error": str(exc)},
                )

    def __enter__(self) -> SqliteCounterStore:
        """Return the store, so it can be used as a context manager."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the store on the way out of the block."""
        self.close()

    def _usable(self) -> sqlite3.Connection:
        """Return the connection, refusing one that is closed or belongs to another process.

        Raises:
            CounterUnavailable: If the store cannot be used from here.
        """
        if self._closed:
            raise CounterUnavailable(self._name, f"the store over {str(self._path)!r} is closed")
        if os.getpid() != self._owner:
            raise CounterUnavailable(
                self._name,
                f"the store over {str(self._path)!r} was opened in another process; a SQLite "
                "connection cannot follow a fork, so each worker builds its own store",
            )
        return self._connection

    def _stored(self, connection: sqlite3.Connection, key: tuple[str, str, int]) -> Decimal:
        """Read one window's usage, zero where the table holds no row for it.

        Raises:
            CounterUnavailable: If the row holds something that is not a number. A count
                that cannot be read is not treated as zero: that would hand the budget back.
        """
        row = connection.execute(_COUNTER_READ, key).fetchone()
        if row is None:
            return Decimal(0)
        try:
            used = Decimal(str(row[0]))
        except InvalidOperation:
            used = Decimal("NaN")
        if not used.is_finite() or used < 0:
            raise CounterUnavailable(
                self._name,
                f"{str(self._path)!r} holds a usage for budget {key[0]!r} that is not a number",
            )
        return used
