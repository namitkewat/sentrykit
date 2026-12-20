"""Grants and an audit log kept as named objects, in a store whose writes can refuse.

Instances that share no disk — containers behind a load balancer, a function runtime — need
a grant store and an audit sink they all reach over a network. An object store is the
service every platform has, and it offers no lock and no transaction: what it offers is a
write that is refused when the object is already there, and a write that is refused when the
object has changed since it was read. This module builds both backends on those two refusals
and on nothing else, and it imports no provider's SDK. A provider is an adapter of the few
operations :class:`ObjectStore` names; :mod:`sentrykit.remote.s3` is the one that ships.

**The audit log is one object per record**, named by the record's sequence number alone.
Two writers that chained on the same tail both write the same name, and the store lets
exactly one of them. The other is told so with :class:`~sentrykit.errors.AuditConflict`,
and :class:`~sentrykit.audit.AuditTrail` chains its record again on the new tail. That is
how many writers keep one chain without a lock: the name is the position, and a position
can be written once.

**Grants are one object per principal.** A decision reads it once. A grant or a revocation
reads it, changes it and writes it back only if it is unchanged, and starts again when
another writer got there first.

Everything here blocks for the length of each round trip to the store. On a runtime that
serves one request per instance that costs nothing more than the round trip; on an event
loop it holds the loop.

:class:`InMemoryObjectStore` is the reference for the operations: the two backends are tested
over it everywhere, an adapter is compared with it operation for operation, and a host can
use it to test code written against :class:`ObjectStore`.
"""

from __future__ import annotations

import base64
import binascii
import heapq
import json
import re
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Protocol, runtime_checkable
from uuid import uuid4

from sentrykit.audit import GENESIS_HASH, AuthzAuditRecord
from sentrykit.cedar import Entity, EntityRef
from sentrykit.context import Principal
from sentrykit.errors import AuditConflict, AuditUnavailable, ConfigurationError, SentrykitError
from sentrykit.stores.base import AuditWindow, GrantRecord, GrantSpec
from sentrykit.stores.memory import DEFAULT_PRINCIPAL_TYPE, InMemoryGrantStore, check_grant

__all__ = [
    "SEGMENT_SIZE",
    "InMemoryObjectStore",
    "ObjectAuditSink",
    "ObjectGrantStore",
    "ObjectStore",
    "ObjectStoreError",
    "StoredObject",
    "decode_record",
    "encode_record",
]

SEGMENT_SIZE: Final = 1000
"""How many records of an audit log share one prefix.

A reader that has never seen the log finds its end by listing the prefixes, listing the last
one and reading the last record in it. A thousand to a prefix keeps both listings to one
page each for a log of up to a million records.
"""

_DIGITS: Final = 12
"""The width sequence numbers and segment numbers are padded to in an object's name.

Names are listed in lexicographic order, and that is numeric order only while every number
has the same width. Twelve digits is a trillion records.
"""

_RECORD_SUFFIX: Final = ".json"
_DOCUMENT_SUFFIX: Final = ".json"
_PRINCIPALS: Final = "principals/"
_ENTITIES: Final = "entities.json"

_FORMAT_VERSION: Final = 1
"""The version stamped into a grant document, and the only one this module reads.

A document written by a later version may hold a field this one would drop when it writes
the document back, so an unknown version is refused, never rewritten.
"""

_WRITE_ATTEMPTS: Final = 8
"""How many times a grant document is read, changed and written before giving up.

An attempt is lost only when another writer changed the same principal's document between
the read and the write. Grants are administrative events, so losing eight in a row means
something is rewriting the document in a loop.
"""

_CACHE_LIMIT: Final = 4096
"""The most principals a grant store keeps cached documents for before it prunes."""

_TOKEN: Final = re.compile(r"[A-Za-z0-9_-]+")
_UNIQUE: Final = re.compile(r"[0-9a-f]{32}")


# --- the store ----------------------------------------------------------------------------


class ObjectStoreError(SentrykitError):
    """Raised by an :class:`ObjectStore` that could not carry out an operation.

    The one way a store reports its own failure: the network, a refused credential, a
    bucket that does not exist. It is never reported as an answer. A read that failed is not
    an absent object and a write that failed is not a refused one, because the callers act
    on those answers: an absent grant document is a principal with no grants.

    The backends in this module turn it into the error their own contract names:
    :class:`ObjectAuditSink` raises :class:`~sentrykit.errors.AuditUnavailable` and
    :class:`ObjectGrantStore` raises :class:`~sentrykit.errors.ConfigurationError`, each
    with this error as its cause.

    Attributes:
        operation: What was being done, as a verb phrase: ``read``, ``write``, ``list``.
        name: The object name or the prefix it was being done to.
        reason: Why it failed, as the store reported it.
    """

    def __init__(self, operation: str, name: str, reason: str) -> None:
        self.operation = operation
        self.name = name
        self.reason = reason
        super().__init__(f"the object store could not {operation} {name!r}: {reason}")


@dataclass(frozen=True, slots=True)
class StoredObject:
    """One object as a store returned it.

    Attributes:
        body: The object's bytes.
        version: A token that changes whenever the object's content does. It means nothing
            outside the store that issued it, and is only ever handed back to
            :meth:`ObjectStore.write_if_unchanged`.
    """

    body: bytes
    version: str


@runtime_checkable
class ObjectStore(Protocol):
    """The operations the backends in this module are written against.

    Five of them, and every object store that offers conditional writes can perform them:
    Amazon S3 with ``If-None-Match`` and ``If-Match``, Azure Blob Storage with the same two
    headers, Google Cloud Storage with a generation precondition. An adapter for one of
    those implements this Protocol and nothing else; the grant store and the audit sink
    then run over it unchanged.

    What an implementation owes, beyond the shape:

    * **A conditional write is decided by the store, atomically.** Of two writers that call
      :meth:`write_if_absent` for one name at once, exactly one is told it wrote. Checking
      and then writing in two steps does not meet this.
    * **A write that returned true is visible** to every read and listing that starts after
      it returned.
    * **Listings are in lexicographic order of the names' UTF-8 bytes**, complete, and never
      repeat a name.
    * **A failure is raised** as :class:`ObjectStoreError`, never returned as an answer.

    The Protocol has no delete. Nothing in this module removes an object: an audit record is
    never withdrawn and a revoked grant stays on the record.
    """

    def read(self, name: str) -> StoredObject | None:
        """Read one object.

        Args:
            name: The object's full name.

        Returns:
            The object, or ``None`` when no object has that name.

        Raises:
            ObjectStoreError: If the store could not be asked or did not answer.
        """
        ...

    def write_if_absent(self, name: str, body: bytes) -> bool:
        """Create an object, unless one with that name already exists.

        Args:
            name: The object's full name.
            body: Its content.

        Returns:
            Whether it was written. ``False`` means an object with that name exists and was
            left as it is.

        Raises:
            ObjectStoreError: If the store could not be asked or did not answer. The object
                may or may not have been written.
        """
        ...

    def write_if_unchanged(self, name: str, body: bytes, version: str) -> bool:
        """Replace an object, unless it has changed since it was read.

        Args:
            name: The object's full name.
            body: Its new content.
            version: The :attr:`StoredObject.version` the object was read with.

        Returns:
            Whether it was written. ``False`` means the object no longer has that version —
            it was replaced, or it is gone — and nothing was written.

        Raises:
            ObjectStoreError: If the store could not be asked or did not answer. The object
                may or may not have been written.
        """
        ...

    def list_names(self, prefix: str, *, after: str | None = None) -> Iterator[str]:
        """List the names that begin with ``prefix``, in order.

        Args:
            prefix: What every listed name begins with.
            after: A full name. Only names that sort after it are listed; it need not exist.

        Returns:
            The full names, in lexicographic order. The store may be asked a page at a time
            as the iterator is consumed.

        Raises:
            ObjectStoreError: If the store could not be asked or did not answer, when the
                listing is requested or while it is consumed.
        """
        ...

    def list_prefixes(self, prefix: str) -> Iterator[str]:
        """List the prefixes one level below ``prefix``, in order.

        The names ``audit/0/a``, ``audit/0/b`` and ``audit/1/c`` have two prefixes one level
        below ``audit/``: ``audit/0/`` and ``audit/1/``. A name with no ``/`` after the
        prefix contributes none.

        Args:
            prefix: The prefix to look below. It ends with ``/``, or is empty.

        Returns:
            The full prefixes, each ending with ``/``, in lexicographic order and without
            repeats.

        Raises:
            ObjectStoreError: If the store could not be asked or did not answer, when the
                listing is requested or while it is consumed.
        """
        ...


class InMemoryObjectStore:
    """An :class:`ObjectStore` held in a dict, with the semantics an adapter is held to.

    Thread-safe: each operation is decided under one lock, so two threads that call
    :meth:`write_if_absent` for one name are told different things, as two processes writing
    to a real store are. Several backends built over one instance share its objects, which
    is how two instances of an application are stood up in one test.

    It is not durable and holds everything in memory.

    Example:
        ```python
        shared = InMemoryObjectStore()
        one = ObjectGrantStore(shared)
        other = ObjectGrantStore(shared)
        ```
    """

    __slots__ = ("_lock", "_objects", "_writes")

    def __init__(self) -> None:
        self._objects: dict[str, StoredObject] = {}
        # Counts every write, and is what a version is made from: a token that no two
        # writes share, so a replaced object never reads as unchanged.
        self._writes = 0
        self._lock = threading.Lock()

    def read(self, name: str) -> StoredObject | None:
        """Read one object, or ``None`` when no object has that name."""
        with self._lock:
            return self._objects.get(name)

    def write_if_absent(self, name: str, body: bytes) -> bool:
        """Create an object unless the name is taken, and say whether it was created."""
        with self._lock:
            if name in self._objects:
                return False
            self._put(name, body)
            return True

    def write_if_unchanged(self, name: str, body: bytes, version: str) -> bool:
        """Replace an object that still has ``version``, and say whether it was replaced."""
        with self._lock:
            held = self._objects.get(name)
            if held is None or held.version != version:
                return False
            self._put(name, body)
            return True

    def list_names(self, prefix: str, *, after: str | None = None) -> Iterator[str]:
        """List the names beginning with ``prefix`` that sort after ``after``, in order.

        The listing is of the objects held when it was requested; a name written afterwards
        is not in it.
        """
        with self._lock:
            names = sorted(
                (
                    name
                    for name in self._objects
                    if name.startswith(prefix) and (after is None or _key(name) > _key(after))
                ),
                key=_key,
            )
        return iter(names)

    def list_prefixes(self, prefix: str) -> Iterator[str]:
        """List the prefixes one level below ``prefix``, in order and without repeats."""
        with self._lock:
            below = {
                prefix + name[len(prefix) :].split("/", 1)[0] + "/"
                for name in self._objects
                if name.startswith(prefix) and "/" in name[len(prefix) :]
            }
        return iter(sorted(below, key=_key))

    def remove(self, name: str) -> bool:
        """Delete an object, as something outside sentrykit might.

        Not part of :class:`ObjectStore`, and nothing in this package calls it. It exists
        so a test can show what a backend does when an object it relied on has gone.

        Args:
            name: The object's full name.

        Returns:
            Whether there was an object to delete.
        """
        with self._lock:
            return self._objects.pop(name, None) is not None

    def _put(self, name: str, body: bytes) -> None:
        """Store an object under a new version. The caller holds the lock."""
        self._writes += 1
        self._objects[name] = StoredObject(body=bytes(body), version=str(self._writes))


def _key(name: str) -> bytes:
    """The order object stores list names in: by their UTF-8 bytes."""
    return name.encode("utf-8", "surrogatepass")


def _prefix(prefix: str) -> str:
    """Read a prefix as a directory: empty, or ending with exactly one ``/``."""
    stripped = prefix.strip("/")
    return f"{stripped}/" if stripped else ""


# --- the audit sink -----------------------------------------------------------------------


def encode_record(record: AuthzAuditRecord) -> bytes:
    """Render an audit record as the bytes of one object.

    The same rendering :class:`~sentrykit.stores.jsonl.JsonlAuditSink` writes as one line,
    without the newline: compact JSON in UTF-8, with a lone surrogate, which UTF-8 cannot
    encode, written as its escape. A record therefore has one stored form whichever sink
    holds it.

    Args:
        record: The record, already masked and already chained.

    Returns:
        The object's content.

    Raises:
        TypeError: If the record holds something that does not render to JSON.
        ValueError: If the record holds something that does not render to JSON.
    """
    line = json.dumps(record.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":"))
    return line.encode("utf-8", "backslashreplace")


def decode_record(body: bytes) -> AuthzAuditRecord:
    """Read an audit record back from the bytes :func:`encode_record` made.

    Args:
        body: An object's content.

    Returns:
        The record.

    Raises:
        ValueError: If the bytes are not a readable audit record.
    """
    return AuthzAuditRecord.model_validate_json(body.decode("utf-8"))


class ObjectAuditSink:
    """An audit log held as one object per record, shared by any number of writers.

    A record's name is its sequence number, zero-padded, under a prefix that groups a
    thousand records: with the default prefix, record 1523 is
    ``audit/000000000001/000000001523.json``. The name is the position in the chain, and
    :meth:`write` creates it only if it is absent, so a position is written once whoever
    tries. A writer that finds it taken is refused with
    :class:`~sentrykit.errors.AuditConflict`; :class:`~sentrykit.audit.AuditTrail` then asks
    this sink where the log ends, chains the record again there and writes again.

    The sink offers no ``exclusive()``: there is nothing to hold. It reports its tail, and
    the report is read from the store, so it reflects what other writers wrote.

    Reading the log back is one request per record, and :meth:`query` makes them as the
    iterator is consumed.

    What the chain cannot show is a record removed from its end. Guarding the existence of
    what was written is the store's part: deny deletion on the log's prefix, and use the
    store's own retention lock where it has one.

    Args:
        store: The object store the log is kept in.
        prefix: What every name of this log begins with. Nothing else may be kept under it.
        name: Short name for this sink, used in error reporting.
        segment_size: How many records share one prefix. Every writer and every reader of
            one log must use the same value, because it decides a record's name; it is a
            parameter so that a test can cross from one prefix to the next in a few records.

    Raises:
        ConfigurationError: If ``segment_size`` is not a positive number.

    Example:
        ```python
        sink = ObjectAuditSink(InMemoryObjectStore())
        trail = AuditTrail(sink)
        ```
    """

    __slots__ = (
        "_answered",
        "_lock",
        "_name",
        "_prefix",
        "_segment_size",
        "_store",
        "_tail",
    )

    def __init__(
        self,
        store: ObjectStore,
        *,
        prefix: str = "audit/",
        name: str = "object",
        segment_size: int = SEGMENT_SIZE,
    ) -> None:
        if isinstance(segment_size, bool) or not isinstance(segment_size, int) or segment_size < 1:
            raise ConfigurationError(
                f"audit sink {name!r} needs a segment size of one or more, not {segment_size!r}"
            )
        self._store = store
        self._prefix = _prefix(prefix)
        self._name = name
        self._segment_size = segment_size
        # The last record this sink knows the log to hold, as ``(sequence, record_hash)``,
        # with a sequence of -1 for a log found empty. ``None`` until the store has been
        # asked. It only ever moves forward.
        self._tail: tuple[int, str] | None = None
        # What :meth:`tail_hash` last found, until :meth:`tail_sequence` has been answered
        # from that same look or this sink has written since.
        self._answered: tuple[int, str] | None = None
        self._lock = threading.Lock()

    @property
    def name(self) -> str:
        """Short name for this sink, used in fan-out error reporting."""
        return self._name

    @property
    def store(self) -> ObjectStore:
        """The object store this log is kept in."""
        return self._store

    @property
    def prefix(self) -> str:
        """What every name of this log begins with: empty, or ending with ``/``."""
        return self._prefix

    @property
    def segment_size(self) -> int:
        """How many records share one prefix."""
        return self._segment_size

    def tail_hash(self) -> str:
        """The hash of the last record in the log, or the genesis hash when it is empty.

        Read from the store every time it is asked, so it reflects every writer: a sink that
        has not looked yet lists the prefixes, lists the last one and reads its last record,
        and one that has looks only for names after the last it knows.

        Raises:
            AuditUnavailable: If the store could not be read, or the log's last object is
                not a readable record of this log.
        """
        tail = self._look()
        with self._lock:
            self._answered = tail
        return tail[1]

    def tail_sequence(self) -> int:
        """The sequence number of the last record in the log, or ``-1`` when it is empty.

        Asked straight after :meth:`tail_hash`, which is how an audit trail reads the pair,
        it is answered from the look that call made: the two halves then describe one
        moment, and reading both costs one look. Asked at any other time it looks for
        itself.

        Raises:
            AuditUnavailable: If the store could not be read, or the log's last object is
                not a readable record of this log.
        """
        with self._lock:
            answered, self._answered = self._answered, None
        return answered[0] if answered is not None else self._look()[0]

    def write(self, record: AuthzAuditRecord) -> None:
        """Create the object for one record, already masked and already chained.

        One request when the position is free. When the store refuses the write because
        the name is taken, the object that is there is read: if it is this very record, an
        earlier attempt of this write was accepted and its answer lost, and the write has
        succeeded. Otherwise another writer holds the position.

        Args:
            record: The record to persist.

        Raises:
            AuditConflict: If another writer's record is already at this record's sequence
                number. Nothing was written.
            AuditUnavailable: If the store failed, the record does not render to JSON, its
                sequence number has no name, or the object at its position is not a record
                of this log.
        """
        try:
            name = self._record_name(record.sequence)
            body = encode_record(record)
        except (TypeError, ValueError) as exc:
            raise AuditUnavailable(self._name, str(exc)) from exc
        try:
            held = None if self._store.write_if_absent(name, body) else self._held(name)
        except ObjectStoreError as exc:
            raise AuditUnavailable(self._name, str(exc)) from exc
        if held is not None and held.body != body:
            # Somebody else's record. Whatever follows it, the log is known to reach at
            # least this far, which is where the next look for the tail starts from.
            other = self._parsed(name, held)
            self._advance(other.sequence, other.record_hash)
            raise AuditConflict(
                self._name, f"another writer has already written record {record.sequence}"
            )
        self._advance(record.sequence, record.record_hash)

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Read back the records matching ``window``, oldest first.

        Every record's object is read, in name order, as the iterator is consumed: one
        request per record, and a listing request per thousand names. A window narrows what
        is returned and not what is read, except that a ``limit`` stops the read once it is
        met.

        Args:
            window: The filter.

        Returns:
            An iterator over the matching records.

        Raises:
            AuditUnavailable: If the store failed, or the log's prefix holds an object that
                is not a readable record under the name its sequence number gives it. That
                is evidence of tampering, so it is reported and not skipped. Raised as the
                iterator is consumed.
        """
        return self._replay(window)

    # --- internals ------------------------------------------------------------------------

    def _replay(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Yield the records matching ``window``, stopping at its limit."""
        yielded = 0
        try:
            for name in self._store.list_names(self._prefix):
                stored = self._store.read(name)
                if stored is None:
                    raise AuditUnavailable(
                        self._name, f"{name!r} was listed and is no longer there"
                    )
                record = self._parsed(name, stored)
                if not window.matches(record):
                    continue
                yield record
                yielded += 1
                if window.limit is not None and yielded >= window.limit:
                    return
        except ObjectStoreError as exc:
            raise AuditUnavailable(self._name, str(exc)) from exc

    def _look(self) -> tuple[int, str]:
        """Ask the store where the log ends, and remember it.

        Raises:
            AuditUnavailable: If the store failed or the last object is not a record.
        """
        with self._lock:
            known = self._tail
        try:
            if known is None or known[0] < 0:
                found = self._last_of_all()
            else:
                found = self._last_after(known)
        except ObjectStoreError as exc:
            raise AuditUnavailable(self._name, f"cannot find the end of the log: {exc}") from exc
        return self._advance(*found)

    def _last_of_all(self) -> tuple[int, str]:
        """Find the last record with nothing known: the last prefix, then the last name in it."""
        segments = list(self._store.list_prefixes(self._prefix))
        if not segments:
            return -1, GENESIS_HASH
        last = segments[-1]
        if self._segment_of(last) is None:
            raise AuditUnavailable(
                self._name, f"{last!r} is under the log's prefix and is not part of the log"
            )
        names = list(self._store.list_names(last))
        if not names:
            raise AuditUnavailable(self._name, f"{last!r} was listed and holds no records")
        return self._read_tail(names[-1])

    def _last_after(self, known: tuple[int, str]) -> tuple[int, str]:
        """Find the last record written after the one this sink already knows."""
        names = list(self._store.list_names(self._prefix, after=self._record_name(known[0])))
        return self._read_tail(names[-1]) if names else known

    def _read_tail(self, name: str) -> tuple[int, str]:
        """Read the record under ``name`` as the end of the log."""
        record = self._parsed(name, self._held(name))
        return record.sequence, record.record_hash

    def _held(self, name: str) -> StoredObject:
        """Read an object that is known to exist.

        Raises:
            AuditUnavailable: If it is not there: an audit record does not go away.
            ObjectStoreError: If the store failed.
        """
        stored = self._store.read(name)
        if stored is None:
            raise AuditUnavailable(
                self._name, f"{name!r} was there a moment ago and is no longer there"
            )
        return stored

    def _parsed(self, name: str, stored: StoredObject) -> AuthzAuditRecord:
        """Read an object as the record its name says it is.

        Raises:
            AuditUnavailable: If the name is not one this log gives a record, the content is
                not a record, or the record's sequence number is not the one in the name.
        """
        sequence = self._sequence_of(name)
        if sequence is None:
            raise AuditUnavailable(
                self._name, f"{name!r} is under the log's prefix and is not one of its records"
            )
        try:
            record = decode_record(stored.body)
        except ValueError as exc:
            raise AuditUnavailable(
                self._name, f"{name!r} is not a readable audit record: {exc}"
            ) from exc
        if record.sequence != sequence:
            raise AuditUnavailable(
                self._name,
                f"{name!r} is named for record {sequence} and holds record {record.sequence}",
            )
        return record

    def _advance(self, sequence: int, record_hash: str) -> tuple[int, str]:
        """Move what this sink knows of the tail forward, never back, and return it."""
        with self._lock:
            if self._tail is None or sequence > self._tail[0]:
                self._tail = (sequence, record_hash or GENESIS_HASH)
                # Half of a pair read before the log moved is no longer half of anything.
                self._answered = None
            return self._tail

    def _record_name(self, sequence: int) -> str:
        """The name of the object that holds the record at ``sequence``.

        Raises:
            ValueError: If the sequence number is negative or too large to pad.
        """
        if isinstance(sequence, bool) or sequence < 0 or sequence >= 10**_DIGITS:
            raise ValueError(f"record {sequence!r} has no name in an object log")
        segment = sequence // self._segment_size
        return f"{self._prefix}{segment:0{_DIGITS}d}/{sequence:0{_DIGITS}d}{_RECORD_SUFFIX}"

    def _segment_of(self, prefix: str) -> int | None:
        """The segment number a listed prefix names, or ``None`` if it names none."""
        if not (prefix.startswith(self._prefix) and prefix.endswith("/")):
            return None
        digits = prefix[len(self._prefix) : -1]
        return int(digits) if len(digits) == _DIGITS and digits.isdecimal() else None

    def _sequence_of(self, name: str) -> int | None:
        """The sequence number a name stands for, or ``None`` if this log would not use it."""
        if not (name.startswith(self._prefix) and name.endswith(_RECORD_SUFFIX)):
            return None
        segment, _, digits = name[len(self._prefix) : -len(_RECORD_SUFFIX)].partition("/")
        if len(digits) != _DIGITS or not digits.isascii() or not digits.isdecimal():
            return None
        sequence = int(digits)
        return sequence if name == self._record_name(sequence) and segment else None


# --- the grant store ----------------------------------------------------------------------


class _Held(InMemoryGrantStore):
    """One principal's grants, loaded into the in-memory store so that it materializes them.

    How a grant reaches a :class:`~sentrykit.context.Principal` — a role as a parent edge,
    an expiry judged against a moment, a constraint under its action's key — is written
    once, in :class:`~sentrykit.stores.memory.InMemoryGrantStore`. Loading the records into
    one is what keeps this store from having a second reading of them.
    """

    __slots__ = ()

    def __init__(self, records: Sequence[GrantRecord]) -> None:
        super().__init__()
        for record in records:
            self._grants[record.id] = record
            self._by_principal.setdefault(record.spec.principal, []).append(record.id)


class ObjectGrantStore:
    """Grants held as one object per principal, shared by any number of instances.

    With the default prefix, the grants of ``User::"alice"`` are one JSON document under
    ``grants/principals/``, named by an encoding of the principal, and the seeded entity
    graph is ``grants/entities.json``.

    :meth:`get_principal` is one read. :meth:`grant` and :meth:`revoke` read the principal's
    document, change it and write it back only if it is unchanged since the read, so two
    administrators changing one principal at once both take effect: the one that lost the
    write reads again and applies its change to what the other wrote.

    **A grant's id says where it is.** ``revoke`` is given an id and nothing else, so the id
    carries the principal it was granted to, encoded, after a random part. That makes a
    revocation one read and one write, with no index from ids to principals to keep in step.
    An id reveals who holds the grant to anyone who decodes it.

    **Nothing is cached unless asked.** With ``cache_seconds`` left at zero every
    :meth:`get_principal` reads the store, so a revocation is in force for the next request
    on every instance. A positive value answers from a copy up to that old, which saves the
    read and delays every grant and every revocation made through another instance by up to
    that long, on each instance that holds a copy.

    Two things differ from the stores that keep everything in one file. :meth:`entities`
    returns the seeded graph only, and does not add the roles and parents that grants point
    at: finding them would mean reading every principal's document each time a process
    starts. And a principal seeded with :meth:`add_entity` is not consulted when that
    principal is materialized, which reads their grants and nothing else.

    Args:
        store: The object store the grants are kept in.
        prefix: What every name this store uses begins with.
        name: Short name for this store, used for audit provenance and error messages.
        cache_seconds: How long :meth:`get_principal` may answer from a copy of a
            principal's document. Zero, the default, never does.
        clock: Reads a monotonic time in seconds, for the cache's lifetime. Pass another to
            test the lifetime without waiting for it.

    Raises:
        ConfigurationError: If ``cache_seconds`` is negative or not a number.

    Example:
        ```python
        store = ObjectGrantStore(InMemoryObjectStore())
        record = store.grant(
            GrantSpec(principal=EntityRef("User", "alice"), kind="role", subject="support")
        )
        store.revoke(record.id)
        ```
    """

    __slots__ = ("_cache", "_cache_seconds", "_clock", "_lock", "_name", "_prefix", "_store")

    def __init__(
        self,
        store: ObjectStore,
        *,
        prefix: str = "grants/",
        name: str = "object",
        cache_seconds: float = 0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            isinstance(cache_seconds, bool)
            or not isinstance(cache_seconds, int | float)
            or not cache_seconds >= 0
        ):
            raise ConfigurationError(
                f"grant store {name!r} needs a cache lifetime of zero or more seconds, "
                f"not {cache_seconds!r}"
            )
        self._store = store
        self._prefix = _prefix(prefix)
        self._name = name
        self._cache_seconds = float(cache_seconds)
        self._clock = clock
        # Each principal's records and when the copy stops being used. Only ever read or
        # written when ``cache_seconds`` is positive.
        self._cache: dict[EntityRef, tuple[float, tuple[GrantRecord, ...]]] = {}
        self._lock = threading.Lock()

    @property
    def name(self) -> str:
        """Short name for this store, used for namespace routing and audit provenance."""
        return self._name

    @property
    def store(self) -> ObjectStore:
        """The object store the grants are kept in."""
        return self._store

    @property
    def prefix(self) -> str:
        """What every name this store uses begins with: empty, or ending with ``/``."""
        return self._prefix

    @property
    def cache_seconds(self) -> float:
        """How long a principal's document may be answered from a copy. Zero is never."""
        return self._cache_seconds

    # --- reads ----------------------------------------------------------------------------

    def get_principal(
        self,
        principal: str | EntityRef,
        *,
        now: datetime | None = None,
    ) -> Principal | None:
        """Materialize a principal from their active grants, in one read.

        Args:
            principal: The principal id (assumed type ``User``) or a full reference.
            now: The moment to evaluate expiries against. Defaults to the current UTC time.

        Returns:
            The principal, or ``None`` when the store holds no grant for them. ``None`` is
            not an error — the caller fails closed on it.

        Raises:
            ConfigurationError: If the store could not be read, or the principal's document
                is not one this store can understand. A failed read is never answered as a
                principal with no grants.
        """
        reference = EntityRef.parse(principal, default_type=DEFAULT_PRINCIPAL_TYPE)
        records = self._cached(reference)
        if records is None:
            records = self._load(reference)
            self._remember(reference, records)
        return _Held(records).get_principal(reference, now=now)

    def grants_for(
        self,
        principal: str | EntityRef,
        *,
        include_inactive: bool = False,
    ) -> tuple[GrantRecord, ...]:
        """List the grants held by ``principal``, oldest first, read from the store.

        Never answered from the cache: this is what an administrator reads to see what is
        there.

        Args:
            principal: The principal id or reference.
            include_inactive: Whether to include revoked and expired grants.

        Returns:
            The grants, in the order they were made.

        Raises:
            ConfigurationError: If the store could not be read or the document understood.
        """
        reference = EntityRef.parse(principal, default_type=DEFAULT_PRINCIPAL_TYPE)
        records = self._load(reference)
        return _Held(records).grants_for(reference, include_inactive=include_inactive)

    def all_grants(self, *, include_inactive: bool = False) -> tuple[GrantRecord, ...]:
        """List every grant in the store, for every principal, oldest first.

        One listing and one read per principal that holds a grant. Each principal's grants
        keep the order they were made in, and principals are interleaved by when each grant
        was made.

        Args:
            include_inactive: Whether to include revoked and expired grants.

        Returns:
            The grants, oldest first.

        Raises:
            ConfigurationError: If the store could not be read, or holds a document this
                store cannot understand.
        """
        documents: list[tuple[GrantRecord, ...]] = []
        directory = f"{self._prefix}{_PRINCIPALS}"
        try:
            for name in self._store.list_names(directory):
                reference = _principal_of(name[len(directory) : -len(_DOCUMENT_SUFFIX)])
                if reference is None or name != self._document_name(reference):
                    raise ConfigurationError(
                        f"grant store {self._name!r} holds {name!r}, which is not a "
                        "principal's grants"
                    )
                stored = self._store.read(name)
                if stored is not None:
                    documents.append(self._decode(reference, name, stored.body))
        except ObjectStoreError as exc:
            raise ConfigurationError(
                f"grant store {self._name!r} cannot list its grants: {exc}"
            ) from exc
        # Each document is already in the order its grants were made. Merging on the
        # moment each was made interleaves the principals and keeps that order within one.
        merged = tuple(heapq.merge(*documents, key=lambda record: _instant(record.granted_at)))
        if include_inactive:
            return merged
        moment = datetime.now(UTC)
        return tuple(record for record in merged if record.is_active(moment))

    def entities(self) -> tuple[Entity, ...]:
        """Return the seeded entity graph: one read, and empty when nothing was seeded.

        Only what :meth:`add_entity` wrote. The roles and parents that grants point at are
        not added, and a principal is never included unless it was seeded by mistake.

        Raises:
            ConfigurationError: If the store could not be read or the graph understood.
        """
        name = f"{self._prefix}{_ENTITIES}"
        try:
            stored = self._store.read(name)
        except ObjectStoreError as exc:
            raise ConfigurationError(
                f"grant store {self._name!r} cannot read its entity graph: {exc}"
            ) from exc
        return () if stored is None else self._decode_entities(name, stored.body)

    # --- writes ---------------------------------------------------------------------------

    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        """Confer a grant, adding it to the principal's document.

        The grant is checked before the store is touched. The document is then read, the
        grant added and the document written back only if nobody changed it meanwhile; the
        principal's first grant creates the document only if it is still absent.

        Args:
            spec: What to confer.
            now: The grant timestamp. Defaults to the current UTC time.

        Returns:
            The stored record. Its id carries the principal, so it is all ``revoke`` needs.

        Raises:
            ConfigurationError: If the spec is inconsistent, the store failed, or the
                document was changed by other writers on every attempt. Nothing was granted.
        """
        spec = check_grant(spec)
        try:
            token = _token_of(spec.principal)
        except ValueError as exc:
            raise ConfigurationError(
                f"grant store {self._name!r} cannot name a document for {spec.principal}: {exc}"
            ) from exc
        record = GrantRecord(
            id=f"{uuid4().hex}.{token}",
            spec=spec,
            granted_at=now if now is not None else datetime.now(UTC),
        )

        def add(records: tuple[GrantRecord, ...]) -> tuple[GrantRecord, ...] | None:
            # Already there: an earlier attempt of this very write was accepted by the store
            # and its answer was lost.
            if any(held.id == record.id for held in records):
                return None
            return (*records, record)

        self._change(spec.principal, add)
        return record

    def revoke(
        self,
        grant_id: str,
        *,
        revoked_by: str | None = None,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> GrantRecord:
        """Withdraw a grant, marking it in the principal's document.

        The record is marked, never removed. Revoking a grant that is already revoked
        returns it as it stands and writes nothing.

        Args:
            grant_id: The id returned by :meth:`grant`.
            revoked_by: The actor withdrawing it.
            reason: Why.
            now: The revocation timestamp. Defaults to the current UTC time.

        Returns:
            The updated record.

        Raises:
            ConfigurationError: If the id is not one this store issued or names no grant it
                holds, the store failed, or the document was changed by other writers on
                every attempt.
        """
        unique, _, token = grant_id.partition(".")
        principal = _principal_of(token) if _UNIQUE.fullmatch(unique) else None
        if principal is None:
            raise self._no_such(grant_id)
        moment = now if now is not None else datetime.now(UTC)
        outcome: list[GrantRecord] = []

        def mark(records: tuple[GrantRecord, ...]) -> tuple[GrantRecord, ...] | None:
            position = next(
                (index for index, held in enumerate(records) if held.id == grant_id), None
            )
            if position is None:
                raise self._no_such(grant_id)
            existing = records[position]
            if existing.revoked_at is not None:
                outcome.append(existing)
                return None
            updated = existing.model_copy(
                update={"revoked_at": moment, "revoked_by": revoked_by, "revoked_reason": reason}
            )
            outcome.append(updated)
            return (*records[:position], updated, *records[position + 1 :])

        self._change(principal, mark)
        return outcome[-1]

    def add_entity(self, entity: Entity) -> None:
        """Seed one node of the stable entity graph, replacing any node with the same uid.

        For the nodes a policy reasons about beyond a direct edge: a role that belongs to a
        group, a team with attributes. The graph is read when a governor is installed, so a
        node seeded later is seen by an instance when it next starts.

        Args:
            entity: The node. Principals do not belong here.

        Raises:
            ConfigurationError: If the store failed, the graph could not be understood, or
                it was changed by other writers on every attempt.
        """
        name = f"{self._prefix}{_ENTITIES}"

        def seed(stored: StoredObject | None) -> bytes:
            held = () if stored is None else self._decode_entities(name, stored.body)
            graph = {node.uid: node for node in held}
            graph[entity.uid] = entity
            return self._render(
                {
                    "version": _FORMAT_VERSION,
                    "entities": [node.as_json() for node in graph.values()],
                },
                "its entity graph",
            )

        self._rewrite(name, "its entity graph", seed)

    # --- internals ------------------------------------------------------------------------

    def _no_such(self, grant_id: str) -> ConfigurationError:
        """The error for an id this store holds no grant under."""
        return ConfigurationError(f"grant store {self._name!r} holds no grant with id {grant_id!r}")

    def _document_name(self, principal: EntityRef) -> str:
        """The name of the object that holds one principal's grants.

        Raises:
            ValueError: If the principal cannot be encoded.
        """
        return f"{self._prefix}{_PRINCIPALS}{_token_of(principal)}{_DOCUMENT_SUFFIX}"

    def _load(self, principal: EntityRef) -> tuple[GrantRecord, ...]:
        """Read one principal's document from the store.

        Returns:
            The records, oldest first; none when the principal has no document.

        Raises:
            ConfigurationError: If the store failed or the document cannot be understood.
        """
        try:
            name = self._document_name(principal)
        except ValueError:
            # A principal that cannot be named was never granted anything.
            return ()
        try:
            stored = self._store.read(name)
        except ObjectStoreError as exc:
            raise ConfigurationError(
                f"grant store {self._name!r} cannot read the grants of {principal}: {exc}"
            ) from exc
        return () if stored is None else self._decode(principal, name, stored.body)

    def _change(
        self,
        principal: EntityRef,
        change: Callable[[tuple[GrantRecord, ...]], tuple[GrantRecord, ...] | None],
    ) -> None:
        """Read a principal's document, change it and write it back if it is unchanged.

        Args:
            principal: Whose document.
            change: Given the records as read, returns the records to write, or ``None``
                when there is nothing to write. Called once per attempt.

        Raises:
            ConfigurationError: If the store failed, the document cannot be understood, or
                every attempt lost to another writer.
        """
        name = self._document_name(principal)
        described = f"the grants of {principal}"
        latest: list[tuple[GrantRecord, ...]] = []

        def rewrite(stored: StoredObject | None) -> bytes | None:
            held = () if stored is None else self._decode(principal, name, stored.body)
            changed = change(held)
            latest.append(held if changed is None else changed)
            if changed is None:
                return None
            try:
                # ``exclude_unset`` keeps a constraint that set no default from gaining
                # ``"default": null`` on the way out, which would read back as a default.
                grants = [record.model_dump(mode="json", exclude_unset=True) for record in changed]
            except ValueError as exc:
                raise ConfigurationError(
                    f"grant store {self._name!r} cannot render {described}: {exc}"
                ) from exc
            return self._render(
                {"version": _FORMAT_VERSION, "principal": principal.as_json(), "grants": grants},
                described,
            )

        try:
            self._rewrite(name, described, rewrite)
        except ConfigurationError:
            # What the store now holds is not known, so the copy is dropped, not kept.
            with self._lock:
                self._cache.pop(principal, None)
            raise
        # What this handle wrote, or found already written, replaces its copy: a change made
        # through it is never hidden from it by its own cache.
        self._remember(principal, latest[-1])

    def _rewrite(
        self, name: str, described: str, change: Callable[[StoredObject | None], bytes | None]
    ) -> None:
        """Read an object, compute its replacement and write that only if nothing changed.

        Raises:
            ConfigurationError: If the store failed, or every attempt lost to another writer.
        """
        for _ in range(_WRITE_ATTEMPTS):
            try:
                stored = self._store.read(name)
                body = change(stored)
                if body is None:
                    return
                written = (
                    self._store.write_if_absent(name, body)
                    if stored is None
                    else self._store.write_if_unchanged(name, body, stored.version)
                )
            except ObjectStoreError as exc:
                raise ConfigurationError(
                    f"grant store {self._name!r} cannot write {described}: {exc}"
                ) from exc
            if written:
                return
        raise ConfigurationError(
            f"grant store {self._name!r} could not write {described}: another writer changed "
            f"them on each of {_WRITE_ATTEMPTS} attempts"
        )

    def _render(self, payload: dict[str, object], described: str) -> bytes:
        """Render a document to the bytes of an object.

        Raises:
            ConfigurationError: If it holds something that does not render to JSON.
        """
        try:
            return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"grant store {self._name!r} cannot render {described}: {exc}"
            ) from exc

    def _decode(self, principal: EntityRef, name: str, body: bytes) -> tuple[GrantRecord, ...]:
        """Read one principal's document back into records.

        Straight through pydantic, as the file-backed store reads its own: a grant carries
        a reference and may carry a constraint, and reading those field by field is how a
        store starts losing constraint data.

        Raises:
            ConfigurationError: If the document is not JSON, is of a version this module
                does not read, or holds a grant that is unreadable, repeated, or somebody
                else's.
        """
        payload = self._object(name, body)
        raw = payload.get("grants", [])
        if not isinstance(raw, list):
            raise self._unreadable(name, f"'grants' is a {type(raw).__name__}, not a list")
        records: list[GrantRecord] = []
        seen: set[str] = set()
        for position, entry in enumerate(raw, start=1):
            try:
                record = GrantRecord.model_validate(entry)
            except ValueError as exc:
                raise self._unreadable(name, f"grant {position} is unreadable: {exc}") from exc
            if record.spec.principal != principal:
                raise self._unreadable(
                    name, f"grant {position} belongs to {record.spec.principal}, not {principal}"
                )
            if record.id in seen:
                raise self._unreadable(name, f"it lists grant id {record.id!r} more than once")
            seen.add(record.id)
            records.append(record)
        return tuple(records)

    def _decode_entities(self, name: str, body: bytes) -> tuple[Entity, ...]:
        """Read the seeded entity graph back from its document.

        Raises:
            ConfigurationError: If the document is not JSON, is of a version this module
                does not read, or holds something that is not an entity.
        """
        raw = self._object(name, body).get("entities", [])
        if not isinstance(raw, list):
            raise self._unreadable(name, f"'entities' is a {type(raw).__name__}, not a list")
        entities: list[Entity] = []
        for position, entry in enumerate(raw, start=1):
            node = _entity(entry)
            if node is None:
                raise self._unreadable(name, f"entity {position} is not an entity")
            entities.append(node)
        return tuple(entities)

    def _object(self, name: str, body: bytes) -> dict[str, object]:
        """Parse a document's bytes as a JSON object of the version this module reads.

        Raises:
            ConfigurationError: If it is not one.
        """
        try:
            payload = json.loads(body.decode("utf-8"))
        except ValueError as exc:
            raise self._unreadable(name, f"it is not JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise self._unreadable(
                name, f"its top level is a {type(payload).__name__}, not a JSON object"
            )
        version = payload.get("version")
        if version != _FORMAT_VERSION:
            raise self._unreadable(
                name,
                f"it declares format version {version!r}, and this sentrykit reads "
                f"version {_FORMAT_VERSION}",
            )
        return payload

    def _unreadable(self, name: str, why: str) -> ConfigurationError:
        """The error for a document that is there and cannot be understood."""
        return ConfigurationError(f"grant store {self._name!r} cannot read {name!r}: {why}")

    def _cached(self, principal: EntityRef) -> tuple[GrantRecord, ...] | None:
        """A principal's records from the cache, while the copy is still being used."""
        if self._cache_seconds <= 0:
            return None
        with self._lock:
            held = self._cache.get(principal)
            if held is None:
                return None
            if self._clock() >= held[0]:
                del self._cache[principal]
                return None
            return held[1]

    def _remember(self, principal: EntityRef, records: tuple[GrantRecord, ...]) -> None:
        """Keep a copy of a principal's records for the cache's lifetime, when there is one."""
        if self._cache_seconds <= 0:
            return
        now = self._clock()
        with self._lock:
            if len(self._cache) >= _CACHE_LIMIT:
                # Copies past their lifetime first; if every copy is still live the cache
                # is emptied, which costs reads and never serves anything stale.
                live = {key: held for key, held in self._cache.items() if held[0] > now}
                self._cache = live if len(live) < _CACHE_LIMIT else {}
            self._cache[principal] = (now + self._cache_seconds, records)


def _instant(moment: datetime) -> datetime:
    """Read a timestamp as an instant, taking a naive one as UTC."""
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _token_of(principal: EntityRef) -> str:
    """Encode a principal as one token that is safe in an object name and on a command line.

    The type and the id are encoded as a pair, so no id can be mistaken for another
    principal's type and id run together.

    Raises:
        ValueError: If the principal holds text that is not well-formed Unicode.
    """
    pair = json.dumps([principal.type, principal.id], ensure_ascii=False, separators=(",", ":"))
    return base64.urlsafe_b64encode(pair.encode("utf-8")).rstrip(b"=").decode("ascii")


def _principal_of(token: str) -> EntityRef | None:
    """Decode what :func:`_token_of` made, or return ``None`` for anything else."""
    if not _TOKEN.fullmatch(token):
        return None
    try:
        pair = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
    except (binascii.Error, ValueError):
        return None
    if (
        not isinstance(pair, list)
        or len(pair) != 2
        or not all(isinstance(part, str) for part in pair)
    ):
        return None
    principal = EntityRef(pair[0], pair[1])
    try:
        canonical = _token_of(principal) == token
    except ValueError:
        return None
    # Only the one spelling :func:`_token_of` produces names a document, so two ids can
    # never lead to the same grant.
    return principal if canonical else None


def _entity(raw: object) -> Entity | None:
    """Read one ``{"uid", "attrs", "parents"}`` object back into an entity, or ``None``."""
    if not isinstance(raw, dict):
        return None
    uid = _reference(raw.get("uid"))
    attributes = raw.get("attrs", {})
    parents = raw.get("parents", [])
    if uid is None or not isinstance(attributes, dict) or not isinstance(parents, list):
        return None
    edges = [_reference(parent) for parent in parents]
    if any(edge is None for edge in edges):
        return None
    return Entity(
        uid=uid,
        attributes={str(key): value for key, value in attributes.items()},
        parents=tuple(edge for edge in edges if edge is not None),
    )


def _reference(raw: object) -> EntityRef | None:
    """Read one ``{"type", "id"}`` object back into a reference, or ``None`` if it is not one."""
    if (
        isinstance(raw, dict)
        and isinstance(raw.get("type"), str)
        and isinstance(raw.get("id"), str)
    ):
        return EntityRef(type=raw["type"], id=raw["id"])
    return None
