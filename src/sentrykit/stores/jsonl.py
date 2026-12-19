"""The append-only JSONL audit sink — one record per line, one chain per log.

Every design choice here was forced by measurement on the ``win-64`` platform this repo
targets, rather than chosen for taste:

* **``newline="\\n"``, always.** Default text-mode append writes ``\\r\\n`` on Windows. A hash
  chain is over bytes, so left at the default the same record would hash differently per
  platform and an external verifier would disagree with the writer.
* **One handle, one lock.** ``open(path, "a")`` per write is *not* atomic on Windows — the CRT
  emulates append as seek-to-end plus write, and the pair races. Measured: 8 threads x 200
  records produced 1346 of 1600 lines, three of them malformed. One shared handle behind a
  lock produced 1600 of 1600. A sink that rotates opens the file for each record instead,
  inside that same lock, for the reason given under rotation below.
* **Any number of writers, one at a time.** ``record_hash`` depends on ``prev_hash``, so a
  writer must know the file's tail before it can build the next record. A server runs several
  worker processes, and each remembering its own tail forks the chain: every record is
  genuine and verification still reports tampering. So the tail is shared the only way it
  can be — through the file. :meth:`JsonlAuditSink.exclusive` takes an operating-system lock
  on a sidecar ``<log>.lock`` file and re-reads the tail if the log grew since this sink last
  looked; :class:`~sentrykit.audit.AuditTrail` chains and writes inside it. The lock is
  advisory and local: it coordinates sentrykit writers on one machine, and is not a
  substitute for a database-backed sink on a network filesystem.
* **Flush always, fsync on request.** ``fsync`` costs 3.71 ms per record against 0.007 ms for
  ``flush`` alone. Paying that on every authorization decision to defend against machine
  crash — process crash is already covered by ``flush`` — is the wrong default for a
  pre-action gate, so it lives behind ``jsonl://path?fsync=true``.
* **A crash mid-write does not stop the next start.** A final line with no newline that will
  not parse is an append that was interrupted, not a record. It is moved, byte for byte, to
  ``<log>.torn`` the next time a record is written, and the chain carries on from the last
  record that did land. A *complete* final line that will not parse is a different thing —
  nothing sentrykit writes looks like that — and still refuses to open.

* **Rotation is a rename under the lock, and the chain does not notice.** Asked for with
  ``jsonl://path?rotate=64MB`` or ``?rotate=daily``, the sink closes the active file as a
  *segment* immediately before the write that would cross the threshold. The file is renamed
  to carry the sequence range it holds — ``audit.0000000000-0000001523.jsonl`` beside
  ``audit.jsonl`` — and the record is written to a new file at the original path, linked to
  the segment's last record exactly as it would have been in one file. Nothing is copied
  and nothing is rewritten. A sink that finds the active file empty or missing takes the
  chain's tail from the newest segment, which is also what makes a crash between the rename
  and the next write harmless. Without ``rotate`` no segment is ever made.
* **A rotating sink holds no handle between writes.** Windows refuses to rename a file that
  any handle has open, so a sink that rotates opens the active file under the lock and
  closes it before the lock is released. A reader part-way through the active file still
  stops the rename there, and so does a sink on the same path that was not told to rotate.
  The rotation is then postponed — the record is appended where it is, and the rename is
  tried again on a later write — because a record matters more than which file holds it.

This sink does **not** chain records. :class:`~sentrykit.audit.AuditTrail` does that; the sink
receives an already-chained, already-masked record and persists it. :meth:`JsonlAuditSink.tail_hash`
and :meth:`JsonlAuditSink.tail_sequence` are how a trail picks a chain up, across a restart
and across writers.

Reading never changes the log. Opening a sink to verify or report on one leaves a torn
tail exactly where it was found, and never rotates; only a write does either. A reader takes
the segments in chain order and then the active file, whether or not it was itself told to
rotate, so a report or a verification run does not need the writer's DSN to see all of it.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import stat
import sys
import threading
import time
from collections.abc import Generator, Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import IO, Final, NamedTuple

from sentrykit.audit import GENESIS_HASH, AuthzAuditRecord, ChainVerdict, verify_chain
from sentrykit.errors import AuditUnavailable, ConfigurationError
from sentrykit.registry import DSN, register_audit_sink
from sentrykit.stores.base import AuditWindow

__all__ = ["ChainAnchor", "JsonlAuditSink"]

_LOGGER: Final = logging.getLogger("sentrykit.stores.jsonl")

_TAIL_CHUNK: Final = 4096
"""How many bytes to read back from the end at a time when recovering the tail record."""

_LOCK_TIMEOUT: Final = 10.0
"""Seconds to wait for another writer to finish before giving up on a write.

A writer holds the lock for one record. Waiting this long means something is wrong with the
holder, and an authorization decision should not hang behind it indefinitely.
"""

_LOCK_POLL: Final = 0.002
"""Seconds between attempts to take the lock while another writer holds it."""

_SEGMENT_DIGITS: Final = 10
"""Width the sequence numbers in a segment's name are zero-padded to.

Padding is what makes a directory listing sort in chain order. Segments are ordered by the
numbers themselves, never by the text, so a log that outgrows the width is still read in the
right order.
"""

_SIZE: Final = re.compile(r"(\d+)\s*(b|kb|mb|gb)?", re.IGNORECASE)
"""A size to rotate at: a byte count, optionally with a unit."""

_UNITS: Final = {"": 1, "b": 1, "kb": 1024, "mb": 1024**2, "gb": 1024**3}
"""Bytes per unit. Binary multiples, which is what a threshold on a file's size usually means."""

_SHARING_ATTEMPTS: Final = 10
"""How many times a rename or an open is tried while another handle is in its way."""

_SHARING_PAUSE: Final = 0.005
"""Seconds between those attempts."""

_ROTATE_BACKOFF: Final = 5.0
"""Seconds before a rotation that could not be made is attempted again.

A rename that is refused is usually refused for as long as a reader takes, and trying it
before every record in the meantime would put the wait for it on every decision.
"""

_SNAPSHOT_ATTEMPTS: Final = 50
"""How many times a reader looks again when the log was rotated while it was being opened."""

_ABSENT: Final = (-1, -1, 0)
"""The identity and size recorded for an active file that does not exist."""


if sys.platform == "win32":
    import msvcrt

    def _try_lock(descriptor: int) -> bool:
        """Take the lock without waiting. Windows locks a byte range, so lock the first byte."""
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

    def _unlock(descriptor: int) -> None:
        """Release the lock taken by :func:`_try_lock`."""
        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)

    def _sync_directory(directory: Path) -> None:
        """Do nothing: Windows offers no way to open a directory and force it to disk."""

else:
    import fcntl

    def _try_lock(descriptor: int) -> bool:
        """Take the lock without waiting.

        ``flock`` rather than ``lockf``: it is held by the open file description, so two
        sinks in one process exclude each other exactly as two processes do.
        """
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        return True

    def _unlock(descriptor: int) -> None:
        """Release the lock taken by :func:`_try_lock`."""
        fcntl.flock(descriptor, fcntl.LOCK_UN)

    def _sync_directory(directory: Path) -> None:
        """Force a directory's entries to disk, so a rename and a new file survive a crash."""
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


class _Tail(NamedTuple):
    """What the end of a log file looks like.

    Attributes:
        line: The last non-empty line, or ``None`` for a file that holds none.
        start: The byte offset at which that line begins.
        terminated: Whether the file ends in a newline, which is what tells a record that
            was written from an append that was interrupted.
    """

    line: bytes | None
    start: int
    terminated: bool


class _Rotation(NamedTuple):
    """When the active file is closed as a segment.

    Attributes:
        max_bytes: The size the active file may not grow past, or ``None`` to rotate at the
            first record of each new UTC day instead.
    """

    max_bytes: int | None


class _Segment(NamedTuple):
    """One rotated file, as its name describes it.

    Attributes:
        path: The file.
        first: The sequence number its name says it begins at.
        last: The sequence number its name says it ends at.
    """

    path: Path
    first: int
    last: int


class _Broken(Exception):
    """Carries a failed verdict out of the record stream :meth:`JsonlAuditSink.verify` walks."""

    def __init__(self, verdict: ChainVerdict) -> None:
        super().__init__(verdict.reason)
        self.verdict = verdict


class ChainAnchor(NamedTuple):
    """Where the records a log still holds begin, and what they link back to.

    For a log nothing has been removed from, this is sequence ``0`` and
    :data:`~sentrykit.audit.GENESIS_HASH`. After the oldest segments are deleted under a
    retention policy it is the first surviving record's position and the hash of the last
    record deleted — the one fact that tells a later reader how much was removed, and that
    nothing more has been removed since. See :meth:`JsonlAuditSink.anchor`.

    Attributes:
        sequence: The sequence number of the oldest record the log holds.
        prev_hash: That record's ``prev_hash``, which is the ``record_hash`` of the record
            before it — the newest record no longer held.
    """

    sequence: int
    prev_hash: str


@register_audit_sink("jsonl")
class JsonlAuditSink:
    """One JSON object per line, appended to a file that is never rewritten.

    Args:
        path: The log file. Parent directories are created if they are missing.
        name: Short name for this sink, used in fan-out error reporting.
        fsync: Whether to force the bytes to disk after every record. Off by default; see the
            module docstring for the measured cost.
        rotate: When to close the file as a segment and start a new one at the same path. A
            size — ``"64MB"``, with ``KB``, ``MB`` or ``GB`` as multiples of 1024, or a
            number of bytes — rotates before the record that would take the file past it, and
            ``"daily"`` rotates before the first record stamped with a later UTC day than the
            one before it. ``None``, the default, never rotates.

    Raises:
        ConfigurationError: If ``rotate`` is not one of those spellings, if the file cannot
            be opened, or if the log already exists and its last *complete* line is not a
            readable audit record — a chain cannot be resumed from a tail that cannot be
            read, and guessing at it would silently start a second chain in one log.

    Example:
        ```python
        with JsonlAuditSink("./audit.jsonl") as sink:
            trail = AuditTrail(sink)
        ```
    """

    __slots__ = (
        "_closed",
        "_fsync",
        "_handle",
        "_held",
        "_lock",
        "_lock_handle",
        "_name",
        "_path",
        "_pending",
        "_retry_rotation_at",
        "_rotation",
        "_segment_name",
        "_stamp",
        "_tail_day",
        "_tail_hash",
        "_tail_sequence",
    )

    def __init__(
        self,
        path: str | Path,
        *,
        name: str = "jsonl",
        fsync: bool = False,
        rotate: str | int | None = None,
    ) -> None:
        self._path = Path(path)
        self._name = name
        self._fsync = fsync
        # Read before anything touches the disk: a mistyped threshold must not leave a lock
        # file behind, and must never be taken to mean "do not rotate".
        self._rotation = _rotation(rotate, name)
        self._segment_name = re.compile(
            rf"{re.escape(self._path.stem)}\.(\d{{{_SEGMENT_DIGITS},}})-(\d{{{_SEGMENT_DIGITS},}})"
            rf"{re.escape(self._path.suffix)}"
        )
        # Re-entrant: the trail holds :meth:`exclusive` around the write it then makes.
        self._lock = threading.RLock()
        self._held = 0
        self._closed = False
        self._tail_hash: str = GENESIS_HASH
        self._tail_sequence = -1
        self._tail_day: date | None = None
        # The active file's identity and size as this sink last left it. Size alone is not
        # enough once a log rotates: a new file can reach the size the old one had.
        self._stamp: tuple[int, int, int] | None = None
        self._pending: _Tail | None = None
        self._retry_rotation_at = 0.0
        self._handle: IO[str] | None = None

        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ConfigurationError(
                f"audit sink {self._name!r} cannot create {str(self._path.parent)!r}: {exc}"
            ) from exc

        try:
            self._lock_handle: IO[bytes] = self._lock_path.open("a+b")
        except OSError as exc:
            raise ConfigurationError(
                f"audit sink {self._name!r} cannot open its lock file "
                f"{str(self._lock_path)!r}: {exc}"
            ) from exc

        try:
            # Opened inside the block, so that a sink starting up never has the file open at
            # the moment another one is renaming it.
            with self.exclusive():
                self._writer()
                if self._rotation is not None:
                    self._release()
        except AuditUnavailable as exc:
            self._lock_handle.close()
            raise ConfigurationError(str(exc)) from exc
        except ConfigurationError:
            self._lock_handle.close()
            raise
        except OSError as exc:
            self._lock_handle.close()
            raise ConfigurationError(
                f"audit sink {self._name!r} cannot open {str(self._path)!r}: {exc}"
            ) from exc

    @classmethod
    def from_dsn(cls, dsn: DSN) -> JsonlAuditSink:
        """Build from ``jsonl://<path>?fsync=true&rotate=64MB``.

        Args:
            dsn: The parsed address.

        Returns:
            The sink.

        Raises:
            ConfigurationError: If the DSN names no path, ``fsync`` is not a boolean, or
                ``rotate`` is neither a size nor ``daily``.
        """
        if not dsn.target.strip():
            raise ConfigurationError(f"{dsn.raw!r} names no audit log file")
        return cls(
            dsn.target,
            name=dsn.scheme,
            fsync=dsn.flag("fsync", False),
            rotate=dsn.option("rotate"),
        )

    @property
    def name(self) -> str:
        """Short name for this sink, used in fan-out error reporting."""
        return self._name

    @property
    def path(self) -> Path:
        """The file this sink appends to — the active file of a log that rotates."""
        return self._path

    def segments(self) -> tuple[Path, ...]:
        """The rotated segments of this log, oldest first, which is chain order.

        The active file is not among them: it is :attr:`path`, and it follows the last one.
        A segment is recognised by its name — the log's own name with the sequence range it
        holds before the extension — so a file renamed to anything else is no longer part of
        the log, and :meth:`verify` then reports the records it held as missing.

        Returns:
            The segment files. Empty for a log that has never rotated.

        Raises:
            AuditUnavailable: If the log's directory cannot be read.
        """
        try:
            return tuple(segment.path for segment in self._segments())
        except OSError as exc:
            raise AuditUnavailable(
                self._name, f"cannot list the segments of {str(self._path)!r}: {exc}"
            ) from exc

    def anchor(self) -> ChainAnchor | None:
        """Where the records this log still holds begin, and the hash they link back to.

        The companion to deleting old segments. Removing the oldest segments is a legitimate
        way to bound a log, and what is left is indistinguishable, from the inside, from a
        log somebody cut the front off: :meth:`verify` with ``whole=False`` passes either
        way. The anchor is what tells the two apart. Read it after a deletion and keep it
        somewhere the log's writer cannot reach; as long as a later reading matches the one
        kept, nothing further has been removed from the front.

        Costs one line of the oldest file, however long the log is.

        Returns:
            The oldest record's sequence number and its ``prev_hash``, or ``None`` for a log
            that holds no records.

        Raises:
            AuditUnavailable: If the log cannot be read, or its first line is not a readable
                audit record.
        """
        with contextlib.closing(self._sources()) as sources:
            for _segment, path, lines in sources:
                for line in lines:
                    record = _record(line.encode("utf-8"))
                    if record is None:
                        raise AuditUnavailable(
                            self._name,
                            f"the first line of {str(path)!r} is not a readable audit record",
                        )
                    return ChainAnchor(record.sequence, record.prev_hash)
        return None

    @property
    def _lock_path(self) -> Path:
        """The sidecar file writers lock. Never the log itself: a lock on that would be a
        mandatory one on Windows, and would stop a reader reading."""
        return self._path.with_name(self._path.name + ".lock")

    @property
    def _torn_path(self) -> Path:
        """Where an interrupted append is moved to."""
        return self._path.with_name(self._path.name + ".torn")

    def tail_sequence(self) -> int:
        """The sequence number of the last record in the log, or ``-1`` when it is empty.

        The companion to :meth:`tail_hash`: together they are everything an
        :class:`~sentrykit.audit.AuditTrail` needs to continue an existing chain instead of
        restarting one at sequence zero in the middle of a file — which
        :func:`~sentrykit.audit.verify_chain` would read as a deleted record, not a restart.

        Current as of the last :meth:`exclusive` or :meth:`write`. Inside :meth:`exclusive`
        it is current outright, because no other writer can append until the block ends.
        """
        return self._tail_sequence

    def tail_hash(self) -> str:
        """The last record's hash, or :data:`~sentrykit.audit.GENESIS_HASH` for an empty log.

        Recovered from the file, and re-read whenever another writer has appended to it, so
        it is correct across a process restart and across processes. See
        :meth:`tail_sequence` for when it is current.
        """
        return self._tail_hash

    @contextlib.contextmanager
    def exclusive(self) -> Generator[None, None, None]:
        """Hold the log against every other writer, with the tail brought up to date.

        The critical section a chain needs: read the tail, build the next record on it, and
        write that record, with nothing able to append in between. A trail that chains
        outside this block is chaining on a tail another process may already have moved.

        Re-entrant within a thread, so :meth:`write` can be called inside it.

        Raises:
            AuditUnavailable: If the lock could not be taken in time, or the log's tail has
                become something that cannot be resumed from.
        """
        with self._lock:
            if self._held == 0:
                self._acquire()
                try:
                    self._refresh()
                except BaseException:
                    _unlock(self._lock_handle.fileno())
                    raise
            self._held += 1
            try:
                yield
            finally:
                self._held -= 1
                if self._held == 0:
                    _unlock(self._lock_handle.fileno())

    def write(self, record: AuthzAuditRecord) -> None:
        """Append one record, already masked and already chained.

        Takes :meth:`exclusive` itself when the caller has not, so a record is never
        interleaved with another writer's. It does not re-chain: a caller that wants the
        record to extend the *current* tail chains it inside :meth:`exclusive`, which is what
        :class:`~sentrykit.audit.AuditTrail` does.

        Args:
            record: The record to persist.

        Raises:
            AuditUnavailable: If the record could not be durably appended — the sink is
                closed, another writer held the log too long, the disk is full, or the record
                does not render to JSON. Under ``fail_mode="closed"`` the governed call is
                then refused: an action nobody can prove happened is an action that should
                not have happened.
        """
        with self.exclusive():
            if self._closed:
                raise AuditUnavailable(self._name, f"the sink over {str(self._path)!r} is closed")
            try:
                self._repair()
                line = json.dumps(
                    record.model_dump(mode="json"),
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                # After the repair, so a segment never carries a torn tail, and before the
                # write, so the record that would cross the threshold opens the new file.
                rotated = self._due(record, line) and self._rotate()
                handle = self._writer()
                handle.write(line + "\n")
                handle.flush()
                if self._fsync:
                    os.fsync(handle.fileno())
                    if rotated:
                        _sync_directory(self._path.parent)
                # Only on success. A write that failed part-way leaves the size this sink
                # does not expect, so the next one re-reads the tail and finds the fragment.
                self._stamp = _stamp_of(os.fstat(handle.fileno()))
            except (OSError, TypeError, ValueError) as exc:
                raise AuditUnavailable(self._name, str(exc)) from exc
            finally:
                if self._rotation is not None:
                    self._release()

            if record.record_hash:
                self._tail_hash = record.record_hash
            self._tail_sequence = max(self._tail_sequence, record.sequence)
            if self._rotation is not None:
                day = _utc_day(record.timestamp)
                self._tail_day = day if self._tail_day is None else max(self._tail_day, day)

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Read back the records matching ``window``, oldest first.

        Re-reads the log lazily rather than holding an index, so a long log costs one line
        at a time and a caller with a ``limit`` stops paying at the limit. A log that
        rotates is read as one: every segment in chain order, then the active file. Reading
        a log that is still being appended to is safe: a final line still being written, or
        one an interrupted append left behind, is not a record yet and is not returned, and
        a rotation made while the read is under way neither repeats a record nor loses one.

        Args:
            window: The filter.

        Returns:
            An iterator over the matching records.

        Raises:
            AuditUnavailable: If the log cannot be read, or holds a line that is not a
                readable audit record. A corrupt line is tamper evidence, so it is surfaced
                rather than skipped past.
        """
        return self._replay(window)

    def verify(self, *, whole: bool = True) -> ChainVerdict:
        """Re-read the log and verify the hash chain, across every segment and the active file.

        One chain runs through all of them, so a segment removed from the middle, a record
        edited in an old segment and two segments given each other's names all break it. A
        segment's name is checked against what it holds as well: the range in the name is
        what puts the files in order, so a name that disagrees with its contents is reported
        rather than trusted.

        An intact verdict does not say the log is complete at its *end*. Records removed from
        the tail leave nothing behind to notice; see :func:`~sentrykit.audit.verify_chain`.

        Args:
            whole: Whether what is on disk is the entire log, so that it must begin at the
                first record ever written. That is what detects records deleted from the
                front. Pass ``False`` for a log whose oldest segments were deleted on
                purpose: what remains legitimately begins part-way through the chain, and
                :meth:`anchor` says where.

        Returns:
            The verdict, naming the first record that fails. A line that will not parse is
            itself a broken chain rather than an exception: :meth:`verify` is what an operator
            runs *because* they suspect the log, so it has to survive a damaged one.

        Raises:
            AuditUnavailable: If the log cannot be read at all.
        """
        with contextlib.closing(self._checked()) as records:
            try:
                return verify_chain(records, whole=whole)
            except _Broken as broken:
                return broken.verdict

    def close(self) -> None:
        """Flush and release the file handles. Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                if self._handle is not None:
                    self._handle.flush()
                    self._handle.close()
                self._lock_handle.close()
            except OSError as exc:  # pragma: no cover - closing a flushed handle rarely fails
                _LOGGER.warning(
                    "Audit sink failed to close cleanly",
                    extra={"sink": self._name, "path": str(self._path), "error": str(exc)},
                )

    def __enter__(self) -> JsonlAuditSink:
        """Return the sink, so it can be used as a context manager."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the sink on the way out of the block."""
        self.close()

    def _acquire(self) -> None:
        """Take the operating-system lock, waiting a bounded time for another writer.

        Raises:
            AuditUnavailable: If the lock is still held after :data:`_LOCK_TIMEOUT`.
        """
        if self._closed:
            raise AuditUnavailable(self._name, f"the sink over {str(self._path)!r} is closed")
        descriptor = self._lock_handle.fileno()
        deadline = time.monotonic() + _LOCK_TIMEOUT
        while not _try_lock(descriptor):
            if time.monotonic() >= deadline:
                raise AuditUnavailable(
                    self._name,
                    f"another writer held {str(self._path)!r} for more than "
                    f"{_LOCK_TIMEOUT:g} seconds",
                )
            time.sleep(_LOCK_POLL)

    def _refresh(self) -> None:
        """Re-read the tail if the active file is not the one, at the size, this sink left.

        One ``stat`` when nothing else has written, which is the common case; a read of the
        last record when something has. The comparison is on the file's identity as well as
        its size, because after a rotation by another writer the path names a different file
        — one that can have grown to exactly the size the old one had.

        Raises:
            ConfigurationError: At construction, if the tail cannot be resumed from.
            AuditUnavailable: Afterwards, for the same condition — by then it is a failed
                write, and the trail decides what that means.
        """
        try:
            stamp = _stat(self._path)
            if stamp == self._stamp:
                return
            if (
                self._handle is not None
                and _stamp_of(os.fstat(self._handle.fileno()))[:2] != stamp[:2]
            ):
                # The handle this sink kept is on a file that is no longer the active one:
                # another writer rotated it. Writing through it would append to a segment.
                self._release()
        except OSError as exc:
            raise AuditUnavailable(self._name, f"cannot read {str(self._path)!r}: {exc}") from exc
        first = self._stamp is None
        try:
            self._resume()
        except ConfigurationError as exc:
            if first:
                raise
            raise AuditUnavailable(self._name, str(exc)) from exc
        self._stamp = stamp

    def _resume(self) -> None:
        """Recover the chain tail from the log, noting any repair the next write must make.

        Reads only. An interrupted append is recognised and stepped over here, and set aside
        by :meth:`_repair` when a record is next written — so opening a sink to read a log
        leaves the log as it was found.

        The tail is the active file's last record. When the active file holds none — it was
        rotated and nothing has been written since, or the process stopped between the
        rename and the write — the tail is the last record of the newest segment, so the
        chain carries on from there and never restarts.

        Raises:
            ConfigurationError: If the last *complete* line cannot be read as an audit
                record, or the newest segment does not end in one.
        """
        self._tail_hash, self._tail_sequence, self._pending = GENESIS_HASH, -1, None
        self._tail_day = None
        try:
            record: AuthzAuditRecord | None = None
            if self._path.is_file():
                record, self._pending = self._last_record(self._path)
            if record is None:
                segments = self._segments()
                if segments:
                    newest = segments[-1].path
                    record, damage = self._last_record(newest)
                    if record is None or (damage is not None and damage.line is not None):
                        # A segment is never appended to, so nothing sets a fragment aside
                        # there: one that does not end in a record has been changed.
                        raise ConfigurationError(
                            f"audit sink {self._name!r} cannot resume the chain from "
                            f"{str(newest)!r}: the newest segment does not end in a "
                            "readable audit record"
                        )
        except OSError as exc:
            raise ConfigurationError(
                f"audit sink {self._name!r} cannot read {str(self._path)!r}: {exc}"
            ) from exc
        if record is None:
            return
        self._tail_hash = record.record_hash or GENESIS_HASH
        self._tail_sequence = record.sequence
        self._tail_day = _utc_day(record.timestamp)
        _LOGGER.debug(
            "Resumed an existing audit chain",
            extra={
                "sink": self._name,
                "path": str(self._path),
                "sequence": self._tail_sequence,
                "tail_hash": self._tail_hash,
            },
        )

    def _last_record(self, path: Path) -> tuple[AuthzAuditRecord | None, _Tail | None]:
        """Read the last record of one file, and what stands between it and the next append.

        Args:
            path: The active file or a segment.

        Returns:
            The last record, or ``None`` for a file that holds none; and the repair an
            append would first have to make — an interrupted append to set aside, or a
            missing final newline — or ``None`` when the file ends cleanly.

        Raises:
            ConfigurationError: If the last *complete* line cannot be read as an audit record.
            OSError: If the file cannot be read.
        """
        tail = _tail(path)
        record = _record(tail.line)
        pending: _Tail | None = None
        if record is None and tail.line is not None:
            if tail.terminated:
                raise ConfigurationError(
                    f"audit sink {self._name!r} cannot resume the chain in "
                    f"{str(path)!r}: its last line is not a readable audit record"
                )
            # Unterminated and unreadable: an append that never finished. The chain's
            # tail is the record before it.
            pending = tail
            tail = _tail(path, end=tail.start)
            record = _record(tail.line)
            if record is None and tail.line is not None:
                raise ConfigurationError(
                    f"audit sink {self._name!r} cannot resume the chain in "
                    f"{str(path)!r}: the line before its interrupted last line is "
                    "not a readable audit record"
                )
        elif record is not None and not tail.terminated:
            # A whole record that lost only its newline. It stays; the next write must
            # not land on the same line.
            pending = _Tail(None, tail.start, terminated=False)
        return record, pending

    def _writer(self) -> IO[str]:
        """Return the handle records are appended through, opening the active file if needed.

        Raises:
            OSError: If the file cannot be opened.
        """
        if self._handle is None:
            # newline="\n" is a correctness requirement, not a style choice: the chain hashes
            # bytes, and the default would write \r\n here and \n on Linux. A ``str`` can
            # hold a lone surrogate, which UTF-8 cannot encode; ``backslashreplace`` writes
            # it as the JSON escape it came from, which reads back as the same string and so
            # hashes to what :func:`~sentrykit.audit.canonical_json` hashed.
            self._handle = self._path.open(
                "a", encoding="utf-8", errors="backslashreplace", newline="\n"
            )
        return self._handle

    def _release(self) -> None:
        """Close the append handle, so the active file can be renamed.

        A failure to close is not reported: every record is flushed as it is written, so
        there is nothing left in the handle for a close to lose.
        """
        handle, self._handle = self._handle, None
        if handle is not None:
            with contextlib.suppress(OSError):
                handle.close()

    def _segment_path(self, first: int, last: int) -> Path:
        """The name a segment holding records ``first`` to ``last`` is given."""
        return self._path.with_name(
            f"{self._path.stem}.{first:0{_SEGMENT_DIGITS}d}-{last:0{_SEGMENT_DIGITS}d}"
            f"{self._path.suffix}"
        )

    def _segments(self) -> tuple[_Segment, ...]:
        """List the log's segments in chain order, as their names describe them.

        Raises:
            OSError: If the directory cannot be read.
        """
        found: list[_Segment] = []
        try:
            with os.scandir(self._path.parent) as entries:
                for entry in entries:
                    match = self._segment_name.fullmatch(entry.name)
                    if match is not None and entry.is_file():
                        found.append(
                            _Segment(self._path.with_name(entry.name), int(match[1]), int(match[2]))
                        )
        except FileNotFoundError:
            return ()
        return tuple(sorted(found, key=lambda segment: (segment.first, segment.last)))

    def _due(self, record: AuthzAuditRecord, line: str) -> bool:
        """Whether the active file should be closed as a segment before ``record`` is written.

        Never for an empty active file: a segment holds at least one record, so a record
        larger than the threshold gets a file to itself and no file is rotated twice.
        """
        rotation = self._rotation
        if rotation is None or self._stamp is None or self._stamp[2] == 0:
            return False
        if time.monotonic() < self._retry_rotation_at:
            return False
        if rotation.max_bytes is None:
            return self._tail_day is not None and _utc_day(record.timestamp) > self._tail_day
        incoming = len((line + "\n").encode("utf-8", errors="backslashreplace"))
        return self._stamp[2] + incoming > rotation.max_bytes

    def _rotate(self) -> bool:
        """Close the active file as a segment, named for the records it holds.

        Called under :meth:`exclusive` with the tail current, immediately before a write. The
        rename is the whole operation: the write that follows creates the new active file,
        and until it does the newest segment is where :meth:`_resume` finds the tail. So
        there is no moment at which a process that stops leaves a log that cannot be resumed.

        A rotation that cannot be made is postponed, not raised. Refusing a record because a
        file could not be renamed would turn housekeeping into a denied call.

        Returns:
            Whether the file was rotated.
        """
        try:
            first = _first_sequence(self._path)
            if first is None:
                raise OSError("its first line is not a readable audit record")
            target = self._segment_path(first, self._tail_sequence)
            if target.exists():
                # A rename replaces an existing file on POSIX. A segment is evidence.
                raise FileExistsError(f"{target.name} already exists")
            _rename(self._path, target)
        except OSError as exc:
            self._retry_rotation_at = time.monotonic() + _ROTATE_BACKOFF
            _LOGGER.warning(
                "Could not rotate the audit log; appending to it and trying again later",
                extra={"sink": self._name, "path": str(self._path), "error": str(exc)},
            )
            return False
        self._stamp = _ABSENT
        _LOGGER.info(
            "Rotated the audit log",
            extra={
                "sink": self._name,
                "path": str(self._path),
                "segment": target.name,
                "first_sequence": first,
                "last_sequence": self._tail_sequence,
            },
        )
        return True

    def _repair(self) -> None:
        """Make the end of the file a clean place to append, if :meth:`_resume` found it is not.

        Called under :meth:`exclusive`, immediately before a write. An interrupted append is
        copied to ``<log>.torn`` byte for byte and then cut from the log; a final record that
        lost its newline gets one. Nothing that was ever a record is removed.

        Raises:
            OSError: If the file cannot be repaired, which fails the write.
        """
        pending = self._pending
        if pending is None:
            return
        if pending.line is None:
            with self._path.open("ab") as handle:
                handle.write(b"\n")
        else:
            with self._torn_path.open("ab") as aside:
                aside.write(pending.line + b"\n")
            with self._path.open("r+b") as handle:
                handle.truncate(pending.start)
            _LOGGER.warning(
                "Set aside an interrupted append at the end of the audit log",
                extra={
                    "sink": self._name,
                    "path": str(self._path),
                    "moved_to": str(self._torn_path),
                    "offset": pending.start,
                    "bytes": len(pending.line),
                },
            )
        self._pending = None
        # The repair changed the file's size, and the rotation check reads it from here.
        self._stamp = _stat(self._path)

    def _replay(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Yield the records matching ``window``, stopping at its limit."""
        yielded = 0
        with contextlib.closing(self._sources()) as sources:
            for _segment, path, lines in sources:
                for number, line in enumerate(lines, start=1):
                    try:
                        record = AuthzAuditRecord.model_validate_json(line)
                    except ValueError as exc:
                        raise AuditUnavailable(
                            self._name,
                            f"line {number} of {str(path)!r} is not a readable audit record: {exc}",
                        ) from exc
                    if not window.matches(record):
                        continue
                    yield record
                    yielded += 1
                    if window.limit is not None and yielded >= window.limit:
                        return

    def _checked(self) -> Generator[AuthzAuditRecord, None, None]:
        """Yield every record for :meth:`verify`, holding each segment to its own name.

        Raises:
            _Broken: At a line that is not a record, or a segment whose name does not
                describe the records in it. The chain itself is the caller's to check.
        """
        following: int | None = None
        with contextlib.closing(self._sources()) as sources:
            for segment, path, lines in sources:
                first: int | None = None
                last: int | None = None
                for number, line in enumerate(lines, start=1):
                    try:
                        record = AuthzAuditRecord.model_validate_json(line)
                    except ValueError:
                        if following is None:
                            following = 0 if segment is None else segment.first
                        raise _Broken(
                            ChainVerdict(
                                ok=False,
                                broken_at=following,
                                reason=f"line {number} of {path.name} is not a readable "
                                "audit record",
                            )
                        ) from None
                    if first is None:
                        first = record.sequence
                        if segment is not None and first != segment.first:
                            raise _Broken(
                                ChainVerdict(
                                    ok=False,
                                    broken_at=first,
                                    reason=f"{path.name} is named for records {segment.first} "
                                    f"to {segment.last} but begins at record {first}",
                                )
                            )
                    yield record
                    last = record.sequence
                    following = last + 1
                if segment is not None and last != segment.last:
                    held = "holds no records" if last is None else f"ends at record {last}"
                    raise _Broken(
                        ChainVerdict(
                            ok=False,
                            broken_at=(
                                segment.first if last is None else min(last, segment.last) + 1
                            ),
                            reason=f"{path.name} is named for records {segment.first} to "
                            f"{segment.last} but {held}",
                        )
                    )

    def _sources(self) -> Generator[tuple[_Segment | None, Path, Iterator[str]], None, None]:
        """Yield each file of the log in chain order, with its lines: segments, then active.

        Each file's lines must be consumed before the next file is asked for. The active
        file is opened before the first segment is read and held until the last line, which
        is what keeps the view consistent: see :meth:`_snapshot`.

        Raises:
            AuditUnavailable: If a file cannot be read.
        """
        segments, active = self._snapshot()
        try:
            for segment in segments:
                try:
                    handle = segment.path.open("r", encoding="utf-8", newline="")
                except OSError as exc:
                    raise AuditUnavailable(
                        self._name, f"cannot read {str(segment.path)!r}: {exc}"
                    ) from exc
                with handle:
                    yield segment, segment.path, self._lines(handle, segment.path, growing=False)
            if active is not None:
                yield None, self._path, self._lines(active, self._path, growing=True)
        finally:
            if active is not None:
                active.close()

    def _snapshot(self) -> tuple[tuple[_Segment, ...], IO[str] | None]:
        """List the segments and open the active file, as one consistent view of the log.

        A reader takes no lock, so a writer can rotate between the listing and the open —
        and a reader that then read the new active file after the old list of segments
        would miss a segment's worth of records and report a chain broken by nobody. So the
        segments are listed on both sides of the open, and the view is used only when the two
        listings agree. A rotation after that changes nothing the reader sees: the handle it
        holds follows the file through the rename, or on Windows prevents the rename.

        Returns:
            The segments in chain order, and a handle on the active file or ``None`` when
            there is none.

        Raises:
            AuditUnavailable: If the log cannot be read, or kept rotating under the reader.
        """
        try:
            for _ in range(_SNAPSHOT_ATTEMPTS):
                before = self._segments()
                active = _open_to_read(self._path)
                try:
                    after = self._segments()
                except OSError:
                    if active is not None:
                        active.close()
                    raise
                if after == before:
                    return before, active
                if active is not None:
                    active.close()
        except OSError as exc:
            raise AuditUnavailable(self._name, f"cannot read {str(self._path)!r}: {exc}") from exc
        raise AuditUnavailable(
            self._name,
            f"{str(self._path)!r} was rotated {_SNAPSHOT_ATTEMPTS} times while it was being "
            "opened to read",
        )

    def _lines(self, handle: IO[str], path: Path, *, growing: bool) -> Iterator[str]:
        """Yield the non-empty lines of one file of the log, oldest first.

        Args:
            handle: The open file.
            path: Its path, for error messages.
            growing: Whether this is the active file. There, a final line with no newline is
                yielded only if it is whole JSON: otherwise it is an append in flight or one
                that was interrupted — not a record either way, and not this reader's to
                judge. A segment is finished, so every line in it is held to being a record.

        Raises:
            AuditUnavailable: If the file cannot be read.
        """
        try:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                if (
                    growing
                    and not line.endswith("\n")
                    and _record(stripped.encode("utf-8")) is None
                ):
                    continue
                yield stripped
        except (OSError, UnicodeDecodeError) as exc:
            raise AuditUnavailable(self._name, f"cannot read {str(path)!r}: {exc}") from exc


def _record(line: bytes | None) -> AuthzAuditRecord | None:
    """Parse one line as an audit record, or return ``None`` if it is not one."""
    if line is None:
        return None
    try:
        return AuthzAuditRecord.model_validate_json(line.decode("utf-8"))
    except ValueError:
        return None


def _rotation(value: str | int | None, sink: str) -> _Rotation | None:
    """Read a ``rotate`` setting, refusing anything that is not one.

    Args:
        value: ``None`` for no rotation, ``"daily"``, a size such as ``"64MB"``, or a byte
            count.
        sink: The sink's name, for the error message.

    Returns:
        The rotation, or ``None`` when the log is not to rotate.

    Raises:
        ConfigurationError: If the value is none of those. A threshold that failed to parse
            and quietly meant "never" would be found when the disk filled.
    """
    if value is None:
        return None
    limit: int | None = None
    if isinstance(value, bool):
        pass
    elif isinstance(value, int):
        limit = value
    else:
        text = value.strip()
        if text.lower() == "daily":
            return _Rotation(max_bytes=None)
        size = _SIZE.fullmatch(text)
        if size is not None:
            limit = int(size[1]) * _UNITS[(size[2] or "").lower()]
    if limit is None or limit <= 0:
        raise ConfigurationError(
            f"audit sink {sink!r} cannot rotate on {value!r}; expected 'daily', a size such "
            "as '64MB' (KB, MB or GB), or a number of bytes greater than zero"
        )
    return _Rotation(max_bytes=limit)


def _utc_day(moment: datetime) -> date:
    """The UTC calendar day a record was stamped on. A naive timestamp is read as UTC."""
    aware = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    return aware.astimezone(UTC).date()


def _stamp_of(status: os.stat_result) -> tuple[int, int, int]:
    """A file's identity and size: enough to tell whether it is the one last written to."""
    return (status.st_dev, status.st_ino, status.st_size)


def _stat(path: Path) -> tuple[int, int, int]:
    """The identity and size of the file at ``path``, or :data:`_ABSENT` when there is none.

    Raises:
        OSError: If the path cannot be examined.
    """
    try:
        status = path.stat()
    except FileNotFoundError:
        return _ABSENT
    return _stamp_of(status) if stat.S_ISREG(status.st_mode) else _ABSENT


def _first_sequence(path: Path) -> int | None:
    """The sequence number of the first record in a file, or ``None`` if it is not one.

    Raises:
        OSError: If the file cannot be read.
    """
    with path.open("rb") as handle:
        for line in handle:
            if line.strip():
                record = _record(line.strip())
                return None if record is None else record.sequence
    return None


def _rename(source: Path, target: Path) -> None:
    """Rename a file, waiting out the moment another handle has it open.

    On Windows a file that is open cannot be renamed, by anyone, for as long as the handle
    lives. A reader that has just finished and a virus scanner both clear in a moment, so
    the rename is tried a bounded number of times before the failure is reported.

    Raises:
        OSError: Whatever the last attempt raised.
    """
    for _ in range(_SHARING_ATTEMPTS - 1):
        try:
            source.rename(target)
        except PermissionError:
            time.sleep(_SHARING_PAUSE)
        else:
            return
    source.rename(target)


def _open_to_read(path: Path) -> IO[str] | None:
    """Open the active file for reading, or return ``None`` when there is none.

    Waits out the same moment :func:`_rename` does, from the other side: on Windows a file
    in the middle of being renamed cannot be opened.

    Raises:
        OSError: If the file exists and cannot be opened.
    """
    for attempt in range(_SHARING_ATTEMPTS):
        if not path.is_file():
            return None
        try:
            return path.open("r", encoding="utf-8", newline="")
        except FileNotFoundError:
            return None
        except PermissionError:
            if attempt == _SHARING_ATTEMPTS - 1:
                raise
            time.sleep(_SHARING_PAUSE)
    return None  # pragma: no cover - the loop returns or raises on its last pass


def _tail(path: Path, *, end: int | None = None) -> _Tail:
    """Find the last non-empty line of a file without reading all of it.

    An audit log only grows, so a linear scan at every process start would get slower for the
    lifetime of the deployment. Reading backwards in chunks keeps the cost proportional to one
    record.

    Args:
        path: The file to read.
        end: Read as though the file stopped at this byte offset, to find the line before one
            already found.

    Returns:
        The last line, where it starts, and whether what was read ends in a newline.

    Raises:
        OSError: If the file cannot be read.
    """
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell() if end is None else min(end, handle.tell())
        window = 0
        while window < size:
            window = min(size, window + _TAIL_CHUNK)
            handle.seek(size - window)
            chunk = handle.read(window)
            body = chunk.rstrip(b"\r\n\t ")
            if not body:
                continue
            cut = body.rfind(b"\n")
            if cut != -1 or window == size:
                return _Tail(body[cut + 1 :], size - window + cut + 1, chunk.endswith(b"\n"))
        return _Tail(None, 0, terminated=True)
