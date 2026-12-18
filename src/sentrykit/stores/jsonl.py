"""The append-only JSONL audit sink — one record per line, one chain per file.

Every design choice here was forced by measurement on the ``win-64`` platform this repo
targets, rather than chosen for taste:

* **``newline="\\n"``, always.** Default text-mode append writes ``\\r\\n`` on Windows. A hash
  chain is over bytes, so left at the default the same record would hash differently per
  platform and an external verifier would disagree with the writer.
* **One handle, one lock.** ``open(path, "a")`` per write is *not* atomic on Windows — the CRT
  emulates append as seek-to-end plus write, and the pair races. Measured: 8 threads x 200
  records produced 1346 of 1600 lines, three of them malformed. One shared handle behind a
  lock produced 1600 of 1600.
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

This sink does **not** chain records. :class:`~sentrykit.audit.AuditTrail` does that; the sink
receives an already-chained, already-masked record and persists it. :meth:`JsonlAuditSink.tail_hash`
and :meth:`JsonlAuditSink.tail_sequence` are how a trail picks a chain up, across a restart
and across writers.

Reading never changes the file. Opening a sink to verify or report on a log leaves a torn
tail exactly where it was found; only a write sets it aside.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sys
import threading
import time
from collections.abc import Generator, Iterator
from pathlib import Path
from typing import IO, Final, NamedTuple

from sentrykit.audit import GENESIS_HASH, AuthzAuditRecord, ChainVerdict, verify_chain
from sentrykit.errors import AuditUnavailable, ConfigurationError
from sentrykit.registry import DSN, register_audit_sink
from sentrykit.stores.base import AuditWindow

__all__ = ["JsonlAuditSink"]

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


@register_audit_sink("jsonl")
class JsonlAuditSink:
    """One JSON object per line, appended to a file that is never rewritten.

    Args:
        path: The log file. Parent directories are created if they are missing.
        name: Short name for this sink, used in fan-out error reporting.
        fsync: Whether to force the bytes to disk after every record. Off by default; see the
            module docstring for the measured cost.

    Raises:
        ConfigurationError: If the file cannot be opened, or if it already exists and its last
            *complete* line is not a readable audit record — a chain cannot be resumed from a
            tail that cannot be read, and guessing at it would silently start a second chain
            in one file.

    Example:
        ```python
        with JsonlAuditSink("./audit.jsonl") as sink:
            trail = AuditTrail(sink)
        ```
    """

    __slots__ = (
        "_closed",
        "_end",
        "_fsync",
        "_handle",
        "_held",
        "_lock",
        "_lock_handle",
        "_name",
        "_path",
        "_pending",
        "_tail_hash",
        "_tail_sequence",
    )

    def __init__(self, path: str | Path, *, name: str = "jsonl", fsync: bool = False) -> None:
        self._path = Path(path)
        self._name = name
        self._fsync = fsync
        # Re-entrant: the trail holds :meth:`exclusive` around the write it then makes.
        self._lock = threading.RLock()
        self._held = 0
        self._closed = False
        self._tail_hash: str = GENESIS_HASH
        self._tail_sequence = -1
        self._end = -1
        self._pending: _Tail | None = None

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
            with self.exclusive():
                pass
        except AuditUnavailable as exc:
            self._lock_handle.close()
            raise ConfigurationError(str(exc)) from exc
        except ConfigurationError:
            self._lock_handle.close()
            raise

        try:
            # newline="\n" is a correctness requirement, not a style choice: the chain hashes
            # bytes, and the default would write \r\n here and \n on Linux. A ``str`` can
            # hold a lone surrogate, which UTF-8 cannot encode; ``backslashreplace`` writes
            # it as the JSON escape it came from, which reads back as the same string and so
            # hashes to what :func:`~sentrykit.audit.canonical_json` hashed.
            self._handle: IO[str] = self._path.open(
                "a", encoding="utf-8", errors="backslashreplace", newline="\n"
            )
        except OSError as exc:
            self._lock_handle.close()
            raise ConfigurationError(
                f"audit sink {self._name!r} cannot open {str(self._path)!r}: {exc}"
            ) from exc

    @classmethod
    def from_dsn(cls, dsn: DSN) -> JsonlAuditSink:
        """Build from ``jsonl://<path>?fsync=true``.

        Args:
            dsn: The parsed address.

        Returns:
            The sink.

        Raises:
            ConfigurationError: If the DSN names no path, or ``fsync`` is not a boolean.
        """
        if not dsn.target.strip():
            raise ConfigurationError(f"{dsn.raw!r} names no audit log file")
        return cls(dsn.target, name=dsn.scheme, fsync=dsn.flag("fsync", False))

    @property
    def name(self) -> str:
        """Short name for this sink, used in fan-out error reporting."""
        return self._name

    @property
    def path(self) -> Path:
        """The file this sink appends to."""
        return self._path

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
                self._handle.write(line + "\n")
                self._handle.flush()
                if self._fsync:
                    os.fsync(self._handle.fileno())
                # Only on success. A write that failed part-way leaves the size this sink
                # does not expect, so the next one re-reads the tail and finds the fragment.
                self._end = os.fstat(self._handle.fileno()).st_size
            except (OSError, TypeError, ValueError) as exc:
                raise AuditUnavailable(self._name, str(exc)) from exc

            if record.record_hash:
                self._tail_hash = record.record_hash
            self._tail_sequence = max(self._tail_sequence, record.sequence)

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Read back the records matching ``window``, oldest first.

        Re-reads the file lazily rather than holding an index, so a long log costs one line
        at a time and a caller with a ``limit`` stops paying at the limit. Reading a file
        that is still being appended to is safe: a final line still being written, or one an
        interrupted append left behind, is not a record yet and is not returned.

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
        """Re-read the file and verify the hash chain.

        An intact verdict does not say the log is complete at its *end*. Records removed from
        the tail leave nothing behind to notice; see :func:`~sentrykit.audit.verify_chain`.

        Args:
            whole: Whether the file is the entire log, so that it must begin at the first
                record. That is what detects records deleted from the front. Pass ``False``
                for one segment of a rotated log, whose first record legitimately links to
                the segment before it.

        Returns:
            The verdict, naming the first record that fails. A line that will not parse is
            itself a broken chain rather than an exception: :meth:`verify` is what an operator
            runs *because* they suspect the file, so it has to survive a damaged one.

        Raises:
            AuditUnavailable: If the file cannot be read at all.
        """
        records: list[AuthzAuditRecord] = []
        for position, line in enumerate(self._lines()):
            try:
                records.append(AuthzAuditRecord.model_validate_json(line))
            except ValueError:
                return ChainVerdict(
                    ok=False,
                    broken_at=position,
                    reason=f"line {position + 1} is not a readable audit record",
                )
        return verify_chain(records, whole=whole)

    def close(self) -> None:
        """Flush and release the file handles. Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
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
        """Re-read the tail if the log is not the size this sink last left it.

        One ``stat`` when nothing else has written, which is the common case; a read of the
        last record when something has.

        Raises:
            ConfigurationError: At construction, if the tail cannot be resumed from.
            AuditUnavailable: Afterwards, for the same condition — by then it is a failed
                write, and the trail decides what that means.
        """
        try:
            size = self._path.stat().st_size if self._path.is_file() else 0
        except OSError as exc:
            raise AuditUnavailable(self._name, f"cannot read {str(self._path)!r}: {exc}") from exc
        if size == self._end:
            return
        first = self._end < 0
        try:
            self._resume()
        except ConfigurationError as exc:
            if first:
                raise
            raise AuditUnavailable(self._name, str(exc)) from exc
        self._end = size

    def _resume(self) -> None:
        """Recover the chain tail from the file, noting any repair the next write must make.

        Reads only. An interrupted append is recognised and stepped over here, and set aside
        by :meth:`_repair` when a record is next written — so opening a sink to read a log
        leaves the log as it was found.

        Raises:
            ConfigurationError: If the last *complete* line cannot be read as an audit record.
        """
        self._tail_hash, self._tail_sequence, self._pending = GENESIS_HASH, -1, None
        if not self._path.is_file():
            return
        try:
            tail = _tail(self._path)
            record = _record(tail.line)
            if record is None and tail.line is not None:
                if tail.terminated:
                    raise ConfigurationError(
                        f"audit sink {self._name!r} cannot resume the chain in "
                        f"{str(self._path)!r}: its last line is not a readable audit record"
                    )
                # Unterminated and unreadable: an append that never finished. The chain's
                # tail is the record before it.
                self._pending = tail
                tail = _tail(self._path, end=tail.start)
                record = _record(tail.line)
                if record is None and tail.line is not None:
                    raise ConfigurationError(
                        f"audit sink {self._name!r} cannot resume the chain in "
                        f"{str(self._path)!r}: the line before its interrupted last line is "
                        "not a readable audit record"
                    )
            elif record is not None and not tail.terminated:
                # A whole record that lost only its newline. It stays; the next write must
                # not land on the same line.
                self._pending = _Tail(None, tail.start, terminated=False)
        except OSError as exc:
            raise ConfigurationError(
                f"audit sink {self._name!r} cannot read {str(self._path)!r}: {exc}"
            ) from exc
        if record is None:
            return
        self._tail_hash = record.record_hash or GENESIS_HASH
        self._tail_sequence = record.sequence
        _LOGGER.debug(
            "Resumed an existing audit chain",
            extra={
                "sink": self._name,
                "path": str(self._path),
                "sequence": self._tail_sequence,
                "tail_hash": self._tail_hash,
            },
        )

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

    def _replay(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Yield the records matching ``window``, stopping at its limit."""
        yielded = 0
        for position, line in enumerate(self._lines()):
            try:
                record = AuthzAuditRecord.model_validate_json(line)
            except ValueError as exc:
                raise AuditUnavailable(
                    self._name,
                    f"line {position + 1} of {str(self._path)!r} is not a readable "
                    f"audit record: {exc}",
                ) from exc
            if not window.matches(record):
                continue
            yield record
            yielded += 1
            if window.limit is not None and yielded >= window.limit:
                return

    def _lines(self) -> Iterator[str]:
        """Yield the non-empty lines of the log, oldest first.

        A final line with no newline is yielded only if it is whole JSON. Otherwise it is an
        append in flight or one that was interrupted — not a record either way, and not this
        reader's to judge.

        Raises:
            AuditUnavailable: If the file cannot be read.
        """
        if not self._path.is_file():
            return
        try:
            with self._path.open("r", encoding="utf-8", newline="") as handle:
                for line in handle:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    if not line.endswith("\n") and _record(stripped.encode("utf-8")) is None:
                        continue
                    yield stripped
        except (OSError, UnicodeDecodeError) as exc:
            raise AuditUnavailable(self._name, f"cannot read {str(self._path)!r}: {exc}") from exc


def _record(line: bytes | None) -> AuthzAuditRecord | None:
    """Parse one line as an audit record, or return ``None`` if it is not one."""
    if line is None:
        return None
    try:
        return AuthzAuditRecord.model_validate_json(line.decode("utf-8"))
    except ValueError:
        return None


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
