"""The SQLite audit sink: what its chain detects, what it does not, and who may write at once.

The same matrix ``test_audit_tamper.py`` asserts for the JSONL sink, restated for rows. Every
tampering is done the way somebody with the file would do it — through an ordinary SQLite
connection, after dropping the triggers that refuse it — and each has its verdict in the test
name, including the two the chain cannot see on its own, which are asserted as *undetected* on
purpose: a limit that is only written down drifts, and one pinned by a test has to be changed
deliberately.

The second half is the reason this sink exists. Several sinks, several threads and several
processes append to one database, and the result must be one chain with no gap in it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import sqlite3
import stat
import subprocess
import sys
import textwrap
import threading
from collections.abc import Callable, Generator, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from sentrykit.audit import GENESIS_HASH, AuditTrail, AuthzAuditRecord, verify_chain
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import AuditUnavailable, ConfigurationError, SentrykitError
from sentrykit.masking import Masker
from sentrykit.registry import parse_dsn
from sentrykit.stores import sqlite as sqlite_backend
from sentrykit.stores.base import AuditSink, AuditWindow, SupportsClose
from sentrykit.stores.memory import InMemoryAuditSink
from sentrykit.stores.sqlite import SCHEMA_VERSION, SqliteAuditSink

pytestmark = pytest.mark.unit

RecordFactory = Callable[..., AuthzAuditRecord]
ChainBuilder = Callable[[Sequence[AuthzAuditRecord]], "tuple[AuthzAuditRecord, ...]"]

ACTION = EntityRef("Action", "desk.act")
PERMIT_ALL = '@id("anyone") permit (principal, action, resource);'

MONDAY = datetime(2026, 8, 17, 12, 0, tzinfo=UTC)


def act(n: int = 0, q: object = "") -> dict[str, object]:
    return {"n": n}


SPEC = ArgumentSpec.from_callable(act)


def _governor(sink: AuditSink, *, strict: bool = True) -> Governor:
    settings = Settings()
    return Governor(
        PolicyEngine(PERMIT_ALL),
        settings,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings), strict=strict),
    )


def _plan(governor: Governor, n: int = 0, *, who: str = "alice") -> None:
    governor.plan(SPEC, principal=Principal(id=who), action=ACTION, proposed={"n": n})


def _write(path: Path, count: int, *, who: str = "alice") -> None:
    with SqliteAuditSink(path) as sink:
        governor = _governor(sink)
        for n in range(count):
            _plan(governor, n, who=who)


def _verify(path: Path):
    with SqliteAuditSink(path) as sink:
        return sink.verify()


@contextlib.contextmanager
def _raw(path: Path) -> Generator[sqlite3.Connection, None, None]:
    """An ordinary connection to the database, as anybody who can open the file would get."""
    connection = sqlite3.connect(str(path), isolation_level=None)
    try:
        yield connection
    finally:
        connection.close()


@contextlib.contextmanager
def _tampering(path: Path) -> Generator[sqlite3.Connection, None, None]:
    """A connection with the append-only triggers dropped, which is what tampering takes."""
    with _raw(path) as connection:
        connection.execute("DROP TRIGGER audit_records_no_update")
        connection.execute("DROP TRIGGER audit_records_no_delete")
        yield connection


def _sequences(path: Path) -> list[int]:
    with _raw(path) as connection:
        rows = connection.execute("SELECT sequence FROM audit_records ORDER BY sequence")
        return [row[0] for row in rows]


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "audit.db"
    _write(path, 6)
    return path


# --- append-only by construction -------------------------------------------------------


def test_an_untouched_log_verifies(log: Path) -> None:
    assert _verify(log).ok is True
    assert _sequences(log) == list(range(6))


def test_the_database_refuses_an_update_through_an_ordinary_connection(log: Path) -> None:
    with _raw(log) as connection, pytest.raises(sqlite3.IntegrityError, match="append-only"):
        connection.execute("UPDATE audit_records SET decision = 'deny' WHERE sequence = 3")

    assert _verify(log).ok is True


def test_the_database_refuses_a_delete_through_an_ordinary_connection(log: Path) -> None:
    with _raw(log) as connection, pytest.raises(sqlite3.IntegrityError, match="append-only"):
        connection.execute("DELETE FROM audit_records WHERE sequence = 3")

    assert _sequences(log) == list(range(6))


def test_reopening_a_log_whose_trigger_was_dropped_restores_it_and_says_so(
    log: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with _raw(log) as connection:
        connection.execute("DROP TRIGGER audit_records_no_delete")

    with caplog.at_level(logging.WARNING, logger="sentrykit.stores.sqlite"):
        SqliteAuditSink(log).close()

    assert "append-only trigger was missing" in caplog.text
    with _raw(log) as connection, pytest.raises(sqlite3.IntegrityError):
        connection.execute("DELETE FROM audit_records WHERE sequence = 3")


# --- detected --------------------------------------------------------------------------


def test_an_edited_record_is_detected_at_that_record(log: Path) -> None:
    with _tampering(log) as connection:
        (payload,) = connection.execute(
            "SELECT payload FROM audit_records WHERE sequence = 3"
        ).fetchone()
        record = json.loads(payload)
        record["decision"] = "deny"
        edited = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        connection.execute(
            "UPDATE audit_records SET payload = ?, decision = 'deny' WHERE sequence = 3",
            (edited,),
        )

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 3


def test_an_edited_record_whose_hash_was_recomputed_breaks_the_link_after_it(log: Path) -> None:
    # Re-hashing the edited record makes that record self-consistent, and that is all it
    # does: the next record still names the hash this one used to have.
    with _tampering(log) as connection:
        (payload,) = connection.execute(
            "SELECT payload FROM audit_records WHERE sequence = 3"
        ).fetchone()
        record = json.loads(payload)
        record["decision"] = "deny"
        edited = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        connection.execute(
            "UPDATE audit_records SET payload = ?, decision = 'deny', record_hash = ? "
            "WHERE sequence = 3",
            (edited, hashlib.sha256(edited).hexdigest()),
        )

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 4


def test_an_indexed_column_edited_away_from_its_record_is_detected_at_that_record(
    log: Path,
) -> None:
    # The columns are what a report narrows by, so a row moved to another principal would
    # vanish from every query about the real one while its record still hashed correctly.
    with _tampering(log) as connection:
        connection.execute(
            "UPDATE audit_records SET principal = ? WHERE sequence = 2", ('User::"nobody"',)
        )

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 2
    assert "columns" in (verdict.reason or "")


@pytest.mark.parametrize("removed", [1, 2, 5])
def test_records_deleted_from_the_start_of_the_log_are_detected(log: Path, removed: int) -> None:
    with _tampering(log) as connection:
        connection.execute("DELETE FROM audit_records WHERE sequence < ?", (removed,))

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == removed
    assert "begin" in (verdict.reason or "")


def test_a_record_deleted_from_the_middle_is_detected(log: Path) -> None:
    with _tampering(log) as connection:
        connection.execute("DELETE FROM audit_records WHERE sequence = 2")

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 3


def test_two_records_swapped_are_detected(log: Path) -> None:
    with _tampering(log) as connection:
        second, third = connection.execute(
            "SELECT payload, record_hash FROM audit_records WHERE sequence IN (2, 3) "
            "ORDER BY sequence"
        ).fetchall()
        connection.execute(
            "UPDATE audit_records SET payload = ?, record_hash = ? WHERE sequence = 2", third
        )
        connection.execute(
            "UPDATE audit_records SET payload = ?, record_hash = ? WHERE sequence = 3", second
        )

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 2


def test_a_row_replaced_without_tripping_either_trigger_is_still_detected(log: Path) -> None:
    # ``INSERT OR REPLACE`` removes the row it collides with and fires no delete trigger, so
    # it rewrites a record with both triggers still in place. The triggers stop accidents;
    # this is why the chain, and not they, is what the log's integrity rests on.
    with _raw(log) as connection:
        connection.execute(
            "INSERT OR REPLACE INTO audit_records "
            "SELECT sequence, record_id, timestamp_us, kind, ?, action, resource, decision, "
            "prev_hash, record_hash, payload FROM audit_records WHERE sequence = 1",
            ('User::"nobody"',),
        )

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 1


def test_a_duplicated_record_is_refused_by_the_database_itself(log: Path) -> None:
    # No trigger is involved: the primary key on the sequence and the unique record id refuse
    # the copy even for somebody who has dropped both triggers.
    with _tampering(log) as connection, pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "INSERT INTO audit_records SELECT * FROM audit_records WHERE sequence = 2"
        )

    assert _sequences(log) == list(range(6))


def test_a_record_copied_in_under_a_new_sequence_and_id_is_detected(log: Path) -> None:
    with _tampering(log) as connection:
        connection.execute(
            "INSERT INTO audit_records "
            "SELECT 6, 'copied', timestamp_us, kind, principal, action, resource, decision, "
            "prev_hash, record_hash, payload FROM audit_records WHERE sequence = 2"
        )

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 6


def test_a_suffix_spliced_in_from_another_log_is_detected(log: Path, tmp_path: Path) -> None:
    other = tmp_path / "other.db"
    _write(other, 6, who="mallory")
    with _tampering(log) as connection:
        connection.execute("DELETE FROM audit_records WHERE sequence >= 3")
        connection.execute("ATTACH DATABASE ? AS other", (str(other),))
        connection.execute(
            "INSERT INTO audit_records SELECT * FROM other.audit_records WHERE sequence >= 3"
        )
        connection.execute("DETACH DATABASE other")

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 3


def test_a_record_with_its_hash_removed_is_detected(log: Path) -> None:
    with _tampering(log) as connection:
        connection.execute("UPDATE audit_records SET record_hash = '' WHERE sequence = 0")

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 0


def test_verification_reports_a_row_it_cannot_read_at_all(log: Path) -> None:
    with _tampering(log) as connection:
        connection.execute(
            "UPDATE audit_records SET payload = ? WHERE sequence = 4", (b"this is not a record",)
        )

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 4
    assert "not a readable audit record" in (verdict.reason or "")


def test_querying_a_log_with_an_unreadable_row_is_an_audit_failure(log: Path) -> None:
    with _tampering(log) as connection:
        connection.execute(
            "UPDATE audit_records SET payload = ? WHERE sequence = 4", (b"this is not a record",)
        )

    with SqliteAuditSink(log) as sink, pytest.raises(AuditUnavailable, match="row 4"):
        list(sink.query(AuditWindow()))


def test_a_row_whose_payload_is_no_longer_bytes_is_reported_as_unreadable(log: Path) -> None:
    with _tampering(log) as connection:
        connection.execute("UPDATE audit_records SET payload = 'text now' WHERE sequence = 5")

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 5


def test_a_log_that_no_longer_starts_at_its_beginning_verifies_as_a_segment(log: Path) -> None:
    with _tampering(log) as connection:
        connection.execute("DELETE FROM audit_records WHERE sequence < 2")

    with SqliteAuditSink(log) as sink:
        assert sink.verify(whole=False).ok is True
        assert sink.verify().ok is False


# --- not detected by the chain alone, and pinned as such ---------------------------------


def test_records_removed_from_the_end_are_not_detected_by_the_chain_alone(log: Path) -> None:
    # The chain binds each record to its predecessor, so nothing in what remains says there
    # was once more. Only something held outside the log — a retained tail hash, write-once
    # storage — can. If this ever starts failing, the docs' statement of the limit is stale.
    with _tampering(log) as connection:
        connection.execute("DELETE FROM audit_records WHERE sequence >= 3")

    assert _verify(log).ok is True


def test_a_log_rewritten_from_scratch_by_someone_who_can_write_it_is_not_detected(
    log: Path, tmp_path: Path
) -> None:
    forged = tmp_path / "forged.db"
    _write(forged, 2, who="mallory")
    with _tampering(log) as connection:
        connection.execute("DELETE FROM audit_records")
        connection.execute("ATTACH DATABASE ? AS forged", (str(forged),))
        connection.execute("INSERT INTO audit_records SELECT * FROM forged.audit_records")
        connection.execute("DETACH DATABASE forged")

    assert _verify(log).ok is True


# --- more than one writer ----------------------------------------------------------------


def test_two_sinks_appending_to_one_database_share_one_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path) as first, SqliteAuditSink(path) as second:
        one, two = _governor(first), _governor(second)
        for n in range(10):
            _plan(one, n, who="a")
            _plan(two, n, who="b")

    assert _sequences(path) == list(range(20))
    assert _verify(path).ok is True


def test_threads_writing_through_two_sinks_share_one_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    failures: list[BaseException] = []
    with SqliteAuditSink(path) as first, SqliteAuditSink(path) as second:
        governors = [_governor(first), _governor(second)]

        def work(index: int) -> None:
            try:
                for n in range(25):
                    _plan(governors[index % 2], n, who=f"t{index}")
            except BaseException as exc:
                failures.append(exc)

        threads = [threading.Thread(target=work, args=(index,)) for index in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    assert failures == []
    assert _sequences(path) == list(range(150))
    assert _verify(path).ok is True


_WORKER = textwrap.dedent(
    """
    import logging, sys
    from sentrykit.audit import AuditTrail
    from sentrykit.cedar import EntityRef, PolicyEngine
    from sentrykit.config import Settings
    from sentrykit.context import Principal
    from sentrykit.engine import ArgumentSpec, Governor
    from sentrykit.masking import Masker
    from sentrykit.stores.sqlite import SqliteAuditSink

    logging.disable(logging.CRITICAL)

    def act(n: int = 0, q: str = "") -> dict:
        return {}

    path, who, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    settings = Settings()
    with SqliteAuditSink(path) as sink:
        governor = Governor(
            PolicyEngine("permit (principal, action, resource);"),
            settings,
            audit=AuditTrail(sink, masker=Masker.from_settings(settings)),
        )
        spec = ArgumentSpec.from_callable(act)
        for n in range(count):
            action = EntityRef("Action", "a")
            governor.plan(spec, principal=Principal(id=who), action=action, proposed={"n": n})
    """
)


def test_several_processes_appending_to_one_database_share_one_chain(tmp_path: Path) -> None:
    # The workers start together against a file that does not exist yet, so creating the
    # database, switching it to write-ahead mode and building the schema are all contended.
    path = tmp_path / "audit.db"
    script = tmp_path / "worker.py"
    script.write_text(_WORKER, encoding="utf-8")

    workers = [
        subprocess.Popen(
            [sys.executable, str(script), str(path), f"w{index}", "40"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for index in range(4)
    ]
    failures = [worker.communicate()[1].decode() for worker in workers if worker.wait() != 0]

    assert failures == []
    assert _sequences(path) == list(range(160))
    with SqliteAuditSink(path) as sink:
        records = list(sink.query(AuditWindow()))
        assert sink.verify().ok is True
    assert {record.principal.id for record in records} == {"w0", "w1", "w2", "w3"}
    assert verify_chain(records, whole=True).ok is True


def test_many_writers_opening_a_database_that_does_not_exist_yet_all_open(
    tmp_path: Path,
) -> None:
    # Workers start together. The switch into write-ahead mode is the one step SQLite's own
    # busy timeout does not wait for, so without the sink waiting it out itself a fraction
    # of these opens fail with "database is locked" before a single record is written.
    for attempt in range(5):
        path = tmp_path / f"audit-{attempt}.db"
        barrier = threading.Barrier(12)
        failures: list[BaseException] = []

        def open_and_write(
            index: int,
            path: Path = path,
            barrier: threading.Barrier = barrier,
            failures: list[BaseException] = failures,
        ) -> None:
            barrier.wait()
            try:
                with SqliteAuditSink(path) as sink:
                    _plan(_governor(sink), who=f"t{index}")
            except BaseException as exc:
                failures.append(exc)

        threads = [threading.Thread(target=open_and_write, args=(index,)) for index in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert failures == []
        assert _sequences(path) == list(range(12))
        assert _verify(path).ok is True


def test_a_writer_that_skips_the_protocol_cannot_append_a_sequence_the_log_holds(
    tmp_path: Path, make_record: RecordFactory
) -> None:
    # Two writers that each chained onto the same tail without holding the database: the
    # second is refused by the key rather than forking the chain.
    first = make_record().chained(prev_hash=GENESIS_HASH, sequence=0)
    second = make_record().chained(prev_hash=GENESIS_HASH, sequence=0)

    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        sink.write(first)
        with pytest.raises(AuditUnavailable, match="already holds sequence 0"):
            sink.write(second)

        assert [record.record_id for record in sink.query(AuditWindow())] == [first.record_id]
        assert sink.verify().ok is True


def test_two_writes_inside_one_exclusive_block_are_two_committed_records(
    tmp_path: Path, make_record: RecordFactory
) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path) as sink, SqliteAuditSink(path, timeout=0.2) as other:
        with sink.exclusive():
            first = make_record().chained(prev_hash=sink.tail_hash(), sequence=0)
            sink.write(first)
            # The first write committed, so it is already visible to everybody else.
            assert [record.record_id for record in other.query(AuditWindow())] == [first.record_id]
            second = make_record().chained(prev_hash=sink.tail_hash(), sequence=1)
            sink.write(second)

        assert sink.tail_sequence() == 1
        assert sink.verify().ok is True


def test_a_sink_follows_a_tail_another_sink_moved(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path) as first, SqliteAuditSink(path) as second:
        _plan(_governor(first))
        assert second.tail_sequence() == -1  # as of when it last looked

        with second.exclusive():
            assert second.tail_sequence() == 0
            assert second.tail_hash() == first.tail_hash()


def test_leaving_the_exclusive_block_without_writing_changes_nothing(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path) as first, SqliteAuditSink(path, timeout=0.2) as second:
        with first.exclusive():
            pass

        _plan(_governor(second))  # the database was released, not left held

    assert _sequences(path) == [0]


# --- a write that cannot be made ---------------------------------------------------------


def test_a_locked_database_refuses_the_governed_call_and_the_loss_is_counted(
    tmp_path: Path,
) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path, timeout=0.1) as sink, _raw(path) as holder:
        governor = _governor(sink)
        _plan(governor, 0)

        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(AuditUnavailable) as refused:
            _plan(governor, 1)
        holder.execute("ROLLBACK")

        _plan(governor, 2)
        records = list(sink.query(AuditWindow()))

        assert refused.value.sink == "sqlite"
        assert [record.sequence for record in records] == [0, 1]
        # The record that landed after the outage says one was lost before it.
        assert records[1].dropped_since_last_write == 1
        assert sink.verify().ok is True


@pytest.mark.skipif(
    getattr(os, "geteuid", lambda: 1)() == 0, reason="root writes through file permissions"
)
def test_a_database_that_cannot_be_written_refuses_the_governed_call_and_can_still_be_read(
    log: Path,
) -> None:
    log.chmod(stat.S_IREAD)
    try:
        with SqliteAuditSink(log, timeout=0.2) as sink:
            with pytest.raises(AuditUnavailable, match="readonly"):
                _plan(_governor(sink), 6)

            assert len(list(sink.query(AuditWindow()))) == 6
            assert sink.verify().ok is True
    finally:
        log.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_a_locked_database_is_survivable_when_the_trail_is_not_strict(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path, timeout=0.1) as sink, _raw(path) as holder:
        governor = _governor(sink, strict=False)
        holder.execute("BEGIN IMMEDIATE")
        _plan(governor, 0)
        holder.execute("ROLLBACK")
        _plan(governor, 1)

        (record,) = sink.query(AuditWindow())
        assert record.sequence == 0
        assert record.dropped_since_last_write == 1


def test_a_record_the_database_cannot_hold_is_an_audit_failure_and_not_a_crash(
    tmp_path: Path, make_record: RecordFactory
) -> None:
    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        with pytest.raises(AuditUnavailable):
            sink.write(make_record().chained(prev_hash=GENESIS_HASH, sequence=2**70))

        # Nothing was left half-done: the next record is written as though that never ran.
        sink.write(make_record().chained(prev_hash=GENESIS_HASH, sequence=0))
        assert sink.tail_sequence() == 0


def test_a_table_dropped_underneath_a_running_sink_is_an_audit_failure(log: Path) -> None:
    with SqliteAuditSink(log) as sink:
        with _raw(log) as connection:
            connection.execute("DROP TABLE audit_records")

        with pytest.raises(AuditUnavailable, match="audit_records"):
            _plan(_governor(sink))
        with pytest.raises(AuditUnavailable, match="cannot read"):
            list(sink.query(AuditWindow()))


def test_writing_to_a_closed_sink_is_an_audit_failure(
    tmp_path: Path, make_record: RecordFactory
) -> None:
    sink = SqliteAuditSink(tmp_path / "audit.db")
    sink.close()

    with pytest.raises(AuditUnavailable, match="is closed"):
        sink.write(make_record().chained(prev_hash=GENESIS_HASH, sequence=0))


def test_a_closed_sink_can_still_be_queried_and_verified(log: Path) -> None:
    sink = SqliteAuditSink(log)
    sink.close()

    assert len(list(sink.query(AuditWindow()))) == 6
    assert sink.verify().ok is True


def test_a_database_file_that_has_gone_reads_as_an_empty_log_and_is_not_recreated(
    log: Path,
) -> None:
    sink = SqliteAuditSink(log)
    sink.close()
    log.unlink()

    assert list(sink.query(AuditWindow())) == []
    assert sink.verify().ok is True
    assert not log.exists()


def test_closing_twice_is_harmless(tmp_path: Path) -> None:
    sink = SqliteAuditSink(tmp_path / "audit.db")

    sink.close()
    sink.close()


def test_a_sink_built_before_a_fork_refuses_to_write_after_it(
    tmp_path: Path, make_record: RecordFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        with monkeypatch.context() as patch:
            patch.setattr(sqlite_backend.os, "getpid", lambda: -1)  # as a child would see

            with pytest.raises(AuditUnavailable, match="another process"):
                sink.write(make_record().chained(prev_hash=GENESIS_HASH, sequence=0))

        # Back in the process that built it, the sink is as usable as it ever was.
        sink.write(make_record().chained(prev_hash=GENESIS_HASH, sequence=0))


# --- what was hashed is what is stored ----------------------------------------------------


class Handle:
    """An object no JSON serializer knows."""

    def __repr__(self) -> str:
        return "<Handle password=hunter2>"


def _nested(depth: int) -> object:
    value: object = "x"
    for _ in range(depth):
        value = [value]
    return value


@pytest.mark.parametrize(
    "value",
    [
        Handle(),
        {1, 2},
        Decimal("1.5"),
        float("inf"),
        (n for n in range(3)),
        _nested(12),
        {"a": Handle()},
        "x\ud800y",
        "naïve — ünïcödé ✓",
    ],
    ids=[
        "object",
        "set",
        "decimal",
        "inf",
        "iterator",
        "nested",
        "mapping",
        "lone-surrogate",
        "non-ascii",
    ],
)
def test_what_was_hashed_is_what_is_read_back(tmp_path: Path, value: object) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path) as sink:
        governor = _governor(sink)
        for _ in range(3):
            with contextlib.suppress(SentrykitError):
                governor.plan(
                    SPEC, principal=Principal(id="alice"), action=ACTION, proposed={"q": value}
                )

    with SqliteAuditSink(path) as sink:
        read_back = list(sink.query(AuditWindow()))
        assert len(read_back) == 3
        assert verify_chain(read_back, whole=True).ok is True
        assert sink.verify().ok is True


def test_the_stored_bytes_hash_to_the_stored_hash(log: Path) -> None:
    with _raw(log) as connection:
        rows = connection.execute("SELECT payload, record_hash FROM audit_records").fetchall()

    assert len(rows) == 6
    assert all(hashlib.sha256(payload).hexdigest() == stored for payload, stored in rows)


def test_a_record_reads_back_equal_to_the_record_that_was_written(
    tmp_path: Path, make_record: RecordFactory, chained: ChainBuilder
) -> None:
    records = chained([make_record(proposed={"n": n}, reason=f"r{n}") for n in range(4)])

    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        for record in records:
            sink.write(record)

        assert tuple(sink.query(AuditWindow())) == records


# --- windows -------------------------------------------------------------------------------


def _varied(make_record: RecordFactory, chained: ChainBuilder) -> tuple[AuthzAuditRecord, ...]:
    """A log that differs along every axis a window can narrow by."""
    alice = make_record().principal
    bob = alice.model_copy(update={"uid": 'User::"bob"', "id": "bob"})
    return chained(
        [
            make_record(timestamp=MONDAY),
            make_record(timestamp=MONDAY + timedelta(hours=1), principal=bob),
            make_record(
                timestamp=MONDAY + timedelta(hours=2),
                decision="deny",
                outcome="denied",
                action='Action::"tool.export_orders"',
            ),
            make_record(
                timestamp=MONDAY + timedelta(days=1),
                kind="mutation",
                outcome="granted",
                action='Action::"grant"',
                resource="",
            ),
            make_record(timestamp=MONDAY + timedelta(days=1, microseconds=1), principal=bob),
            make_record(
                timestamp=MONDAY + timedelta(days=2),
                resource='Tool::"refunds"',
                action='Action::"orders"',
            ),
            # A naive timestamp is read as UTC by a window, here as everywhere.
            make_record(timestamp=datetime(2026, 8, 20, 9, 0), principal=bob),
        ]
    )


WINDOWS = [
    AuditWindow(),
    AuditWindow(start=MONDAY + timedelta(hours=1)),
    AuditWindow(end=MONDAY + timedelta(hours=1)),
    AuditWindow(start=MONDAY + timedelta(hours=1), end=MONDAY + timedelta(days=1)),
    AuditWindow(start=MONDAY + timedelta(days=1, microseconds=1)),
    AuditWindow(start=datetime(2026, 8, 18, 12, 0), end=datetime(2026, 8, 21)),
    AuditWindow(principal='User::"bob"'),
    AuditWindow(principal="bob"),
    AuditWindow(action='Action::"tool.search_orders"'),
    AuditWindow(action="tool.search_orders"),
    AuditWindow(action="orders"),
    AuditWindow(action="search_orders"),
    AuditWindow(action="grant"),
    AuditWindow(resource='Tool::"orders"'),
    AuditWindow(resource=""),
    AuditWindow(decision="deny"),
    AuditWindow(decision="allow", kind="decision"),
    AuditWindow(kind="mutation"),
    AuditWindow(limit=1),
    AuditWindow(limit=3, principal='User::"bob"'),
    AuditWindow(principal='User::"bob"', start=MONDAY + timedelta(days=1), decision="allow"),
    AuditWindow(principal='User::"nobody"'),
]


@pytest.mark.parametrize(
    "window", WINDOWS, ids=[repr(w.model_dump(exclude_none=True)) for w in WINDOWS]
)
def test_a_window_returns_the_records_the_in_memory_sink_returns_for_the_same_writes(
    tmp_path: Path, make_record: RecordFactory, chained: ChainBuilder, window: AuditWindow
) -> None:
    memory = InMemoryAuditSink()
    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        for record in _varied(make_record, chained):
            memory.write(record)
            sink.write(record)

        assert list(sink.query(window)) == list(memory.query(window))


def test_the_window_suite_is_not_vacuous(make_record: RecordFactory, chained: ChainBuilder) -> None:
    memory = InMemoryAuditSink()
    for record in _varied(make_record, chained):
        memory.write(record)

    matched = [len(list(memory.query(window))) for window in WINDOWS]

    assert matched[0] == 7
    assert matched[-1] == 0
    assert sum(1 for count in matched if 0 < count < 7) >= 15


def test_a_query_longer_than_one_batch_returns_every_record_in_order(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sqlite_backend, "_BATCH", 3)
    records = chained([make_record() for _ in range(10)])

    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        for record in records:
            sink.write(record)

        assert [record.sequence for record in sink.query(AuditWindow())] == list(range(10))
        assert [record.sequence for record in sink.query(AuditWindow(limit=7))] == list(range(7))
        assert sink.verify().ok is True


def test_a_half_read_query_does_not_keep_a_writer_waiting(log: Path) -> None:
    with SqliteAuditSink(log, timeout=0.2) as sink:
        reading = sink.query(AuditWindow())
        first = next(reading)

        _plan(_governor(sink), 6)

        assert first.sequence == 0
        assert sink.tail_sequence() == 6


def test_an_empty_log_reads_back_as_nothing_and_verifies(tmp_path: Path) -> None:
    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        assert list(sink.query(AuditWindow())) == []
        assert sink.verify().ok is True


# --- resuming ------------------------------------------------------------------------------


def test_the_tail_of_an_empty_log_is_the_genesis_hash(tmp_path: Path) -> None:
    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        assert sink.tail_hash() == GENESIS_HASH
        assert sink.tail_sequence() == -1


def test_the_tail_survives_a_close_and_reopen(
    tmp_path: Path, make_record: RecordFactory, chained: ChainBuilder
) -> None:
    path = tmp_path / "audit.db"
    records = chained([make_record() for _ in range(3)])
    with SqliteAuditSink(path) as sink:
        for record in records:
            sink.write(record)

    with SqliteAuditSink(path) as reopened:
        assert reopened.tail_hash() == records[-1].record_hash
        assert reopened.tail_sequence() == 2


def test_a_trail_reopened_over_an_existing_log_continues_its_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    for _ in range(3):  # three process lifetimes, say
        _write(path, 2)

    assert _sequences(path) == list(range(6))
    assert _verify(path).ok is True


# --- opening -------------------------------------------------------------------------------


def test_the_sink_satisfies_the_audit_sink_contract(tmp_path: Path) -> None:
    with SqliteAuditSink(tmp_path / "audit.db") as sink:
        assert isinstance(sink, AuditSink)
        assert isinstance(sink, SupportsClose)
        assert sink.name == "sqlite"


def test_the_sink_is_reachable_through_the_stores_package() -> None:
    from sentrykit import stores

    assert stores.SqliteAuditSink is SqliteAuditSink
    assert "SqliteAuditSink" in dir(stores)


def test_the_sink_creates_the_directory_it_was_pointed_at(tmp_path: Path) -> None:
    path = tmp_path / "var" / "state" / "audit.db"

    with SqliteAuditSink(path) as sink:
        assert sink.path == path

    assert path.is_file()


def test_the_database_is_in_write_ahead_mode_and_stamped_with_the_schema_version(
    tmp_path: Path,
) -> None:
    path = tmp_path / "audit.db"

    with SqliteAuditSink(path), _raw(path) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert connection.execute("PRAGMA user_version").fetchone() == (SCHEMA_VERSION,)


def test_a_database_from_a_later_schema_version_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    SqliteAuditSink(path).close()
    with _raw(path) as connection:
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")

    with pytest.raises(ConfigurationError, match="schema version"):
        SqliteAuditSink(path)


def test_a_file_that_is_not_a_database_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    path.write_text("this was never a database, and is long enough to say so\n" * 4)

    with pytest.raises(ConfigurationError, match=r"audit\.db"):
        SqliteAuditSink(path)


def test_a_database_whose_directory_cannot_be_created_is_refused(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("a file where a directory was wanted")

    with pytest.raises(ConfigurationError, match="cannot create"):
        SqliteAuditSink(blocker / "audit.db")


def test_a_durability_setting_that_is_neither_one_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="synchronous"):
        SqliteAuditSink(tmp_path / "audit.db", synchronous="off")  # type: ignore[arg-type]


def test_a_negative_timeout_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="timeout"):
        SqliteAuditSink(tmp_path / "audit.db", timeout=-1)


class _NoWriteAheadLog(sqlite3.Connection):
    """A connection on which SQLite declines write-ahead mode, as some filesystems make it."""

    def execute(self, sql: str, *parameters: object) -> sqlite3.Cursor:  # type: ignore[override]
        if sql == "PRAGMA journal_mode=WAL":
            sql = "PRAGMA journal_mode"  # answers with the mode it stayed in
        return super().execute(sql, *parameters)  # type: ignore[arg-type]


def test_where_write_ahead_mode_is_unavailable_the_sink_falls_back_and_still_shares_a_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    connect = sqlite3.connect

    def without_write_ahead(*args: object, **options: object) -> sqlite3.Connection:
        return connect(*args, factory=_NoWriteAheadLog, **options)  # type: ignore[call-overload,no-any-return]

    monkeypatch.setattr(sqlite_backend.sqlite3, "connect", without_write_ahead)
    path = tmp_path / "audit.db"
    failures: list[BaseException] = []

    with (
        caplog.at_level(logging.WARNING, logger="sentrykit.stores.sqlite"),
        SqliteAuditSink(path) as first,
        SqliteAuditSink(path) as second,
    ):
        governors = [_governor(first), _governor(second)]

        def work(index: int) -> None:
            try:
                for n in range(15):
                    _plan(governors[index % 2], n, who=f"t{index}")
                    # A reader in the way of the writers, which in this mode it really is.
                    list(governors[index % 2].audit.sink.query(AuditWindow(limit=2)))  # type: ignore[union-attr]
            except BaseException as exc:
                failures.append(exc)

        threads = [threading.Thread(target=work, args=(index,)) for index in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert first.verify().ok is True

    assert failures == []
    assert "Write-ahead logging is unavailable" in caplog.text
    assert _sequences(path) == list(range(60))
    with _raw(path) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone() == ("delete",)


def test_an_in_memory_database_is_refused_because_nothing_else_could_see_it() -> None:
    with pytest.raises(ConfigurationError, match=":memory:"):
        SqliteAuditSink(":memory:")


def test_relaxing_the_disk_sync_still_produces_a_log_that_verifies(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path, synchronous="normal") as sink:
        governor = _governor(sink)
        for n in range(5):
            _plan(governor, n)

    assert _verify(path).ok is True


def test_from_dsn_builds_the_sink_the_registry_would(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"

    with SqliteAuditSink.from_dsn(
        parse_dsn(f"sqlite://{path.as_posix()}?synchronous=normal&timeout=3")
    ) as sink:
        assert sink.path == path
        assert sink.name == "sqlite"


def test_a_relative_dsn_path_is_read_as_the_operating_system_would_read_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    with SqliteAuditSink.from_dsn(parse_dsn("sqlite://./var/audit.db")) as sink:
        assert sink.path == Path("./var/audit.db")

    assert (tmp_path / "var" / "audit.db").is_file()


def test_a_dsn_with_a_mistyped_synchronous_option_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="synchronous"):
        SqliteAuditSink.from_dsn(parse_dsn(f"sqlite://{tmp_path.as_posix()}/a.db?synchronous=ful"))


def test_a_dsn_that_names_no_file_is_refused() -> None:
    with pytest.raises(ConfigurationError, match="names no database file"):
        SqliteAuditSink.from_dsn(parse_dsn("sqlite://"))
