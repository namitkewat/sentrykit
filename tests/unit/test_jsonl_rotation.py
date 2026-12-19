"""Rotation for the JSONL sink: segments on disk, one chain through all of them.

The claim under test is that rotation changes *where* the bytes are and nothing else. So the
anchor for most of these tests is a reference log — the same records written through a sink
that does not rotate — and the assertion that a rotated log is that file cut at record
boundaries: same bytes, same chain, same answers from ``query`` and ``verify``.

Nothing here sleeps or reads the wall clock. Rotation by day is decided from the timestamps
the records carry, so a test moves the clock by stamping records, or by freezing time around
the trail that stamps them.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import tempfile
import textwrap
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import IO

import pytest
from freezegun import freeze_time
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sentrykit.audit import GENESIS_HASH, AuditTrail, AuthzAuditRecord, ChainVerdict
from sentrykit.cli import build_report
from sentrykit.context import Principal
from sentrykit.errors import AuditUnavailable, ConfigurationError
from sentrykit.registry import build_audit_sink
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.jsonl import ChainAnchor, JsonlAuditSink

RecordFactory = Callable[..., AuthzAuditRecord]
ChainBuilder = Callable[[Sequence[AuthzAuditRecord]], "tuple[AuthzAuditRecord, ...]"]

ADMIN = Principal(id="admin", roles=("admin",))

MONDAY_NOON = datetime(2026, 8, 17, 12, 0, tzinfo=UTC)
MONDAY_LAST_SECOND = datetime(2026, 8, 17, 23, 59, 59, tzinfo=UTC)
TUESDAY_MIDNIGHT = datetime(2026, 8, 18, 0, 0, tzinfo=UTC)
TUESDAY_MORNING = datetime(2026, 8, 18, 8, 0, tzinfo=UTC)
THURSDAY = datetime(2026, 8, 20, 9, 0, tzinfo=UTC)


def _log(directory: Path) -> Path:
    return directory / "audit.jsonl"


def _segment(directory: Path, first: int, last: int) -> Path:
    return directory / f"audit.{first:010d}-{last:010d}.jsonl"


def _names(directory: Path) -> list[str]:
    return sorted(entry.name for entry in directory.iterdir())


def _write_all(sink: JsonlAuditSink, records: Sequence[AuthzAuditRecord]) -> None:
    for record in records:
        sink.write(record)


def _reference(directory: Path, records: Sequence[AuthzAuditRecord]) -> list[bytes]:
    """The lines a sink that never rotates writes for ``records``."""
    path = directory / "reference" / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        _write_all(sink, records)
    return path.read_bytes().splitlines(keepends=True)


def _sequences(path: Path) -> list[int]:
    return [json.loads(line)["sequence"] for line in path.read_bytes().splitlines()]


def _whole_log(directory: Path) -> bytes:
    """Every segment in name order, then the active file: the log as one run of bytes."""
    segments = sorted(directory.glob("audit.*-*.jsonl"))
    active = _log(directory)
    parts = [segment.read_bytes() for segment in segments]
    if active.is_file():
        parts.append(active.read_bytes())
    return b"".join(parts)


def _rotated(
    directory: Path,
    records: Sequence[AuthzAuditRecord],
    *,
    rotate: str | int,
) -> None:
    with JsonlAuditSink(_log(directory), rotate=rotate) as sink:
        _write_all(sink, records)


def _three_segments(
    tmp_path: Path, make_record: RecordFactory, chained: ChainBuilder
) -> tuple[Path, tuple[AuthzAuditRecord, ...]]:
    """Seven records as ``0-1``, ``2-3``, ``4-5`` and an active file holding record 6."""
    records = chained([make_record() for _ in range(7)])
    lines = _reference(tmp_path, records)
    directory = tmp_path / "log"
    _rotated(directory, records, rotate=len(lines[0]) + len(lines[1]))
    assert _names(directory) == [
        "audit.0000000000-0000000001.jsonl",
        "audit.0000000002-0000000003.jsonl",
        "audit.0000000004-0000000005.jsonl",
        "audit.jsonl",
        "audit.jsonl.lock",
    ]
    return directory, records


def _verify(directory: Path, *, whole: bool = True) -> ChainVerdict:
    with JsonlAuditSink(_log(directory)) as sink:
        return sink.verify(whole=whole)


# --- off unless asked for ------------------------------------------------------------------


@pytest.mark.unit
def test_a_sink_not_told_to_rotate_never_makes_a_segment(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(40)])
    directory = tmp_path / "log"

    sink = build_audit_sink(f"jsonl://{_log(directory).as_posix()}")
    assert isinstance(sink, JsonlAuditSink)
    with sink:
        _write_all(sink, records)
        assert sink.segments() == ()

    assert _names(directory) == ["audit.jsonl", "audit.jsonl.lock"]
    assert _log(directory).read_bytes() == b"".join(_reference(tmp_path, records))


@pytest.mark.unit
def test_a_threshold_that_is_never_reached_leaves_the_same_files_and_bytes(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(5)])
    directory = tmp_path / "log"

    _rotated(directory, records, rotate="1GB")

    assert _names(directory) == ["audit.jsonl", "audit.jsonl.lock"]
    assert _log(directory).read_bytes() == b"".join(_reference(tmp_path, records))


# --- the setting ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    "value",
    ["", " ", "weekly", "64XB", "MB", "-1", "0", "0MB", "1.5MB", "64 MB daily", True, 0, -5],
)
def test_an_unrecognised_rotation_is_refused_rather_than_ignored(
    tmp_path: Path, value: str | int
) -> None:
    with pytest.raises(ConfigurationError) as raised:
        JsonlAuditSink(_log(tmp_path), rotate=value)

    assert "rotate" in str(raised.value)
    assert _names(tmp_path) == []


@pytest.mark.unit
@pytest.mark.parametrize(
    "value", ["daily", "DAILY", "64MB", "64mb", " 64 MB ", "512", "512B", "2GB", 512]
)
def test_every_documented_spelling_is_accepted(tmp_path: Path, value: str | int) -> None:
    JsonlAuditSink(_log(tmp_path), rotate=value).close()


@pytest.mark.unit
def test_a_mistyped_rotation_in_a_dsn_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        build_audit_sink(f"jsonl://{_log(tmp_path).as_posix()}?rotate=dialy")


@pytest.mark.unit
def test_an_empty_rotation_in_a_dsn_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        build_audit_sink(f"jsonl://{_log(tmp_path).as_posix()}?rotate=")


def _two_records_totalling(
    directory: Path, make_record: RecordFactory, chained: ChainBuilder, total: int
) -> tuple[AuthzAuditRecord, ...]:
    """Two chained records whose lines come to exactly ``total`` bytes on disk."""
    unpadded = chained([make_record(), make_record(reason="")])
    bare = sum(len(line) for line in _reference(directory / "bare", unpadded))
    records = chained([make_record(), make_record(reason="x" * (total - bare))])
    assert sum(len(line) for line in _reference(directory / "padded", records)) == total
    return records


@pytest.mark.unit
@pytest.mark.parametrize(
    ("rotate", "fits", "does_not_fit"),
    [
        ("2KB", 2 * 1024, 2 * 1024 + 1),
        ("2kb", 2 * 1024, 2 * 1024 + 1),
        ("1MB", 1024 * 1024, 1024 * 1024 + 1),
        ("3000", 3000, 3001),
        ("3000B", 3000, 3001),
    ],
)
def test_a_size_unit_is_a_multiple_of_1024(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    rotate: str,
    fits: int,
    does_not_fit: int,
) -> None:
    within = _two_records_totalling(tmp_path / "a", make_record, chained, fits)
    beyond = _two_records_totalling(tmp_path / "b", make_record, chained, does_not_fit)

    _rotated(tmp_path / "within", within, rotate=rotate)
    _rotated(tmp_path / "beyond", beyond, rotate=rotate)

    assert _names(tmp_path / "within") == ["audit.jsonl", "audit.jsonl.lock"]
    assert _names(tmp_path / "beyond") == [
        "audit.0000000000-0000000000.jsonl",
        "audit.jsonl",
        "audit.jsonl.lock",
    ]


# --- by size -------------------------------------------------------------------------------


@pytest.mark.unit
def test_the_log_rotates_before_the_record_that_would_cross_the_size(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(5)])
    lines = _reference(tmp_path, records)
    directory = tmp_path / "log"

    # Room for two records and not for three.
    _rotated(directory, records, rotate=len(lines[0]) + len(lines[1]) + 1)

    assert _names(directory) == [
        "audit.0000000000-0000000001.jsonl",
        "audit.0000000002-0000000003.jsonl",
        "audit.jsonl",
        "audit.jsonl.lock",
    ]
    assert _segment(directory, 0, 1).read_bytes() == lines[0] + lines[1]
    assert _segment(directory, 2, 3).read_bytes() == lines[2] + lines[3]
    assert _log(directory).read_bytes() == lines[4]


@pytest.mark.unit
def test_a_record_that_exactly_fills_the_file_does_not_rotate_it(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(2)])
    lines = _reference(tmp_path, records)
    directory = tmp_path / "log"

    _rotated(directory, records, rotate=len(lines[0]) + len(lines[1]))

    assert _names(directory) == ["audit.jsonl", "audit.jsonl.lock"]


@pytest.mark.unit
def test_a_record_larger_than_the_threshold_gets_a_file_to_itself(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(3)])
    directory = tmp_path / "log"

    _rotated(directory, records, rotate=10)

    assert _sequences(_segment(directory, 0, 0)) == [0]
    assert _sequences(_segment(directory, 1, 1)) == [1]
    assert _sequences(_log(directory)) == [2]
    assert _verify(directory).ok


@pytest.mark.unit
def test_forcing_every_record_to_disk_rotates_to_the_same_files(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(5)])
    lazy, eager = tmp_path / "lazy", tmp_path / "eager"

    _rotated(lazy, records, rotate=10)
    with JsonlAuditSink(_log(eager), rotate=10, fsync=True) as sink:
        _write_all(sink, records)

    assert _names(eager) == _names(lazy)
    assert _whole_log(eager) == _whole_log(lazy)
    assert _verify(eager).ok


# --- by day --------------------------------------------------------------------------------


@pytest.mark.unit
def test_the_log_rotates_at_the_first_record_of_a_new_utc_day(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained(
        [
            make_record(timestamp=MONDAY_NOON),
            make_record(timestamp=MONDAY_LAST_SECOND),
            make_record(timestamp=TUESDAY_MIDNIGHT),
            make_record(timestamp=TUESDAY_MORNING),
            make_record(timestamp=THURSDAY),
        ]
    )
    directory = tmp_path / "log"

    _rotated(directory, records, rotate="daily")

    assert _sequences(_segment(directory, 0, 1)) == [0, 1]
    assert _sequences(_segment(directory, 2, 3)) == [2, 3]
    assert _sequences(_log(directory)) == [4]
    assert _verify(directory).ok


@pytest.mark.unit
def test_the_day_is_the_utc_day_whatever_offset_a_record_is_stamped_in(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    west, east = timezone(timedelta(hours=-5)), timezone(timedelta(hours=5))
    records = chained(
        [
            make_record(timestamp=datetime(2026, 8, 17, 20, 0, tzinfo=UTC)),
            # Still the 17th where it was stamped, already the 18th in UTC.
            make_record(timestamp=datetime(2026, 8, 17, 23, 30, tzinfo=west)),
            # Already the 19th where it was stamped, still the 18th in UTC.
            make_record(timestamp=datetime(2026, 8, 19, 1, 0, tzinfo=east)),
        ]
    )
    directory = tmp_path / "log"

    _rotated(directory, records, rotate="daily")

    assert _sequences(_segment(directory, 0, 0)) == [0]
    assert _sequences(_log(directory)) == [1, 2]


@pytest.mark.unit
def test_a_record_stamped_on_an_earlier_day_does_not_rotate(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """Two workers either side of midnight can land out of order; that is not a new day."""
    records = chained(
        [
            make_record(timestamp=TUESDAY_MIDNIGHT),
            make_record(timestamp=MONDAY_LAST_SECOND),
            make_record(timestamp=TUESDAY_MORNING),
        ]
    )
    directory = tmp_path / "log"

    _rotated(directory, records, rotate="daily")

    assert _names(directory) == ["audit.jsonl", "audit.jsonl.lock"]


@pytest.mark.unit
def test_a_trail_writing_across_midnight_rotates_and_keeps_one_chain(tmp_path: Path) -> None:
    directory = tmp_path / "log"

    with JsonlAuditSink(_log(directory), rotate="daily") as sink:
        trail = AuditTrail(sink)
        with freeze_time(MONDAY_NOON):
            trail.record_mutation({"id": "g-1"}, actor=ADMIN, outcome="granted")
        with freeze_time(MONDAY_LAST_SECOND):
            trail.record_mutation({"id": "g-2"}, actor=ADMIN, outcome="granted")
        with freeze_time(TUESDAY_MIDNIGHT):
            trail.record_mutation({"id": "g-3"}, actor=ADMIN, outcome="granted")

        assert [path.name for path in sink.segments()] == ["audit.0000000000-0000000001.jsonl"]
        assert sink.verify().ok

    assert _sequences(_log(directory)) == [2]


@pytest.mark.unit
def test_a_day_boundary_is_seen_by_a_sink_that_starts_after_it(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """The day of the last record comes from the file, not from the process that wrote it."""
    records = chained([make_record(timestamp=MONDAY_NOON), make_record(timestamp=TUESDAY_MORNING)])
    directory = tmp_path / "log"

    _rotated(directory, records[:1], rotate="daily")
    _rotated(directory, records[1:], rotate="daily")

    assert _sequences(_segment(directory, 0, 0)) == [0]
    assert _sequences(_log(directory)) == [1]


# --- one chain through every file ----------------------------------------------------------


@pytest.mark.unit
def test_the_first_record_of_a_new_file_links_to_the_last_record_of_the_segment(
    tmp_path: Path,
) -> None:
    directory = tmp_path / "log"
    with JsonlAuditSink(_log(directory), rotate=10) as sink:
        trail = AuditTrail(sink)
        for index in range(3):
            trail.record_mutation({"id": f"g-{index}"}, actor=ADMIN, outcome="granted")

    (last_of_first,) = [
        json.loads(line) for line in _segment(directory, 0, 0).read_bytes().splitlines()
    ]
    (only_of_second,) = [
        json.loads(line) for line in _segment(directory, 1, 1).read_bytes().splitlines()
    ]
    (active,) = [json.loads(line) for line in _log(directory).read_bytes().splitlines()]

    assert last_of_first["prev_hash"] == GENESIS_HASH
    assert only_of_second["sequence"] == last_of_first["sequence"] + 1
    assert only_of_second["prev_hash"] == last_of_first["record_hash"]
    assert active["sequence"] == only_of_second["sequence"] + 1
    assert active["prev_hash"] == only_of_second["record_hash"]


@pytest.mark.unit
def test_a_rotated_log_reads_back_and_verifies_as_one(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, records = _three_segments(tmp_path, make_record, chained)

    with JsonlAuditSink(_log(directory)) as sink:
        assert tuple(sink.query(AuditWindow())) == records
        assert sink.verify().ok
        assert sink.verify(whole=True).ok
        assert sink.verify(whole=False).ok
        assert sink.segments() == (
            _segment(directory, 0, 1),
            _segment(directory, 2, 3),
            _segment(directory, 4, 5),
        )


@pytest.mark.unit
def test_a_reader_needs_no_rotation_setting_to_see_the_segments(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, records = _three_segments(tmp_path, make_record, chained)

    reader = build_audit_sink(f"jsonl://{_log(directory).as_posix()}")
    assert isinstance(reader, JsonlAuditSink)
    try:
        assert tuple(reader.query(AuditWindow())) == records
    finally:
        reader.close()


@pytest.mark.unit
def test_a_limit_stops_inside_an_early_segment(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)

    with JsonlAuditSink(_log(directory)) as sink:
        found = list(sink.query(AuditWindow(limit=3)))

    assert [record.sequence for record in found] == [0, 1, 2]


@pytest.mark.unit
def test_segments_are_ordered_by_sequence_and_not_by_the_text_of_their_names(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """A log that outgrows the padding still reads in chain order."""
    start = 9_999_999_998
    previous = GENESIS_HASH
    records = []
    for offset in range(4):
        record = make_record().chained(prev_hash=previous, sequence=start + offset)
        records.append(record)
        previous = record.record_hash
    directory = tmp_path / "log"

    _rotated(directory, records, rotate=10)

    with JsonlAuditSink(_log(directory)) as sink:
        assert [path.name for path in sink.segments()] == [
            "audit.9999999998-9999999998.jsonl",
            "audit.9999999999-9999999999.jsonl",
            "audit.10000000000-10000000000.jsonl",
        ]
        assert [record.sequence for record in sink.query(AuditWindow())] == [
            start,
            start + 1,
            start + 2,
            start + 3,
        ]
        assert sink.verify(whole=False).ok


@pytest.mark.unit
def test_the_segment_name_follows_the_name_of_the_log(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(2)])

    for name in ("decisions.log", "trail", "audit.eu.jsonl"):
        with JsonlAuditSink(tmp_path / name / name, rotate=10) as sink:
            _write_all(sink, records)
            assert sink.verify().ok
            assert tuple(sink.query(AuditWindow())) == records

    assert (tmp_path / "decisions.log" / "decisions.0000000000-0000000000.log").is_file()
    assert (tmp_path / "trail" / "trail.0000000000-0000000000").is_file()
    assert (tmp_path / "audit.eu.jsonl" / "audit.eu.0000000000-0000000000.jsonl").is_file()


@pytest.mark.unit
def test_another_logs_segments_in_the_same_directory_are_not_read(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(3)])
    with JsonlAuditSink(tmp_path / "audit.jsonl", rotate=10) as first:
        _write_all(first, records)
    with JsonlAuditSink(tmp_path / "audit-eu.jsonl", rotate=10) as second:
        _write_all(second, records[:2])

    with (
        JsonlAuditSink(tmp_path / "audit.jsonl") as first,
        JsonlAuditSink(tmp_path / "audit-eu.jsonl") as second,
    ):
        assert len(first.segments()) == 2
        assert len(second.segments()) == 1
        assert first.verify().ok
        assert second.verify().ok


@pytest.mark.unit
@settings(
    max_examples=30,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    count=st.integers(min_value=1, max_value=14),
    limit=st.integers(min_value=1, max_value=4000),
    reopen=st.sets(st.integers(min_value=1, max_value=13), max_size=4),
)
def test_rotation_only_ever_cuts_the_log_at_a_record_boundary(
    make_record: RecordFactory,
    chained: ChainBuilder,
    count: int,
    limit: int,
    reopen: set[int],
) -> None:
    """For any threshold and any restarts: the same bytes, one chain, no oversized segment."""
    records = chained([make_record() for _ in range(count)])
    with tempfile.TemporaryDirectory() as scratch:
        lines = _reference(Path(scratch), records)
        directory = Path(scratch) / "log"

        sink = JsonlAuditSink(_log(directory), rotate=limit)
        for index, record in enumerate(records):
            if index in reopen:
                sink.close()
                sink = JsonlAuditSink(_log(directory), rotate=limit)
            sink.write(record)

        try:
            assert _whole_log(directory) == b"".join(lines)
            assert sink.verify().ok
            assert tuple(sink.query(AuditWindow())) == records
            for path in (*sink.segments(), sink.path):
                held = path.read_bytes().splitlines(keepends=True)
                assert held, f"{path.name} is empty"
                assert len(held) == 1 or sum(map(len, held)) <= limit
        finally:
            sink.close()


@pytest.mark.unit
def test_every_kind_of_record_round_trips_through_a_rotation(
    tmp_path: Path, make_record: RecordFactory
) -> None:
    """A completion record, and the fields a record leaves out when unset, survive the cut.

    Each of these is covered by the record's hash only when it is set, so a field dropped
    or defaulted on the way through a segment would show as a record that no longer
    verifies, and one added would show as bytes the reference log does not have.
    """
    shapes = [
        (make_record(), {}),
        (make_record(kind="completion", outcome="completed", duration_ms=12), {}),
        (
            make_record(
                kind="completion", outcome="raised", error_type="ValueError", duration_ms=0
            ),
            {"dropped_since_last_write": 2},
        ),
        (make_record(detail="compact"), {"skipped_since_last_write": 7}),
        (
            make_record(decision="deny", outcome="unauthenticated"),
            {"limited_since_last_write": 40},
        ),
        (make_record(kind="mutation", outcome="granted", grant={"id": "g-1"}), {}),
    ]
    records, previous = [], GENESIS_HASH
    for sequence, (record, counts) in enumerate(shapes):
        linked = record.chained(prev_hash=previous, sequence=sequence, **counts)
        records.append(linked)
        previous = linked.record_hash
    lines = _reference(tmp_path, records)
    directory = tmp_path / "log"

    _rotated(directory, records, rotate=10)

    with JsonlAuditSink(_log(directory)) as sink:
        read_back = list(sink.query(AuditWindow()))
        assert len(sink.segments()) == 5
        assert sink.verify().ok
    assert read_back == records
    assert all(record.verify() for record in read_back)
    assert _whole_log(directory) == b"".join(lines)
    assert b"error_type" not in lines[0] and b"duration_ms" not in lines[0]
    assert b"limited_since_last_write" not in lines[0]
    assert b'"error_type":"ValueError"' in _segment(directory, 2, 2).read_bytes()
    assert b'"limited_since_last_write":40' in _segment(directory, 4, 4).read_bytes()
    assert read_back[1].kind == "completion"
    assert read_back[2].duration_ms == 0


# --- starting up after a rotation ----------------------------------------------------------


@pytest.mark.unit
def test_a_sink_reopened_after_a_rotation_continues_the_chain(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, records = _three_segments(tmp_path, make_record, chained)

    with JsonlAuditSink(_log(directory), rotate="1GB") as reopened:
        assert reopened.tail_sequence() == 6
        assert reopened.tail_hash() == records[-1].record_hash
        AuditTrail(reopened).record_mutation({"id": "g-1"}, actor=ADMIN, outcome="granted")

    assert _sequences(_log(directory)) == [6, 7]
    assert _verify(directory).ok


@pytest.mark.unit
@pytest.mark.parametrize("state", ["absent", "empty"])
def test_a_stop_between_the_rename_and_the_next_write_resumes_from_the_segment(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    state: str,
) -> None:
    """The window a crash can land in: the active file renamed, the new one not yet written.

    Built by hand, by making the one rename a rotation makes. A sink that then read the
    missing or empty active file as a new log would start a second chain at sequence zero.
    """
    records = chained([make_record() for _ in range(4)])
    directory = tmp_path / "log"
    with JsonlAuditSink(_log(directory)) as sink:
        _write_all(sink, records)
    _log(directory).rename(_segment(directory, 0, 3))
    if state == "empty":
        _log(directory).touch()

    with JsonlAuditSink(_log(directory), rotate="1GB") as resumed:
        assert resumed.tail_sequence() == 3
        assert resumed.tail_hash() == records[-1].record_hash
        AuditTrail(resumed).record_mutation({"id": "g-1"}, actor=ADMIN, outcome="granted")
        assert resumed.verify().ok

    assert _sequences(_log(directory)) == [4]


@pytest.mark.unit
def test_a_sink_that_never_rotates_also_resumes_from_the_segment(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """Whichever DSN a restarted worker is given, it must not fork the chain."""
    records = chained([make_record() for _ in range(4)])
    directory = tmp_path / "log"
    with JsonlAuditSink(_log(directory)) as sink:
        _write_all(sink, records)
    _log(directory).rename(_segment(directory, 0, 3))

    with JsonlAuditSink(_log(directory)) as plain:
        AuditTrail(plain).record_mutation({"id": "g-1"}, actor=ADMIN, outcome="granted")
        assert plain.verify().ok

    assert _sequences(_log(directory)) == [4]


@pytest.mark.unit
def test_a_write_that_fails_after_the_rename_leaves_a_log_the_same_sink_resumes(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    records = chained([make_record() for _ in range(4)])
    directory = tmp_path / "log"
    opened = JsonlAuditSink._writer
    failures = iter([True])

    def fail_once(self: JsonlAuditSink) -> IO[str]:
        if not self.path.exists() and next(failures, False):
            raise OSError("no space left on device")
        return opened(self)

    with JsonlAuditSink(_log(directory), rotate=10) as sink:
        _write_all(sink, records[:2])
        monkeypatch.setattr(JsonlAuditSink, "_writer", fail_once)
        with pytest.raises(AuditUnavailable):
            sink.write(records[2])

        # The rename happened and the record did not land: exactly the crash window.
        assert not _log(directory).exists()
        assert _segment(directory, 1, 1).is_file()
        with sink.exclusive():
            assert sink.tail_sequence() == 1
            assert sink.tail_hash() == records[1].record_hash

        _write_all(sink, records[2:])
        assert sink.verify().ok
        assert tuple(sink.query(AuditWindow())) == records


@pytest.mark.unit
def test_an_interrupted_append_is_set_aside_before_the_file_becomes_a_segment(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    records = chained([make_record() for _ in range(3)])
    directory = tmp_path / "log"
    _rotated(directory, records[:2], rotate="1GB")
    with _log(directory).open("ab") as handle:
        handle.write(b'{"record_id":"abc","timest')

    _rotated(directory, records[2:], rotate=10)

    assert _sequences(_segment(directory, 0, 1)) == [0, 1]
    assert _sequences(_log(directory)) == [2]
    assert (directory / "audit.jsonl.torn").read_bytes() == b'{"record_id":"abc","timest\n'
    assert _verify(directory).ok


@pytest.mark.unit
def test_an_interrupted_append_alone_in_the_active_file_still_resumes_from_the_segment(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """A crash during the first write after a rotation: a fragment, and no record before it."""
    records = chained([make_record() for _ in range(3)])
    directory = tmp_path / "log"
    with JsonlAuditSink(_log(directory)) as sink:
        _write_all(sink, records[:2])
    _log(directory).rename(_segment(directory, 0, 1))
    _log(directory).write_bytes(b'{"record_id":"abc","timest')

    with JsonlAuditSink(_log(directory), rotate="1GB") as resumed:
        assert resumed.tail_sequence() == 1
        resumed.write(records[2])
        assert resumed.verify().ok

    assert _sequences(_log(directory)) == [2]
    assert (directory / "audit.jsonl.torn").is_file()


@pytest.mark.unit
def test_a_newest_segment_that_does_not_end_in_a_record_stops_the_sink(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """The chain's tail is in that segment. Guessing at it would start a second chain."""
    records = chained([make_record() for _ in range(2)])
    directory = tmp_path / "log"
    with JsonlAuditSink(_log(directory)) as sink:
        _write_all(sink, records)
    _log(directory).rename(_segment(directory, 0, 1))
    with _segment(directory, 0, 1).open("ab") as handle:
        handle.write(b"not a record\n")

    with pytest.raises(ConfigurationError) as raised:
        JsonlAuditSink(_log(directory), rotate="daily")

    assert "audit.0000000000-0000000001.jsonl" in str(raised.value)


# --- more than one writer ------------------------------------------------------------------


@pytest.mark.unit
def test_two_sinks_interleaving_across_rotations_share_one_chain(tmp_path: Path) -> None:
    directory = tmp_path / "log"
    with (
        JsonlAuditSink(_log(directory), rotate=1500) as first,
        JsonlAuditSink(_log(directory), rotate=1500) as second,
    ):
        trails = [AuditTrail(first), AuditTrail(second)]
        for index in range(24):
            trails[index % 2].record_mutation({"id": f"g-{index}"}, actor=ADMIN, outcome="granted")

        assert len(first.segments()) >= 3
        assert first.segments() == second.segments()
        assert first.verify().ok
        assert [record.sequence for record in second.query(AuditWindow())] == list(range(24))


@pytest.mark.unit
def test_a_sink_follows_a_rotation_that_left_the_active_file_the_size_it_remembers(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """Size alone cannot tell the new active file from the old one.

    The first sink last saw a file of two records. The second rotates it and writes two
    more, so the path names a different file of exactly the same size — and a sink that
    compared sizes would chain its next record onto a tail two records stale.
    """
    records = chained([make_record() for _ in range(4)])
    lines = _reference(tmp_path, records)
    assert len({len(line) for line in lines}) == 1
    directory = tmp_path / "log"
    limit = 2 * len(lines[0])

    with (
        JsonlAuditSink(_log(directory), rotate=limit) as first,
        JsonlAuditSink(_log(directory), rotate=limit) as second,
    ):
        _write_all(first, records[:2])
        remembered = _log(directory).stat().st_size
        _write_all(second, records[2:])
        assert _log(directory).stat().st_size == remembered
        assert second.segments() == (_segment(directory, 0, 1),)

        with first.exclusive():
            assert first.tail_sequence() == 3
            assert first.tail_hash() == records[3].record_hash


@pytest.mark.unit
def test_a_sink_that_does_not_rotate_keeps_up_with_one_that_does(tmp_path: Path) -> None:
    """Mixed settings on one path must cost a rotation at most, never a record.

    Where the platform lets an open file be renamed the rotation happens and the plain sink
    follows it to the new file; where it does not, the rotation waits. Either way there is
    one chain with every record in it.
    """
    directory = tmp_path / "log"
    with (
        JsonlAuditSink(_log(directory)) as plain,
        JsonlAuditSink(_log(directory), rotate=1500) as rotating,
    ):
        trails = [AuditTrail(plain), AuditTrail(rotating)]
        for index in range(16):
            trails[index % 2].record_mutation({"id": f"g-{index}"}, actor=ADMIN, outcome="granted")

        assert plain.verify().ok
        assert [record.sequence for record in rotating.query(AuditWindow())] == list(range(16))


@pytest.mark.unit
def test_threads_writing_through_two_rotating_sinks_share_one_chain(tmp_path: Path) -> None:
    directory = tmp_path / "log"
    with (
        JsonlAuditSink(_log(directory), rotate=4000) as first,
        JsonlAuditSink(_log(directory), rotate=4000) as second,
    ):
        trails = [AuditTrail(first), AuditTrail(second)]

        def work(index: int) -> None:
            for n in range(20):
                trails[index % 2].record_mutation(
                    {"id": f"g-{index}-{n}"}, actor=ADMIN, outcome="granted"
                )

        threads = [threading.Thread(target=work, args=(index,)) for index in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert first.segments()
        assert first.verify().ok
        assert [record.sequence for record in first.query(AuditWindow())] == list(range(80))


_WORKER = textwrap.dedent(
    """
    import logging, sys
    from sentrykit.audit import AuditTrail
    from sentrykit.config import Settings
    from sentrykit.context import Principal
    from sentrykit.masking import Masker
    from sentrykit.stores.jsonl import JsonlAuditSink

    logging.disable(logging.CRITICAL)

    path, who, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    with JsonlAuditSink(path, rotate=6000) as sink:
        trail = AuditTrail(sink, masker=Masker.from_settings(Settings()))
        for n in range(count):
            trail.record_mutation(
                {"id": f"{who}-{n}"}, actor=Principal(id=who), outcome="granted"
            )
    """
)


@pytest.mark.unit
def test_several_processes_rotating_one_log_share_one_chain(tmp_path: Path) -> None:
    directory = tmp_path / "log"
    directory.mkdir()
    script = tmp_path / "worker.py"
    script.write_text(_WORKER, encoding="utf-8")

    workers = [
        subprocess.Popen(
            [sys.executable, str(script), str(_log(directory)), f"w{index}", "30"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for index in range(4)
    ]
    failures = [worker.communicate()[1].decode() for worker in workers if worker.wait() != 0]

    assert failures == []
    with JsonlAuditSink(_log(directory)) as sink:
        records = list(sink.query(AuditWindow()))
        assert sink.segments()
        assert sink.verify().ok
    assert [record.sequence for record in records] == list(range(120))
    assert {record.principal.id for record in records} == {"w0", "w1", "w2", "w3"}


# --- reading while it rotates --------------------------------------------------------------


@pytest.mark.unit
def test_a_read_in_progress_is_not_disturbed_by_a_rotation(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reader that has started sees a whole prefix of the chain, however the files move.

    Where an open file cannot be renamed, the reader also delays the rotation; it is then
    made by a later write, once the reader has finished.
    """
    monkeypatch.setattr("sentrykit.stores.jsonl._ROTATE_BACKOFF", 0.0)
    records = chained([make_record() for _ in range(8)])
    lines = _reference(tmp_path, records)
    directory = tmp_path / "log"

    with JsonlAuditSink(_log(directory), rotate=3 * len(lines[0])) as sink:
        _write_all(sink, records[:3])
        reading = sink.query(AuditWindow())
        seen = [next(reading).sequence]

        _write_all(sink, records[3:5])
        seen.extend(record.sequence for record in reading)
        _write_all(sink, records[5:])

        assert seen == list(range(len(seen)))
        assert len(seen) >= 3
        assert sink.segments()
        assert sink.verify().ok
        assert tuple(sink.query(AuditWindow())) == records


@pytest.mark.unit
def test_verification_never_reports_a_break_while_the_log_is_being_rotated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reader that listed the segments and then opened a rotated-away file would see a gap."""
    monkeypatch.setattr("sentrykit.stores.jsonl._ROTATE_BACKOFF", 0.0)
    directory = tmp_path / "log"
    verdicts = []

    with (
        JsonlAuditSink(_log(directory), rotate=3000) as writer,
        JsonlAuditSink(_log(directory), rotate=3000) as reader,
    ):
        trail = AuditTrail(writer)
        done = threading.Event()

        def write() -> None:
            try:
                for index in range(120):
                    trail.record_mutation({"id": f"g-{index}"}, actor=ADMIN, outcome="granted")
            finally:
                done.set()

        thread = threading.Thread(target=write)
        thread.start()
        while not done.is_set():
            verdicts.append(reader.verify())
        thread.join()
        verdicts.append(reader.verify())

        assert [verdict for verdict in verdicts if not verdict.ok] == []
        assert [record.sequence for record in reader.query(AuditWindow())] == list(range(120))


@pytest.mark.unit
def test_a_rotation_between_listing_the_segments_and_opening_the_file_is_noticed(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The race itself, made to happen: a writer rotates after the reader has listed.

    A reader that went on with the list it had would read the new active file after the
    old segments, skip the segment made in between, and report a gap nobody made.
    """
    import sentrykit.stores.jsonl as module

    records = chained([make_record() for _ in range(5)])
    directory = tmp_path / "log"
    opening = module._open_to_read
    pending = [records[3]]

    with (
        JsonlAuditSink(_log(directory), rotate=10) as writer,
        JsonlAuditSink(_log(directory), rotate="1GB") as reader,
    ):
        _write_all(writer, records[:3])

        def rotate_first(path: Path) -> IO[str] | None:
            if pending:
                writer.write(pending.pop())
            return opening(path)

        monkeypatch.setattr(module, "_open_to_read", rotate_first)

        assert reader.verify().ok
        assert [record.sequence for record in reader.query(AuditWindow())] == [0, 1, 2, 3]
        assert len(reader.segments()) == 3


@pytest.mark.unit
def test_a_log_that_rotates_under_every_attempt_to_open_it_is_an_audit_failure(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reader gives up loudly rather than read a view it could not make consistent."""
    import sentrykit.stores.jsonl as module

    monkeypatch.setattr(module, "_SNAPSHOT_ATTEMPTS", 3)
    records = iter(chained([make_record() for _ in range(8)]))
    directory = tmp_path / "log"
    opening = module._open_to_read

    with (
        JsonlAuditSink(_log(directory), rotate=10) as writer,
        JsonlAuditSink(_log(directory), rotate="1GB") as reader,
    ):
        writer.write(next(records))

        def always_rotating(path: Path) -> IO[str] | None:
            writer.write(next(records))
            return opening(path)

        monkeypatch.setattr(module, "_open_to_read", always_rotating)

        with pytest.raises(AuditUnavailable) as raised:
            list(reader.query(AuditWindow()))

    assert "rotated" in str(raised.value)


@pytest.mark.unit
def test_a_segment_deleted_under_a_read_stops_it_rather_than_being_skipped(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)

    with JsonlAuditSink(_log(directory)) as sink:
        reading = sink.query(AuditWindow())
        assert next(reading).sequence == 0
        _segment(directory, 2, 3).unlink()

        with pytest.raises(AuditUnavailable):
            list(reading)


# --- a rotation that cannot be made --------------------------------------------------------


@pytest.mark.unit
def test_a_rotation_that_would_overwrite_a_segment_is_not_made_and_the_record_still_lands(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    caplog: pytest.LogCaptureFixture,
) -> None:
    records = chained([make_record() for _ in range(3)])
    lines = _reference(tmp_path, records)
    directory = tmp_path / "log"
    _rotated(directory, records[:2], rotate="1GB")
    _segment(directory, 0, 1).write_bytes(b"already here\n")

    with caplog.at_level(logging.WARNING, logger="sentrykit.stores.jsonl"):
        _rotated(directory, records[2:], rotate=10)

    assert _segment(directory, 0, 1).read_bytes() == b"already here\n"
    assert _log(directory).read_bytes() == b"".join(lines)
    assert any("Could not rotate" in record.getMessage() for record in caplog.records)


@pytest.mark.unit
def test_a_file_whose_first_line_is_not_a_record_is_not_rotated(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A segment is named for its first record. With none to name it for, the file stays."""
    records = chained([make_record() for _ in range(2)])
    lines = _reference(tmp_path, records)
    directory = tmp_path / "log"
    directory.mkdir()
    _log(directory).write_bytes(b"not a record\n" + lines[0])

    with caplog.at_level(logging.WARNING, logger="sentrykit.stores.jsonl"):
        _rotated(directory, records[1:], rotate=10)

    assert _names(directory) == ["audit.jsonl", "audit.jsonl.lock"]
    assert _log(directory).read_bytes() == b"not a record\n" + lines[0] + lines[1]
    assert any("Could not rotate" in record.getMessage() for record in caplog.records)
    assert _verify(directory).ok is False


@pytest.mark.unit
def test_a_rotation_that_was_refused_is_made_by_a_later_write(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What a reader holding the file open does to a rename on Windows, on every platform."""
    monkeypatch.setattr("sentrykit.stores.jsonl._ROTATE_BACKOFF", 0.0)
    monkeypatch.setattr("sentrykit.stores.jsonl._SHARING_PAUSE", 0.0)
    records = chained([make_record() for _ in range(4)])
    directory = tmp_path / "log"
    rename = Path.rename
    refusing = [True]

    def held_open(self: Path, target: Path) -> Path:
        if refusing[0]:
            raise PermissionError(32, "The process cannot access the file", str(self))
        return rename(self, target)

    monkeypatch.setattr(Path, "rename", held_open)
    with JsonlAuditSink(_log(directory), rotate=10) as sink:
        _write_all(sink, records[:3])
        assert sink.segments() == ()
        assert _sequences(_log(directory)) == [0, 1, 2]

        refusing[0] = False
        sink.write(records[3])

        assert sink.segments() == (_segment(directory, 0, 2),)
        assert _sequences(_log(directory)) == [3]
        assert sink.verify().ok


@pytest.mark.unit
def test_a_refused_rotation_is_not_retried_on_every_record(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each attempt waits for the other handle; paying that per decision would be the outage."""
    monkeypatch.setattr("sentrykit.stores.jsonl._SHARING_PAUSE", 0.0)
    records = chained([make_record() for _ in range(6)])
    attempts = []

    def held_open(self: Path, target: Path) -> Path:
        attempts.append(target)
        raise PermissionError(32, "The process cannot access the file", str(self))

    monkeypatch.setattr(Path, "rename", held_open)
    with JsonlAuditSink(_log(tmp_path / "log"), rotate=10) as sink:
        sink.write(records[0])
        sink.write(records[1])
        after_first_refusal = len(attempts)
        _write_all(sink, records[2:])

        assert after_first_refusal > 0
        assert len(attempts) == after_first_refusal
        assert tuple(sink.query(AuditWindow())) == records


# --- tampering -----------------------------------------------------------------------------


@pytest.mark.unit
def test_a_segment_removed_from_the_middle_fails_verification(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 2, 3).unlink()

    whole, partial = _verify(directory), _verify(directory, whole=False)

    assert whole.ok is False
    assert partial.ok is False
    assert partial.broken_at == 4


@pytest.mark.unit
def test_the_newest_segment_removed_fails_verification(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 4, 5).unlink()

    verdict = _verify(directory, whole=False)

    assert verdict.ok is False
    assert verdict.broken_at == 6


@pytest.mark.unit
def test_two_segments_given_each_others_names_fail_verification(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    first, second, spare = _segment(directory, 0, 1), _segment(directory, 2, 3), directory / "spare"
    first.rename(spare)
    second.rename(first)
    spare.rename(second)

    verdict = _verify(directory, whole=False)

    assert verdict.ok is False
    assert verdict.reason is not None
    assert "audit.0000000000-0000000001.jsonl" in verdict.reason


@pytest.mark.unit
@pytest.mark.parametrize(
    ("renamed_to", "why"),
    [
        ((2, 4), "a range it does not end at"),
        ((3, 3), "a range it does not begin at"),
        ((7, 8), "a place later in the order"),
    ],
)
def test_a_segment_renamed_to_another_range_fails_verification(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
    renamed_to: tuple[int, int],
    why: str,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 2, 3).rename(_segment(directory, *renamed_to))

    assert _verify(directory).ok is False, why
    assert _verify(directory, whole=False).ok is False, why


@pytest.mark.unit
def test_a_segment_renamed_out_of_the_pattern_is_missing_records(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 2, 3).rename(directory / "audit.old.jsonl")

    assert _verify(directory, whole=False).ok is False


@pytest.mark.unit
def test_a_record_edited_inside_an_old_segment_is_reported_at_that_record(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    segment = _segment(directory, 2, 3)
    lines = segment.read_bytes().decode("utf-8").splitlines()
    edited = json.loads(lines[1])
    edited["reason"] = "somebody rewrote this after the fact"
    lines[1] = json.dumps(edited)
    segment.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))

    verdict = _verify(directory)

    assert verdict.ok is False
    assert verdict.broken_at == 3


@pytest.mark.unit
def test_a_record_removed_from_the_end_of_a_segment_fails_verification(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    segment = _segment(directory, 4, 5)
    segment.write_bytes(segment.read_bytes().splitlines(keepends=True)[0])

    verdict = _verify(directory)

    assert verdict.ok is False
    assert verdict.broken_at == 5


@pytest.mark.unit
def test_an_emptied_segment_fails_verification(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 0, 1).write_bytes(b"")

    whole, partial = _verify(directory), _verify(directory, whole=False)

    assert whole.ok is False
    assert partial.ok is False
    assert partial.broken_at == 0


@pytest.mark.unit
def test_a_line_that_is_not_a_record_in_a_segment_fails_verification_and_stops_a_query(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """Only the active file can end in an append still in flight. A segment is finished."""
    directory, _ = _three_segments(tmp_path, make_record, chained)
    with _segment(directory, 2, 3).open("ab") as handle:
        handle.write(b'{"record_id":"abc","timest')

    with JsonlAuditSink(_log(directory)) as sink:
        verdict = sink.verify()
        with pytest.raises(AuditUnavailable):
            list(sink.query(AuditWindow()))

    assert verdict.ok is False
    assert verdict.broken_at == 4
    assert verdict.reason is not None
    assert "audit.0000000002-0000000003.jsonl" in verdict.reason


@pytest.mark.unit
def test_a_segment_copied_under_a_second_name_fails_verification(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 2, 2).write_bytes(
        _segment(directory, 2, 3).read_bytes().splitlines(keepends=True)[0]
    )

    assert _verify(directory).ok is False


# --- retention -----------------------------------------------------------------------------


@pytest.mark.unit
def test_an_untrimmed_log_is_anchored_at_the_genesis_hash(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)

    with JsonlAuditSink(_log(directory)) as sink:
        assert sink.anchor() == ChainAnchor(sequence=0, prev_hash=GENESIS_HASH)


@pytest.mark.unit
def test_an_empty_log_has_no_anchor(tmp_path: Path) -> None:
    with JsonlAuditSink(_log(tmp_path)) as sink:
        assert sink.anchor() is None


@pytest.mark.unit
def test_deleting_the_oldest_segments_fails_whole_verification_and_passes_the_rest(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, records = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 0, 1).unlink()
    _segment(directory, 2, 3).unlink()

    with JsonlAuditSink(_log(directory)) as sink:
        whole = sink.verify()
        remaining = sink.verify(whole=False)
        anchor = sink.anchor()
        survivors = tuple(sink.query(AuditWindow()))

    assert whole.ok is False
    assert whole.broken_at == 4
    assert remaining.ok, remaining.reason
    # What an operator keeps: the oldest surviving record links to the last one deleted.
    assert anchor == ChainAnchor(sequence=4, prev_hash=records[3].record_hash)
    assert survivors == records[4:]


@pytest.mark.unit
def test_a_later_deletion_moves_the_anchor_an_operator_kept(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """Retention and tampering leave the same files; the anchor kept outside tells them apart."""
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 0, 1).unlink()
    with JsonlAuditSink(_log(directory)) as sink:
        kept = sink.anchor()

    _segment(directory, 2, 3).unlink()

    with JsonlAuditSink(_log(directory)) as sink:
        assert sink.verify(whole=False).ok
        assert sink.anchor() != kept


@pytest.mark.unit
def test_a_trimmed_log_goes_on_being_written_and_rotated(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 0, 1).unlink()

    with JsonlAuditSink(_log(directory), rotate=10) as sink:
        trail = AuditTrail(sink)
        trail.record_mutation({"id": "g-1"}, actor=ADMIN, outcome="granted")
        trail.record_mutation({"id": "g-2"}, actor=ADMIN, outcome="granted")

        assert sink.verify(whole=False).ok
        assert [record.sequence for record in sink.query(AuditWindow())] == [2, 3, 4, 5, 6, 7, 8]


@pytest.mark.unit
def test_an_anchor_that_cannot_be_read_is_an_audit_failure(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    directory, _ = _three_segments(tmp_path, make_record, chained)
    _segment(directory, 0, 1).write_bytes(b"not a record\n")

    with JsonlAuditSink(_log(directory)) as sink, pytest.raises(AuditUnavailable):
        sink.anchor()


# --- the report ----------------------------------------------------------------------------


@pytest.mark.unit
def test_a_report_window_spanning_segments_sees_every_record(
    tmp_path: Path,
    make_record: RecordFactory,
    chained: ChainBuilder,
) -> None:
    """``audit-report`` reads through ``query``, with whatever DSN the operator gives it."""
    days = [MONDAY_NOON, MONDAY_LAST_SECOND, TUESDAY_MIDNIGHT, TUESDAY_MORNING, THURSDAY, THURSDAY]
    records = chained(
        [
            make_record(timestamp=moment, decision="deny", outcome="denied")
            if index % 2
            else make_record(timestamp=moment)
            for index, moment in enumerate(days)
        ]
    )
    directory = tmp_path / "log"
    _rotated(directory, records, rotate="daily")
    assert len(_names(directory)) == 4
    window = AuditWindow(start=MONDAY_LAST_SECOND, end=THURSDAY + timedelta(hours=1))

    reader = build_audit_sink(f"jsonl://{_log(directory).as_posix()}")
    assert isinstance(reader, JsonlAuditSink)
    try:
        report = build_report(reader.query(window), window=window, sink=reader.name)
    finally:
        reader.close()

    assert report.total == 5
    assert report.allowed == 2
    assert report.denied == 3
    assert report.verified == 5
    assert report.chain is not None
    assert report.chain.ok
