"""A limit on how fast an anonymous caller can make the audit log grow.

``audit_unauthenticated`` writes a record for every call refused for having no principal, and
whoever sends such calls chooses how many there are. ``audit_unauthenticated_limit`` bounds
the records one trail writes for one action in any sixty seconds. What it leaves unwritten it
counts, and the count is carried, inside the hash, on the next record that lands — so a limit
cannot make a flood look like a trickle.

No test here sleeps: the trail is handed a clock the test moves by hand.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from pathlib import Path

import pytest

from sentrykit.audit import GENESIS_HASH, AuditTrail, AuthzAuditRecord, verify_chain
from sentrykit.config import Settings, configure, get_settings, override_action
from sentrykit.context import Principal, principal_context
from sentrykit.decorator import protect
from sentrykit.engine import Governor, set_governor
from sentrykit.errors import AuditUnavailable, ConfigurationError, NoContext
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow, PolicyBundle
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.memory import InMemoryAuditSink
from sentrykit.stores.sqlite import SqliteAuditSink

POLICIES = '@id("anyone") permit (principal, action, resource);'

ALICE = Principal(id="alice")


@protect(action="desk.act")
def act(n: int = 0) -> dict[str, object]:
    return {"n": n}


@protect(action="desk.other")
def other(n: int = 0) -> dict[str, object]:
    return {"n": n}


class Clock:
    """A monotonic clock that only moves when a test moves it."""

    def __init__(self) -> None:
        self.now = 5_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Flaky(InMemoryAuditSink):
    """A sink that refuses every record while it is down."""

    down = False

    def write(self, record: AuthzAuditRecord) -> None:
        if self.down:
            raise AuditUnavailable(self.name, "disk full")
        super().write(record)


def _install(sink: object, **settings: object) -> Clock:
    """Wire a governor that records calls with no principal, on a clock the test holds."""
    held = Clock()
    bundle = PolicyBundle.from_text(POLICIES)
    base = Settings(**{"audit_unauthenticated": True, **settings})  # type: ignore[arg-type]
    set_governor(
        Governor(
            bundle.engine(),
            base,
            bundle=bundle,
            audit=AuditTrail(
                sink,  # type: ignore[arg-type]
                masker=Masker(default="redact"),
                strict=base.fail_mode == "closed",
                clock=held,
            ),
        )
    )
    return held


def _refused(fn: Callable[..., object] = act, times: int = 1) -> NoContext:
    for _ in range(times):
        with pytest.raises(NoContext) as caught:
            fn()
    return caught.value


def _allowed(fn: Callable[..., object] = act) -> None:
    with principal_context(ALICE):
        fn()


# --- no limit by default -----------------------------------------------------------------


def test_the_default_is_no_limit() -> None:
    assert Settings().audit_unauthenticated_limit is None
    assert get_settings().audit_unauthenticated_limit is None


def test_with_no_limit_every_such_call_is_written_and_no_record_has_the_new_key() -> None:
    sink = InMemoryAuditSink()
    _install(sink)

    _refused(times=50)
    _allowed()

    assert len(sink.records) == 51
    for record in sink.records:
        assert record.limited_since_last_write == 0
        assert "limited_since_last_write" not in record.payload()
        assert "limited_since_last_write" not in record.model_dump(mode="json")


def test_a_limit_does_nothing_where_such_calls_are_not_recorded_at_all() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=False, audit_unauthenticated_limit=1)

    _refused(times=5)
    _allowed()

    (record,) = sink.records
    assert record.outcome == "allowed"
    assert "limited_since_last_write" not in record.payload()


# --- the limit ---------------------------------------------------------------------------


def test_no_more_than_the_limit_is_written_inside_one_minute() -> None:
    sink = InMemoryAuditSink()
    clock = _install(sink, audit_unauthenticated_limit=3)

    for _ in range(10):
        _refused()
        clock.advance(1)

    assert len(sink.records) == 3
    assert {record.outcome for record in sink.records} == {"unauthenticated"}


def test_a_call_over_the_limit_is_refused_exactly_as_one_under_it() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated_limit=1)

    under = _refused()
    over = _refused()

    assert type(over) is type(under)
    assert str(over) == str(under)
    assert over.audit_failure is None
    assert len(sink.records) == 1


def test_the_records_not_written_are_counted_on_the_next_record_of_any_kind() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated_limit=3)

    _refused(times=5)
    _allowed()
    _allowed()

    *written, carrier, after = sink.records
    assert len(written) == 3
    assert [record.limited_since_last_write for record in written] == [0, 0, 0]
    assert carrier.outcome == "allowed"
    assert carrier.limited_since_last_write == 2
    assert carrier.payload()["limited_since_last_write"] == 2
    assert after.limited_since_last_write == 0
    assert "limited_since_last_write" not in after.payload()


def test_the_window_is_the_sixty_seconds_ending_now() -> None:
    sink = InMemoryAuditSink()
    clock = _install(sink, audit_unauthenticated_limit=2)

    _refused()  # at 0
    clock.advance(30)
    _refused()  # at 30
    clock.advance(29)
    _refused()  # at 59: both earlier records are still inside the minute
    assert len(sink.records) == 2

    clock.advance(1)
    _refused()  # at 60: the first has left the minute, the second has not
    assert len(sink.records) == 3
    _refused()
    assert len(sink.records) == 3

    clock.advance(30)
    _refused()  # at 90: the second has left too
    assert len(sink.records) == 4
    assert sink.records[2].limited_since_last_write == 1
    assert sink.records[3].limited_since_last_write == 1


def test_a_quiet_minute_restores_the_whole_limit() -> None:
    sink = InMemoryAuditSink()
    clock = _install(sink, audit_unauthenticated_limit=2)

    _refused(times=6)
    clock.advance(60)
    _refused(times=6)

    assert len(sink.records) == 4
    assert sink.records[2].limited_since_last_write == 4
    _allowed()
    assert sink.records[-1].limited_since_last_write == 4


def test_each_action_has_a_limit_of_its_own() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated_limit=2)

    _refused(act, times=5)
    _refused(other, times=5)

    assert [record.action for record in sink.records] == [
        'Action::"desk.act"',
        'Action::"desk.act"',
        'Action::"desk.other"',
        'Action::"desk.other"',
    ]
    # Three for the first action, admitted by the first record of the second.
    assert sink.records[2].limited_since_last_write == 3


def test_a_limit_is_set_for_one_action_and_the_rest_stay_unlimited() -> None:
    sink = InMemoryAuditSink()
    _install(sink)
    override_action("desk.act", audit_unauthenticated_limit=1)

    _refused(act, times=4)
    _refused(other, times=4)

    actions = [record.action for record in sink.records]
    assert actions.count('Action::"desk.act"') == 1
    assert actions.count('Action::"desk.other"') == 4


def test_a_limit_is_lifted_for_one_action_and_the_rest_stay_limited() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated_limit=1)
    override_action('Action::"desk.act"', audit_unauthenticated_limit=None)

    _refused(act, times=4)
    _refused(other, times=4)

    actions = [record.action for record in sink.records]
    assert actions.count('Action::"desk.act"') == 4
    assert actions.count('Action::"desk.other"') == 1


def test_a_record_a_scope_of_none_leaves_out_is_skipped_and_not_limited() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated_limit=1)
    override_action("desk.act", audit_scope="none")

    _refused(act, times=5)
    _refused(other)

    (record,) = sink.records
    assert record.skipped_since_last_write == 5
    assert record.limited_since_last_write == 0


def test_the_trail_says_so_once_when_a_limit_starts_to_apply(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = InMemoryAuditSink()
    clock = _install(sink, audit_unauthenticated_limit=1)

    with caplog.at_level(logging.WARNING, logger="sentrykit.audit"):
        _refused(times=20)
        first = [entry for entry in caplog.records if entry.levelno == logging.WARNING]
        clock.advance(60)
        _refused(times=20)
        second = [entry for entry in caplog.records if entry.levelno == logging.WARNING]

    assert len(first) == 1
    assert first[0].action == 'Action::"desk.act"'  # type: ignore[attr-defined]
    assert len(second) == 2


def test_the_trail_itself_returns_nothing_for_a_record_over_the_limit() -> None:
    sink = InMemoryAuditSink()
    trail = AuditTrail(sink, clock=Clock())
    action = 'Action::"desk.act"'

    first = trail.record_unauthenticated(action=action, limit=1)
    second = trail.record_unauthenticated(action=action, limit=1)
    unlimited = trail.record_unauthenticated(action=action)

    assert first is not None
    assert second is None
    assert unlimited is not None
    assert unlimited.limited_since_last_write == 1
    assert sink.records == (first, unlimited)


def test_a_trail_built_without_a_clock_reads_the_monotonic_one() -> None:
    sink = InMemoryAuditSink()
    trail = AuditTrail(sink)

    written = [trail.record_unauthenticated(action='Action::"desk.act"', limit=2) for _ in range(5)]

    assert [record is not None for record in written] == [True, True, False, False, False]


# --- a limit that is not a positive count is a configuration error -----------------------


@pytest.mark.parametrize("value", [0, -1, -60, "0", "-5", 0.0, 0.5])
def test_zero_or_less_is_refused_and_the_error_says_what_to_do_instead(value: object) -> None:
    with pytest.raises(ConfigurationError) as configured:
        configure(audit_unauthenticated_limit=value)  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError) as overridden:
        override_action("desk.act", audit_unauthenticated_limit=value)  # type: ignore[arg-type]

    for caught in (configured, overridden):
        message = str(caught.value)
        assert "audit_unauthenticated_limit" in message
        assert "turn audit_unauthenticated off" in message


@pytest.mark.parametrize("value", [True, False, "many", "", 2.5, [3]])
def test_a_value_that_is_not_a_whole_number_is_refused(value: object) -> None:
    with pytest.raises(ConfigurationError, match="audit_unauthenticated_limit"):
        configure(audit_unauthenticated_limit=value)  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError, match="audit_unauthenticated_limit"):
        override_action("desk.act", audit_unauthenticated_limit=value)  # type: ignore[arg-type]


def test_a_misspelled_setting_name_is_refused_when_it_is_registered() -> None:
    with pytest.raises(ConfigurationError, match="audit_unauthenticated_limits"):
        override_action("desk.act", audit_unauthenticated_limits=5)  # type: ignore[call-arg]


def test_it_is_read_from_the_environment_as_a_number(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_UNAUTHENTICATED_LIMIT", "120")

    assert Settings().audit_unauthenticated_limit == 120
    assert configure().audit_unauthenticated_limit == 120


@pytest.mark.parametrize("value", ["0", "-1", "none", ""])
def test_a_limit_the_environment_gets_wrong_is_an_error(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_UNAUTHENTICATED_LIMIT", value)

    with pytest.raises(ConfigurationError, match="audit_unauthenticated_limit"):
        configure()


def test_an_explicit_none_lifts_a_limit_the_environment_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_UNAUTHENTICATED_LIMIT", "5")

    assert configure(audit_unauthenticated_limit=None).audit_unauthenticated_limit is None


# --- the count is evidence ---------------------------------------------------------------


def _a_carrying_record() -> tuple[AuthzAuditRecord, AuthzAuditRecord]:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated_limit=1)
    _refused(times=4)
    _allowed()
    clean, carrier = sink.records
    return clean, carrier


def test_the_count_is_inside_the_hash_of_the_record_that_carries_it() -> None:
    clean, carrier = _a_carrying_record()

    assert carrier.limited_since_last_write == 3
    assert carrier.verify() is True
    assert verify_chain([clean, carrier], whole=True).ok is True


@pytest.mark.parametrize("forged", [0, 1, 2, 4, 300])
def test_forging_the_count_breaks_the_record(forged: int) -> None:
    clean, carrier = _a_carrying_record()

    edited = carrier.model_copy(update={"limited_since_last_write": forged})

    assert edited.verify() is False
    verdict = verify_chain([clean, edited], whole=True)
    assert verdict.ok is False
    assert verdict.broken_at == carrier.sequence


def test_forging_a_count_onto_a_record_that_carried_none_breaks_it_too() -> None:
    clean, _ = _a_carrying_record()

    assert clean.verify() is True
    assert clean.model_copy(update={"limited_since_last_write": 1}).verify() is False


def test_chaining_a_record_puts_the_count_in_the_payload_only_when_there_is_one(
    make_record: Callable[..., AuthzAuditRecord],
) -> None:
    record = make_record()

    without = record.chained(prev_hash=GENESIS_HASH, sequence=0)
    carrying = record.chained(prev_hash=GENESIS_HASH, sequence=0, limited_since_last_write=7)

    assert "limited_since_last_write" not in without.payload()
    assert carrying.payload()["limited_since_last_write"] == 7
    assert carrying.limited_since_last_write == 7
    assert carrying.record_hash != without.record_hash
    assert without.verify() is True
    assert carrying.verify() is True


# --- when the sink is down ---------------------------------------------------------------


def test_a_record_the_sink_refused_still_counts_against_the_limit() -> None:
    sink = Flaky()
    _install(sink, audit_unauthenticated_limit=1)

    sink.down = True
    refusal = _refused()
    sink.down = False
    _refused()
    _allowed()

    (record,) = sink.records
    assert isinstance(refusal.audit_failure, AuditUnavailable)
    assert record.outcome == "allowed"
    assert record.dropped_since_last_write == 1
    assert record.limited_since_last_write == 1


def test_a_count_whose_carrying_write_failed_is_carried_by_the_next_one_that_lands() -> None:
    sink = Flaky()
    _install(sink, audit_unauthenticated_limit=1, fail_mode="open")

    _refused(times=3)  # one written, two limited
    sink.down = True
    _allowed()  # would have carried the two; the sink refuses it
    _refused()  # limited as well
    sink.down = False
    _allowed()

    first, carrier = sink.records
    assert first.limited_since_last_write == 0
    assert carrier.limited_since_last_write == 3
    assert carrier.dropped_since_last_write == 1
    assert verify_chain(sink.records, whole=True).ok is True


# --- the chain and the sinks -------------------------------------------------------------


def _a_limited_run(clock: Clock) -> None:
    _refused(times=4)
    _allowed()
    clock.advance(60)
    _refused(other, times=3)
    _refused(act, times=3)
    _allowed(other)


EXPECTED_LIMITED = [0, 0, 2, 0, 0, 1, 0, 1]
"""Per record: two written, then the allow carrying the two that were not; a minute later two
written for each action, the first record of the second action carrying the one the first
action lost, and the closing allow carrying the one the second lost."""


def test_a_limited_log_verifies_end_to_end_in_memory() -> None:
    sink = InMemoryAuditSink()
    clock = _install(sink, audit_unauthenticated_limit=2)

    _a_limited_run(clock)

    assert [record.limited_since_last_write for record in sink.records] == EXPECTED_LIMITED
    assert [record.sequence for record in sink.records] == list(range(8))
    assert verify_chain(sink.records, whole=True).ok is True


def test_the_count_survives_a_round_trip_through_a_jsonl_log(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        clock = _install(sink, audit_unauthenticated_limit=2)
        _a_limited_run(clock)

    with JsonlAuditSink(path) as sink:
        records = list(sink.query(AuditWindow()))
        verdict = sink.verify()

    assert verdict.ok is True
    assert [record.limited_since_last_write for record in records] == EXPECTED_LIMITED
    lines = path.read_text(encoding="utf-8").splitlines()
    assert ['"limited_since_last_write"' in line for line in lines] == [
        bool(count) for count in EXPECTED_LIMITED
    ]


def test_the_count_survives_a_round_trip_through_a_sqlite_log(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path) as sink:
        clock = _install(sink, audit_unauthenticated_limit=2)
        _a_limited_run(clock)

    with SqliteAuditSink(path) as sink:
        records = list(sink.query(AuditWindow()))
        verdict = sink.verify()

    assert verdict.ok is True
    assert [record.limited_since_last_write for record in records] == EXPECTED_LIMITED
    assert all(record.verify() for record in records)
    assert sum(record.limited_since_last_write for record in records) == 4


# --- threads -----------------------------------------------------------------------------


def test_threads_refused_at_once_write_the_limit_and_count_the_rest() -> None:
    threads, rounds, limit = 8, 50, 10
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated_limit=limit)
    failures: list[BaseException] = []
    start = threading.Barrier(threads)

    def worker() -> None:
        try:
            start.wait()
            for _ in range(rounds):
                with pytest.raises(NoContext):
                    act()
        except BaseException as exc:  # reported below, on the main thread
            failures.append(exc)

    running = [threading.Thread(target=worker) for _ in range(threads)]
    for thread in running:
        thread.start()
    for thread in running:
        thread.join()
    _allowed()

    assert failures == []
    refusals = [record for record in sink.records if record.outcome == "unauthenticated"]
    assert len(refusals) == limit
    counted = sum(record.limited_since_last_write for record in sink.records)
    assert counted == threads * rounds - limit
    assert verify_chain(sink.records, whole=True).ok is True
