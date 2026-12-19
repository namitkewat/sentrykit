"""The two counter stores that ship, held to the one contract.

A counter store keeps one number per budget, per subject, per window, and owes exactly one
thing: a charge reads, compares and writes as a single step, so that two callers racing for
the last unit of a budget are not both told it was theirs. The first half of this file asks
both backends the same questions. The second is the reason the SQLite one exists: several
threads and several *processes* charge one database, against a limit of ``M``, and exactly
``M`` charges are applied.

The in-memory store is asked the thread question too, and not the process one. It counts
inside one process by construction, which is what its documentation says and what the last
test here shows.
"""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import textwrap
import threading
from collections.abc import Callable, Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from sentrykit.budgets import BudgetCharge, ChargeResult
from sentrykit.errors import ConfigurationError, CounterUnavailable
from sentrykit.registry import (
    ENTRY_POINT_GROUPS,
    build_counter_store,
    parse_dsn,
    register_counter_store,
    registrations,
)
from sentrykit.stores import CounterStore as ExportedProtocol
from sentrykit.stores import InMemoryCounterStore as LazilyExported
from sentrykit.stores.base import CounterStore, SupportsClose
from sentrykit.stores.memory import InMemoryCounterStore
from sentrykit.stores.sqlite import SCHEMA_VERSION, SqliteAuditSink, SqliteCounterStore

pytestmark = pytest.mark.unit

NOON = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
DAY = 86400
TODAY = int(datetime(2026, 12, 19, tzinfo=UTC).timestamp())

Factory = Callable[[], CounterStore]


def line(
    amount: int | str = 1,
    *,
    key: str = "refunds-daily",
    subject: str = 'User::"alice"',
    limit: int | str = 10,
    start: int = TODAY,
    seconds: int = DAY,
) -> BudgetCharge:
    """One charge line, as the engine would build it."""
    return BudgetCharge(
        key=key,
        subject=subject,
        window_start=start,
        window_seconds=seconds,
        limit=Decimal(str(limit)),
        amount=Decimal(str(amount)),
    )


@pytest.fixture(params=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[CounterStore]:
    """Each shipped counter store in turn, empty."""
    if request.param == "memory":
        yield InMemoryCounterStore()
        return
    with SqliteCounterStore(tmp_path / "counters.db") as opened:
        yield opened


# --- the contract, asked of both ----------------------------------------------------------


def test_each_store_satisfies_the_protocol(store: CounterStore) -> None:
    assert isinstance(store, CounterStore)
    assert store.name in ("memory", "sqlite")


def test_a_window_nothing_was_spent_in_reads_as_zero(store: CounterStore) -> None:
    assert store.usage([line(), line(key="other")]) == (Decimal(0), Decimal(0))


def test_a_charge_that_fits_is_applied_and_reports_the_usage_after_it(
    store: CounterStore,
) -> None:
    assert store.charge([line(4)], now=NOON) == ChargeResult(True, (Decimal(4),))
    assert store.charge([line(6)], now=NOON) == ChargeResult(True, (Decimal(10),))
    assert store.usage([line()]) == (Decimal(10),)


def test_a_charge_that_does_not_fit_is_refused_and_reports_the_usage_as_it_stood(
    store: CounterStore,
) -> None:
    store.charge([line(7)], now=NOON)

    assert store.charge([line(4)], now=NOON) == ChargeResult(False, (Decimal(7),))
    assert store.usage([line()]) == (Decimal(7),)


def test_several_budgets_are_charged_together_or_not_at_all(store: CounterStore) -> None:
    roomy = line(5, key="roomy", limit=100)
    tight = line(5, key="tight", limit=8)

    assert store.charge([roomy, tight], now=NOON).charged
    refused = store.charge([roomy, tight], now=NOON)

    assert refused == ChargeResult(False, (Decimal(5), Decimal(5)))
    assert store.usage([roomy, tight]) == (Decimal(5), Decimal(5)), "the roomy one was not spent"


def test_the_order_of_the_lines_does_not_decide_what_is_spent(store: CounterStore) -> None:
    roomy = line(5, key="roomy", limit=100)
    tight = line(5, key="tight", limit=3)

    assert not store.charge([tight, roomy], now=NOON).charged
    assert not store.charge([roomy, tight], now=NOON).charged
    assert store.usage([roomy, tight]) == (Decimal(0), Decimal(0))


def test_two_lines_against_one_counter_add_up(store: CounterStore) -> None:
    assert not store.charge([line(6), line(6)], now=NOON).charged
    assert store.usage([line()]) == (Decimal(0),)
    assert store.charge([line(5), line(5)], now=NOON) == ChargeResult(
        True, (Decimal(10), Decimal(10))
    )


def test_counters_are_kept_apart_by_budget_subject_and_window(store: CounterStore) -> None:
    alice = line(10)
    bob = line(10, subject='User::"bob"')
    other = line(10, key="other")
    tomorrow = line(10, start=TODAY + DAY)

    for each in (alice, bob, other, tomorrow):
        assert store.charge([each], now=NOON).charged
    for each in (alice, bob, other, tomorrow):
        assert not store.charge([each], now=NOON).charged


def test_a_sum_of_decimals_is_exact_at_the_limit(store: CounterStore) -> None:
    for _ in range(3):
        assert store.charge([line("0.1", limit="0.3")], now=NOON).charged

    assert store.usage([line(limit="0.3")]) == (Decimal("0.3"),)
    assert not store.charge([line("0.0000001", limit="0.3")], now=NOON).charged


def test_a_charge_of_nothing_is_applied_and_changes_nothing(store: CounterStore) -> None:
    store.charge([line(10)], now=NOON)

    assert store.charge([line(0)], now=NOON) == ChargeResult(True, (Decimal(10),))


def test_a_window_that_has_ended_is_dropped_when_a_later_charge_is_applied(
    store: CounterStore,
) -> None:
    yesterday = line(10, start=TODAY - DAY)
    store.charge([yesterday], now=NOON - timedelta(days=1))
    assert store.usage([yesterday]) == (Decimal(10),)

    store.charge([line(1)], now=NOON)

    assert store.usage([yesterday]) == (Decimal(0),)
    assert store.usage([line()]) == (Decimal(1),)


def test_a_window_still_open_survives_another_windows_end(store: CounterStore) -> None:
    hourly = line(1, key="hourly", start=int(NOON.timestamp()), seconds=3600)
    daily = line(1, key="daily")
    store.charge([hourly, daily], now=NOON)

    store.charge([line(1, key="daily")], now=NOON + timedelta(hours=2))

    assert store.usage([hourly]) == (Decimal(0),)
    assert store.usage([daily]) == (Decimal(2),)


def test_a_naive_clock_is_read_as_utc(store: CounterStore) -> None:
    store.charge([line(10, start=TODAY - DAY)], now=(NOON - timedelta(days=1)).replace(tzinfo=None))
    store.charge([line(1)], now=NOON.replace(tzinfo=None))

    assert store.usage([line(start=TODAY - DAY)]) == (Decimal(0),)


def test_many_threads_charging_a_limit_of_m_apply_exactly_m(store: CounterStore) -> None:
    limit, threads, each = 25, 8, 10
    applied: list[bool] = []
    barrier = threading.Barrier(threads)

    def work() -> None:
        barrier.wait()
        for _ in range(each):
            applied.append(store.charge([line(1, limit=limit)], now=NOON).charged)

    workers = [threading.Thread(target=work) for _ in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()

    assert len(applied) == threads * each
    assert applied.count(True) == limit
    assert store.usage([line(limit=limit)]) == (Decimal(limit),)


# --- the in-memory store ------------------------------------------------------------------


def test_the_memory_store_can_be_reset_between_two_cases() -> None:
    store = InMemoryCounterStore()
    store.charge([line(10)], now=NOON)

    store.reset()

    assert store.usage([line()]) == (Decimal(0),)
    assert store.charge([line(10)], now=NOON).charged


def test_two_memory_stores_share_nothing() -> None:
    # Which is what a second worker process holds: its own. Each allows the budget in full.
    first, second = InMemoryCounterStore(), InMemoryCounterStore()

    assert first.charge([line(10)], now=NOON).charged
    assert second.charge([line(10)], now=NOON).charged


def test_the_memory_dsn_builds_a_separate_store_each_time(clean_registry: None) -> None:
    register_counter_store("memory")(InMemoryCounterStore)

    first = build_counter_store("memory://")
    second = build_counter_store("memory://rates")

    assert isinstance(first, InMemoryCounterStore) and isinstance(second, InMemoryCounterStore)
    assert first is not second
    assert (first.name, second.name) == ("memory", "rates")


# --- the SQLite store ---------------------------------------------------------------------


def rows(path: Path) -> list[tuple[str, str, int, int, str]]:
    """Read the counter table through an ordinary connection."""
    with closing(sqlite3.connect(path)) as connection:
        return list(
            connection.execute(
                "SELECT budget, subject, window_start, window_end, used FROM budget_counters "
                "ORDER BY budget, subject, window_start"
            )
        )


def test_a_charge_survives_closing_and_reopening_the_database(tmp_path: Path) -> None:
    path = tmp_path / "counters.db"
    with SqliteCounterStore(path) as first:
        first.charge([line(7)], now=NOON)

    with SqliteCounterStore(path) as second:
        assert second.usage([line()]) == (Decimal(7),)
        assert not second.charge([line(4)], now=NOON).charged


def test_two_stores_over_one_database_share_one_count(tmp_path: Path) -> None:
    path = tmp_path / "counters.db"
    with SqliteCounterStore(path) as first, SqliteCounterStore(path) as second:
        assert first.charge([line(6)], now=NOON).charged
        assert second.charge([line(4)], now=NOON).charged
        assert not first.charge([line(1)], now=NOON).charged
        assert second.usage([line()]) == (Decimal(10),)


def test_usage_is_stored_as_the_digits_that_were_summed(tmp_path: Path) -> None:
    path = tmp_path / "counters.db"
    with SqliteCounterStore(path) as store:
        store.charge([line("0.10", limit=1)], now=NOON)
        store.charge([line("0.20", limit=1)], now=NOON)

    assert rows(path) == [("refunds-daily", 'User::"alice"', TODAY, TODAY + DAY, "0.30")]


def test_expired_windows_are_deleted_and_open_ones_kept(tmp_path: Path) -> None:
    path = tmp_path / "counters.db"
    with SqliteCounterStore(path) as store:
        for days_ago in (3, 2, 1):
            store.charge(
                [line(1, start=TODAY - days_ago * DAY, subject=f"old-{days_ago}")],
                now=NOON - timedelta(days=days_ago, hours=13),
            )
        store.charge([line(1)], now=NOON)

    assert [(subject, start) for _, subject, start, _, _ in rows(path)] == [
        ('User::"alice"', TODAY)
    ]


def test_a_refused_charge_writes_nothing_and_deletes_nothing(tmp_path: Path) -> None:
    path = tmp_path / "counters.db"
    with SqliteCounterStore(path) as store:
        store.charge([line(10, start=TODAY - DAY)], now=NOON - timedelta(days=1))
        before = rows(path)

        assert not store.charge([line(11)], now=NOON).charged

    assert rows(path) == before


def test_the_counter_table_shares_a_database_with_the_audit_sink(tmp_path: Path) -> None:
    path = tmp_path / "sentrykit.db"
    with SqliteAuditSink(path) as sink, SqliteCounterStore(path) as store:
        assert store.charge([line(1)], now=NOON).charged
        assert sink.verify().ok

    with closing(sqlite3.connect(path)) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
        version = connection.execute("PRAGMA user_version").fetchone()[0]
    assert {"audit_records", "budget_counters"} <= tables
    assert version == SCHEMA_VERSION


def test_a_closed_store_refuses_to_charge_and_to_read(tmp_path: Path) -> None:
    store = SqliteCounterStore(tmp_path / "counters.db")
    store.close()
    store.close()  # idempotent

    with pytest.raises(CounterUnavailable, match="is closed"):
        store.charge([line(1)], now=NOON)
    with pytest.raises(CounterUnavailable, match="is closed"):
        store.usage([line()])
    assert isinstance(store, SupportsClose)


def test_a_store_opened_in_another_process_refuses_to_charge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with SqliteCounterStore(tmp_path / "counters.db") as store:
        monkeypatch.setattr("sentrykit.stores.sqlite.os.getpid", lambda: -1)

        with pytest.raises(CounterUnavailable, match="another process"):
            store.charge([line(1)], now=NOON)
        monkeypatch.undo()


def test_a_usage_that_is_not_a_number_is_a_failure_and_never_zero(tmp_path: Path) -> None:
    path = tmp_path / "counters.db"
    with SqliteCounterStore(path) as store:
        store.charge([line(9)], now=NOON)
        with closing(sqlite3.connect(path)) as editor, editor:
            editor.execute("UPDATE budget_counters SET used = 'plenty'")

        with pytest.raises(CounterUnavailable, match="not a number"):
            store.usage([line()])
        with pytest.raises(CounterUnavailable, match="not a number"):
            store.charge([line(1)], now=NOON)
        # The failed charge left no transaction open behind it.
        with closing(sqlite3.connect(path)) as editor, editor:
            editor.execute("UPDATE budget_counters SET used = '9'")
        assert store.charge([line(1)], now=NOON) == ChargeResult(True, (Decimal(10),))


def test_a_writer_held_out_past_the_timeout_is_a_failure(tmp_path: Path) -> None:
    path = tmp_path / "counters.db"
    with SqliteCounterStore(path, timeout=0) as store:
        blocker = sqlite3.connect(path, isolation_level=None)
        blocker.execute("BEGIN IMMEDIATE")
        try:
            with pytest.raises(CounterUnavailable):
                store.charge([line(1)], now=NOON)
        finally:
            blocker.execute("ROLLBACK")
            blocker.close()

        assert store.charge([line(1)], now=NOON).charged


def test_the_sqlite_store_refuses_a_database_that_lives_in_memory() -> None:
    with pytest.raises(ConfigurationError, match=":memory:"):
        SqliteCounterStore(":memory:")


def test_the_sqlite_store_refuses_a_file_that_is_not_a_database(tmp_path: Path) -> None:
    path = tmp_path / "counters.db"
    path.write_text("this is not a database, it is a sentence", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="counter store 'sqlite'"):
        SqliteCounterStore(path)


def test_the_sqlite_dsn_reads_its_path_and_options(tmp_path: Path, clean_registry: None) -> None:
    register_counter_store("sqlite")(SqliteCounterStore)
    path = tmp_path / "var" / "counters.db"

    store = build_counter_store(f"sqlite://{path.as_posix()}?synchronous=normal&timeout=3")

    assert isinstance(store, SqliteCounterStore)
    try:
        assert store.path == path
        assert store.name == "sqlite"
        assert store.charge([line(1)], now=NOON).charged
    finally:
        store.close()


def test_the_sqlite_dsn_refuses_no_path_and_a_misspelled_option(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="names no database file"):
        SqliteCounterStore.from_dsn(parse_dsn("sqlite://"))
    with pytest.raises(ConfigurationError, match="synchronous"):
        SqliteCounterStore.from_dsn(
            parse_dsn(f"sqlite://{(tmp_path / 'c.db').as_posix()}?synchronous=ful")
        )


_WORKER = textwrap.dedent(
    """
    import sys
    from datetime import UTC, datetime
    from decimal import Decimal
    from sentrykit.budgets import BudgetCharge
    from sentrykit.stores.sqlite import SqliteCounterStore

    path, attempts, limit = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    charge = BudgetCharge(
        key="shared", subject="*", window_start=0, window_seconds=10**12,
        limit=Decimal(limit), amount=Decimal(1),
    )
    applied = 0
    with SqliteCounterStore(path) as store:
        for _ in range(attempts):
            applied += store.charge([charge], now=datetime(2026, 12, 19, tzinfo=UTC)).charged
    print(applied)
    """
)


def test_several_processes_charging_a_limit_of_m_apply_exactly_m(tmp_path: Path) -> None:
    # The workers start together against a file that does not exist yet, so creating the
    # database and its table is contended as well as the count.
    path = tmp_path / "counters.db"
    script = tmp_path / "worker.py"
    script.write_text(_WORKER, encoding="utf-8")
    limit, processes, attempts = 60, 4, 40

    workers = [
        subprocess.Popen(
            [sys.executable, str(script), str(path), str(attempts), str(limit)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(processes)
    ]
    finished = [(worker, *worker.communicate()) for worker in workers]

    assert [err.decode() for worker, _, err in finished if worker.returncode != 0] == []
    applied = [int(out.decode().strip()) for _, out, _ in finished]
    assert sum(applied) == limit, f"{processes * attempts} attempts, {applied} applied"
    with SqliteCounterStore(path) as store:
        shared = BudgetCharge("shared", "*", 0, 10**12, Decimal(limit), Decimal(1))
        assert store.usage([shared]) == (Decimal(limit),)
        assert not store.charge([shared], now=NOON).charged


# --- the plugin mechanism -----------------------------------------------------------------


def test_the_counter_store_group_is_one_of_the_discovery_groups() -> None:
    assert ENTRY_POINT_GROUPS["counter_store"] == "sentrykit.counter_stores"


def test_the_shipped_stores_are_exported_lazily_like_the_other_backends() -> None:
    assert ExportedProtocol is CounterStore
    assert LazilyExported is InMemoryCounterStore


def test_a_third_party_counter_store_registers_and_resolves_like_a_shipped_one(
    clean_registry: None,
) -> None:
    class Remote:
        """Satisfies the protocol structurally, importing nothing from the stores package."""

        name = "remote"

        def __init__(self, target: str) -> None:
            self.target = target

        @classmethod
        def from_dsn(cls, dsn: object) -> Remote:
            return cls(getattr(dsn, "target", ""))

        def charge(self, charges: object, *, now: datetime) -> ChargeResult:
            return ChargeResult(True, ())

        def usage(self, charges: object) -> tuple[Decimal, ...]:
            return ()

    register_counter_store("remote")(Remote)
    register_counter_store("memory")(InMemoryCounterStore)

    built = build_counter_store("remote://counters.internal:6379")

    assert isinstance(built, Remote) and built.target == "counters.internal:6379"
    assert isinstance(built, CounterStore)
    shipped, third_party = (
        registrations("counter_store")["memory"],
        registrations("counter_store")["remote"],
    )
    assert type(shipped) is type(third_party)
    assert shipped.source == third_party.source == "builtin"


def test_a_backend_that_is_not_a_counter_store_is_refused_at_wiring(
    clean_registry: None,
) -> None:
    class Hollow:
        name = "hollow"

        @classmethod
        def from_dsn(cls, dsn: object) -> Hollow:
            return cls()

    register_counter_store("hollow")(Hollow)

    with pytest.raises(ConfigurationError, match="CounterStore protocol"):
        build_counter_store("hollow://")


def test_an_unknown_counter_store_scheme_names_what_is_available(clean_registry: None) -> None:
    register_counter_store("memory")(InMemoryCounterStore)

    with pytest.raises(ConfigurationError) as refused:
        build_counter_store("redis://localhost")

    assert "redis" in str(refused.value)
    assert "memory" in str(refused.value)


def test_no_dsn_builds_no_counter_store_and_two_are_refused() -> None:
    assert build_counter_store(None) is None
    with pytest.raises(ConfigurationError, match="only one counter store"):
        build_counter_store(["memory://", "memory://"])
