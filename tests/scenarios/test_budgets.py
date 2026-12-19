"""A budget, end to end: declared in a reviewed file, spent through the decorator.

The scenario is a support desk. A reviewed permit lets support issue refunds and says how
much: five hundred a day, each. Another lets anyone on the desk search orders, twenty calls a
minute between all of them. Nothing in the application counts anything — the callables are
ordinary functions under ``@protect`` — and the whole of the behaviour below comes from two
annotations in a policy directory and a counter store named at ``install``.

The policy directory is the shipped starter, copied and with its names replaced, which is
what a host would do; so these scenarios are also the proof that the copy works once it has
been made a host's own.

The clock is injected through ``establish(..., now=...)``, the request's own ``now``, which
is the clock a window is read from.
"""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from sentrykit.cedar import Entity, EntityRef
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.engine import install
from sentrykit.errors import AuthzDenied, BudgetExceeded, ConfigurationError
from sentrykit.policy import pack_starter
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryCounterStore
from sentrykit.stores.sqlite import SqliteCounterStore

if TYPE_CHECKING:  # pragma: no cover - annotations only; pytest supplies the fixtures
    from conftest import AuditLog

MONDAY_NOON = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
"""Twelve hours into a UTC day, and on the minute."""

DESK = EntityRef("Resource", "desk")
WORLD = (Entity(EntityRef("Role", "support")), Entity(EntityRef("Role", "agent")), Entity(DESK))

ANA = Principal(id="ana", roles=("support", "agent"))
BEN = Principal(id="ben", roles=("support", "agent"))
CY = Principal(id="cy", roles=("agent",))

issued: list[tuple[str, int]] = []
"""Every refund that actually ran, as ``(order, amount)``."""


@protect(action="refunds.issue", resource=DESK)
def issue_refund(order_id: str, amount: int) -> dict[str, object]:
    """Issue a refund. The side effect a budget exists to bound."""
    issued.append((order_id, amount))
    return {"order_id": order_id, "amount": amount}


@protect(action="orders.search", resource=DESK)
def search_orders(query: str = "") -> dict[str, object]:
    """Search orders. Cheap for the caller and not for what it reaches."""
    return {"query": query}


@pytest.fixture(autouse=True)
def nothing_issued() -> None:
    issued.clear()


@pytest.fixture
def policies(tmp_path: Path) -> str:
    """The budgets starter, adopted: copied into a directory with every name replaced."""
    text = pack_starter("budgets")
    for placeholder, replacement in {
        "writer_role": "support",
        "write_action": "refunds.issue",
        "reader_role": "agent",
        "search_action": "orders.search",
        "resource": "desk",
    }.items():
        text = text.replace(f"REPLACE_ME_{placeholder}", replacement)
    assert "REPLACE_ME_" not in text, "a placeholder was left in the copy"
    directory = tmp_path / "policies"
    directory.mkdir()
    (directory / "10-budgets.cedar").write_text(text, encoding="utf-8")
    return f"file://{directory.as_posix()}"


@pytest.fixture
def desk(policies: str, sink: InMemoryAuditSink) -> InMemoryCounterStore:
    """The desk, governed: the adopted policies, an in-memory counter, and the audit sink."""
    counters = InMemoryCounterStore()
    install(policy_source=policies, entities=WORLD, counters=counters, audit_sink=sink)
    return counters


# --- a budget of an argument, for each principal ------------------------------------------


@pytest.mark.scenario
def test_refunds_are_issued_up_to_the_limit_and_the_next_is_refused(
    desk: InMemoryCounterStore, log: AuditLog
) -> None:
    with establish(ANA, now=MONDAY_NOON):
        issue_refund(order_id="o-1", amount=300)
        issue_refund(order_id="o-2", amount=200)
        with pytest.raises(BudgetExceeded) as refused:
            issue_refund(order_id="o-3", amount=50)

    assert issued == [("o-1", 300), ("o-2", 200)], "the refund over the budget was never issued"
    assert refused.value.retry_after_seconds == 12 * 3600
    assert log.outcomes == [
        ("decision", "allowed"),
        ("decision", "allowed"),
        ("decision", "budget-exceeded"),
    ]
    assert [record.decision for record in log.records] == ["allow", "allow", "deny"]
    assert [budget["used"] for record in log.records for budget in record.budgets] == [
        "300",
        "500",
        "500",
    ]
    assert log.determining(2) == ("write-daily-budget",)


@pytest.mark.scenario
def test_the_budget_is_whole_again_the_next_day(desk: InMemoryCounterStore) -> None:
    with establish(ANA, now=MONDAY_NOON):
        issue_refund(order_id="o-1", amount=500)
        with pytest.raises(BudgetExceeded):
            issue_refund(order_id="o-2", amount=1)

    with (
        establish(ANA, now=MONDAY_NOON + timedelta(hours=11, minutes=59)),
        pytest.raises(BudgetExceeded) as late,
    ):
        issue_refund(order_id="o-2", amount=1)

    with establish(ANA, now=MONDAY_NOON + timedelta(hours=12)):
        issue_refund(order_id="o-2", amount=500)

    assert late.value.retry_after_seconds == 60
    assert issued == [("o-1", 500), ("o-2", 500)]


@pytest.mark.scenario
def test_two_principals_do_not_share_a_per_principal_budget(desk: InMemoryCounterStore) -> None:
    with establish(ANA, now=MONDAY_NOON):
        issue_refund(order_id="o-1", amount=500)
        with pytest.raises(BudgetExceeded):
            issue_refund(order_id="o-2", amount=1)

    with establish(BEN, now=MONDAY_NOON):
        issue_refund(order_id="o-3", amount=500)

    assert issued == [("o-1", 500), ("o-3", 500)]


@pytest.mark.scenario
def test_a_budget_is_not_a_permit(desk: InMemoryCounterStore, log: AuditLog) -> None:
    # Cy is on the desk and not in support. The budget is on a permit that does not match
    # him, so there is nothing to spend: he is refused at the gate, as he always was.
    with establish(CY, now=MONDAY_NOON), pytest.raises(AuthzDenied):
        issue_refund(order_id="o-1", amount=1)

    assert issued == []
    assert log.outcomes == [("decision", "denied")]
    assert log.records[0].budgets == ()


# --- a budget of calls, shared by everyone ------------------------------------------------


@pytest.mark.scenario
def test_a_shared_budget_is_spent_by_everyone_together(
    desk: InMemoryCounterStore, log: AuditLog
) -> None:
    with establish(ANA, now=MONDAY_NOON):
        for _ in range(12):
            search_orders(query="late")
    with establish(BEN, now=MONDAY_NOON + timedelta(seconds=20)):
        for _ in range(8):
            search_orders(query="late")
        with pytest.raises(BudgetExceeded):
            search_orders(query="late")
    # Cy has made no call at all, and the minute is already spent.
    with (
        establish(CY, now=MONDAY_NOON + timedelta(seconds=40)),
        pytest.raises(BudgetExceeded) as refused,
    ):
        search_orders(query="late")

    assert refused.value.retry_after_seconds == 20
    assert [budget["scope"] for budget in log.records[-1].budgets] == ["everyone"]

    with establish(CY, now=MONDAY_NOON + timedelta(minutes=1)):
        search_orders(query="late")


@pytest.mark.scenario
def test_the_refusal_tells_the_caller_when_and_nothing_about_who_spent_it(
    desk: InMemoryCounterStore,
) -> None:
    with establish(ANA, now=MONDAY_NOON):
        for _ in range(20):
            search_orders()
    with establish(CY, now=MONDAY_NOON), pytest.raises(BudgetExceeded) as refused:
        search_orders()

    error = refused.value
    assert error.retry_after_seconds == 60
    assert "ana" not in str(error)
    assert "ana" not in repr(error.budgets)
    assert all("used" not in budget for budget in error.budgets)


# --- wiring -------------------------------------------------------------------------------


@pytest.mark.scenario
def test_the_adopted_policies_do_not_load_without_a_counter_store(policies: str) -> None:
    with pytest.raises(ConfigurationError) as refused:
        install(policy_source=policies, entities=WORLD)

    assert "write-daily-budget" in str(refused.value)
    assert "counter store" in str(refused.value)


@pytest.mark.scenario
def test_in_a_union_with_the_pack_a_budget_is_counted_under_its_namespaced_id(
    policies: str, sink: InMemoryAuditSink, log: AuditLog
) -> None:
    counters = InMemoryCounterStore()
    install(policy_source=["pack://", policies], entities=WORLD, counters=counters, audit_sink=sink)

    with establish(ANA, now=MONDAY_NOON):
        issue_refund(order_id="o-1", amount=500)
        with pytest.raises(BudgetExceeded):
            issue_refund(order_id="o-2", amount=1)

    # The source is named after its directory, and that name is the namespace.
    assert [budget["policy"] for budget in log.records[0].budgets] == [
        "policies/write-daily-budget"
    ]
    assert issued == [("o-1", 500)]


@pytest.mark.scenario
def test_two_workers_share_a_budget_through_one_database_and_not_through_memory(
    policies: str, tmp_path: Path
) -> None:
    # Two governors stand in for two worker processes: each builds its own counter store.
    def spend_as_two_workers(build: object) -> list[tuple[str, int]]:
        issued.clear()
        for worker in range(2):
            counters = build()  # type: ignore[operator]
            install(policy_source=policies, entities=WORLD, counters=counters)
            with establish(ANA, now=MONDAY_NOON), contextlib.suppress(BudgetExceeded):
                issue_refund(order_id=f"w{worker}", amount=400)
            close = getattr(counters, "close", None)
            if close is not None:
                close()
        return list(issued)

    database = tmp_path / "counters.db"

    # One database: the second worker sees what the first spent, and 800 does not fit in 500.
    assert spend_as_two_workers(lambda: SqliteCounterStore(database)) == [("w0", 400)]
    # A counter in each worker: each allows the budget in full, which is twice the budget.
    assert spend_as_two_workers(InMemoryCounterStore) == [("w0", 400), ("w1", 400)]
