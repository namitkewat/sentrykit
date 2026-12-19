"""The engine meters a call against every budget its permitting policies declare.

Cedar answers a boolean about one request and keeps nothing between requests, so "five
hundred a day" is not a thing a policy can say. The declaration sits on the permit; these
tests are about what the engine does with it once Cedar has said yes.

The order matters and is most of what is pinned here. A call is counted *after* the gate and
after its arguments are decided and validated, so what is summed is the value the callable
will run on, and a call some other rule refuses spends nothing. It is counted *before* the
audit record is written, so a call that is then refused because the record could not be
written has still spent its budget: there is no refund, and over-counting is the safe way to
be wrong.

Every test injects the clock through the request environment's ``now``, which is the clock
the engine reads the window from.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Annotated

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sentrykit.budgets import BudgetCharge, ChargeResult
from sentrykit.cedar import Entity, EntityRef
from sentrykit.config import configure, override_action
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect, protected_meta
from sentrykit.engine import Governor, Injected, get_governor, install
from sentrykit.envelope import last_envelope
from sentrykit.errors import (
    ArgumentRejected,
    AuditUnavailable,
    AuthzDenied,
    BudgetExceeded,
    ConfigurationError,
    CounterUnavailable,
    NoValidArguments,
)
from sentrykit.masking import REDACTED, Sensitive
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryCounterStore
from sentrykit.testing import (
    as_principal,
    assert_allowed,
    assert_refused,
    charge,
    explain,
    recorded,
)

NOON = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
"""The injected clock. Twelve hours into a UTC day and on the minute."""

POLICIES = """
@id("refunds-daily")
@budget("{\\"limit\\": 500, \\"per\\": \\"day\\", \\"of\\": \\"amount\\"}")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);

@id("search-rate")
@budget("{\\"limit\\": 3, \\"per\\": \\"minute\\"}")
permit (principal, action == Action::"orders.search", resource);

@id("exports-shared")
@budget("{\\"limit\\": 2, \\"per\\": \\"hour\\", \\"scope\\": \\"everyone\\"}")
permit (principal, action == Action::"orders.export", resource);

@id("unmetered")
permit (principal, action == Action::"orders.read", resource);
"""

ENTITIES = [Entity(EntityRef("Role", "support")), Entity(EntityRef("Role", "lead"))]

ALICE = Principal(id="alice", roles=("support",))
BOB = Principal(id="bob", roles=("support",))

ran: list[object] = []
"""What each protected callable below was actually called with."""


@protect(action="refunds.issue")
def issue_refund(amount: int, order_id: str = "o-1") -> dict[str, object]:
    ran.append(amount)
    return {"amount": amount}


@protect(action="orders.search")
def search_orders(query: str = "") -> dict[str, object]:
    ran.append(query)
    return {"query": query}


@protect(action="orders.export")
def export_orders(fmt: str = "csv") -> dict[str, object]:
    ran.append(fmt)
    return {"fmt": fmt}


@protect(action="orders.read")
def read_order(order_id: str = "o-1") -> dict[str, object]:
    return {"order_id": order_id}


@pytest.fixture(autouse=True)
def nothing_has_run() -> None:
    ran.clear()


@pytest.fixture
def counters() -> InMemoryCounterStore:
    return InMemoryCounterStore()


@pytest.fixture
def sink() -> InMemoryAuditSink:
    return InMemoryAuditSink()


@pytest.fixture
def governor(counters: InMemoryCounterStore, sink: InMemoryAuditSink) -> Governor:
    return install(POLICIES, entities=ENTITIES, counters=counters, audit_sink=sink)


def used(governor: Governor, policy: str, subject: str, *, now: datetime = NOON) -> Decimal:
    """Read one budget's usage straight from the counter store."""
    assert governor.bundle is not None and governor.counters is not None
    budget = dict(governor.bundle.budgets)[policy]
    line = BudgetCharge(
        key=policy,
        subject=subject,
        window_start=budget.window_start(now),
        window_seconds=budget.per,
        limit=budget.limit,
        amount=Decimal(0),
    )
    return governor.counters.usage([line])[0]


# --- counting calls, and summing an argument ----------------------------------------------


@pytest.mark.unit
def test_a_count_budget_allows_the_limit_and_refuses_the_next_call(governor: Governor) -> None:
    with establish(ALICE, now=NOON):
        for _ in range(3):
            search_orders(query="a")
        with pytest.raises(BudgetExceeded) as refused:
            search_orders(query="a")

    assert ran == ["a", "a", "a"], "the refused call must not reach the callable"
    assert refused.value.action == 'Action::"orders.search"'
    assert refused.value.retry_after_seconds == 60
    assert used(governor, "search-rate", 'User::"alice"') == 3


@pytest.mark.unit
def test_a_sum_budget_counts_the_arguments_value(governor: Governor) -> None:
    with establish(ALICE, now=NOON):
        issue_refund(amount=300)
        issue_refund(amount=200)
        with pytest.raises(BudgetExceeded):
            issue_refund(amount=1)

    assert ran == [300, 200]
    assert used(governor, "refunds-daily", 'User::"alice"') == 500


@pytest.mark.unit
def test_a_call_that_would_overshoot_is_refused_whole_and_spends_nothing(
    governor: Governor,
) -> None:
    with establish(ALICE, now=NOON):
        issue_refund(amount=400)
        with pytest.raises(BudgetExceeded):
            issue_refund(amount=101)
        # What was left is still there for a call that fits.
        issue_refund(amount=100)

    assert used(governor, "refunds-daily", 'User::"alice"') == 500


@pytest.mark.unit
def test_a_call_larger_than_the_whole_limit_is_refused_in_an_empty_window(
    governor: Governor,
) -> None:
    with establish(ALICE, now=NOON), pytest.raises(BudgetExceeded) as refused:
        issue_refund(amount=501)

    assert refused.value.retry_after_seconds == 12 * 3600
    assert used(governor, "refunds-daily", 'User::"alice"') == 0


@pytest.mark.unit
def test_a_zero_amount_is_allowed_and_spends_nothing(governor: Governor) -> None:
    with establish(ALICE, now=NOON):
        issue_refund(amount=500)
        issue_refund(amount=0)

    assert used(governor, "refunds-daily", 'User::"alice"') == 500


@pytest.mark.unit
def test_an_action_no_budget_is_declared_for_is_never_counted(governor: Governor) -> None:
    with establish(ALICE, now=NOON):
        for _ in range(50):
            read_order()

    assert (
        governor.plan(
            protected_meta(read_order).spec,  # type: ignore[union-attr]
            principal=ALICE,
            action=EntityRef("Action", "orders.read"),
            record=False,
        ).budgets
        == ()
    )


# --- whose budget it is -------------------------------------------------------------------


@pytest.mark.unit
def test_each_principal_has_a_budget_of_their_own(governor: Governor) -> None:
    with establish(ALICE, now=NOON):
        issue_refund(amount=500)
        with pytest.raises(BudgetExceeded):
            issue_refund(amount=1)
    with establish(BOB, now=NOON):
        issue_refund(amount=500)

    assert used(governor, "refunds-daily", 'User::"alice"') == 500
    assert used(governor, "refunds-daily", 'User::"bob"') == 500


@pytest.mark.unit
def test_a_shared_budget_is_spent_by_everyone_together(governor: Governor) -> None:
    with establish(ALICE, now=NOON):
        export_orders()
    with establish(BOB, now=NOON):
        export_orders()
        with pytest.raises(BudgetExceeded):
            export_orders()
    with establish(ALICE, now=NOON), pytest.raises(BudgetExceeded):
        export_orders()

    assert used(governor, "exports-shared", "*") == 2


# --- several permits decide the call ------------------------------------------------------

LAYERED = """
@id("everyone-daily")
@budget("{
  \\"limit\\": 1000, \\"per\\": \\"day\\", \\"of\\": \\"amount\\", \\"scope\\": \\"everyone\\"
}")
permit (principal, action == Action::"refunds.issue", resource);

@id("each-hourly")
@budget("{\\"limit\\": 300, \\"per\\": \\"hour\\", \\"of\\": \\"amount\\"}")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);

@id("no-budget")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);
"""


@pytest.fixture
def layered(counters: InMemoryCounterStore, sink: InMemoryAuditSink) -> Governor:
    return install(LAYERED, entities=ENTITIES, counters=counters, audit_sink=sink)


@pytest.mark.unit
def test_every_determining_permits_budget_is_charged(layered: Governor) -> None:
    with establish(ALICE, now=NOON):
        issue_refund(amount=200)

    assert used(layered, "everyone-daily", "*") == 200
    assert used(layered, "each-hourly", 'User::"alice"') == 200


@pytest.mark.unit
def test_all_of_them_must_have_room_and_none_is_spent_when_one_has_not(
    layered: Governor,
) -> None:
    with establish(ALICE, now=NOON):
        issue_refund(amount=300)
        with pytest.raises(BudgetExceeded) as refused:
            # The shared budget has 700 left; alice's own has none.
            issue_refund(amount=100)

    assert [budget["policy"] for budget in refused.value.budgets] == ["each-hourly"]
    assert refused.value.retry_after_seconds == 3600
    assert used(layered, "everyone-daily", "*") == 300, "the budget with room was not charged"
    assert used(layered, "each-hourly", 'User::"alice"') == 300


@pytest.mark.unit
def test_a_second_permit_never_buys_room_the_first_did_not_leave(layered: Governor) -> None:
    # ``no-budget`` permits the same call with no budget at all. It widens nothing.
    with establish(ALICE, now=NOON), pytest.raises(BudgetExceeded):
        issue_refund(amount=301)


@pytest.mark.unit
def test_the_wait_is_the_longest_of_the_exhausted_budgets(layered: Governor) -> None:
    with establish(ALICE, now=NOON):
        issue_refund(amount=300)
    with establish(BOB, now=NOON):
        issue_refund(amount=300)
    with establish(Principal(id="cy", roles=("support",)), now=NOON):
        issue_refund(amount=300)
    with establish(ALICE, now=NOON), pytest.raises(BudgetExceeded) as refused:
        # 900 of the shared thousand is spent and alice's hour is full: both refuse.
        issue_refund(amount=200)

    assert {budget["policy"] for budget in refused.value.budgets} == {
        "everyone-daily",
        "each-hourly",
    }
    assert refused.value.retry_after_seconds == 12 * 3600


# --- what is counted is what the callable receives ----------------------------------------


@pytest.mark.unit
def test_the_decided_value_is_counted_and_not_the_proposal(governor: Governor) -> None:
    capped = Principal(
        id="cap",
        roles=("support",),
        constraints={
            "refunds.issue": ConstraintSet(
                arguments={"amount": ArgumentConstraint(maximum=100, default=25)}
            )
        },
    )

    with establish(capped, now=NOON):
        # 400 is above what this principal may pass. It is rejected and their own default
        # fills the gap, so the call runs on 25 -- and 25 is what it spends.
        issue_refund(amount=400, order_id="o-9")

    assert ran == [25]
    assert used(governor, "refunds-daily", 'User::"cap"') == 25


@pytest.mark.unit
def test_the_signature_default_is_counted_when_that_is_what_the_callable_will_use(
    counters: InMemoryCounterStore,
) -> None:
    governor = install(POLICIES, entities=ENTITIES, counters=counters)

    @protect(action="refunds.issue")
    def standard_refund(order_id: str, amount: int = 40) -> int:
        return amount

    with establish(ALICE, now=NOON):
        assert standard_refund(order_id="o-1") == 40

    assert used(governor, "refunds-daily", 'User::"alice"') == 40


@pytest.mark.unit
def test_a_call_refused_for_its_arguments_spends_nothing(governor: Governor) -> None:
    fenced = Principal(
        id="fen",
        roles=("support",),
        constraints={
            "refunds.issue": ConstraintSet(arguments={"amount": ArgumentConstraint(maximum=10)})
        },
    )

    with establish(fenced, now=NOON), pytest.raises(NoValidArguments):
        issue_refund(amount=400)

    assert used(governor, "refunds-daily", 'User::"fen"') == 0


@pytest.mark.unit
def test_a_call_the_gate_denies_spends_nothing(governor: Governor) -> None:
    stranger = Principal(id="mallory")

    with establish(stranger, now=NOON), pytest.raises(AuthzDenied):
        issue_refund(amount=5)

    assert used(governor, "refunds-daily", 'User::"mallory"') == 0


# --- an amount that cannot be counted -----------------------------------------------------


def metering(annotation: object, counters: InMemoryCounterStore) -> object:
    """Protect a callable whose metered argument has the given type, under the daily budget."""
    install(POLICIES, entities=ENTITIES, counters=counters)

    def loose(amount):  # type: ignore[no-untyped-def]
        ran.append(amount)
        return amount

    # Set by hand: under postponed evaluation an annotation naming a local cannot be resolved.
    loose.__annotations__ = {"amount": annotation, "return": object}
    return protect(action="refunds.issue")(loose)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("annotation", "value"),
    [
        (float, float("nan")),
        (float, float("inf")),
        (float, float("-inf")),
        (float, -0.01),
        (int, -1),
        (bool, True),
        (bool, False),
        (str, "12"),
        (object, None),
        (object, [1, 2]),
        (object, {"amount": 5}),
        (Decimal, Decimal("-1")),
        (object, Decimal("NaN")),
        (object, Decimal("Infinity")),
        (int, 10**40),
        (float, 1e-30),
    ],
    ids=lambda value: repr(value),
)
def test_an_amount_that_cannot_be_counted_refuses_the_call(
    annotation: object, value: object, counters: InMemoryCounterStore
) -> None:
    loose = metering(annotation, counters)

    with establish(ALICE, now=NOON), pytest.raises(ArgumentRejected) as refused:
        loose(amount=value)  # type: ignore[operator]

    assert refused.value.name == "amount"
    assert refused.value.policy == "refunds-daily"
    assert "budget meters this argument" in refused.value.reason
    assert ran == []
    assert used(get_governor(), "refunds-daily", 'User::"alice"') == 0


@pytest.mark.unit
def test_a_negative_amount_never_adds_room(counters: InMemoryCounterStore) -> None:
    loose = metering(int, counters)

    with establish(ALICE, now=NOON):
        loose(amount=500)  # type: ignore[operator]
        with pytest.raises(ArgumentRejected):
            loose(amount=-400)  # type: ignore[operator]
        with pytest.raises(BudgetExceeded):
            loose(amount=1)  # type: ignore[operator]


@pytest.mark.unit
def test_a_metered_argument_the_call_has_no_value_for_refuses_the_call(
    counters: InMemoryCounterStore, caplog: pytest.LogCaptureFixture
) -> None:
    install(POLICIES, entities=ENTITIES, counters=counters)

    @protect(action="refunds.issue")
    def misnamed(total: int) -> int:
        ran.append(total)
        return total

    with (
        caplog.at_level(logging.ERROR, logger="sentrykit.engine"),
        establish(ALICE, now=NOON),
        pytest.raises(ArgumentRejected) as refused,
    ):
        misnamed(total=5)

    assert refused.value.name == "amount"
    assert "has no value for it" in refused.value.reason
    assert ran == []
    # The refusal names an argument; the log names the mistake.
    assert any(
        record.message == "A budget meters an argument the callable does not accept"
        for record in caplog.records
    )


@pytest.mark.unit
def test_a_parameter_the_framework_supplies_is_not_a_value_the_call_was_given(
    counters: InMemoryCounterStore,
) -> None:
    install(POLICIES, entities=ENTITIES, counters=counters)

    @protect(action="refunds.issue")
    def injected(order_id: str, amount: Annotated[int, Injected] = 5) -> int:
        return amount

    with establish(ALICE, now=NOON), pytest.raises(ArgumentRejected):
        injected(order_id="o-1")


@pytest.mark.unit
def test_an_unmeterable_refusal_never_quotes_the_value(counters: InMemoryCounterStore) -> None:
    loose = metering(str, counters)

    with establish(ALICE, now=NOON), pytest.raises(ArgumentRejected) as refused:
        loose(amount="4111-1111-1111-1111")  # type: ignore[operator]

    assert "4111" not in str(refused.value)
    assert "4111" not in refused.value.reason


# --- decimal exactness at the limit -------------------------------------------------------

TENTHS = """
@id("tenths")
@budget("{\\"limit\\": 0.3, \\"per\\": \\"day\\", \\"of\\": \\"amount\\"}")
permit (principal, action == Action::"refunds.issue", resource);
"""


@pytest.mark.unit
def test_three_tenths_fit_a_limit_of_three_tenths_exactly(
    counters: InMemoryCounterStore,
) -> None:
    governor = install(TENTHS, counters=counters)

    @protect(action="refunds.issue")
    def fractional(amount: float) -> float:
        return amount

    with establish(ALICE, now=NOON):
        # In binary floating point 0.1 + 0.2 is 0.30000000000000004, which is over.
        fractional(amount=0.1)
        fractional(amount=0.2)
        with pytest.raises(BudgetExceeded):
            fractional(amount=0.000001)

    assert used(governor, "tenths", 'User::"alice"') == Decimal("0.3")


@pytest.mark.unit
@settings(max_examples=40, deadline=None)
@given(st.lists(st.integers(min_value=0, max_value=700), min_size=1, max_size=12))
def test_usage_never_exceeds_the_limit_whatever_is_asked_for(amounts: list[int]) -> None:
    governor = install(POLICIES, entities=ENTITIES, counters=InMemoryCounterStore())
    allowed = 0
    with establish(ALICE, now=NOON):
        for amount in amounts:
            try:
                issue_refund(amount=amount)
            except BudgetExceeded:
                # Refused exactly when it would not have fitted.
                assert allowed + amount > 500
            else:
                allowed += amount

    assert allowed <= 500
    assert used(governor, "refunds-daily", 'User::"alice"') == allowed


# --- windows ------------------------------------------------------------------------------


@pytest.mark.unit
def test_the_budget_is_whole_again_when_the_window_rolls_over(governor: Governor) -> None:
    with establish(ALICE, now=NOON):
        issue_refund(amount=500)
        with pytest.raises(BudgetExceeded):
            issue_refund(amount=1)
    with (
        establish(ALICE, now=NOON + timedelta(hours=11, minutes=59, seconds=59)),
        pytest.raises(BudgetExceeded) as late,
    ):
        issue_refund(amount=1)
    with establish(ALICE, now=NOON + timedelta(hours=12)):
        issue_refund(amount=500)

    assert late.value.retry_after_seconds == 1


@pytest.mark.unit
def test_a_fixed_window_allows_twice_the_limit_across_its_boundary(governor: Governor) -> None:
    midnight = datetime(2026, 12, 20, tzinfo=UTC)

    with establish(ALICE, now=midnight - timedelta(seconds=1)):
        issue_refund(amount=500)
    with establish(ALICE, now=midnight):
        issue_refund(amount=500)

    # A thousand in two seconds, against a limit of five hundred a day. That is what a fixed
    # window is, and the documentation says so.
    assert ran == [500, 500]


@pytest.mark.unit
def test_the_wait_is_rounded_up_and_is_never_less_than_a_second(governor: Governor) -> None:
    almost = datetime(2026, 12, 19, 12, 0, 59, 600_000, tzinfo=UTC)

    with establish(ALICE, now=almost):
        for _ in range(3):
            search_orders()
        with pytest.raises(BudgetExceeded) as refused:
            search_orders()

    assert refused.value.retry_after_seconds == 1


@pytest.mark.unit
def test_the_window_is_read_from_an_epoch_now_as_well_as_a_datetime(governor: Governor) -> None:
    with establish(ALICE, now=int(NOON.timestamp())):
        issue_refund(amount=500)

    assert used(governor, "refunds-daily", 'User::"alice"') == 500


@pytest.mark.unit
@pytest.mark.parametrize("now", ["later", 1e300, float("nan"), True])
def test_a_now_that_is_not_a_time_falls_back_to_the_wall_clock(
    governor: Governor, now: object
) -> None:
    before = datetime.now(UTC).timestamp()

    plan = governor.plan(
        protected_meta(search_orders).spec,  # type: ignore[union-attr]
        principal=ALICE,
        action=EntityRef("Action", "orders.search"),
        environment={"now": now},
        record=False,
    )

    (use,) = plan.budgets
    assert use.window_start <= datetime.now(UTC).timestamp()
    assert use.window_start > before - 60


# --- a probe and an explanation spend nothing ---------------------------------------------


@pytest.mark.unit
def test_a_probe_reads_the_budget_and_does_not_charge_it(governor: Governor) -> None:
    spec = protected_meta(issue_refund).spec  # type: ignore[union-attr]
    with establish(ALICE, now=NOON):
        for _ in range(5):
            plan = governor.plan(
                spec,
                principal=ALICE,
                action=EntityRef("Action", "refunds.issue"),
                proposed={"amount": 500},
                record=False,
            )

    assert [use.status for use in plan.budgets] == ["available"]
    assert plan.budgets[0].used == 0
    assert used(governor, "refunds-daily", 'User::"alice"') == 0


@pytest.mark.unit
def test_a_probe_of_a_call_that_would_not_fit_is_refused_and_spends_nothing(
    governor: Governor,
) -> None:
    spec = protected_meta(issue_refund).spec  # type: ignore[union-attr]
    with establish(ALICE, now=NOON):
        issue_refund(amount=500)
        with pytest.raises(BudgetExceeded):
            governor.plan(
                spec,
                principal=ALICE,
                action=EntityRef("Action", "refunds.issue"),
                proposed={"amount": 1},
                record=False,
            )

    assert used(governor, "refunds-daily", 'User::"alice"') == 500
    assert last_envelope() is None


@pytest.mark.unit
def test_an_explanation_says_what_is_left_and_charges_nothing(governor: Governor) -> None:
    with as_principal(ALICE, now=NOON):
        issue_refund(amount=380)
        for _ in range(5):
            explanation = explain(issue_refund, amount=100)

    assert explanation.allowed
    assert explanation.budgets == (
        {
            "policy": "refunds-daily",
            "budget": "500 of amount per day, for each principal",
            "limit": "500",
            "used": "380",
            "left": "120",
            "charge": "100",
            "fits": True,
        },
    )
    assert "refunds-daily: 500 of amount per day, for each principal; 380 used, 120 left" in (
        explanation.render()
    )
    assert used(governor, "refunds-daily", 'User::"alice"') == 380


@pytest.mark.unit
def test_an_explanation_of_a_call_that_would_not_fit_is_a_refusal(governor: Governor) -> None:
    with as_principal(ALICE, now=NOON):
        issue_refund(amount=380)
        explanation = explain(issue_refund, amount=121)

    assert not explanation.allowed
    assert explanation.outcome == "budget-exceeded"
    assert explanation.error == "BudgetExceeded"
    assert explanation.budgets[0]["fits"] is False
    assert "which does not fit" in explanation.render()


@pytest.mark.unit
def test_the_testing_helpers_read_a_budget_like_any_other_refusal(governor: Governor) -> None:
    with as_principal(ALICE, now=NOON):
        assert_allowed(issue_refund, amount=500)
        issue_refund(amount=500)
        assert_refused(issue_refund, amount=1, error=BudgetExceeded)
        assert_refused(issue_refund, amount=1, error="budget-exceeded")
        assert_refused(issue_refund, amount=1, error="BudgetExceeded")
        with pytest.raises(AssertionError, match="refunds-daily"):
            assert_allowed(issue_refund, amount=1)

    assert ran == [500]


@pytest.mark.unit
def test_an_explanation_hides_the_amounts_of_a_budget_that_sums_a_sensitive_argument(
    counters: InMemoryCounterStore,
) -> None:
    install(POLICIES, entities=ENTITIES, counters=counters)

    @protect(action="refunds.issue")
    def discreet(amount: Annotated[int, Sensitive()]) -> int:
        return amount

    with as_principal(ALICE, now=NOON):
        discreet(amount=123)
        explanation = explain(discreet, amount=77)

    budget = explanation.budgets[0]
    assert (budget["used"], budget["left"], budget["charge"]) == (REDACTED, REDACTED, REDACTED)
    assert budget["limit"] == "500"
    assert "amount" in explanation.redacted
    assert "123" not in explanation.render()
    assert "77" not in explanation.render()


@pytest.mark.unit
def test_charge_spends_what_a_call_would_without_making_it(
    governor: Governor, sink: InMemoryAuditSink
) -> None:
    with as_principal(ALICE, now=NOON):
        with recorded() as records:
            charge(issue_refund, amount=300)
            charge(issue_refund, amount=200)
        assert_refused(issue_refund, amount=1, error=BudgetExceeded)
        with pytest.raises(AssertionError, match="would be refused"):
            charge(issue_refund, amount=1)

    assert ran == [], "charging is not calling"
    assert list(records) == [], "and it writes no audit record"
    assert used(governor, "refunds-daily", 'User::"alice"') == 500


@pytest.mark.unit
def test_charge_follows_the_ambient_clock_and_the_named_principal(governor: Governor) -> None:
    tomorrow = NOON + timedelta(days=1)

    with as_principal(ALICE, now=NOON):
        charge(issue_refund, amount=500)
        charge(issue_refund, amount=500, _as=BOB)

    assert used(governor, "refunds-daily", 'User::"alice"') == 500
    assert used(governor, "refunds-daily", 'User::"bob"') == 500

    with as_principal(ALICE, now=tomorrow):
        charge(issue_refund, amount=500)

    assert used(governor, "refunds-daily", 'User::"alice"', now=tomorrow) == 500
    # Yesterday's window is over, and a store drops a window that is over.
    assert used(governor, "refunds-daily", 'User::"alice"') == 0


@pytest.mark.unit
def test_charge_asks_about_a_bound_method_on_the_object_it_is_bound_to(
    governor: Governor,
) -> None:
    class Desk:
        @protect(action="refunds.issue")
        def refund(self, amount: int) -> int:
            ran.append(amount)
            return amount

    desk = Desk()

    with as_principal(ALICE, now=NOON):
        charge(desk.refund, amount=500)
        assert_refused(desk.refund, amount=1, error=BudgetExceeded)

    assert ran == []


class Racing(InMemoryCounterStore):
    """Shows room when asked, and has none by the time the charge arrives."""

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        return ChargeResult(False, self.usage(charges))


@pytest.mark.unit
def test_charge_fails_the_test_when_the_budget_filled_between_asking_and_spending() -> None:
    install(POLICIES, entities=ENTITIES, counters=Racing())

    with as_principal(ALICE, now=NOON), pytest.raises(AssertionError, match="does not"):
        charge(issue_refund, amount=5)


@pytest.mark.unit
def test_charge_refuses_a_call_no_budget_applies_to(governor: Governor) -> None:
    with as_principal(ALICE, now=NOON), pytest.raises(ConfigurationError, match="declares one"):
        charge(read_order)


# --- the counter store fails --------------------------------------------------------------


class Broken:
    """A counter store that cannot be reached."""

    name = "broken"

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        raise CounterUnavailable(self.name, "connection refused while charging 4111")

    def usage(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        raise OSError("connection refused")


@pytest.mark.unit
def test_a_failed_counter_store_refuses_the_call_under_fail_closed(
    sink: InMemoryAuditSink, caplog: pytest.LogCaptureFixture
) -> None:
    install(POLICIES, entities=ENTITIES, counters=Broken(), audit_sink=sink)

    with (
        caplog.at_level(logging.ERROR, logger="sentrykit.engine"),
        establish(ALICE, now=NOON),
        pytest.raises(AuthzDenied) as refused,
    ):
        issue_refund(amount=5)

    assert ran == []
    assert refused.value.engine_errors == [
        "budget counter store 'broken' failed: CounterUnavailable"
    ]
    record = sink.records[-1]
    assert (record.decision, record.outcome) == ("deny", "engine-error")
    assert record.engine_errors == ("budget counter store 'broken' failed: CounterUnavailable",)
    assert record.model_dump(mode="json").get("budgets") is None
    assert any(item.message == "The budget counter store failed" for item in caplog.records)
    # The store's own message is the store's to word, and it is not recorded.
    assert "4111" not in " ".join(record.engine_errors)
    assert "4111" not in (record.reason or "")


@pytest.mark.unit
def test_a_failed_counter_store_lets_the_call_through_under_fail_open_and_says_so(
    sink: InMemoryAuditSink, caplog: pytest.LogCaptureFixture
) -> None:
    configure(fail_mode="open")
    install(POLICIES, entities=ENTITIES, counters=Broken(), audit_sink=sink)

    with caplog.at_level(logging.ERROR, logger="sentrykit.engine"), establish(ALICE, now=NOON):
        assert issue_refund(amount=5)["amount"] == 5

    record = sink.records[-1]
    assert (record.decision, record.outcome) == ("allow", "allowed")
    assert record.engine_errors == ("budget counter store 'broken' failed: CounterUnavailable",)
    assert [(budget["policy"], budget["status"]) for budget in record.budgets] == [
        ("refunds-daily", "not-charged")
    ]
    assert "charged" not in record.budgets[0]
    assert "used" not in record.budgets[0]
    assert any(item.message == "The budget counter store failed" for item in caplog.records)


@pytest.mark.unit
def test_fail_open_is_arbitrated_per_action(sink: InMemoryAuditSink) -> None:
    override_action("orders.search", fail_mode="open")
    install(POLICIES, entities=ENTITIES, counters=Broken(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        search_orders()
        with pytest.raises(AuthzDenied):
            issue_refund(amount=5)


@pytest.mark.unit
def test_an_uncharged_call_is_written_even_where_only_exceptions_are(
    sink: InMemoryAuditSink,
) -> None:
    configure(fail_mode="open", audit_scope="exceptions")
    install(POLICIES, entities=ENTITIES, counters=Broken(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        issue_refund(amount=5)

    assert [record.budgets[0]["status"] for record in sink.records] == ["not-charged"]


@pytest.mark.unit
def test_a_failed_read_refuses_a_probe_under_fail_closed_and_explains_it() -> None:
    install(POLICIES, entities=ENTITIES, counters=Broken())

    with as_principal(ALICE, now=NOON):
        explanation = explain(issue_refund, amount=5)

    assert not explanation.allowed
    assert explanation.outcome == "engine-error"
    assert explanation.engine_errors == ("budget counter store 'broken' failed: OSError",)


@pytest.mark.unit
def test_a_failed_read_leaves_the_usage_unknown_under_fail_open() -> None:
    configure(fail_mode="open")
    install(POLICIES, entities=ENTITIES, counters=Broken())

    with as_principal(ALICE, now=NOON):
        explanation = explain(issue_refund, amount=5)

    assert explanation.allowed
    assert explanation.budgets[0]["used"] is None
    assert "usage unknown" in explanation.render()


class Evasive:
    """A counter store whose answers are not answers."""

    name = "evasive"

    def __init__(self, result: object) -> None:
        self._result = result

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> object:
        return self._result

    def usage(self, charges: Sequence[BudgetCharge]) -> object:
        return getattr(self._result, "usage", ())


@pytest.mark.unit
@pytest.mark.parametrize(
    "result",
    [
        ChargeResult(True, ()),
        ChargeResult(True, (Decimal(1), Decimal(2))),
        ChargeResult(True, (Decimal("NaN"),)),
        ChargeResult(True, (Decimal(-5),)),
        ChargeResult(True, ("many",)),  # type: ignore[arg-type]
        None,
    ],
    ids=["no figure", "too many", "not a number", "negative", "text", "nothing"],
)
def test_an_answer_of_the_wrong_shape_is_a_failure_and_never_nothing_spent(
    result: object,
) -> None:
    install(POLICIES, entities=ENTITIES, counters=Evasive(result))  # type: ignore[arg-type]

    with establish(ALICE, now=NOON), pytest.raises(AuthzDenied) as refused:
        issue_refund(amount=5)

    assert refused.value.engine_errors
    assert ran == []


@pytest.mark.unit
def test_a_store_that_says_no_is_believed_even_when_its_figures_show_room() -> None:
    install(POLICIES, entities=ENTITIES, counters=Evasive(ChargeResult(False, (Decimal(0),))))  # type: ignore[arg-type]

    with establish(ALICE, now=NOON), pytest.raises(BudgetExceeded):
        issue_refund(amount=5)

    assert ran == []


# --- the engine fails beside a budget -----------------------------------------------------

BESIDE = """
@id("search-rate")
@budget("{\\"limit\\": 3, \\"per\\": \\"minute\\"}")
permit (principal, action == Action::"orders.search", resource);

@id("reads-an-attribute-nobody-has")
forbid (principal, action == Action::"orders.search", resource)
when { principal.suspended };
"""


@pytest.mark.unit
def test_an_engine_failure_is_refused_under_fail_open_where_a_budget_is_declared(
    counters: InMemoryCounterStore,
) -> None:
    # A budget binds through the permit that declares it. Were that the policy that failed,
    # fail-open would let the call through on another permit with nothing counted.
    configure(fail_mode="open")
    install(BESIDE, counters=counters)

    with establish(ALICE, now=NOON), pytest.raises(AuthzDenied) as refused:
        search_orders()

    assert refused.value.engine_errors
    envelope = last_envelope()
    assert envelope is not None and "declares budgets" in (envelope.reason or "")


# --- the record cannot be written, or the callable fails ----------------------------------


class Down:
    """An audit sink that refuses every write."""

    name = "down"

    def write(self, record: object) -> None:
        raise AuditUnavailable(self.name, "disk full")

    def query(self, window: AuditWindow) -> object:
        return iter(())


@pytest.mark.unit
def test_a_call_refused_because_it_could_not_be_recorded_has_still_spent_its_budget(
    counters: InMemoryCounterStore,
) -> None:
    governor = install(POLICIES, entities=ENTITIES, counters=counters, audit_sink=Down())  # type: ignore[arg-type]

    with establish(ALICE, now=NOON), pytest.raises(AuditUnavailable):
        issue_refund(amount=300)

    assert ran == [], "the call was refused before the side effect"
    assert used(governor, "refunds-daily", 'User::"alice"') == 300, "and there is no refund"


@pytest.mark.unit
def test_a_callable_that_raises_has_still_spent_its_budget(
    counters: InMemoryCounterStore,
) -> None:
    governor = install(POLICIES, entities=ENTITIES, counters=counters)

    @protect(action="refunds.issue")
    def failing(amount: int) -> None:
        raise RuntimeError("the payment provider is down")

    with establish(ALICE, now=NOON), pytest.raises(RuntimeError):
        failing(amount=300)

    assert used(governor, "refunds-daily", 'User::"alice"') == 300


# --- async --------------------------------------------------------------------------------


@pytest.mark.unit
async def test_an_async_callable_is_metered_like_a_sync_one(
    counters: InMemoryCounterStore,
) -> None:
    governor = install(POLICIES, entities=ENTITIES, counters=counters)

    @protect(action="orders.search")
    async def search(query: str = "") -> str:
        return query

    with establish(ALICE, now=NOON):
        for _ in range(3):
            await search(query="a")
        with pytest.raises(BudgetExceeded):
            await search(query="a")

    assert used(governor, "search-rate", 'User::"alice"') == 3
