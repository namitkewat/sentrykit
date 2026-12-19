"""A budget is declared in reviewed policy text, and everything about it is checked at load.

Cedar attaches no meaning to an annotation and type-checks none, so ``@budget("nonsense")``
parses and validates clean. Every check is therefore sentrykit's, and every one of them has
to happen when the policy set is loaded: a declaration that was skipped at load would leave a
reviewer reading a limit that nothing enforces.

Three groups. What a declaration may say, and each way it may not. Where one may be written:
on a permit, beside an ``@id``, spelled exactly. And the arithmetic the rest stands on, which
is checked as a property because the cases that break a sum are the ones nobody lists.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from sentrykit.budgets import (
    EVERYONE,
    Budget,
    BudgetUse,
    amount_of,
    decimal_text,
    parse_budget,
    spend,
)
from sentrykit.cedar import PolicyEngine
from sentrykit.engine import Governor, install
from sentrykit.errors import ConfigurationError
from sentrykit.registry import register_counter_store
from sentrykit.stores.base import PolicyBundle
from sentrykit.stores.composite import CompositePolicySource
from sentrykit.stores.memory import InMemoryCounterStore


def policy(annotations: str, *, effect: str = "permit") -> str:
    """One policy carrying ``annotations`` in front of its head."""
    return f'{annotations}\n{effect} (principal, action == Action::"refunds.issue", resource);'


def budget(declaration: str) -> str:
    """Spell a ``@budget`` annotation whose value is ``declaration``, escaped for Cedar."""
    escaped = declaration.replace("\\", "\\\\").replace('"', '\\"')
    return f'@budget("{escaped}")'


def budgeted(declaration: str, *, policy_id: str = "b", effect: str = "permit") -> str:
    """One policy named ``policy_id`` that declares ``declaration`` as its budget."""
    return policy(f'@id("{policy_id}")\n{budget(declaration)}', effect=effect)


FIVE_A_DAY = '{"limit": 5, "per": "day"}'
"""A well-formed declaration, for the tests that are about where it is written."""


def declared(declaration: str) -> Budget:
    """Load one policy declaring ``declaration`` and return the budget it parsed into."""
    bundle = PolicyBundle.from_text(budgeted(declaration))
    found = bundle.provenance[0].budget
    assert found is not None
    return found


# --- what a declaration may say -----------------------------------------------------------


@pytest.mark.unit
def test_a_sum_budget_reads_its_limit_window_argument_and_default_scope() -> None:
    assert declared('{"limit": 500, "per": "day", "of": "amount"}') == Budget(
        limit=Decimal(500), per=86400, of="amount", scope="principal"
    )


@pytest.mark.unit
def test_a_budget_without_an_argument_counts_calls() -> None:
    parsed = declared('{"limit": 20, "per": "minute"}')

    assert parsed.of is None
    assert parsed.per == 60


@pytest.mark.unit
@pytest.mark.parametrize(
    ("per", "seconds"), [('"minute"', 60), ('"hour"', 3600), ('"day"', 86400), ("90", 90)]
)
def test_a_window_is_a_named_one_or_a_whole_number_of_seconds(per: str, seconds: int) -> None:
    assert declared(f'{{"limit": 1, "per": {per}}}').per == seconds


@pytest.mark.unit
def test_a_shared_budget_is_declared_with_scope_everyone() -> None:
    assert declared('{"limit": 20, "per": "minute", "scope": "everyone"}').scope == "everyone"


@pytest.mark.unit
def test_a_fractional_limit_is_read_as_the_decimal_it_was_written_as() -> None:
    # Through ``float`` this would be 0.1000000000000000055..., and a tenth would not fit.
    assert declared('{"limit": 0.1, "per": "day"}').limit == Decimal("0.1")


@pytest.mark.unit
def test_a_budget_is_parsed_once_at_load_onto_the_provenance_entry() -> None:
    bundle = PolicyBundle.from_text(
        budgeted('{"limit": 5, "per": "hour"}', policy_id="refunds-daily")
    )

    assert bundle.declares_budgets
    assert bundle.budgets == (("refunds-daily", Budget(limit=Decimal(5), per=3600)),)
    assert bundle.shared_budget_ids() == ()


@pytest.mark.unit
def test_a_bundle_with_no_budget_declares_none() -> None:
    bundle = PolicyBundle.from_text(policy('@id("plain")'))

    assert not bundle.declares_budgets
    assert bundle.budgets == ()
    assert bundle.provenance[0].budget is None


# --- every way a declaration may not be written -------------------------------------------

MALFORMED: dict[str, str] = {
    "empty": "",
    "blank": "   ",
    "not json": "{limit: 5}",
    "not an object": "[5]",
    "a bare number": "5",
    "unknown key": '{"limit": 5, "per": "day", "burst": 2}',
    "misspelled key": '{"limit": 5, "pre": "day"}',
    "no limit": '{"per": "day"}',
    "no window": '{"limit": 5}',
    "duplicate key": '{"limit": 5, "limit": 500, "per": "day"}',
    "limit is text": '{"limit": "5", "per": "day"}',
    "limit is a flag": '{"limit": true, "per": "day"}',
    "limit is null": '{"limit": null, "per": "day"}',
    "limit is a list": '{"limit": [5], "per": "day"}',
    "limit is zero": '{"limit": 0, "per": "day"}',
    "limit is negative": '{"limit": -5, "per": "day"}',
    "limit is negative zero": '{"limit": -0.0, "per": "day"}',
    "limit is NaN": '{"limit": NaN, "per": "day"}',
    "limit is infinite": '{"limit": Infinity, "per": "day"}',
    "limit is minus infinity": '{"limit": -Infinity, "per": "day"}',
    "limit is too large": '{"limit": 1e40, "per": "day"}',
    "limit is too fine": '{"limit": 1e-30, "per": "day"}',
    "window is unknown": '{"limit": 5, "per": "week"}',
    "window is capitalised": '{"limit": 5, "per": "Day"}',
    "window is zero": '{"limit": 5, "per": 0}',
    "window is negative": '{"limit": 5, "per": -60}',
    "window is fractional": '{"limit": 5, "per": 1.5}',
    "window is a flag": '{"limit": 5, "per": true}',
    "window is null": '{"limit": 5, "per": null}',
    "argument is not text": '{"limit": 5, "per": "day", "of": 3}',
    "argument is empty": '{"limit": 5, "per": "day", "of": ""}',
    "argument is a list": '{"limit": 5, "per": "day", "of": ["amount"]}',
    "scope is unknown": '{"limit": 5, "per": "day", "scope": "tenant"}',
    "scope is a flag": '{"limit": 5, "per": "day", "scope": true}',
}


@pytest.mark.unit
@pytest.mark.parametrize("declaration", MALFORMED.values(), ids=MALFORMED.keys())
def test_a_malformed_budget_fails_the_load(declaration: str) -> None:
    with pytest.raises(ConfigurationError) as refused:
        PolicyBundle.from_text(budgeted(declaration, policy_id="refunds-daily"))

    assert "refunds-daily" in str(refused.value)
    assert "budget" in str(refused.value)


@pytest.mark.unit
def test_a_valueless_budget_annotation_fails_the_load() -> None:
    with pytest.raises(ConfigurationError, match="empty budget"):
        PolicyBundle.from_text(policy('@id("b")\n@budget'))


@pytest.mark.unit
def test_a_malformed_budget_fails_install_and_not_the_first_call() -> None:
    with pytest.raises(ConfigurationError, match="budget"):
        install(budgeted('{"limit": 5}'), counters=InMemoryCounterStore())


@pytest.mark.unit
def test_parse_budget_names_the_policy_it_was_read_from() -> None:
    with pytest.raises(ConfigurationError, match="'refunds-daily'"):
        parse_budget('{"limit": 5}', policy="refunds-daily")


# --- where a budget may be written --------------------------------------------------------


@pytest.mark.unit
def test_a_budget_on_a_forbid_fails_the_load() -> None:
    with pytest.raises(ConfigurationError, match="forbid and cannot declare a budget"):
        PolicyBundle.from_text(budgeted(FIVE_A_DAY, effect="forbid"))


@pytest.mark.unit
def test_a_budget_without_an_id_fails_the_load() -> None:
    with pytest.raises(ConfigurationError, match="declares a budget and no @id"):
        PolicyBundle.from_text(policy(budget(FIVE_A_DAY)))


@pytest.mark.unit
def test_a_budget_beside_an_empty_id_fails_the_load() -> None:
    with pytest.raises(ConfigurationError, match="no @id"):
        PolicyBundle.from_text(budgeted(FIVE_A_DAY, policy_id=""))


@pytest.mark.unit
@pytest.mark.parametrize("near_miss", ["budgets", "Budget", "BUDGET", "Budgets"])
def test_an_annotation_one_slip_from_budget_fails_the_load(near_miss: str) -> None:
    text = policy(f'@id("b")\n@{near_miss}("{{}}")')

    with pytest.raises(ConfigurationError) as refused:
        PolicyBundle.from_text(text)

    assert f"@{near_miss}" in str(refused.value)
    assert "did you mean @budget?" in str(refused.value)


@pytest.mark.unit
def test_two_budgets_under_one_id_are_named_and_no_governor_is_built_over_them() -> None:
    one = budgeted(FIVE_A_DAY, policy_id="shared")
    bundle = PolicyBundle.from_text(f"{one}\n{one}")

    assert bundle.shared_budget_ids() == ("shared",)
    with pytest.raises(ConfigurationError, match=r"more than one policy declares a budget"):
        Governor(PolicyEngine(bundle.policies), bundle=bundle, counters=InMemoryCounterStore())


@pytest.mark.unit
def test_a_budget_shares_its_id_with_a_policy_that_declares_none() -> None:
    plain = policy('@id("shared")')
    metered = budgeted(FIVE_A_DAY, policy_id="shared")

    assert PolicyBundle.from_text(f"{plain}\n{metered}").shared_budget_ids() == ()


class _Source:
    """A policy source over a literal, for a union."""

    def __init__(self, name: str, text: str) -> None:
        self.name = name
        self._text = text

    def load(self) -> PolicyBundle:
        return PolicyBundle.from_text(self._text, source=self.name)

    def current_hash(self) -> str:
        return self.load().bundle_hash


@pytest.mark.unit
def test_two_sources_declaring_the_same_budget_id_keep_separate_counters() -> None:
    text = budgeted(FIVE_A_DAY, policy_id="refunds-daily")
    union = CompositePolicySource([_Source("eu", text), _Source("us", text)]).load()

    assert [policy_id for policy_id, _ in union.budgets] == [
        "eu/refunds-daily",
        "us/refunds-daily",
    ]
    assert union.shared_budget_ids() == ()


# --- wiring: a declared budget needs somewhere to be counted ------------------------------

DECLARES = budgeted(FIVE_A_DAY, policy_id="refunds-daily")


@pytest.mark.unit
def test_install_refuses_a_declared_budget_with_no_counter_store() -> None:
    with pytest.raises(ConfigurationError) as refused:
        install(DECLARES)

    message = str(refused.value)
    assert "refunds-daily" in message
    assert "install(counters=...)" in message
    assert "SENTRYKIT_COUNTER_STORE" in message


@pytest.mark.unit
def test_a_governor_built_by_hand_refuses_it_too() -> None:
    # Building a governor is how a host reloads policy, so the check is where one is built.
    bundle = PolicyBundle.from_text(DECLARES)

    with pytest.raises(ConfigurationError, match="no counter store"):
        Governor(bundle.engine(), bundle=bundle)


@pytest.mark.unit
def test_install_reads_the_counter_store_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, clean_registry: None
) -> None:
    # Registered here as well as by entry point, so the test does not depend on what the
    # installed distribution's metadata advertises.
    register_counter_store("memory")(InMemoryCounterStore)
    monkeypatch.setenv("SENTRYKIT_COUNTER_STORE", "memory://")

    governor = install(DECLARES)

    assert isinstance(governor.counters, InMemoryCounterStore)


@pytest.mark.unit
def test_install_takes_a_built_counter_store_and_keeps_the_reference() -> None:
    counters = InMemoryCounterStore()

    assert install(DECLARES, counters=counters).counters is counters


@pytest.mark.unit
def test_install_refuses_something_that_is_not_a_counter_store() -> None:
    with pytest.raises(ConfigurationError, match="CounterStore"):
        install(DECLARES, counters=object())  # type: ignore[arg-type]


@pytest.mark.unit
def test_install_refuses_two_counter_stores() -> None:
    with pytest.raises(ConfigurationError, match="only one counter store"):
        install(DECLARES, counters=[InMemoryCounterStore(), InMemoryCounterStore()])  # type: ignore[arg-type]


@pytest.mark.unit
def test_a_policy_set_with_no_budget_needs_no_counter_store() -> None:
    assert install(policy('@id("plain")')).counters is None


# --- the arithmetic -----------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    "value",
    [
        True,
        False,
        None,
        "5",
        "",
        b"5",
        [5],
        {"amount": 5},
        float("nan"),
        float("inf"),
        float("-inf"),
        Decimal("NaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
        -1,
        -0.01,
        Decimal("-5"),
        10**40,
        1e-30,
        Decimal("1E-30"),
        complex(1, 0),
        object(),
    ],
    ids=repr,
)
def test_a_value_that_is_not_a_countable_amount_has_none(value: object) -> None:
    assert amount_of(value) is None


@pytest.mark.unit
@pytest.mark.parametrize(
    ("value", "amount"),
    [
        (0, Decimal(0)),
        (1, Decimal(1)),
        (0.1, Decimal("0.1")),
        (2.50, Decimal("2.5")),
        (Decimal("19.99"), Decimal("19.99")),
        (0.0, Decimal("0.0")),
        (-0.0, Decimal("-0.0")),
    ],
)
def test_a_number_of_zero_or_more_is_its_exact_decimal(value: object, amount: Decimal) -> None:
    assert amount_of(value) == amount


@pytest.mark.unit
def test_a_tenth_and_two_tenths_are_three_tenths() -> None:
    assert 0.1 + 0.2 != 0.3
    assert spend(amount_of(0.1) or Decimal(0), amount_of(0.2) or Decimal(0)) == Decimal("0.3")


@pytest.mark.unit
@given(
    st.lists(
        st.decimals(min_value=0, max_value=10**12, allow_nan=False, allow_infinity=False, places=6),
        max_size=40,
    )
)
def test_a_sum_of_amounts_is_exact_however_many_there_are(amounts: list[Decimal]) -> None:
    total = Decimal(0)
    for amount in amounts:
        metered = amount_of(amount)
        assert metered is not None
        total = spend(total, metered)

    # Integer arithmetic in millionths says what the exact sum is.
    assert total * 10**6 == sum(int(amount * 10**6) for amount in amounts)


@pytest.mark.unit
@given(st.one_of(st.integers(), st.floats(), st.decimals(), st.text(), st.booleans(), st.none()))
def test_an_amount_is_never_negative_never_not_a_number_and_never_a_flag(value: Any) -> None:
    amount = amount_of(value)

    if amount is not None:
        assert not isinstance(value, bool)
        assert amount.is_finite()
        assert amount >= 0


@pytest.mark.unit
@given(
    st.datetimes(
        min_value=datetime(1971, 1, 1), max_value=datetime(2200, 1, 1), timezones=st.just(UTC)
    ),
    st.integers(min_value=1, max_value=10**7),
)
def test_a_moment_always_falls_inside_the_window_it_is_assigned(now: datetime, per: int) -> None:
    start = Budget(limit=Decimal(1), per=per).window_start(now)

    assert start % per == 0
    assert start <= now.timestamp() < start + per


@pytest.mark.unit
def test_windows_are_aligned_to_the_epoch_in_utc_whatever_zone_the_clock_is_in() -> None:
    daily = Budget(limit=Decimal(1), per=86400)
    noon = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    midnight = int(datetime(2026, 12, 19, tzinfo=UTC).timestamp())

    assert daily.window_start(noon) == midnight
    assert daily.window_start(noon.astimezone(timezone(timedelta(hours=9)))) == midnight
    # A naive clock is read as UTC, like every other timestamp in a decision.
    assert daily.window_start(noon.replace(tzinfo=None)) == midnight
    assert daily.window_start(noon + timedelta(hours=12)) == midnight + 86400


@pytest.mark.unit
def test_a_budget_is_counted_for_the_principal_or_for_everyone() -> None:
    alice = 'User::"alice"'

    assert Budget(Decimal(1), 60).subject(alice) == alice
    assert Budget(Decimal(1), 60, scope="everyone").subject(alice) == EVERYONE


@pytest.mark.unit
@pytest.mark.parametrize(
    ("declaration", "said"),
    [
        (
            '{"limit": 500, "per": "day", "of": "amount"}',
            "500 of amount per day, for each principal",
        ),
        (
            '{"limit": 20, "per": "minute", "scope": "everyone"}',
            "20 calls per minute, shared by everyone",
        ),
        ('{"limit": 2.50, "per": 90}', "2.50 calls per 90 seconds, for each principal"),
        ('{"limit": 1e3, "per": "hour"}', "1000 calls per hour, for each principal"),
    ],
)
def test_a_budget_says_itself_in_words(declaration: str, said: str) -> None:
    assert declared(declaration).describe() == said


@pytest.mark.unit
def test_a_number_is_rendered_as_plain_digits() -> None:
    assert decimal_text(Decimal("1E+3")) == "1000"
    assert decimal_text(Decimal("0.10")) == "0.10"
    assert not math.isnan(float(decimal_text(Decimal("0"))))


@pytest.mark.unit
def test_a_use_knows_whether_it_fits_and_what_is_left() -> None:
    daily = Budget(limit=Decimal(10), per=86400)
    use = BudgetUse(policy="b", budget=daily, window_start=0, amount=Decimal(4))

    assert use.fits and use.remaining is None  # the usage is not known yet
    assert BudgetUse("b", daily, 0, Decimal(4), used=Decimal(6)).fits
    assert not BudgetUse("b", daily, 0, Decimal(4), used=Decimal(7)).fits
    assert BudgetUse("b", daily, 0, Decimal(4), used=Decimal(7)).remaining == Decimal(3)
    # After a charge the usage already includes the call.
    assert BudgetUse("b", daily, 0, Decimal(4), status="charged", used=Decimal(10)).fits
    assert use.resets_at == 86400
