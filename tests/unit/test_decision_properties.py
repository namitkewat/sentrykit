"""Properties of the decision, stated once and checked against generated input.

The example-based suites pin the cases somebody thought of. These state the invariants those
cases are instances of, and let the generator look for the one nobody thought of:

1. Whatever a caller sends, a governed value that reaches the callable satisfies every rule
   that governs it.
2. Whatever a caller sends, a principal holding no permit is not allowed — under either fail
   mode, because no supplied value may turn a denial into an engine failure — and a
   conditional permit is satisfied only by meeting its condition, never by failing it.
3. Layering a ceiling over a grant only ever narrows.
4. A rule never raises, whatever it is asked about.
"""

from __future__ import annotations

import enum
import logging
from collections.abc import Iterator
from decimal import Decimal

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import AuthzDenied, ReservedKey, SentrykitError, UnrepresentableValue

ACTION = EntityRef("Action", "desk.act")

PERMIT_ALL = PolicyEngine('@id("anyone") permit (principal, action, resource);')
ADMIN_ONLY = PolicyEngine('@id("admin") permit (principal == User::"admin", action, resource);')

RELAXED = settings(
    max_examples=300,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)


@pytest.fixture(autouse=True)
def _quiet_operational_log() -> Iterator[None]:
    """Thousands of generated refusals would otherwise each write a line."""
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


class Env(enum.Enum):
    DEV = "dev"
    PROD = "prod"
    QA = "qa"


def act(
    limit: int = 10,
    env: str = "dev",
    stage: Env = Env.DEV,
    flag: bool = False,
    amount: Decimal = Decimal(1),
    tags: list[str] | None = None,
    payload: object = None,
) -> dict[str, object]:
    return {}


SPEC = ArgumentSpec.from_callable(act)

# --- strategies ------------------------------------------------------------------------

MEMBERS = st.sampled_from(["dev", "prod", "qa", "5", "1", "true", 0, 1, 5, 10, 100, True, False])
"""Deliberately small and overlapping, so generated proposals collide with generated rules."""

SPELLINGS = st.one_of(
    MEMBERS,
    st.sampled_from([b"prod", b"dev", "PROD", " prod", 5.0, 1.0, "5.0", "yes", "0x5", Env.PROD]),
    st.integers(min_value=-(2**70), max_value=2**70),
    st.floats(allow_nan=True, allow_infinity=True),
    st.decimals(allow_nan=True, allow_infinity=True, places=2),
    st.text(max_size=6),
    st.sampled_from(["\ud800", "x\udfff"]),
    st.none(),
)
"""Values a caller might send for a scalar parameter, in every spelling that might coerce."""

NESTED = st.recursive(
    SPELLINGS,
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(
            st.sampled_from(["a", "prod", "env", "__entity", "\ud800"]), children, max_size=3
        ),
    ),
    max_leaves=8,
)

PATTERNS = st.sampled_from([None, "dev|qa", "[a-z]+", r"\d+", "prod", ".*"])


@st.composite
def constraints(draw: st.DrawFn, *, with_default: bool = True) -> ArgumentConstraint:
    fields: dict[str, object] = {}
    if draw(st.booleans()):
        fields["allow"] = tuple(draw(st.lists(MEMBERS, max_size=4)))
    if draw(st.booleans()):
        fields["deny"] = tuple(draw(st.lists(MEMBERS, max_size=4)))
    pattern = draw(PATTERNS)
    if pattern is not None:
        fields["pattern"] = pattern
    if draw(st.booleans()):
        fields["minimum"] = draw(st.integers(-5, 20))
    if draw(st.booleans()):
        fields["maximum"] = draw(st.integers(-5, 120))
    if with_default and draw(st.booleans()):
        fields["default"] = draw(SPELLINGS)
    return ArgumentConstraint(**fields)  # type: ignore[arg-type]


GOVERNED = ("limit", "env", "stage", "flag", "amount", "tags", "payload")


@st.composite
def constraint_sets(draw: st.DrawFn) -> ConstraintSet:
    names = draw(st.lists(st.sampled_from(GOVERNED), unique=True, max_size=4))
    return ConstraintSet(arguments={name: draw(constraints()) for name in names})


@st.composite
def proposals(draw: st.DrawFn) -> dict[str, object]:
    names = draw(st.lists(st.sampled_from(GOVERNED), unique=True, max_size=len(GOVERNED)))
    return {name: draw(NESTED if name in ("tags", "payload") else SPELLINGS) for name in names}


# --- 1. what reaches the callable satisfies its rules ----------------------------------


@RELAXED
@given(granted=constraint_sets(), proposed=proposals(), strict=st.booleans())
def test_no_governed_value_reaches_the_callable_unless_its_rule_admits_it(
    granted: ConstraintSet, proposed: dict[str, object], strict: bool
) -> None:
    governor = Governor(PERMIT_ALL, Settings(arg_handling="strict" if strict else "lenient"))
    principal = Principal(id="u1", constraints={"desk.act": granted})

    try:
        plan = governor.plan(SPEC, principal=principal, action=ACTION, proposed=proposed)
    except SentrykitError:
        return  # a refusal passes nothing to the callable

    positional, keyword = SPEC.split(plan.processed)
    received = SPEC.signature.bind(*positional, **keyword)
    received.apply_defaults()
    for name, constraint in granted.arguments.items():
        rejection = constraint.check(name, received.arguments[name])
        assert rejection is None, (name, received.arguments[name], rejection.rule)


@RELAXED
@given(granted=constraint_sets(), ceiling=constraint_sets(), proposed=proposals())
def test_a_value_that_reaches_the_callable_satisfies_a_ceiling_as_well_as_the_grant(
    granted: ConstraintSet, ceiling: ConstraintSet, proposed: dict[str, object]
) -> None:
    # The engine reads ceilings off a policy bundle; the layering itself is the constraint
    # algebra, so it is exercised here by handing the engine the intersection it would build.
    layered = granted.intersected_with(ceiling)
    governor = Governor(PERMIT_ALL, Settings())
    principal = Principal(id="u1", constraints={"desk.act": layered})

    try:
        plan = governor.plan(SPEC, principal=principal, action=ACTION, proposed=proposed)
    except SentrykitError:
        return

    for name, value in plan.processed.items():
        for layer in (granted, ceiling):
            constraint = layer.arguments.get(name)
            if constraint is not None:
                assert constraint.check(name, value) is None, (name, value)


# --- 2. no supplied value turns a denial into an engine failure ------------------------


@RELAXED
@given(proposed=proposals(), fail_mode=st.sampled_from(["open", "closed"]))
def test_a_principal_with_no_permit_is_never_allowed_whatever_they_send(
    proposed: dict[str, object], fail_mode: str
) -> None:
    governor = Governor(ADMIN_ONLY, Settings(fail_mode=fail_mode))  # type: ignore[arg-type]

    with pytest.raises((AuthzDenied, ReservedKey, UnrepresentableValue)) as caught:
        governor.plan(SPEC, principal=Principal(id="u1"), action=ACTION, proposed=proposed)

    if isinstance(caught.value, AuthzDenied):
        assert caught.value.engine_errors == [], proposed


@RELAXED
@given(
    entity_type=st.one_of(
        st.text(max_size=8), st.sampled_from(["User", "A::B", "", "if", "__cedar"])
    ),
    entity_id=st.one_of(st.text(max_size=8), st.just("\ud800")),
    fail_mode=st.sampled_from(["open", "closed"]),
)
def test_a_caller_chosen_entity_reference_never_makes_the_request_unreadable(
    entity_type: str, entity_id: str, fail_mode: str
) -> None:
    governor = Governor(ADMIN_ONLY, Settings(fail_mode=fail_mode))  # type: ignore[arg-type]
    proposed = {"payload": EntityRef(entity_type, entity_id)}

    with pytest.raises((AuthzDenied, UnrepresentableValue)) as caught:
        governor.plan(SPEC, principal=Principal(id="u1"), action=ACTION, proposed=proposed)

    if isinstance(caught.value, AuthzDenied):
        assert caught.value.engine_errors == [], proposed


READS_ARGUMENTS = PolicyEngine(
    """
@id("negative-payloads-only")
permit (principal, action, resource)
when { context.args has payload && context.args.payload < 0 };

@id("never-large-limits")
forbid (principal, action, resource)
when { context.args has limit && context.args.limit > 1000 };
"""
)
"""Every policy here reads an argument with a typed operator, so each fails to evaluate on a
value of another type — and the caller chooses the type."""


@RELAXED
@given(proposed=proposals(), fail_mode=st.sampled_from(["open", "closed"]))
def test_a_conditional_permit_is_only_ever_satisfied_by_meeting_its_condition(
    proposed: dict[str, object], fail_mode: str
) -> None:
    governor = Governor(READS_ARGUMENTS, Settings(fail_mode=fail_mode))  # type: ignore[arg-type]

    try:
        plan = governor.plan(SPEC, principal=Principal(id="u1"), action=ACTION, proposed=proposed)
    except SentrykitError:
        return

    # Stated against the policy text rather than against the engine's own verdict: the call
    # went ahead, so the permit's condition must actually hold and the forbid's must not.
    payload = plan.invocation.proposed.get("payload")
    limit = plan.invocation.proposed.get("limit")
    assert isinstance(payload, int) and not isinstance(payload, bool) and payload < 0, proposed
    assert not (isinstance(limit, int) and not isinstance(limit, bool) and limit > 1000), proposed


# --- 3. intersection only narrows ------------------------------------------------------


@RELAXED
@given(
    first=constraints(with_default=False),
    second=constraints(with_default=False),
    value=st.one_of(SPELLINGS, NESTED),
)
def test_a_value_the_intersection_admits_is_admitted_by_both_sides(
    first: ArgumentConstraint, second: ArgumentConstraint, value: object
) -> None:
    if first.intersected_with(second).check("x", value) is None:
        assert first.check("x", value) is None
        assert second.check("x", value) is None


@RELAXED
@given(
    first=constraints(with_default=False),
    second=constraints(with_default=False),
    value=st.one_of(SPELLINGS, NESTED),
)
def test_a_value_both_sides_admit_is_admitted_by_the_intersection(
    first: ArgumentConstraint, second: ArgumentConstraint, value: object
) -> None:
    # The other direction: intersecting must not refuse something neither rule refuses, or a
    # ceiling would break calls it has no opinion about.
    if first.check("x", value) is None and second.check("x", value) is None:
        assert first.intersected_with(second).check("x", value) is None


# --- 4. a rule never raises ------------------------------------------------------------


class _Hostile:
    """Raises from everything a rule might ask of it."""

    def __eq__(self, other: object) -> bool:
        raise RuntimeError("eq")

    def __hash__(self) -> int:
        raise RuntimeError("hash")

    def __iter__(self) -> Iterator[object]:
        raise RuntimeError("iter")

    def __len__(self) -> int:
        raise RuntimeError("len")

    def __contains__(self, item: object) -> bool:
        raise RuntimeError("contains")

    def __fspath__(self) -> str:
        raise RuntimeError("fspath")


@RELAXED
@given(
    constraint=constraints(),
    value=st.one_of(NESTED, st.builds(_Hostile), st.builds(object), st.just(complex(1, 2))),
)
def test_a_rule_never_raises_whatever_it_is_asked_about(
    constraint: ArgumentConstraint, value: object
) -> None:
    constraint.check("x", value)
    ConstraintSet(arguments={"x": constraint}).filter({"x": value, "y": value})
    constraint.inconsistencies()
