"""Collection-aware argument rules: ``each``, ``min_items``, ``max_items`` and ``max_length``.

The rules written about one value — an allow-set, a pattern, a bound — refuse a list outright,
because admitting a list on the strength of its elements would widen a rule nobody wrote about
lists. These are the rules a host says so with. Three properties run through every block
below and are worth reading the test names for:

* **Opt-in.** A constraint that does not say ``each`` treats a list exactly as it always has.
  The last block pins that, reason for reason.
* **Whole-argument.** One element that fails rejects the argument, and the default refills
  it. Nothing is filtered out of a list to make the rest acceptable.
* **Checked at the write.** A collection constraint no value could satisfy is refused when a
  store or a policy file states it, like every other constraint.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Annotated
from uuid import UUID

import pytest
from hypothesis import given
from hypothesis import strategies as st

from sentrykit.audit import AuditTrail
from sentrykit.cedar import Entity, EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.constraints import (
    CEILING_RULES,
    ArgumentConstraint,
    ConstraintSet,
    parse_ceiling,
)
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor, Plan
from sentrykit.errors import (
    ArgumentRejected,
    ConfigurationError,
    NoValidArguments,
    SentrykitError,
    SignatureDefaultRejected,
)
from sentrykit.integrations.base import error_payload
from sentrykit.masking import Masker, Sensitive, withhold_pattern
from sentrykit.stores.base import GrantSpec, PolicyBundle
from sentrykit.stores.jsonfile import JsonFileGrantStore
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryGrantStore, check_grant

ALICE = EntityRef("User", "alice")
SEARCH = EntityRef("Action", "tool.search_orders")
SEARCH_UID = 'Action::"tool.search_orders"'
ORDERS_TOOL = EntityRef("Tool", "orders")
PERMIT_ALL = '@id("anyone") permit (principal, action, resource);'

MONDAY = datetime(2026, 8, 17, 12, 0, tzinfo=UTC)
TUESDAY = datetime(2026, 8, 18, 12, 0, tzinfo=UTC)

REGIONS = ArgumentConstraint(each=ArgumentConstraint(allow=("eu", "us")))
"""Every element must be a permitted region: the constraint most of these tests use."""


class Region(Enum):
    EU = "eu"
    US = "us"
    APAC = "apac"


class Unreadable(list[object]):
    """A list whose iteration fails part-way, as a lazy or a broken container can."""

    def __iter__(self) -> Iterator[object]:
        yield "eu"
        raise RuntimeError("the rest could not be read")


def search(regions: list[str] | None = None, q: str = "") -> dict[str, object]:
    """The protected callable the end-to-end tests plan against."""
    return {"regions": regions, "q": q}


SPEC = ArgumentSpec.from_callable(search)


def _principal(**constraints: ArgumentConstraint) -> Principal:
    return Principal(
        id="alice", constraints={SEARCH_UID: ConstraintSet(arguments=dict(constraints))}
    )


def _governor(**settings: object) -> Governor:
    return Governor(PolicyEngine(PERMIT_ALL), Settings(**settings))  # type: ignore[arg-type]


def _ceiling_policy(ceiling: dict[str, object]) -> str:
    """One permit carrying ``ceiling``, escaped as a Cedar string literal has to be."""
    declared = json.dumps(ceiling).replace('"', '\\"')
    return (
        f'@id("support-may-search")\n@constraints("{declared}")\n'
        "permit (principal, action, resource);\n"
    )


def _rejected(constraint: ArgumentConstraint, value: object) -> tuple[str, str]:
    rejection = constraint.check("arg", value)
    assert rejection is not None
    return rejection.rule, rejection.reason


# --- each: every element answers to the nested constraint ---------------------------------


@pytest.mark.unit
def test_a_list_whose_every_element_is_permitted_is_accepted() -> None:
    assert REGIONS.check("regions", ["eu", "us", "eu"]) is None


@pytest.mark.unit
def test_one_element_outside_the_allow_set_rejects_the_whole_list() -> None:
    proposed = ["eu", "apac", "us"]

    rejection = REGIONS.check("regions", proposed)

    assert rejection is not None
    assert rejection.name == "regions"
    assert rejection.rule == "each"
    # The argument is what is refused, so the argument is what the rejection carries.
    assert rejection.value is proposed


@pytest.mark.unit
def test_the_reason_names_the_first_offending_element_by_index_and_by_its_own_reason() -> None:
    _, reason = _rejected(REGIONS, ["eu", "apac", "mars"])

    assert reason == (
        "Element at index 1 is not acceptable: Value is not one of the permitted values"
    )


@pytest.mark.unit
def test_the_reason_does_not_echo_the_offending_element() -> None:
    """A reason reaches logs and error bodies; the value travels separately, and masked."""
    _, reason = _rejected(REGIONS, ["eu", "SECRET-REGION"])

    assert "SECRET-REGION" not in reason


@pytest.mark.unit
def test_an_empty_collection_has_no_element_to_fail() -> None:
    assert REGIONS.check("regions", []) is None


@pytest.mark.unit
@pytest.mark.parametrize("kind", [list, tuple, set, frozenset])
def test_a_list_a_tuple_a_set_and_a_frozenset_are_all_read_element_by_element(
    kind: type,
) -> None:
    assert REGIONS.check("regions", kind(["eu", "us"])) is None
    assert _rejected(REGIONS, kind(["eu", "apac"]))[0] == "each"


@pytest.mark.unit
def test_a_set_has_no_order_so_its_reason_names_no_index() -> None:
    _, reason = _rejected(REGIONS, {"apac"})

    assert reason == "An element is not acceptable: Value is not one of the permitted values"


@pytest.mark.unit
@pytest.mark.parametrize(
    "value",
    ["eu", b"eu", 5, None, True, {"eu": 1}, iter(["eu"]), (item for item in ["eu"])],
    ids=["str", "bytes", "int", "none", "bool", "mapping", "iterator", "generator"],
)
def test_a_value_that_is_not_a_collection_is_rejected_under_each(value: object) -> None:
    assert _rejected(REGIONS, value) == (
        "each",
        "Value is not a collection, so its elements cannot be checked",
    )


@pytest.mark.unit
def test_a_string_is_one_value_and_is_never_read_character_by_character() -> None:
    letters = ArgumentConstraint(each=ArgumentConstraint(allow=("e", "u")))

    assert letters.check("regions", ["e", "u"]) is None
    assert _rejected(letters, "eu")[0] == "each"


@pytest.mark.unit
def test_an_iterator_is_refused_without_being_consumed() -> None:
    """Reading it would spend what the callable is about to receive."""
    proposed = iter(["eu", "us"])

    assert REGIONS.check("regions", proposed) is not None
    assert list(proposed) == ["eu", "us"]


@pytest.mark.unit
def test_each_element_must_match_the_nested_pattern_in_full() -> None:
    orders = ArgumentConstraint(each=ArgumentConstraint(pattern="ord-[0-9]+"))

    assert orders.check("ids", ["ord-1", "ord-22"]) is None
    assert _rejected(orders, ["ord-1", "ord-2x"]) == (
        "each",
        "Element at index 1 is not acceptable: "
        "Value does not match the required pattern 'ord-[0-9]+'",
    )


@pytest.mark.unit
def test_each_element_must_sit_within_the_nested_bounds() -> None:
    ids = ArgumentConstraint(each=ArgumentConstraint(minimum=1, maximum=100))

    assert ids.check("ids", [1, 50, 100]) is None
    assert _rejected(ids, [1, 101]) == (
        "each",
        "Element at index 1 is not acceptable: Value is above the maximum of 100",
    )
    assert _rejected(ids, [0])[1].endswith("Value is below the minimum of 1")


@pytest.mark.unit
def test_an_element_is_judged_exactly_as_a_lone_value_would_be() -> None:
    """``True`` is still not ``1`` and a string is still not a number, one level down."""
    ids = ArgumentConstraint(each=ArgumentConstraint(allow=(1, 2), maximum=10))

    assert _rejected(ids, [1, True])[1].endswith("Value is not one of the permitted values")
    assert _rejected(ArgumentConstraint(each=ArgumentConstraint(maximum=10)), [1, "2"])[1].endswith(
        "Value is not a number and cannot be compared against a maximum"
    )


@pytest.mark.unit
def test_a_deny_set_under_each_reads_inside_every_element() -> None:
    targets = ArgumentConstraint(each=ArgumentConstraint(deny=("prod",)))

    assert targets.check("targets", ["dev", "staging"]) is None
    assert _rejected(targets, ["dev", "prod"]) == (
        "each",
        "Element at index 1 is not acceptable: Value is explicitly denied",
    )


@pytest.mark.unit
def test_a_deny_set_beside_each_still_reads_the_whole_collection_first() -> None:
    """``deny`` belongs to both vocabularies, and it runs before the elements are judged."""
    targets = ArgumentConstraint(deny=("prod",), each=ArgumentConstraint(pattern="[a-z]+"))

    assert targets.check("targets", ["dev", "staging"]) is None
    assert _rejected(targets, ["dev", "prod"]) == (
        "deny-set",
        "Value contains an explicitly denied value",
    )
    assert _rejected(targets, ["dev", "QA"])[0] == "each"


@pytest.mark.unit
def test_a_list_of_lists_is_governed_by_each_inside_each() -> None:
    grid = ArgumentConstraint(each=ArgumentConstraint(each=ArgumentConstraint(maximum=9)))

    assert grid.check("grid", [[1, 2], [3]]) is None
    assert _rejected(grid, [[1, 2], [3, 10]]) == (
        "each",
        "Element at index 1 is not acceptable: "
        "Element at index 1 is not acceptable: Value is above the maximum of 9",
    )
    # An inner element that is not itself a collection fails the inner ``each``.
    assert _rejected(grid, [[1], 2])[1] == (
        "Element at index 1 is not acceptable: "
        "Value is not a collection, so its elements cannot be checked"
    )


@pytest.mark.unit
def test_three_levels_of_each_are_applied_and_a_fourth_refuses_every_value() -> None:
    """Fail closed on a constraint nested past what a store would have accepted."""
    leaf = ArgumentConstraint(maximum=9)
    three = ArgumentConstraint(each=ArgumentConstraint(each=ArgumentConstraint(each=leaf)))
    four = ArgumentConstraint(each=three)

    assert three.check("cube", [[[1, 2]]]) is None
    assert _rejected(three, [[[1, 10]]])[0] == "each"
    assert four.check("tesseract", []) is None  # nothing to read, nothing to refuse
    assert _rejected(four, [[[[1]]]])[1].endswith(
        "Value cannot be checked because its element rules nest too deep"
    )


@pytest.mark.unit
def test_a_collection_that_cannot_be_read_to_the_end_is_rejected_rather_than_raised() -> None:
    assert _rejected(REGIONS, Unreadable()) == (
        "each",
        "Value could not be read element by element",
    )


@pytest.mark.unit
def test_a_list_that_contains_itself_is_judged_without_recursing_forever() -> None:
    loop: list[object] = ["eu"]
    loop.append(loop)

    assert _rejected(REGIONS, loop)[0] == "each"


@pytest.mark.unit
def test_an_accepted_list_is_kept_as_the_very_object_the_caller_proposed() -> None:
    """Nothing is copied, reordered or trimmed on the way through."""
    proposed = ["eu", "us"]

    kept, rejected = ConstraintSet(arguments={"regions": REGIONS}).filter({"regions": proposed})

    assert rejected == ()
    assert kept["regions"] is proposed


@pytest.mark.unit
def test_a_rejected_list_is_dropped_whole_and_never_kept_in_part() -> None:
    """Filtering the bad element out would hand the callable a list nobody proposed.

    For an exclusion list that is a *widening*: drop the entry the policy disliked from
    ``exclude_regions`` and the callable now touches a region the caller asked it to skip.
    """
    kept, rejected = ConstraintSet(arguments={"regions": REGIONS}).filter(
        {"regions": ["eu", "apac"], "q": "boots"}
    )

    assert kept == {"q": "boots"}
    assert [(item.name, item.rule) for item in rejected] == [("regions", "each")]


# --- typed elements are read as a grant could have spelled them ---------------------------


@pytest.mark.unit
def test_enum_members_in_a_list_are_compared_as_their_values() -> None:
    assert REGIONS.check("regions", [Region.EU, Region.US]) is None
    assert _rejected(REGIONS, [Region.EU, Region.APAC])[1].startswith("Element at index 1")


@pytest.mark.unit
def test_uuids_in_a_list_are_compared_as_their_text() -> None:
    known = "12345678-1234-5678-1234-567812345678"
    ids = ArgumentConstraint(each=ArgumentConstraint(allow=(known,)))

    assert ids.check("ids", [UUID(known)]) is None
    assert _rejected(ids, [UUID(known), UUID(int=7)])[0] == "each"


@pytest.mark.unit
def test_paths_in_a_list_are_matched_against_the_nested_pattern_as_text() -> None:
    reports = ArgumentConstraint(each=ArgumentConstraint(pattern="reports/[a-z]+[.]csv"))

    assert reports.check("files", [PurePosixPath("reports/daily.csv")]) is None
    assert _rejected(reports, [PurePosixPath("secrets/keys.csv")])[0] == "each"


# --- min_items and max_items ---------------------------------------------------------------


@pytest.mark.unit
def test_a_collection_at_the_item_limit_is_accepted_and_one_above_it_is_rejected() -> None:
    few = ArgumentConstraint(max_items=2)

    assert few.check("ids", [1, 2]) is None
    assert _rejected(few, [1, 2, 3]) == (
        "max-items",
        "Value holds more than the maximum of 2 items",
    )


@pytest.mark.unit
def test_a_collection_below_the_minimum_number_of_items_is_rejected() -> None:
    some = ArgumentConstraint(min_items=1)

    assert some.check("ids", [1]) is None
    assert _rejected(some, []) == (
        "min-items",
        "Value holds fewer than the minimum of 1 items",
    )


@pytest.mark.unit
@pytest.mark.parametrize("kind", [list, tuple, set, frozenset])
def test_item_limits_count_the_elements_of_every_collection_type(kind: type) -> None:
    pair = ArgumentConstraint(min_items=2, max_items=2)

    assert pair.check("ids", kind([1, 2])) is None
    assert _rejected(pair, kind([1]))[0] == "min-items"
    assert _rejected(pair, kind([1, 2, 3]))[0] == "max-items"


@pytest.mark.unit
def test_item_limits_count_the_keys_of_a_mapping() -> None:
    few = ArgumentConstraint(max_items=2)

    assert few.check("filters", {"a": [1, 2, 3], "b": None}) is None
    assert _rejected(few, {"a": 1, "b": 2, "c": 3})[0] == "max-items"


@pytest.mark.unit
@pytest.mark.parametrize(
    "value",
    ["abc", b"abc", 3, None, iter([1])],
    ids=["str", "bytes", "int", "none", "iterator"],
)
def test_a_value_with_no_items_to_count_is_not_comparable_against_an_item_limit(
    value: object,
) -> None:
    """A string's length is not a number of items; that is what ``max_length`` is for."""
    assert _rejected(ArgumentConstraint(max_items=5), value) == (
        "not-comparable",
        "Value is not a collection and cannot be compared against a maximum number of items",
    )
    assert _rejected(ArgumentConstraint(min_items=0), value) == (
        "not-comparable",
        "Value is not a collection and cannot be compared against a minimum number of items",
    )


@pytest.mark.unit
def test_the_number_of_items_is_judged_before_any_of_them_is_read() -> None:
    """Size before content: the coarse rule answers first."""
    bounded = ArgumentConstraint(max_items=2, each=ArgumentConstraint(allow=("eu", "us")))

    assert _rejected(bounded, ["apac", "apac", "apac"])[0] == "max-items"
    assert _rejected(bounded, ["apac"])[0] == "each"


@pytest.mark.unit
def test_min_items_is_how_an_empty_list_is_refused_under_each() -> None:
    non_empty = ArgumentConstraint(min_items=1, each=ArgumentConstraint(allow=("eu",)))

    assert _rejected(non_empty, [])[0] == "min-items"
    assert non_empty.check("regions", ["eu"]) is None


# --- max_length ----------------------------------------------------------------------------


@pytest.mark.unit
def test_a_string_at_the_maximum_length_is_accepted_and_a_longer_one_is_rejected() -> None:
    short = ArgumentConstraint(max_length=5)

    assert short.check("q", "boots") is None
    assert _rejected(short, "sandal") == (
        "max-length",
        "Value is longer than the maximum length of 5",
    )


@pytest.mark.unit
def test_a_string_is_measured_in_characters_and_not_in_encoded_bytes() -> None:
    short = ArgumentConstraint(max_length=5)

    assert len("héllo".encode()) == 6
    assert short.check("q", "héllo") is None


@pytest.mark.unit
def test_bytes_are_measured_in_bytes() -> None:
    short = ArgumentConstraint(max_length=5)

    assert short.check("blob", b"12345") is None
    assert _rejected(short, "héllo".encode())[0] == "max-length"
    assert _rejected(short, b"\xff\xfe\xfd\xfc\xfb\xfa")[0] == "max-length"


@pytest.mark.unit
@pytest.mark.parametrize(
    "value", [12345, 1.5, None, ["a"], {"a": 1}], ids=["int", "float", "none", "list", "dict"]
)
def test_a_value_that_is_not_a_string_is_not_comparable_against_a_maximum_length(
    value: object,
) -> None:
    assert _rejected(ArgumentConstraint(max_length=5), value) == (
        "not-comparable",
        "Value is not a string and cannot be compared against a maximum length",
    )


@pytest.mark.unit
def test_a_typed_value_is_measured_as_the_text_a_pattern_would_match() -> None:
    assert ArgumentConstraint(max_length=2).check("region", Region.EU) is None
    assert _rejected(ArgumentConstraint(max_length=2), Region.APAC)[0] == "max-length"
    assert ArgumentConstraint(max_length=36).check("id", UUID(int=7)) is None
    assert _rejected(ArgumentConstraint(max_length=35), UUID(int=7))[0] == "max-length"


@pytest.mark.unit
def test_the_length_is_judged_before_the_pattern_is_run() -> None:
    """Which also bounds what a regular expression is ever matched against."""
    tag = ArgumentConstraint(max_length=4, pattern="[a-z]+")

    assert tag.check("tag", "abcd") is None
    assert _rejected(tag, "ABCDEFGH")[0] == "max-length"
    assert _rejected(tag, "ABCD")[0] == "pattern"


@pytest.mark.unit
def test_max_length_under_each_bounds_every_string_in_a_list() -> None:
    tags = ArgumentConstraint(max_items=3, each=ArgumentConstraint(max_length=4))

    assert tags.check("tags", ["new", "sale"]) is None
    assert _rejected(tags, ["new", "clearance"]) == (
        "each",
        "Element at index 1 is not acceptable: Value is longer than the maximum length of 4",
    )


# --- reject and refill: the default replaces the whole argument ---------------------------


@pytest.mark.unit
def test_a_rejected_list_is_replaced_by_the_default_and_not_repaired() -> None:
    constraints = ConstraintSet(
        arguments={
            "regions": ArgumentConstraint(
                each=ArgumentConstraint(allow=("eu", "us")), default=["eu"]
            )
        }
    )

    kept, rejected = constraints.filter({"regions": ["eu", "us", "apac"], "q": "boots"})
    filled = constraints.inject_defaults(kept, ("regions", "q"))

    assert [item.rule for item in rejected] == ["each"]
    # The grant's own list -- not the caller's with ``apac`` taken out of it.
    assert filled.arguments == {"q": "boots", "regions": ["eu"]}
    assert filled.applied == {"regions": ["eu"]}
    assert filled.withheld == ()


@pytest.mark.unit
def test_a_default_that_fails_the_element_rule_is_withheld_rather_than_injected() -> None:
    """Omitting the argument is not a way around the rule on its elements."""
    constraints = ConstraintSet(
        arguments={
            "regions": ArgumentConstraint(
                each=ArgumentConstraint(allow=("eu", "us")), default=["apac"], policy="g-1"
            )
        }
    )

    filled = constraints.inject_defaults({}, ("regions",))

    assert filled.arguments == {}
    assert [(item.name, item.rule, item.policy) for item in filled.withheld] == [
        ("regions", "each", "g-1")
    ]


@pytest.mark.unit
def test_the_governor_narrows_an_over_broad_list_to_the_principals_default() -> None:
    principal = _principal(
        regions=ArgumentConstraint(
            each=ArgumentConstraint(allow=("eu", "us")), default=["eu"], policy="grant-regions"
        )
    )

    plan = _governor().plan(
        SPEC,
        principal=principal,
        action=SEARCH,
        proposed={"regions": ["eu", "apac"], "q": "boots"},
    )

    assert plan.allowed is True
    assert plan.processed == {"regions": ["eu"], "q": "boots"}
    assert plan.defaults_applied == {"regions": ["eu"]}
    assert [(item.name, item.rule, item.policy) for item in plan.rejected] == [
        ("regions", "each", "grant-regions")
    ]


@pytest.mark.unit
def test_the_governor_passes_a_fully_permitted_list_through_untouched() -> None:
    principal = _principal(
        regions=ArgumentConstraint(each=ArgumentConstraint(allow=("eu", "us")), default=["eu"])
    )

    plan = _governor().plan(
        SPEC, principal=principal, action=SEARCH, proposed={"regions": ["us", "eu"]}
    )

    assert plan.processed["regions"] == ["us", "eu"]
    assert plan.rejected == ()
    assert plan.defaults_applied == {}


@pytest.mark.unit
def test_strict_handling_refuses_the_call_over_one_bad_element() -> None:
    with pytest.raises(ArgumentRejected) as caught:
        _governor(arg_handling="strict").plan(
            SPEC,
            principal=_principal(regions=REGIONS),
            action=SEARCH,
            proposed={"regions": ["eu", "apac"], "q": "boots"},
        )

    assert caught.value.name == "regions"
    assert caught.value.reason == (
        "Element at index 1 is not acceptable: Value is not one of the permitted values"
    )


@pytest.mark.unit
def test_a_call_whose_only_argument_was_a_rejected_list_is_told_what_each_element_may_be() -> None:
    with pytest.raises(NoValidArguments) as caught:
        _governor().plan(
            SPEC,
            principal=_principal(regions=REGIONS),
            action=SEARCH,
            proposed={"regions": ["apac"]},
        )

    assert caught.value.allowed["regions"]["each"] == {"allow": ["eu", "us"]}
    assert [item["rule"] for item in caught.value.rejected] == ["each"]


@pytest.mark.unit
def test_a_signature_default_of_none_is_refused_when_nothing_else_fills_a_governed_list() -> None:
    """``None`` is not a collection, and for a list argument it usually means *everything*.

    With no grant default the slot falls to the callable's own, which answers to the same
    rule as any other default. Letting ``None`` through here would turn "each region must be
    one of these" into "or all of them, if you send one that is not".
    """
    with pytest.raises(SignatureDefaultRejected):
        _governor().plan(
            SPEC,
            principal=_principal(regions=REGIONS),
            action=SEARCH,
            proposed={"regions": ["apac"], "q": "boots"},
        )


# --- a ceiling and a grant intersect ------------------------------------------------------


@pytest.mark.unit
def test_intersecting_keeps_the_tighter_of_each_length_and_item_limit() -> None:
    ceiling = ArgumentConstraint(max_length=10, min_items=1, max_items=5)
    grant = ArgumentConstraint(max_length=20, min_items=2, max_items=3)

    for narrowed in (grant.intersected_with(ceiling), ceiling.intersected_with(grant)):
        assert narrowed.max_length == 10
        assert narrowed.min_items == 2
        assert narrowed.max_items == 3


@pytest.mark.unit
def test_a_limit_only_one_side_sets_survives_the_intersection() -> None:
    narrowed = ArgumentConstraint(max_items=3).intersected_with(ArgumentConstraint(min_items=1))

    assert (narrowed.min_items, narrowed.max_items, narrowed.max_length) == (1, 3, None)


@pytest.mark.unit
def test_two_element_constraints_intersect_rule_by_rule() -> None:
    ceiling = ArgumentConstraint(each=ArgumentConstraint(allow=("eu", "us"), max_length=2))
    grant = ArgumentConstraint(each=ArgumentConstraint(allow=("eu", "uk")), default=["eu"])

    narrowed = grant.intersected_with(ceiling)

    assert narrowed.each == ArgumentConstraint(allow=("eu",), max_length=2)
    assert narrowed.check("regions", ["eu"]) is None
    assert narrowed.check("regions", ["eu", "uk"]) is not None
    assert narrowed.check("regions", ["eu", "us"]) is not None
    # The default is the grant's, and it is still a default after the intersection.
    assert narrowed.has_default
    assert narrowed.default == ["eu"]


@pytest.mark.unit
def test_an_element_constraint_only_one_side_carries_still_applies() -> None:
    elements = ArgumentConstraint(maximum=100)

    from_ceiling = ArgumentConstraint(max_items=5).intersected_with(
        ArgumentConstraint(each=elements)
    )
    from_grant = ArgumentConstraint(each=elements).intersected_with(ArgumentConstraint(max_items=5))

    for narrowed in (from_ceiling, from_grant):
        assert narrowed.each == elements
        assert narrowed.max_items == 5
        assert narrowed.check("ids", [1, 100]) is None
        assert narrowed.check("ids", [1, 101]) is not None


@pytest.mark.unit
def test_nested_element_constraints_intersect_all_the_way_down() -> None:
    ceiling = ArgumentConstraint(each=ArgumentConstraint(each=ArgumentConstraint(maximum=10)))
    grant = ArgumentConstraint(each=ArgumentConstraint(each=ArgumentConstraint(maximum=5)))

    narrowed = grant.intersected_with(ceiling)

    assert narrowed.check("grid", [[5]]) is None
    assert narrowed.check("grid", [[6]]) is not None


@pytest.mark.unit
def test_a_scalar_ceiling_over_a_collection_grant_refuses_everything() -> None:
    """Fail closed: the reviewed file says one value, the grant says a list of them.

    Intersection is never re-checked for satisfiability, on purpose — narrowing to nothing
    is the safe outcome, and the alternative is a ceiling that stops applying.
    """
    narrowed = REGIONS.intersected_with(ArgumentConstraint(allow=("eu", "us")))

    assert narrowed.check("regions", ["eu"]) is not None
    assert narrowed.check("regions", "eu") is not None


@pytest.mark.unit
def test_a_ceiling_on_the_elements_narrows_a_grant_through_the_governor() -> None:
    policies = _ceiling_policy(
        {"regions": {"max_items": 2, "each": {"allow": ["eu", "us"]}}},
    )
    bundle = PolicyBundle.from_text(policies, entities=(Entity(ORDERS_TOOL),))
    governor = Governor(bundle.engine(), bundle=bundle)
    principal = _principal(
        regions=ArgumentConstraint(each=ArgumentConstraint(allow=("eu", "uk")), default=["eu"])
    )

    def plan(regions: list[str]) -> Plan:
        return governor.plan(
            SPEC,
            principal=principal,
            action=SEARCH,
            resource=ORDERS_TOOL,
            proposed={"regions": regions, "q": "boots"},
        )

    within = plan(["eu"])
    beyond_grant = plan(["eu", "us"])
    beyond_ceiling = plan(["eu", "uk"])
    too_many = plan(["eu", "eu", "eu"])

    assert within.processed["regions"] == ["eu"]
    assert within.rejected == ()
    # Each layer filters in turn, so a rejection names the layer that refused: the grant
    # carries no policy id here, and the reviewed file carries its own.
    for narrowed, rule, policy in (
        (beyond_grant, "each", None),
        (beyond_ceiling, "each", "support-may-search"),
        (too_many, "max-items", "support-may-search"),
    ):
        assert narrowed.processed["regions"] == ["eu"]
        assert [(item.rule, item.policy) for item in narrowed.rejected] == [(rule, policy)]


# --- a collection constraint has to be satisfiable ----------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("constraint", "problem"),
    [
        (
            ArgumentConstraint(min_items=3, max_items=2),
            "min_items 3 is above max_items 2, so no collection can satisfy both",
        ),
        (
            ArgumentConstraint(max_items=-1),
            "max_items is -1, and a number of items cannot be negative",
        ),
        (
            ArgumentConstraint(min_items=-2),
            "min_items is -2, and a number of items cannot be negative",
        ),
        (
            ArgumentConstraint(max_length=-1),
            "max_length is -1, and a length cannot be negative",
        ),
        (
            ArgumentConstraint(pattern="[a-z]+", each=ArgumentConstraint(maximum=5)),
            "a rule about one value (pattern) is combined with a rule about a collection "
            "(each), so no value can satisfy both",
        ),
        (
            ArgumentConstraint(minimum=1, maximum=9, max_items=3),
            "a rule about one value (minimum, maximum) is combined with a rule about a "
            "collection (max_items), so no value can satisfy both",
        ),
        (
            ArgumentConstraint(max_length=5, min_items=1, each=ArgumentConstraint()),
            "a rule about one value (max_length) is combined with a rule about a collection "
            "(min_items, each), so no value can satisfy both",
        ),
        (
            ArgumentConstraint(max_length=5, maximum=9),
            "max_length governs a string and maximum a number, so no value can satisfy both",
        ),
    ],
    ids=[
        "inverted-item-limits",
        "negative-max-items",
        "negative-min-items",
        "negative-max-length",
        "pattern-with-each",
        "bounds-with-max-items",
        "max-length-with-collection-rules",
        "max-length-with-a-bound",
    ],
)
def test_a_constraint_whose_rules_cannot_agree_is_named(
    constraint: ArgumentConstraint, problem: str
) -> None:
    assert constraint.inconsistencies() == (problem,)


@pytest.mark.unit
def test_an_allow_set_beside_each_is_reported_because_a_permitted_value_is_not_a_collection() -> (
    None
):
    """``allow`` admits single values and ``each`` only collections, so nothing passes both."""
    contradictory = ArgumentConstraint(allow=("eu", "us"), each=ArgumentConstraint(max_length=2))

    problems = contradictory.inconsistencies()

    assert problems == (
        "permitted value 'eu' does not satisfy the constraint's own rules: "
        "Value is not a collection, so its elements cannot be checked",
        "permitted value 'us' does not satisfy the constraint's own rules: "
        "Value is not a collection, so its elements cannot be checked",
    )
    assert contradictory.check("regions", "eu") is not None
    assert contradictory.check("regions", ["eu"]) is not None


@pytest.mark.unit
@pytest.mark.parametrize(
    ("constraint", "reason"),
    [
        (
            ArgumentConstraint(each=ArgumentConstraint(allow=("eu",)), default=["eu", "apac"]),
            "Element at index 1 is not acceptable: Value is not one of the permitted values",
        ),
        (
            ArgumentConstraint(each=ArgumentConstraint(allow=("eu",)), default="eu"),
            "Value is not a collection, so its elements cannot be checked",
        ),
        (
            ArgumentConstraint(max_items=1, default=["eu", "us"]),
            "Value holds more than the maximum of 1 items",
        ),
        (
            ArgumentConstraint(min_items=1, default=[]),
            "Value holds fewer than the minimum of 1 items",
        ),
        (
            ArgumentConstraint(max_length=3, default="sandals"),
            "Value is longer than the maximum length of 3",
        ),
    ],
    ids=["element", "not-a-collection", "too-many", "too-few", "too-long"],
)
def test_a_default_the_collection_rules_would_reject_is_named_without_its_value(
    constraint: ArgumentConstraint, reason: str
) -> None:
    assert constraint.inconsistencies() == (
        f"the configured default does not satisfy the constraint's own rules: {reason}",
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("element", "problem"),
    [
        (
            ArgumentConstraint(allow=("eu",), default="eu"),
            "each: a default is set on an element rule, where it is never applied: "
            "an element is not refilled, only the argument is",
        ),
        (
            ArgumentConstraint(allow=("eu",), required=True),
            "each: required is set on an element rule, where it means nothing: "
            "it is the argument that is required, not an element of it",
        ),
        (
            ArgumentConstraint(pattern="("),
            "each: pattern '(' is not a valid regular expression",
        ),
        (
            ArgumentConstraint(minimum=10, maximum=1),
            "each: minimum 10 is above maximum 1, so no value can satisfy both",
        ),
        (
            ArgumentConstraint(maximum=float("nan")),
            "each: maximum is not a number, so no value can satisfy it",
        ),
        (
            ArgumentConstraint(allow=()),
            "each: an empty allow-set permits no value, so no value can satisfy it",
        ),
        (
            ArgumentConstraint(max_length=-1),
            "each: max_length is -1, and a length cannot be negative",
        ),
        (
            ArgumentConstraint(allow=("eu", "apac"), max_length=2),
            "each: permitted value 'apac' does not satisfy the constraint's own rules: "
            "Value is longer than the maximum length of 2",
        ),
        (
            ArgumentConstraint(each=ArgumentConstraint(required=True)),
            "each: each: required is set on an element rule, where it means nothing: "
            "it is the argument that is required, not an element of it",
        ),
    ],
    ids=[
        "default",
        "required",
        "bad-pattern",
        "inverted-bounds",
        "nan-bound",
        "empty-allow-set",
        "negative-length",
        "dead-allow-member",
        "two-levels-down",
    ],
)
def test_a_fault_in_the_element_constraint_is_reported_under_each(
    element: ArgumentConstraint, problem: str
) -> None:
    assert ArgumentConstraint(each=element).inconsistencies() == (problem,)


@pytest.mark.unit
def test_a_fault_in_the_element_rules_is_stated_once_and_not_again_for_the_default() -> None:
    broken = ArgumentConstraint(each=ArgumentConstraint(pattern="("), default=["eu"])

    assert broken.inconsistencies() == ("each: pattern '(' is not a valid regular expression",)


@pytest.mark.unit
def test_each_nested_past_three_levels_is_refused_and_three_levels_is_not() -> None:
    three = ArgumentConstraint(
        each=ArgumentConstraint(each=ArgumentConstraint(each=ArgumentConstraint(maximum=9)))
    )

    assert three.inconsistencies() == ()
    assert ArgumentConstraint(each=three).inconsistencies() == (
        "each is nested 4 levels deep, and at most 3 are applied",
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "constraint",
    [
        REGIONS,
        ArgumentConstraint(each=ArgumentConstraint(allow=("eu", "us")), default=["eu"]),
        ArgumentConstraint(each=ArgumentConstraint(allow=("eu",)), default=[]),
        ArgumentConstraint(min_items=1, max_items=1, each=ArgumentConstraint(minimum=0)),
        ArgumentConstraint(max_items=0),
        ArgumentConstraint(max_length=0, default=""),
        ArgumentConstraint(max_length=8, pattern="[a-z]+", allow=("boots", "sandals")),
        ArgumentConstraint(deny=("prod",), each=ArgumentConstraint(pattern="[a-z]+")),
        ArgumentConstraint(each=ArgumentConstraint(each=ArgumentConstraint(max_length=3))),
    ],
)
def test_a_coherent_collection_constraint_reports_nothing(
    constraint: ArgumentConstraint,
) -> None:
    assert constraint.inconsistencies() == ()


@pytest.mark.unit
def test_a_constraint_set_labels_a_collection_fault_with_its_argument() -> None:
    constraints = ConstraintSet(
        arguments={"regions": ArgumentConstraint(min_items=2, max_items=1), "q": REGIONS}
    )

    assert constraints.inconsistencies() == (
        "argument 'regions': min_items 2 is above max_items 1, so no collection can satisfy both",
    )


@pytest.mark.unit
@pytest.mark.parametrize("field", ["max_length", "min_items", "max_items"])
@pytest.mark.parametrize("value", [True, "3", 2.5, 3.0], ids=["bool", "str", "float", "whole"])
def test_a_length_or_an_item_limit_that_is_not_an_integer_does_not_construct(
    field: str, value: object
) -> None:
    """A count is an integer; ``true`` and ``"3"`` are not quiet ways to spell one."""
    with pytest.raises(ValueError, match="valid integer"):
        ArgumentConstraint.model_validate({field: value})


# --- a grant store refuses an unsatisfiable collection constraint at the write -------------


@pytest.mark.unit
@pytest.mark.parametrize(
    "constraint",
    [
        ArgumentConstraint(min_items=3, max_items=2),
        ArgumentConstraint(pattern="[a-z]+", each=ArgumentConstraint(allow=("eu",))),
        ArgumentConstraint(allow=("eu",), each=ArgumentConstraint(allow=("eu",))),
        ArgumentConstraint(each=ArgumentConstraint(allow=("eu",)), default=["apac"]),
        ArgumentConstraint(each=ArgumentConstraint(allow=("eu",), default="eu")),
        ArgumentConstraint(max_length=-1),
    ],
    ids=[
        "inverted-item-limits",
        "pattern-with-each",
        "allow-with-each",
        "default-fails-each",
        "default-on-an-element",
        "negative-length",
    ],
)
def test_the_in_memory_store_refuses_an_unsatisfiable_collection_constraint_at_the_write(
    constraint: ArgumentConstraint,
) -> None:
    store = InMemoryGrantStore()
    spec = GrantSpec(
        principal=ALICE,
        kind="constraint",
        subject="regions",
        constraint=constraint,
        action=SEARCH_UID,
    )

    with pytest.raises(ConfigurationError, match="cannot be satisfied"):
        store.grant(spec, now=MONDAY)
    with pytest.raises(ConfigurationError, match="cannot be satisfied"):
        check_grant(spec)

    # Nothing was written: the principal has no grants, so the store has nothing to return.
    assert store.get_principal(ALICE, now=TUESDAY) is None


@pytest.mark.unit
def test_the_in_memory_store_accepts_a_coherent_collection_constraint_and_serves_it_back() -> None:
    store = InMemoryGrantStore()
    granted = ArgumentConstraint(
        max_items=3, each=ArgumentConstraint(allow=("eu", "us")), default=["eu"]
    )
    store.grant(
        GrantSpec(
            principal=ALICE,
            kind="constraint",
            subject="regions",
            constraint=granted,
            action=SEARCH_UID,
        ),
        now=MONDAY,
    )

    principal = store.get_principal(ALICE, now=TUESDAY)

    assert principal is not None
    assert principal.constraints_for(SEARCH).arguments["regions"] == granted


# --- describe: what a caller is told, and what a record keeps ------------------------------


@pytest.mark.unit
def test_describe_includes_the_length_and_item_limits_and_the_element_rules() -> None:
    constraint = ArgumentConstraint(
        min_items=1,
        max_items=5,
        each=ArgumentConstraint(allow=("eu", "us"), max_length=2),
        default=["eu"],
        policy="grant-regions",
    )

    assert constraint.describe() == {
        "min_items": 1,
        "max_items": 5,
        "each": {"allow": ["eu", "us"], "max_length": 2},
        "policy": "grant-regions",
        "required": False,
        "has_default": True,
    }


@pytest.mark.unit
def test_the_described_element_rules_carry_no_facts_that_belong_to_the_argument() -> None:
    """``required``, ``has_default`` and ``policy`` describe an argument, not an element."""
    nested = ArgumentConstraint(
        each=ArgumentConstraint(each=ArgumentConstraint(maximum=9, policy="inner"))
    )

    assert nested.describe() == {
        "each": {"each": {"maximum": 9}},
        "required": False,
        "has_default": False,
    }


@pytest.mark.unit
def test_describe_never_shows_the_default_list() -> None:
    constraint = ArgumentConstraint(
        each=ArgumentConstraint(pattern="t-[0-9]+"), default=["t-SECRET-TENANT"]
    )

    assert "SECRET-TENANT" not in json.dumps(constraint.describe())
    assert "SECRET-TENANT" not in json.dumps(
        ConstraintSet(arguments={"tenants": constraint}).describe()
    )


# --- a ceiling declared in policy text ----------------------------------------------------


@pytest.mark.unit
def test_a_ceiling_may_declare_the_collection_rules() -> None:
    ceiling = parse_ceiling(
        '{"regions": {"min_items": 1, "max_items": 5, "each": {"allow": ["eu", "us"]}},'
        ' "q": {"max_length": 64}}',
        policy="support-may-search",
    )

    assert ceiling.arguments["regions"] == ArgumentConstraint(
        min_items=1,
        max_items=5,
        each=ArgumentConstraint(allow=("eu", "us")),
        policy="support-may-search",
    )
    assert ceiling.arguments["q"] == ArgumentConstraint(max_length=64, policy="support-may-search")
    assert {"max_length", "min_items", "max_items", "each"} <= set(CEILING_RULES)


@pytest.mark.unit
def test_a_ceiling_may_nest_each_for_a_list_of_lists() -> None:
    ceiling = parse_ceiling(
        '{"grid": {"each": {"max_items": 3, "each": {"minimum": 0, "maximum": 9}}}}',
        policy="p",
    )

    grid = ceiling.arguments["grid"]
    assert grid.check("grid", [[0, 9], [5]]) is None
    assert grid.check("grid", [[0, 10]]) is not None
    assert grid.check("grid", [[1, 2, 3, 4]]) is not None


@pytest.mark.unit
@pytest.mark.parametrize(
    ("declaration", "fragment"),
    [
        ('{"regions": {"each_item": {"allow": ["eu"]}}}', "'each_item' for argument 'regions'"),
        ('{"regions": {"maxItems": 3}}', "'maxItems' for argument 'regions'"),
        (
            '{"regions": {"each": {"alow": ["eu"]}}}',
            "'alow' for the elements of argument 'regions'; an element rule may set only",
        ),
        (
            '{"regions": {"each": {"allow": ["eu"], "required": true}}}',
            "'required' for the elements of argument 'regions'",
        ),
        (
            '{"regions": {"each": {"allow": ["eu"], "default": "eu"}}}',
            "a default is per-principal grant data, not reviewed logic",
        ),
        (
            '{"regions": {"each": {"policy": "mine"}}}',
            "'policy' for the elements of argument 'regions'",
        ),
        (
            '{"regions": {"each": {"each": {"each": {"nope": 1}}}}}',
            "'nope' for the elements of argument 'regions'",
        ),
    ],
    ids=[
        "unknown-rule",
        "misspelled-rule",
        "unknown-element-rule",
        "required-on-an-element",
        "default-on-an-element",
        "policy-on-an-element",
        "unknown-rule-three-levels-down",
    ],
)
def test_a_rule_a_ceiling_may_not_set_is_refused_at_whatever_depth_it_was_written(
    declaration: str, fragment: str
) -> None:
    with pytest.raises(ConfigurationError) as caught:
        parse_ceiling(declaration, policy="p")

    assert fragment in str(caught.value)


@pytest.mark.unit
def test_a_rule_named_twice_inside_each_is_refused() -> None:
    """A parser keeps the last of two keys; a reviewer reads the first."""
    with pytest.raises(ConfigurationError, match="names 'allow' more than once"):
        parse_ceiling(
            '{"regions": {"each": {"allow": ["eu"], "allow": ["eu", "us", "apac"]}}}',
            policy="p",
        )


@pytest.mark.unit
def test_each_named_twice_for_one_argument_is_refused() -> None:
    with pytest.raises(ConfigurationError, match="names 'each' more than once"):
        parse_ceiling(
            '{"regions": {"each": {"allow": ["eu"]}, "each": {"maximum": 9}}}', policy="p"
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "declaration",
    [
        '{"regions": {"each": ["eu", "us"]}}',
        '{"regions": {"each": "eu"}}',
        '{"regions": {"each": null}}',
        '{"regions": {"each": {"each": 3}}}',
    ],
)
def test_element_rules_that_are_not_an_object_of_rules_are_refused(declaration: str) -> None:
    with pytest.raises(ConfigurationError, match="not a JSON object of rules"):
        parse_ceiling(declaration, policy="p")


@pytest.mark.unit
@pytest.mark.parametrize(
    "declaration",
    [
        '{"regions": {"max_items": "3"}}',
        '{"regions": {"max_items": true}}',
        '{"regions": {"min_items": 1.5}}',
        '{"q": {"max_length": [64]}}',
        '{"regions": {"each": {"max_length": "2"}}}',
        '{"regions": {"each": {"pattern": 5}}}',
    ],
)
def test_a_collection_rule_of_the_wrong_type_does_not_type_check(declaration: str) -> None:
    with pytest.raises(ConfigurationError, match="does not type-check"):
        parse_ceiling(declaration, policy="p")


@pytest.mark.unit
@pytest.mark.parametrize(
    ("declaration", "fragment"),
    [
        ('{"regions": {"min_items": 5, "max_items": 2}}', "min_items 5 is above max_items 2"),
        ('{"regions": {"max_items": -1}}', "cannot be negative"),
        ('{"regions": {"allow": ["eu"], "each": {"allow": ["eu"]}}}', "not a collection"),
        ('{"regions": {"pattern": "[a-z]+", "each": {"allow": ["eu"]}}}', "a rule about one"),
        ('{"regions": {"each": {"minimum": 9, "maximum": 1}}}', "each: minimum 9 is above"),
        ('{"regions": {"each": {"pattern": "("}}}', "each: pattern '(' is not a valid"),
        ('{"regions": {"each": {"allow": []}}}', "each: an empty allow-set"),
        (
            '{"regions": {"each": {"each": {"each": {"each": {"maximum": 1}}}}}}',
            "each is nested 4 levels deep",
        ),
    ],
    ids=[
        "inverted-item-limits",
        "negative-limit",
        "allow-with-each",
        "pattern-with-each",
        "inverted-element-bounds",
        "bad-element-pattern",
        "empty-element-allow-set",
        "nested-too-deep",
    ],
)
def test_a_ceiling_no_collection_could_satisfy_is_refused_at_load(
    declaration: str, fragment: str
) -> None:
    with pytest.raises(ConfigurationError, match="cannot be satisfied") as caught:
        parse_ceiling(declaration, policy="p")

    assert fragment in str(caught.value)


@pytest.mark.unit
def test_a_backreference_in_an_element_pattern_is_refused_like_one_on_the_argument() -> None:
    """Element patterns compose with a grant's element pattern, which renumbers groups."""
    with pytest.raises(ConfigurationError, match="backreference"):
        parse_ceiling('{"tags": {"each": {"pattern": "(a)\\\\1"}}}', policy="p")


@pytest.mark.unit
def test_a_ceiling_and_a_grant_compose_their_element_patterns() -> None:
    ceiling = parse_ceiling('{"tags": {"each": {"pattern": "[a-z-]+"}}}', policy="p")
    grant = ConstraintSet(
        arguments={"tags": ArgumentConstraint(each=ArgumentConstraint(pattern="sale-.*"))}
    )

    narrowed = grant.intersected_with(ceiling).arguments["tags"]

    assert narrowed.check("tags", ["sale-now"]) is None
    assert narrowed.check("tags", ["sale-NOW"]) is not None
    assert narrowed.check("tags", ["clearance"]) is not None


# --- serialization: a constraint is data and has to survive being stored -------------------


@pytest.mark.unit
def test_a_collection_constraint_round_trips_through_json() -> None:
    constraint = ArgumentConstraint(
        min_items=1,
        max_items=5,
        each=ArgumentConstraint(
            allow=("eu", "us"), max_length=2, each=ArgumentConstraint(maximum=9)
        ),
        default=["eu"],
        policy="grant-regions",
    )

    dumped = json.loads(json.dumps(constraint.model_dump(mode="json")))
    restored = ArgumentConstraint.model_validate(dumped)

    assert restored == constraint
    assert restored.each is not None
    assert restored.each.allow == ("eu", "us")
    assert restored.check("regions", ["eu"]) is not None  # the inner each wants lists
    assert restored.model_dump(mode="json") == constraint.model_dump(mode="json")


@pytest.mark.unit
def test_only_what_was_written_is_dumped_and_an_element_acquires_no_default() -> None:
    """``has_default`` is read off the fields that were set, at every level."""
    constraint = ArgumentConstraint(each=ArgumentConstraint(allow=("eu",)), max_items=2)

    dumped = constraint.model_dump(mode="json", exclude_unset=True)
    restored = ArgumentConstraint.model_validate(json.loads(json.dumps(dumped)))

    assert dumped == {"each": {"allow": ["eu"]}, "max_items": 2}
    assert not restored.has_default
    assert restored.each is not None
    assert not restored.each.has_default
    assert restored.inconsistencies() == ()


@pytest.mark.unit
def test_a_collection_constraint_travels_inside_a_principal() -> None:
    principal = _principal(
        regions=ArgumentConstraint(each=ArgumentConstraint(allow=("eu", "us")), default=["eu"])
    )

    restored = Principal.model_validate(
        json.loads(json.dumps(principal.model_dump(mode="json", exclude_unset=True)))
    )

    constraint = restored.constraints_for(SEARCH).arguments["regions"]
    assert constraint.each == ArgumentConstraint(allow=("eu", "us"))
    assert constraint.default == ["eu"]
    assert constraint.check("regions", ["eu", "apac"]) is not None


@pytest.mark.unit
def test_a_collection_constraint_round_trips_through_the_json_grant_store(
    tmp_path: Path,
) -> None:
    path = tmp_path / "grants.json"
    granted = ArgumentConstraint(
        max_items=3, each=ArgumentConstraint(allow=("eu", "us"), max_length=2), default=["eu"]
    )
    JsonFileGrantStore(path).grant(
        GrantSpec(
            principal=ALICE,
            kind="constraint",
            subject="regions",
            constraint=granted,
            action=SEARCH_UID,
        ),
        now=MONDAY,
    )

    principal = JsonFileGrantStore(path).get_principal("alice", now=TUESDAY)

    assert principal is not None
    constraint = principal.constraints_for(SEARCH).arguments["regions"]
    assert constraint == granted
    assert constraint.has_default
    assert constraint.each is not None
    assert not constraint.each.has_default
    assert constraint.check("regions", ["eu", "us"]) is None
    assert constraint.check("regions", ["eu", "apac"]) is not None
    assert '"each"' in path.read_text(encoding="utf-8")


@pytest.mark.unit
def test_the_json_grant_store_refuses_an_unsatisfiable_collection_constraint_too(
    tmp_path: Path,
) -> None:
    store = JsonFileGrantStore(tmp_path / "grants.json")

    with pytest.raises(ConfigurationError, match="cannot be satisfied"):
        store.grant(
            GrantSpec(
                principal=ALICE,
                kind="constraint",
                subject="regions",
                constraint=ArgumentConstraint(min_items=3, max_items=2),
                action=SEARCH_UID,
            ),
            now=MONDAY,
        )


# --- a sensitive argument's element pattern ------------------------------------------------


def lookup(
    accounts: Annotated[list[str] | None, Sensitive("redact")] = None, note: str = ""
) -> dict[str, object]:
    return {}


ACCOUNTS = ArgumentConstraint(
    each=ArgumentConstraint(allow=("ACC-PEER-1",), pattern="ACC-SECRETSHAPE-.*")
)
ACCOUNT_SHAPE = ArgumentConstraint(each=ArgumentConstraint(pattern="ACC-SECRETSHAPE-.*"))


def _audited(sink: InMemoryAuditSink, **settings: object) -> Governor:
    configured = Settings(**settings)  # type: ignore[arg-type]
    return Governor(
        PolicyEngine(PERMIT_ALL),
        configured,
        audit=AuditTrail(sink, masker=Masker.from_settings(configured)),
    )


def _lookup_principal(constraint: ArgumentConstraint) -> Principal:
    return Principal(
        id="alice", constraints={SEARCH_UID: ConstraintSet(arguments={"accounts": constraint})}
    )


@pytest.mark.unit
def test_an_element_pattern_is_withheld_from_a_reason_by_the_same_rule_as_any_pattern() -> None:
    """The element's reason ends the sentence, so the pattern sits where it always does."""
    _, reason = _rejected(ACCOUNT_SHAPE, ["ACC-MINE"])

    assert "ACC-SECRETSHAPE" in reason
    assert withhold_pattern(reason) == (
        "Element at index 0 is not acceptable: Value does not match the required pattern"
    )


@pytest.mark.unit
def test_a_pattern_two_levels_down_is_withheld_as_well() -> None:
    nested = ArgumentConstraint(each=ACCOUNT_SHAPE)

    _, reason = _rejected(nested, [["ACC-MINE"]])

    assert "ACC-SECRETSHAPE" in reason
    assert "ACC-SECRETSHAPE" not in withhold_pattern(reason)


@pytest.mark.unit
def test_the_masker_withholds_an_element_pattern_from_a_sensitive_arguments_rejection() -> None:
    rejection = ACCOUNT_SHAPE.check("accounts", ["ACC-MINE"])
    assert rejection is not None

    (rendered,), _ = Masker().render_rejections([rejection], {"accounts": "redact"})

    assert "ACC-SECRETSHAPE" not in rendered.reason
    assert "ACC-MINE" not in json.dumps(rendered.model_dump(mode="json"))


@pytest.mark.unit
@pytest.mark.parametrize("arg_handling", ["lenient", "strict"])
def test_a_sensitive_lists_element_pattern_is_not_written_through_a_rejection_reason(
    arg_handling: str,
) -> None:
    sink = InMemoryAuditSink()

    with pytest.raises(SentrykitError) as caught:
        _audited(sink, arg_handling=arg_handling).plan(
            ArgumentSpec.from_callable(lookup),
            principal=_lookup_principal(ACCOUNT_SHAPE),
            action=SEARCH,
            proposed={"accounts": ["ACC-MINE"], "note": "n"},
        )

    (record,) = sink.records
    rejections = json.dumps([item.model_dump(mode="json") for item in record.rejected])
    assert "SECRETSHAPE" not in rejections
    assert "SECRETSHAPE" not in json.dumps({"reason": record.reason})
    assert "ACC-MINE" not in json.dumps(record.model_dump(mode="json"))
    body = json.dumps(error_payload(caught.value, settings=Settings(verbosity="verbose")))
    assert "SECRETSHAPE" not in json.dumps(json.loads(body)["_authz"].get("rejected", []))
    assert "SECRETSHAPE" not in json.loads(body)["_authz"]["reason"]


@pytest.mark.unit
def test_a_sensitive_lists_element_rules_are_masked_where_the_record_describes_them() -> None:
    sink = InMemoryAuditSink()

    with pytest.raises(NoValidArguments):
        _audited(sink).plan(
            ArgumentSpec.from_callable(lookup),
            principal=_lookup_principal(ACCOUNTS),
            action=SEARCH,
            proposed={"accounts": ["ACC-MINE"]},
        )

    written = json.dumps(sink.records[0].model_dump(mode="json"))
    assert "ACC-PEER-1" not in written
    assert "SECRETSHAPE" not in written


@pytest.mark.unit
def test_a_sensitive_lists_element_rules_are_not_shown_in_a_refusal() -> None:
    with pytest.raises(NoValidArguments) as caught:
        _governor().plan(
            ArgumentSpec.from_callable(lookup),
            principal=_lookup_principal(ACCOUNTS),
            action=SEARCH,
            proposed={"accounts": ["ACC-MINE"]},
        )

    body = json.dumps(error_payload(caught.value, settings=Settings(verbosity="verbose")))
    assert "ACC-PEER-1" not in body
    assert "SECRETSHAPE" not in body


# --- the documented example ----------------------------------------------------------------


@pytest.mark.unit
def test_the_example_on_the_concepts_page_behaves_as_the_page_says() -> None:
    regions = ArgumentConstraint(
        max_items=3,
        each=ArgumentConstraint(allow=("eu", "us")),
        default=["eu"],
    )

    assert regions.check("regions", ["eu", "us"]) is None
    rejection = regions.check("regions", ["eu", "apac"])
    assert rejection is not None
    assert rejection.rule == "each"
    assert rejection.reason == (
        "Element at index 1 is not acceptable: Value is not one of the permitted values"
    )
    assert ArgumentConstraint(allow=("eu", "us")).check("regions", ["eu"]) is not None


# --- properties ----------------------------------------------------------------------------


@pytest.mark.unit
@given(st.lists(st.integers(min_value=-50, max_value=150), max_size=8))
def test_a_list_is_accepted_exactly_when_every_element_would_be_accepted_alone(
    numbers: list[int],
) -> None:
    element = ArgumentConstraint(minimum=0, maximum=100)
    constraints = ConstraintSet(arguments={"ids": ArgumentConstraint(each=element)})

    kept, rejected = constraints.filter({"ids": numbers})

    every_element_passes = all(element.check("ids", number) is None for number in numbers)
    assert ("ids" in kept) is every_element_passes
    assert (not rejected) is every_element_passes
    # Kept means kept as proposed: the same object, never a filtered copy of it.
    assert kept.get("ids", numbers) is numbers


@pytest.mark.unit
@given(
    st.lists(st.sampled_from(["eu", "us", "uk", "apac"]), max_size=5),
    st.integers(min_value=0, max_value=4),
    st.integers(min_value=0, max_value=4),
)
def test_an_intersection_accepts_only_what_both_sides_accept(
    regions: list[str], grant_limit: int, ceiling_limit: int
) -> None:
    grant = ArgumentConstraint(max_items=grant_limit, each=ArgumentConstraint(allow=("eu", "uk")))
    ceiling = ArgumentConstraint(
        max_items=ceiling_limit, each=ArgumentConstraint(allow=("eu", "us"))
    )

    both = grant.check("r", regions) is None and ceiling.check("r", regions) is None

    assert (grant.intersected_with(ceiling).check("r", regions) is None) is both
    assert (ceiling.intersected_with(grant).check("r", regions) is None) is both


# --- no behaviour change for a constraint that uses none of the new rules ------------------


@pytest.mark.unit
def test_an_allow_set_still_rejects_a_list_of_permitted_values_as_allow_set() -> None:
    rejection = ArgumentConstraint(allow=("eu", "us"), policy="g-1").check("region", ["eu"])

    assert rejection is not None
    assert rejection.model_dump() == {
        "name": "region",
        "rule": "allow-set",
        "reason": "Value is not one of the permitted values",
        "policy": "g-1",
        "value": ["eu"],
    }


@pytest.mark.unit
@pytest.mark.parametrize(
    ("constraint", "reason"),
    [
        (
            ArgumentConstraint(pattern="[a-z]+"),
            "Value is not a string and cannot be matched against a pattern",
        ),
        (
            ArgumentConstraint(minimum=1),
            "Value is not a number and cannot be compared against a minimum",
        ),
        (
            ArgumentConstraint(maximum=9),
            "Value is not a number and cannot be compared against a maximum",
        ),
    ],
    ids=["pattern", "minimum", "maximum"],
)
@pytest.mark.parametrize("value", [["eu"], ("eu",), {"eu"}, [1, 2], []])
def test_a_pattern_and_the_bounds_still_reject_a_container_as_not_comparable(
    constraint: ArgumentConstraint, reason: str, value: object
) -> None:
    assert _rejected(constraint, value) == ("not-comparable", reason)


@pytest.mark.unit
def test_a_deny_set_still_reads_inside_a_list_exactly_as_before() -> None:
    deny = ArgumentConstraint(deny=("prod",))

    assert deny.check("targets", ["dev", "staging"]) is None
    assert _rejected(deny, ["dev", "prod"]) == (
        "deny-set",
        "Value contains an explicitly denied value",
    )
    assert _rejected(deny, "prod") == ("deny-set", "Value is explicitly denied")


@pytest.mark.unit
def test_a_constraint_without_the_new_rules_describes_and_dumps_as_it_always_did() -> None:
    constraint = ArgumentConstraint(
        allow=("eu", "us"), pattern="[a-z]+", minimum=None, default="eu", policy="g-1"
    )

    assert constraint.describe() == {
        "allow": ["eu", "us"],
        "pattern": "[a-z]+",
        "policy": "g-1",
        "required": False,
        "has_default": True,
    }
    assert constraint.model_dump(mode="json", exclude_unset=True) == {
        "allow": ["eu", "us"],
        "pattern": "[a-z]+",
        "minimum": None,
        "default": "eu",
        "policy": "g-1",
    }
    assert constraint.inconsistencies() == ()


@pytest.mark.unit
def test_intersecting_two_constraints_without_the_new_rules_adds_none_of_them() -> None:
    narrowed = ArgumentConstraint(maximum=100).intersected_with(
        ArgumentConstraint(maximum=10, allow=(1, 5))
    )

    assert (narrowed.max_length, narrowed.min_items, narrowed.max_items, narrowed.each) == (
        None,
        None,
        None,
        None,
    )
    assert narrowed.describe() == {
        "allow": [1, 5],
        "maximum": 10,
        "required": False,
        "has_default": False,
    }
    assert narrowed.check("limit", [1]) is not None
