"""A rule is read against the value as a grant could have spelled it.

A grant is data — JSON, in every shipped store — so its members are strings, numbers and
booleans. The value a rule is asked about is a Python object, and by the time it reaches the
filter it has been validated against the callable's annotations: an ``Enum`` member, a
``UUID``, a ``Path``, a pydantic model. Compared naively the two never meet, and the rule
whose "no match" outcome is *keep* fails silently, which is the only way a rule here is
allowed not to fail. These tests pin the reading that closes it, rule by rule.
"""

from __future__ import annotations

import dataclasses
import enum
import uuid
from datetime import date
from pathlib import PurePosixPath

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentrykit.constraints import ArgumentConstraint


class Env(enum.Enum):
    """A plain enum: its members do not equal their values, unlike a ``str`` mix-in."""

    DEV = "dev"
    PROD = "prod"


class Tier(enum.Enum):
    """A plain enum over integers, for the numeric rules."""

    LOW = 1
    HIGH = 9


class Target(BaseModel):
    """The shape a web framework hands a route for a JSON body."""

    env: str
    tags: list[str] = []


class Open(BaseModel):
    """A model that keeps keys its schema does not declare — those keys are caller data."""

    model_config = ConfigDict(extra="allow")

    note: str = ""


@dataclasses.dataclass
class Job:
    """The same thing as a dataclass."""

    env: str
    retries: int = 0


class Handle:
    """An object with no JSON spelling and identity equality: nothing can be read out of it."""


class Label:
    """A value object that compares itself against a string, so equality *is* its reading."""

    def __init__(self, text: str) -> None:
        self.text = text

    def __eq__(self, other: object) -> bool:
        return other == self.text if isinstance(other, str) else NotImplemented

    __hash__ = None  # type: ignore[assignment]


class Explosive:
    """Equality that raises, as an array type's does when asked for one truth value."""

    def __eq__(self, other: object) -> bool:
        raise ValueError("ambiguous")

    __hash__ = None  # type: ignore[assignment]


SOME_UUID = "550e8400-e29b-41d4-a716-446655440000"

DENY = ArgumentConstraint(deny=("prod", SOME_UUID, "/etc/passwd", "2026-01-01", 9), policy="g1")


# --- deny: typed scalars ----------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        Env.PROD,
        uuid.UUID(SOME_UUID),
        PurePosixPath("/etc/passwd"),
        b"prod",
        bytearray(b"prod"),
        date(2026, 1, 1),
        Tier.HIGH,
        SecretStr("prod"),
    ],
    ids=lambda value: type(value).__name__,
)
def test_a_deny_set_reaches_a_typed_value_through_its_json_spelling(value: object) -> None:
    rejection = DENY.check("target", value)

    assert rejection is not None
    assert rejection.rule == "deny-set"
    assert rejection.policy == "g1"


@pytest.mark.parametrize(
    "value",
    [Env.DEV, uuid.UUID(int=1), PurePosixPath("/srv/app"), b"dev", date(2027, 1, 1), Tier.LOW],
    ids=lambda value: type(value).__name__,
)
def test_a_typed_value_the_deny_set_does_not_spell_is_still_admitted(value: object) -> None:
    assert DENY.check("target", value) is None


def test_a_typed_value_denied_inside_a_container_is_still_found() -> None:
    rejection = DENY.check("targets", [Env.DEV, {"where": uuid.UUID(SOME_UUID)}])

    assert rejection is not None
    assert rejection.reason == "Value contains an explicitly denied value"


# --- deny: structured objects -----------------------------------------------------------


def test_a_deny_set_reads_inside_a_pydantic_model() -> None:
    rejection = DENY.check("body", Target(env="prod"))

    assert rejection is not None
    assert rejection.rule == "deny-set"
    assert rejection.reason == "Value contains an explicitly denied value"


def test_a_deny_set_reads_a_models_nested_fields() -> None:
    assert DENY.check("body", Target(env="dev", tags=["x", "prod"])) is not None


def test_a_deny_set_reads_inside_a_dataclass() -> None:
    assert DENY.check("job", Job(env="prod")) is not None
    assert DENY.check("job", Job(env="dev", retries=9)) is not None


def test_a_structured_object_holding_nothing_denied_is_admitted() -> None:
    assert DENY.check("body", Target(env="dev", tags=["x"])) is None
    assert DENY.check("job", Job(env="dev")) is None


def test_a_models_declared_field_names_are_schema_and_are_not_read_as_values() -> None:
    # A mapping's keys are caller data; a model's field names were written by the host. A
    # deny-set of ``("env",)`` must not refuse every ``Target`` for having an ``env`` field.
    assert ArgumentConstraint(deny=("env",)).check("body", Target(env="dev")) is None


def test_a_models_undeclared_keys_are_caller_data_and_are_read() -> None:
    body = Open.model_validate({"note": "", "prod": True})

    assert DENY.check("body", body) is not None


def test_a_model_nested_past_what_is_searched_is_rejected_unsearched() -> None:
    value: object = "prod"
    for _ in range(40):
        value = Job(env="dev", retries=0) if value is None else [value]

    rejection = DENY.check("job", Target.model_construct(env="dev", tags=value))

    assert rejection is not None
    assert "nested too deeply" in rejection.reason


# --- deny: what cannot be read ----------------------------------------------------------


def test_an_object_a_deny_set_cannot_read_is_rejected_rather_than_waved_through() -> None:
    rejection = DENY.check("handle", Handle())

    assert rejection is not None
    assert rejection.rule == "deny-set"
    assert rejection.reason == "Value cannot be read against the denied values"


def test_an_iterator_is_rejected_unread_and_is_never_consumed() -> None:
    drawn: list[int] = []

    def numbers() -> object:
        for number in (1, 2, 3):
            drawn.append(number)
            yield number

    rejection = DENY.check("stream", numbers())

    assert rejection is not None
    assert rejection.reason == "Value cannot be read against the denied values"
    assert drawn == []


def test_a_value_object_with_its_own_equality_is_read_by_that_equality() -> None:
    assert DENY.check("label", Label("prod")) is not None
    assert DENY.check("label", Label("dev")) is None


def test_an_unreadable_object_is_only_a_problem_for_a_rule_that_has_to_read_it() -> None:
    assert ArgumentConstraint().check("handle", Handle()) is None


def test_a_comparison_that_raises_is_a_non_match_and_never_escapes() -> None:
    # ``check`` promises not to raise, and an ``__eq__`` is third-party code over caller data.
    constraint = ArgumentConstraint(allow=("a",), deny=("b",))

    rejection = constraint.check("x", Explosive())

    assert rejection is not None
    assert rejection.rule == "allow-set"
    assert ArgumentConstraint(deny=("b",)).check("x", [Explosive()]) is None


# --- the scalar rules -------------------------------------------------------------------


def test_an_allow_set_admits_a_typed_value_it_spells() -> None:
    constraint = ArgumentConstraint(allow=("dev", SOME_UUID))

    assert constraint.check("env", Env.DEV) is None
    assert constraint.check("id", uuid.UUID(SOME_UUID)) is None


def test_an_allow_set_still_rejects_a_typed_value_it_does_not_spell() -> None:
    constraint = ArgumentConstraint(allow=("dev",))

    rejection = constraint.check("env", Env.PROD)

    assert rejection is not None
    assert rejection.rule == "allow-set"


def test_an_allow_set_does_not_read_a_number_as_its_decimal_string() -> None:
    # The spelling runs one way: a typed value is read as the JSON it serializes to, and a
    # JSON-native value is only ever itself. ``1`` is not ``"1"``.
    assert ArgumentConstraint(allow=("1",)).check("n", 1) is not None
    assert ArgumentConstraint(allow=(1,)).check("n", "1") is not None


def test_an_allow_set_still_rejects_a_model_outright() -> None:
    rejection = ArgumentConstraint(allow=("dev",)).check("body", Target(env="dev"))

    assert rejection is not None
    assert rejection.rule == "allow-set"


def test_a_pattern_is_matched_against_a_typed_values_spelling() -> None:
    constraint = ArgumentConstraint(pattern=r"/srv/.*")

    assert constraint.check("path", PurePosixPath("/srv/app")) is None
    rejection = constraint.check("path", PurePosixPath("/etc/passwd"))
    assert rejection is not None
    assert rejection.rule == "pattern"


def test_a_pattern_still_refuses_a_value_with_no_string_spelling() -> None:
    rejection = ArgumentConstraint(pattern=r".*").check("n", Tier.LOW)

    assert rejection is not None
    assert rejection.rule == "not-comparable"


def test_a_bound_is_tested_against_an_enums_number() -> None:
    constraint = ArgumentConstraint(maximum=5)

    assert constraint.check("tier", Tier.LOW) is None
    rejection = constraint.check("tier", Tier.HIGH)
    assert rejection is not None
    assert rejection.rule == "maximum"


def test_a_rejection_carries_the_value_as_it_was_proposed_not_as_it_was_read() -> None:
    secret = SecretStr("prod")

    rejection = DENY.check("token", secret)

    assert rejection is not None
    assert rejection.value is secret
