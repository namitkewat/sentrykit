"""No value a caller can send makes the request one Cedar cannot read.

Cedar's request is JSON with a 64-bit integer, a bounded nesting depth and well-formed
Unicode. A supplied value outside any of those used to reach the evaluator as it was, the
evaluator answered ``NoDecision``, and the governor classified that as an *engine failure* —
the thing ``fail_mode="open"`` exists to tolerate. So under fail-open a caller holding no
permit at all could choose to be allowed, by choosing an argument. Rendering is now total:
every supplied value either has a Cedar representation or is refused before the evaluator is
asked, and that refusal is not ``fail_mode``'s to arbitrate.
"""

from __future__ import annotations

import dataclasses

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentrykit.audit import AuditTrail
from sentrykit.cedar import EntityRef, PolicyEngine, coerce_value
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import AuthzDenied, ReservedKey, SentrykitError, UnrepresentableValue
from sentrykit.integrations.base import reason_for, status_for
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.memory import InMemoryAuditSink

ACTION = EntityRef("Action", "desk.act")

ONLY_ADMIN = '@id("admin-only") permit (principal == User::"admin", action, resource);'
"""A policy set under which ``User::"u1"`` holds no permit whatsoever."""

I64_MAX = 2**63 - 1
I64_MIN = -(2**63)


def act(limit: int = 1, payload: object = None, q: str = "") -> dict[str, object]:
    return {"limit": limit, "payload": payload, "q": q}


def _nested(depth: int) -> object:
    value: object = "x"
    for _ in range(depth):
        value = [value]
    return value


def _cycle() -> object:
    loop: list[object] = []
    loop.append(loop)
    return loop


class Point(BaseModel):
    x: int
    label: str = ""


class Loose(BaseModel):
    model_config = ConfigDict(extra="allow")


@dataclasses.dataclass
class Span:
    start: int
    end: int


# --- rendering is total -----------------------------------------------------------------


@pytest.mark.parametrize("value", [I64_MAX, I64_MIN, 0, -1])
def test_an_integer_cedar_can_hold_passes_through(value: int) -> None:
    assert coerce_value(value) == value


@pytest.mark.parametrize("value", [I64_MAX + 1, I64_MIN - 1, 2**70, -(10**40)])
def test_an_integer_cedar_cannot_hold_is_rendered_exactly_as_a_string(value: int) -> None:
    # The same answer a float gets, for the same reason: truncating would change what a
    # policy decides, and omitting it would turn off a ``has`` test.
    assert coerce_value(value) == str(value)


def test_an_oversized_integer_is_rendered_wherever_it_sits() -> None:
    assert coerce_value({"a": [1, 2**70]}) == {"a": [1, str(2**70)]}


@pytest.mark.parametrize("value", [_nested(200), _nested(5000), _cycle(), {"a": _cycle()}])
def test_a_value_nested_past_the_limit_is_refused_rather_than_followed(value: object) -> None:
    with pytest.raises(UnrepresentableValue) as caught:
        coerce_value(value)

    assert "nested" in caught.value.reason


def test_a_value_nested_within_the_limit_is_rendered() -> None:
    assert coerce_value(_nested(8)) == _nested(8)


@pytest.mark.parametrize("value", ["\ud800", "ok\udfff", {"k": "\ud800"}, {"\ud800": 1}])
def test_text_that_is_not_well_formed_unicode_is_refused(value: object) -> None:
    with pytest.raises(UnrepresentableValue) as caught:
        coerce_value(value)

    assert "Unicode" in caught.value.reason


def test_a_refusal_says_where_the_value_was_and_never_what_it_was() -> None:
    with pytest.raises(UnrepresentableValue) as caught:
        coerce_value({"args": {"payload": [0, {"deep": "secret-\ud800"}]}})

    assert caught.value.path == "args.payload[1].deep"
    assert "secret" not in str(caught.value)


# --- structured objects are records -----------------------------------------------------


def test_a_model_is_rendered_as_a_record_of_its_fields() -> None:
    assert coerce_value(Point(x=3, label="a")) == {"x": 3, "label": "a"}


def test_a_dataclass_is_rendered_as_a_record_of_its_fields() -> None:
    assert coerce_value(Span(1, 2)) == {"start": 1, "end": 2}


def test_structured_objects_are_rendered_at_any_depth() -> None:
    assert coerce_value({"spans": [Span(1, 2)], "at": Point(x=1)}) == {
        "spans": [{"start": 1, "end": 2}],
        "at": {"x": 1, "label": ""},
    }


def test_a_reserved_key_smuggled_through_a_models_extra_fields_is_still_refused() -> None:
    forged = Loose.model_validate({"__entity": {"type": "Group", "id": "approved"}})

    with pytest.raises(ReservedKey):
        coerce_value({"region": forged})


def test_bytes_are_rendered_as_the_text_they_spell() -> None:
    assert coerce_value(b"prod") == "prod"
    assert coerce_value(bytearray(b"prod")) == "prod"


def test_bytes_that_spell_no_text_are_still_rendered_as_something_cedar_can_read() -> None:
    assert isinstance(coerce_value(b"\xff\xfe"), str)


def test_a_secret_is_never_rendered_into_the_request() -> None:
    assert "hunter2" not in str(coerce_value({"password": SecretStr("hunter2")}))


# --- the consequence: fail-open is not the caller's to trigger ---------------------------


def _governor(fail_mode: str, sink: InMemoryAuditSink | None = None) -> Governor:
    settings = Settings(fail_mode=fail_mode)  # type: ignore[arg-type]
    trail = AuditTrail(sink, masker=Masker.from_settings(settings)) if sink else None
    return Governor(PolicyEngine(ONLY_ADMIN), settings, audit=trail)


def _plan(governor: Governor, proposed: dict[str, object]):
    return governor.plan(
        ArgumentSpec.from_callable(act),
        principal=Principal(id="u1"),
        action=ACTION,
        proposed=proposed,
    )


@pytest.mark.parametrize("fail_mode", ["open", "closed"])
@pytest.mark.parametrize(
    "proposed",
    [
        {"limit": 2**70},
        {"payload": 2**70},
        {"payload": _nested(200)},
        {"payload": _nested(5000)},
        {"payload": _cycle()},
        {"q": "\ud800"},
        {"payload": {"\udfff": 1}},
    ],
    ids=["big-int", "big-int-untyped", "deep", "very-deep", "cycle", "surrogate", "surrogate-key"],
)
def test_a_caller_with_no_permit_cannot_argue_their_way_past_the_gate(
    fail_mode: str, proposed: dict[str, object]
) -> None:
    with pytest.raises((AuthzDenied, UnrepresentableValue)) as caught:
        _plan(_governor(fail_mode), proposed)

    if isinstance(caught.value, AuthzDenied):
        # Cedar read the request and answered it: a default deny, not an engine failure.
        assert caught.value.engine_errors == []


@pytest.mark.parametrize("fail_mode", ["open", "closed"])
def test_an_unrepresentable_value_is_refused_under_either_fail_mode(fail_mode: str) -> None:
    with pytest.raises(UnrepresentableValue):
        _plan(_governor(fail_mode), {"payload": _nested(200)})


def test_the_refusal_is_recorded_as_a_denial_without_the_value() -> None:
    sink = InMemoryAuditSink()

    with pytest.raises(UnrepresentableValue):
        _plan(_governor("open", sink), {"q": "marker-\ud800"})

    (record,) = list(sink.query(AuditWindow()))
    assert record.decision == "deny"
    assert record.outcome == "denied"
    assert "reason" in record.model_fields_set
    assert "marker" not in (record.reason or "")


def test_the_refusal_is_the_callers_to_fix_and_is_rendered_that_way() -> None:
    error = UnrepresentableValue("args.payload", "it is nested too deeply")

    assert isinstance(error, SentrykitError)
    assert status_for(error) == 400
    assert "args.payload" not in reason_for(error)
