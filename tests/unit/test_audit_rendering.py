"""An audit record can always be built, hashed and written — whatever the arguments were.

"An audit record must not be able to fail the decision it describes" is the rule. It was not
true of arguments a JSON serializer cannot render: an ordinary object crashed an audited
call with a serializer error, a self-referential or very deep value replaced the refusal it
should have produced with a ``ValueError``, and an iterator was *consumed* by the record —
so the callable received it empty, and the record's hash, computed on the first reading, no
longer matched what the second reading wrote.

So every value is rendered once, into plain JSON, before the record exists. The record, its
hash and the bytes the sink writes are all made from that one rendering.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
from decimal import Decimal
from pathlib import Path
from typing import Annotated

import pytest
from pydantic import BaseModel

from sentrykit.audit import AuditTrail, AuthzAuditRecord, verify_chain
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import ArgumentRejected, SentrykitError, UnrepresentableValue
from sentrykit.masking import REDACTED, Masker, Sensitive
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.memory import InMemoryAuditSink

ACTION = EntityRef("Action", "desk.act")
PERMIT_ALL = '@id("anyone") permit (principal, action, resource);'
ALICE = Principal(id="alice")


def act(payload: object = None, q: str = "") -> dict[str, object]:
    return {"payload": payload}


SPEC = ArgumentSpec.from_callable(act)


class Handle:
    """An object no JSON serializer knows, whose repr would be a leak if it were written."""

    def __repr__(self) -> str:
        return "<Handle password=hunter2>"


def _cycle() -> list[object]:
    loop: list[object] = []
    loop.append(loop)
    return loop


def _nested(depth: int) -> object:
    value: object = "x"
    for _ in range(depth):
        value = [value]
    return value


def _governor(sink: object, **settings: object) -> Governor:
    built = Settings(**settings)  # type: ignore[arg-type]
    return Governor(
        PolicyEngine(PERMIT_ALL),
        built,
        audit=AuditTrail(sink, masker=Masker.from_settings(built)),  # type: ignore[arg-type]
    )


def _records(sink: InMemoryAuditSink) -> list[AuthzAuditRecord]:
    return list(sink.query(AuditWindow()))


# --- the record never fails the decision -------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        Handle(),
        b"\xff\xfe",
        float("nan"),
        Decimal("1.5"),
        {1, 2},
        {(1, 2): "v"},
        2**70,
        _nested(20),
    ],
    ids=["object", "bytes", "nan", "decimal", "set", "tuple-key", "bigint", "nested"],
)
def test_an_argument_json_cannot_spell_does_not_fail_an_audited_call(value: object) -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink)

    plan = governor.plan(SPEC, principal=ALICE, action=ACTION, proposed={"payload": value})

    assert governor.invoke(act, plan)["payload"] is value
    (record,) = _records(sink)
    assert record.outcome == "allowed"
    assert record.verify()
    json.dumps(record.model_dump(mode="json"))


@pytest.mark.parametrize("value", [_cycle(), _nested(3000)], ids=["cycle", "very-deep"])
def test_an_unreadable_argument_is_refused_as_such_and_the_refusal_is_recorded(
    value: object,
) -> None:
    sink = InMemoryAuditSink()

    with pytest.raises(UnrepresentableValue) as caught:
        _governor(sink).plan(SPEC, principal=ALICE, action=ACTION, proposed={"payload": value})

    assert caught.value.audit_failure is None
    (record,) = _records(sink)
    assert record.decision == "deny"
    assert record.verify()


def test_an_objects_repr_is_never_written_into_the_log() -> None:
    sink = InMemoryAuditSink()

    _governor(sink).plan(SPEC, principal=ALICE, action=ACTION, proposed={"payload": Handle()})

    (record,) = _records(sink)
    blob = json.dumps(record.model_dump(mode="json"))
    assert "hunter2" not in blob
    assert "Handle" in blob  # the type is evidence; the contents are not ours to keep


def test_an_iterator_argument_reaches_the_callable_unconsumed() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink)
    numbers = (n for n in range(3))

    plan = governor.plan(SPEC, principal=ALICE, action=ACTION, proposed={"payload": numbers})
    result = governor.invoke(act, plan)

    assert list(result["payload"]) == [0, 1, 2]  # type: ignore[call-overload]


def test_a_record_of_an_iterator_argument_still_verifies_once_written(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        _governor(sink).plan(
            SPEC, principal=ALICE, action=ACTION, proposed={"payload": (n for n in range(3))}
        )

    with JsonlAuditSink(path) as sink:
        assert sink.verify().ok is True


@pytest.mark.parametrize(
    "value",
    [
        Handle(),
        {1, 2},
        Decimal("1.5"),
        float("inf"),
        (n for n in range(3)),
        _nested(12),
        {"a": Handle()},
    ],
)
def test_what_was_hashed_is_what_is_read_back(tmp_path: Path, value: object) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        governor = _governor(sink)
        for _ in range(3):
            with contextlib.suppress(SentrykitError):
                governor.plan(SPEC, principal=ALICE, action=ACTION, proposed={"payload": value})

    with JsonlAuditSink(path) as sink:
        read_back = list(sink.query(AuditWindow()))
        assert len(read_back) == 3
        assert verify_chain(read_back, whole=True).ok is True


# --- a sensitive field inside a structured argument ---------------------------------------


class Card(BaseModel):
    number: Annotated[str, Sensitive("redact")]
    holder: str


class Order(BaseModel):
    card: Card
    lines: list[str] = []


@dataclasses.dataclass
class Login:
    user: str
    password: Annotated[str, Sensitive("redact")]


def pay(order: Order, note: str = "") -> dict[str, object]:
    return {"ok": True}


def pay_many(cards: list[Card], note: str = "") -> dict[str, object]:
    return {"ok": True}


def sign_in(login: Login, note: str = "") -> dict[str, object]:
    return {"ok": True}


def _recorded(fn: object, proposed: dict[str, object], **settings: object) -> AuthzAuditRecord:
    sink = InMemoryAuditSink()
    with contextlib.suppress(SentrykitError):
        _governor(sink, **settings).plan(
            ArgumentSpec.from_callable(fn),  # type: ignore[arg-type]
            principal=ALICE,
            action=ACTION,
            proposed=proposed,
        )
    (record,) = _records(sink)
    return record


def test_a_sensitive_field_inside_a_model_argument_is_masked_before_the_write() -> None:
    order = Order(card=Card(number="4111111111111111", holder="A. Lovelace"))

    record = _recorded(pay, {"order": order, "note": "n"})

    blob = json.dumps(record.model_dump(mode="json"))
    assert "4111111111111111" not in blob
    assert record.processed["order"] == {
        "card": {"number": REDACTED, "holder": "A. Lovelace"},
        "lines": [],
    }
    assert record.masked == {"order.card.number": "redact"}


def test_a_sensitive_field_is_found_inside_a_list_of_models() -> None:
    cards = [
        Card(number="4111111111111111", holder="A"),
        Card(number="5500000000000004", holder="B"),
    ]

    record = _recorded(pay_many, {"cards": cards, "note": "n"})

    blob = json.dumps(record.model_dump(mode="json"))
    assert "4111111111111111" not in blob
    assert "5500000000000004" not in blob
    assert record.masked == {"cards[].number": "redact"}


def test_a_sensitive_field_inside_a_dataclass_argument_is_masked() -> None:
    record = _recorded(sign_in, {"login": Login(user="ada", password="hunter2"), "note": "n"})

    assert "hunter2" not in json.dumps(record.model_dump(mode="json"))
    assert record.masked == {"login.password": "redact"}


def test_a_body_that_failed_validation_is_still_masked_by_the_declared_model() -> None:
    # The raw mapping never became an ``Order``, so there is no instance to read markers off;
    # the parameter's declared type says where they are.
    raw = {"card": {"number": "4111111111111111", "holder": 7}, "lines": []}

    record = _recorded(pay, {"order": raw, "note": "n"})

    assert record.outcome == "validation-failed"
    assert "4111111111111111" not in json.dumps(record.model_dump(mode="json"))


def test_the_envelope_redacts_a_nested_sensitive_field_too() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, verbosity="verbose")
    order = Order(card=Card(number="4111111111111111", holder="A"))
    plan = governor.plan(
        ArgumentSpec.from_callable(pay), principal=ALICE, action=ACTION, proposed={"order": order}
    )

    envelope = governor.invoke(pay, plan)["_authz"]

    assert "4111111111111111" not in json.dumps(envelope, default=str)


# --- a sensitive argument's pattern -------------------------------------------------------


def lookup(token: Annotated[str, Sensitive("redact")] = "", note: str = "") -> dict[str, object]:
    return {}


@pytest.mark.parametrize("arg_handling", ["lenient", "strict"])
def test_a_sensitive_arguments_pattern_is_not_written_through_a_rejection_reason(
    arg_handling: str,
) -> None:
    principal = Principal(
        id="alice",
        constraints={
            "desk.act": ConstraintSet(
                arguments={"token": ArgumentConstraint(pattern="tenant-SECRETLITERAL-[0-9]+")}
            )
        },
    )
    sink = InMemoryAuditSink()

    with pytest.raises(SentrykitError) as caught:
        _governor(sink, arg_handling=arg_handling).plan(
            ArgumentSpec.from_callable(lookup),
            principal=principal,
            action=ACTION,
            proposed={"token": "nope", "note": "n"},
        )

    (record,) = _records(sink)
    assert "SECRETLITERAL" not in json.dumps(record.model_dump(mode="json"))
    # The caller still gets the pattern: it is how they correct the call.
    if isinstance(caught.value, ArgumentRejected):
        assert "SECRETLITERAL" in caught.value.reason


def test_a_pattern_on_an_argument_nobody_marked_sensitive_is_still_recorded() -> None:
    def search(region: str = "eu-west", note: str = "") -> dict[str, object]:
        return {}

    principal = Principal(
        id="alice",
        constraints={
            "desk.act": ConstraintSet(arguments={"region": ArgumentConstraint(pattern="eu-.*")})
        },
    )

    record_sink = InMemoryAuditSink()
    _governor(record_sink).plan(
        ArgumentSpec.from_callable(search),
        principal=principal,
        action=ACTION,
        proposed={"region": "us-east", "note": "n"},
    )

    (record,) = _records(record_sink)
    assert "eu-.*" in record.rejected[0].reason
