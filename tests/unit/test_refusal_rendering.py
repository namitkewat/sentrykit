"""What a refusal body shows, for an argument the callable marked sensitive.

A refusal is rendered by a boundary that has never seen the protected callable. It is handed
an exception, and until the exception said which of its values were sensitive, the boundary
showed all of them: the input pydantic rejected, the allow-set of permitted values, the
pattern a value failed. ``redaction`` governs the envelope a caller is sent, and a refusal is
one of those.
"""

from __future__ import annotations

import json
from typing import Annotated

import pytest

from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import (
    ArgumentRejected,
    NoValidArguments,
    SentrykitError,
    SignatureDefaultRejected,
    ValidationFailed,
)
from sentrykit.integrations.base import error_payload, status_for
from sentrykit.masking import REDACTED, Sensitive

ACTION = EntityRef("Action", "desk.act")
PERMIT_ALL = "permit (principal, action, resource);"


def lookup(account: Annotated[str, Sensitive()] = "", pin: Annotated[int, Sensitive()] = 0) -> dict:
    return {}


def search(region: str = "eu", limit: int = 10) -> dict:
    return {}


def _refusal(
    fn: object,
    proposed: dict[str, object],
    constraints: dict[str, ArgumentConstraint],
    **settings: object,
) -> SentrykitError:
    built = Settings(**settings)  # type: ignore[arg-type]
    principal = Principal(id="u", constraints={"desk.act": ConstraintSet(arguments=constraints)})
    with pytest.raises(SentrykitError) as caught:
        Governor(PolicyEngine(PERMIT_ALL), built).plan(
            ArgumentSpec.from_callable(fn),  # type: ignore[arg-type]
            principal=principal,
            action=ACTION,
            proposed=proposed,
        )
    return caught.value


def _body(error: SentrykitError, verbosity: str) -> str:
    return json.dumps(error_payload(error, settings=Settings(verbosity=verbosity)))  # type: ignore[arg-type]


ACCOUNTS = ArgumentConstraint(allow=("ACC-PEER-1", "ACC-PEER-2"), pattern="ACC-SECRETSHAPE-.*")


@pytest.mark.parametrize("verbosity", ["summary", "verbose", "debug"])
def test_a_sensitive_arguments_permitted_values_are_not_shown_in_a_refusal(verbosity: str) -> None:
    error = _refusal(lookup, {"account": "ACC-MINE"}, {"account": ACCOUNTS})

    assert isinstance(error, NoValidArguments)
    body = _body(error, verbosity)
    assert "ACC-PEER" not in body
    assert "SECRETSHAPE" not in body
    assert "ACC-MINE" not in body


def test_the_caller_is_still_told_the_argument_is_constrained_and_how_it_is_bounded() -> None:
    constraint = ArgumentConstraint(allow=(1234,), maximum=9999)
    error = _refusal(lookup, {"pin": 1}, {"pin": constraint})

    allowed = error_payload(error, settings=Settings(verbosity="verbose"))["_authz"]["allowed"]  # type: ignore[index]

    assert allowed["pin"]["allow"] == REDACTED
    assert allowed["pin"]["maximum"] == 9999


@pytest.mark.parametrize("arg_handling", ["strict", "lenient"])
@pytest.mark.parametrize("verbosity", ["summary", "verbose", "debug"])
def test_a_sensitive_arguments_pattern_is_not_quoted_back_in_the_reason(
    arg_handling: str, verbosity: str
) -> None:
    constraint = ArgumentConstraint(pattern="ACC-SECRETSHAPE-.*")
    error = _refusal(
        lookup, {"account": "nope", "pin": 1}, {"account": constraint}, arg_handling=arg_handling
    )

    assert isinstance(error, ArgumentRejected | SignatureDefaultRejected)
    assert "SECRETSHAPE" not in _body(error, verbosity)


def test_input_that_failed_validation_in_a_sensitive_argument_is_redacted() -> None:
    error = _refusal(lookup, {"pin": "my-secret-pin"}, {})

    assert isinstance(error, ValidationFailed)
    body = _body(error, "verbose")
    assert "my-secret-pin" not in body
    assert REDACTED in body


def test_turning_redaction_off_shows_the_values_again() -> None:
    error = _refusal(lookup, {"account": "ACC-MINE"}, {"account": ACCOUNTS}, redaction=False)

    assert "ACC-PEER-1" in _body(error, "verbose")


def test_an_argument_nobody_marked_sensitive_is_still_explained_in_full() -> None:
    error = _refusal(
        search,
        {"region": "us"},
        {"region": ArgumentConstraint(allow=("eu", "uk"), pattern="[a-z]{2}")},
    )

    assert "eu" in _body(error, "verbose")


def test_no_usable_value_for_a_governed_argument_is_the_callers_to_fix() -> None:
    # The proposed limit is refused, there is no policy default, and the signature's own
    # default is above the bound too. Proposing a value the rule accepts would go through.
    error = _refusal(
        search, {"region": "eu", "limit": 500}, {"limit": ArgumentConstraint(maximum=5)}
    )

    assert isinstance(error, SignatureDefaultRejected)
    assert status_for(error) == 400
    payload = error_payload(error, settings=Settings(verbosity="summary"))
    assert "limit" in str(payload["detail"])
    assert payload["_authz"]["rejected"][0]["name"] == "limit"  # type: ignore[index]


# --- a value JSON cannot spell ---------------------------------------------------------------


def measure(reading: float = 0.0, count: int = 1) -> dict:
    return {}


def test_a_refusal_body_holding_a_nan_input_can_still_be_serialized() -> None:
    # ``allow_nan=False`` is what a strict web serializer does: FastAPI's response rendering
    # raised here, and the caller got a 500 in place of the refusal.
    error = _refusal(measure, {"count": float("nan")}, {})

    assert isinstance(error, ValidationFailed)
    payload = error_payload(error, settings=Settings(verbosity="debug"))
    json.dumps(payload, allow_nan=False)


def test_a_nan_that_reaches_the_callable_as_proposed_is_not_reported_as_narrowed() -> None:
    governor = Governor(PolicyEngine(PERMIT_ALL), Settings(verbosity="verbose"))
    plan = governor.plan(
        ArgumentSpec.from_callable(measure),
        principal=Principal(id="u"),
        action=ACTION,
        proposed={"reading": float("nan")},
    )

    assert "reading" not in plan.envelope().narrowed_arguments


# --- the same rule on a call that went ahead narrowed ----------------------------------------


@pytest.mark.parametrize("verbosity", ["summary", "verbose", "debug"])
def test_a_narrowed_calls_envelope_withholds_a_sensitive_arguments_pattern(verbosity: str) -> None:
    # A refusal body withholds it; the envelope of a call that was narrowed and continued
    # reports the same rejection and has to say no more.
    principal = Principal(
        id="u",
        constraints={
            "desk.act": ConstraintSet(
                arguments={
                    "account": ArgumentConstraint(
                        pattern="ACC-SECRETSHAPE-.*", default="ACC-SECRETSHAPE-1"
                    )
                }
            )
        },
    )
    governor = Governor(PolicyEngine(PERMIT_ALL), Settings(verbosity=verbosity))  # type: ignore[arg-type]

    plan = governor.plan(
        ArgumentSpec.from_callable(lookup),
        principal=principal,
        action=ACTION,
        proposed={"account": "ACC-MINE", "pin": 7},
    )

    envelope = plan.envelope()
    assert envelope is not None
    assert "account" in envelope.narrowed_arguments
    assert "SECRETSHAPE" not in json.dumps(envelope.as_dict(), default=str)


def test_a_narrowed_calls_envelope_keeps_the_pattern_of_an_argument_nobody_marked() -> None:
    principal = Principal(
        id="u",
        constraints={
            "desk.act": ConstraintSet(
                arguments={"region": ArgumentConstraint(pattern="eu-.*", default="eu-west")}
            )
        },
    )
    governor = Governor(PolicyEngine(PERMIT_ALL), Settings(verbosity="verbose"))

    plan = governor.plan(
        ArgumentSpec.from_callable(search),
        principal=principal,
        action=ACTION,
        proposed={"region": "us-east", "limit": 5},
    )

    envelope = plan.envelope()
    assert envelope is not None
    assert "eu-.*" in json.dumps(envelope.as_dict(), default=str)
