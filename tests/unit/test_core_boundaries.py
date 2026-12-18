"""Edges of the core that a caller, or an operator's typo, could have leaned on.

Each of these was a behaviour the library had and should not have had: a setting that could
be misspelled into fail-open, a setting that did nothing, a report written into an object it
did not own, a principal that came back after its scope was closed. They share a file because
they share a shape — the decision was right and something around it was not.
"""

from __future__ import annotations

import functools
import json
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from types import MappingProxyType
from typing import Annotated

import pytest
from pydantic import AfterValidator

from sentrykit.audit import AuditTrail
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.config import Settings, configure, override_action, settings_for
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal, current_principal, establish
from sentrykit.decorator import protect
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.envelope import (
    ENVELOPE_KEY,
    attach_envelope,
    last_envelope,
    record_decisions,
)
from sentrykit.errors import (
    AuthzDenied,
    ConfigurationError,
    NoContext,
    NoValidArguments,
    ValidationFailed,
)
from sentrykit.masking import REDACTED, Masker, Sensitive
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.memory import InMemoryAuditSink

ACTION = EntityRef("Action", "desk.act")
PERMIT_ALL = '@id("anyone") permit (principal, action, resource);'

BROKEN_FORBID = (
    PERMIT_ALL
    + """
@id("reads-a-missing-attribute")
forbid (principal, action, resource) when { principal.clearance > 3 };
"""
)
"""A policy set that always fails to evaluate cleanly: no principal here has ``clearance``."""

ALICE = Principal(id="alice")
BOB = Principal(id="bob")


def _governor(policies: str = PERMIT_ALL, **settings: object) -> Governor:
    return Governor(PolicyEngine(policies), Settings(**settings))  # type: ignore[arg-type]


# --- settings: a misspelling is refused, not ignored -----------------------------------


@pytest.mark.parametrize(
    "override",
    [{"fail_mode": "Closed"}, {"fail_mode": "CLOSED"}, {"verbosity": "OFF"}, {"arg_handling": 1}],
)
def test_an_action_override_holding_a_value_the_setting_does_not_accept_is_refused(
    override: dict[str, object],
) -> None:
    with pytest.raises(ConfigurationError):
        override_action("desk.act", **override)  # type: ignore[arg-type]

    assert settings_for("desk.act") == settings_for(None)


def test_a_misspelled_fail_mode_cannot_turn_an_action_fail_open() -> None:
    governor = Governor(PolicyEngine(BROKEN_FORBID))  # process settings: fail-closed

    def act(q: str = "") -> dict[str, object]:
        return {"ran": True}

    spec = ArgumentSpec.from_callable(act)
    with pytest.raises(ConfigurationError):
        override_action("desk.act", fail_mode="Closed")  # type: ignore[arg-type]

    with pytest.raises(AuthzDenied) as caught:
        governor.plan(spec, principal=ALICE, action=ACTION, proposed={"q": "x"})
    assert caught.value.engine_errors


@pytest.mark.parametrize("call", [configure, functools.partial(override_action, "desk.act")])
def test_a_setting_that_does_not_exist_is_refused_by_name(call: object) -> None:
    with pytest.raises(ConfigurationError, match="fail_mod"):
        call(fail_mod="closed")  # type: ignore[operator]


def test_a_key_passed_to_an_action_override_is_held_as_a_secret() -> None:
    override_action("desk.act", hmac_key="RAW-KEY", verbosity="debug")  # type: ignore[arg-type]

    assert "RAW-KEY" not in json.dumps(settings_for("desk.act").model_dump(), default=str)


# --- redaction: the setting does what it says ------------------------------------------


def lookup(card: Annotated[str, Sensitive()], note: str = "") -> dict[str, object]:
    return {"ok": True}


def _lookup_envelope(proposed: dict[str, object], principal: Principal = ALICE, **settings: object):
    governor = _governor(verbosity="verbose", **settings)
    plan = governor.plan(
        ArgumentSpec.from_callable(lookup), principal=principal, action=ACTION, proposed=proposed
    )
    return governor.invoke(lookup, plan)[ENVELOPE_KEY]


def test_a_sensitive_argument_is_redacted_out_of_the_envelope_by_default() -> None:
    envelope = _lookup_envelope({"card": "4111111111111111", "note": "n"})

    assert envelope["processed"] == {"card": REDACTED, "note": "n"}
    assert "4111111111111111" not in json.dumps(envelope)


def test_a_sensitive_value_is_redacted_where_it_was_rejected_and_where_it_was_defaulted() -> None:
    principal = Principal(
        id="alice",
        constraints={
            "desk.act": ConstraintSet(
                arguments={
                    "card": ArgumentConstraint(
                        allow=("5500000000000004",), default="5500000000000004"
                    )
                }
            )
        },
    )

    envelope = _lookup_envelope({"card": "4111111111111111", "note": "n"}, principal)

    blob = json.dumps(envelope)
    assert "4111111111111111" not in blob
    assert "5500000000000004" not in blob
    assert envelope["defaults_applied"] == {"card": REDACTED}
    assert envelope["rejected"][0]["value"] == REDACTED


def test_turning_redaction_off_is_what_puts_the_value_back() -> None:
    envelope = _lookup_envelope({"card": "4111111111111111", "note": "n"}, redaction=False)

    assert envelope["processed"]["card"] == "4111111111111111"


# --- the envelope is attached to a copy ------------------------------------------------


def test_one_callers_envelope_is_never_written_into_an_object_another_caller_receives() -> None:
    shared: dict[str, object] = {"rates": [1, 2, 3]}
    governor = _governor(verbosity="verbose")

    @protect(action="desk.act", governor=governor)
    def rates(q: str = "") -> dict[str, object]:
        return shared

    first = rates(q="a", _as=ALICE)
    second = rates(q="b", _as=BOB)

    assert ENVELOPE_KEY not in shared
    assert first[ENVELOPE_KEY]["principal"] == 'User::"alice"'
    assert second[ENVELOPE_KEY]["principal"] == 'User::"bob"'


def test_a_mapping_keeps_its_type_when_it_comes_back_with_the_envelope() -> None:
    governor = _governor()
    plan = governor.plan(
        ArgumentSpec.from_callable(lookup),
        principal=ALICE,
        action=ACTION,
        proposed={"card": "1", "note": "n"},
    )

    returned = attach_envelope(OrderedDict(a=1), plan.envelope())

    assert isinstance(returned, OrderedDict)
    assert list(returned) == ["a", ENVELOPE_KEY]


def test_a_mapping_that_refuses_the_key_is_returned_as_it_was_rather_than_failing_the_call() -> (
    None
):
    class Strict(dict):  # type: ignore[type-arg]
        def __setitem__(self, key: object, value: object) -> None:
            raise KeyError(key)

    governor = _governor()
    plan = governor.plan(
        ArgumentSpec.from_callable(lookup),
        principal=ALICE,
        action=ACTION,
        proposed={"card": "1", "note": "n"},
    )
    result = Strict()

    assert attach_envelope(result, plan.envelope()) is result
    assert last_envelope() is not None


def test_a_result_cannot_supply_its_own_envelope_when_none_is_attached() -> None:
    forged = {"rows": [], ENVELOPE_KEY: {"decision": "allow", "principal": 'User::"admin"'}}

    returned = attach_envelope(forged, None)

    assert ENVELOPE_KEY not in returned
    assert returned == {"rows": []}
    assert ENVELOPE_KEY in forged  # the callable's own object is still not touched


def test_a_read_only_mapping_is_returned_untouched_either_way() -> None:
    result = MappingProxyType({"a": 1})

    assert attach_envelope(result, None) is result


# --- the last envelope is this decision's or nothing -----------------------------------


def _protected(governor: Governor):
    @protect(action="desk.act", governor=governor)
    def act(limit: int = 1) -> dict[str, object]:
        return {"limit": limit}

    return act


def test_a_refusal_after_the_gate_does_not_leave_the_previous_callers_envelope_behind() -> None:
    act = _protected(_governor(verbosity="verbose"))
    refused = Principal(
        id="bob",
        constraints={"desk.act": ConstraintSet(arguments={"limit": ArgumentConstraint(maximum=0)})},
    )

    act(limit=5, _as=ALICE)
    assert last_envelope() is not None

    with pytest.raises(NoValidArguments):
        act(limit=5, _as=refused)
    assert last_envelope() is None


def test_a_call_with_no_principal_does_not_leave_the_previous_callers_envelope_behind() -> None:
    act = _protected(_governor(verbosity="verbose"))

    with establish(ALICE):
        act(limit=5)
    with pytest.raises(NoContext):
        act(limit=5)

    assert last_envelope() is None


def test_one_call_is_one_decision_on_the_boundarys_account() -> None:
    act = _protected(_governor())
    recorder = record_decisions()
    try:
        act(limit=1, _as=ALICE)
    finally:
        recorder.close()

    assert recorder.decisions == 1
    assert recorder.last_was_in_band is True


# --- a closed scope stays closed -------------------------------------------------------


def test_resetting_an_inner_scope_after_its_outer_one_does_not_restore_the_outer_principal() -> (
    None
):
    outer = establish(ALICE)
    inner = establish(BOB)

    outer.reset()
    inner.reset()

    assert current_principal() is None


def test_nested_scopes_closed_in_order_still_restore_the_outer_principal() -> None:
    with establish(ALICE):
        with establish(BOB):
            assert current_principal() is BOB
        assert current_principal() is ALICE
    assert current_principal() is None


def test_a_scope_reset_from_the_wrong_thread_can_still_be_reset_from_the_right_one() -> None:
    scope = establish(ALICE)

    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(scope.reset).result()
    # The other thread could not reach this context, so the principal is still ambient here…
    assert current_principal() is ALICE

    scope.reset()
    # …and the scope has not been marked finished by a reset that undid nothing.
    assert current_principal() is None


def test_resetting_twice_does_not_disturb_a_scope_established_since() -> None:
    first = establish(ALICE)
    first.reset()
    with establish(BOB):
        first.reset()
        assert current_principal() is BOB


# --- a validation failure is always renderable -----------------------------------------


def _even(value: int) -> int:
    if value % 2:
        raise ValueError("must be even")
    return value


def test_a_failure_raised_by_a_validator_can_be_written_into_a_json_refusal() -> None:
    def act(limit: Annotated[int, AfterValidator(_even)] = 2, q: str = "") -> dict[str, object]:
        return {}

    with pytest.raises(ValidationFailed) as caught:
        _governor().plan(
            ArgumentSpec.from_callable(act), principal=ALICE, action=ACTION, proposed={"limit": 3}
        )

    rendered = json.dumps(caught.value.errors)
    assert "must be even" in rendered


# --- a method's receiver is not an argument --------------------------------------------


class Repository:
    """A class whose methods are protected, the way a service object's usually are."""

    def __init__(self, governor: Governor) -> None:
        self.calls: list[int] = []
        self.governor = governor

    def __repr__(self) -> str:
        return "<Repository dsn=postgres://user:hunter2@db>"


def _repository(governor: Governor) -> Repository:
    @protect(action="desk.act", governor=governor)
    def search(self: Repository, limit: int = 1) -> dict[str, object]:
        self.calls.append(limit)
        return {"limit": limit}

    @protect(action="desk.act", governor=governor)
    async def asearch(self: Repository, limit: int = 1) -> dict[str, object]:
        self.calls.append(limit)
        return {"limit": limit}

    Repository.search = search  # type: ignore[attr-defined]
    Repository.asearch = asearch  # type: ignore[attr-defined]
    return Repository(governor)


def test_a_protected_method_runs_on_the_object_it_was_called_on() -> None:
    repo = _repository(_governor())

    assert repo.search(limit=3, _as=ALICE)["limit"] == 3  # type: ignore[attr-defined]
    assert repo.calls == [3]


async def test_a_protected_async_method_runs_on_the_object_it_was_called_on() -> None:
    repo = _repository(_governor())

    assert (await repo.asearch(limit=4, _as=ALICE))["limit"] == 4  # type: ignore[attr-defined]
    assert repo.calls == [4]


def test_the_receiver_is_neither_proposed_nor_recorded_nor_shown_to_policy() -> None:
    sink = InMemoryAuditSink()
    settings = Settings(verbosity="verbose")
    governor = Governor(
        PolicyEngine(PERMIT_ALL),
        settings,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings)),
    )
    repo = _repository(governor)

    result = repo.search(limit=3, _as=ALICE)  # type: ignore[attr-defined]

    (record,) = list(sink.query(AuditWindow()))
    assert record.proposed == {"limit": 3}
    assert "self" not in result[ENVELOPE_KEY]["processed"]
    assert "hunter2" not in json.dumps(record.model_dump(mode="json"))


def test_a_method_whose_only_argument_is_refused_is_refused_like_a_function_would_be() -> None:
    # ``self`` used to count as an argument that survived filtering, so the call went ahead
    # on the default instead of being refused for having nothing of the caller's left.
    repo = _repository(_governor())
    refused = Principal(
        id="bob",
        constraints={
            "desk.act": ConstraintSet(arguments={"limit": ArgumentConstraint(maximum=0, default=0)})
        },
    )

    with pytest.raises(NoValidArguments):
        repo.search(limit=5, _as=refused)  # type: ignore[attr-defined]
    assert repo.calls == []
