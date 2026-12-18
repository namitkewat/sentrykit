"""``fail_mode="open"`` tolerates an error beside a permit, never in place of one.

Cedar skips a policy that fails to evaluate and still answers. Fail-closed is stricter than
that: any evaluation error refuses. Fail-open is exactly that and no looser: the errors are
recorded and the answer Cedar gave stands. So an erroring ``forbid`` beside a permit that
matched cleanly does not stop the call — which is the operator error the mode exists to
tolerate — while an answer of ``Deny`` or ``NoDecision`` refuses under either mode, whatever
errored on the way to it.

It used to be looser. Any engine failure allowed the call, including when Cedar had answered
``Deny`` because no permit matched, and a policy that reads an argument with a typed operator
fails on a value of another type — a type the caller chooses. That made the gate something a
caller holding no permit could argue their way past.
"""

from __future__ import annotations

import pytest

from sentrykit.audit import AuditTrail
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import AuthzDenied
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.memory import InMemoryAuditSink

ACTION = EntityRef("Action", "desk.act")
ALICE = Principal(id="alice")

PERMIT_ALICE = '@id("alice-may") permit (principal == User::"alice", action, resource);'

BROKEN_FORBID = """
@id("reads-a-missing-attribute")
forbid (principal, action, resource) when { principal.clearance > 3 };
"""
"""Fails to evaluate for every principal here: none of them has ``clearance``."""

BROKEN_PERMIT = """
@id("needs-clearance")
permit (principal, action, resource) when { principal.clearance == "high" };
"""

ARGUMENT_FORBID = """
@id("payload-under-three")
forbid (principal, action, resource)
when { context.args has payload && context.args.payload > 3 };
"""
"""Reads an argument with a typed operator, so a float or a string fails it."""

ARGUMENT_PERMIT = """
@id("small-limits-only")
permit (principal, action, resource)
when { context.args has payload && context.args.payload < 100 };
"""

CLOSED_SCHEMA = """
entity User;
entity Resource;
action "desk.act" appliesTo { principal: User, resource: Resource, context: { n: Long } };
"""
"""A schema no request here conforms to, so every evaluation is ``NoDecision``."""


def act(limit: int = 1, payload: object = None, q: str = "") -> dict[str, object]:
    return {"ran": True}


SPEC = ArgumentSpec.from_callable(act)


def _governor(
    policies: str,
    fail_mode: str,
    *,
    schema: str | None = None,
    sink: InMemoryAuditSink | None = None,
) -> Governor:
    settings = Settings(fail_mode=fail_mode)  # type: ignore[arg-type]
    trail = AuditTrail(sink, masker=Masker.from_settings(settings)) if sink else None
    return Governor(PolicyEngine(policies, schema=schema), settings, audit=trail)


def _plan(governor: Governor, proposed: dict[str, object] | None = None, who: Principal = ALICE):
    return governor.plan(SPEC, principal=who, action=ACTION, proposed=proposed or {"q": "x"})


# --- what fail-open tolerates ----------------------------------------------------------


def test_an_erroring_forbid_beside_a_clean_permit_does_not_stop_the_call() -> None:
    governor = _governor(PERMIT_ALICE + BROKEN_FORBID, "open")

    plan = _plan(governor)

    assert plan.allowed is True
    assert plan.decision.decision == "allow"
    assert plan.decision.failed is True
    assert plan.decision.determining_policies == ("alice-may",)
    assert governor.invoke(act, plan)["ran"] is True


def test_the_tolerated_failure_is_on_the_record() -> None:
    sink = InMemoryAuditSink()

    _plan(_governor(PERMIT_ALICE + BROKEN_FORBID, "open", sink=sink))

    (record,) = list(sink.query(AuditWindow()))
    assert record.outcome == "allowed"
    assert record.engine_errors


def test_the_same_failure_refuses_under_fail_closed() -> None:
    with pytest.raises(AuthzDenied) as caught:
        _plan(_governor(PERMIT_ALICE + BROKEN_FORBID, "closed"))

    assert caught.value.engine_errors


# --- what it does not ------------------------------------------------------------------


@pytest.mark.parametrize("fail_mode", ["open", "closed"])
def test_a_permit_that_fails_to_evaluate_does_not_permit(fail_mode: str) -> None:
    with pytest.raises(AuthzDenied) as caught:
        _plan(_governor(BROKEN_PERMIT, fail_mode))

    assert caught.value.engine_errors
    assert caught.value.determining_policies == []


@pytest.mark.parametrize("fail_mode", ["open", "closed"])
def test_an_erroring_forbid_cannot_stand_in_for_a_permit_nobody_holds(fail_mode: str) -> None:
    bob = Principal(id="bob")

    with pytest.raises(AuthzDenied) as caught:
        _plan(_governor(PERMIT_ALICE + BROKEN_FORBID, fail_mode), who=bob)

    assert caught.value.engine_errors


@pytest.mark.parametrize("fail_mode", ["open", "closed"])
@pytest.mark.parametrize("payload", [1.5, "5", 2**70, [1], {"a": 1}])
def test_a_caller_with_no_permit_cannot_be_allowed_by_failing_a_policy_that_reads_their_argument(
    fail_mode: str, payload: object
) -> None:
    bob = Principal(id="bob")
    governor = _governor(PERMIT_ALICE + ARGUMENT_FORBID, fail_mode)

    with pytest.raises(AuthzDenied):
        _plan(governor, {"payload": payload}, who=bob)


@pytest.mark.parametrize("fail_mode", ["open", "closed"])
@pytest.mark.parametrize("payload", [1.5, "5", 2**70, 500])
def test_a_conditional_permit_is_not_satisfied_by_failing_its_condition(
    fail_mode: str, payload: object
) -> None:
    # ``payload < 100`` is the condition. A value that makes it *error* has not met it.
    with pytest.raises(AuthzDenied):
        _plan(_governor(ARGUMENT_PERMIT, fail_mode), {"payload": payload})

    assert _plan(_governor(ARGUMENT_PERMIT, fail_mode), {"payload": 5}).allowed


@pytest.mark.parametrize("fail_mode", ["open", "closed"])
def test_a_request_cedar_cannot_decide_is_refused(fail_mode: str) -> None:
    governor = _governor(PERMIT_ALICE, fail_mode, schema=CLOSED_SCHEMA)

    with pytest.raises(AuthzDenied) as caught:
        _plan(governor)

    assert caught.value.engine_errors


def test_the_refusal_says_the_engine_failed_rather_than_that_policy_denied() -> None:
    sink = InMemoryAuditSink()

    with pytest.raises(AuthzDenied):
        _plan(_governor(BROKEN_PERMIT, "open", sink=sink))

    (record,) = list(sink.query(AuditWindow()))
    assert record.decision == "deny"
    assert record.engine_errors


def test_a_plan_is_allowed_exactly_when_cedar_allowed_it() -> None:
    plan = _plan(_governor(PERMIT_ALICE, "open"))

    assert plan.allowed is plan.decision.allowed is True
