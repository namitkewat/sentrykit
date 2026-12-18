"""What a rule decides about is the value the callable receives.

Validation coerces: ``"5"`` becomes ``5`` for an ``int`` parameter, ``b"prod"`` becomes
``"prod"`` for a ``str`` one. A decision made about the spelling the caller chose, with the
coercion applied afterwards, is a decision about a different value from the one that runs —
and a deny-set, whose "no match" outcome is *keep*, was the rule that paid for it. So the
proposal is brought to the callable's declared types before the gate and the filter see it,
and the validated result is checked once more before it is handed over.
"""

from __future__ import annotations

import enum
from typing import Annotated

import pytest
from pydantic import AfterValidator, BaseModel

from sentrykit.audit import AuditTrail
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import ArgumentRejected, AuthzDenied, NoValidArguments, ValidationFailed
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.memory import InMemoryAuditSink

ACTION = EntityRef("Action", "desk.act")

PERMIT_ALL = '@id("anyone") permit (principal, action, resource);'

FORBID_PROD = (
    PERMIT_ALL
    + """
@id("never-prod")
forbid (principal, action, resource)
when { context.args has env && context.args.env == "prod" };

@id("never-five")
forbid (principal, action, resource)
when { context.args has limit && context.args.limit == 5 };
"""
)


class Env(enum.Enum):
    DEV = "dev"
    PROD = "prod"


class Body(BaseModel):
    env: str
    limit: int = 1


def act(limit: int = 10, env: str = "dev", flag: bool = False, q: str = "") -> dict[str, object]:
    return {"limit": limit, "env": env, "flag": flag, "q": q}


def act_enum(env: Env = Env.DEV, q: str = "") -> dict[str, object]:
    return {"env": env, "q": q}


def act_body(body: Body, q: str = "") -> dict[str, object]:
    return {"body": body, "q": q}


def _principal(**constraints: ArgumentConstraint) -> Principal:
    return Principal(id="u1", constraints={"desk.act": ConstraintSet(arguments=constraints)})


def _governor(policies: str = PERMIT_ALL, **settings: object) -> Governor:
    return Governor(PolicyEngine(policies), Settings(**settings))  # type: ignore[arg-type]


def _plan(
    fn: object,
    proposed: dict[str, object],
    *,
    principal: Principal | None = None,
    governor: Governor | None = None,
):
    return (governor or _governor()).plan(
        ArgumentSpec.from_callable(fn),  # type: ignore[arg-type]
        principal=principal or _principal(),
        action=ACTION,
        proposed=proposed,
    )


# --- the filter decides about the coerced value -----------------------------------------


@pytest.mark.parametrize(
    ("argument", "denied", "proposed"),
    [
        ("limit", 5, "5"),
        ("limit", 5, 5.0),
        ("limit", 1, True),
        ("env", "prod", b"prod"),
        ("flag", True, "yes"),
        ("flag", True, 1),
    ],
)
def test_a_denied_value_does_not_arrive_under_another_spelling(
    argument: str, denied: object, proposed: object
) -> None:
    plan = _plan(
        act,
        {argument: proposed, "q": "x"},
        principal=_principal(**{argument: ArgumentConstraint(deny=(denied,))}),
    )

    assert argument not in plan.processed
    assert [item.rule for item in plan.rejected] == ["deny-set"]


def test_a_denied_enum_member_does_not_arrive_as_the_string_that_names_it() -> None:
    plan = _plan(
        act_enum,
        {"env": "prod", "q": "x"},
        principal=_principal(env=ArgumentConstraint(deny=("prod",))),
    )

    assert "env" not in plan.processed
    assert [item.rule for item in plan.rejected] == ["deny-set"]


def test_a_denied_value_inside_a_body_is_found_whether_it_arrives_raw_or_validated() -> None:
    constraint = ArgumentConstraint(deny=("prod",))

    for body in ({"env": "prod"}, Body(env="prod")):
        with pytest.raises(NoValidArguments):
            _plan(act_body, {"body": body}, principal=_principal(body=constraint))


def test_a_value_that_coerces_to_one_a_bound_admits_is_kept_as_the_coerced_value() -> None:
    plan = _plan(
        act,
        {"limit": "50", "q": "x"},
        principal=_principal(limit=ArgumentConstraint(maximum=100)),
    )

    assert plan.processed["limit"] == 50
    assert plan.rejected == ()


def test_a_value_that_coerces_past_a_bound_is_rejected_by_the_bound() -> None:
    plan = _plan(
        act,
        {"limit": "5000", "q": "x"},
        principal=_principal(limit=ArgumentConstraint(maximum=100, default=25)),
    )

    assert [item.rule for item in plan.rejected] == ["maximum"]
    assert plan.processed["limit"] == 25
    assert plan.defaults_applied == {"limit": 25}


def test_a_value_that_will_not_coerce_is_still_judged_as_it_was_sent() -> None:
    plan = _plan(
        act,
        {"limit": "many", "q": "x"},
        principal=_principal(limit=ArgumentConstraint(maximum=100)),
    )

    assert [item.rule for item in plan.rejected] == ["not-comparable"]


def test_an_ungoverned_value_that_will_not_coerce_still_fails_validation() -> None:
    with pytest.raises(ValidationFailed):
        _plan(act, {"limit": "many", "q": "x"})


def test_one_argument_that_will_not_coerce_does_not_stop_the_others_being_coerced() -> None:
    plan = _plan(
        act,
        {"limit": "many", "env": b"prod", "q": "x"},
        principal=_principal(
            limit=ArgumentConstraint(maximum=100), env=ArgumentConstraint(deny=("prod",))
        ),
    )

    assert sorted(item.rule for item in plan.rejected) == ["deny-set", "not-comparable"]


def test_the_proposal_on_record_is_the_typed_one_so_coercion_is_not_reported_as_narrowing() -> None:
    plan = _plan(act, {"limit": "7", "q": "x"})

    assert plan.invocation.proposed["limit"] == 7
    assert plan.narrowing() == ((), ())


def test_names_the_signature_does_not_declare_pass_through_coercion_untouched() -> None:
    def tool(limit: int = 1, **extra: object) -> dict[str, object]:
        return {"limit": limit, **extra}

    plan = _plan(tool, {"limit": "3", "region": "eu"})

    assert plan.processed == {"limit": 3, "region": "eu"}


# --- the gate decides about the coerced value -------------------------------------------


@pytest.mark.parametrize("proposed", [{"env": b"prod"}, {"limit": "5"}, {"limit": 5.0}])
def test_an_argument_aware_forbid_sees_the_value_the_callable_would_receive(
    proposed: dict[str, object],
) -> None:
    with pytest.raises(AuthzDenied) as caught:
        _plan(act, {**proposed, "q": "x"}, governor=_governor(FORBID_PROD))

    assert caught.value.determining_policies in (["never-prod"], ["never-five"])


def test_a_model_argument_reaches_cedar_as_a_record_a_policy_can_read() -> None:
    policies = (
        PERMIT_ALL
        + """
@id("no-prod-bodies")
forbid (principal, action, resource)
when { context.args has body && context.args.body.env == "prod" };
"""
    )

    with pytest.raises(AuthzDenied) as caught:
        _plan(act_body, {"body": Body(env="prod")}, governor=_governor(policies))
    assert caught.value.determining_policies == ["no-prod-bodies"]

    assert _plan(act_body, {"body": Body(env="dev")}, governor=_governor(policies)).allowed


# --- the backstop: the validated value is checked once more ------------------------------


def _doubled(value: int) -> int:
    return value * 2


def act_doubling(limit: Annotated[int, AfterValidator(_doubled)] = 1, q: str = "") -> dict:
    """A validator that is not idempotent: each pass over the value changes it again."""
    return {"limit": limit, "q": q}


def test_a_value_a_later_validation_pass_pushes_past_a_bound_is_refused() -> None:
    # 30 is coerced to 60 before the filter, which a maximum of 100 admits; the final
    # validation doubles it again to 120. Whatever the cause, the value about to be handed to
    # the callable does not satisfy the rule, so it is not handed over.
    with pytest.raises(ArgumentRejected) as caught:
        _plan(
            act_doubling,
            {"limit": 30, "q": "x"},
            principal=_principal(limit=ArgumentConstraint(maximum=100, policy="g7")),
        )

    assert caught.value.name == "limit"
    assert caught.value.policy == "g7"


def test_a_policy_default_that_validation_turns_into_a_denied_value_is_refused() -> None:
    # A default is checked as the grant wrote it and then validated like any other value.
    constraint = ArgumentConstraint.model_construct(
        deny=(5,), default="5", _fields_set={"deny", "default"}
    )

    with pytest.raises(ArgumentRejected):
        _plan(act, {"q": "x"}, principal=_principal(limit=constraint))


def test_the_backstop_refusal_is_audited_as_a_rejected_argument() -> None:
    sink = InMemoryAuditSink()
    settings = Settings()
    governor = Governor(
        PolicyEngine(PERMIT_ALL),
        settings,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings)),
    )

    with pytest.raises(ArgumentRejected):
        _plan(
            act_doubling,
            {"limit": 30, "q": "x"},
            principal=_principal(limit=ArgumentConstraint(maximum=100)),
            governor=governor,
        )

    (record,) = list(sink.query(AuditWindow()))
    assert record.decision == "deny"
    assert record.outcome == "arguments-rejected"
