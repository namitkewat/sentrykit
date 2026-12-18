"""A masking obligation holds for the record of a refusal, not only of a call that ran.

A permit can say an argument is to be masked: ``@obligations("hmac:account")``. The gate
then allows the call, and the argument layer may still refuse it — nothing the caller sent
survived, or a required argument had no default. That refusal is recorded with the proposed
and rejected values in it, and the obligation that said to mask them was read off the
*forbid* policies, because the call did not proceed. There are none: the gate said yes. So
the values the reviewed policy said to mask were written in clear.

Which policies contribute a masking obligation follows from what the gate decided, not from
whether the call went on to run.
"""

from __future__ import annotations

import json

import pytest

from sentrykit.audit import AuditTrail
from sentrykit.cedar import EntityRef
from sentrykit.config import Settings
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import AuthzDenied, DefaultUnavailable, NoValidArguments, SentrykitError
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow, PolicyBundle
from sentrykit.stores.memory import InMemoryAuditSink

ACTION = EntityRef("Action", "accounts.lookup")

MASKED_PERMIT = """
@id("lookup-masked")
@obligations("redact:account")
permit (principal, action, resource);
"""

MASKED_FORBID = """
@id("lookup-open")
permit (principal, action, resource);

@id("no-contractors")
@obligations("redact:account")
forbid (principal, action, resource) when { context.args has account && principal has contractor };
"""


def lookup(account: str = "", note: str = "") -> dict[str, object]:
    return {}


def need(account: str, region: str) -> dict[str, object]:
    return {}


def _governor(policy: str, sink: InMemoryAuditSink) -> Governor:
    bundle = PolicyBundle.from_text(policy)
    settings = Settings()
    return Governor(
        bundle.engine(),
        settings,
        bundle=bundle,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings)),
    )


def _written(sink: InMemoryAuditSink) -> str:
    (record,) = list(sink.query(AuditWindow()))
    return json.dumps(record.model_dump(mode="json"))


def _refuse(
    governor: Governor, fn: object, principal: Principal, proposed: dict[str, object]
) -> SentrykitError:
    with pytest.raises(SentrykitError) as caught:
        governor.plan(
            ArgumentSpec.from_callable(fn),  # type: ignore[arg-type]
            principal=principal,
            action=ACTION,
            proposed=proposed,
        )
    return caught.value


def test_a_permits_masking_obligation_holds_when_every_argument_is_then_rejected() -> None:
    sink = InMemoryAuditSink()
    principal = Principal(
        id="alice",
        constraints={
            "accounts.lookup": ConstraintSet(
                arguments={"account": ArgumentConstraint(allow=("ACC-ALLOWED",))}
            )
        },
    )

    error = _refuse(_governor(MASKED_PERMIT, sink), lookup, principal, {"account": "ACC-SECRET-9"})

    assert isinstance(error, NoValidArguments)
    written = _written(sink)
    assert "ACC-SECRET-9" not in written
    assert "ACC-ALLOWED" not in written


def test_a_permits_masking_obligation_holds_when_a_required_argument_has_no_default() -> None:
    sink = InMemoryAuditSink()
    principal = Principal(
        id="alice",
        constraints={
            "accounts.lookup": ConstraintSet(
                arguments={"region": ArgumentConstraint(allow=("eu",), required=True)}
            )
        },
    )

    error = _refuse(
        _governor(MASKED_PERMIT, sink),
        need,
        principal,
        {"account": "ACC-SECRET-9", "region": "us"},
    )

    assert isinstance(error, DefaultUnavailable)
    assert "ACC-SECRET-9" not in _written(sink)


def test_a_forbids_masking_obligation_still_holds_for_the_denial_it_causes() -> None:
    sink = InMemoryAuditSink()
    principal = Principal(id="carl", attributes={"contractor": True})

    error = _refuse(_governor(MASKED_FORBID, sink), lookup, principal, {"account": "ACC-SECRET-9"})

    assert isinstance(error, AuthzDenied)
    assert "ACC-SECRET-9" not in _written(sink)


def test_a_call_that_runs_is_masked_as_before() -> None:
    sink = InMemoryAuditSink()

    _governor(MASKED_PERMIT, sink).plan(
        ArgumentSpec.from_callable(lookup),
        principal=Principal(id="alice"),
        action=ACTION,
        proposed={"account": "ACC-SECRET-9"},
    )

    assert "ACC-SECRET-9" not in _written(sink)
