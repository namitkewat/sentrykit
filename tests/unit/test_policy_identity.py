"""A decision is joined to its policies by position, never by a name two policies can share.

Cedar does not require ``@id`` to be unique, and nothing stopped two policies declaring the
same one — a copied file, a stale backup beside the original, a second source reusing a
name. The decision reported the *name*, the bundle looked the name up, and the first policy
to declare it answered for all of them. So a ceiling on the second was silently not applied,
or the first one's ceiling was applied to a call it had nothing to do with.

Cedar's own generated id is positional in the text and cannot collide, so that is what the
join uses. The name is still what a human reads.
"""

from __future__ import annotations

import logging

import pytest

from sentrykit.audit import AuditTrail
from sentrykit.cedar import Entity, EntityRef
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import NoValidArguments
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow, PolicyBundle
from sentrykit.stores.memory import InMemoryAuditSink

SEARCH = EntityRef("Action", "orders.search")
EXPORT = EntityRef("Action", "orders.export")

UNBOUNDED = """
@id("{name}")
permit (principal in Role::"admin", action == Action::"orders.search", resource);
"""

BOUNDED = """
@id("{name}")
@constraints("{{\\"limit\\": {{\\"maximum\\": 100}}}}")
@obligations("record:export")
permit (principal in Role::"support", action == Action::"orders.export", resource);
"""

SUPPORT = Principal(id="sam", roles=("support",))
ADMIN = Principal(id="ada", roles=("admin",))


def act(limit: int = 10) -> dict[str, object]:
    return {"limit": limit}


SPEC = ArgumentSpec.from_callable(act)


def _governor(policies: str, sink: InMemoryAuditSink | None = None) -> Governor:
    bundle = PolicyBundle.from_text(
        policies,
        entities=(Entity(EntityRef("Role", "admin")), Entity(EntityRef("Role", "support"))),
    )
    settings = Settings()
    trail = AuditTrail(sink, masker=Masker.from_settings(settings), bundle=bundle) if sink else None
    return Governor(bundle.engine(), settings, bundle=bundle, audit=trail)


def _export(governor: Governor, limit: int):
    return governor.plan(SPEC, principal=SUPPORT, action=EXPORT, proposed={"limit": limit})


def test_the_control_a_unique_id_bounds_the_call() -> None:
    governor = _governor(UNBOUNDED.format(name="search") + BOUNDED.format(name="export"))

    with pytest.raises(NoValidArguments):
        _export(governor, 1_000_000)


@pytest.mark.parametrize("order", ["unbounded-first", "bounded-first"])
def test_a_ceiling_still_applies_when_another_policy_declares_the_same_id(order: str) -> None:
    parts = [UNBOUNDED.format(name="orders"), BOUNDED.format(name="orders")]
    governor = _governor("".join(parts if order == "unbounded-first" else reversed(parts)))

    with pytest.raises(NoValidArguments):
        _export(governor, 1_000_000)
    assert _export(governor, 50).processed == {"limit": 50}


def test_a_ceiling_is_not_applied_to_a_call_a_namesake_permitted() -> None:
    governor = _governor(BOUNDED.format(name="orders") + UNBOUNDED.format(name="orders"))

    plan = governor.plan(SPEC, principal=ADMIN, action=SEARCH, proposed={"limit": 1_000_000})

    assert plan.processed == {"limit": 1_000_000}
    assert plan.obligations == ()


def test_a_declared_id_that_spells_another_policys_generated_id_does_not_capture_it() -> None:
    # The first policy has no ``@id``, so Cedar calls it ``policy0`` — which is exactly what
    # the second one declares.
    anonymous = 'permit (principal in Role::"admin", action == Action::"orders.search", resource);'
    governor = _governor(anonymous + BOUNDED.format(name="policy0"))

    with pytest.raises(NoValidArguments):
        _export(governor, 1_000_000)
    plan = governor.plan(SPEC, principal=ADMIN, action=SEARCH, proposed={"limit": 1_000_000})
    assert plan.processed == {"limit": 1_000_000}


def test_a_forbid_sharing_a_permits_id_does_not_take_its_obligations() -> None:
    forbid = '@id("orders") forbid (principal, action, resource) when { principal has frozen };'
    governor = _governor(forbid + BOUNDED.format(name="orders"))

    plan = _export(governor, 50)

    assert plan.obligations == ("record:export",)


def test_the_record_names_the_policy_that_decided_not_its_namesake() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(UNBOUNDED.format(name="orders") + BOUNDED.format(name="orders"), sink)

    _export(governor, 50)

    (record,) = list(sink.query(AuditWindow()))
    assert record.determining_policies == ("orders",)
    assert [entry["cedar_id"] for entry in record.provenance] == ["policy1"]


def test_looking_a_shared_name_up_without_a_position_answers_for_every_policy_that_has_it() -> None:
    # Whoever asks by name alone gets the cautious reading: every ceiling any namesake
    # declares, which can only narrow.
    bundle = PolicyBundle.from_text(UNBOUNDED.format(name="orders") + BOUNDED.format(name="orders"))

    assert len(bundle.ceilings_for(["orders"])) == 1
    assert len(bundle.provenance_for(["orders"])) == 2
    assert len(bundle.provenance_for(["orders"], cedar_ids=["policy0"])) == 1


def test_a_shared_id_is_reported_when_the_policies_load(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="sentrykit.stores.base"):
        PolicyBundle.from_text(UNBOUNDED.format(name="orders") + BOUNDED.format(name="orders"))

    assert any("orders" in record.getMessage() + str(record.__dict__) for record in caplog.records)
