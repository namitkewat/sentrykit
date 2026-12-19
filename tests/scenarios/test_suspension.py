"""Suspension: one attribute stops an account, and whatever is acting for it.

Two things in this file are decisions rather than observations, and each has a test so that it
stays a decision:

* **Anything other than the boolean ``false`` suspends.** ``sentrykit grant --attribute
  suspended=true`` stores the *string* ``"true"``, so a rule that tested for the boolean would
  wave through exactly the account an operator just suspended from a terminal. The string
  ``"false"`` suspends too: a suspension is lifted by revoking the grant, which the first
  scenarios do.
* **A delegator the entity graph does not hold is not refused by this pattern.** Cedar answers
  ``has`` with false for an entity it was not given, exactly as for one with no such attribute,
  so the two cannot be told apart — and refusing both would refuse every delegated call in a
  deployment that never adopted suspension. The evaluation does not fail either; the scenario
  asserts a clean allow. A suspension reaches an account's agents when that account, with its
  ``suspended`` attribute, is in the graph.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from freezegun import freeze_time

from sentrykit.cedar import Entity, EntityRef
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.errors import AuthzDenied
from sentrykit.stores.base import GrantSpec

if TYPE_CHECKING:  # pragma: no cover - annotations only; pytest supplies the fixtures
    from conftest import AuditLog, Install
    from sentrykit.stores.memory import InMemoryGrantStore

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
"""The instant the delegation scenarios are frozen at."""

WITHIN = datetime(2026, 6, 1, 18, 0, tzinfo=UTC)
"""Six hours after :data:`NOW` — a delegation still inside its window."""

SUPPORT = EntityRef("Role", "support")
COMMANDER = EntityRef("Role", "incident-commander")
ORDERS = EntityRef("Resource", "orders")
VAULT = EntityRef("Resource", "vault")
ANA = EntityRef("User", "ana")
REFUND = EntityRef("Action", "orders.refund")

WORLD = (
    Entity(SUPPORT),
    Entity(COMMANDER),
    Entity(ORDERS, {"required_role": SUPPORT}),
    Entity(VAULT, {"emergency_only": True, "emergency_role": COMMANDER}),
)
"""A resource one role opens, and an emergency-only one. Nothing here mentions suspension:
the pattern is adopted on the principal, not on the resource."""


@protect(action='Action::"orders.refund"', resource='Resource::"orders"')
def refund_order(order_id: str = "") -> dict[str, object]:
    """The call a suspended account must stop being able to make."""
    return {"refunded": order_id}


@protect(action='Action::"vault.open"', resource='Resource::"vault"')
def open_vault() -> dict[str, object]:
    """Emergency access, for the scenario that raises the glass while suspended."""
    return {"opened": True}


def agent(*, declares_scope: bool = True) -> Principal:
    """Build an agent acting for Ana: in the role, delegated by her, scoped to refunds.

    Args:
        declares_scope: Whether the agent carries the scope and expiry the delegation pattern
            reads. Without them it is only a principal that records who delegated to it.

    Returns:
        The principal, as a grant store would materialize it.
    """
    attributes: dict[str, object] = {"delegated_by": ANA}
    if declares_scope:
        attributes |= {"delegated_actions": [REFUND], "delegation_expires": WITHIN}
    return Principal(id="agent-7", roles=("support",), attributes=attributes)


# --- the account itself --------------------------------------------------------------------


@pytest.mark.scenario
def test_a_suspended_principal_is_forbidden_despite_holding_the_role(
    govern: Install, log: AuditLog, store: InMemoryGrantStore
) -> None:
    govern(*WORLD, grant_store=store)
    store.grant(GrantSpec(principal=ANA, kind="role", subject="support"))
    store.grant(GrantSpec(principal=ANA, kind="attribute", subject="suspended", value=True))

    principal = store.get_principal(ANA)
    assert principal is not None
    assert principal.roles == ("support",)
    with establish(principal), pytest.raises(AuthzDenied) as refusal:
        refund_order(order_id="o-9")

    assert refusal.value.determining_policies == ["suspended-principal-forbidden"]
    assert log.determining() == ("suspended-principal-forbidden",)
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_revoking_the_suspension_restores_the_account(
    govern: Install, log: AuditLog, store: InMemoryGrantStore
) -> None:
    govern(*WORLD, grant_store=store)
    store.grant(GrantSpec(principal=ANA, kind="role", subject="support"))
    suspension = store.grant(
        GrantSpec(principal=ANA, kind="attribute", subject="suspended", value=True)
    )

    suspended = store.get_principal(ANA)
    assert suspended is not None
    with establish(suspended), pytest.raises(AuthzDenied):
        refund_order(order_id="o-9")

    # Lifting a suspension is a revocation. The role grant was never touched, so there is
    # nothing to put back: the same principal, materialized again, is simply entitled.
    store.revoke(suspension.id, revoked_by='User::"root"', reason="review closed")
    restored = store.get_principal(ANA)
    assert restored is not None
    assert "suspended" not in restored.attributes
    with establish(restored):
        refund_order(order_id="o-9")

    assert log.determining(1) == ("rbac-required-role",)
    assert log.outcomes == [("decision", "denied"), ("decision", "allowed")]


@pytest.mark.scenario
def test_a_principal_carrying_suspended_false_is_untouched(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with establish(Principal(id="ana", roles=("support",), attributes={"suspended": False})):
        refund_order(order_id="o-9")

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
@pytest.mark.parametrize("value", ["true", "false", "yes", 1], ids=repr)
def test_any_value_but_the_boolean_false_suspends(
    govern: Install, log: AuditLog, value: object
) -> None:
    govern(*WORLD)

    # `"true"` is what `sentrykit grant --attribute suspended=true` stores. `"false"` is what
    # an operator who tried to lift a suspension the same way would store -- and it is not
    # the boolean, so the account stays stopped until the grant is revoked.
    with (
        establish(Principal(id="ana", roles=("support",), attributes={"suspended": value})),
        pytest.raises(AuthzDenied) as refusal,
    ):
        refund_order(order_id="o-9")

    assert refusal.value.determining_policies == ["suspended-principal-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_a_suspended_principal_cannot_break_the_glass(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    # The emergency role, the flag and the justification: the break-the-glass permit fires,
    # and the suspension out-votes it.
    with (
        establish(
            Principal(id="ivy", roles=("incident-commander",), attributes={"suspended": True}),
            break_glass=True,
            justification="SEV-1 #4412",
        ),
        pytest.raises(AuthzDenied) as refusal,
    ):
        open_vault()

    assert refusal.value.determining_policies == ["suspended-principal-forbidden"]
    assert log.outcomes == [("decision", "denied")]


# --- whatever is acting for it -------------------------------------------------------------


@pytest.mark.scenario
def test_an_agent_acting_for_a_suspended_delegator_is_forbidden(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD, Entity(ANA, {"suspended": True}))

    # In scope, unexpired and declared: the delegation pattern permits this call, and so does
    # the agent's own role. Its delegator is suspended, and that is what stops it.
    with (
        freeze_time(NOW),
        establish(agent(), on_behalf_of=ANA),
        pytest.raises(AuthzDenied) as refusal,
    ):
        refund_order(order_id="o-9")

    assert refusal.value.determining_policies == ["suspended-delegator-forbidden"]
    assert log.determining() == ("suspended-delegator-forbidden",)
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_the_same_agent_is_permitted_while_its_delegator_is_not_suspended(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD, Entity(ANA))

    with freeze_time(NOW), establish(agent(), on_behalf_of=ANA):
        refund_order(order_id="o-9")

    assert sorted(log.determining()) == ["delegation-on-behalf-of", "rbac-required-role"]
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_a_delegator_the_graph_does_not_hold_is_neither_an_error_nor_a_refusal(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    # Ana is in no entity graph this governor was given. `has` on an entity Cedar was not
    # handed is false rather than an error, so the policy does not fire and nothing fails to
    # evaluate: the record is a clean allow with no engine error on it.
    with freeze_time(NOW), establish(agent(), on_behalf_of=ANA):
        refund_order(order_id="o-9")

    assert sorted(log.determining()) == ["delegation-on-behalf-of", "rbac-required-role"]
    assert log.records[0].engine_errors == ()
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_an_agent_that_never_declares_its_suspended_delegator_is_forbidden_too(
    govern: Install, log: AuditLog
) -> None:
    # Without the delegation pattern beside it, nothing makes a delegate name its delegator in
    # the request. The principal still records who delegated to it, and that is asked as well.
    govern(*WORLD, Entity(ANA, {"suspended": True}), policy_source="pack://rbac,suspension")

    with establish(agent(declares_scope=False)), pytest.raises(AuthzDenied) as refusal:
        refund_order(order_id="o-9")

    assert refusal.value.determining_policies == ["suspended-delegator-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_that_agent_is_permitted_when_its_delegator_carries_no_suspension(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD, Entity(ANA), policy_source="pack://rbac,suspension")

    # The pair to the test above: same agent, same subset, and a delegator with no
    # `suspended` attribute. The pattern is inert, and the role decides.
    with establish(agent(declares_scope=False)):
        refund_order(order_id="o-9")

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]
