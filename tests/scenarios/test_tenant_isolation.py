"""Tenant isolation: a resource that belongs to a tenant is closed to everyone outside it.

Every principal in this file holds the role the resource requires, so plain RBAC would permit
each call. That is deliberate. A principal refused for lacking a role looks identical to one
refused for being in the wrong tenant until you read which policy decided, and only the second
is the guarantee the pattern makes — so each refusal names ``tenant-mismatch-forbidden``, and
the same principal is shown being *permitted* a resource that declares no tenant.

The tenant reaches the principal the way it does in a deployment: as an ``attribute`` grant in
the store, materialized with the principal's roles.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from sentrykit.cedar import Entity, EntityRef
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.errors import AuthzDenied
from sentrykit.stores.base import GrantSpec

if TYPE_CHECKING:  # pragma: no cover - annotations only; pytest supplies the fixtures
    from conftest import AuditLog, Install
    from sentrykit.stores.memory import InMemoryGrantStore

ACME = EntityRef("Tenant", "acme")
GLOBEX = EntityRef("Tenant", "globex")
SUPPORT = EntityRef("Role", "support")
COMMANDER = EntityRef("Role", "incident-commander")
ANA = EntityRef("User", "ana")

WORLD = (
    Entity(SUPPORT),
    Entity(COMMANDER),
    Entity(EntityRef("Resource", "acme-orders"), {"required_role": SUPPORT, "tenant": ACME}),
    Entity(EntityRef("Resource", "catalog"), {"required_role": SUPPORT}),
    Entity(
        EntityRef("Resource", "acme-vault"),
        {"emergency_only": True, "emergency_role": COMMANDER, "tenant": ACME},
    ),
)
"""One resource inside a tenant, one shared by all of them, and an emergency-only one inside
the same tenant for the scenario that raises the glass across the boundary."""


@protect(action='Action::"orders.search"', resource='Resource::"acme-orders"')
def search_acme_orders() -> dict[str, object]:
    """Belongs to one tenant."""
    return {"rows": 2}


@protect(action='Action::"catalog.read"', resource='Resource::"catalog"')
def read_catalog() -> dict[str, object]:
    """Declares no tenant, so the pattern has nothing to say about it."""
    return {"items": 9}


@protect(action='Action::"vault.open"', resource='Resource::"acme-vault"')
def open_acme_vault() -> dict[str, object]:
    """Emergency-only, and inside a tenant."""
    return {"opened": True}


def support_agent(store: InMemoryGrantStore, tenant: EntityRef | None) -> Principal:
    """Materialize Ana from the store: in the support role, and in ``tenant`` if one is given.

    Args:
        store: The grant store to write to and read back from.
        tenant: The tenant to assign, or ``None`` for a principal nobody assigned one.

    Returns:
        The principal, as a deployment's provider would receive it.
    """
    store.grant(GrantSpec(principal=ANA, kind="role", subject="support"))
    if tenant is not None:
        store.grant(GrantSpec(principal=ANA, kind="attribute", subject="tenant", value=tenant))
    principal = store.get_principal(ANA)
    assert principal is not None
    return principal


@pytest.mark.scenario
def test_a_principal_in_the_resources_tenant_is_permitted(
    govern: Install, log: AuditLog, store: InMemoryGrantStore
) -> None:
    govern(*WORLD, grant_store=store)

    with establish(support_agent(store, ACME)):
        result = search_acme_orders()

    assert result["rows"] == 2
    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_a_principal_in_another_tenant_is_forbidden_despite_holding_the_role(
    govern: Install, log: AuditLog, store: InMemoryGrantStore
) -> None:
    govern(*WORLD, grant_store=store)

    with establish(support_agent(store, GLOBEX)), pytest.raises(AuthzDenied) as refusal:
        search_acme_orders()

    assert refusal.value.determining_policies == ["tenant-mismatch-forbidden"]
    assert log.determining() == ("tenant-mismatch-forbidden",)
    # The record says which artifact decided: the pack. The id is namespaced `pack/<id>` only
    # once the pack is unioned with another source, and this governor has the pack alone.
    assert log.provenance() == [("pack", "tenant-mismatch-forbidden")]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_a_principal_with_no_tenant_at_all_is_forbidden(
    govern: Install, log: AuditLog, store: InMemoryGrantStore
) -> None:
    govern(*WORLD, grant_store=store)

    # Not "in the wrong tenant" -- in none. The forbid is written as "unless the principal
    # shows the same tenant", so the missing attribute refuses rather than waving through.
    with establish(support_agent(store, None)), pytest.raises(AuthzDenied) as refusal:
        search_acme_orders()

    assert refusal.value.determining_policies == ["tenant-mismatch-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
@pytest.mark.parametrize("tenant", [GLOBEX, None], ids=["another-tenant", "no-tenant"])
def test_a_resource_that_declares_no_tenant_is_untouched_by_the_pattern(
    govern: Install, log: AuditLog, store: InMemoryGrantStore, tenant: EntityRef | None
) -> None:
    govern(*WORLD, grant_store=store)

    # The very principals refused above. Same role, same store, same pack; the only thing
    # that changed is that this resource carries no `tenant` attribute.
    with establish(support_agent(store, tenant)):
        read_catalog()

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_break_the_glass_does_not_cross_a_tenant_boundary(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    # Everything break-the-glass asks for is in place: the emergency role, the flag and a
    # justification. The permit fires, and the forbid out-votes it.
    with (
        establish(
            Principal(id="ivy", roles=("incident-commander",), attributes={"tenant": GLOBEX}),
            break_glass=True,
            justification="SEV-1 #4412",
        ),
        pytest.raises(AuthzDenied) as refusal,
    ):
        open_acme_vault()

    assert refusal.value.determining_policies == ["tenant-mismatch-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_break_the_glass_inside_the_tenant_still_opens(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with establish(
        Principal(id="ivy", roles=("incident-commander",), attributes={"tenant": ACME}),
        break_glass=True,
        justification="SEV-1 #4412",
    ):
        open_acme_vault()

    assert log.determining() == ("break-the-glass",)
    assert log.obligations() == ("notify:secops", "record:justification")
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_the_tenant_pattern_alone_permits_nothing(govern: Install, log: AuditLog) -> None:
    govern(*WORLD, policy_source="pack://tenant-isolation")

    # A forbid layered over whatever permits exist. Taken on its own there are none, so
    # being in the right tenant is not an entitlement.
    with (
        establish(Principal(id="ana", roles=("support",), attributes={"tenant": ACME})),
        pytest.raises(AuthzDenied) as refusal,
    ):
        search_acme_orders()

    assert refusal.value.determining_policies == []
    assert log.outcomes == [("decision", "denied")]
