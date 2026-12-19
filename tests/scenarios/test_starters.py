"""The two starters, copied into a policy directory and made a host's own.

A starter is only worth shipping if the copy works once its names are filled in, so these
scenarios do exactly what a host does: read the starter, replace every ``REPLACE_ME_`` name,
write it into a directory as a ``.cedar`` file, and point a governor at that directory. Nothing
here loads a starter from the pack, because nothing can.

The admin half drives ``sentrykit.cli.main`` against the copy and counts the audit records, as
the admin scenarios do: an allowed grant writes two, a refused one writes one and leaves the
store alone.

The ceilings half is where narrowing is pinned. A value above the ceiling is **rejected and the
principal's own default takes its place** — so the assertions compare the value the callable
ran with against the grant's default *and* against the ceiling's maximum, which are chosen to
differ. A test that only checked "the value is within bounds" would pass against a clamp.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from sentrykit.cedar import EntityRef
from sentrykit.cli import ADMIN_RESOURCE, GRANT_ACTION, main
from sentrykit.constraints import ArgumentConstraint
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.envelope import last_envelope
from sentrykit.errors import AuthzDenied, DefaultUnavailable
from sentrykit.policy import pack_starter
from sentrykit.stores.base import GrantSpec

if TYPE_CHECKING:  # pragma: no cover - annotations only; pytest supplies the fixtures
    from conftest import AuditLog, Install, SharedGrantStore
    from sentrykit.stores.memory import InMemoryGrantStore

CLI_DSN = "scenario://cli"
"""One DSN for the CLI's grant store and its audit sink, registered in ``conftest.py``."""

ROOT = 'User::"root"'
ANA = 'User::"ana"'


def adopt(directory: Path, starter: str, **names: str) -> str:
    """Copy a starter into ``directory`` with its placeholders replaced, as a host would.

    Args:
        directory: The host's policy directory.
        starter: Which starter to copy.
        **names: The replacement for each placeholder, keyed by the part after ``REPLACE_ME_``.

    Returns:
        The ``file://`` DSN of the directory.
    """
    text = pack_starter(starter)
    for placeholder, replacement in names.items():
        text = text.replace(f"REPLACE_ME_{placeholder}", replacement)
    # The header still says "every name beginning REPLACE_ME" in prose; what must be gone is
    # every name that actually begins that way.
    assert "REPLACE_ME_" not in text, "a placeholder was left in the copy"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"10-{starter}.cedar").write_text(text, encoding="utf-8")
    return f"file://{directory.as_posix()}"


# --- admin-actions -------------------------------------------------------------------------


@pytest.fixture
def admin_policies(tmp_path: Path) -> str:
    """The admin starter, adopted: `admin` administers, `break-glass` may mint admins."""
    return adopt(
        tmp_path / "admin",
        "admin-actions",
        admin_role="admin",
        break_glass_role="break-glass",
        operator="root",
    )


@pytest.fixture
def operators(shared_store: SharedGrantStore) -> SharedGrantStore:
    """Seed the operators: an admin, an admin who also holds break-glass, and a bystander."""
    for user, roles in {
        "root": ("admin",),
        "ivy": ("admin", "break-glass"),
        "mallory": ("support",),
    }.items():
        for role in roles:
            shared_store.grant(
                GrantSpec(principal=EntityRef("User", user), kind="role", subject=role)
            )
    return shared_store


def grant_argv(
    policies: str,
    *,
    actor: str,
    recipient: str = ANA,
    target: tuple[str, str] = ("--role", "oncall"),
    reason: str | None = "on-call rotation",
) -> list[str]:
    """Build a ``sentrykit grant`` command line against the adopted starter."""
    argv = ["grant", recipient, *target]
    if reason is not None:
        argv += ["--reason", reason]
    return [*argv, "--store", CLI_DSN, "--sink", CLI_DSN, "--policy", policies, "--as", actor]


@pytest.mark.scenario
def test_the_admin_role_grants_through_the_adopted_starter(
    admin_policies: str, operators: SharedGrantStore, shared_log: AuditLog
) -> None:
    code = main(grant_argv(admin_policies, actor=ROOT))

    assert code == 0
    held = operators.grants_for(ANA)
    assert [(grant.spec.kind, grant.spec.subject) for grant in held] == [("role", "oncall")]
    assert shared_log.determining() == ("admins-may-grant",)
    assert shared_log.outcomes == [("decision", "allowed"), ("mutation", "granted")]


@pytest.mark.scenario
def test_somebody_outside_the_admin_role_is_refused(
    admin_policies: str, operators: SharedGrantStore, shared_log: AuditLog
) -> None:
    code = main(grant_argv(admin_policies, actor='User::"mallory"'))

    assert code == 1
    assert operators.grants_for(ANA) == ()
    # No permit matched and no forbid fired: a default deny, with no policy to name.
    assert shared_log.determining() == ()
    assert shared_log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_the_admin_role_revokes_and_a_bystander_does_not(
    admin_policies: str, operators: SharedGrantStore, shared_log: AuditLog
) -> None:
    assert main(grant_argv(admin_policies, actor=ROOT)) == 0
    grant_id = operators.grants_for(ANA)[0].id
    wiring = ["--store", CLI_DSN, "--sink", CLI_DSN, "--policy", admin_policies]

    refused = main(["revoke", grant_id, *wiring, "--as", 'User::"mallory"'])
    assert refused == 1
    assert len(operators.grants_for(ANA)) == 1

    # No reason given: the starter asks for one on a grant, and not on a revocation.
    allowed = main(["revoke", grant_id, *wiring, "--as", ROOT])
    assert allowed == 0
    assert operators.grants_for(ANA) == ()
    assert shared_log.determining(3) == ("admins-may-revoke",)
    assert shared_log.outcomes == [
        ("decision", "allowed"),
        ("mutation", "granted"),
        ("decision", "denied"),
        ("decision", "allowed"),
        ("mutation", "revoked"),
    ]


@pytest.mark.scenario
@pytest.mark.parametrize("reason", [None, ""], ids=["missing", "empty"])
def test_a_grant_without_a_reason_is_forbidden(
    admin_policies: str, operators: SharedGrantStore, shared_log: AuditLog, reason: str | None
) -> None:
    code = main(grant_argv(admin_policies, actor=ROOT, reason=reason))

    assert code == 1
    assert operators.grants_for(ANA) == ()
    assert shared_log.determining() == ("grant-requires-a-reason",)
    assert shared_log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
@pytest.mark.parametrize(
    "target",
    [("--role", "admin"), ("--parent", 'Role::"admin"'), ("--role", 'Role::"admin"')],
    ids=["role", "parent-edge", "role-as-uid"],
)
def test_an_admin_cannot_hand_out_the_admin_role_however_it_is_spelled(
    admin_policies: str,
    operators: SharedGrantStore,
    shared_log: AuditLog,
    target: tuple[str, str],
) -> None:
    code = main(grant_argv(admin_policies, actor=ROOT, target=target))

    assert code == 1
    assert operators.grants_for(ANA) == ()
    assert shared_log.determining() == ("admin-role-granted-only-under-break-glass",)
    assert shared_log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_the_break_glass_role_may_hand_out_the_admin_role(
    admin_policies: str, operators: SharedGrantStore, shared_log: AuditLog
) -> None:
    code = main(grant_argv(admin_policies, actor='User::"ivy"', target=("--role", "admin")))

    assert code == 0
    assert [grant.spec.subject for grant in operators.grants_for(ANA)] == ["admin"]
    assert shared_log.outcomes == [("decision", "allowed"), ("mutation", "granted")]


@pytest.mark.scenario
@pytest.mark.parametrize("recipient", ["root", ROOT], ids=["bare-id", "uid"])
def test_the_named_operator_cannot_grant_to_themself(
    admin_policies: str, operators: SharedGrantStore, shared_log: AuditLog, recipient: str
) -> None:
    before = operators.grants_for(ROOT)

    code = main(grant_argv(admin_policies, actor=ROOT, recipient=recipient))

    assert code == 1
    assert operators.grants_for(ROOT) == before
    assert shared_log.determining() == ("operator-does-not-grant-to-themself",)
    assert shared_log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_the_self_grant_rule_can_be_held_as_data_instead(
    admin_policies: str, operators: SharedGrantStore, shared_log: AuditLog
) -> None:
    # The starter names one operator, and says the same rule is better held per operator in
    # the grant store. This is that: a deny-set on the recipient, for an admin the policy
    # text never mentions.
    operators.grant(
        GrantSpec(
            principal=EntityRef("User", "ivy"),
            kind="constraint",
            subject="principal",
            action=GRANT_ACTION,
            constraint=ArgumentConstraint(deny=('User::"ivy"',)),
        )
    )
    before = operators.grants_for('User::"ivy"')

    code = main(grant_argv(admin_policies, actor='User::"ivy"', recipient="ivy"))

    assert code == 1
    assert operators.grants_for('User::"ivy"') == before
    # Policy permitted the action; the argument filter refused the recipient, and with no
    # recipient left there is no grant to make.
    assert shared_log.determining() == ("admins-may-grant",)
    assert shared_log.outcomes == [("decision", "default-unavailable")]


@pytest.mark.scenario
def test_the_admin_actions_are_refused_on_any_channel_but_the_command_line(
    admin_policies: str, govern: Install, log: AuditLog
) -> None:
    govern(policy_source=admin_policies)

    @protect(action=GRANT_ACTION, resource=ADMIN_RESOURCE)
    def grant_from_a_tool(
        principal: str = "", kind: str = "", subject: str = "", reason: str = ""
    ) -> dict[str, object]:
        """A tool somebody protected with the admin action, reachable by an agent."""
        return {"granted": subject}

    admin = Principal(id="root", roles=("admin",))
    proposal = {"principal": ANA, "kind": "role", "subject": "oncall", "reason": "rotation"}

    with establish(admin, channel="agent"), pytest.raises(AuthzDenied) as refusal:
        grant_from_a_tool(**proposal)
    assert refusal.value.determining_policies == ["admin-actions-only-from-the-cli"]

    # The same principal, the same proposal, on the channel the command line establishes.
    with establish(admin, channel="cli"):
        grant_from_a_tool(**proposal)

    assert log.determining(1) == ("admins-may-grant",)
    assert log.outcomes == [("decision", "denied"), ("decision", "allowed")]


# --- argument-ceilings ---------------------------------------------------------------------

SEARCH_MAXIMUM = 100
"""The search ceiling's ``limit`` maximum, as the starter ships it."""

LIMIT_DEFAULT = 25
"""Ana's own default ``limit`` — deliberately not :data:`SEARCH_MAXIMUM`."""

AMOUNT_GRANT_MAXIMUM = 100
"""Ana's own ``amount`` maximum, tighter than the write ceiling's 500."""

AMOUNT_DEFAULT = 50
"""Ana's own default ``amount``."""

SEARCH = 'Action::"orders.search"'
REFUND = 'Action::"orders.refund"'


@protect(action=SEARCH, resource='Resource::"orders"')
def search_orders(order_id: str, limit: int = 10, region: str = "eu") -> dict[str, object]:
    """A search-like callable whose parameters are the ones the starter's ceiling names."""
    return {"order_id": order_id, "limit": limit, "region": region}


@protect(action=REFUND, resource='Resource::"orders"')
def refund_order(
    order_id: str, amount: int = 0, currency: str = "EUR", status: str = "refunded"
) -> dict[str, object]:
    """A write-like callable whose parameters are the ones the starter's ceiling names."""
    return {"order_id": order_id, "amount": amount, "currency": currency, "status": status}


@pytest.fixture
def ceiling_policies(tmp_path: Path) -> str:
    """The ceilings starter, adopted for the two callables above."""
    return adopt(
        tmp_path / "ceilings",
        "argument-ceilings",
        reader_role="reader",
        writer_role="writer",
        search_action="orders.search",
        write_action="orders.refund",
        resource="orders",
    )


@pytest.fixture
def ana(store: InMemoryGrantStore) -> Principal:
    """Ana, materialized from the store with both roles and her own per-argument grants."""
    who = EntityRef("User", "ana")
    store.grant(GrantSpec(principal=who, kind="role", subject="reader"))
    store.grant(GrantSpec(principal=who, kind="role", subject="writer"))
    store.grant(
        GrantSpec(
            principal=who,
            kind="constraint",
            subject="limit",
            action=SEARCH,
            constraint=ArgumentConstraint(default=LIMIT_DEFAULT),
        )
    )
    store.grant(
        GrantSpec(
            principal=who,
            kind="constraint",
            subject="amount",
            action=REFUND,
            constraint=ArgumentConstraint(maximum=AMOUNT_GRANT_MAXIMUM, default=AMOUNT_DEFAULT),
        )
    )
    principal = store.get_principal(who)
    assert principal is not None
    return principal


@pytest.mark.scenario
def test_a_value_above_the_ceiling_is_rejected_and_refilled_never_clamped(
    ceiling_policies: str, govern: Install, log: AuditLog, store: InMemoryGrantStore, ana: Principal
) -> None:
    govern(policy_source=ceiling_policies, grant_store=store)

    with establish(ana):
        result = search_orders(order_id="o-12", limit=500)

    # The call continued, on Ana's own default. Not on the 500 she asked for, and not on the
    # ceiling's maximum either: nothing was cut down to the bound.
    assert result["limit"] == LIMIT_DEFAULT
    assert result["limit"] != SEARCH_MAXIMUM
    envelope = last_envelope()
    assert envelope is not None
    assert [(item.name, item.policy) for item in envelope.rejected] == [("limit", "search-ceiling")]
    (record,) = log.records
    assert record.processed == {"order_id": "o-12", "limit": LIMIT_DEFAULT}
    assert record.defaults_applied == {"limit": LIMIT_DEFAULT}
    assert log.determining() == ("search-ceiling",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_a_value_inside_the_ceiling_is_passed_as_proposed(
    ceiling_policies: str, govern: Install, log: AuditLog, store: InMemoryGrantStore, ana: Principal
) -> None:
    govern(policy_source=ceiling_policies, grant_store=store)

    with establish(ana):
        result = search_orders(order_id="o-12", limit=40, region="us")

    assert (result["limit"], result["region"]) == (40, "us")
    assert log.records[0].rejected == ()
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_with_no_default_a_rejected_argument_is_dropped_not_set_to_the_bound(
    ceiling_policies: str, govern: Install, log: AuditLog, store: InMemoryGrantStore
) -> None:
    govern(policy_source=ceiling_policies, grant_store=store)
    # A reader the store holds no per-argument grant for, so there is no default to refill.
    plain = Principal(id="bo", roles=("reader",))

    with establish(plain):
        result = search_orders(order_id="o-12", limit=500)

    # sentrykit passed nothing for `limit`, so the callable ran on its own signature default,
    # which the ceiling admits. The record says the value came from the code.
    assert result["limit"] == 10
    (record,) = log.records
    assert record.processed == {"order_id": "o-12"}
    assert "limit" in record.signature_defaults
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_a_grant_narrows_below_the_ceiling_and_the_tighter_bound_applies(
    ceiling_policies: str, govern: Install, log: AuditLog, store: InMemoryGrantStore, ana: Principal
) -> None:
    govern(policy_source=ceiling_policies, grant_store=store)

    # 300 is inside the reviewed ceiling of 500 and above Ana's own maximum of 100.
    with establish(ana):
        result = refund_order(order_id="o-12", amount=300)

    assert result["amount"] == AMOUNT_DEFAULT
    assert log.records[0].defaults_applied == {"amount": AMOUNT_DEFAULT}
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_a_denied_state_and_an_unlisted_currency_are_rejected_by_the_ceiling(
    ceiling_policies: str, govern: Install, log: AuditLog, store: InMemoryGrantStore, ana: Principal
) -> None:
    govern(policy_source=ceiling_policies, grant_store=store)

    with establish(ana):
        result = refund_order(order_id="o-12", amount=80, currency="GBP", status="deleted")

    # Both fall back to the callable's own defaults, which the ceiling admits.
    assert (result["amount"], result["currency"], result["status"]) == (80, "EUR", "refunded")
    rejected = {(item.name, item.rule, item.policy) for item in log.records[0].rejected}
    assert rejected == {
        ("currency", "allow-set", "write-ceiling"),
        ("status", "deny-set", "write-ceiling"),
    }
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_an_identifier_that_does_not_match_the_pattern_never_reaches_the_callable(
    ceiling_policies: str, govern: Install, log: AuditLog, store: InMemoryGrantStore, ana: Principal
) -> None:
    govern(policy_source=ceiling_policies, grant_store=store)
    ran: list[str] = []

    @protect(action=SEARCH, resource='Resource::"orders"')
    def look_up(order_id: str, limit: int = 10) -> dict[str, object]:
        ran.append(order_id)
        return {"order_id": order_id}

    # `order_id` has no default anywhere, so with it rejected there is nothing to call with.
    with establish(ana), pytest.raises(DefaultUnavailable):
        look_up(order_id="o-12; drop table orders", limit=5)

    assert ran == []
    assert [(item.name, item.rule) for item in log.records[0].rejected] == [("order_id", "pattern")]
    assert log.outcomes == [("decision", "default-unavailable")]


@pytest.mark.scenario
def test_a_role_the_starter_does_not_name_is_not_permitted_at_all(
    ceiling_policies: str, govern: Install, log: AuditLog, store: InMemoryGrantStore
) -> None:
    govern(policy_source=ceiling_policies, grant_store=store)

    # The ceiling rides on a permit, and the permit names a role. Outside it there is no
    # call to narrow.
    with establish(Principal(id="zed", roles=("support",))), pytest.raises(AuthzDenied):
        search_orders(order_id="o-12", limit=5)

    assert log.determining() == ()
    assert log.outcomes == [("decision", "denied")]
