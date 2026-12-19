"""Where authorization for this example comes from: reviewed policy files, plus grant data.

The split is policies-as-code, grants-as-data in miniature, and it is why there are two
things in this module rather than one.

* **Policy logic lives in ``policies/*.cedar``**, loaded by
  :class:`~sentrykit.stores.filesystem.FilesystemPolicySource`. Those files are reviewed in
  version control and never rewritten at runtime. Open them: they are where the argument
  ceiling is declared, and they are what a reviewer reads to learn the widest value anyone
  may ask for.
* **Grants are data**, seeded by :func:`build_grants` into a store an admin surface could
  mutate all day without touching a line of reviewed policy. That covers who holds which
  role, which team they are on, which argument values each of them may pass — and which
  project each order on the desk belongs to, read out of the desk by :func:`order_entities`.

Nothing here mentions HTTP. The same directory and the same grants govern the Flask example,
an MCP tool and a background job with no line changing.

Run the whole thing with ``pixi run -e web run-fastapi``.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Final

from sqlalchemy import select

from examples import desk
from sentrykit import ArgumentConstraint, Entity, EntityRef, GrantSpec
from sentrykit.stores.memory import InMemoryGrantStore

POLICY_DIR = Path(__file__).parent / "policies"
"""The reviewed policy directory, handed to ``install(policy_source=...)``."""

POLICY_TEXT = "\n".join(
    path.read_text(encoding="utf-8") for path in sorted(POLICY_DIR.glob("*.cedar"))
)
"""The same policy logic as one string, for a reader who wants it in one place.

Sorted, because Cedar numbers policies positionally in the text it parsed and the loader
concatenates the directory in that same order. The numeric filename prefixes only make the
order obvious to a human; they are not required.
"""

PROJECT_OF_REGION: Final[Mapping[str, str]] = {
    "eu": "orders-eu",
    "uk": "orders-eu",
    "us": "orders-us",
}
"""Which project holds the orders booked in each of the desk's regions.

``Division::"emea"`` covers the EU and the UK, so both regions' orders sit in its project and
the US orders sit in the other. This table is the whole rule: :func:`order_entities` turns it
into one parent edge per order, and the reviewed policies never learn that regions exist.
"""


def order_entities() -> tuple[Entity, ...]:
    """Place every order on the desk in the project that holds it.

    A read is decided against the order the request names, so each order has to be something
    Cedar can find: one ``Order`` entity per row, whose single parent is the project
    :data:`PROJECT_OF_REGION` gives its region. That edge is what ``resource in
    Project::"orders-eu"`` walks, and it is data in the same sense a role grant is — read out of
    the system of record, never written into a policy.

    An id with no entity here is in no project, so no permit reaches it and reading it is
    refused exactly as an order in somebody else's project is. A caller cannot tell an order
    they may not read from one that does not exist.

    Returns:
        One entity per order the desk holds, lowest id first.
    """
    desk.ensure_desk()
    with desk.session_scope() as session:
        rows = session.execute(select(desk.Order.id, desk.Order.region).order_by(desk.Order.id))
        placed = [(order_id, PROJECT_OF_REGION.get(region)) for order_id, region in rows]
    return tuple(
        Entity(EntityRef("Order", order_id), parents=(EntityRef("Project", project),))
        for order_id, project in placed
        if project is not None
    )


def build_grants() -> InMemoryGrantStore:
    """Seed a fresh grant store with the desk's entity graph and per-principal grants.

    Fresh on every call, so two apps in one process — or two tests — never share mutable
    state.

    Returns:
        A store holding the stable entities the policies' parent edges point at, every order
        on the desk under its project, three principals, and the argument constraints that
        decide what each of them may pass.
    """
    store = InMemoryGrantStore()

    # The stable half of the graph. A parent edge needs a node to point at before Cedar can
    # walk it, and a resource needs to exist before ``resource in`` can match it. These edges
    # are what the two project permits in ``policies/10-orders.cedar`` resolve, and the two
    # chains meet at a project:
    #
    #     User::"alice" -> Team::"eu-support" -> Division::"emea" -> Project::"orders-eu"
    #     Order::"ord-0003"                                       -> Project::"orders-eu"
    #
    #     User::"bob"   -> Team::"us-support" -> Division::"amer" -> Project::"orders-us"
    #     Order::"ord-0001"                                       -> Project::"orders-us"
    #
    # Multi-hop and nested, resolved by the engine rather than by application code. It is a
    # capability that composes underneath the argument layer, not the headline.
    graph: tuple[Entity, ...] = (
        Entity(EntityRef("Tool", "orders")),
        Entity(EntityRef("Tool", "refunds")),
        Entity(EntityRef("Role", "support")),
        Entity(EntityRef("Role", "auditor")),
        # An admin is a superset of support, expressed as one edge instead of as a second
        # grant on every admin. ``principal in Role::"support"`` is true for Dana because of
        # this line alone.
        Entity(EntityRef("Role", "admin"), parents=(EntityRef("Role", "support"),)),
        Entity(EntityRef("Project", "orders-eu")),
        Entity(EntityRef("Project", "orders-us")),
        Entity(EntityRef("Division", "emea"), parents=(EntityRef("Project", "orders-eu"),)),
        Entity(EntityRef("Division", "amer"), parents=(EntityRef("Project", "orders-us"),)),
        Entity(EntityRef("Team", "eu-support"), parents=(EntityRef("Division", "emea"),)),
        Entity(EntityRef("Team", "us-support"), parents=(EntityRef("Division", "amer"),)),
    )
    # The resource end of both chains: one entity per order, each under its own project. Which
    # order a read is about is whatever the request names, so all of them have to be here.
    for entity in (*graph, *order_entities()):
        store.add_entity(entity)

    _grant_alice(store)
    _grant_bob(store)
    _grant_dana(store)
    return store


def _grant_alice(store: InMemoryGrantStore) -> None:
    """Grant the support agent: her place in the graph, and four argument constraints.

    Args:
        store: The store to write into.
    """
    alice = EntityRef("User", "alice")
    store.grant(GrantSpec(principal=alice, kind="role", subject="support"))
    store.grant(GrantSpec(principal=alice, kind="parent", subject='Team::"eu-support"'))

    # allow-set + default. The allow-set says which values she may pass; the default says
    # what she gets when she passes none, and also what fills the gap when a value of hers
    # is rejected. Propose ``region=cn`` and both halves fire: ``cn`` is rejected and ``eu``
    # takes its place.
    store.grant(
        GrantSpec(
            principal=alice,
            kind="constraint",
            subject="region",
            action="orders.search",
            constraint=ArgumentConstraint(allow=("eu", "uk"), default="eu", policy="alice-region"),
        )
    )
    # maximum + default, and the two numbers are deliberately unrelated. A ``limit`` above 50
    # is rejected and refilled with 10 — never trimmed to 50. Watch the ``_authz`` envelope:
    # ``rejected`` names the 500 she asked for and ``defaults_applied`` names the 10 she got.
    store.grant(
        GrantSpec(
            principal=alice,
            kind="constraint",
            subject="limit",
            action="orders.search",
            constraint=ArgumentConstraint(maximum=50, default=10, policy="alice-limit"),
        )
    )

    # pattern, and deliberately **no default**. Refilling refines a proposal; it cannot
    # invent one. An ``order_id`` that fails the pattern is dropped, nothing can fill the
    # gap, and the call is refused with ``DefaultUnavailable`` — a 400 whose ``_authz``
    # names the argument rather than an action, because the gate said yes and the argument
    # layer said no.
    store.grant(
        GrantSpec(
            principal=alice,
            kind="constraint",
            subject="order_id",
            action="refunds.issue",
            constraint=ArgumentConstraint(pattern=r"ord-[0-9]{4}", policy="alice-order-id"),
        )
    )
    # minimum + maximum + default. Her bounds sit *inside* the desk limit the reviewed policy
    # enforces, so a refund of 900 passes the Cedar gate and is still rejected by her own
    # grant — two layers, two answers, and the envelope shows both.
    store.grant(
        GrantSpec(
            principal=alice,
            kind="constraint",
            subject="amount",
            action="refunds.issue",
            constraint=ArgumentConstraint(
                minimum=1, maximum=750, default=50, policy="alice-amount"
            ),
        )
    )
    # allow-set + default again, on a different action. A constraint is per (principal,
    # action, argument), so ``region`` on ``refunds.issue`` is a separate grant from
    # ``region`` on ``orders.search`` and is free to differ.
    store.grant(
        GrantSpec(
            principal=alice,
            kind="constraint",
            subject="region",
            action="refunds.issue",
            constraint=ArgumentConstraint(
                allow=("eu", "uk"), default="eu", policy="alice-refund-region"
            ),
        )
    )


def _grant_bob(store: InMemoryGrantStore) -> None:
    """Grant the auditor: his place in the graph, and one deny-set.

    Args:
        store: The store to write into.
    """
    bob = EntityRef("User", "bob")
    store.grant(GrantSpec(principal=bob, kind="role", subject="auditor"))
    # Bob's chain is exactly as long as Alice's. It simply lands on the other project, which
    # is why he reads ``Order::"ord-0001"`` and is refused ``Order::"ord-0003"`` without any
    # policy naming him, and why her answers to the same two requests are the other way round.
    store.grant(GrantSpec(principal=bob, kind="parent", subject='Team::"us-support"'))

    # deny-set + default. The mirror image of an allow-set: everything passes except what is
    # named. ``xml`` is rejected and ``csv`` fills the gap, so the export still runs.
    store.grant(
        GrantSpec(
            principal=bob,
            kind="constraint",
            subject="fmt",
            action="orders.export",
            constraint=ArgumentConstraint(deny=("xml",), default="csv", policy="bob-fmt"),
        )
    )


def _grant_dana(store: InMemoryGrantStore) -> None:
    """Grant the admin: her place in the graph, and two defaults with no bounds of their own.

    Args:
        store: The store to write into.
    """
    dana = EntityRef("User", "dana")
    store.grant(GrantSpec(principal=dana, kind="role", subject="admin"))
    store.grant(GrantSpec(principal=dana, kind="parent", subject='Team::"eu-support"'))

    # default only, and that is the whole point of this grant. Dana's own data sets no
    # maximum, so the only bound on her ``limit`` is the ceiling declared in
    # ``policies/10-orders.cedar``. She asks for 500, breaches the ceiling of 100, and runs
    # with 25 — her own default, unrelated to the ceiling she breached. The rejection names
    # ``support-may-search``, the reviewed policy, because that is the layer that produced it.
    store.grant(
        GrantSpec(
            principal=dana,
            kind="constraint",
            subject="limit",
            action="orders.search",
            constraint=ArgumentConstraint(default=25, policy="dana-limit"),
        )
    )
    # default only again: an admin may search any region, and still gets one chosen for her
    # when she names none.
    store.grant(
        GrantSpec(
            principal=dana,
            kind="constraint",
            subject="region",
            action="orders.search",
            constraint=ArgumentConstraint(default="eu", policy="dana-region"),
        )
    )
