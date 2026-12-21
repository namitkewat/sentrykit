"""What the Cedar primer says about Cedar is what Cedar does.

`docs/cedar-primer.md` is the first page a newcomer reads about policies, so a wrong sentence
there is learned before anything can correct it. Every policy on the page is loaded from the
page as it is printed, and every answer the page gives for a request is asked of the engine
and compared. The tables are read too: the people, the requests and the answers in them are
the ones evaluated here, so a row cannot be edited without the engine being asked again.

Statements about Cedar itself go through `sentrykit.cedar.PolicyEngine`, which is the binding
and nothing more. Statements about what sentrykit does with the answer go through `@protect`.
"""

from __future__ import annotations

import ast
import itertools
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, get_args

import pytest

from sentrykit import (
    ArgumentConstraint,
    AuthzDenied,
    ConstraintSet,
    Principal,
    establish,
    install,
    protect,
)
from sentrykit.budgets import BUDGET_ANNOTATION
from sentrykit.cedar import (
    CedarDecision,
    CedarRequest,
    DecisionLiteral,
    Entity,
    EntityRef,
    PolicyEngine,
    policy_annotations,
)
from sentrykit.errors import ConfigurationError
from sentrykit.stores import InMemoryGrantStore
from sentrykit.stores.base import CONSTRAINTS_ANNOTATION, OBLIGATIONS_ANNOTATION, GrantSpec
from sentrykit.stores.memory import InMemoryAuditSink

pytestmark = pytest.mark.unit

DOCS = Path(__file__).resolve().parents[2] / "docs"
PRIMER = (DOCS / "cedar-primer.md").read_text(encoding="utf-8")


def section(heading: str) -> str:
    """The part of the page from ``heading`` to the next heading of the same level."""
    start = PRIMER.index(f"\n{heading}\n") + 1
    end = PRIMER.find("\n## ", start + len(heading))
    return PRIMER[start : end if end != -1 else len(PRIMER)]


def blocks(text: str, language: str) -> list[str]:
    """Every fenced block of ``language`` in ``text``, without its fences."""
    return re.findall(rf"^```{language}\n(.*?)^```$", text, re.M | re.S)


def table(text: str) -> list[list[str]]:
    """The body rows of the one table in ``text``, each as its cells."""
    lines = [line for line in text.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines[2:]]


def code(cell: str) -> str:
    """A table cell that is one code span, without its backticks."""
    assert cell.startswith("`") and cell.endswith("`"), cell
    return cell[1:-1]


def said(text: str) -> str:
    """``text`` with its line wrapping collapsed, so a phrase can be looked for across lines."""
    return " ".join(text.split())


CHANGES = section("## What you already do, and what changes")
REQUEST = section("## The four words of a request")
SENTENCE = section("## A policy is a sentence")
RULES = section("## Three rules of the engine")
ENTITIES = section("## Entities and `in`")
VOCABULARY = section("## The rest of the vocabulary")
ABOVE = section("## What Cedar does not do, and where sentrykit starts")
NEXT = section("## Reading the rest of the docs")

POLICIES = blocks(CHANGES, "cedar")[0]
"""The two policies the page opens with, exactly as it prints them."""

PERMIT, FORBID = (f"{policy.strip().rstrip(';')};\n" for policy in POLICIES.split(";\n\n"))
"""The same two, apart."""

PROJECT_POLICY = blocks(ENTITIES, "cedar")[0]

SUPPORT = EntityRef("Role", "support")
ORDERS = EntityRef("Tool", "orders")
SEARCH = EntityRef("Action", "tool.search_orders")
STABLE = (Entity(SUPPORT), Entity(ORDERS))
"""The entities that are there whoever asks."""

ALICE = Entity(EntityRef("User", "alice"), parents=(SUPPORT,))
MALLORY = Entity(EntityRef("User", "mallory"), parents=(EntityRef("Role", "guest"),))
SAM = Entity(EntityRef("User", "sam"), {"suspended": True}, (SUPPORT,))

PERMIT_ALL = '@id("anyone") permit (principal, action, resource);\n'


def ask(
    policies: str,
    principal: Entity,
    *,
    action: EntityRef = SEARCH,
    resource: EntityRef = ORDERS,
    context: Mapping[str, object] | None = None,
    entities: Sequence[Entity] = STABLE,
) -> CedarDecision:
    """Put one request to Cedar, over ``policies`` and ``entities``."""
    engine = PolicyEngine(policies, entities)
    return engine.evaluate(
        CedarRequest(principal.uid, action, resource, context or {}, entities=(principal,))
    )


def answer(decision: CedarDecision) -> tuple[str, tuple[str, ...]]:
    """What a row of the page records about a decision: the answer, and who decided it."""
    assert not decision.errors
    return decision.decision, decision.determining_policies


def search_orders(customer_id: str, region: str = "eu", limit: int = 100) -> dict[str, object]:
    return {"customer_id": customer_id, "region": region, "limit": limit}


# --- What you already do, and what changes --------------------------------------------------


def handwritten() -> Callable[..., Any]:
    """The function the page opens with, built from the page."""
    namespace: dict[str, Any] = {"find_orders": lambda customer_id: [customer_id]}
    exec(blocks(CHANGES, "python")[0], namespace)
    return namespace["search_orders"]  # type: ignore[no-any-return]


def test_the_handwritten_check_and_the_two_policies_decide_alike() -> None:
    check = handwritten()
    people = [
        (ALICE, SimpleNamespace(roles=["support"], suspended=False)),
        (MALLORY, SimpleNamespace(roles=["guest"], suspended=False)),
        (SAM, SimpleNamespace(roles=["support"], suspended=True)),
    ]

    for entity, user in people:
        try:
            check(user, "c-1")
            by_hand = "allow"
        except PermissionError:
            by_hand = "deny"
        assert ask(POLICIES, entity).decision == by_hand, entity.uid


def test_the_protected_handler_on_the_page_runs_and_is_refused_as_the_policies_say() -> None:
    sink = InMemoryAuditSink()
    install(POLICIES, entities=STABLE, audit_sink=sink)
    namespace: dict[str, Any] = {"protect": protect, "find_orders": lambda customer_id: ["o-1"]}
    exec(blocks(CHANGES, "python")[1], namespace)
    handler = namespace["search_orders"]

    with establish(Principal(id="alice", roles=("support",))):
        assert handler(customer_id="c-1") == ["o-1"]
    with establish(Principal(id="mallory", roles=("guest",))), pytest.raises(AuthzDenied):
        handler(customer_id="c-1")
    suspended = Principal(id="sam", roles=("support",), attributes={"suspended": True})
    with establish(suspended), pytest.raises(AuthzDenied) as refused:
        handler(customer_id="c-1")

    assert list(refused.value.determining_policies) == ["suspended-principals-are-forbidden"]
    # "Every decision names the policies that decided it, and the audit record keeps those
    # names" -- the last column of the table of the two approaches.
    assert "the audit record keeps those names" in CHANGES
    assert [record.determining_policies for record in sink.records] == [
        ("support-may-search-orders",),
        (),
        ("suspended-principals-are-forbidden",),
    ]
    # "What was decided, for whom, and by which policies."
    assert [(record.decision, record.principal.uid) for record in sink.records] == [
        ("allow", 'User::"alice"'),
        ("deny", 'User::"mallory"'),
        ("deny", 'User::"sam"'),
    ]


def test_the_two_approaches_are_compared_on_the_four_points_the_page_promises() -> None:
    assert [row[0] for row in table(CHANGES)] == [
        "Where the rule lives",
        "Who can read it",
        "How it changes",
        "What proves it was applied",
    ]


# --- The four words of a request ------------------------------------------------------------


def documented_request() -> dict[str, str]:
    """The request the page writes out: each of the four words, and what the page puts there."""
    return {row[0].strip("*"): row[2] for row in table(REQUEST)}


def test_the_request_on_the_page_is_the_request_a_protected_call_asks() -> None:
    request = documented_request()
    assert list(request) == ["principal", "action", "resource", "context"]
    stated = {
        name: ast.literal_eval(value)
        for name, value in re.findall(r"`([\w.]+)` is `([^`]+)`", request["context"])
    }
    assert stated == {"channel": "agent", "args.region": "us", "args.limit": 500}

    # A policy that permits exactly the request the page describes and nothing else, so being
    # allowed means the call asked that question.
    conditions = " && ".join(f"context.{name} == {value!r}" for name, value in stated.items())
    probe = (
        f"permit (principal == {code(request['principal'])}, "
        f"action == {code(request['action'])}, resource == {code(request['resource'])})\n"
        f"when {{ {conditions} }};"
    ).replace("'", '"')
    install(probe, entities=STABLE)
    search = protect(action=code(request["action"]), resource=code(request["resource"]))(
        search_orders
    )
    alice = Principal(id="alice", roles=("support",))

    assert 'establish(alice, channel="agent")' in REQUEST
    with establish(alice, channel="agent"):
        assert search(customer_id="c-1", region="us", limit=500)["limit"] == 500
    with establish(alice, channel="web"), pytest.raises(AuthzDenied):
        search(customer_id="c-1", region="us", limit=500)
    with establish(alice, channel="agent"), pytest.raises(AuthzDenied):
        search(customer_id="c-1", region="us", limit=499)


def test_the_time_reaches_policy_as_seconds_since_1970() -> None:
    moment = datetime(2026, 12, 21, 9, 30, tzinfo=UTC)
    install(
        f"permit (principal, action, resource) when {{ context.now == {int(moment.timestamp())} }};"
    )
    search = protect(action="orders.search")(search_orders)

    assert "`context.now` is the time in seconds since 1970" in said(REQUEST)
    with establish(Principal(id="alice"), now=moment):
        assert search(customer_id="c-1")["customer_id"] == "c-1"


def test_a_bare_action_name_is_short_for_the_full_one() -> None:
    search = protect(action="orders.search")(search_orders)

    assert '`action="orders.search"` means `Action::"orders.search"`' in said(REQUEST)
    assert search.__sentrykit__.action == EntityRef("Action", "orders.search")  # type: ignore[attr-defined]


# --- A policy is a sentence -----------------------------------------------------------------


def test_the_lines_read_aloud_are_the_first_policy_line_for_line() -> None:
    read_aloud = [code(row[0]) for row in table(SENTENCE)]

    assert read_aloud == [line.strip() for line in PERMIT.strip().splitlines()]


def test_there_are_two_effects_and_the_page_shows_one_of_each() -> None:
    assert "There are only two: `permit` allows and `forbid` refuses" in said(SENTENCE)
    assert [policy.effect for policy in policy_annotations(POLICIES)] == ["permit", "forbid"]
    with pytest.raises(ConfigurationError):
        PolicyEngine(PERMIT.replace("permit (", "allow ("))


def test_a_bare_slot_fits_anyone_and_a_named_one_does_not() -> None:
    assert "A slot holding only its own word, such as `principal`, fits anyone" in said(SENTENCE)

    for someone in (ALICE, MALLORY, SAM):
        assert ask(PERMIT_ALL, someone).allowed
    assert not ask(PERMIT, MALLORY).allowed


def test_the_name_in_the_id_annotation_is_the_name_reported() -> None:
    assert ask(PERMIT, ALICE).determining_policies == ("support-may-search-orders",)
    unnamed = PERMIT.replace('@id("support-may-search-orders")\n', "")
    assert ask(unnamed, ALICE).determining_policies == ("policy0",)


def test_reading_an_absent_attribute_is_an_error_and_the_policy_is_skipped() -> None:
    assert "reading an attribute that does not exist is an error and not `false`" in said(SENTENCE)
    unguarded = FORBID.replace("principal has suspended && ", "")
    assert unguarded != FORBID

    decision = ask(PERMIT + unguarded, ALICE)

    # Skipped: the forbid did not apply, so the permit's answer stands, and the error is told.
    assert decision.decision == "allow"
    assert decision.determining_policies == ("support-may-search-orders",)
    assert len(decision.errors) == 1
    assert "does not have the attribute `suspended`" in decision.errors[0]
    # With the guard there is nothing to report.
    assert ask(POLICIES, ALICE).errors == ()


def test_by_default_sentrykit_refuses_a_call_beside_a_policy_that_failed_to_evaluate() -> None:
    assert "by default sentrykit refuses the call when that happens" in said(SENTENCE)
    install(PERMIT + FORBID.replace("principal has suspended && ", ""), entities=STABLE)
    search = protect(action=str(SEARCH), resource=str(ORDERS))(search_orders)

    with establish(Principal(id="alice", roles=("support",))), pytest.raises(AuthzDenied) as no:
        search(customer_id="c-1")

    assert no.value.engine_errors


# --- Three rules of the engine --------------------------------------------------------------


def documented_people() -> list[tuple[Entity, EntityRef, str, tuple[str, ...]]]:
    """Each row of the table of four requests: who asks, for what, and the answer given."""
    read = []
    for who, facts, action, verdict, decided_by in table(RULES):
        parents = tuple(EntityRef.parse(uid) for uid in re.findall(r"in `([^`]+)`", facts))
        attributes = {
            name: ast.literal_eval(value.capitalize())
            for name, value in re.findall(r"`(\w+)` is `(\w+)`", facts)
        }
        entity = Entity(EntityRef.parse(code(who)), attributes, parents)
        policies = () if decided_by == "no policy matched" else (code(decided_by),)
        read.append((entity, EntityRef("Action", code(action)), verdict, policies))
    return read


def test_the_four_requests_are_answered_as_the_table_says() -> None:
    rows = documented_people()

    assert [(entity.uid.id, action.id) for entity, action, _, _ in rows] == [
        ("mallory", "tool.search_orders"),
        ("alice", "tool.search_orders"),
        ("alice", "tool.delete_orders"),
        ("sam", "tool.search_orders"),
    ]
    assert rows[3][0].attributes == {"suspended": True}
    for entity, action, verdict, decided_by in rows:
        assert answer(ask(POLICIES, entity, action=action)) == (verdict, decided_by), entity.uid


def test_each_of_the_three_rules_is_shown_by_a_row() -> None:
    answers = {(e.uid.id, a.id): (verdict, by) for e, a, verdict, by in documented_people()}

    # 1. No policy matches: deny, and nothing is named.
    assert answers["mallory", "tool.search_orders"] == ("deny", ())
    assert answers["alice", "tool.delete_orders"] == ("deny", ())
    # 2. A permit matches: allow.
    assert answers["alice", "tool.search_orders"] == ("allow", ("support-may-search-orders",))
    # 3. A forbid matches: deny, although the permit matches the same request.
    assert answers["sam", "tool.search_orders"] == (
        "deny",
        ("suspended-principals-are-forbidden",),
    )
    assert answer(ask(PERMIT, SAM)) == ("allow", ("support-may-search-orders",))
    # With no policy at all the answer is still deny.
    assert answer(ask("", ALICE)) == ("deny", ())


def test_the_condition_decides_both_ways() -> None:
    assert "Change his `suspended` to `false` and the `forbid` stops matching" in said(RULES)
    reinstated = Entity(SAM.uid, {"suspended": False}, SAM.parents)

    assert answer(ask(POLICIES, SAM)) == ("deny", ("suspended-principals-are-forbidden",))
    assert answer(ask(POLICIES, reinstated)) == ("allow", ("support-may-search-orders",))
    # Alice has no such attribute at all, and the forbid does not match her either.
    assert ALICE.attributes == {}
    assert answer(ask(POLICIES, ALICE)) == ("allow", ("support-may-search-orders",))


def test_the_order_of_policies_does_not_matter() -> None:
    assert "Moving the `forbid` above the `permit` changes no answer" in said(RULES)

    for entity, action, verdict, decided_by in documented_people():
        assert answer(ask(FORBID + PERMIT, entity, action=action)) == (verdict, decided_by)


def test_a_forbid_alone_allows_nothing() -> None:
    assert "With only the `forbid` in the file, alice is denied" in said(RULES)

    assert answer(ask(FORBID, ALICE)) == ("deny", ())


# --- Entities and `in` ----------------------------------------------------------------------


def documented_graph(*, without: tuple[str, str] | None = None) -> tuple[Entity, ...]:
    """The entities the page draws with arrows, each arrow a parent edge.

    Args:
        without: One arrow to leave out, as the two uids it joins.
    """
    parents: dict[EntityRef, list[EntityRef]] = {}
    for line in blocks(ENTITIES, "text")[0].splitlines():
        chain = [EntityRef.parse(name.strip()) for name in line.split("->")]
        for entity in chain:
            parents.setdefault(entity, [])
        for child, parent in itertools.pairwise(chain):
            if without != (str(child), str(parent)):
                parents[child].append(parent)
    return tuple(Entity(uid, parents=tuple(above)) for uid, above in parents.items())


def read(who: str, order: str, graph: Sequence[Entity]) -> CedarDecision:
    """Ask whether ``who`` may read ``order``, over ``graph`` and the page's project policy."""
    engine = PolicyEngine(PROJECT_POLICY, graph)
    return engine.evaluate(
        CedarRequest(
            EntityRef.parse(who), EntityRef("Action", "order.read"), EntityRef.parse(order)
        )
    )


def test_the_arrows_are_the_hierarchy_the_prose_describes() -> None:
    edges = {
        str(entity.uid): [str(parent) for parent in entity.parents] for entity in documented_graph()
    }

    assert edges == {
        'User::"alice"': ['Team::"eu-support"'],
        'Team::"eu-support"': ['Division::"emea"'],
        'Division::"emea"': ['Project::"orders-eu"'],
        'Project::"orders-eu"': [],
        'User::"bo"': ['Team::"us-sales"'],
        'Team::"us-sales"': [],
        'Order::"ord-0003"': ['Project::"orders-eu"'],
        'Order::"ord-0900"': ['Project::"orders-us"'],
        'Project::"orders-us"': [],
    }
    for stated in (
        "Alice is in the team `eu-support`",
        "that team is in the division `emea`",
        "the division is in the project `orders-eu`",
        "Bo is in the team `us-sales`, which has no parent",
        "The order `ord-0003` belongs to the project `orders-eu`",
        "the order `ord-0900` belongs to another project, `orders-us`",
    ):
        assert stated in said(ENTITIES), stated


def test_in_walks_the_hierarchy_as_the_table_says() -> None:
    graph = documented_graph()
    rows = table(ENTITIES)

    assert [(code(who), code(order), verdict) for who, order, verdict, _ in rows] == [
        ('User::"alice"', 'Order::"ord-0003"', "allow"),
        ('User::"bo"', 'Order::"ord-0003"', "deny"),
        ('User::"alice"', 'Order::"ord-0900"', "deny"),
    ]
    for who, order, verdict, _ in rows:
        decision = read(code(who), code(order), graph)
        assert decision.decision == verdict, (who, order)
        assert not decision.errors
    assert read('User::"alice"', 'Order::"ord-0003"', graph).determining_policies == (
        "project-members-may-read-project-orders",
    )


def test_in_is_true_of_the_entity_itself_of_a_parent_and_of_a_parent_of_a_parent() -> None:
    assert "`A in B` is true when `A` is `B` itself" in said(ENTITIES)
    graph = documented_graph()

    # Alice, her team, her division and the project itself are each `in` the project.
    for who in ('User::"alice"', 'Team::"eu-support"', 'Division::"emea"', 'Project::"orders-eu"'):
        assert read(who, 'Order::"ord-0003"', graph).allowed, who
    # The resource side walks the same way: the project is `in` itself.
    assert read('User::"alice"', 'Project::"orders-eu"', graph).allowed
    # And it walks up only: the project is not `in` an order below it.
    down = 'permit (principal, action, resource in Order::"ord-0003");'
    request = CedarRequest(
        EntityRef("User", "alice"),
        EntityRef("Action", "order.read"),
        EntityRef("Project", "orders-eu"),
    )
    assert not PolicyEngine(down, graph).evaluate(request).allowed


def test_removing_one_arrow_removes_the_access() -> None:
    assert "The first answer rests on four arrows" in said(ENTITIES)
    assert "Remove any one of them and alice is denied" in said(ENTITIES)
    arrows = [
        ('User::"alice"', 'Team::"eu-support"'),
        ('Team::"eu-support"', 'Division::"emea"'),
        ('Division::"emea"', 'Project::"orders-eu"'),
        ('Order::"ord-0003"', 'Project::"orders-eu"'),
    ]

    assert read('User::"alice"', 'Order::"ord-0003"', documented_graph()).allowed
    for arrow in arrows:
        severed = documented_graph(without=arrow)
        assert severed != documented_graph(), arrow
        assert answer(read('User::"alice"', 'Order::"ord-0003"', severed)) == ("deny", ()), arrow


def test_the_policy_names_neither_the_team_nor_the_division() -> None:
    assert "The policy mentions neither the team nor the division" in said(ENTITIES)
    assert "Team" not in PROJECT_POLICY
    assert "Division" not in PROJECT_POLICY


def test_an_entity_may_have_several_parents_and_a_role_is_one_of_them() -> None:
    assert "it may have several" in said(ENTITIES)
    both = Entity(EntityRef("User", "alice"), parents=(EntityRef("Team", "eu-support"), SUPPORT))
    graph = tuple(entity for entity in documented_graph() if entity.uid != both.uid)

    assert ask(PROJECT_POLICY + PERMIT, both, entities=(*graph, *STABLE)).allowed
    by_team = ask(
        PROJECT_POLICY,
        both,
        action=EntityRef("Action", "order.read"),
        resource=EntityRef("Order", "ord-0003"),
        entities=graph,
    )
    assert by_team.allowed
    # A principal's roles reach Cedar as parents, which is what makes `in Role::"support"` true.
    assert Principal(id="alice", roles=("support",)).all_parents() == (SUPPORT,)


def test_the_figure_has_a_place_and_the_prose_does_not_depend_on_it() -> None:
    assert ENTITIES.count("_static/figures/entity-hierarchy.*") == 1
    assert PRIMER.count("{figure}") == 1
    assert "<!-- figure:" not in PRIMER


# --- The rest of the vocabulary -------------------------------------------------------------


def _exactly() -> None:
    policy = 'permit (principal == User::"ana", action, resource);'
    ana = Entity(EntityRef("User", "ana"))
    below = Entity(EntityRef("User", "deputy"), parents=(ana.uid,))

    assert ask(policy, ana).allowed
    assert not ask(policy, ALICE).allowed
    # `==` does not walk: an entity below ana is not ana.
    assert not ask(policy, below, entities=(*STABLE, ana)).allowed


def _in_or_below() -> None:
    policy = 'permit (principal in Role::"admin", action, resource);'
    admin = Entity(EntityRef("Role", "admin"))
    lead = Entity(EntityRef("Role", "lead"), parents=(admin.uid,))
    graph = (*STABLE, admin, lead)

    assert ask(
        policy, Entity(EntityRef("User", "root"), parents=(admin.uid,)), entities=graph
    ).allowed
    assert ask(
        policy, Entity(EntityRef("User", "deputy"), parents=(lead.uid,)), entities=graph
    ).allowed
    assert PolicyEngine(policy, graph).evaluate(CedarRequest(admin.uid, SEARCH, ORDERS)).allowed
    assert not ask(policy, ALICE, entities=graph).allowed


def _listed_actions() -> None:
    policy = (
        'permit (principal, action in [Action::"admin.grant", Action::"admin.revoke"], resource);'
    )

    assert ask(policy, ALICE, action=EntityRef("Action", "admin.grant")).allowed
    assert ask(policy, ALICE, action=EntityRef("Action", "admin.revoke")).allowed
    assert not ask(policy, ALICE, action=EntityRef("Action", "admin.audit")).allowed


def _of_a_type() -> None:
    policy = "permit (principal, action, resource is Tool);"

    assert ask(policy, ALICE, resource=ORDERS).allowed
    assert not ask(policy, ALICE, resource=EntityRef("Order", "ord-0003")).allowed


def _unless() -> None:
    hours = (
        PERMIT_ALL
        + '@id("office-hours") forbid (principal, action, resource)\n'
        + "unless { context.hour >= 9 && context.hour < 18 };"
    )

    assert answer(ask(hours, ALICE, context={"hour": 10})) == ("allow", ("anyone",))
    assert answer(ask(hours, ALICE, context={"hour": 20})) == ("deny", ("office-hours",))


def _attribute_value() -> None:
    policy = (
        "permit (principal, action, resource)\n"
        "when { resource has owner && resource.owner == principal };"
    )
    owned = (Entity(SUPPORT), Entity(ORDERS, {"owner": ALICE.uid}))

    assert ask(policy, ALICE, entities=owned).allowed
    assert not ask(policy, SAM, entities=owned).allowed
    assert not ask(policy, ALICE).allowed


def _context_has() -> None:
    guarded = (
        "permit (principal, action, resource)\nwhen { context has now && context.now <= 100 };"
    )
    unguarded = "permit (principal, action, resource)\nwhen { context.now <= 100 };"

    assert ask(guarded, ALICE, context={"now": 50}).allowed
    assert not ask(guarded, ALICE, context={"now": 200}).allowed
    assert answer(ask(guarded, ALICE)) == ("deny", ())
    assert ask(unguarded, ALICE).errors


def _like() -> None:
    policy = 'permit (principal, action, resource)\nwhen { context.acr like "urn:*" };'

    assert ask(policy, ALICE, context={"acr": "urn:mfa"}).allowed
    assert ask(policy, ALICE, context={"acr": "urn:"}).allowed
    assert not ask(policy, ALICE, context={"acr": "password"}).allowed


def _contains() -> None:
    policy = (
        "permit (principal, action, resource)\n"
        "when { resource.channels.contains(context.channel) };"
    )
    listed = (Entity(SUPPORT), Entity(ORDERS, {"channels": ["web", "cli"]}))

    assert ask(policy, ALICE, context={"channel": "web"}, entities=listed).allowed
    assert not ask(policy, ALICE, context={"channel": "agent"}, entities=listed).allowed


def _annotation() -> None:
    annotated = PERMIT.replace("permit (", '@constraints("...")\npermit (')
    stored = policy_annotations(annotated)[0].annotations

    # Stored: the label can be read back. Never acted on: Cedar's answers are the same.
    assert stored == {"id": "support-may-search-orders", "constraints": "..."}
    for someone in (ALICE, MALLORY):
        assert answer(ask(annotated, someone)) == answer(ask(PERMIT, someone))


def _comment() -> None:
    assert answer(ask("// a note\n" + PERMIT, ALICE)) == answer(ask(PERMIT, ALICE))
    assert answer(ask(PERMIT.replace("permit (", "permit ( // a note"), ALICE)) == answer(
        ask(PERMIT, ALICE)
    )


FORMS: dict[str, Callable[[], None]] = {
    'principal == User::"ana"': _exactly,
    'principal in Role::"admin"': _in_or_below,
    'action in [Action::"admin.grant", Action::"admin.revoke"]': _listed_actions,
    "resource is Tool": _of_a_type,
    "unless { ... }": _unless,
    "resource.owner == principal": _attribute_value,
    "context has now": _context_has,
    'context.acr like "urn:*"': _like,
    "resource.channels.contains(context.channel)": _contains,
    '@constraints("...")': _annotation,
    "// a note": _comment,
}
"""Every form the vocabulary table lists, and the check that it means what the table says."""


def test_every_form_in_the_vocabulary_table_has_a_check() -> None:
    assert [code(row[0]) for row in table(VOCABULARY)] == list(FORMS)


@pytest.mark.parametrize("form", list(FORMS))
def test_the_form_means_what_the_table_says(form: str) -> None:
    FORMS[form]()


def test_conditions_combine_with_and_or_and_not() -> None:
    assert "`&&` (and), `||` (or) and `!` (not)" in said(VOCABULARY)

    def holds(condition: str, **context: bool) -> bool:
        policy = f"permit (principal, action, resource) when {{ {condition} }};"
        return ask(policy, ALICE, context=context).allowed

    assert holds("context.a && context.b", a=True, b=True)
    assert not holds("context.a && context.b", a=True, b=False)
    assert holds("context.a || context.b", a=False, b=True)
    assert not holds("context.a || context.b", a=False, b=False)
    assert holds("!context.a", a=False)
    assert not holds("!context.a", a=True)


def test_a_policy_with_a_when_and_an_unless_needs_the_first_true_and_the_second_false() -> None:
    assert "applies only if the `when` is true and the `unless` is false" in said(VOCABULARY)
    policy = "permit (principal, action, resource)\nwhen { context.a }\nunless { context.b };"

    assert ask(policy, ALICE, context={"a": True, "b": False}).allowed
    assert not ask(policy, ALICE, context={"a": True, "b": True}).allowed
    assert not ask(policy, ALICE, context={"a": False, "b": False}).allowed


def test_the_annotations_the_page_says_sentrykit_reads_are_the_ones_it_reads() -> None:
    assert "three more: `@constraints`, `@obligations` and `@budget`" in said(VOCABULARY)
    assert {CONSTRAINTS_ANNOTATION, OBLIGATIONS_ANNOTATION, BUDGET_ANNOTATION} == {
        "constraints",
        "obligations",
        "budget",
    }


# --- What Cedar does not do, and where sentrykit starts -------------------------------------


def test_the_answer_cedar_gives_is_allow_or_deny() -> None:
    assert "Cedar's answer is one word, allow or deny, for one request" in said(ABOVE)
    # The third spelling is Cedar declining to answer, which is neither.
    assert set(get_args(DecisionLiteral)) == {"allow", "deny", "no-decision"}


def limited() -> Principal:
    """Alice as the page describes her: a `limit` of at most 50, and a default of 10."""
    return Principal(
        id="alice",
        roles=("support",),
        constraints={
            str(SEARCH): ConstraintSet(
                arguments={"limit": ArgumentConstraint(minimum=1, maximum=50, default=10)}
            )
        },
    )


def test_the_value_above_the_limit_is_rejected_and_her_default_fills_the_gap() -> None:
    for stated in (
        "Alice may search with a `limit` of at most 50, and her default is 10",
        "She asks for 500",
        "the call runs with `limit=10`",
    ):
        assert stated in said(ABOVE), stated
    install(POLICIES, entities=STABLE)
    search = protect(action=str(SEARCH), resource=str(ORDERS))(search_orders)

    with establish(limited()):
        narrowed = search(customer_id="c-1", limit=500)
        at_the_limit = search(customer_id="c-1", limit=50)

    # Her default, and not the largest value she may have.
    assert narrowed["limit"] == 10
    assert narrowed["_authz"]["narrowed"] is True
    assert [rejection["name"] for rejection in narrowed["_authz"]["rejected"]] == ["limit"]
    assert at_the_limit["limit"] == 50


def test_an_argument_she_leaves_out_is_filled_from_her_defaults() -> None:
    assert "An argument she leaves out is filled from her defaults" in said(ABOVE)
    install(POLICIES, entities=STABLE)
    search = protect(action=str(SEARCH), resource=str(ORDERS))(search_orders)

    with establish(limited()):
        result = search(customer_id="c-1")

    # The function's own default is 100; the one that ran is hers.
    assert result["limit"] == 10
    assert "limit" in result["_authz"]["defaults_applied"]


def test_a_grant_changes_who_may_call_while_the_policies_stay_as_they_are() -> None:
    assert "rows in a store, changed while the application runs" in said(ABOVE)
    store = InMemoryGrantStore()
    install(POLICIES, entities=STABLE)
    search = protect(action=str(SEARCH), resource=str(ORDERS))(search_orders)

    # Nothing is known about bob yet, so he holds no role and no policy permits him.
    assert store.get_principal("bob") is None
    with establish(Principal(id="bob")), pytest.raises(AuthzDenied):
        search(customer_id="c-1")

    store.grant(
        GrantSpec(
            principal=EntityRef("User", "bob"),
            kind="role",
            subject="support",
            granted_by="ops",
            reason="joined the support desk",
        )
    )

    bob = store.get_principal("bob")
    assert bob is not None
    assert bob.roles == ("support",)
    with establish(bob):
        assert search(customer_id="c-1")["customer_id"] == "c-1"


# --- The page as a whole --------------------------------------------------------------------


def test_every_cedar_block_on_the_page_is_one_this_file_loads() -> None:
    assert blocks(PRIMER, "cedar") == [POLICIES, PROJECT_POLICY]
    for policies in blocks(PRIMER, "cedar"):
        PolicyEngine(policies)
        assert all(policy.annotation("id") for policy in policy_annotations(policies))


def test_the_pages_it_points_at_hold_what_it_says_they_hold() -> None:
    quickstart = (DOCS / "quickstart.md").read_text(encoding="utf-8")
    concepts = (DOCS / "concepts.md").read_text(encoding="utf-8")
    policies = (DOCS / "policies.md").read_text(encoding="utf-8")

    # "Runs the two policies from this page end to end": the same text, to the character.
    assert POLICIES.strip() in quickstart
    assert '"narrowed": true' in quickstart
    # The hierarchy is the one the concepts page walks, under the same policy.
    assert PROJECT_POLICY.strip() in concepts
    for heading in ("## The pipeline", "## Argument constraints"):
        assert f"\n{heading}\n" in concepts, heading
    for heading in (
        "## Loading policy from a directory",
        "## The shipped policy pack",
        "## Grants are data",
        "## Administering grants",
        "## Argument ceilings",
        "## Obligations",
        "## Budgets",
    ):
        assert f"\n{heading}\n" in policies, heading


def test_the_page_links_onward_and_names_the_language_reference_once() -> None:
    for target in ("quickstart.md", "concepts.md", "policies.md"):
        assert f"]({target})" in NEXT
        assert (DOCS / target).is_file()
    assert PRIMER.count("https://docs.cedarpolicy.com/") == 1
    assert PRIMER.rstrip().endswith("[Cedar documentation](https://docs.cedarpolicy.com/).")


def test_the_page_never_describes_narrowing_as_trimming_to_the_bound() -> None:
    text = said(PRIMER.replace("*", " ")).lower()

    assert "clamp" not in text
    assert "it is never trimmed down to the largest value she may have" in text
    for wrong in ("capped at", "reduced to 50", "lowered to 50", "limit=50"):
        assert wrong not in text, wrong
