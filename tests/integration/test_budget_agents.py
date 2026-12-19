"""A refusal over a budget, as an agent boundary renders it: like any other refusal.

A web boundary has a status code for "come back later". An agent boundary has no such thing,
and needs none: a tool call that is over its budget comes back as a structured refusal the
model can read, with the same ``error`` name and the same ``_authz`` envelope the web body
carries — including how many seconds until the window resets, which is the one fact a model
needs in order to stop retrying.

Both adapters are asked the same three calls against a budget of two a day, with the clock
fixed through the provider's ``environment``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

import sentrykit
from sentrykit.cedar import Entity, EntityRef
from sentrykit.decorator import protect
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryCounterStore, InMemoryGrantStore

NOON = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)

POLICIES = """
@id("search-rate")
@budget("{\\"limit\\": 2, \\"per\\": \\"day\\"}")
permit (principal in Role::"support", action == Action::"orders.search", resource);
"""

EXPECTED_ENVELOPE = {
    "decision": "deny",
    "reason": (
        'The budget for action Action::"orders.search" is spent for now; '
        "it resets in 43200 second(s)."
    ),
    "action": 'Action::"orders.search"',
    "resource": 'Tool::"orders"',
    "retry_after_seconds": 43200,
}


def grants() -> InMemoryGrantStore:
    """Alice and bob, both in the role the permit names."""
    store = InMemoryGrantStore()
    store.add_entity(Entity(EntityRef("Role", "support")))
    store.add_entity(Entity(EntityRef("Tool", "orders")))
    for user in ("alice", "bob"):
        store.grant(
            sentrykit.GrantSpec(principal=EntityRef("User", user), kind="role", subject="support")
        )
    return store


def fixed_clock(request: object) -> dict[str, object]:
    """The provider's environment: every dispatch is decided at noon."""
    return {"now": NOON}


@pytest.mark.integration
async def test_an_mcp_tool_over_its_budget_is_a_structured_refusal() -> None:
    pytest.importorskip("mcp")
    import mcp
    from mcp.server.mcpserver import MCPServer

    from sentrykit.integrations.base import DEFAULT_PRINCIPAL_HEADER
    from sentrykit.integrations.mcp import MCPProvider, governed_tool, protect_server

    store, sink = grants(), InMemoryAuditSink()
    provider = MCPProvider(grants=store, environment=fixed_clock)
    sentrykit.install(
        POLICIES,
        grant_store=store,
        context_provider=provider,
        counters=InMemoryCounterStore(),
        audit_sink=sink,
    )
    calls: list[str] = []
    server: MCPServer = MCPServer("metered-orders")

    @governed_tool(server, action='Action::"orders.search"', resource='Tool::"orders"')
    def search_orders(query: str = "") -> dict[str, object]:
        """Search orders."""
        calls.append(query)
        return {"query": query}

    protect_server(server, provider=provider)

    def meta(user: str) -> dict[str, Any]:
        return {DEFAULT_PRINCIPAL_HEADER: user}

    async with mcp.Client(server) as client:
        first = await client.call_tool("search_orders", {"query": "a"}, meta=meta("alice"))
        second = await client.call_tool("search_orders", {"query": "b"}, meta=meta("alice"))
        third = await client.call_tool("search_orders", {"query": "c"}, meta=meta("alice"))
        listed = await client.list_tools(meta=meta("alice"))
        other = await client.call_tool("search_orders", {"query": "d"}, meta=meta("bob"))

    assert first.is_error is not True and second.is_error is not True
    assert third.is_error is True
    body = third.structured_content
    assert body is not None
    assert body["error"] == "BudgetExceeded"
    assert body["_authz"] == EXPECTED_ENVELOPE
    assert calls == ["a", "b", "d"], "the refused call never reached the tool body"
    # Spent is not the same as not entitled: the tool is still listed for alice, and bob,
    # who has a budget of his own, still gets an answer.
    assert "search_orders" in {tool.name for tool in listed.tools}
    assert other.is_error is not True
    assert [record.outcome for record in sink.records] == [
        "allowed",
        "allowed",
        "budget-exceeded",
        "allowed",
    ]
    assert sink.records[2].channel == "agent"


@pytest.mark.integration
async def test_a_pydantic_ai_tool_over_its_budget_is_a_structured_refusal() -> None:
    pytest.importorskip("pydantic_ai")
    from pydantic_ai import RunContext, ToolDefinition
    from pydantic_ai.models.test import TestModel
    from pydantic_ai.usage import RunUsage

    from sentrykit.integrations.pydantic_ai import PydanticAIProvider, tool_adapter, tool_prepare

    store, sink = grants(), InMemoryAuditSink()
    provider = PydanticAIProvider(grants=store, environment=fixed_clock)
    sentrykit.install(
        POLICIES,
        grant_store=store,
        context_provider=provider,
        counters=InMemoryCounterStore(),
        audit_sink=sink,
    )
    calls: list[str] = []

    @protect(action='Action::"orders.search"', resource='Tool::"orders"')
    def search_orders(query: str = "") -> dict[str, object]:
        """Search orders."""
        calls.append(query)
        return {"query": query}

    adapter = tool_adapter(search_orders, provider=provider)
    prepare = tool_prepare(search_orders, provider=provider)

    def run_as(user: str) -> RunContext[Any]:
        return RunContext(
            deps={"principal": user},
            model=TestModel(),
            usage=RunUsage(),
            tool_name="search_orders",
            tool_call_id="call-1",
            run_id="run-1",
        )

    first = await adapter(run_as("alice"), query="a")
    second = await adapter(run_as("alice"), query="b")
    third = await adapter(run_as("alice"), query="c")
    offered = await prepare(run_as("alice"), ToolDefinition(name="search_orders"))
    other = await adapter(run_as("bob"), query="d")

    assert first["query"] == "a" and second["query"] == "b"
    assert third["error"] == "BudgetExceeded"
    assert third["_authz"] == EXPECTED_ENVELOPE
    assert calls == ["a", "b", "d"]
    assert offered is not None, "a tool whose budget is spent for now is still offered"
    assert other["query"] == "d"
    assert [record.outcome for record in sink.records] == [
        "allowed",
        "allowed",
        "budget-exceeded",
        "allowed",
    ]
