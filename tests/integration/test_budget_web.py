"""A refusal over a budget, over real HTTP: a 429 that says when to come back.

One policy, one protected callable, and the same three requests put to a FastAPI application
and a Flask one. The third request is over the budget, and what the two frameworks answer has
to be the same answer: status 429, a ``Retry-After`` header a client can obey without reading
the body, and a body that names the error and carries nothing about what was spent.

The clock is the provider's ``environment``, which is where a web boundary establishes
``now``. It is fixed, so the number of seconds in the header is one the test can state.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

import sentrykit
from sentrykit.cedar import Entity, EntityRef
from sentrykit.decorator import protect
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryCounterStore, InMemoryGrantStore

NOON = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
"""Twelve hours before the daily window resets, so ``Retry-After`` is 43200."""

POLICIES = """
@id("refunds-daily")
@budget("{\\"limit\\": 500, \\"per\\": \\"day\\", \\"of\\": \\"amount\\"}")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);
"""

PRINCIPAL_HEADER = "x-user"


@protect(action="refunds.issue")
def issue_refund(amount: int) -> dict[str, object]:
    """Issue a refund. The route below is the whole application."""
    return {"refunded": amount}


def wired(provider_type: Any, *, verbosity: str = "summary") -> tuple[Any, InMemoryAuditSink]:
    """Install the governor and build the provider both frameworks' apps are wired with."""
    sentrykit.configure(verbosity=verbosity)  # type: ignore[arg-type]
    store = InMemoryGrantStore()
    store.add_entity(Entity(EntityRef("Role", "support")))
    for user in ("alice", "bob"):
        store.grant(
            sentrykit.GrantSpec(principal=EntityRef("User", user), kind="role", subject="support")
        )
    sink = InMemoryAuditSink()
    provider = provider_type(
        identify=lambda request: request.headers.get(PRINCIPAL_HEADER),
        grants=store,
        environment=lambda request: {"now": NOON},
    )
    sentrykit.install(
        POLICIES,
        grant_store=store,
        context_provider=provider,
        counters=InMemoryCounterStore(),
        audit_sink=sink,
    )
    return provider, sink


Call = Callable[[int, str], Any]
"""Issue a refund of an amount as a user, and hand back the framework's response."""


def fastapi_call(verbosity: str = "summary") -> tuple[Call, InMemoryAuditSink]:
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from sentrykit.integrations.fastapi import FastAPIProvider, protect_app

    provider, sink = wired(FastAPIProvider, verbosity=verbosity)
    app = FastAPI()
    protect_app(app, provider=provider)

    @app.post("/refunds")
    def refunds(amount: int) -> dict[str, object]:
        return issue_refund(amount=amount)

    client = TestClient(app)

    def call(amount: int, user: str) -> Any:
        return client.post("/refunds", params={"amount": amount}, headers={PRINCIPAL_HEADER: user})

    return call, sink


def flask_call(verbosity: str = "summary") -> tuple[Call, InMemoryAuditSink]:
    pytest.importorskip("flask")
    from flask import Flask, request

    from sentrykit.integrations.flask import FlaskProvider, protect_app

    provider, sink = wired(FlaskProvider, verbosity=verbosity)
    app = Flask(__name__)
    protect_app(app, provider=provider)

    @app.post("/refunds")
    def refunds() -> dict[str, object]:
        return issue_refund(amount=int(request.args["amount"]))

    client = app.test_client()

    def call(amount: int, user: str) -> Any:
        return client.post(f"/refunds?amount={amount}", headers={PRINCIPAL_HEADER: user})

    return call, sink


def body_of(response: Any) -> dict[str, Any]:
    """Read a JSON body off either framework's test response."""
    read = getattr(response, "get_json", None) or response.json
    parsed: dict[str, Any] = read()
    return parsed


FRAMEWORKS = pytest.mark.parametrize("build", [fastapi_call, flask_call], ids=["fastapi", "flask"])


@pytest.mark.integration
@FRAMEWORKS
def test_spending_within_the_budget_is_an_ordinary_200(
    build: Callable[..., tuple[Call, InMemoryAuditSink]],
) -> None:
    call, _ = build()

    response = call(300, "alice")

    assert response.status_code == 200
    assert body_of(response)["refunded"] == 300
    assert response.headers.get("Retry-After") is None


@pytest.mark.integration
@FRAMEWORKS
def test_the_call_over_the_budget_is_a_429_with_retry_after(
    build: Callable[..., tuple[Call, InMemoryAuditSink]],
) -> None:
    call, sink = build()

    assert call(300, "alice").status_code == 200
    assert call(200, "alice").status_code == 200
    refused = call(1, "alice")

    assert refused.status_code == 429
    assert refused.headers["Retry-After"] == "43200"
    body = body_of(refused)
    assert body["error"] == "BudgetExceeded"
    assert body["detail"] == (
        'The budget for action Action::"refunds.issue" is spent for now; '
        "it resets in 43200 second(s)."
    )
    assert body["_authz"] == {
        "decision": "deny",
        "reason": body["detail"],
        "action": 'Action::"refunds.issue"',
        "resource": 'Resource::"refunds.issue"',
        "retry_after_seconds": 43200,
    }
    # At ``summary`` the reviewed policy is not named and nothing says how much was spent.
    assert "refunds-daily" not in repr(body)
    assert "used" not in repr(body)
    assert [record.outcome for record in sink.records] == [
        "allowed",
        "allowed",
        "budget-exceeded",
    ]
    assert sink.records[-1].channel == "http"


@pytest.mark.integration
@FRAMEWORKS
def test_one_principals_spending_does_not_refuse_another(
    build: Callable[..., tuple[Call, InMemoryAuditSink]],
) -> None:
    call, _ = build()

    assert call(500, "alice").status_code == 200
    assert call(1, "alice").status_code == 429
    assert call(500, "bob").status_code == 200


@pytest.mark.integration
@FRAMEWORKS
def test_at_debug_the_body_names_the_policy_and_the_limit(
    build: Callable[..., tuple[Call, InMemoryAuditSink]],
) -> None:
    call, _ = build("debug")

    call(500, "alice")
    refused = call(1, "alice")

    assert refused.status_code == 429
    assert body_of(refused)["_authz"]["budgets"] == [
        {
            "policy": "refunds-daily",
            "limit": "500",
            "per": 86400,
            "scope": "principal",
            "of": "amount",
        }
    ]


@pytest.mark.integration
@FRAMEWORKS
def test_with_reporting_off_the_429_carries_no_header_and_no_detail(
    build: Callable[..., tuple[Call, InMemoryAuditSink]],
) -> None:
    call, _ = build("off")

    call(500, "alice")
    refused = call(1, "alice")

    assert refused.status_code == 429
    assert body_of(refused) == {"detail": "Too Many Requests"}
    assert refused.headers.get("Retry-After") is None


@pytest.mark.integration
@FRAMEWORKS
def test_an_amount_that_cannot_be_counted_is_the_callers_to_fix(
    build: Callable[..., tuple[Call, InMemoryAuditSink]],
) -> None:
    call, _ = build()

    refused = call(-5, "alice")

    assert refused.status_code == 400
    assert body_of(refused)["error"] == "ArgumentRejected"
