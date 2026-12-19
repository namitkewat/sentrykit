"""A request with no credentials, on the record, through a real web boundary.

The unit suite proves what the record holds. This proves it is written where it matters: an
HTTP request with nobody behind it reaches a protected route, is answered with the same 403
it always was, and leaves one record that says it came over ``http`` and holds nothing the
request carried — not its query, not its body, not the correlation id it chose for itself.
Asked of Flask and of FastAPI, and of FastAPI on both an ``async`` route and a plain one,
which runs in a worker thread with a copy of the context.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

import sentrykit
from sentrykit.audit import UNAUTHENTICATED_PRINCIPAL, AuthzAuditRecord, verify_chain
from sentrykit.context import Principal
from sentrykit.stores.memory import InMemoryAuditSink

POLICIES = (
    '@id("staff-may-search") permit (principal, action == Action::"orders.search", resource);'
)

PRINCIPAL_HEADER = "x-user"
SECRET = "sk-live-4f9a-do-not-log"
HOSTILE_HEADERS = {"x-request-id": f"req-{SECRET}", "x-tenant": SECRET}
"""A correlation id and a header the app's own environment factory reads: the two ways a
request puts something into the context a decision is made against."""


@sentrykit.protect(action="orders.search", resource='Tool::"orders"')
def search_orders(region: str = "eu", note: str = "") -> dict[str, object]:
    return {"region": region}


def _identify(header: Callable[[str], str | None]) -> Principal | None:
    user = header(PRINCIPAL_HEADER)
    return Principal(id=user) if user else None


def _flask_client(sink: InMemoryAuditSink) -> Any:
    pytest.importorskip("flask")
    from flask import Flask, request

    from sentrykit.integrations.flask import FlaskProvider, protect_app

    provider = FlaskProvider(
        identify=lambda incoming: _identify(incoming.headers.get),
        environment=lambda incoming: {"tenant": incoming.headers.get("x-tenant", "")},
    )
    sentrykit.install(POLICIES, context_provider=provider, audit_sink=sink)
    app = Flask(__name__)
    protect_app(app, provider=provider)

    @app.post("/orders")
    def orders() -> dict[str, object]:
        body = request.get_json(silent=True) or {}
        return search_orders(region=request.args.get("region", "eu"), note=body.get("note", ""))

    return app.test_client()


def _fastapi_client(sink: InMemoryAuditSink, *, asynchronous: bool) -> Any:
    pytest.importorskip("fastapi")
    from fastapi import Body, FastAPI
    from fastapi.testclient import TestClient

    from sentrykit.integrations.fastapi import FastAPIProvider, protect_app

    provider = FastAPIProvider(
        identify=lambda incoming: _identify(incoming.headers.get),
        environment=lambda incoming: {"tenant": incoming.headers.get("x-tenant", "")},
    )
    sentrykit.install(POLICIES, context_provider=provider, audit_sink=sink)
    app = FastAPI()
    protect_app(app, provider=provider)

    if asynchronous:

        @app.post("/orders")
        async def orders_async(region: str = "eu", note: str = Body("", embed=True)) -> dict:
            return search_orders(region=region, note=note)

    else:

        @app.post("/orders")
        def orders_sync(region: str = "eu", note: str = Body("", embed=True)) -> dict:
            return search_orders(region=region, note=note)

    return TestClient(app)


CLIENTS: dict[str, Callable[[InMemoryAuditSink], Any]] = {
    "flask": _flask_client,
    "fastapi-async-route": lambda sink: _fastapi_client(sink, asynchronous=True),
    "fastapi-sync-route": lambda sink: _fastapi_client(sink, asynchronous=False),
}


def _post(client: Any, *, user: str | None = None, hostile: bool = False) -> Any:
    headers = dict(HOSTILE_HEADERS) if hostile else {}
    if user is not None:
        headers[PRINCIPAL_HEADER] = user
    note = SECRET * 2_000 if hostile else ""
    region = f"eu-{SECRET}" if hostile else "eu"
    return client.post(f"/orders?region={region}", json={"note": note}, headers=headers)


def _body(response: Any) -> dict[str, Any]:
    decoded = response.get_json() if hasattr(response, "get_json") else response.json()
    assert isinstance(decoded, dict)
    return decoded


def _size(record: AuthzAuditRecord) -> int:
    # Without the timestamp, whose rendering is a few characters shorter on the rare request
    # that lands on a whole second. Everything else in the record is fixed-width.
    return len(json.dumps({**record.payload(), "timestamp": ""}))


@pytest.mark.integration
@pytest.mark.parametrize("framework", sorted(CLIENTS))
def test_an_unauthenticated_request_leaves_no_record_by_default(framework: str) -> None:
    sink = InMemoryAuditSink()
    client = CLIENTS[framework](sink)

    refused = _post(client, hostile=True)

    assert refused.status_code == 403
    assert _body(refused)["error"] == "NoContext"
    assert sink.records == ()


@pytest.mark.integration
@pytest.mark.parametrize("framework", sorted(CLIENTS))
def test_an_unauthenticated_request_is_recorded_once_with_nothing_it_sent(
    framework: str,
) -> None:
    sentrykit.configure(audit_unauthenticated=True)
    sink = InMemoryAuditSink()
    client = CLIENTS[framework](sink)

    refused = _post(client, hostile=True)

    assert refused.status_code == 403
    assert _body(refused)["error"] == "NoContext"
    (record,) = sink.records
    assert record.outcome == "unauthenticated"
    assert record.decision == "deny"
    assert record.principal.uid == UNAUTHENTICATED_PRINCIPAL
    assert record.action == 'Action::"orders.search"'
    assert record.resource == 'Tool::"orders"'
    assert record.callable_name.endswith("search_orders")
    assert record.channel == "http"
    assert record.environment == {}
    assert record.proposed == {}
    assert record.processed == {}
    assert record.rejected == ()
    written = record.model_dump_json()
    assert SECRET not in written
    assert "tenant" not in written
    assert "req-" not in written


@pytest.mark.integration
@pytest.mark.parametrize("framework", sorted(CLIENTS))
def test_a_small_and_a_large_unauthenticated_request_leave_records_of_one_size(
    framework: str,
) -> None:
    sentrykit.configure(audit_unauthenticated=True)
    sink = InMemoryAuditSink()
    client = CLIENTS[framework](sink)

    _post(client)
    _post(client, hostile=True)

    small, large = sink.records
    assert _size(large) == _size(small)
    assert set(large.payload()) == set(small.payload())


@pytest.mark.integration
@pytest.mark.parametrize("framework", sorted(CLIENTS))
def test_an_authenticated_request_is_decided_and_recorded_as_it_always_was(
    framework: str,
) -> None:
    sentrykit.configure(audit_unauthenticated=True)
    sink = InMemoryAuditSink()
    client = CLIENTS[framework](sink)

    refused = _post(client)
    allowed = _post(client, user="alice")
    refused_again = _post(client)

    assert (refused.status_code, allowed.status_code, refused_again.status_code) == (403, 200, 403)
    first, decided, last = sink.records
    assert (first.outcome, decided.outcome, last.outcome) == (
        "unauthenticated",
        "allowed",
        "unauthenticated",
    )
    assert decided.principal.uid == 'User::"alice"'
    assert decided.channel == "http"
    assert decided.environment["tenant"] == ""
    assert last.channel == "http"
    assert verify_chain(sink.records, whole=True).ok is True


@pytest.mark.integration
@pytest.mark.parametrize("framework", sorted(CLIENTS))
def test_a_scope_of_none_keeps_the_action_out_of_the_log_over_http(framework: str) -> None:
    sentrykit.configure(audit_unauthenticated=True)
    sentrykit.override_action("orders.search", audit_scope="none")
    sink = InMemoryAuditSink()
    client = CLIENTS[framework](sink)

    refused = _post(client, hostile=True)
    allowed = _post(client, user="alice")

    assert (refused.status_code, allowed.status_code) == (403, 200)
    assert sink.records == ()
