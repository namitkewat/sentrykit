"""Who a request is, and what of it reaches the decision.

sentrykit does not authenticate, which makes the handful of things it does at the boundary
worth getting exactly right: it must not turn the identity it is handed into a different one,
it must not pick a way of identifying callers the application did not choose, and it must not
treat what the framework injected into a route as something the caller proposed.
"""

from __future__ import annotations

import json
from typing import Annotated, Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("flask")

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.testclient import TestClient
from flask import Flask

import sentrykit
from sentrykit import Injected, protect
from sentrykit.cedar import Entity, EntityRef
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.errors import ConfigurationError
from sentrykit.integrations import fastapi as fastapi_side
from sentrykit.integrations import flask as flask_side
from sentrykit.integrations.fastapi import FastAPIProvider
from sentrykit.integrations.flask import FlaskProvider
from sentrykit.stores.base import AuditWindow, GrantSpec
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryGrantStore

POLICY = """
@id("admins-approve")
permit (principal in Role::"admin", action == Action::"orders.approve", resource);

@id("anyone-searches")
permit (principal, action == Action::"orders.search", resource);
"""


def _store() -> InMemoryGrantStore:
    store = InMemoryGrantStore()
    store.add_entity(Entity(EntityRef("Role", "admin")))
    store.grant(GrantSpec(principal=EntityRef("User", "alice"), kind="role", subject="support"))
    store.grant(GrantSpec(principal=EntityRef("User", "ada"), kind="role", subject="admin"))
    return store


def _app(sink: InMemoryAuditSink | None = None, **settings: object) -> FastAPI:
    provider = FastAPIProvider(identify=lambda request: request.headers.get("x-user"))
    sentrykit.install(
        POLICY,
        grant_store=_store(),
        audit_sink=sink,
        context_provider=provider,
        settings=Settings(**settings) if settings else None,  # type: ignore[arg-type]
    )
    app = FastAPI()
    fastapi_side.protect_app(app)

    @app.post("/approve")
    @protect(action="orders.approve")
    def approve() -> dict[str, object]:
        return {"approved": True}

    return app


# --- an identity is a name, not a reference ----------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize("claimed", ['Role::"admin"', 'User::"ada"', "a::b", 'Group::"x"'])
def test_a_string_identity_is_never_read_as_an_entity_reference(claimed: str) -> None:
    client = TestClient(_app())

    assert client.post("/approve", headers={"x-user": "ada"}).status_code == 200
    assert client.post("/approve", headers={"x-user": "alice"}).status_code == 403
    # Cedar's ``in`` is reflexive, so a caller who *was* ``Role::"admin"`` would be in it.
    assert client.post("/approve", headers={"x-user": claimed}).status_code == 403


@pytest.mark.integration
def test_an_application_that_means_another_entity_type_says_so_with_a_reference() -> None:
    store = _store()
    store.grant(GrantSpec(principal=EntityRef("Service", "billing"), kind="role", subject="admin"))
    provider = FastAPIProvider(identify=lambda request: EntityRef("Service", "billing"))
    sentrykit.install(POLICY, grant_store=store, context_provider=provider)
    app = FastAPI()
    fastapi_side.protect_app(app)

    @app.post("/approve")
    @protect(action="orders.approve")
    def approve() -> dict[str, object]:
        return {"approved": True}

    assert TestClient(app).post("/approve").status_code == 200


# --- no provider is never "trust a header" ------------------------------------------------


@pytest.mark.integration
def test_wiring_fastapi_with_no_provider_anywhere_is_an_error_not_a_default() -> None:
    sentrykit.install(POLICY, grant_store=_store())

    with pytest.raises(ConfigurationError, match="no context provider"):
        fastapi_side.protect_app(FastAPI())


@pytest.mark.integration
def test_wiring_flask_with_no_provider_anywhere_is_an_error_not_a_default() -> None:
    sentrykit.install(POLICY, grant_store=_store())

    with pytest.raises(ConfigurationError, match="no context provider"):
        flask_side.protect_app(Flask(__name__))


@pytest.mark.integration
def test_a_header_identifying_provider_still_works_when_it_is_chosen() -> None:
    sentrykit.install(POLICY, grant_store=_store(), context_provider=FastAPIProvider())
    app = FastAPI()
    fastapi_side.protect_app(app)

    @app.post("/approve")
    @protect(action="orders.approve")
    def approve() -> dict[str, object]:
        return {"approved": True}

    assert (
        TestClient(app).post("/approve", headers={"x-sentrykit-principal": "ada"}).status_code
        == 200
    )


@pytest.mark.integration
def test_an_async_identify_is_refused_when_the_provider_is_built() -> None:
    async def identify(request: object) -> str:
        return "ada"

    with pytest.raises(ConfigurationError, match="async identify"):
        FastAPIProvider(identify=identify)  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError, match="async identify"):
        FlaskProvider(identify=identify)  # type: ignore[arg-type]


@pytest.mark.integration
def test_an_identify_that_answers_401_is_answered_with_401() -> None:
    def identify(request: Request) -> str:
        raise HTTPException(
            status_code=401, detail="no token", headers={"WWW-Authenticate": "Bearer"}
        )

    sentrykit.install(
        POLICY, grant_store=_store(), context_provider=FastAPIProvider(identify=identify)
    )
    app = FastAPI()
    fastapi_side.protect_app(app)

    @app.get("/anything")
    def anything() -> dict[str, object]:
        return {}

    reply = TestClient(app).get("/anything")

    assert reply.status_code == 401
    assert reply.json() == {"detail": "no token"}
    assert reply.headers["www-authenticate"] == "Bearer"


# --- what the framework injected is not what the caller proposed --------------------------


def _current_user() -> dict[str, str]:
    return {"name": "ada", "password_hash": "pbkdf2$deadbeef"}


@pytest.mark.integration
def test_a_routes_injected_parameters_reach_neither_policy_nor_the_record_nor_the_body() -> None:
    sink = InMemoryAuditSink()
    app = _app(sink, verbosity="verbose")

    @app.get("/search")
    @protect(action="orders.search")
    def search(
        request: Request,
        region: str = "eu",
        user: dict[str, str] = Depends(_current_user),  # noqa: B008 - FastAPI's own idiom
        authorization: Annotated[str | None, Header()] = None,
        trace: Annotated[str, Injected] = "t-1",
    ) -> dict[str, object]:
        assert isinstance(request, Request)
        assert user["name"] == "ada"
        return {"region": region, "saw_token": authorization, "trace": trace}

    reply = TestClient(app).get(
        "/search?region=uk", headers={"x-user": "ada", "authorization": "Bearer s3cr3t-token"}
    )

    assert reply.status_code == 200
    body = reply.json()
    assert body["saw_token"] == "Bearer s3cr3t-token"  # the route still receives it
    assert body["_authz"]["processed"] == {"region": "uk"}
    (record,) = [item for item in sink.query(AuditWindow()) if item.action.endswith('search"')]
    assert record.proposed == {"region": "uk"}
    written = json.dumps(record.model_dump(mode="json"))
    assert "s3cr3t-token" not in written
    assert "pbkdf2" not in written


@pytest.mark.integration
def test_an_injected_parameter_passed_by_position_is_still_set_aside() -> None:
    sentrykit.install(POLICY)

    @protect(action="orders.search")
    def search(session: Annotated[Any, Injected], region: str = "eu") -> dict[str, object]:
        return {"session": session, "region": region}

    result = search("the-session", "uk", _as=Principal(id="ada"))  # type: ignore[call-arg]

    assert result["session"] == "the-session"
    assert result["region"] == "uk"
