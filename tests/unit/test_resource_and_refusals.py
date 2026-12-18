"""A per-call resource, and what a refusal says about itself.

Two things a boundary depends on the core for. The first is being asked about the right
resource: a callable that takes an id and is authorized against a fixed one checks the fixed
one and serves whichever the caller named. The second is the refusal: it is rendered by code
that never saw the decision, so the error has to carry the verbosity the decision ran under,
and its message must not say more than that verbosity allows.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import pytest

from sentrykit.audit import AuditTrail
from sentrykit.cedar import Entity, EntityRef, PolicyEngine
from sentrykit.cli import main
from sentrykit.config import Settings, configure, override_action
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal
from sentrykit.decorator import protect, protected_meta
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import (
    AuthzDenied,
    ConfigurationError,
    DefaultUnavailable,
    NoValidArguments,
    SentrykitError,
)
from sentrykit.integrations.base import error_payload
from sentrykit.integrations.tools import decide_tool
from sentrykit.masking import Masker, Sensitive
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.memory import InMemoryAuditSink

ORDERS = """
@id("project-members-read")
permit (principal, action == Action::"orders.read", resource)
when { principal in resource.project };

@id("broken")
forbid (principal, action == Action::"orders.cancel", resource)
when { principal.clearance > 3 };

@id("anyone-cancels")
permit (principal, action == Action::"orders.cancel", resource);

@id("secret-rule-name")
forbid (principal, action == Action::"orders.delete", resource);
"""

EU = EntityRef("Project", "eu")
GRAPH = (
    Entity(EU),
    Entity(EntityRef("Project", "us")),
    Entity(EntityRef("Order", "ord-1"), {"project": EU}),
    Entity(EntityRef("Order", "ord-2"), {"project": EntityRef("Project", "us")}),
)
ALICE = Principal(id="alice", parents=(EU,))


def _governor(sink: InMemoryAuditSink | None = None, **settings: object) -> Governor:
    built = Settings(**settings)  # type: ignore[arg-type]
    trail = AuditTrail(sink, masker=Masker.from_settings(built)) if sink is not None else None
    return Governor(PolicyEngine(ORDERS, GRAPH), built if settings else None, audit=trail)


# --- the resource is the one the call names -----------------------------------------------


def _reader(governor: Governor):
    @protect(
        action="orders.read",
        resource=lambda arguments: EntityRef("Order", str(arguments["order_id"])),
        governor=governor,
    )
    def read_order(order_id: str) -> dict[str, object]:
        return {"order": order_id}

    return read_order


def test_a_call_is_decided_against_the_resource_it_names() -> None:
    read_order = _reader(_governor())

    assert read_order(order_id="ord-1", _as=ALICE)["order"] == "ord-1"
    with pytest.raises(AuthzDenied) as refused:
        read_order(order_id="ord-2", _as=ALICE)
    assert refused.value.resource == 'Order::"ord-2"'


def test_the_resolver_sees_the_arguments_as_the_callable_would_receive_them() -> None:
    seen: list[object] = []

    @protect(
        action="orders.read",
        resource=lambda arguments: seen.append(arguments["number"]) or EntityRef("Order", "ord-1"),
        governor=_governor(),
    )
    def read(number: int) -> dict[str, object]:
        return {}

    read(number="7", _as=ALICE)  # type: ignore[arg-type]

    assert seen == [7]


def test_a_call_that_does_not_name_its_resource_is_refused_as_missing_an_argument() -> None:
    @protect(
        action="orders.read",
        resource=lambda arguments: EntityRef("Order", str(arguments["order_id"])),
        governor=_governor(),
    )
    def read_order(order_id: str = "") -> dict[str, object]:
        return {}

    with pytest.raises(DefaultUnavailable) as refused:
        read_order(_as=ALICE)
    assert refused.value.name == "order_id"


def test_text_from_a_resolver_is_refused_rather_than_read_as_a_uid() -> None:
    # The text a resolver builds is made from the caller's arguments. Read as a Cedar uid, a
    # caller who sent ``Vault::"main"`` for an order id would have chosen the resource's
    # *type*, and with it which policies apply. The type is the application's to state.
    @protect(
        action="orders.read",
        resource=lambda arguments: arguments["order_id"],  # type: ignore[arg-type,return-value]
        governor=_governor(),
    )
    def read_order(order_id: str) -> dict[str, object]:
        return {}

    with pytest.raises(ConfigurationError, match="EntityRef"):
        read_order(order_id='Vault::"main"', _as=ALICE)


def test_a_resolver_that_returns_something_else_is_a_configuration_error() -> None:
    @protect(action="orders.read", resource=lambda arguments: 7, governor=_governor())  # type: ignore[arg-type,return-value]
    def read_order(order_id: str) -> dict[str, object]:
        return {}

    with pytest.raises(ConfigurationError, match="resource resolver"):
        read_order(order_id="ord-1", _as=ALICE)


def test_a_tool_whose_resource_depends_on_its_arguments_is_shown_and_decided_at_dispatch() -> None:
    governor = _governor()
    read_order = _reader(governor)

    decision = decide_tool(
        "read_order", read_order, principal=Principal(id="nobody"), governor=governor
    )

    assert decision.visible and decision.governed
    assert callable(protected_meta(read_order).resource)  # type: ignore[union-attr]


# --- a refusal carries the verbosity it was decided under ----------------------------------


def search(region: str = "eu") -> dict[str, object]:
    return {}


def _refused(governor: Governor, action: str = "orders.cancel") -> SentrykitError:
    principal = Principal(
        id="bob",
        constraints={
            action: ConstraintSet(arguments={"region": ArgumentConstraint(allow=("uk",))})
        },
    )
    with pytest.raises(SentrykitError) as caught:
        governor.plan(
            ArgumentSpec.from_callable(search),
            principal=principal,
            action=EntityRef("Action", action),
            proposed={"region": "cn"},
        )
    return caught.value


def test_a_governors_own_settings_decide_how_much_its_refusals_show() -> None:
    quiet = _refused(
        Governor(PolicyEngine("permit (principal, action, resource);"), Settings(verbosity="off"))
    )

    assert isinstance(quiet, NoValidArguments)
    assert error_payload(quiet) == {"detail": "Bad Request"}


def test_a_per_action_verbosity_reaches_an_argument_refusal_which_names_no_action() -> None:
    configure(verbosity="verbose")
    override_action("orders.search", verbosity="off")
    governor = Governor(PolicyEngine("permit (principal, action, resource);"))

    loud = _refused(governor, "orders.other")
    quiet = _refused(governor, "orders.search")

    assert "allowed" in error_payload(loud)["_authz"]  # type: ignore[operator]
    assert error_payload(quiet) == {"detail": "Bad Request"}


def test_a_denials_message_names_what_was_refused_and_not_which_policy_refused_it() -> None:
    with pytest.raises(AuthzDenied) as caught:
        _governor().plan(
            ArgumentSpec.from_callable(search),
            principal=ALICE,
            action=EntityRef("Action", "orders.delete"),
            proposed={},
        )

    assert "secret-rule-name" not in str(caught.value)
    assert caught.value.determining_policies == ["secret-rule-name"]


# --- the record of a refusal ----------------------------------------------------------------


def test_a_refusal_because_the_engine_failed_is_recorded_as_one() -> None:
    sink = InMemoryAuditSink()

    with pytest.raises(AuthzDenied):
        _governor(sink).plan(
            ArgumentSpec.from_callable(search),
            principal=ALICE,
            action=EntityRef("Action", "orders.cancel"),
            proposed={},
        )

    (record,) = list(sink.query(AuditWindow()))
    assert record.outcome == "engine-error"
    assert record.engine_errors


def test_a_masking_strategy_that_is_not_configured_does_not_replace_the_refusal() -> None:
    def lookup(account: Annotated[str, Sensitive("hmac")] = "") -> dict[str, object]:
        return {}

    sink = InMemoryAuditSink()
    governor = _governor(sink)  # no hmac key

    with pytest.raises(AuthzDenied) as caught:
        governor.plan(
            ArgumentSpec.from_callable(lookup),
            principal=ALICE,
            action=EntityRef("Action", "orders.delete"),
            proposed={"account": "ACC-1"},
        )

    assert caught.value.audit_failure is not None
    assert "ACC-1" not in json.dumps([r.model_dump(mode="json") for r in sink.query(AuditWindow())])


def test_the_same_misconfiguration_still_refuses_a_call_that_would_have_run() -> None:
    def lookup(account: Annotated[str, Sensitive("hmac")] = "") -> dict[str, object]:
        return {}

    governor = Governor(
        PolicyEngine("permit (principal, action, resource);"),
        audit=AuditTrail(InMemoryAuditSink(), masker=Masker.from_settings(Settings())),
    )

    with pytest.raises(ConfigurationError, match="hmac"):
        governor.plan(
            ArgumentSpec.from_callable(lookup),
            principal=ALICE,
            action=EntityRef("Action", "anything"),
            proposed={"account": "ACC-1"},
        )


# --- policy validate reads the schema the way a deployment does ----------------------------


def test_policy_validate_refuses_a_schema_the_engine_would_refuse(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "p.cedar").write_text("permit (principal, action, resource);\n", encoding="utf-8")
    (tmp_path / "app.cedarschema").write_text(
        '{"": {"entityTypes": {}, "actions": {}}}', encoding="utf-8"
    )

    assert main(["policy", "validate", str(tmp_path)]) != 0
