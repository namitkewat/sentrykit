"""``Governor.explain`` answers "why was this refused, and what may this principal pass?".

An explanation is the decision :meth:`~sentrykit.engine.Governor.plan` would make, reported
instead of acted on. So the claims pinned here come in pairs: what it says has to be what the
pipeline does, and asking must not be an event — no audit record, no call, no refusal raised,
nothing left in the ambient state a real decision writes.

The third claim is about where an explanation ends up. It is read in terminals and CI logs, so
the value of a sensitive argument must not be anywhere in it, whatever ``redaction`` is set to.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from collections.abc import Mapping
from typing import Annotated

import pytest
from pydantic import AfterValidator, BaseModel

from sentrykit.audit import AuditTrail
from sentrykit.cedar import Entity, EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Explanation, Governor
from sentrykit.envelope import last_envelope, record_decisions
from sentrykit.errors import (
    ArgumentRejected,
    AuthzDenied,
    ConfigurationError,
    DefaultUnavailable,
    NoValidArguments,
    ReservedKey,
    SentrykitError,
    SignatureDefaultRejected,
    UnrepresentableValue,
    ValidationFailed,
)
from sentrykit.masking import REDACTED, Masker, Sensitive
from sentrykit.stores.base import PolicyBundle
from sentrykit.stores.memory import InMemoryAuditSink

SEARCH = EntityRef("Action", "orders.search")
AUDIT = EntityRef("Action", "orders.audit")
LOOKUP = EntityRef("Action", "accounts.lookup")

CEILING = json.dumps(json.dumps({"limit": {"maximum": 100}}))
"""An argument ceiling, as the ``@constraints`` annotation spells it."""

POLICIES = f"""
@id("support-may-search")
@constraints({CEILING})
permit (principal in Role::"support", action == Action::"orders.search", resource);

@id("support-may-look-up-accounts")
@obligations("redact:reference")
permit (principal in Role::"support", action == Action::"accounts.lookup", resource);

@id("audit-needs-clearance")
permit (principal in Role::"support", action == Action::"orders.audit", resource)
when {{ principal.clearance == "high" }};

@id("suspended-principals-are-forbidden")
forbid (principal, action, resource)
when {{ principal has suspended && principal.suspended }};
"""
"""A ceiling, a masking obligation, a policy that fails to evaluate, and a named forbid."""

ENTITIES = (Entity(EntityRef("Role", "support")),)


def search(customer_id: str, region: str = "eu", limit: int = 20) -> dict[str, object]:
    raise AssertionError("an explanation must never invoke the callable")


def lookup(
    account: Annotated[str, Sensitive()] = "acct-9", reference: str = "", note: str = ""
) -> dict[str, object]:
    raise AssertionError("an explanation must never invoke the callable")


SEARCH_SPEC = ArgumentSpec.from_callable(search)
LOOKUP_SPEC = ArgumentSpec.from_callable(lookup)

ALICE = Principal(
    id="alice",
    roles=("support",),
    constraints={
        "orders.search": ConstraintSet(
            arguments={
                "region": ArgumentConstraint(
                    allow=("eu", "uk"), default="eu", policy="grant-regions"
                ),
                "limit": ArgumentConstraint(
                    minimum=1, maximum=50, default=10, policy="grant-page-size"
                ),
            }
        ),
        "accounts.lookup": ConstraintSet(
            arguments={
                "account": ArgumentConstraint(
                    pattern="acct-1", default="acct-1", policy="grant-own-account"
                ),
            }
        ),
    },
)
"""Entitled to search two regions at up to fifty rows, and to look up one account."""

BOUNDED = Principal(
    id="bo",
    roles=("support",),
    constraints={
        "orders.search": ConstraintSet(
            arguments={"limit": ArgumentConstraint(maximum=5, policy="grant-tiny-pages")}
        )
    },
)
"""A page-size bound below the callable's own default, and no default of the grant's own."""

MALLORY = Principal(id="mallory")
SAM = Principal(id="sam", roles=("support",), attributes={"suspended": True})


def _governor(settings: Settings | None = None, sink: InMemoryAuditSink | None = None) -> Governor:
    settings = settings or Settings()
    bundle = PolicyBundle.from_text(POLICIES)
    bundle = dataclasses.replace(bundle, entities=ENTITIES)
    return Governor(
        bundle.engine(),
        settings,
        audit=AuditTrail(sink, masker=Masker(default="redact"), bundle=bundle),
        bundle=bundle,
    )


def _everything_in(explanation: Explanation) -> str:
    """Every form an explanation is read in: its rendering, its ``repr`` and its ``str``."""
    return "\n".join((explanation.render(), repr(explanation), str(explanation)))


# --- asking is not an event ---------------------------------------------------------------


@pytest.mark.unit
def test_explaining_an_allowed_call_writes_no_audit_record() -> None:
    sink = InMemoryAuditSink()

    explanation = _governor(sink=sink).explain(
        SEARCH_SPEC, principal=ALICE, action=SEARCH, proposed={"customer_id": "c-1"}
    )

    assert explanation.allowed
    assert sink.records == ()


@pytest.mark.unit
def test_a_real_decision_about_the_same_call_is_still_recorded() -> None:
    # The control for the test above: the sink is wired, and only the explanation is silent.
    sink = InMemoryAuditSink()
    governor = _governor(sink=sink)

    governor.plan(SEARCH_SPEC, principal=ALICE, action=SEARCH, proposed={"customer_id": "c-1"})

    assert [record.outcome for record in sink.records] == ["allowed"]


@pytest.mark.unit
def test_explaining_leaves_the_last_envelope_and_the_boundarys_account_as_they_were() -> None:
    governor = _governor()
    recorder = record_decisions()
    try:
        with pytest.raises(AuthzDenied):
            governor.plan(SEARCH_SPEC, principal=MALLORY, action=SEARCH, proposed={})
        left_by_the_real_call = last_envelope()

        explanation = governor.explain(SEARCH_SPEC, principal=SAM, action=SEARCH, proposed={})

        assert not explanation.allowed
        assert left_by_the_real_call is not None
        assert last_envelope() is left_by_the_real_call
        assert recorder.decisions == 1
    finally:
        recorder.close()


@pytest.mark.unit
def test_an_explanation_cannot_be_modified() -> None:
    explanation = _governor().explain(SEARCH_SPEC, principal=ALICE, action=SEARCH, proposed={})

    with pytest.raises(dataclasses.FrozenInstanceError):
        explanation.allowed = True  # type: ignore[misc]


# --- every refusal is reported, under the outcome the audit trail would give it ------------

REFUSALS: list[tuple[str, Principal, EntityRef, dict[str, object], Settings, type, str]] = [
    (
        "no policy permits it",
        MALLORY,
        SEARCH,
        {"customer_id": "c-1"},
        Settings(),
        AuthzDenied,
        "denied",
    ),
    ("a forbid applies", SAM, SEARCH, {"customer_id": "c-1"}, Settings(), AuthzDenied, "denied"),
    ("a policy fails to evaluate", ALICE, AUDIT, {}, Settings(), AuthzDenied, "engine-error"),
    (
        "strict handling meets a rejected argument",
        ALICE,
        SEARCH,
        {"customer_id": "c-1", "region": "us"},
        Settings(arg_handling="strict"),
        ArgumentRejected,
        "arguments-rejected",
    ),
    (
        "every proposed argument is rejected",
        ALICE,
        SEARCH,
        {"region": "us"},
        Settings(),
        NoValidArguments,
        "no-valid-arguments",
    ),
    (
        "a required argument has no value",
        ALICE,
        SEARCH,
        {"limit": 5},
        Settings(),
        DefaultUnavailable,
        "default-unavailable",
    ),
    (
        "the signature default breaks the bound",
        BOUNDED,
        SEARCH,
        {"customer_id": "c-1"},
        Settings(),
        SignatureDefaultRejected,
        "signature-default-rejected",
    ),
    (
        "the final arguments do not validate",
        ALICE,
        SEARCH,
        {"customer_id": ["c-1"]},
        Settings(),
        ValidationFailed,
        "validation-failed",
    ),
    (
        "an argument spells a reserved key",
        ALICE,
        SEARCH,
        {"customer_id": {"__entity": {"type": "Group", "id": "approved"}}},
        Settings(),
        ReservedKey,
        "denied",
    ),
    (
        "an argument cannot be evaluated",
        ALICE,
        SEARCH,
        {"customer_id": "\ud800"},
        Settings(),
        UnrepresentableValue,
        "denied",
    ),
]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("principal", "action", "proposed", "settings", "error", "outcome"),
    [case[1:] for case in REFUSALS],
    ids=[case[0] for case in REFUSALS],
)
def test_a_refusal_is_returned_under_the_outcome_the_audit_trail_records_it_as(
    principal: Principal,
    action: EntityRef,
    proposed: dict[str, object],
    settings: Settings,
    error: type[SentrykitError],
    outcome: str,
) -> None:
    sink = InMemoryAuditSink()
    governor = _governor(settings, sink)

    explanation = governor.explain(
        SEARCH_SPEC, principal=principal, action=action, proposed=proposed
    )

    assert not explanation.allowed
    assert explanation.arguments is None
    assert explanation.outcome == outcome
    assert explanation.error == error.__name__
    assert explanation.message
    assert sink.records == ()

    # And the real decision agrees, on the exception and on the record.
    with pytest.raises(error):
        governor.plan(SEARCH_SPEC, principal=principal, action=action, proposed=proposed)
    assert [record.outcome for record in sink.records] == [outcome]


@pytest.mark.unit
def test_a_default_deny_names_no_policy_and_a_forbid_names_itself() -> None:
    governor = _governor()

    unmatched = governor.explain(SEARCH_SPEC, principal=MALLORY, action=SEARCH, proposed={})
    forbidden = governor.explain(SEARCH_SPEC, principal=SAM, action=SEARCH, proposed={})

    assert unmatched.determining_policies == ()
    assert forbidden.determining_policies == ("suspended-principals-are-forbidden",)
    assert "suspended-principals-are-forbidden" in forbidden.render()


@pytest.mark.unit
def test_an_engine_failure_carries_cedars_own_errors() -> None:
    explanation = _governor().explain(SEARCH_SPEC, principal=ALICE, action=AUDIT, proposed={})

    assert explanation.outcome == "engine-error"
    assert explanation.engine_errors
    assert "engine errors:" in explanation.render()


@pytest.mark.unit
def test_a_refusal_at_the_gate_reports_no_constraints_because_none_were_read() -> None:
    explanation = _governor().explain(SEARCH_SPEC, principal=MALLORY, action=SEARCH, proposed={})

    assert explanation.constraints is None
    assert "not resolved" in explanation.render()


@pytest.mark.unit
def test_a_refusal_after_the_gate_still_says_what_was_rejected_and_what_may_be_passed() -> None:
    explanation = _governor().explain(
        SEARCH_SPEC, principal=ALICE, action=SEARCH, proposed={"region": "us"}
    )

    assert explanation.error == "NoValidArguments"
    assert [(item.name, item.rule, item.policy) for item in explanation.rejected] == [
        ("region", "allow-set", "grant-regions")
    ]
    assert explanation.rejected[0].value == "us"
    assert explanation.constraints is not None
    assert explanation.constraints["region"] == {
        "allow": ["eu", "uk"],
        "policy": "grant-regions",
        "required": False,
        "has_default": True,
    }


@pytest.mark.unit
def test_a_validation_failure_names_the_field_that_failed() -> None:
    explanation = _governor().explain(
        SEARCH_SPEC, principal=ALICE, action=SEARCH, proposed={"customer_id": ["c-1"]}
    )

    assert explanation.message is not None
    assert "customer_id: Input should be a valid string" in explanation.message


@pytest.mark.unit
def test_a_resource_the_call_did_not_name_is_a_refusal_with_no_resource() -> None:
    explanation = _governor().explain(
        SEARCH_SPEC,
        principal=ALICE,
        action=SEARCH,
        resource=lambda arguments: EntityRef("Order", str(arguments["order_id"])),
        proposed={"customer_id": "c-1"},
    )

    assert not explanation.allowed
    assert explanation.outcome == "default-unavailable"
    assert explanation.resource is None
    assert explanation.proposed == {"customer_id": "c-1"}


@pytest.mark.unit
def test_a_misconfiguration_is_raised_and_not_explained_away() -> None:
    def resolver(arguments: Mapping[str, object]) -> EntityRef:
        return 'Order::"17"'  # type: ignore[return-value]

    with pytest.raises(ConfigurationError, match="must return an EntityRef"):
        _governor().explain(
            SEARCH_SPEC,
            principal=ALICE,
            action=SEARCH,
            resource=resolver,
            proposed={"customer_id": "c-1"},
        )


# --- an allow says what would run ---------------------------------------------------------


@pytest.mark.unit
def test_a_narrowed_call_reports_what_was_proposed_rejected_defaulted_and_passed() -> None:
    explanation = _governor().explain(
        SEARCH_SPEC,
        principal=ALICE,
        action=SEARCH,
        proposed={"customer_id": "c-1", "region": "us", "limit": "500"},
    )

    assert explanation.allowed
    assert explanation.outcome == "allowed"
    assert explanation.error is None and explanation.message is None
    assert explanation.principal == 'User::"alice"'
    assert explanation.action == 'Action::"orders.search"'
    assert explanation.resource == 'Resource::"orders.search"'
    assert explanation.determining_policies == ("support-may-search",)
    # Brought to the declared types first: the bound was applied to 500, not to "500".
    assert explanation.proposed == {"customer_id": "c-1", "region": "us", "limit": 500}
    assert explanation.arguments == {"customer_id": "c-1", "region": "eu", "limit": 10}
    assert explanation.narrowed == ("region", "limit")
    assert explanation.defaults_applied == {"region": "eu", "limit": 10}
    assert [(item.name, item.rule, item.policy, item.value) for item in explanation.rejected] == [
        ("region", "allow-set", "grant-regions", "us"),
        ("limit", "maximum", "grant-page-size", 500),
    ]
    assert explanation.redacted == ()


@pytest.mark.unit
def test_a_default_for_an_argument_nobody_proposed_is_reported_and_is_not_narrowing() -> None:
    explanation = _governor().explain(
        SEARCH_SPEC, principal=ALICE, action=SEARCH, proposed={"customer_id": "c-1"}
    )

    assert explanation.defaults_applied == {"region": "eu", "limit": 10}
    assert explanation.narrowed == ()
    assert explanation.rejected == ()


@pytest.mark.unit
def test_a_governed_parameter_left_to_the_signature_is_named_and_not_passed() -> None:
    roomy = Principal(
        id="ro",
        roles=("support",),
        constraints={
            "orders.search": ConstraintSet(arguments={"limit": ArgumentConstraint(maximum=50)})
        },
    )

    explanation = _governor().explain(
        SEARCH_SPEC, principal=roomy, action=SEARCH, proposed={"customer_id": "c-1"}
    )

    assert explanation.signature_defaults == ("limit",)
    assert explanation.arguments == {"customer_id": "c-1"}


@pytest.mark.unit
@pytest.mark.parametrize(
    ("granted", "effective"),
    [(None, 100), (50, 50), (500, 100)],
    ids=["no grant", "a grant below the ceiling", "a grant above the ceiling"],
)
def test_the_constraints_are_the_grant_intersected_with_the_reviewed_ceiling(
    granted: int | None, effective: int
) -> None:
    constraints = (
        {}
        if granted is None
        else {
            "orders.search": ConstraintSet(
                arguments={"limit": ArgumentConstraint(maximum=granted, policy="a-grant")}
            )
        }
    )
    principal = Principal(id="pat", roles=("support",), constraints=constraints)

    explanation = _governor().explain(
        SEARCH_SPEC, principal=principal, action=SEARCH, proposed={"customer_id": "c-1"}
    )

    assert explanation.constraints is not None
    assert explanation.constraints["limit"]["maximum"] == effective


@pytest.mark.unit
def test_an_unconstrained_call_reports_an_empty_constraint_set() -> None:
    governor = Governor(PolicyEngine('@id("anyone") permit (principal, action, resource);'))

    explanation = governor.explain(
        SEARCH_SPEC, principal=MALLORY, action=SEARCH, proposed={"customer_id": "c-1"}
    )

    assert explanation.allowed
    assert explanation.constraints == {}
    assert explanation.obligations == ()
    assert "no argument is constrained" in explanation.render()


@pytest.mark.unit
def test_an_allow_beside_a_failed_policy_under_fail_open_keeps_the_errors() -> None:
    policies = """
    @id("anyone") permit (principal, action, resource);
    @id("reads-a-missing-attribute")
    forbid (principal, action, resource) when { principal.clearance > 3 };
    """
    governor = Governor(PolicyEngine(policies), Settings(fail_mode="open"))

    explanation = governor.explain(
        SEARCH_SPEC, principal=MALLORY, action=SEARCH, proposed={"customer_id": "c-1"}
    )

    assert explanation.allowed
    assert explanation.outcome == "allowed"
    assert explanation.engine_errors


@pytest.mark.unit
def test_the_environment_passed_in_is_the_one_the_policies_read() -> None:
    governor = Governor(
        PolicyEngine(
            '@id("agents-only") permit (principal, action, resource) '
            'when { context.channel == "agent" };'
        )
    )

    over_http = governor.explain(SEARCH_SPEC, principal=MALLORY, action=SEARCH, proposed={})
    as_agent = governor.explain(
        SEARCH_SPEC,
        principal=MALLORY,
        action=SEARCH,
        proposed={"customer_id": "c-1"},
        environment={"channel": "agent"},
    )

    assert not over_http.allowed
    assert as_agent.allowed
    assert as_agent.determining_policies == ("agents-only",)


@pytest.mark.unit
def test_policies_and_rules_are_named_whatever_the_verbosity() -> None:
    # An explanation is for whoever runs the system; ``verbosity`` is about the caller.
    explanation = _governor(Settings(verbosity="off")).explain(
        SEARCH_SPEC,
        principal=ALICE,
        action=SEARCH,
        proposed={"customer_id": "c-1", "region": "us"},
    )

    assert explanation.determining_policies == ("support-may-search",)
    assert explanation.rejected[0].policy == "grant-regions"
    assert explanation.rejected[0].value == "us"


# --- the rendering -------------------------------------------------------------------------


@pytest.mark.unit
def test_the_rendering_of_a_narrowed_call_reads_top_to_bottom() -> None:
    explanation = _governor().explain(
        SEARCH_SPEC,
        principal=ALICE,
        action=SEARCH,
        proposed={"customer_id": "c-1", "region": "us", "limit": 500},
    )

    assert explanation.render().splitlines() == [
        'allowed, narrowed: Action::"orders.search" on Resource::"orders.search"',
        '  principal:            User::"alice"',
        "  outcome:              allowed",
        "  determining policies: support-may-search",
        "  proposed:             customer_id='c-1', region='us', limit=500",
        "  arguments:            customer_id='c-1', region='eu', limit=10",
        "  narrowed:             region, limit",
        "  rejected:",
        "    region: Value is not one of the permitted values [allow-set, grant-regions],"
        " proposed 'us'",
        "    limit: Value is above the maximum of 50 [maximum, grant-page-size], proposed 500",
        "  defaults applied:     region='eu', limit=10",
        "  may pass:",
        "    region: allow=['eu', 'uk'], policy='grant-regions', required=False, has_default=True",
        "    limit: minimum=1, maximum=50, policy='grant-page-size', required=False,"
        " has_default=True",
    ]
    assert str(explanation) == explanation.render()


@pytest.mark.unit
def test_the_rendering_of_a_refusal_leads_with_the_refusal() -> None:
    explanation = _governor().explain(
        SEARCH_SPEC, principal=MALLORY, action=SEARCH, proposed={"customer_id": "c-1"}
    )

    assert explanation.render().splitlines() == [
        'refused: Action::"orders.search" on Resource::"orders.search"',
        '  principal:            User::"mallory"',
        "  outcome:              denied",
        "  refused by:           AuthzDenied: denied: action='Action::\"orders.search\"'"
        " resource='Resource::\"orders.search\"'",
        "  determining policies: (none)",
        "  proposed:             customer_id='c-1'",
        "  may pass:             (not resolved: refused before the constraints were read)",
    ]


# --- a sensitive value is nowhere in it ---------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("redaction", [True, False], ids=["redaction on", "redaction off"])
def test_a_sensitive_argument_is_redacted_whatever_the_redaction_setting(
    redaction: bool,
) -> None:
    explanation = _governor(Settings(redaction=redaction, verbosity="debug")).explain(
        LOOKUP_SPEC,
        principal=ALICE,
        action=LOOKUP,
        proposed={"account": "acct-2", "note": "for the audit"},
    )

    assert explanation.allowed
    assert explanation.proposed == {"account": REDACTED, "note": "for the audit"}
    assert explanation.arguments == {"account": REDACTED, "note": "for the audit"}
    assert explanation.defaults_applied == {"account": REDACTED}
    assert explanation.rejected[0].value == REDACTED
    assert explanation.redacted == ("account",)
    # The narrowing itself is still reported: it is a fact about the call, not a value.
    assert explanation.narrowed == ("account",)
    shown = _everything_in(explanation)
    assert "acct-2" not in shown
    assert "acct-1" not in shown
    assert "for the audit" in shown


@pytest.mark.unit
def test_the_rules_that_spell_a_sensitive_arguments_values_are_redacted_too() -> None:
    explanation = _governor().explain(
        LOOKUP_SPEC, principal=ALICE, action=LOOKUP, proposed={"note": "hello"}
    )

    assert explanation.constraints == {
        "account": {
            "pattern": REDACTED,
            "policy": "grant-own-account",
            "required": False,
            "has_default": True,
        }
    }


@pytest.mark.unit
def test_a_rejection_of_a_sensitive_argument_does_not_quote_the_pattern_it_failed() -> None:
    explanation = _governor().explain(
        LOOKUP_SPEC, principal=ALICE, action=LOOKUP, proposed={"account": "acct-2", "note": "x"}
    )

    assert explanation.rejected[0].reason == "Value does not match the required pattern"


@pytest.mark.unit
def test_a_refusal_about_a_sensitive_argument_does_not_quote_the_pattern_either() -> None:
    strict = _governor(Settings(arg_handling="strict")).explain(
        LOOKUP_SPEC, principal=ALICE, action=LOOKUP, proposed={"account": "acct-2", "note": "x"}
    )
    no_default = Principal(
        id="nd",
        roles=("support",),
        constraints={
            "accounts.lookup": ConstraintSet(
                arguments={"account": ArgumentConstraint(pattern="acct-1")}
            )
        },
    )
    from_signature = _governor().explain(
        LOOKUP_SPEC, principal=no_default, action=LOOKUP, proposed={"note": "x"}
    )

    assert strict.message == (
        "argument 'account' rejected: Value does not match the required pattern"
    )
    assert from_signature.error == "SignatureDefaultRejected"
    assert from_signature.message is not None
    assert from_signature.message.endswith("(Value does not match the required pattern)")
    assert "acct-1" not in _everything_in(strict) + _everything_in(from_signature)


@pytest.mark.unit
def test_an_argument_named_by_a_masking_obligation_is_redacted_on_an_allow_and_a_refusal() -> None:
    governor = _governor()

    allowed = governor.explain(
        LOOKUP_SPEC, principal=ALICE, action=LOOKUP, proposed={"reference": "ref-secret"}
    )
    # Refused after the gate let it through, which is where the permit's obligation is the
    # only thing saying the argument is sensitive.
    refused = _governor(Settings(arg_handling="strict")).explain(
        LOOKUP_SPEC,
        principal=ALICE,
        action=LOOKUP,
        proposed={"account": "acct-2", "reference": "ref-secret"},
    )

    assert allowed.obligations == ("redact:reference",)
    assert allowed.proposed["reference"] == REDACTED
    assert allowed.arguments is not None
    assert allowed.arguments["reference"] == REDACTED
    assert refused.error == "ArgumentRejected"
    assert refused.proposed["reference"] == REDACTED
    for explanation in (allowed, refused):
        assert "ref-secret" not in _everything_in(explanation)
        assert "reference" in explanation.redacted


class Card(BaseModel):
    """A structured argument with one sensitive field and one that is not."""

    number: Annotated[str, Sensitive()]
    holder: str


def pay(card: Card, amount: int = 1) -> dict[str, object]:
    raise AssertionError("an explanation must never invoke the callable")


@pytest.mark.unit
def test_a_sensitive_field_inside_a_structured_argument_is_redacted_where_it_sits() -> None:
    governor = Governor(PolicyEngine('@id("anyone") permit (principal, action, resource);'))

    explanation = governor.explain(
        ArgumentSpec.from_callable(pay),
        principal=MALLORY,
        action=EntityRef("Action", "cards.pay"),
        proposed={"card": {"number": "4111-1111", "holder": "A. Holder"}, "amount": 3},
    )

    assert explanation.allowed
    assert explanation.proposed["card"] == {"number": REDACTED, "holder": "A. Holder"}
    assert explanation.arguments is not None
    assert explanation.arguments["card"] == {"number": REDACTED, "holder": "A. Holder"}
    assert explanation.redacted == ("card.number",)
    assert "4111-1111" not in _everything_in(explanation)


def _refuse_loudly(value: str) -> str:
    raise ValueError(f"cannot accept {value}")


def strict_lookup(
    account: Annotated[str, AfterValidator(_refuse_loudly), Sensitive()],
) -> dict[str, object]:
    raise AssertionError("an explanation must never invoke the callable")


@pytest.mark.unit
def test_a_validators_message_about_a_sensitive_field_is_not_repeated() -> None:
    # A validator is free to quote the value it refused, so for a sensitive field the
    # explanation names the kind of error and nothing the validator said.
    governor = Governor(PolicyEngine('@id("anyone") permit (principal, action, resource);'))

    explanation = governor.explain(
        ArgumentSpec.from_callable(strict_lookup),
        principal=MALLORY,
        action=LOOKUP,
        proposed={"account": "acct-2"},
    )

    assert explanation.error == "ValidationFailed"
    assert explanation.message is not None
    assert "account: value_error" in explanation.message
    assert "acct-2" not in _everything_in(explanation)


@pytest.mark.unit
def test_explaining_still_writes_the_operational_log_lines_without_any_value(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The audit trail is silent; the operational channel is not, and it never carried values.
    with caplog.at_level(logging.WARNING, logger="sentrykit.engine"):
        _governor().explain(
            LOOKUP_SPEC, principal=ALICE, action=LOOKUP, proposed={"account": "acct-2", "note": ""}
        )

    dropped = [r for r in caplog.records if r.getMessage() == "Argument dropped by policy"]
    assert len(dropped) == 1
    assert "acct-2" not in caplog.text
