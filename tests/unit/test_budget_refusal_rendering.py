"""How a refusal over a budget is rendered for the caller, at each verbosity.

Built from the exception alone, as every refusal body is, so this needs no framework: the
status, the body and the one header are worked out in ``sentrykit.integrations.base`` and a
web adapter only puts them on its own response type.

What the caller is told is deliberately narrow. When to come back, always. What they may
spend, from ``verbose``. Which reviewed policy says so, only at ``debug`` — the rule a
denial's determining policies already follow. And how much has been spent, never: for a
shared budget that is other callers' activity, and the error does not carry it at all.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sentrykit.cedar import Entity, EntityRef
from sentrykit.config import Settings, configure, override_action
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.engine import install
from sentrykit.errors import AuthzDenied, BudgetExceeded, SentrykitError
from sentrykit.integrations.base import (
    RETRY_AFTER_HEADER,
    STATUS_BY_ERROR,
    STATUS_PHRASES,
    error_envelope,
    error_headers,
    error_payload,
    reason_for,
    status_for,
)
from sentrykit.stores.memory import InMemoryCounterStore

pytestmark = pytest.mark.unit

ACTION = 'Action::"refunds.issue"'
RESOURCE = 'Resource::"refunds.issue"'


def exceeded(**overrides: object) -> BudgetExceeded:
    """A refusal over one sum budget, with twelve hours left in its window."""
    budgets = [
        {
            "policy": "refunds-daily",
            "limit": "500",
            "per": 86400,
            "scope": "principal",
            "of": "amount",
        }
    ]
    return BudgetExceeded(ACTION, RESOURCE, 43200, budgets, **overrides)  # type: ignore[arg-type]


def test_the_error_says_what_was_refused_and_when_and_not_which_policy() -> None:
    error = exceeded()

    assert isinstance(error, SentrykitError)
    assert not isinstance(error, AuthzDenied), (
        "permitted and over budget is not a denial at the gate"
    )
    assert str(error) == (
        f"budget exceeded: action={ACTION!r} resource={RESOURCE!r}; "
        "the window resets in 43200 second(s)"
    )
    assert "refunds-daily" not in str(error)
    assert error.retry_after_seconds == 43200
    assert error.budgets[0]["policy"] == "refunds-daily"


def test_a_refusal_over_a_budget_is_a_429() -> None:
    assert status_for(exceeded()) == 429
    assert STATUS_BY_ERROR[BudgetExceeded] == 429
    assert STATUS_PHRASES[429] == "Too Many Requests"


def test_a_subclass_of_the_error_keeps_its_status() -> None:
    class TenantBudgetExceeded(BudgetExceeded):
        pass

    assert status_for(TenantBudgetExceeded(ACTION, RESOURCE, 5)) == 429


def test_the_reason_says_when_the_window_resets_and_nothing_about_usage() -> None:
    assert reason_for(exceeded()) == (
        f"The budget for action {ACTION} is spent for now; it resets in 43200 second(s)."
    )


def test_at_summary_the_caller_learns_when_to_retry_and_no_limit_and_no_policy() -> None:
    assert error_envelope(exceeded(), verbosity="summary") == {
        "decision": "deny",
        "reason": reason_for(exceeded()),
        "action": ACTION,
        "resource": RESOURCE,
        "retry_after_seconds": 43200,
    }


def test_at_verbose_the_caller_also_learns_the_limit_and_still_not_the_policy() -> None:
    envelope = error_envelope(exceeded(), verbosity="verbose")

    assert envelope is not None
    assert envelope["budgets"] == [
        {"limit": "500", "per": 86400, "scope": "principal", "of": "amount"}
    ]
    assert "refunds-daily" not in repr(envelope)


def test_at_debug_the_declaring_policy_is_named() -> None:
    envelope = error_envelope(exceeded(), verbosity="debug")

    assert envelope is not None
    assert envelope["budgets"] == [
        {
            "policy": "refunds-daily",
            "limit": "500",
            "per": 86400,
            "scope": "principal",
            "of": "amount",
        }
    ]


def test_at_off_there_is_no_envelope_and_the_body_is_the_status_phrase() -> None:
    assert error_envelope(exceeded(), verbosity="off") is None
    assert error_payload(exceeded(), settings=Settings(verbosity="off")) == {
        "detail": "Too Many Requests"
    }


@pytest.mark.parametrize("verbosity", ["summary", "verbose", "debug"])
def test_usage_appears_at_no_verbosity(verbosity: str) -> None:
    body = error_payload(exceeded(), settings=Settings(verbosity=verbosity))  # type: ignore[arg-type]

    assert body["error"] == "BudgetExceeded"
    assert "used" not in repr(body)
    assert "remaining" not in repr(body)


def test_the_retry_after_header_carries_the_wait_in_whole_seconds() -> None:
    assert RETRY_AFTER_HEADER == "Retry-After"
    assert error_headers(exceeded()) == {"Retry-After": "43200"}
    assert error_headers(BudgetExceeded(ACTION, RESOURCE, 0)) == {"Retry-After": "1"}


def test_no_other_refusal_carries_a_header() -> None:
    assert error_headers(AuthzDenied(ACTION, RESOURCE, [])) == {}
    assert error_headers(ValueError("nothing to do with it")) == {}


def test_with_reporting_off_the_caller_is_told_the_status_and_nothing_else() -> None:
    assert error_headers(exceeded(), settings=Settings(verbosity="off")) == {}

    stamped = exceeded()
    stamped.verbosity = "off"
    assert error_headers(stamped) == {}

    override_action("refunds.issue", verbosity="off")
    assert error_headers(exceeded()) == {}


# --- through the engine: what the raised error carries -----------------------------------

POLICIES = """
@id("everyone-hourly")
@budget("{\\"limit\\": 1, \\"per\\": \\"hour\\", \\"scope\\": \\"everyone\\"}")
permit (principal, action == Action::"refunds.issue", resource);
"""

NOON = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


@protect(action="refunds.issue")
def issue_refund(amount: int = 1) -> dict[str, object]:
    return {"amount": amount}


def test_the_raised_error_carries_the_verbosity_its_decision_ran_under() -> None:
    configure(verbosity="debug")
    install(
        POLICIES, entities=[Entity(EntityRef("Role", "support"))], counters=InMemoryCounterStore()
    )

    with establish(Principal(id="alice"), now=NOON):
        issue_refund()
    with establish(Principal(id="bob"), now=NOON), pytest.raises(BudgetExceeded) as refused:
        issue_refund()

    error = refused.value
    assert error.verbosity == "debug"
    assert error.retry_after_seconds == 3600
    assert error.budgets == [
        {"policy": "everyone-hourly", "limit": "1", "per": 3600, "scope": "everyone"}
    ]
    body = error_payload(error)
    # Bob is told the budget is spent. He is not told that it was alice who spent it, or
    # how much of it there was: nothing about usage is on the error to be rendered.
    assert "alice" not in repr(body)
    assert not hasattr(error, "used")
    assert body["_authz"]["retry_after_seconds"] == 3600  # type: ignore[index]
