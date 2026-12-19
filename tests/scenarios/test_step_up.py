"""Step-up authentication: how recently, and how strongly, the caller proved who they are.

``auth_time`` and ``acr`` are established here the way a host establishes them — in the
request environment, by the boundary — because that is the whole of the pattern's trust
model: the values are only worth what their source is, and a caller never supplies them.

Two edges in this file are about the policy *failing to evaluate*, which for a forbid is the
dangerous direction: Cedar skips a policy that errors, and a skipped forbid forbids nothing.

* **Overflow cannot happen.** ``now - auth_time`` overflows a Cedar ``Long`` for a
  sufficiently negative ``auth_time``, so the policy checks that ``auth_time`` lies between
  zero and ``now`` before it subtracts. The scenario feeds it the most negative ``Long`` and
  asserts an ordinary refusal *by the forbid*, with no engine error on the record.
* **A mistyped value is an engine failure, and refuses.** Cedar has no test for "is a number",
  so an ``auth_time`` that arrives as text cannot be guarded against inside the policy. The
  governor treats a policy that failed to evaluate as a failure of the decision and refuses
  under its default fail mode; the scenario pins that the refusal is recorded as such.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from freezegun import freeze_time

from sentrykit.cedar import CedarRequest, Entity, EntityRef
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.errors import AuthzDenied
from sentrykit.policy import load_pack

if TYPE_CHECKING:  # pragma: no cover - annotations only; pytest supplies the fixtures
    from conftest import AuditLog, Install

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
"""The instant every scenario in this module is decided at."""

MAX_AGE = 300
"""Five minutes: how old an authentication the payout resource accepts, in seconds."""

MOST_NEGATIVE_LONG = -(2**63)
"""The smallest value a Cedar ``Long`` holds — the one that makes ``now - auth_time`` overflow."""

FINANCE = EntityRef("Role", "finance")
PAYOUTS = EntityRef("Resource", "payouts")
LEDGER = EntityRef("Resource", "ledger")
SIGNING = EntityRef("Resource", "signing-key")

WORLD = (
    Entity(FINANCE),
    Entity(PAYOUTS, {"required_role": FINANCE, "max_auth_age": MAX_AGE}),
    Entity(LEDGER, {"required_role": FINANCE}),
    Entity(SIGNING, {"required_role": FINANCE, "required_acr": "mfa"}),
)
"""A resource that wants a recent login, one that wants a strong one, and one that asks for
neither — all three opened by the same role, so every refusal below is the step-up."""

CLERK = Principal(id="cy", roles=("finance",))


@protect(action='Action::"payouts.send"', resource='Resource::"payouts"')
def send_payout() -> dict[str, object]:
    """Wants an authentication no older than :data:`MAX_AGE` seconds."""
    return {"sent": True}


@protect(action='Action::"ledger.read"', resource='Resource::"ledger"')
def read_ledger() -> dict[str, object]:
    """Asks nothing about how the caller authenticated."""
    return {"rows": 4}


@protect(action='Action::"key.sign"', resource='Resource::"signing-key"')
def sign() -> dict[str, object]:
    """Wants the ``mfa`` authentication context class."""
    return {"signed": True}


def ago(seconds: int) -> datetime:
    """Return the moment ``seconds`` before :data:`NOW`."""
    return NOW - timedelta(seconds=seconds)


# --- how recently --------------------------------------------------------------------------


@pytest.mark.scenario
def test_a_recent_authentication_is_permitted(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with freeze_time(NOW), establish(CLERK, auth_time=ago(60)):
        send_payout()

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_a_stale_authentication_is_forbidden(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with (
        freeze_time(NOW),
        establish(CLERK, auth_time=ago(MAX_AGE + 1)),
        pytest.raises(AuthzDenied) as refusal,
    ):
        send_payout()

    assert refusal.value.determining_policies == ["stale-authentication-forbidden"]
    assert log.determining() == ("stale-authentication-forbidden",)
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_an_authentication_exactly_at_the_limit_is_still_fresh(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    # The boundary itself: `max_auth_age` is the oldest authentication accepted, inclusive.
    with freeze_time(NOW), establish(CLERK, auth_time=ago(MAX_AGE)):
        send_payout()

    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_a_request_that_does_not_say_when_the_caller_authenticated_is_forbidden(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    # No `auth_time` was established. The context cannot show the login is recent, so the
    # call is refused rather than waved through for the lack of a timestamp.
    with freeze_time(NOW), establish(CLERK), pytest.raises(AuthzDenied) as refusal:
        send_payout()

    assert refusal.value.determining_policies == ["stale-authentication-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_a_resource_that_declares_no_maximum_age_is_untouched(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    # The same principal and the same missing `auth_time` as the refusal above. This resource
    # carries no `max_auth_age`, so the pattern has nothing to say.
    with freeze_time(NOW), establish(CLERK):
        read_ledger()

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_an_authentication_dated_in_the_future_is_forbidden(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    # A clock fault or a forgery. Neither is a fresh login, and a negative age must not read
    # as "well inside the limit".
    with (
        freeze_time(NOW),
        establish(CLERK, auth_time=NOW + timedelta(hours=1)),
        pytest.raises(AuthzDenied) as refusal,
    ):
        send_payout()

    assert refusal.value.determining_policies == ["stale-authentication-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
@pytest.mark.parametrize("auth_time", [MOST_NEGATIVE_LONG, -1], ids=["most-negative", "minus-one"])
def test_no_timestamp_can_make_the_age_overflow(
    govern: Install, log: AuditLog, auth_time: int
) -> None:
    govern(*WORLD)

    with (
        freeze_time(NOW),
        establish(CLERK, auth_time=auth_time),
        pytest.raises(AuthzDenied) as refusal,
    ):
        send_payout()

    # Refused *by the forbid*: it evaluated, and said no. An overflow would have been an
    # evaluation error instead -- the policy skipped, and the refusal left to the fail mode.
    assert refusal.value.determining_policies == ["stale-authentication-forbidden"]
    assert log.records[0].engine_errors == ()
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_a_mistyped_authentication_time_refuses_as_an_engine_failure(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    with (
        freeze_time(NOW),
        establish(CLERK, auth_time="a minute ago"),
        pytest.raises(AuthzDenied) as refusal,
    ):
        send_payout()

    # The forbid could not be evaluated, so it is not what refused: the governor refused
    # because the decision failed, and the record says which kind of refusal this was.
    assert refusal.value.engine_errors
    assert log.records[0].engine_errors != ()
    assert log.outcomes == [("decision", "engine-error")]


@pytest.mark.scenario
def test_a_request_with_no_clock_is_forbidden() -> None:
    # The engine always supplies `now`, so this edge is only reachable below it: the pack is
    # asked directly, with an `auth_time` and no clock to measure it against.
    engine = load_pack().engine().with_entities([*WORLD, Entity(CLERK.uid, {}, (FINANCE,))])

    decision = engine.evaluate(
        CedarRequest(
            principal=CLERK.uid,
            action=EntityRef("Action", "payouts.send"),
            resource=PAYOUTS,
            context={"auth_time": ago(60)},
        )
    )

    assert not decision.allowed
    assert decision.determining_policies == ("stale-authentication-forbidden",)
    assert decision.errors == ()


# --- how strongly --------------------------------------------------------------------------


@pytest.mark.scenario
def test_the_required_authentication_class_is_permitted(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with establish(CLERK, acr="mfa"):
        sign()

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
@pytest.mark.parametrize("established", [{"acr": "pwd"}, {}], ids=["another-class", "no-class"])
def test_any_other_authentication_class_is_forbidden(
    govern: Install, log: AuditLog, established: dict[str, object]
) -> None:
    govern(*WORLD)

    with establish(CLERK, **established), pytest.raises(AuthzDenied) as refusal:
        sign()

    assert refusal.value.determining_policies == ["insufficient-authentication-forbidden"]
    assert log.determining() == ("insufficient-authentication-forbidden",)
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_a_resource_that_names_no_authentication_class_is_untouched(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    with establish(CLERK, acr="pwd"):
        read_ledger()

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


# --- composed with an elevation ------------------------------------------------------------


@pytest.mark.scenario
def test_a_just_in_time_elevation_does_not_excuse_a_stale_login(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)
    elevated = Principal(
        id="eli",
        attributes={"elevation_role": FINANCE, "elevation_until": NOW + timedelta(hours=1)},
    )

    # The elevation is live, so its permit fires. The login behind it is an hour old.
    with (
        freeze_time(NOW),
        establish(elevated, auth_time=ago(3600)),
        pytest.raises(AuthzDenied) as refusal,
    ):
        send_payout()

    assert refusal.value.determining_policies == ["stale-authentication-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_the_same_elevation_with_a_fresh_login_is_permitted(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)
    elevated = Principal(
        id="eli",
        attributes={"elevation_role": FINANCE, "elevation_until": NOW + timedelta(hours=1)},
    )

    with freeze_time(NOW), establish(elevated, auth_time=ago(30)):
        send_payout()

    assert log.determining() == ("jit-elevation",)
    assert log.obligations() == ("notify:secops",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_under_fail_open_a_mistyped_authentication_time_switches_the_pattern_off(
    govern: Install, log: AuditLog
) -> None:
    # Pinned as a limit, on purpose. ``fail_mode="open"`` tolerates a policy that fails to
    # evaluate beside a permit that matched cleanly, and a forbid that errors is such a
    # policy: it forbids nothing. The documentation says so for every forbid in the pack. If
    # this ever starts refusing, that statement is stale -- and so much the better.
    from sentrykit.config import override_action

    govern(*WORLD)
    override_action("payouts.send", fail_mode="open")

    with freeze_time(NOW), establish(CLERK, auth_time="a minute ago"):
        result = send_payout()

    assert result["sent"] is True
    assert log.records[0].engine_errors != ()
    assert log.records[0].decision == "allow"
