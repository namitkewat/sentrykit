"""Channel: an action offered to a person at the web interface and closed to an agent.

The channel values used here are the ones sentrykit's own boundaries establish, and the first
test pins that list so this file cannot drift into testing a value nothing ever sends: the web
adapters establish ``http``, the agent adapters establish ``agent``, the admin command line
establishes ``cli``, and the engine fills in ``internal`` when no boundary established one.

That last one is why "no channel" is not a way around the pattern: a call made with nothing
established is an ``internal`` call, and a resource that does not list ``internal`` refuses it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, get_args

import pytest
from freezegun import freeze_time

from sentrykit.cedar import CedarRequest, Entity, EntityRef
from sentrykit.cli import CHANNEL as CLI_CHANNEL
from sentrykit.context import Channel, Principal, establish
from sentrykit.decorator import protect
from sentrykit.errors import AuthzDenied
from sentrykit.policy import load_pack

if TYPE_CHECKING:  # pragma: no cover - annotations only; pytest supplies the fixtures
    from conftest import AuditLog, Install

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
"""The instant the delegation scenario is frozen at."""

SUPPORT = EntityRef("Role", "support")
ANA = EntityRef("User", "ana")
EXPORT = EntityRef("Action", "orders.export")

WORLD = (
    Entity(SUPPORT),
    Entity(EntityRef("Resource", "export"), {"required_role": SUPPORT, "channels": ["http"]}),
    Entity(EntityRef("Resource", "search"), {"required_role": SUPPORT}),
    Entity(
        EntityRef("Resource", "batch"),
        {"required_role": SUPPORT, "channels": ["internal", "cli"]},
    ),
    Entity(EntityRef("Resource", "sealed"), {"required_role": SUPPORT, "channels": []}),
)
"""A web-only action, one that lists no channels, one for back-office callers only, and one
whose list is empty."""

AGENT_OF_SUPPORT = Principal(id="ana", roles=("support",))


@protect(action='Action::"orders.export"', resource='Resource::"export"')
def export_orders() -> dict[str, object]:
    """Available at the web interface, and nowhere else."""
    return {"rows": 3}


@protect(action='Action::"orders.search"', resource='Resource::"search"')
def search_orders() -> dict[str, object]:
    """Declares no channels, so every channel may reach it."""
    return {"rows": 1}


@protect(action='Action::"orders.reindex"', resource='Resource::"batch"')
def reindex_orders() -> dict[str, object]:
    """For in-process and command-line callers."""
    return {"reindexed": True}


@protect(action='Action::"orders.seal"', resource='Resource::"sealed"')
def seal_orders() -> dict[str, object]:
    """Lists no channel at all."""
    return {"sealed": True}


@pytest.mark.scenario
def test_the_channels_in_this_file_are_the_ones_the_boundaries_establish() -> None:
    assert set(get_args(Channel)) == {"http", "agent", "internal"}
    assert CLI_CHANNEL == "cli"


@pytest.mark.scenario
def test_a_listed_channel_is_permitted(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with establish(AGENT_OF_SUPPORT, channel="http"):
        export_orders()

    assert log.determining() == ("rbac-required-role",)
    assert log.records[0].channel == "http"
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_an_agent_is_forbidden_an_action_offered_only_to_the_web(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    # The same principal, the same role, the same action. Only the channel differs.
    with establish(AGENT_OF_SUPPORT, channel="agent"), pytest.raises(AuthzDenied) as refusal:
        export_orders()

    assert refusal.value.determining_policies == ["channel-not-permitted-forbidden"]
    assert log.determining() == ("channel-not-permitted-forbidden",)
    assert log.records[0].channel == "agent"
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
@pytest.mark.parametrize("channel", ["http", "agent", "internal", "cli"])
def test_a_resource_that_lists_no_channels_is_untouched(
    govern: Install, log: AuditLog, channel: str
) -> None:
    govern(*WORLD)

    with establish(AGENT_OF_SUPPORT, channel=channel):
        search_orders()

    assert log.determining() == ("rbac-required-role",)
    assert log.outcomes == [("decision", "allowed")]


@pytest.mark.scenario
def test_establishing_no_channel_is_an_internal_call_not_a_way_around(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    # Nothing established a channel, so the engine fills in `internal` -- which the web-only
    # action does not list.
    with establish(AGENT_OF_SUPPORT), pytest.raises(AuthzDenied) as refusal:
        export_orders()

    assert refusal.value.determining_policies == ["channel-not-permitted-forbidden"]
    assert log.records[0].channel == "internal"
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
@pytest.mark.parametrize(
    ("channel", "permitted"),
    [(None, True), ("cli", True), ("http", False), ("agent", False)],
    ids=["internal", "cli", "http", "agent"],
)
def test_a_back_office_action_is_closed_to_both_public_channels(
    govern: Install, log: AuditLog, channel: str | None, permitted: bool
) -> None:
    govern(*WORLD)
    established = {} if channel is None else {"channel": channel}

    with establish(AGENT_OF_SUPPORT, **established):
        if permitted:
            reindex_orders()
        else:
            with pytest.raises(AuthzDenied) as refusal:
                reindex_orders()
            assert refusal.value.determining_policies == ["channel-not-permitted-forbidden"]

    assert log.outcomes == [("decision", "allowed" if permitted else "denied")]


@pytest.mark.scenario
@pytest.mark.parametrize("channel", ["http", "agent", "internal", "cli"])
def test_an_empty_list_closes_the_resource_to_every_channel(
    govern: Install, log: AuditLog, channel: str
) -> None:
    govern(*WORLD)

    with establish(AGENT_OF_SUPPORT, channel=channel), pytest.raises(AuthzDenied) as refusal:
        seal_orders()

    assert refusal.value.determining_policies == ["channel-not-permitted-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_a_request_that_carries_no_channel_is_forbidden() -> None:
    # The engine always supplies a channel, so this edge is only reachable below it: the pack
    # is asked directly, with a context that has none.
    engine = load_pack().engine().with_entities([*WORLD, Entity(ANA, {}, (SUPPORT,))])

    decision = engine.evaluate(
        CedarRequest(
            principal=ANA,
            action=EXPORT,
            resource=EntityRef("Resource", "export"),
            context={"now": NOW},
        )
    )

    assert not decision.allowed
    assert decision.determining_policies == ("channel-not-permitted-forbidden",)
    assert decision.errors == ()


# --- composed with delegation --------------------------------------------------------------


def delegated_agent() -> Principal:
    """Build an agent acting for Ana, in the role, scoped to exactly the export action."""
    return Principal(
        id="agent-7",
        roles=("support",),
        attributes={
            "delegated_by": ANA,
            "delegated_actions": [EXPORT],
            "delegation_expires": datetime(2026, 6, 1, 18, 0, tzinfo=UTC),
        },
    )


@pytest.mark.scenario
def test_a_delegation_that_covers_the_action_does_not_open_a_closed_channel(
    govern: Install, log: AuditLog
) -> None:
    govern(*WORLD)

    # In scope, declared and unexpired: the delegation permits this, and so does the agent's
    # role. Ana may export from the web interface; her agent, on the agent channel, may not.
    with (
        freeze_time(NOW),
        establish(delegated_agent(), channel="agent", on_behalf_of=ANA),
        pytest.raises(AuthzDenied) as refusal,
    ):
        export_orders()

    assert refusal.value.determining_policies == ["channel-not-permitted-forbidden"]
    assert log.outcomes == [("decision", "denied")]


@pytest.mark.scenario
def test_the_same_delegation_proceeds_on_a_listed_channel(govern: Install, log: AuditLog) -> None:
    govern(*WORLD)

    with freeze_time(NOW), establish(delegated_agent(), channel="http", on_behalf_of=ANA):
        export_orders()

    assert sorted(log.determining()) == ["delegation-on-behalf-of", "rbac-required-role"]
    assert log.outcomes == [("decision", "allowed")]
