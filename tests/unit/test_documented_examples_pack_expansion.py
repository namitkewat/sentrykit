"""The tenant, suspension, step-up, approval, channel and starter sections of the policies page.

Documentation that has drifted from the code is worse than none, because a reader trusts it,
copies it, and then debugs the wrong thing. So every example in those sections of
`docs/policies.md` is run here, and every literal the page prints — a policy id, a record
field, a placeholder list, a channel name — is asserted both against the code *and* against
the page's own text. If the page and this file disagree, one of them is a bug.

The page is compared after emphasis is stripped and whitespace collapsed. A phrase that wraps
across a line, or has a ``**`` inside it, is invisible to a plain substring test, and a check
that cannot see what it is checking reports clean.
"""

from __future__ import annotations

import inspect
import re
from pathlib import Path

import pytest

from sentrykit import Entity, EntityRef, Principal, establish, install, protect
from sentrykit.cli import CHANNEL as CLI_CHANNEL
from sentrykit.cli import EXIT_OK, main
from sentrykit.errors import AuthzDenied, ConfigurationError
from sentrykit.integrations.base import BaseContextProvider
from sentrykit.policy import PATTERNS, STARTERS, pack_starter
from sentrykit.stores import InMemoryAuditSink, InMemoryGrantStore
from sentrykit.stores.base import AuditWindow, GrantSpec

PAGE = Path(__file__).resolve().parents[2] / "docs" / "policies.md"

NEW_PATTERNS = ("tenant-isolation", "suspension", "step-up", "approval", "channel")
"""The five patterns whose sections this file pins."""

COUNT_WORDS = {13: "Thirteen"}
"""How the page spells the number of patterns, keyed by the number it has to equal."""


def normalise(text: str) -> str:
    """Strip markdown emphasis and collapse whitespace, so a wrapped phrase still matches."""
    return re.sub(r"\s+", " ", re.sub(r"\*+", "", text)).strip()


@pytest.fixture(scope="module")
def page() -> str:
    """The policies page, normalised for substring checks."""
    return normalise(PAGE.read_text(encoding="utf-8"))


def says(page: str, phrase: str) -> bool:
    """Whether the page carries ``phrase``, on the same normalisation as the page."""
    return normalise(phrase) in page


# --- the pattern table --------------------------------------------------------------------


@pytest.mark.unit
def test_the_page_counts_the_patterns_that_ship(page: str) -> None:
    assert says(page, f"{COUNT_WORDS[len(PATTERNS)]} patterns ship with sentrykit.")


@pytest.mark.unit
@pytest.mark.parametrize("name", NEW_PATTERNS)
def test_a_patterns_table_row_is_its_summary_and_the_data_it_reads(page: str, name: str) -> None:
    pattern = PATTERNS[name]
    reads = ", ".join(f"`{item}`" for item in pattern.requires)

    assert says(page, f"| `{name}` | {pattern.summary} | {reads} |")


@pytest.mark.unit
@pytest.mark.parametrize("name", NEW_PATTERNS)
def test_every_policy_id_of_a_pattern_is_named_on_the_page(page: str, name: str) -> None:
    for policy_id in PATTERNS[name].policy_ids:
        assert says(page, f"`{policy_id}`"), policy_id


# --- tenant isolation ---------------------------------------------------------------------


@pytest.mark.unit
def test_the_tenant_example_refuses_another_tenant_and_permits_its_own() -> None:
    store = InMemoryGrantStore()
    ACME = EntityRef("Tenant", "acme")

    store.grant(
        GrantSpec(
            principal=EntityRef("User", "ana"), kind="attribute", subject="tenant", value=ACME
        )
    )
    store.grant(GrantSpec(principal=EntityRef("User", "ana"), kind="role", subject="support"))
    store.grant(GrantSpec(principal=EntityRef("User", "bo"), kind="role", subject="support"))

    install(
        policy_source="pack://",
        grant_store=store,
        entities=[
            Entity(EntityRef("Role", "support")),
            Entity(
                EntityRef("Resource", "acme-orders"),
                {"required_role": EntityRef("Role", "support"), "tenant": ACME},
            ),
        ],
    )

    @protect(action='Action::"orders.search"', resource='Resource::"acme-orders"')
    def search() -> dict[str, object]:
        return {"rows": 1}

    ana = store.get_principal(EntityRef("User", "ana"))
    bo = store.get_principal(EntityRef("User", "bo"))
    assert ana is not None and bo is not None

    with establish(ana):
        assert search()["rows"] == 1
    with establish(bo), pytest.raises(AuthzDenied) as refusal:
        search()
    assert refusal.value.determining_policies == ["tenant-mismatch-forbidden"]


# --- suspension ---------------------------------------------------------------------------


@pytest.fixture
def support_world() -> list[Entity]:
    """One resource the support role opens."""
    return [
        Entity(EntityRef("Role", "support")),
        Entity(EntityRef("Resource", "orders"), {"required_role": EntityRef("Role", "support")}),
    ]


@protect(action='Action::"orders.search"', resource='Resource::"orders"')
def search_orders() -> dict[str, object]:
    """The call the suspension examples open and close."""
    return {"rows": 1}


@pytest.mark.unit
def test_the_suspension_example_stops_the_account_and_revoking_restores_it(
    support_world: list[Entity],
) -> None:
    store = InMemoryGrantStore()
    ana = EntityRef("User", "ana")
    store.grant(GrantSpec(principal=ana, kind="role", subject="support"))
    install(policy_source="pack://", grant_store=store, entities=support_world)

    suspension = store.grant(
        GrantSpec(
            principal=EntityRef("User", "ana"),
            kind="attribute",
            subject="suspended",
            value=True,
            granted_by="secops",
            reason="credential leak",
        )
    )
    suspended = store.get_principal(ana)
    assert suspended is not None
    with establish(suspended), pytest.raises(AuthzDenied) as refusal:
        search_orders()
    assert refusal.value.determining_policies == ["suspended-principal-forbidden"]

    store.revoke(suspension.id, revoked_by="secops", reason="credentials rotated")
    restored = store.get_principal(ana)
    assert restored is not None
    with establish(restored):
        assert search_orders()["rows"] == 1


@pytest.mark.unit
@pytest.mark.parametrize("typed", ["suspended=true", "suspended=false"])
def test_a_suspension_typed_at_the_command_line_is_a_string_and_still_suspends(
    typed: str, support_world: list[Entity], tmp_path: Path, clean_registry: None
) -> None:
    """The page's claim about `--attribute suspended=true`, and about `suspended=false`."""
    from sentrykit.registry import register_grant_store

    store = InMemoryGrantStore(name="page")
    store.grant(GrantSpec(principal=EntityRef("User", "root"), kind="role", subject="admin"))
    store.grant(GrantSpec(principal=EntityRef("User", "ana"), kind="role", subject="support"))

    class PageStore:
        @classmethod
        def from_dsn(cls, dsn: object) -> InMemoryGrantStore:
            return store

    register_grant_store("page")(PageStore)
    policies = tmp_path / "policies"
    policies.mkdir()
    (policies / "00-admin.cedar").write_text(
        '@id("admins")\npermit (principal in Role::"admin", action, resource);\n', encoding="utf-8"
    )

    code = main(
        [
            "grant",
            'User::"ana"',
            "--attribute",
            typed,
            "--store",
            "page://x",
            "--policy",
            f"file://{policies.as_posix()}",
            "--as",
            'User::"root"',
        ]
    )
    assert code == EXIT_OK

    ana = store.get_principal(EntityRef("User", "ana"))
    assert ana is not None
    assert ana.attributes["suspended"] == typed.partition("=")[2]
    install(policy_source="pack://", grant_store=store, entities=support_world)
    with establish(ana), pytest.raises(AuthzDenied) as refusal:
        search_orders()
    assert refusal.value.determining_policies == ["suspended-principal-forbidden"]


@pytest.mark.unit
def test_a_suspended_delegator_in_the_graph_stops_a_call_made_on_its_behalf(
    support_world: list[Entity],
) -> None:
    store = InMemoryGrantStore()
    install(
        policy_source="pack://",
        grant_store=store,
        entities=[*support_world, Entity(EntityRef("User", "ana"), {"suspended": True})],
    )
    agent = Principal(id="agent-7", roles=("support",))

    with (
        establish(agent, on_behalf_of=EntityRef("User", "ana")),
        pytest.raises(AuthzDenied) as refusal,
    ):
        search_orders()
    assert refusal.value.determining_policies == ["suspended-delegator-forbidden"]

    # "A delegator the graph does not hold is not refused by this policy, and the decision
    # does not fail either."
    with establish(agent, on_behalf_of=EntityRef("User", "nobody-we-know")):
        assert search_orders()["rows"] == 1


@pytest.mark.unit
def test_an_account_in_the_graph_must_match_what_arrives_as_the_principal(
    support_world: list[Entity],
) -> None:
    """The constraint the page states about putting an account in the entity graph."""
    install(
        policy_source="pack://",
        entities=[*support_world, Entity(EntityRef("User", "ana"), {"suspended": True})],
    )

    # The same account, arriving with a role the graph's entry does not have: two
    # descriptions of one entity, and the call is refused rather than decided on either.
    with (
        establish(Principal(id="ana", roles=("support",), attributes={"suspended": True})),
        pytest.raises(ConfigurationError),
    ):
        search_orders()

    # Described identically, it is decided -- and here, refused as the suspended account.
    with (
        establish(Principal(id="ana", attributes={"suspended": True})),
        pytest.raises(AuthzDenied) as refusal,
    ):
        search_orders()
    assert refusal.value.determining_policies == ["suspended-principal-forbidden"]


# --- step-up ------------------------------------------------------------------------------


@pytest.mark.unit
def test_the_step_up_example_wants_a_recent_and_strong_enough_login() -> None:
    install(
        policy_source="pack://",
        entities=[
            Entity(EntityRef("Role", "finance")),
            Entity(
                EntityRef("Resource", "payouts"),
                {
                    "required_role": EntityRef("Role", "finance"),
                    "max_auth_age": 300,
                    "required_acr": "mfa",
                },
            ),
        ],
    )

    @protect(action='Action::"payouts.send"', resource='Resource::"payouts"')
    def send_payout() -> dict[str, object]:
        return {"sent": True}

    principal = Principal(id="cy", roles=("finance",))
    now = 1_780_000_000
    claims: dict[str, object] = {"auth_time": now - 60, "acr": "mfa"}

    with establish(
        principal, channel="http", now=now, auth_time=claims["auth_time"], acr=claims["acr"]
    ):
        assert send_payout()["sent"] is True

    with (
        establish(principal, channel="http", now=now, auth_time=now - 301, acr="mfa"),
        pytest.raises(AuthzDenied) as stale,
    ):
        send_payout()
    assert stale.value.determining_policies == ["stale-authentication-forbidden"]

    with (
        establish(principal, channel="http", now=now, auth_time=now - 60, acr="pwd"),
        pytest.raises(AuthzDenied) as weak,
    ):
        send_payout()
    assert weak.value.determining_policies == ["insufficient-authentication-forbidden"]


# --- approval -----------------------------------------------------------------------------


@pytest.mark.unit
def test_the_approval_example_puts_the_approver_on_the_record(page: str) -> None:
    sink = InMemoryAuditSink()
    install(
        policy_source="pack://",
        audit_sink=sink,
        entities=[
            Entity(EntityRef("Role", "ops")),
            Entity(
                EntityRef("Resource", "purge"),
                {"required_role": EntityRef("Role", "ops"), "requires_approval": True},
            ),
        ],
    )

    @protect(action='Action::"records.purge"', resource='Resource::"purge"')
    def purge_records(batch: str = "") -> dict[str, object]:
        return {"purged": batch}

    principal = Principal(id="sam", roles=("ops",))

    with establish(principal, channel="agent"), pytest.raises(AuthzDenied) as refusal:
        purge_records(batch="2019")
    assert refusal.value.determining_policies == ["unapproved-action-forbidden"]

    with establish(principal, channel="agent", approved_by=EntityRef("User", "sam")):
        purge_records(batch="2019")

    record = list(sink.query(AuditWindow()))[-1]
    assert record.outcome == "allowed"
    assert record.environment["approved_by"] == ["User", "sam"]
    assert says(page, """record.environment["approved_by"] # ['User', 'sam']""")


# --- channels -----------------------------------------------------------------------------


@pytest.mark.unit
def test_the_channel_example_is_open_to_the_web_and_closed_to_an_agent() -> None:
    install(
        policy_source="pack://",
        entities=[
            Entity(EntityRef("Role", "support")),
            Entity(
                EntityRef("Resource", "export"),
                {"required_role": EntityRef("Role", "support"), "channels": ["http"]},
            ),
        ],
    )

    @protect(action='Action::"orders.export"', resource='Resource::"export"')
    def export_orders() -> dict[str, object]:
        return {"rows": 3}

    principal = Principal(id="ana", roles=("support",))

    with establish(principal, channel="http"):
        assert export_orders()["rows"] == 3
    for closed in ({"channel": "agent"}, {}):
        with establish(principal, **closed), pytest.raises(AuthzDenied) as refusal:
            export_orders()
        assert refusal.value.determining_policies == ["channel-not-permitted-forbidden"]


@pytest.mark.unit
def test_the_channel_table_names_what_the_web_boundary_and_the_command_line_establish(
    page: str,
) -> None:
    web = inspect.signature(BaseContextProvider.__init__).parameters["channel"].default

    assert web == "http"
    assert says(page, "| `FastAPIProvider`, `FlaskProvider` | `http` |")
    assert CLI_CHANNEL == "cli"
    assert says(page, "| `sentrykit grant`, `sentrykit revoke` | `cli` |")
    assert says(page, "| nothing — a plain in-process call | `internal` |")


@pytest.mark.unit
@pytest.mark.parametrize(
    ("module", "framework", "provider"),
    [
        ("sentrykit.integrations.mcp", "mcp", "MCPProvider"),
        ("sentrykit.integrations.pydantic_ai", "pydantic_ai", "PydanticAIProvider"),
    ],
)
def test_the_channel_table_names_what_an_agent_boundary_establishes(
    page: str, module: str, framework: str, provider: str
) -> None:
    pytest.importorskip(framework)
    imported = pytest.importorskip(module)

    default = inspect.signature(getattr(imported, provider).__init__).parameters["channel"].default

    assert default == "agent"
    assert says(page, "| `MCPProvider`, `PydanticAIProvider` | `agent` |")


# --- starters -----------------------------------------------------------------------------


@pytest.mark.unit
def test_the_starter_table_lists_exactly_the_starters_that_ship(page: str) -> None:
    for name in STARTERS:
        assert says(page, f"| `{name}` |"), name
    rows = re.findall(
        r"^\| `([a-z-]+)` \| (?:Who may|A ceiling|How much)", PAGE.read_text("utf-8"), re.M
    )
    assert rows == list(STARTERS)


@pytest.mark.unit
def test_the_placeholders_the_page_prints_are_the_admin_starters(page: str) -> None:
    placeholders = STARTERS["admin-actions"].placeholders

    assert placeholders == (
        "REPLACE_ME_admin_role",
        "REPLACE_ME_break_glass_role",
        "REPLACE_ME_operator",
    )
    assert says(
        page, "# ('REPLACE_ME_admin_role', 'REPLACE_ME_break_glass_role', 'REPLACE_ME_operator')"
    )
    assert pack_starter("argument-ceilings") == STARTERS["argument-ceilings"].text


@pytest.mark.unit
def test_the_three_starter_commands_on_the_page_do_what_it_says(
    page: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    for command in (
        "sentrykit policy starter",
        "sentrykit policy starter admin-actions",
        "sentrykit policy starter admin-actions --out ./policies/00-admin.cedar",
    ):
        assert says(page, command)
        assert main(command.split()[1:]) == EXIT_OK
    capsys.readouterr()

    written = tmp_path / "policies" / "00-admin.cedar"
    assert written.read_text(encoding="utf-8") == pack_starter("admin-actions")
    # "`--out` refuses to overwrite a file that already exists unless you pass `--force`".
    assert main(["policy", "starter", "admin-actions", "--out", str(written)]) != EXIT_OK
    assert main(["policy", "starter", "admin-actions", "--out", str(written), "--force"]) == EXIT_OK


@pytest.mark.unit
def test_the_forbids_the_page_credits_to_the_admin_starter_are_in_it(page: str) -> None:
    assert says(page, "and four forbids worth having")
    text = pack_starter("admin-actions")

    assert text.count("\nforbid (") == 4
    assert text.count("\npermit (") == 2


# --- the schema opt-in --------------------------------------------------------------------


@pytest.mark.unit
def test_the_opted_in_schema_types_everything_the_five_patterns_read(page: str) -> None:
    """`pack://?schema=true` still decides, with every new attribute and context key in play.

    An engine built with a schema validates the whole request against it, so an attribute or
    a context key the schema did not declare would refuse every call that carried one.
    """
    from sentrykit.cedar import CedarRequest
    from sentrykit.policy import load_pack

    acme = EntityRef("Tenant", "acme")
    lead = EntityRef("Role", "lead")
    support = EntityRef("Role", "support")
    ana = EntityRef("User", "ana")
    vault = EntityRef("Resource", "vault")
    engine = (
        load_pack(schema=True)
        .engine()
        .with_entities(
            [
                Entity(acme),
                Entity(lead),
                Entity(support),
                Entity(ana, {"tenant": acme, "suspended": False}, (support, lead)),
                Entity(
                    vault,
                    {
                        "required_role": support,
                        "tenant": acme,
                        "max_auth_age": 300,
                        "required_acr": "mfa",
                        "requires_approval": True,
                        "approver_role": lead,
                        "channels": ["http"],
                    },
                ),
            ]
        )
    )

    def decide(**context: object) -> tuple[bool, tuple[str, ...]]:
        decision = engine.evaluate(
            CedarRequest(
                principal=ana,
                action=EntityRef("Action", "access"),
                resource=vault,
                context={"now": 1_780_000_000, **context},
            )
        )
        return decision.allowed, decision.determining_policies

    met = {"channel": "http", "auth_time": 1_779_999_940, "acr": "mfa", "approved_by": ana}

    assert decide(**met) == (True, ("rbac-required-role",))
    assert decide(**{**met, "channel": "agent"}) == (False, ("channel-not-permitted-forbidden",))
    # The page's list of what a host's own schema must not declare again.
    assert says(page, "`Role`, `Group`, `Tenant` or `Resource` is a Cedar schema parse error")
