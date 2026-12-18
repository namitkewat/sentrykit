"""Edges of the stores and the admin CLI where a restriction could quietly fail to apply.

A constraint is a restriction, so every way of losing one is a way of widening access: a key
nothing looks up, a record that cannot be read, a second store that out-ranks the first. And
a rule about who may be granted what is a rule about values, so it must not be answerable by
spelling the value differently.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from sentrykit.audit import AuditTrail
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.cli import main
from sentrykit.config import Settings
from sentrykit.constraints import ArgumentConstraint
from sentrykit.context import Principal, action_key
from sentrykit.decorator import protect
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import ConfigurationError
from sentrykit.integrations.tools import decide_tool
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow, GrantSpec
from sentrykit.stores.composite import CompositeAuditSink, CompositeGrantStore
from sentrykit.stores.jsonfile import JsonFileGrantStore
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryGrantStore

SEARCH = EntityRef("Action", "tool.search")
BOB = EntityRef("User", "bob")


def _limit(maximum: int, action: str = "tool.search") -> GrantSpec:
    return GrantSpec(
        principal=BOB,
        kind="constraint",
        subject="limit",
        action=action,
        constraint=ArgumentConstraint(maximum=maximum),
    )


def _effective(principal: Principal | None) -> int | float | None:
    assert principal is not None
    constraint = principal.constraints_for(SEARCH).arguments.get("limit")
    return constraint.maximum if constraint is not None else None


# --- the action a constraint is keyed by -------------------------------------------------


@pytest.mark.parametrize(
    "spelling",
    [
        "tool.search",
        " tool.search",
        "tool.search ",
        'Action::"tool.search"',
        ' Action::"tool.search" ',
    ],
)
def test_every_honest_spelling_of_an_action_reaches_the_same_constraint(spelling: str) -> None:
    store = InMemoryGrantStore()
    store.grant(_limit(100, spelling))

    assert _effective(store.get_principal(BOB)) == 100


@pytest.mark.parametrize(
    "spelling", ["Action::tool.search", 'Action::"tool.search', "tool search", "", '"x"']
)
def test_a_key_that_names_no_action_is_refused_at_the_write(spelling: str) -> None:
    with pytest.raises(ConfigurationError, match="does not name an action"):
        InMemoryGrantStore().grant(_limit(100, spelling))


def test_a_uid_of_another_entity_type_is_kept_as_written() -> None:
    assert action_key('Tool::"search"') == 'Tool::"search"'
    assert action_key("*") == "*"


@pytest.mark.parametrize(
    ("front", "back"),
    [("tool.search", 'Action::"tool.search"'), ('Action::"tool.search"', "tool.search")],
)
def test_an_earlier_store_wins_whichever_way_each_one_spelled_the_action(
    front: str, back: str
) -> None:
    first, second = InMemoryGrantStore(), InMemoryGrantStore()
    first.grant(_limit(100, front))
    second.grant(_limit(1000, back))

    merged = CompositeGrantStore([first, second]).get_principal(BOB)

    assert _effective(merged) == 100


def test_a_constraint_grant_that_cannot_be_read_restricts_rather_than_frees(tmp_path: Path) -> None:
    path = tmp_path / "grants.json"
    store = JsonFileGrantStore(path)
    store.grant(_limit(100))
    document = json.loads(path.read_text(encoding="utf-8"))
    for grant in document["grants"]:
        grant["spec"]["constraint"] = None
    path.write_text(json.dumps(document), encoding="utf-8")

    principal = JsonFileGrantStore(path).get_principal(BOB)

    assert principal is not None
    constraint = principal.constraints_for(SEARCH).arguments["limit"]
    assert constraint.check("limit", 5) is not None


# --- a reader and a writer on one file ----------------------------------------------------


def test_reading_a_grant_file_while_it_is_being_rewritten_does_not_fail(tmp_path: Path) -> None:
    path = tmp_path / "grants.json"
    writer, reader = JsonFileGrantStore(path), JsonFileGrantStore(path)
    writer.grant(_limit(100))
    failures: list[BaseException] = []
    stop = threading.Event()

    def read() -> None:
        while not stop.is_set():
            try:
                reader.get_principal(BOB)
            except BaseException as exc:
                failures.append(exc)

    threads = [threading.Thread(target=read) for _ in range(3)]
    for thread in threads:
        thread.start()
    try:
        for n in range(120):
            writer.grant(GrantSpec(principal=BOB, kind="role", subject=f"r{n}"))
    except BaseException as exc:
        failures.append(exc)
    finally:
        stop.set()
        for thread in threads:
            thread.join()

    assert failures == []


# --- a fan-out keeps one chain -------------------------------------------------------------


def _trail(sink: object) -> Governor:
    settings = Settings()
    return Governor(
        PolicyEngine("permit (principal, action, resource);"),
        settings,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings)),  # type: ignore[arg-type]
    )


def act(n: int = 0) -> dict[str, object]:
    return {}


def test_a_trail_over_a_fan_out_resumes_the_primarys_chain_in_every_new_process(
    tmp_path: Path,
) -> None:
    primary, replica = tmp_path / "primary.jsonl", tmp_path / "replica.jsonl"
    spec = ArgumentSpec.from_callable(act)

    for _ in range(3):  # three runs of the admin CLI, say
        with JsonlAuditSink(primary) as first, JsonlAuditSink(replica) as second:
            governor = _trail(CompositeAuditSink([first, second]))
            for n in range(2):
                governor.plan(spec, principal=Principal(id="a"), action=SEARCH, proposed={"n": n})

    for path in (primary, replica):
        with JsonlAuditSink(path) as sink:
            records = list(sink.query(AuditWindow()))
            assert [record.sequence for record in records] == list(range(6))
            assert sink.verify().ok


# --- a manifest probe is not a call --------------------------------------------------------


def test_deciding_whether_to_show_a_tool_writes_nothing_to_the_trail() -> None:
    sink = InMemoryAuditSink()
    governor = _trail(sink)

    @protect(action="tool.search", governor=governor)
    def search(q: str = "") -> dict[str, object]:
        return {}

    decision = decide_tool("search", search, principal=Principal(id="a"), governor=governor)
    assert decision.visible
    assert list(sink.query(AuditWindow())) == []

    search(q="x", _as=Principal(id="a"))
    assert [record.outcome for record in sink.query(AuditWindow())] == ["allowed"]


# --- the admin CLI --------------------------------------------------------------------------

ADMIN_POLICY = """
@id("admins-administer")
permit (principal in Role::"admin", action, resource);

@id("nobody-grants-admin")
forbid (principal, action == Action::"admin.grant", resource)
when { context.args.kind == "role" && context.args.subject == "admin" };

@id("nobody-touches-root")
forbid (principal, action == Action::"admin.grant", resource)
when { context.args.principal == "User::\\"root\\"" };
"""


@pytest.fixture
def desk(tmp_path: Path) -> dict[str, str]:
    policies = tmp_path / "policies"
    policies.mkdir()
    (policies / "admin.cedar").write_text(ADMIN_POLICY, encoding="utf-8")
    grants = tmp_path / "grants.json"
    JsonFileGrantStore(grants).grant(
        GrantSpec(principal=EntityRef("User", "ada"), kind="role", subject="admin")
    )
    return {
        "store": f"jsonfile://{grants.as_posix()}",
        "policy": f"file://{policies.as_posix()}",
        "sink": f"jsonl://{(tmp_path / 'audit.jsonl').as_posix()}",
        "grants": str(grants),
        "audit": str(tmp_path / "audit.jsonl"),
        "policies": str(policies),
    }


def _grant(desk: dict[str, str], *arguments: str) -> int:
    return main(
        [
            "grant",
            *arguments,
            "--as",
            'User::"ada"',
            "--store",
            desk["store"],
            "--policy",
            desk["policy"],
            "--sink",
            desk["sink"],
        ]
    )


def _roles(desk: dict[str, str], who: str) -> tuple[str, ...]:
    principal = JsonFileGrantStore(desk["grants"]).get_principal(EntityRef("User", who))
    return principal.roles if principal is not None else ()


@pytest.mark.parametrize(
    "spelling", [("--role", "admin"), ("--role", 'Role::"admin"'), ("--parent", 'Role::"admin"')]
)
def test_a_rule_about_a_role_cannot_be_passed_by_respelling_the_role(
    desk: dict[str, str], spelling: tuple[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _grant(desk, "bob", *spelling) != 0
    assert "admin" not in _roles(desk, "bob")


@pytest.mark.parametrize("who", ["root", 'User::"root"'])
def test_a_rule_about_a_principal_cannot_be_passed_by_respelling_the_principal(
    desk: dict[str, str], who: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _grant(desk, who, "--role", "support") != 0
    assert _roles(desk, "root") == ()


def test_an_ordinary_grant_still_goes_through_and_records_who_ran_it(
    desk: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _grant(desk, "bob", "--role", "support") == 0
    assert _roles(desk, "bob") == ("support",)

    with JsonlAuditSink(desk["audit"]) as sink:
        records = list(sink.query(AuditWindow()))
    assert [record.outcome for record in records] == ["allowed", "granted"]
    assert records[0].environment["os_user"]
    assert records[0].proposed["principal"] == 'User::"bob"'


def test_a_grant_the_store_would_refuse_is_refused_before_it_is_recorded_as_allowed(
    desk: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _grant(desk, "bob", "--parent", "not-a-uid") != 0

    assert not Path(desk["audit"]).exists() or Path(desk["audit"]).read_text() == ""


def test_policy_validate_fails_on_a_file_that_does_not_parse_even_without_a_schema(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "broken.cedar").write_text("permit (principal, action, resource", encoding="utf-8")

    assert main(["policy", "validate", str(tmp_path)]) != 0


def test_policy_validate_reports_an_id_two_policies_share(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = '@id("orders") permit (principal, action, resource);\n'
    (tmp_path / "a.cedar").write_text(text, encoding="utf-8")
    (tmp_path / "b.cedar").write_text(text, encoding="utf-8")

    main(["policy", "validate", str(tmp_path)])

    assert "more than one policy declares" in capsys.readouterr().out


def test_policy_validate_fails_on_an_annotation_sentrykit_would_not_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "a.cedar").write_text(
        '@id("p") @constraint("{}") permit (principal, action, resource);\n', encoding="utf-8"
    )

    assert main(["policy", "validate", str(tmp_path)]) != 0
    assert "did you mean @constraints" in capsys.readouterr().out
