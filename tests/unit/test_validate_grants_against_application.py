"""``sentrykit policy validate --app ... --grants`` reads constraint grants the same way.

A constraint grant names an argument, and a grant store knows nothing about signatures, so a
grant constraining ``limt`` is stored, passes the check a store runs at the write and bounds
nothing. These tests pin the check that finds it: which callables a grant is compared with,
what is an error and what is only a warning, and what the report never prints.
"""

from __future__ import annotations

import itertools
import json
import sys
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest

from sentrykit.cedar import Entity, EntityRef, format_policies
from sentrykit.cli import EXIT_FAILED, EXIT_OK, main
from sentrykit.constraints import ArgumentConstraint
from sentrykit.context import Principal
from sentrykit.registry import DSN, register_grant_store
from sentrykit.stores.base import GrantRecord, GrantSpec, GrantStore, SupportsGrantListing
from sentrykit.stores.jsonfile import JsonFileGrantStore
from sentrykit.stores.memory import InMemoryGrantStore
from sentrykit.stores.sqlite import SqliteGrantStore

pytestmark = pytest.mark.unit

_NAMES = itertools.count()

ANA = EntityRef("User", "ana")
BO = EntityRef("User", "bo")
SEARCH = EntityRef("Action", "desk.search")

LONG_AGO = datetime(2020, 1, 1, tzinfo=UTC)
"""A moment that is in the past whenever the suite runs, so no clock has to be frozen."""

SECRET = "tenant-7f3a-do-not-print"
"""A value a constraint fences off, which no report may repeat."""

APPLICATION = """
from typing import Annotated

from sentrykit import Injected, protect


@protect(action="desk.search")
def search_orders(query: str, limit: int = 10, status: str = "open") -> list[str]:
    return []


@protect(action="desk.refund")
def refund(
    order_id: str, amount: int, reason: str = "", *, db: Annotated[object, Injected] = None
) -> None:
    return None
"""

NOTES = """
from sentrykit import protect


@protect(action="desk.note")
def note(order_id: str, **fields: str) -> None:
    return None
"""

HELD: dict[str, InMemoryGrantStore] = {}
"""In-memory stores keyed by DSN target, so a test holds the store the command reads."""


class HeldGrantStore:
    """A ``held://<name>`` DSN resolving to one in-memory store per target."""

    @classmethod
    def from_dsn(cls, dsn: DSN) -> InMemoryGrantStore:
        return HELD.setdefault(dsn.target, InMemoryGrantStore(name=dsn.target or "held"))


class LookupOnlyStore:
    """A grant store written against the contract alone, with no way to list everybody."""

    def __init__(self) -> None:
        self._inner = InMemoryGrantStore(name="directory")

    @classmethod
    def from_dsn(cls, dsn: DSN) -> LookupOnlyStore:
        return cls()

    @property
    def name(self) -> str:
        return self._inner.name

    def get_principal(
        self, principal: str | EntityRef, *, now: datetime | None = None
    ) -> Principal | None:
        return self._inner.get_principal(principal, now=now)

    def grants_for(
        self, principal: str | EntityRef, *, include_inactive: bool = False
    ) -> tuple[GrantRecord, ...]:
        return self._inner.grants_for(principal, include_inactive=include_inactive)

    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        return self._inner.grant(spec, now=now)

    def revoke(
        self,
        grant_id: str,
        *,
        revoked_by: str | None = None,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> GrantRecord:
        return self._inner.revoke(grant_id, revoked_by=revoked_by, reason=reason, now=now)

    def entities(self) -> tuple[Entity, ...]:
        return self._inner.entities()


@pytest.fixture(autouse=True)
def held_backends(clean_registry: None) -> Iterator[None]:
    """Register the two test backends for one test and leave the registry as it was found."""
    register_grant_store("held")(HeldGrantStore)
    register_grant_store("lookuponly")(LookupOnlyStore)
    HELD.clear()
    yield
    HELD.clear()


@pytest.fixture
def store() -> InMemoryGrantStore:
    """The store behind ``held://grants``."""
    return HELD.setdefault("grants", InMemoryGrantStore(name="grants"))


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """An empty directory that is the working directory, with imports from it undone after."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))
    before = set(sys.modules)
    yield tmp_path
    for name in set(sys.modules) - before:
        del sys.modules[name]


@pytest.fixture
def application(workspace: Path) -> str:
    """An importable module in the working directory, protecting two callables."""
    name = f"grantdesk_{next(_NAMES)}"
    (workspace / f"{name}.py").write_text(APPLICATION, encoding="utf-8")
    return name


@pytest.fixture
def notes(workspace: Path) -> str:
    """A second module, whose one callable takes any keyword."""
    name = f"grantnotes_{next(_NAMES)}"
    (workspace / f"{name}.py").write_text(NOTES, encoding="utf-8")
    return name


@pytest.fixture
def policies(workspace: Path) -> str:
    """A policy directory that loads and declares no ceiling."""
    directory = workspace / "policies"
    directory.mkdir()
    (directory / "desk.cedar").write_text(
        'permit (principal, action == Action::"desk.search", resource);\n', encoding="utf-8"
    )
    return str(directory)


def constrain(
    held: GrantStore,
    argument: str,
    action: str = "desk.search",
    *,
    principal: EntityRef = ANA,
    constraint: ArgumentConstraint | None = None,
    expires_at: datetime | None = None,
) -> GrantRecord:
    return held.grant(
        GrantSpec(
            principal=principal,
            kind="constraint",
            subject=argument,
            action=action,
            constraint=constraint if constraint is not None else ArgumentConstraint(maximum=50),
            expires_at=expires_at,
        ),
        now=LONG_AGO,
    )


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, object]]:
    code = main(["policy", "validate", *argv, "--json"])
    return code, json.loads(capsys.readouterr().out)


Check = Callable[..., tuple[int, dict[str, object]]]


@pytest.fixture
def check(application: str, policies: str, capsys: pytest.CaptureFixture[str]) -> Check:
    """Run the command over the application and ``held://grants``, and parse what it prints."""

    def checked(*extra: str, grants: str = "held://grants") -> tuple[int, dict[str, object]]:
        return run(capsys, policies, "--app", application, "--grants", grants, *extra)

    return checked


# --- the mistake --------------------------------------------------------------------------------


def test_a_grant_on_a_misspelled_argument_fails_and_says_which_grant_to_revoke(
    store: InMemoryGrantStore, application: str, check: Check
) -> None:
    record = constrain(store, "limt")

    code, payload = check()

    assert code == EXIT_FAILED
    assert payload["grant_store"] == "grants"
    assert payload["constraint_grants"] == 1
    assert payload["grant_warnings"] == []
    assert payload["unbound_grant_arguments"] == [
        f"grant {record.id} to User::\"ana\" for desk.search: the constraint names 'limt', "
        f'but {application}.search_orders (Action::"desk.search") has no parameter of that '
        "name, so it bounds nothing (parameters: limit, query, status)"
    ]


def test_the_finding_fails_the_command_when_everything_else_passes(
    store: InMemoryGrantStore,
    application: str,
    policies: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    constrain(store, "limt")

    code = main(["policy", "validate", policies, "--app", application, "--grants", "held://grants"])
    out = capsys.readouterr().out.splitlines()

    assert code == EXIT_FAILED
    assert "  store:    grants (1 active constraint grant(s))" in out
    assert "  arguments:  passed - every ceiling argument is one a callable accepts" in out
    assert out[-1] == (
        "  grants:     failed - 1 constraint grant argument(s) no protected callable accepts"
    )
    assert sum(line.startswith("  error: grant ") for line in out) == 1


def test_grants_that_name_real_arguments_pass(
    store: InMemoryGrantStore,
    application: str,
    policies: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    constrain(store, "limit")
    constrain(store, "amount", "desk.refund", principal=BO)
    constrain(store, "order_id", "*", constraint=ArgumentConstraint(pattern="[a-z0-9-]+"))

    code = main(["policy", "validate", policies, "--app", application, "--grants", "held://grants"])
    out = capsys.readouterr().out.splitlines()

    assert code == EXIT_OK
    assert "  store:    grants (3 active constraint grant(s))" in out
    assert out[-1] == (
        "  grants:     passed - every constraint grant argument is one a callable accepts"
    )


def test_a_store_holding_no_constraint_grant_passes_and_says_that_it_held_none(
    store: InMemoryGrantStore,
    application: str,
    policies: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A role and an attribute are not compared with anything, and are not counted."""
    store.grant(GrantSpec(principal=ANA, kind="role", subject="limt"))
    store.grant(GrantSpec(principal=ANA, kind="attribute", subject="limt", value="x"))

    code = main(["policy", "validate", policies, "--app", application, "--grants", "held://grants"])
    out = capsys.readouterr().out.splitlines()

    assert code == EXIT_OK
    assert "  store:    grants (0 active constraint grant(s))" in out
    assert out[-1] == "  grants:     passed - the store holds no active constraint grant"


# --- which callables a grant is compared with ---------------------------------------------------


def test_a_grant_for_one_action_is_not_excused_by_another_callable_accepting_the_name(
    store: InMemoryGrantStore, check: Check
) -> None:
    """``amount`` is a parameter of the refund, and bounds nothing on the search."""
    constrain(store, "amount", "desk.search")

    code, payload = check()

    assert code == EXIT_FAILED
    assert len(payload["unbound_grant_arguments"]) == 1


def test_a_grant_for_an_action_the_application_does_not_protect_is_a_warning(
    store: InMemoryGrantStore, check: Check
) -> None:
    """One store can serve two applications; the other one's grants are fine."""
    record = constrain(store, "rows", "desk.export", principal=BO)

    code, payload = check()

    assert code == EXIT_OK
    assert payload["unbound_grant_arguments"] == []
    assert payload["grant_warnings"] == [
        f"grant {record.id} to User::\"bo\" for desk.export constrains 'rows', and no callable "
        "in the application is protected as that action"
    ]


def test_a_grant_for_every_action_fails_only_when_no_callable_at_all_accepts_the_name(
    store: InMemoryGrantStore, application: str, check: Check
) -> None:
    constrain(store, "amount", "*")
    nowhere = constrain(store, "tenant", "*", principal=BO)

    code, payload = check()

    assert code == EXIT_FAILED
    assert payload["unbound_grant_arguments"] == [
        f'grant {nowhere.id} to User::"bo" for every action: the constraint names '
        f"'tenant', but {application}.search_orders (Action::\"desk.search\") and "
        f'{application}.refund (Action::"desk.refund") have no parameter of that name, so '
        "it bounds nothing (parameters: amount, limit, order_id, query, reason, status)"
    ]


def test_a_callable_that_takes_any_keyword_accepts_any_name(
    store: InMemoryGrantStore, notes: str, check: Check
) -> None:
    """For its own action, and for a grant on every action, which reaches it too."""
    constrain(store, "colour", "desk.note")
    constrain(store, "tenant", "*", principal=BO)

    code, payload = check("--app", notes)

    assert code == EXIT_OK
    assert payload["constraint_grants"] == 2
    assert payload["unbound_grant_arguments"] == []
    assert payload["grant_warnings"] == []


def test_a_grant_on_a_parameter_the_framework_supplies_is_reported_as_that(
    store: InMemoryGrantStore, application: str, check: Check
) -> None:
    record = constrain(store, "db", "desk.refund")

    code, payload = check()

    assert code == EXIT_FAILED
    assert payload["unbound_grant_arguments"] == [
        f"grant {record.id} to User::\"ana\" for desk.refund: the constraint names 'db', "
        f"which the framework supplies to {application}.refund and no caller proposes, so it "
        "bounds nothing"
    ]


@pytest.mark.parametrize(
    "spelling",
    ["desk.search", 'Action::"desk.search"', "  desk.search ", 'Tool::"desk.search"', "*"],
)
def test_a_grant_is_compared_with_exactly_the_callables_the_engine_applies_it_to(
    spelling: str, store: InMemoryGrantStore, check: Check
) -> None:
    """Every spelling of an action is read here as a governed call reads it.

    The engine asks the materialized principal which constraints apply to an action. A grant
    it applies to the search is an error when the search has no such parameter; a grant it
    applies to nothing here is the other application's, and a warning.
    """
    constrain(store, "limt", spelling)
    materialized = store.get_principal(ANA)
    assert materialized is not None
    applied_to_the_search = "limt" in materialized.constraints_for(SEARCH).arguments

    code, payload = check()

    assert (code == EXIT_FAILED) is applied_to_the_search
    assert bool(payload["unbound_grant_arguments"]) is applied_to_the_search
    assert bool(payload["grant_warnings"]) is not applied_to_the_search


# --- which grants are read ----------------------------------------------------------------------


def test_a_revoked_and_an_expired_grant_are_not_compared(
    store: InMemoryGrantStore, check: Check
) -> None:
    """Neither governs a call any longer, so neither is a finding."""
    revoked = constrain(store, "limt")
    constrain(store, "limt", principal=BO, expires_at=datetime(2021, 1, 1, tzinfo=UTC))
    store.revoke(revoked.id)

    code, payload = check()

    assert code == EXIT_OK
    assert payload["constraint_grants"] == 0
    assert payload["unbound_grant_arguments"] == []


def test_every_principals_grants_are_read_not_one_principals(
    store: InMemoryGrantStore, check: Check
) -> None:
    first = constrain(store, "limt", principal=ANA)
    second = constrain(store, "limt", principal=BO)

    code, payload = check()

    assert code == EXIT_FAILED
    findings = payload["unbound_grant_arguments"]
    assert [finding.split(" ")[1] for finding in findings] == [first.id, second.id]


@pytest.mark.parametrize("scheme", ["jsonfile", "sqlite"])
def test_a_durable_store_is_read_through_its_dsn(
    scheme: str,
    workspace: Path,
    application: str,
    policies: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = workspace / "var" / f"grants.{scheme}"
    durable: JsonFileGrantStore | SqliteGrantStore
    durable = JsonFileGrantStore(path) if scheme == "jsonfile" else SqliteGrantStore(path)
    constrain(durable, "limit")
    record = constrain(durable, "limt", principal=BO)
    durable.close()

    code, payload = run(
        capsys, policies, "--app", application, "--grants", f"{scheme}://./var/grants.{scheme}"
    )

    assert code == EXIT_FAILED
    assert payload["grant_store"] == scheme
    assert payload["constraint_grants"] == 2
    (finding,) = payload["unbound_grant_arguments"]
    assert finding.startswith(f'grant {record.id} to User::"bo" for desk.search: ')


def test_a_grant_whose_action_was_edited_into_nonsense_is_compared_as_every_action(
    workspace: Path, application: str, policies: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """A store materializes it as a rule on every action, so that is what it is read as."""
    path = workspace / "grants.json"
    constrain(JsonFileGrantStore(path), "tenant")
    document = json.loads(path.read_text(encoding="utf-8"))
    document["grants"][0]["spec"]["action"] = 'Action::"desk search'
    path.write_text(json.dumps(document), encoding="utf-8")

    code, payload = run(
        capsys, policies, "--app", application, "--grants", "jsonfile://./grants.json"
    )

    assert code == EXIT_FAILED
    (finding,) = payload["unbound_grant_arguments"]
    assert " for every action: the constraint names 'tenant'" in finding


# --- what the report never prints ---------------------------------------------------------------


@pytest.mark.parametrize("as_json", [False, True])
def test_no_finding_repeats_a_value_the_constraint_carries(
    as_json: bool,
    store: InMemoryGrantStore,
    application: str,
    policies: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An allow-set enumerates the values it fences off, and this report goes to a build log."""
    fenced = ArgumentConstraint(
        allow=(SECRET,), deny=(f"{SECRET}-denied",), default=SECRET, policy=f"{SECRET}-policy"
    )
    matched = ArgumentConstraint(pattern=f"{SECRET}-[a-z]+", max_length=64)
    constrain(store, "tenant", constraint=fenced)
    constrain(store, "tenant", "*", principal=BO, constraint=fenced)
    constrain(store, "db", "desk.refund", constraint=matched)
    constrain(store, "rows", "desk.export", constraint=fenced)
    argv = ["policy", "validate", policies, "--app", application, "--grants", "held://grants"]

    code = main([*argv, "--json"] if as_json else argv)
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert "'tenant'" in captured.out
    assert SECRET not in captured.out
    assert SECRET not in captured.err


# --- the option ---------------------------------------------------------------------------------


def test_grants_without_an_application_is_a_usage_error_that_says_why(
    workspace: Path, policies: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["policy", "validate", policies, "--grants", "sqlite://./var/grants.db"])
    captured = capsys.readouterr()

    assert stopped.value.code == 2
    assert captured.out == ""
    assert "--grants needs --app" in captured.err
    assert "nothing to compare it with" in captured.err
    # Refused before the store was opened: opening this one would have created it.
    assert not (workspace / "var").exists()


def test_without_the_option_the_report_is_the_one_it_always_was(
    store: InMemoryGrantStore,
    application: str,
    policies: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    constrain(store, "limt")

    code, payload = run(capsys, policies, "--app", application)
    text_code = main(["policy", "validate", policies, "--app", application])
    out = capsys.readouterr().out

    assert (code, text_code) == (EXIT_OK, EXIT_OK)
    assert not any("grant" in key for key in payload)
    assert "store:" not in out
    assert "grants:" not in out


def test_a_store_that_cannot_list_its_grants_fails_the_command_and_says_so(
    application: str, policies: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Never a pass: a store nobody could enumerate has not been checked."""
    assert isinstance(LookupOnlyStore(), GrantStore)
    assert not isinstance(LookupOnlyStore(), SupportsGrantListing)

    code = main(["policy", "validate", policies, "--app", application, "--grants", "lookuponly://"])
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert captured.out == ""
    assert "grant store 'directory' cannot list its grants" in captured.err
    assert captured.err.count("\n") == 1


@pytest.mark.parametrize(
    ("dsn", "expected"),
    [
        ("nosuchbackend://x", "no grant_store is registered as 'nosuchbackend'"),
        ("", "a backend DSN cannot be empty"),
        ("jsonfile://", "names no grant file"),
    ],
)
def test_a_store_that_cannot_be_opened_fails_the_command_in_one_line(
    dsn: str, expected: str, application: str, policies: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["policy", "validate", policies, "--app", application, "--grants", dsn])
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert captured.out == ""
    assert expected in captured.err
    assert captured.err.count("\n") == 1


def test_a_store_that_cannot_be_read_fails_the_command_rather_than_reading_as_empty(
    workspace: Path, application: str, policies: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (workspace / "grants.json").write_text("{not json", encoding="utf-8")

    code = main(
        [
            "policy",
            "validate",
            policies,
            "--app",
            application,
            "--grants",
            "jsonfile://./grants.json",
        ]
    )
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert captured.out == ""
    assert "cannot parse" in captured.err


def test_grants_are_compared_even_when_the_policy_set_does_not_load(
    store: InMemoryGrantStore,
    workspace: Path,
    application: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A grant is compared with the application, not with the policy text."""
    directory = workspace / "broken"
    directory.mkdir()
    (directory / "desk.cedar").write_text(
        '@id("broken")\n@constraints("not json")\n'
        'permit (principal, action == Action::"desk.search", resource);\n',
        encoding="utf-8",
    )
    constrain(store, "limt")

    code = main(
        ["policy", "validate", str(directory), "--app", application, "--grants", "held://grants"]
    )
    out = capsys.readouterr().out

    assert code == EXIT_FAILED
    assert "arguments:  not compared" in out
    assert "grants:     failed - 1 constraint grant argument(s)" in out


# --- the report the documentation prints --------------------------------------------------------

PAGE = Path(__file__).resolve().parents[2] / "docs" / "policies.md"
DOCUMENTED_COMMAND = (
    "sentrykit policy validate ./policies --app myservice.api --grants jsonfile://./var/grants.json"
)
DOCUMENTED_IDS = ("1c9e4b7a52d84f06a3b1e8d2c6f0a947", "8d3f6c1e2a4b4f0e9c7a5b1d2e3f4a5b")
"""The ids the page shows, in the order the grants are made."""

DOCUMENTED_SERVICE = """
from sentrykit import protect


@protect(action="desk.search")
def search_orders(query: str, limit: int = 10, status: str = "open") -> list[str]:
    return []


@protect(action="desk.refund")
def refund(order_id: str, amount: int) -> None:
    return None
"""

DOCUMENTED_POLICIES = """
@id("search-ceiling")
@constraints("{\\"limit\\": {\\"maximum\\": 100}}")
permit (principal, action == Action::"desk.search", resource);
"""

DOCUMENTED_SCHEMA = """
entity User;
entity Resource;
action "desk.search", "desk.refund" appliesTo {
  principal: [User],
  resource: [Resource],
};
"""


def documented_report() -> list[str]:
    page = PAGE.read_text(encoding="utf-8")
    after = page[page.index(DOCUMENTED_COMMAND) :]
    block = after[after.index("```text\n") + len("```text\n") :]
    return block[: block.index("```")].rstrip("\n").split("\n")


def test_the_documented_grants_report_is_the_report(
    workspace: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The page shows a run that finds a misspelled grant; this is that run.

    The service, the policy directory and the store are built as the page describes them and
    the real command is run, so the page cannot show a report the command no longer writes.
    Only the grant ids are fixed, because a store draws them at random.
    """
    package = workspace / "myservice"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "api.py").write_text(DOCUMENTED_SERVICE, encoding="utf-8")
    directory = workspace / "policies"
    directory.mkdir()
    (directory / "desk.cedar").write_text(format_policies(DOCUMENTED_POLICIES), encoding="utf-8")
    (directory / "desk.cedarschema").write_text(DOCUMENTED_SCHEMA, encoding="utf-8")
    ids = iter(UUID(hex=value) for value in DOCUMENTED_IDS)
    monkeypatch.setattr("sentrykit.stores.memory.uuid4", lambda: next(ids))
    durable = JsonFileGrantStore(workspace / "var" / "grants.json")
    constrain(durable, "limit", constraint=ArgumentConstraint(maximum=50, default=20))
    constrain(durable, "limt", constraint=ArgumentConstraint(maximum=50))

    code = main(
        [
            "policy",
            "validate",
            "policies",
            "--app",
            "myservice.api",
            "--grants",
            "jsonfile://./var/grants.json",
        ]
    )
    printed = capsys.readouterr().out.rstrip("\n").split("\n")

    assert code == EXIT_FAILED
    assert printed == documented_report()
