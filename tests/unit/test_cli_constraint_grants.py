"""``sentrykit grant --constraint``: a per-argument constraint, written from the command line.

A constraint grant is the one kind of grant that names an argument, so it is the one kind that
can be wrong in a way no store can see: ``limt`` is stored as readily as ``limit`` and bounds
nothing. These tests pin three things about the command that writes one. The spelling is read
strictly, and everything wrong with it is said before a store is opened. The constraint is an
ordinary argument of the governed admin call, so a policy can refuse it and what is stored is
what came back. And with ``--app`` a name no protected callable accepts is refused at the
write, by the rule ``policy validate --app --grants`` applies to a grant already stored.

Every test calls :func:`~sentrykit.cli.main` in-process. The store and the sink are reached
through ``held://`` DSNs registered for one test at a time, so the test holds the objects the
command wrote to.
"""

from __future__ import annotations

import gc
import itertools
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

import pytest

from sentrykit.cedar import Entity, EntityRef
from sentrykit.cli import EXIT_FAILED, EXIT_OK, build_parser, main
from sentrykit.constraints import ArgumentConstraint
from sentrykit.registry import DSN, register_audit_sink, register_grant_store
from sentrykit.stores.base import GrantSpec
from sentrykit.stores.jsonfile import JsonFileGrantStore
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryGrantStore

if TYPE_CHECKING:  # pragma: no cover - imported for annotations only
    from sentrykit.audit import AuthzAuditRecord

pytestmark = pytest.mark.unit

_NAMES = itertools.count()

ROOT = EntityRef("User", "root")
"""The operator every test acts as."""

ANA = EntityRef("User", "ana")
"""The principal the constraints are granted to."""

SEARCH = EntityRef("Action", "desk.search")
REFUND = EntityRef("Action", "desk.refund")

SECRET = "tenant-7f3a-do-not-print"
"""A default value, which nothing the command prints or records may repeat."""

ADMIN_POLICY = """
@id("root-may-administer-grants")
permit (
  principal == User::"root",
  action in [Action::"admin.grant", Action::"admin.revoke"],
  resource == Resource::"admin.grants"
);
"""

NO_CONSTRAINTS_POLICY = (
    ADMIN_POLICY
    + """
@id("nobody-grants-a-constraint")
forbid (
  principal,
  action == Action::"admin.grant",
  resource == Resource::"admin.grants"
) when {
  context.args.kind == "constraint"
};
"""
)
"""Roles may be granted; a constraint may not. The kind is an argument a policy can read."""

BOUNDED_POLICY = (
    ADMIN_POLICY
    + """
@id("no-granted-maximum-above-100")
forbid (
  principal,
  action == Action::"admin.grant",
  resource == Resource::"admin.grants"
) when {
  context.args has constraint &&
  context.args.constraint has maximum &&
  context.args.constraint.maximum > 100
};
"""
)
"""Reads a field of the proposed constraint itself."""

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

UNPROTECTED = """
def search_orders(query: str, limit: int = 10) -> list[str]:
    return []
"""

STORES: dict[str, InMemoryGrantStore] = {}
"""Grant stores keyed by DSN target, so ``held://grants`` twice is the same store."""

SINKS: dict[str, InMemoryAuditSink] = {}
"""Audit sinks keyed by DSN target, likewise."""


class HeldGrantStore:
    """A ``held://<name>`` DSN resolving to one in-memory grant store per target."""

    @classmethod
    def from_dsn(cls, dsn: DSN) -> InMemoryGrantStore:
        return STORES.setdefault(dsn.target, InMemoryGrantStore(name=dsn.target or "held"))


class HeldAuditSink:
    """A ``held://<name>`` DSN resolving to one in-memory audit sink per target."""

    @classmethod
    def from_dsn(cls, dsn: DSN) -> InMemoryAuditSink:
        return SINKS.setdefault(dsn.target, InMemoryAuditSink(name=dsn.target or "held"))


@pytest.fixture(autouse=True)
def held_backends(clean_registry: None) -> Iterator[None]:
    """Register the held backends for one test and leave the registry as it was found."""
    register_grant_store("held")(HeldGrantStore)
    register_audit_sink("held")(HeldAuditSink)
    STORES.clear()
    SINKS.clear()
    yield
    STORES.clear()
    SINKS.clear()


@pytest.fixture
def store() -> InMemoryGrantStore:
    """The store behind ``held://grants``, holding the operator and the admin resource."""
    built = STORES.setdefault("grants", InMemoryGrantStore(name="grants"))
    built.add_entity(Entity(EntityRef("Resource", "admin.grants")))
    built.add_entity(Entity(ROOT))
    return built


@pytest.fixture
def sink() -> InMemoryAuditSink:
    """The sink behind ``held://log``."""
    return SINKS.setdefault("log", InMemoryAuditSink(name="log"))


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """An empty directory that is the working directory, with imports from it undone after.

    A module and the functions it defines refer to each other, so dropping the module frees
    nothing until the collector runs. It is run at both ends: a callable some earlier test
    protected under the same module name is otherwise still alive, and counted as part of the
    application the next test names.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))
    gc.collect()
    before = set(sys.modules)
    yield tmp_path
    for name in set(sys.modules) - before:
        del sys.modules[name]
    gc.collect()


def module(workspace: Path, stem: str, source: str) -> str:
    """Write an importable module into the working directory and return its unique name."""
    name = f"{stem}_{next(_NAMES)}"
    (workspace / f"{name}.py").write_text(source, encoding="utf-8")
    return name


@pytest.fixture
def application(workspace: Path) -> str:
    """A module protecting a search and a refund, the refund with a framework-supplied ``db``."""
    return module(workspace, "constraintdesk", APPLICATION)


@pytest.fixture
def notes(workspace: Path) -> str:
    """A module whose one callable takes any keyword."""
    return module(workspace, "constraintnotes", NOTES)


def policy_directory(root: Path, text: str = ADMIN_POLICY) -> Path:
    directory = root / f"policies_{next(_NAMES)}"
    directory.mkdir()
    (directory / "admin.cedar").write_text(text, encoding="utf-8")
    return directory


@pytest.fixture
def policy_dir(tmp_path: Path) -> Path:
    """A directory permitting the operator both admin actions."""
    return policy_directory(tmp_path)


def wiring(policy_dir: Path) -> list[str]:
    """The flags every governed invocation shares."""
    return [
        "--store",
        "held://grants",
        "--policy",
        f"file://{policy_dir}",
        "--sink",
        "held://log",
        "--as",
        str(ROOT),
    ]


def grant(policy_dir: Path, constraint: str, *rest: str) -> int:
    """Run ``sentrykit grant User::"ana" --constraint <constraint> <rest>``."""
    return main(["grant", str(ANA), "--constraint", constraint, *rest, *wiring(policy_dir)])


def kinds(records: tuple[AuthzAuditRecord, ...]) -> list[tuple[str, str]]:
    """Reduce a run of records to the (kind, outcome) pairs the contract is written in."""
    return [(record.kind, record.outcome) for record in records]


def constraints_of(store: InMemoryGrantStore) -> list[GrantSpec]:
    """The constraint grants the store holds for the grantee, oldest first."""
    return [record.spec for record in store.grants_for(ANA) if record.spec.kind == "constraint"]


# --- the grant that is written ------------------------------------------------------------------


def test_a_constraint_grant_is_stored_and_governs_the_action_it_names(
    store: InMemoryGrantStore, sink: InMemoryAuditSink, policy_dir: Path
) -> None:
    code = grant(policy_dir, 'limit={"maximum": 50, "default": 20}', "--action", "desk.search")

    assert code == EXIT_OK
    (spec,) = constraints_of(store)
    assert (spec.kind, spec.subject, spec.action) == ("constraint", "limit", "desk.search")
    assert spec.constraint == ArgumentConstraint(maximum=50, default=20)
    assert spec.granted_by == str(ROOT)
    materialized = store.get_principal(ANA)
    assert materialized is not None
    applied = materialized.constraints_for(SEARCH).arguments["limit"]
    assert (applied.maximum, applied.default) == (50, 20)
    assert not materialized.constraints_for(REFUND)
    assert kinds(sink.records) == [("decision", "allowed"), ("mutation", "granted")]


def test_an_action_written_as_a_uid_is_stored_under_the_one_spelling_a_call_looks_up(
    store: InMemoryGrantStore, policy_dir: Path
) -> None:
    code = grant(policy_dir, 'limit={"maximum": 50}', "--action", 'Action::"desk.search"')

    assert code == EXIT_OK
    assert [spec.action for spec in constraints_of(store)] == ["desk.search"]


def test_a_constraint_with_no_action_applies_to_every_action(
    store: InMemoryGrantStore, policy_dir: Path
) -> None:
    code = grant(policy_dir, 'order_id={"pattern": "[a-z0-9-]+"}')

    assert code == EXIT_OK
    assert [spec.action for spec in constraints_of(store)] == ["*"]
    materialized = store.get_principal(ANA)
    assert materialized is not None
    assert "order_id" in materialized.constraints_for(SEARCH).arguments
    assert "order_id" in materialized.constraints_for(REFUND).arguments


def test_every_field_a_constraint_has_can_be_written(
    store: InMemoryGrantStore, policy_dir: Path
) -> None:
    declared = {
        "max_items": 3,
        "each": {"allow": ["eu", "us"], "max_length": 2},
        "default": ["eu"],
        "required": True,
        "policy": "grant-regions",
    }

    code = grant(policy_dir, f"regions={json.dumps(declared)}", "--action", "desk.search")

    assert code == EXIT_OK
    (spec,) = constraints_of(store)
    assert spec.constraint == ArgumentConstraint(
        max_items=3,
        each=ArgumentConstraint(allow=("eu", "us"), max_length=2),
        default=["eu"],
        required=True,
        policy="grant-regions",
    )


def test_a_default_is_stored_only_when_one_was_written(
    store: InMemoryGrantStore, policy_dir: Path
) -> None:
    """``null`` is a default; no ``default`` at all is not one. The two must stay apart."""
    assert grant(policy_dir, 'limit={"maximum": 50}', "--action", "desk.search") == EXIT_OK
    assert grant(policy_dir, 'cursor={"default": null}', "--action", "desk.search") == EXIT_OK

    bounded, optional = (spec.constraint for spec in constraints_of(store))
    assert bounded is not None
    assert optional is not None
    assert bounded.has_default is False
    assert optional.has_default is True
    assert optional.default is None


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])
def test_the_json_can_be_read_from_a_file(
    encoding: str, store: InMemoryGrantStore, policy_dir: Path, tmp_path: Path
) -> None:
    """With or without the byte-order mark a shell redirect can put in front of it."""
    path = tmp_path / "status.json"
    path.write_text(
        '{\n  "allow": ["open", "closed"],\n  "default": "open"\n}\n', encoding=encoding
    )

    code = grant(policy_dir, f"status=@{path}", "--action", "desk.search")

    assert code == EXIT_OK
    (spec,) = constraints_of(store)
    assert spec.subject == "status"
    assert spec.constraint == ArgumentConstraint(allow=("open", "closed"), default="open")


def test_an_expiry_and_a_reason_are_carried_like_any_other_grants(
    store: InMemoryGrantStore, policy_dir: Path
) -> None:
    code = grant(
        policy_dir,
        'limit={"maximum": 50}',
        "--action",
        "desk.search",
        "--expires",
        "2099-01-01",
        "--reason",
        "trial account",
    )

    assert code == EXIT_OK
    (spec,) = constraints_of(store)
    assert spec.expires_at is not None
    assert spec.expires_at.isoformat() == "2099-01-01T00:00:00+00:00"
    assert spec.reason == "trial account"


# --- a spelling that is refused -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("constraint", "expected"),
    [
        ("limit", "--constraint has no '='; it is spelled ARGUMENT=JSON"),
        ('{"maximum": 5}', "--constraint has no '='; it is spelled ARGUMENT=JSON"),
        ('={"maximum": 5}', "--constraint names no argument before the '='; it is spelled"),
        ('  ={"maximum": 5}', "--constraint names no argument before the '='; it is spelled"),
        ("limit={maximum: 5}", "--constraint for argument 'limit' is not valid JSON"),
        ("limit=", "--constraint for argument 'limit' is not valid JSON"),
        ("limit=[5]", "--constraint for argument 'limit' is not a JSON object"),
        ("limit=5", "--constraint for argument 'limit' is not a JSON object"),
        ('limit="maximum"', "--constraint for argument 'limit' is not a JSON object"),
        (
            'limit={"maxmum": 5}',
            "--constraint for argument 'limit' sets 'maxmum', which is not a constraint field",
        ),
        (
            'regions={"each": {"default": 1, "bogus": 2}}',
            "--constraint for argument 'regions' sets 'each.bogus', which is not a constraint",
        ),
        (
            'limit={"max_length": "long"}',
            "sets 'max_length' to a value of the wrong type: Input should be a valid integer",
        ),
        (
            'region={"allow": "eu"}',
            "sets 'allow' to a value of the wrong type: Input should be an array",
        ),
        (
            'limit={"maximum": [5]}',
            "--constraint for argument 'limit' sets 'maximum",
        ),
        (
            'limit={"maximum": 5, "maximum": 500}',
            "--constraint for argument 'limit' names 'maximum' more than once",
        ),
        (
            'limit={"maximum": Infinity}',
            "--constraint for argument 'limit' is not valid JSON: Infinity is not a JSON value",
        ),
        (
            'limit={"minimum": NaN}',
            "--constraint for argument 'limit' is not valid JSON: NaN is not a JSON value",
        ),
        ("limit=@", "--constraint for argument 'limit' names no file after @"),
        ("limit=@no-such-file.json", "--constraint for argument 'limit' cannot read"),
    ],
)
def test_a_malformed_constraint_is_one_line_naming_the_flag_and_what_was_wrong(
    constraint: str,
    expected: str,
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = grant(policy_dir, constraint, "--action", "desk.search")
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert captured.out == ""
    assert expected in captured.err
    assert captured.err.count("\n") == 1
    # Refused while it was still a spelling: nothing was decided and nothing was stored.
    assert store.grants_for(ANA) == ()
    assert sink.records == ()


def test_a_file_that_is_not_utf8_is_a_message_not_a_traceback(
    store: InMemoryGrantStore,
    policy_dir: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "limit.json"
    path.write_bytes('{"maximum": 50}'.encode("utf-16"))

    code = grant(policy_dir, f"limit=@{path}")

    assert code == EXIT_FAILED
    assert "--constraint for argument 'limit' cannot read" in capsys.readouterr().err
    assert store.grants_for(ANA) == ()


def test_the_advice_to_use_a_file_is_given_only_to_json_that_was_typed(
    store: InMemoryGrantStore,
    policy_dir: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A shell that took the quotes for its own is the likely cause inline, and never in a file."""
    path = tmp_path / "limit.json"
    path.write_text("{maximum: 50}", encoding="utf-8")

    typed = grant(policy_dir, "limit={maximum: 50}")
    typed_err = capsys.readouterr().err
    read = grant(policy_dir, f"limit=@{path}")
    read_err = capsys.readouterr().err

    assert (typed, read) == (EXIT_FAILED, EXIT_FAILED)
    assert "write the object to a file and pass limit=@PATH" in typed_err
    assert "--constraint for argument 'limit' is not valid JSON" in read_err
    assert "@PATH" not in read_err
    assert store.grants_for(ANA) == ()


def test_a_wrong_value_is_named_by_its_field_and_never_repeated(
    store: InMemoryGrantStore, policy_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The message goes to a terminal and a build log; the value may be the thing fenced off."""
    code = grant(policy_dir, f'tenant={{"max_length": "{SECRET}"}}')
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert "'max_length'" in captured.err
    assert SECRET not in captured.err


def test_a_constraint_typed_with_no_argument_name_is_not_repeated_back(
    store: InMemoryGrantStore, policy_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """With nothing to split on, everything typed may be the constraint and its values."""
    code = grant(policy_dir, json.dumps({"allow": [SECRET]}))
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert "--constraint has no '='" in captured.err
    assert SECRET not in captured.err


def test_a_constraint_is_one_of_the_four_things_a_grant_confers_and_only_one_is_named(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(
            [
                "grant",
                str(ANA),
                "--role",
                "oncall",
                "--constraint",
                'limit={"maximum": 5}',
                "--store",
                "held://grants",
                "--policy",
                "file://./policies",
            ]
        )

    assert stopped.value.code == 2
    assert "not allowed with argument" in capsys.readouterr().err


# --- a constraint no value could satisfy --------------------------------------------------------


@pytest.mark.parametrize(
    ("constraint", "expected"),
    [
        ('limit={"minimum": 50, "maximum": 5}', "minimum 50 is above maximum 5"),
        ('region={"allow": ["eu"], "default": "us"}', "the configured default does not satisfy"),
        ('limit={"pattern": "[0-9"}', "cannot be satisfied"),
    ],
)
def test_an_unsatisfiable_constraint_is_refused_before_anything_is_decided_or_written(
    constraint: str,
    expected: str,
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = grant(policy_dir, constraint, "--action", "desk.search")
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert captured.out == ""
    assert "the constraint on argument" in captured.err
    assert expected in captured.err
    assert store.grants_for(ANA) == ()
    # Not even the decision: a grant the store would refuse is refused before the gate.
    assert sink.records == ()


def test_an_action_that_does_not_name_one_is_refused_before_anything_is_written(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = grant(policy_dir, 'limit={"maximum": 5}', "--action", "desk search")

    assert code == EXIT_FAILED
    assert "does not name an action" in capsys.readouterr().err
    assert store.grants_for(ANA) == ()
    assert sink.records == ()


# --- the proposal is governed -------------------------------------------------------------------


def test_a_policy_can_refuse_a_constraint_grant_and_still_permit_a_role(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policies = policy_directory(tmp_path, NO_CONSTRAINTS_POLICY)

    refused = grant(policies, 'limit={"maximum": 50}', "--action", "desk.search")
    err = capsys.readouterr().err
    permitted = main(["grant", str(ANA), "--role", "oncall", *wiring(policies)])

    assert refused == EXIT_FAILED
    assert "refused" in err
    assert "The grant store was not touched." in err
    assert permitted == EXIT_OK
    assert [record.spec.kind for record in store.grants_for(ANA)] == ["role"]
    assert kinds(sink.records) == [
        ("decision", "denied"),
        ("decision", "allowed"),
        ("mutation", "granted"),
    ]


def test_a_policy_can_decide_on_a_field_of_the_proposed_constraint(
    store: InMemoryGrantStore, sink: InMemoryAuditSink, tmp_path: Path
) -> None:
    policies = policy_directory(tmp_path, BOUNDED_POLICY)

    over = grant(policies, 'limit={"maximum": 500}', "--action", "desk.search")
    within = grant(policies, 'limit={"maximum": 50}', "--action", "desk.search")
    unbounded = grant(policies, 'status={"allow": ["open"]}', "--action", "desk.search")

    assert (over, within, unbounded) == (EXIT_FAILED, EXIT_OK, EXIT_OK)
    assert [spec.subject for spec in constraints_of(store)] == ["limit", "status"]
    assert sink.records[0].determining_policies == ("no-granted-maximum-above-100",)


def test_the_stored_argument_name_is_the_one_policy_returned(
    store: InMemoryGrantStore, sink: InMemoryAuditSink, policy_dir: Path
) -> None:
    """The operator may constrain ``limit`` and nothing else, and asks for ``amount``.

    Their own grant rejects the name and refills it, and the grant that lands is built from
    what came back rather than from the command line.
    """
    store.grant(
        GrantSpec(
            principal=ROOT,
            kind="constraint",
            subject="subject",
            action='Action::"admin.grant"',
            constraint=ArgumentConstraint(allow=("limit",), default="limit"),
        )
    )

    code = grant(policy_dir, 'amount={"maximum": 50}', "--action", "desk.search")

    assert code == EXIT_OK
    assert [spec.subject for spec in constraints_of(store)] == ["limit"]
    assert kinds(sink.records) == [("decision", "allowed"), ("mutation", "granted")]


def test_the_stored_constraint_is_the_one_policy_returned(
    store: InMemoryGrantStore, policy_dir: Path
) -> None:
    """The operator's own grant permits one constraint; any other proposal is refilled with it."""
    store.grant(
        GrantSpec(
            principal=ROOT,
            kind="constraint",
            subject="constraint",
            action='Action::"admin.grant"',
            constraint=ArgumentConstraint(allow=({"maximum": 10},), default={"maximum": 10}),
        )
    )

    code = grant(policy_dir, 'limit={"maximum": 5000, "default": 5000}', "--action", "desk.search")

    assert code == EXIT_OK
    (spec,) = constraints_of(store)
    assert spec.constraint == ArgumentConstraint(maximum=10)
    assert spec.constraint is not None
    assert spec.constraint.has_default is False


def test_a_constraint_policy_returned_is_read_as_strictly_as_one_that_was_typed(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The refill is grant data somebody wrote by hand, and a field it misspells is not stored."""
    store.grant(
        GrantSpec(
            principal=ROOT,
            kind="constraint",
            subject="constraint",
            action='Action::"admin.grant"',
            constraint=ArgumentConstraint(allow=({"maxmum": 10},), default={"maxmum": 10}),
        )
    )

    code = grant(policy_dir, 'limit={"maximum": 5000}', "--action", "desk.search")

    assert code == EXIT_FAILED
    assert (
        "the constraint policy returned for argument 'limit' sets 'maxmum', which is not a "
        "constraint field"
    ) in capsys.readouterr().err
    assert constraints_of(store) == []
    # The proposal was allowed and is on record as allowed; nothing was granted.
    assert kinds(sink.records) == [("decision", "allowed")]


def test_a_constraint_the_operator_may_not_grant_is_refused_when_nothing_refills_it(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Never stored as a bare argument name with no rules behind it."""
    store.grant(
        GrantSpec(
            principal=ROOT,
            kind="constraint",
            subject="constraint",
            action='Action::"admin.grant"',
            constraint=ArgumentConstraint(allow=({"maximum": 10},)),
        )
    )

    code = grant(policy_dir, 'limit={"maximum": 5000}', "--action", "desk.search")

    err = capsys.readouterr().err

    assert code == EXIT_FAILED
    assert "sentrykit: refused: argument 'constraint'" in err
    assert "The grant store was not touched." in err
    assert constraints_of(store) == []
    assert len(sink.records) == 1
    assert sink.records[0].decision == "deny"


# --- what is printed and recorded ---------------------------------------------------------------


def test_the_command_says_what_it_granted_readably(
    store: InMemoryGrantStore, policy_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = grant(
        policy_dir,
        'limit={"maximum": 50, "default": 20}',
        "--action",
        "desk.search",
        "--reason",
        "trial account",
    )
    out = capsys.readouterr().out.splitlines()

    assert code == EXIT_OK
    (record,) = store.grants_for(ANA)
    assert out == [
        "Granted constraint 'limit' to User::\"ana\".",
        f"  grant id: {record.id}",
        "  action:   desk.search",
        '  rules:    {"has_default": true, "maximum": 50, "required": false}',
        "  expires:  never",
        "  reason:   trial account",
    ]


def test_a_constraint_on_every_action_is_printed_as_that(
    store: InMemoryGrantStore, policy_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    grant(policy_dir, 'order_id={"max_length": 36}')

    assert "  action:   every action" in capsys.readouterr().out.splitlines()


def test_json_output_is_the_grant_record_with_its_described_constraint(
    store: InMemoryGrantStore, policy_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = grant(
        policy_dir, 'limit={"maximum": 50, "default": 20}', "--action", "desk.search", "--json"
    )
    payload = json.loads(capsys.readouterr().out)

    assert code == EXIT_OK
    (record,) = store.grants_for(ANA)
    assert payload == {
        "outcome": "granted",
        "grant": json.loads(json.dumps(record.as_record(), default=str)),
    }
    assert payload["grant"]["kind"] == "constraint"
    assert payload["grant"]["subject"] == "limit"
    assert payload["grant"]["action"] == "desk.search"
    assert payload["grant"]["constraint"] == {
        "maximum": 50,
        "required": False,
        "has_default": True,
    }


def test_the_mutation_record_carries_the_constraint_as_the_grant_record_describes_it(
    store: InMemoryGrantStore, sink: InMemoryAuditSink, policy_dir: Path
) -> None:
    grant(policy_dir, 'limit={"maximum": 50, "default": 20}', "--action", "desk.search")

    (record,) = store.grants_for(ANA)
    decision, mutation = sink.records
    assert decision.action == 'Action::"admin.grant"'
    assert decision.proposed["kind"] == "constraint"
    assert decision.proposed["subject"] == "limit"
    assert mutation.kind == "mutation"
    assert mutation.principal.uid == str(ROOT)
    assert mutation.grant is not None
    assert mutation.grant["id"] == record.id
    assert mutation.grant["subject"] == "limit"
    assert mutation.grant["action"] == "desk.search"
    assert mutation.grant["constraint"] == {"maximum": 50, "required": False, "has_default": True}


@pytest.mark.parametrize("as_json", [False, True])
def test_a_default_value_is_stored_and_is_neither_printed_nor_recorded(
    as_json: bool,
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A per-principal default is a value, often somebody's tenant id, and not a rule.

    The grant record says that one exists. The record of the decision that permitted the grant
    carries the proposal as an argument, and must not carry the value in with it.
    """
    declared = json.dumps({"pattern": "tenant-[a-z0-9-]+", "default": SECRET})
    extra = ["--json"] if as_json else []

    code = grant(policy_dir, f"tenant={declared}", "--action", "desk.search", *extra)
    captured = capsys.readouterr()
    listed = main(["grants", str(ANA), "--store", "held://grants", *extra])
    captured_listing = capsys.readouterr()

    assert (code, listed) == (EXIT_OK, EXIT_OK)
    (spec,) = constraints_of(store)
    assert spec.constraint is not None
    assert spec.constraint.default == SECRET
    decision, mutation = sink.records
    assert decision.masked == {"constraint.default": "redact"}
    assert decision.proposed["constraint"]["pattern"] == "tenant-[a-z0-9-]+"
    for record in (decision, mutation):
        assert SECRET not in record.model_dump_json()
    for text in (captured.out, captured.err, captured_listing.out, captured_listing.err):
        assert SECRET not in text


# --- grants and revoke --------------------------------------------------------------------------


def test_the_listing_shows_a_constraint_grant_with_its_rules(
    store: InMemoryGrantStore, policy_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    grant(policy_dir, 'limit={"maximum": 50, "default": 20}', "--action", "desk.search")
    main(["grant", str(ANA), "--role", "oncall", *wiring(policy_dir)])
    capsys.readouterr()

    code = main(["grants", str(ANA), "--store", "held://grants"])
    out = capsys.readouterr().out.splitlines()

    assert code == EXIT_OK
    constrained, role = store.grants_for(ANA)
    assert out == [
        'User::"ana" holds 2 grant(s).',
        f"  id={constrained.id}  kind=constraint  subject=limit  value=-  action=desk.search  "
        'expires_at=-  revoked_at=-  constraint={"has_default": true, "maximum": 50, '
        '"required": false}',
        f"  id={role.id}  kind=role  subject=oncall  value=-  action=*  expires_at=-  revoked_at=-",
    ]


def test_the_listing_as_json_is_the_grant_record(
    store: InMemoryGrantStore, policy_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    grant(policy_dir, 'limit={"maximum": 50, "default": 20}', "--action", "desk.search")
    capsys.readouterr()

    main(["grants", str(ANA), "--store", "held://grants", "--json"])
    (listed,) = json.loads(capsys.readouterr().out)["grants"]

    (record,) = store.grants_for(ANA)
    assert listed == json.loads(json.dumps(record.as_record(), default=str))


def test_revoking_a_constraint_grant_lifts_the_constraint_and_is_recorded(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    grant(policy_dir, 'limit={"maximum": 50}', "--action", "desk.search")
    (record,) = store.grants_for(ANA)
    capsys.readouterr()

    code = main(["revoke", record.id, "--reason", "trial ended", *wiring(policy_dir)])
    out = capsys.readouterr().out.splitlines()

    assert code == EXIT_OK
    assert out[0] == "Revoked constraint 'limit' from User::\"ana\"."
    assert store.grants_for(ANA) == ()
    materialized = store.get_principal(ANA)
    assert materialized is None or not materialized.constraints_for(SEARCH)
    (withdrawn,) = store.grants_for(ANA, include_inactive=True)
    assert withdrawn.revoked_reason == "trial ended"
    assert kinds(sink.records) == [
        ("decision", "allowed"),
        ("mutation", "granted"),
        ("decision", "allowed"),
        ("mutation", "revoked"),
    ]
    revocation = sink.records[-1]
    assert revocation.grant is not None
    assert revocation.grant["constraint"] == {
        "maximum": 50,
        "required": False,
        "has_default": False,
    }


# --- --app: the argument name is compared with the application ----------------------------------


def test_with_an_application_a_name_the_callable_accepts_is_granted(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = grant(
        policy_dir, 'limit={"maximum": 50}', "--action", "desk.search", "--app", application
    )
    captured = capsys.readouterr()

    assert code == EXIT_OK
    assert captured.err == ""
    assert [spec.subject for spec in constraints_of(store)] == ["limit"]
    assert kinds(sink.records) == [("decision", "allowed"), ("mutation", "granted")]


def test_with_an_application_a_misspelled_name_is_refused_and_nothing_is_written(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = grant(
        policy_dir, 'limt={"maximum": 50}', "--action", "desk.search", "--app", application
    )
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert captured.out == ""
    assert captured.err == (
        f"sentrykit: --app {application}: the grant was not made. For desk.search, the "
        f"constraint names 'limt', but {application}.search_orders "
        '(Action::"desk.search") has no parameter of that name, so it bounds nothing '
        "(parameters: limit, query, status). The grant store was not touched.\n"
    )
    assert store.grants_for(ANA) == ()
    # Refused ahead of the gate: no decision to allow it, and no mutation.
    assert sink.records == ()


def test_without_an_application_the_same_misspelled_name_is_written(
    store: InMemoryGrantStore, sink: InMemoryAuditSink, policy_dir: Path
) -> None:
    """A store knows nothing about signatures; the comparison is what ``--app`` adds."""
    code = grant(policy_dir, 'limt={"maximum": 50}', "--action", "desk.search")

    assert code == EXIT_OK
    assert [spec.subject for spec in constraints_of(store)] == ["limt"]


def test_a_name_another_actions_callable_accepts_does_not_excuse_the_grant(
    store: InMemoryGrantStore, application: str, policy_dir: Path
) -> None:
    """``amount`` is a parameter of the refund, and bounds nothing on the search."""
    code = grant(
        policy_dir, 'amount={"maximum": 50}', "--action", "desk.search", "--app", application
    )

    assert code == EXIT_FAILED
    assert store.grants_for(ANA) == ()


def test_a_constraint_on_every_action_is_refused_only_when_no_callable_accepts_the_name(
    store: InMemoryGrantStore,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    somewhere = grant(policy_dir, 'amount={"maximum": 50}', "--app", application)
    nowhere = grant(policy_dir, 'tenant={"max_length": 8}', "--app", application)
    err = capsys.readouterr().err

    assert (somewhere, nowhere) == (EXIT_OK, EXIT_FAILED)
    assert [(spec.subject, spec.action) for spec in constraints_of(store)] == [("amount", "*")]
    assert "For every action, the constraint names 'tenant'" in err
    assert "(parameters: amount, limit, order_id, query, reason, status)" in err


def test_an_action_the_application_does_not_protect_is_granted_with_a_warning(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """One store can serve two applications, so the name was compared with nothing."""
    code = grant(
        policy_dir,
        'rows={"maximum": 50}',
        "--action",
        "desk.export",
        "--app",
        application,
        "--json",
    )
    captured = capsys.readouterr()
    warning = (
        f"--app {application}: no callable in the application is protected as desk.export, "
        "so the argument name 'rows' was compared with nothing"
    )

    assert code == EXIT_OK
    assert captured.err == f"sentrykit: warning: {warning}\n"
    assert json.loads(captured.out)["warnings"] == [warning]
    assert [(spec.subject, spec.action) for spec in constraints_of(store)] == [
        ("rows", "desk.export")
    ]
    assert kinds(sink.records) == [("decision", "allowed"), ("mutation", "granted")]


def test_a_checked_grant_says_in_json_that_it_raised_no_warning(
    store: InMemoryGrantStore,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    grant(
        policy_dir,
        'limit={"maximum": 50}',
        "--action",
        "desk.search",
        "--app",
        application,
        "--json",
    )

    assert json.loads(capsys.readouterr().out)["warnings"] == []


def test_a_parameter_the_framework_supplies_is_refused_as_that(
    store: InMemoryGrantStore,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = grant(
        policy_dir, 'db={"max_length": 8}', "--action", "desk.refund", "--app", application
    )

    assert code == EXIT_FAILED
    assert (
        f"For desk.refund, the constraint names 'db', which the framework supplies to "
        f"{application}.refund and no caller proposes, so it bounds nothing."
    ) in capsys.readouterr().err
    assert store.grants_for(ANA) == ()


def test_a_callable_that_takes_any_keyword_accepts_any_name(
    store: InMemoryGrantStore, application: str, notes: str, policy_dir: Path
) -> None:
    """For its own action, and for a constraint on every action, which reaches it too."""
    own = grant(policy_dir, 'colour={"max_length": 8}', "--action", "desk.note", "--app", notes)
    every = grant(policy_dir, 'tenant={"max_length": 8}', "--app", application, "--app", notes)

    assert (own, every) == (EXIT_OK, EXIT_OK)
    assert [spec.subject for spec in constraints_of(store)] == ["colour", "tenant"]


def test_the_refusal_never_repeats_a_value_the_constraint_carries(
    store: InMemoryGrantStore,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    declared = json.dumps({"allow": [SECRET], "default": SECRET})

    code = grant(policy_dir, f"tenant={declared}", "--action", "desk.search", "--app", application)
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert "'tenant'" in captured.err
    assert SECRET not in captured.err
    assert SECRET not in captured.out


CASES = [
    ("limit", "desk.search"),
    ("limt", "desk.search"),
    ("limt", 'Action::"desk.search"'),
    ("limt", "  desk.search "),
    ("limt", 'Tool::"desk.search"'),
    ("amount", "desk.search"),
    ("amount", "desk.refund"),
    ("db", "desk.refund"),
    ("rows", "desk.export"),
    ("amount", "*"),
    ("tenant", "*"),
]
"""An argument and an action, in the spellings a grant can carry them."""


@pytest.mark.parametrize(("argument", "action"), CASES)
def test_the_write_refuses_exactly_the_grants_validation_would_report(
    argument: str,
    action: str,
    store: InMemoryGrantStore,
    application: str,
    tmp_path: Path,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """One rule, asked at two moments.

    The grant is written without ``--app`` and read back by ``policy validate --app
    --grants``; then the same grant is attempted with ``--app``. What validation reports as an
    error is what the write refuses, and what it reports as a warning is what the write warns
    about and makes.
    """
    declared = f'{argument}={{"max_length": 8}}'
    assert grant(policy_dir, declared, "--action", action) == EXIT_OK
    capsys.readouterr()
    main(
        [
            "policy",
            "validate",
            str(policy_dir),
            "--app",
            application,
            "--grants",
            "held://grants",
            "--json",
        ]
    )
    report = json.loads(capsys.readouterr().out)
    stored_before = len(store.grants_for(ANA))

    code = grant(policy_dir, declared, "--action", action, "--app", application)
    captured = capsys.readouterr()

    assert (code == EXIT_FAILED) is bool(report["unbound_grant_arguments"])
    assert ("sentrykit: warning: " in captured.err) is bool(report["grant_warnings"])
    assert len(store.grants_for(ANA)) == stored_before + (1 if code == EXIT_OK else 0)


def test_a_name_policy_put_in_place_of_the_operators_is_held_to_the_same_rule(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """What is compared is what would be stored, and policy may have changed it.

    The operator's own grant refills the argument name with one the search does not have. The
    name they typed was right; the one that came back is not, and it is refused after the
    decision and before the store is written.
    """
    store.grant(
        GrantSpec(
            principal=ROOT,
            kind="constraint",
            subject="subject",
            action='Action::"admin.grant"',
            constraint=ArgumentConstraint(allow=("limt",), default="limt"),
        )
    )

    code = grant(
        policy_dir, 'limit={"maximum": 50}', "--action", "desk.search", "--app", application
    )
    err = capsys.readouterr().err

    assert code == EXIT_FAILED
    assert "Policy changed the proposal, and for desk.search, the constraint names 'limt'" in err
    assert "The grant store was not touched." in err
    assert constraints_of(store) == []
    assert kinds(sink.records) == [("decision", "allowed")]


# --- --app: the option itself -------------------------------------------------------------------


def test_an_application_given_with_another_kind_of_grant_is_not_imported(
    store: InMemoryGrantStore,
    workspace: Path,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A role names no argument, so there is nothing to compare and nothing is loaded."""
    code = main(
        [
            "grant",
            str(ANA),
            "--role",
            "oncall",
            "--app",
            "no_such_application",
            "--json",
            *wiring(policy_dir),
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert code == EXIT_OK
    assert payload["warnings"] == []
    assert [record.spec.kind for record in store.grants_for(ANA)] == ["role"]
    assert "no_such_application" not in sys.modules


def test_an_application_that_does_not_load_fails_the_grant_before_anything_is_written(
    store: InMemoryGrantStore,
    sink: InMemoryAuditSink,
    workspace: Path,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = grant(policy_dir, 'limit={"maximum": 50}', "--app", "no_such_application")
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert "--app 'no_such_application' could not be loaded: ModuleNotFoundError" in captured.err
    assert captured.err.count("\n") == 1
    assert store.grants_for(ANA) == ()
    assert sink.records == ()


def test_an_application_that_protects_nothing_fails_the_grant_rather_than_passing_it(
    store: InMemoryGrantStore,
    workspace: Path,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A name compared with no signature at all has not been compared."""
    unprotected = module(workspace, "constraintplain", UNPROTECTED)

    code = grant(policy_dir, 'limit={"maximum": 50}', "--app", unprotected)

    assert code == EXIT_FAILED
    assert (
        f"--app {unprotected}: nothing imported protects a callable, so there is no signature "
        "to check a constraint against"
    ) in capsys.readouterr().err
    assert store.grants_for(ANA) == ()


def test_the_admin_callables_are_not_mistaken_for_the_applications(
    store: InMemoryGrantStore,
    application: str,
    policy_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``subject`` is a parameter of the command's own governed call, not of the application."""
    code = grant(policy_dir, 'subject={"max_length": 8}', "--app", application)

    assert code == EXIT_FAILED
    assert "the constraint names 'subject'" in capsys.readouterr().err


def test_the_parser_reads_the_two_options() -> None:
    parsed = build_parser().parse_args(
        [
            "grant",
            str(ANA),
            "--constraint",
            'limit={"maximum": 50}',
            "--app",
            "myservice.api",
            "--app",
            "myservice.tools:build",
            "--store",
            "memory://",
            "--policy",
            "file://./policies",
        ]
    )

    assert parsed.constraint == 'limit={"maximum": 50}'
    assert parsed.app == ["myservice.api", "myservice.tools:build"]
    assert (parsed.role, parsed.parent, parsed.attribute) == (None, None, None)


def test_the_help_says_what_the_application_is_compared_with(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        main(["grant", "--help"])
    text = " ".join(capsys.readouterr().out.split())

    assert "--constraint ARGUMENT=JSON" in text
    assert "ARGUMENT=@PATH reads the object from a UTF-8 file" in text
    assert "--app MODULE[:FACTORY]" in text
    assert "A grant of any other kind names no argument" in text


# --- what the documentation prints --------------------------------------------------------------

PAGE = Path(__file__).resolve().parents[2] / "docs" / "policies.md"

DOCUMENTED_ID = "1c9e4b7a52d84f06a3b1e8d2c6f0a947"
"""The grant id the page shows. A store draws one at random, so the test fixes it."""

DOCUMENTED_SERVICE = """
from sentrykit import protect


@protect(action="desk.search")
def search_orders(query: str, limit: int = 10, status: str = "open") -> list[str]:
    return []


@protect(action="desk.refund")
def refund(order_id: str, amount: int) -> None:
    return None
"""

DOCUMENTED_PERMIT = """
@id("root-may-administer-grants")
permit (
  principal in Role::"admin",
  action in [Action::"admin.grant", Action::"admin.revoke"],
  resource == Resource::"admin.grants"
);
"""
"""The permit the page tells an operator to write."""

DOCUMENTED_STEWARDS = """@id("only-stewards-grant-constraints")
forbid (
  principal,
  action == Action::"admin.grant",
  resource == Resource::"admin.grants"
) when {
  context.args.kind == "constraint"
} unless {
  principal in Role::"data-steward"
};
"""
"""The forbid the page prints for who may grant a constraint at all."""

DOCUMENTED_WIRING = [
    "--store",
    "jsonfile://./var/grants.json",
    "--policy",
    "file://./policies",
    "--as",
    'User::"root"',
]
"""The wiring flags as the page spells them."""


def printed_after(marker: str) -> list[str]:
    """The lines of the first ``text`` block the page prints after ``marker``."""
    page = PAGE.read_text(encoding="utf-8")
    after = page[page.index(marker) :]
    block = after[after.index("```text\n") + len("```text\n") :]
    return block[: block.index("```")].rstrip("\n").split("\n")


@pytest.fixture
def documented(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The service, the policy directory and the store the page's commands are run against.

    Built as the page describes them: ``myservice.api`` protects a search and a refund, the
    policy directory holds the permit the page tells an operator to write, and the grant file
    holds the first operator, seeded in provisioning code. The audit sink comes from the
    environment, as it does in a deployment.
    """
    package = workspace / "myservice"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "api.py").write_text(DOCUMENTED_SERVICE, encoding="utf-8")
    directory = workspace / "policies"
    directory.mkdir()
    (directory / "admin.cedar").write_text(DOCUMENTED_PERMIT, encoding="utf-8")
    seeded = JsonFileGrantStore(workspace / "var" / "grants.json")
    seeded.add_entity(Entity(EntityRef("Role", "admin")))
    seeded.add_entity(Entity(EntityRef("Role", "data-steward")))
    seeded.grant(GrantSpec(principal=ROOT, kind="role", subject="admin", granted_by="bootstrap"))
    seeded.close()
    monkeypatch.setenv("SENTRYKIT_AUDIT_SINK", "held://log")
    monkeypatch.setattr("sentrykit.stores.memory.uuid4", lambda: UUID(hex=DOCUMENTED_ID))
    return workspace


def test_the_documented_grant_prints_what_the_page_prints(
    documented: Path, sink: InMemoryAuditSink, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command on the page, run as it is printed, and then the listing the page shows."""
    command = (
        'sentrykit grant \'User::"ana"\' --constraint \'limit={"maximum": 50, "default": 20}\''
    )
    assert command in PAGE.read_text(encoding="utf-8")

    code = main(
        [
            "grant",
            'User::"ana"',
            "--constraint",
            'limit={"maximum": 50, "default": 20}',
            "--action",
            "desk.search",
            "--app",
            "myservice.api",
            "--reason",
            "trial account",
            *DOCUMENTED_WIRING,
        ]
    )
    granted = capsys.readouterr()
    listed = main(["grants", 'User::"ana"', "--store", "jsonfile://./var/grants.json"])
    listing = capsys.readouterr()

    assert (code, listed) == (EXIT_OK, EXIT_OK)
    assert granted.err == ""
    assert granted.out.rstrip("\n").split("\n") == printed_after(command)
    assert listing.out.rstrip("\n").split("\n") == printed_after(
        "withdraws it by id like any other:"
    )
    decision, mutation = sink.records
    assert decision.masked == {"constraint.default": "redact"}
    assert mutation.grant is not None
    assert mutation.grant["constraint"] == {"maximum": 50, "required": False, "has_default": True}


def test_the_documented_refusal_is_the_refusal(
    documented: Path, sink: InMemoryAuditSink, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            "grant",
            'User::"ana"',
            "--constraint",
            'limt={"maximum": 50, "default": 20}',
            "--action",
            "desk.search",
            "--app",
            "myservice.api",
            *DOCUMENTED_WIRING,
        ]
    )
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert captured.out == ""
    assert captured.err.rstrip("\n").split("\n") == printed_after(
        "argument, the action and the parameters the callable does accept:"
    )
    assert sink.records == ()


def test_the_documented_file_form_reads_the_object_from_the_file(
    documented: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    page = PAGE.read_text(encoding="utf-8")
    assert "--constraint status=@status.json --action desk.search" in page
    (documented / "status.json").write_text(
        '{"allow": ["open", "closed"], "default": "open"}\n', encoding="utf-8"
    )

    code = main(
        [
            "grant",
            'User::"ana"',
            "--constraint",
            "status=@status.json",
            "--action",
            "desk.search",
            *DOCUMENTED_WIRING,
        ]
    )

    assert code == EXIT_OK
    assert '  rules:    {"allow": ["open", "closed"], "has_default": true, "required": false}' in (
        capsys.readouterr().out.splitlines()
    )


def test_the_documented_forbid_decides_who_may_grant_a_constraint(
    documented: Path, sink: InMemoryAuditSink
) -> None:
    """The policy is loaded as the page prints it: refused, then permitted to a steward."""
    assert DOCUMENTED_STEWARDS in PAGE.read_text(encoding="utf-8")
    (documented / "policies" / "stewards.cedar").write_text(DOCUMENTED_STEWARDS, encoding="utf-8")
    argv = [
        "grant",
        'User::"ana"',
        "--constraint",
        'limit={"maximum": 50}',
        "--action",
        "desk.search",
        *DOCUMENTED_WIRING,
    ]

    refused = main(argv)
    role = main(["grant", 'User::"ana"', "--role", "oncall", *DOCUMENTED_WIRING])
    stewards = JsonFileGrantStore(documented / "var" / "grants.json")
    stewards.grant(GrantSpec(principal=ROOT, kind="role", subject="data-steward"))
    stewards.close()
    permitted = main(argv)

    assert (refused, role, permitted) == (EXIT_FAILED, EXIT_OK, EXIT_OK)
    assert sink.records[0].determining_policies == ("only-stewards-grant-constraints",)
    assert kinds(sink.records) == [
        ("decision", "denied"),
        ("decision", "allowed"),
        ("mutation", "granted"),
        ("decision", "allowed"),
        ("mutation", "granted"),
    ]


def test_the_operator_the_page_holds_to_one_role_cannot_grant_a_constraint_under_its_name(
    documented: Path, sink: InMemoryAuditSink, capsys: pytest.CaptureFixture[str]
) -> None:
    """The page's operator, held to ``oncall``, asks for a constraint on ``limit``.

    Their own grant refills the name with ``oncall``, which no callable has, and the second
    comparison refuses it once policy has answered. One record: the decision.
    """
    scoped = JsonFileGrantStore(documented / "var" / "grants.json")
    scoped.grant(
        GrantSpec(
            principal=ROOT,
            kind="constraint",
            subject="subject",
            action='Action::"admin.grant"',
            constraint=ArgumentConstraint(
                allow=("oncall",), default="oncall", policy="grant-admin-scope"
            ),
        )
    )
    scoped.close()

    code = main(
        [
            "grant",
            'User::"ana"',
            "--constraint",
            'limit={"maximum": 50}',
            "--action",
            "desk.search",
            "--app",
            "myservice.api",
            *DOCUMENTED_WIRING,
        ]
    )
    err = capsys.readouterr().err

    assert code == EXIT_FAILED
    assert "Policy changed the proposal, and for desk.search, the constraint names 'oncall'" in err
    held = JsonFileGrantStore(documented / "var" / "grants.json")
    assert held.grants_for('User::"ana"') == ()
    held.close()
    assert kinds(sink.records) == [("decision", "allowed")]
