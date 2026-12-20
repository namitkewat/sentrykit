"""A constraint grant on a misspelled argument: stopped at the write, or found afterwards.

A constraint grant names an argument, and a grant store knows nothing about signatures, so a
grant on ``limt`` is stored as readily as one on ``limit`` — and bounds nothing, while whoever
lists the grants reads a restriction. There are two moments to catch it, and one rule for both.

``sentrykit grant --app`` compares the name with the application *before* the grant is made:
the misspelling is refused, nothing is decided and nothing is written. Without ``--app`` the
same command line writes the grant, and ``sentrykit policy validate --app --grants`` then reads
it back out of the store and reports it, naming the id to revoke.

The store and the sink are ``scenario://cli``, the shared backend ``conftest.py`` registers, so
the grant one command writes is the grant the next command reads.
"""

from __future__ import annotations

import importlib
import itertools
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from sentrykit.cedar import EntityRef
from sentrykit.cli import main
from sentrykit.context import establish
from sentrykit.engine import install
from sentrykit.stores.base import GrantSpec

if TYPE_CHECKING:  # pragma: no cover - annotations only; pytest supplies the fixtures
    from conftest import AuditLog, SharedGrantStore

CLI_DSN = "scenario://cli"
"""One DSN for both the grant store and the audit sink, as a deployment would use one each."""

ROOT = 'User::"root"'
ANA = 'User::"ana"'

POLICIES = """
@id("root-may-administer-grants")
permit (
  principal == User::"root",
  action in [Action::"admin.grant", Action::"admin.revoke"],
  resource == Resource::"admin.grants"
);

@id("anyone-may-search")
permit (
  principal,
  action == Action::"desk.search",
  resource
);
"""
"""Who may administer grants, and the one action the application protects."""

APPLICATION = """
from sentrykit import protect


@protect(action="desk.search")
def search_orders(query: str, limit: int = 10) -> dict[str, object]:
    return {"query": query, "limit": limit}
"""

_NAMES = itertools.count()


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
    """An importable module in the working directory, protecting one search."""
    name = f"scenariodesk_{next(_NAMES)}"
    (workspace / f"{name}.py").write_text(APPLICATION, encoding="utf-8")
    return name


@pytest.fixture
def policies(workspace: Path) -> Path:
    """The policy directory both the admin commands and the application are decided by."""
    directory = workspace / "policies"
    directory.mkdir()
    (directory / "desk.cedar").write_text(POLICIES, encoding="utf-8")
    return directory


@pytest.fixture
def operator(shared_store: SharedGrantStore) -> SharedGrantStore:
    """Seed the operator: ``--as`` is resolved through the store like anyone else."""
    shared_store.grant(GrantSpec(principal=EntityRef("User", "root"), kind="role", subject="admin"))
    return shared_store


def _grant_argv(policies: Path, argument: str, *rest: str) -> list[str]:
    """Build a constraint grant on ``argument``, differing only in the name and the extras."""
    return [
        "grant",
        ANA,
        "--constraint",
        f'{argument}={{"maximum": 50, "default": 20}}',
        "--action",
        "desk.search",
        "--reason",
        "trial account",
        *rest,
        "--store",
        CLI_DSN,
        "--sink",
        CLI_DSN,
        "--policy",
        f"file://{policies.as_posix()}",
        "--as",
        ROOT,
    ]


@pytest.mark.scenario
def test_a_misspelled_argument_is_refused_at_the_write_when_the_application_is_named(
    policies: Path,
    application: str,
    operator: SharedGrantStore,
    shared_log: AuditLog,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(_grant_argv(policies, "limt", "--app", application))
    err = capsys.readouterr().err

    assert code == 1
    assert "the constraint names 'limt'" in err
    assert 'Action::"desk.search"' in err
    assert "(parameters: limit, query)" in err
    assert "The grant store was not touched." in err
    assert operator.grants_for(ANA) == ()
    # Refused ahead of the gate, so there is no decision to record and no mutation.
    assert shared_log.outcomes == []


@pytest.mark.scenario
def test_the_same_grant_without_the_application_is_written_and_validation_then_reports_it(
    policies: Path,
    application: str,
    operator: SharedGrantStore,
    shared_log: AuditLog,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(_grant_argv(policies, "limt"))

    assert code == 0
    (held,) = operator.grants_for(ANA)
    assert (held.spec.kind, held.spec.subject, held.spec.action) == (
        "constraint",
        "limt",
        "desk.search",
    )
    assert shared_log.outcomes == [("decision", "allowed"), ("mutation", "granted")]
    capsys.readouterr()

    validated = main(
        ["policy", "validate", str(policies), "--app", application, "--grants", CLI_DSN, "--json"]
    )
    report = json.loads(capsys.readouterr().out)

    assert validated == 1
    assert report["constraint_grants"] == 1
    assert report["unbound_grant_arguments"] == [
        f"grant {held.id} to {ANA} for desk.search: the constraint names 'limt', but "
        f'{application}.search_orders (Action::"desk.search") has no parameter of that name, '
        "so it bounds nothing (parameters: limit, query)"
    ]
    # Validation reads and reports; it decides nothing and writes nothing.
    assert shared_log.outcomes == [("decision", "allowed"), ("mutation", "granted")]


@pytest.mark.scenario
def test_the_correctly_spelled_grant_is_written_and_narrows_the_call_it_governs(
    policies: Path,
    application: str,
    operator: SharedGrantStore,
    shared_log: AuditLog,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The grant the command wrote is the one the application's governor then applies.

    The caller asks for 500. The granted maximum rejects it and the granted default fills the
    gap, so the call runs at 20 — the principal's own default, not the bound it breached.
    """
    assert main(_grant_argv(policies, "limit", "--app", application)) == 0
    assert shared_log.outcomes == [("decision", "allowed"), ("mutation", "granted")]

    validated = main(
        ["policy", "validate", str(policies), "--app", application, "--grants", CLI_DSN]
    )
    assert validated == 0
    assert "grants:     passed" in capsys.readouterr().out

    install(policy_source=f"file://{policies.as_posix()}", grant_store=CLI_DSN, audit_sink=CLI_DSN)
    ana = operator.get_principal(ANA)
    assert ana is not None
    search_orders = importlib.import_module(application).search_orders
    with establish(ana):
        result = search_orders(query="late", limit=500)

    assert result["limit"] == 20
    # One more record, for the one governed call, and it says what was put in the gap.
    assert shared_log.outcomes == [
        ("decision", "allowed"),
        ("mutation", "granted"),
        ("decision", "allowed"),
    ]
    assert shared_log.records[-1].defaults_applied == {"limit": 20}
