"""``sentrykit policy validate --app`` reads ceilings against the callables they are for.

A ceiling names arguments and a policy file knows nothing about signatures, so
``{"limt": {"maximum": 100}}`` loads, type-checks and bounds nothing. These tests pin the
check that finds it, what the check compares with what, and the cases it must not flag.
"""

from __future__ import annotations

import gc
import itertools
import json
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from sentrykit import protect
from sentrykit.cedar import ActionScope, EntityRef, policy_annotations
from sentrykit.cli import EXIT_FAILED, EXIT_OK, main
from sentrykit.decorator import protected_callables, protected_meta

_NAMES = itertools.count()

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


@protect(action="desk.note")
def note(order_id: str, **fields: str) -> None:
    return None
"""


def ceiling(policy_id: str, head: str, rules: dict[str, object]) -> str:
    declared = json.dumps(rules).replace("\\", "\\\\").replace('"', '\\"')
    return (
        f'@id("{policy_id}")\n@constraints("{declared}")\npermit (principal, {head}, resource);\n'
    )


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
def application(workspace: Path) -> Callable[..., str]:
    """Write an importable module into the working directory and return its name."""

    def write(source: str = APPLICATION) -> str:
        name = f"deskapp_{next(_NAMES)}"
        (workspace / f"{name}.py").write_text(source, encoding="utf-8")
        return name

    return write


@pytest.fixture
def policies(workspace: Path) -> Callable[..., str]:
    """Write a policy directory holding the given policies and return its path."""

    def write(*texts: str) -> str:
        directory = workspace / "policies"
        directory.mkdir(exist_ok=True)
        (directory / "desk.cedar").write_text("\n".join(texts), encoding="utf-8")
        return str(directory)

    return write


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, object]]:
    code = main(["policy", "validate", *argv, "--json"])
    return code, json.loads(capsys.readouterr().out)


# --- what the head of a policy names ---------------------------------------------------------


def test_the_head_of_a_policy_says_which_actions_it_names() -> None:
    text = """
    @id("one") permit (principal, action == Action::"desk.search", resource);
    @id("some") permit (principal, action in [Action::"a", Action::"b"], resource);
    @id("any") permit (principal, action, resource);
    @id("group") forbid (principal, action in Action::"readers", resource);
    """

    scopes = {entry.declared_id: entry.action_scope for entry in policy_annotations(text)}

    assert scopes == {
        "one": ActionScope("exact", (EntityRef("Action", "desk.search"),)),
        "some": ActionScope("listed", (EntityRef("Action", "a"), EntityRef("Action", "b"))),
        "any": ActionScope(),
        "group": ActionScope("listed", (EntityRef("Action", "readers"),)),
    }


def test_a_list_of_one_action_reads_the_same_as_the_action_alone() -> None:
    """Cedar renders both the same way, and both reach whatever is a member of the action."""
    listed, alone = policy_annotations(
        'permit (principal, action in [Action::"a"], resource);'
        'permit (principal, action in Action::"a", resource);'
    )

    assert listed.action_scope == alone.action_scope
    assert listed.action_scope.kind == "listed"


def test_a_condition_on_the_action_does_not_narrow_the_scope() -> None:
    text = 'permit (principal, action, resource) when { action == Action::"desk.search" };'

    (entry,) = policy_annotations(text)

    assert entry.action_scope.kind == "open"


# --- what an application protects ------------------------------------------------------------


def test_protected_callables_are_listed_in_the_order_they_were_protected() -> None:
    @protect(action="order.first")
    def first() -> None: ...

    @protect(action="order.second")
    def second() -> None: ...

    listed = protected_callables()

    assert listed.index(first) < listed.index(second)
    assert str(protected_meta(listed[listed.index(first)]).action) == 'Action::"order.first"'


def test_a_protected_callable_nothing_refers_to_is_forgotten() -> None:
    def actions() -> list[str]:
        return [str(meta.action) for meta in map(protected_meta, protected_callables()) if meta]

    def declare() -> list[str]:
        @protect(action="order.gone")
        def gone() -> None: ...

        return actions()

    while_alive = declare()
    gc.collect()

    assert 'Action::"order.gone"' in while_alive
    assert 'Action::"order.gone"' not in actions()


# --- the check ---------------------------------------------------------------------------------


def test_a_ceiling_on_a_misspelled_argument_fails_and_names_the_real_ones(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory = policies(
        ceiling("search", 'action == Action::"desk.search"', {"limt": {"maximum": 100}})
    )
    name = application()

    code, payload = run(capsys, directory, "--app", name)

    assert code == EXIT_FAILED
    (finding,) = payload["unbound_ceiling_arguments"]
    assert "'search'" in finding
    assert "'limt'" in finding
    assert f'{name}.search_orders (Action::"desk.search") has no parameter of that name' in finding
    assert "parameters: limit, query, status" in finding
    assert payload["protected_callables"] == 3


def test_the_same_directory_passes_without_the_application(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    """The gap as it was: nothing to compare the name with, so nothing to report."""
    directory = policies(
        ceiling("search", 'action == Action::"desk.search"', {"limt": {"maximum": 100}})
    )

    code, payload = run(capsys, directory)

    assert code == EXIT_OK
    assert payload["applications"] == []
    assert payload["unbound_ceiling_arguments"] == []


def test_ceilings_that_name_real_arguments_pass(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory = policies(
        ceiling(
            "search",
            'action == Action::"desk.search"',
            {"limit": {"maximum": 100}, "status": {"allow": ["open", "closed"]}},
        ),
        ceiling("refund", 'action == Action::"desk.refund"', {"amount": {"maximum": 500}}),
    )

    code = main(["policy", "validate", directory, "--app", application()])
    out = capsys.readouterr().out

    assert code == EXIT_OK
    assert "(3 protected callable(s))" in out
    assert "arguments:  passed" in out


def test_an_exact_scope_is_not_excused_by_another_callable_accepting_the_name(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``amount`` is a parameter of the refund, and bounds nothing on the search."""
    directory = policies(
        ceiling("search", 'action == Action::"desk.search"', {"amount": {"maximum": 5}})
    )

    code, payload = run(capsys, directory, "--app", application())

    assert code == EXIT_FAILED
    assert len(payload["unbound_ceiling_arguments"]) == 1


def test_a_listed_scope_warns_when_only_an_unlisted_action_accepts_the_name(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The entity graph may make the search a member of a listed action, so: a warning."""
    directory = policies(
        ceiling("refunds", 'action in [Action::"desk.refund"]', {"limit": {"maximum": 5}})
    )

    code, payload = run(capsys, directory, "--app", application())

    assert code == EXIT_OK
    assert payload["unbound_ceiling_arguments"] == []
    (warning,) = payload["application_warnings"]
    assert "'limit'" in warning
    assert 'an action other than Action::"desk.refund"' in warning


def test_a_listed_scope_fails_when_nothing_at_all_accepts_the_name(
    workspace: Path, policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    name = f"deskapp_{next(_NAMES)}"
    (workspace / f"{name}.py").write_text(
        "from sentrykit import protect\n\n\n"
        '@protect(action="desk.refund")\n'
        "def refund(order_id: str, amount: int) -> None: ...\n",
        encoding="utf-8",
    )
    directory = policies(
        ceiling("refunds", 'action in [Action::"desk.refund"]', {"amuont": {"maximum": 5}})
    )

    code, payload = run(capsys, directory, "--app", name)

    assert code == EXIT_FAILED
    assert "'amuont'" in payload["unbound_ceiling_arguments"][0]


def test_a_name_nobody_has_under_a_group_nothing_is_protected_as_is_a_warning(
    workspace: Path, policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    """``writes`` may be a group or another application's action; the file does not say."""
    name = f"deskapp_{next(_NAMES)}"
    (workspace / f"{name}.py").write_text(
        "from sentrykit import protect\n\n\n"
        '@protect(action="desk.refund")\n'
        "def refund(order_id: str, amount: int) -> None: ...\n",
        encoding="utf-8",
    )
    directory = policies(
        ceiling("writes", 'action in Action::"writes"', {"amuont": {"maximum": 5}}),
        ceiling("writes-too", 'action in Action::"writes"', {"amount": {"maximum": 5}}),
    )

    code, payload = run(capsys, directory, "--app", name)

    assert code == EXIT_OK
    (warning,) = payload["application_warnings"]
    assert "'amuont'" in warning
    assert 'no callable is protected as Action::"writes" itself' in warning


def test_an_open_scope_is_compared_with_every_callable(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory = policies(
        ceiling("everyone", "action", {"reason": {"pattern": "^[a-z ]+$"}}),
        ceiling("grouped", 'action in Action::"writes"', {"amount": {"maximum": 500}}),
    )

    code, payload = run(capsys, directory, "--app", application())

    assert code == EXIT_OK
    assert payload["application_warnings"] == []


def test_a_callable_that_takes_any_keyword_accepts_any_name(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory = policies(
        ceiling("note", 'action == Action::"desk.note"', {"colour": {"allow": ["red"]}})
    )

    code, _ = run(capsys, directory, "--app", application())

    assert code == EXIT_OK


def test_a_ceiling_on_a_parameter_the_framework_supplies_is_reported_as_that(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory = policies(
        ceiling("refund", 'action == Action::"desk.refund"', {"db": {"allow": ["primary"]}})
    )

    code, payload = run(capsys, directory, "--app", application())

    assert code == EXIT_FAILED
    (finding,) = payload["unbound_ceiling_arguments"]
    assert "the framework supplies" in finding
    assert "no caller proposes" in finding


def test_a_ceiling_for_an_action_the_application_does_not_protect_is_a_warning(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """One policy directory can serve two applications; the other one's ceilings are fine."""
    directory = policies(
        ceiling("export", 'action == Action::"desk.export"', {"rows": {"maximum": 10}})
    )

    code, payload = run(capsys, directory, "--app", application())

    assert code == EXIT_OK
    (warning,) = payload["application_warnings"]
    assert 'Action::"desk.export"' in warning


def test_a_forbid_and_a_policy_without_a_ceiling_are_not_compared(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory = policies(
        'permit (principal, action == Action::"desk.search", resource);',
        'forbid (principal, action == Action::"desk.export", resource);',
    )

    code, payload = run(capsys, directory, "--app", application())

    assert code == EXIT_OK
    assert payload["application_warnings"] == []


# --- loading the application -----------------------------------------------------------------


def test_several_applications_are_checked_together(
    application: Callable[..., str],
    workspace: Path,
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    other = f"exportapp_{next(_NAMES)}"
    (workspace / f"{other}.py").write_text(
        "from sentrykit import protect\n\n\n"
        '@protect(action="desk.export")\n'
        "def export(rows: int = 10) -> None: ...\n",
        encoding="utf-8",
    )
    directory = policies(
        ceiling("export", 'action == Action::"desk.export"', {"rows": {"maximum": 10}})
    )

    code, payload = run(capsys, directory, "--app", application(), "--app", other)

    assert code == EXIT_OK
    assert payload["protected_callables"] == 4
    assert payload["application_warnings"] == []


def test_a_factory_is_called_so_what_it_registers_is_checked(
    workspace: Path, policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    name = f"factoryapp_{next(_NAMES)}"
    (workspace / f"{name}.py").write_text(
        "from sentrykit import protect\n\n"
        "ROUTES = []\n\n\n"
        "def create_app() -> list:\n"
        '    @protect(action="desk.search")\n'
        "    def search(query: str, limit: int = 10) -> None: ...\n\n"
        "    ROUTES.append(search)\n"
        "    return ROUTES\n",
        encoding="utf-8",
    )
    directory = policies(
        ceiling("search", 'action == Action::"desk.search"', {"limt": {"maximum": 100}})
    )

    code, payload = run(capsys, directory, "--app", f"{name}:create_app")

    assert code == EXIT_FAILED
    assert payload["protected_callables"] == 1
    assert "'limt'" in payload["unbound_ceiling_arguments"][0]


def test_an_application_already_imported_is_still_found(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory = policies(
        ceiling("search", 'action == Action::"desk.search"', {"limit": {"maximum": 100}})
    )
    name = application()

    first, _ = run(capsys, directory, "--app", name)
    second, payload = run(capsys, directory, "--app", name)

    assert (first, second) == (EXIT_OK, EXIT_OK)
    assert payload["protected_callables"] == 3


@pytest.mark.parametrize(
    ("source", "target", "expected"),
    [
        (None, "{name}_missing", "ModuleNotFoundError"),
        ("raise RuntimeError('no database')\n", "{name}", "RuntimeError: no database"),
        ("VALUE = 1\n", "{name}:create_app", "AttributeError"),
        ("def create_app():\n    raise ValueError('bad settings')\n", "{name}:create_app", "bad"),
        ("VALUE = 1\n", "{name}", "nothing imported protects a callable"),
    ],
)
def test_an_application_that_cannot_be_checked_fails_the_command_in_one_line(
    source: str | None,
    target: str,
    expected: str,
    workspace: Path,
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    name = f"brokenapp_{next(_NAMES)}"
    if source is not None:
        (workspace / f"{name}.py").write_text(source, encoding="utf-8")
    directory = policies('permit (principal, action == Action::"desk.search", resource);')

    code = main(["policy", "validate", directory, "--app", target.format(name=name)])
    captured = capsys.readouterr()

    assert code == EXIT_FAILED
    assert captured.out == ""
    assert expected in captured.err
    assert captured.err.count("\n") == 1


def test_a_ceiling_that_does_not_load_is_reported_once_and_not_compared(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory = policies(
        '@id("broken")\n@constraints("not json")\n'
        'permit (principal, action == Action::"desk.search", resource);\n'
    )

    code = main(["policy", "validate", directory, "--app", application()])
    out = capsys.readouterr().out

    assert code == EXIT_FAILED
    assert "arguments:  not compared" in out


def test_the_application_is_imported_from_the_working_directory(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A console script does not have the working directory on its path; this puts it there."""
    directory = policies(
        ceiling("search", 'action == Action::"desk.search"', {"limit": {"maximum": 100}})
    )
    name = application()
    assert str(Path.cwd()) not in sys.path

    code, _ = run(capsys, directory, "--app", name)

    assert code == EXIT_OK
    assert sys.path[0] == str(Path.cwd())
