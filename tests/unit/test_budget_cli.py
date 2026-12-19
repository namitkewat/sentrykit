"""The command line, where a budget is concerned: what it reports, checks and hands out.

``sentrykit policy validate`` says back every budget a directory declares, in words, because
a budget is a number inside escaped JSON inside an annotation and a reviewer should not have
to decode it. With ``--app`` it compares the argument a budget sums with the callables the
policy reaches, by the rule a ceiling's arguments are compared by — and the mistake matters
more here than it does for a ceiling: a ceiling on ``amuont`` bounds nothing, while a budget
``of`` ``amuont`` cannot be counted, so every call its policy permits is refused.

``sentrykit policy starter`` hands out the third starter, and that starter is held to what the
other two are: real, inert, and usable once its names are replaced.
"""

from __future__ import annotations

import itertools
import json
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from sentrykit.cedar import format_policies
from sentrykit.cli import EXIT_FAILED, EXIT_OK, main
from sentrykit.policy import STARTERS, load_pack, pack_starter
from sentrykit.stores.base import PolicyBundle

pytestmark = pytest.mark.unit

_NAMES = itertools.count()

APPLICATION = """
from typing import Annotated

from sentrykit import Injected, protect


@protect(action="desk.search")
def search_orders(query: str, limit: int = 10) -> list[str]:
    return []


@protect(action="desk.refund")
def refund(order_id: str, amount: int, *, db: Annotated[object, Injected] = None) -> None:
    return None


@protect(action="desk.note")
def note(order_id: str, **fields: str) -> None:
    return None
"""


def budget(policy_id: str, head: str, declared: dict[str, object]) -> str:
    """One permit declaring a budget, formatted as Cedar would write it."""
    spelled = json.dumps(declared).replace("\\", "\\\\").replace('"', '\\"')
    return f'@id("{policy_id}")\n@budget("{spelled}")\npermit (principal, {head}, resource);\n'


REFUNDS = budget(
    "refunds-daily", 'action == Action::"desk.refund"', {"limit": 500, "per": "day", "of": "amount"}
)
SEARCHES = budget(
    "search-rate",
    'action == Action::"desk.search"',
    {"limit": 20, "per": "minute", "scope": "everyone"},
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
        name = f"budgetapp_{next(_NAMES)}"
        (workspace / f"{name}.py").write_text(source, encoding="utf-8")
        return name

    return write


@pytest.fixture
def policies(workspace: Path) -> Callable[..., str]:
    """Write a policy directory holding the given policies and return its path."""

    def write(*texts: str) -> str:
        directory = workspace / "policies"
        directory.mkdir(exist_ok=True)
        # Written the way Cedar's formatter would, so the only findings are about budgets.
        text = format_policies("\n".join(texts))
        (directory / "desk.cedar").write_text(text, encoding="utf-8")
        return str(directory)

    return write


def report(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, object]]:
    code = main(["policy", "validate", *argv, "--json"])
    return code, json.loads(capsys.readouterr().out)


def printed(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, list[str]]:
    code = main(["policy", "validate", *argv])
    return code, capsys.readouterr().out.splitlines()


# --- validate says what a directory meters ------------------------------------------------


def test_validate_says_each_budget_back_in_words(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    code, lines = printed(capsys, policies(REFUNDS, SEARCHES))

    assert code == EXIT_OK
    assert "  budget:   refunds-daily: 500 of amount per day, for each principal" in lines
    assert "  budget:   search-rate: 20 calls per minute, shared by everyone" in lines
    assert not any("error" in line or "warning" in line for line in lines)


def test_the_json_report_lists_the_budgets(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    code, found = report(capsys, policies(REFUNDS, SEARCHES))

    assert code == EXIT_OK
    assert found["budgets"] == [
        {
            "policy": "refunds-daily",
            "limit": "500",
            "per": 86400,
            "of": "amount",
            "scope": "principal",
        },
        {"policy": "search-rate", "limit": "20", "per": 60, "of": None, "scope": "everyone"},
    ]
    assert found["unbound_budget_arguments"] == []


def test_a_directory_that_declares_no_budget_reports_none_of_this(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    plain = '@id("p")\npermit (principal, action == Action::"desk.search", resource);\n'

    code, found = report(capsys, policies(plain))
    _, lines = printed(capsys, policies(plain))

    assert code == EXIT_OK
    assert not {"budgets", "unbound_budget_arguments", "budget_warnings"} & set(found)
    assert not any("budget" in line for line in lines)


def test_validating_the_shipped_pack_reports_no_budget(capsys: pytest.CaptureFixture[str]) -> None:
    code, found = report(capsys)

    assert code == EXIT_OK
    assert "budgets" not in found
    assert not load_pack().declares_budgets


# --- a declaration that will not load fails the command -----------------------------------


def test_a_malformed_budget_fails_validate_and_is_named_as_one(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    broken = budget("refunds-daily", 'action == Action::"desk.refund"', {"limit": 500})

    code, lines = printed(capsys, policies(broken))

    assert code == EXIT_FAILED
    assert any("policy 'refunds-daily' declares a budget without 'per'" in line for line in lines)
    assert "  validation: failed - a budget does not load" in lines


def test_a_near_miss_annotation_fails_validate_as_a_policy_annotation(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    slipped = REFUNDS.replace("@budget(", "@budgets(")

    code, lines = printed(capsys, policies(slipped))

    assert code == EXIT_FAILED
    assert any("did you mean @budget?" in line for line in lines)
    assert "  validation: failed - a policy annotation does not load" in lines


def test_two_budgets_under_one_id_fail_validate(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    twice = budget("refunds-daily", 'action == Action::"desk.search"', {"limit": 5, "per": "hour"})

    code, lines = printed(capsys, policies(REFUNDS, twice))

    assert code == EXIT_FAILED
    assert any(
        "more than one policy declares a budget under @id('refunds-daily')" in line
        for line in lines
    )
    assert "  validation: failed - a budget does not load" in lines


def test_a_budget_on_a_forbid_fails_validate(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    code, lines = printed(capsys, policies(REFUNDS.replace("permit (", "forbid (")))

    assert code == EXIT_FAILED
    assert any("is a forbid and cannot declare a budget" in line for line in lines)


# --- --app: the argument a budget sums is one the callable takes --------------------------


def test_a_budget_whose_argument_the_callable_takes_passes(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, lines = printed(capsys, policies(REFUNDS, SEARCHES), "--app", application())

    assert code == EXIT_OK
    assert "  budgets:    passed - every budget argument is one a callable accepts" in lines


def test_a_misspelled_budget_argument_fails_the_command(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    misspelled = REFUNDS.replace("amount", "amuont")
    name = application()

    code, found = report(capsys, policies(misspelled), "--app", name)

    assert code == EXIT_FAILED
    assert found["unbound_budget_arguments"] == [
        f"policy 'refunds-daily': the budget meters 'amuont', but {name}.refund "
        '(Action::"desk.refund") has no parameter of that name, so every call it permits is '
        "refused (parameters: amount, order_id)"
    ]
    assert found["unbound_ceiling_arguments"] == []

    _, lines = printed(capsys, policies(misspelled), "--app", name)
    assert "  budgets:    failed - 1 budget argument(s) no protected callable accepts" in lines


def test_without_app_a_misspelled_argument_is_not_caught(
    policies: Callable[..., str], capsys: pytest.CaptureFixture[str]
) -> None:
    # Nothing in a policy file says what a callable's parameters are.
    code, _ = report(capsys, policies(REFUNDS.replace("amount", "amuont")))

    assert code == EXIT_OK


def test_a_budget_that_counts_calls_has_no_argument_to_compare(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, lines = printed(capsys, policies(SEARCHES), "--app", application())

    assert code == EXIT_OK
    assert not any(line.startswith("  budgets:") for line in lines)


def test_a_budget_is_compared_with_the_callables_its_own_action_reaches(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    # ``amount`` is a parameter of the refund callable and not of the search one.
    wrong_action = budget(
        "search-sum", 'action == Action::"desk.search"', {"limit": 5, "per": "day", "of": "amount"}
    )

    code, found = report(capsys, policies(wrong_action), "--app", application())

    assert code == EXIT_FAILED
    assert "the budget meters 'amount'" in found["unbound_budget_arguments"][0]  # type: ignore[index]


def test_a_budget_on_an_open_head_is_compared_with_every_callable(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    everywhere = budget("all", "action", {"limit": 5, "per": "day", "of": "amount"})
    nowhere = budget("none", "action", {"limit": 5, "per": "day", "of": "amuont"})
    name = application(
        "from sentrykit import protect\n\n\n@protect(action='a')\ndef f(amount: int) -> None: ...\n"
    )

    assert report(capsys, policies(everywhere), "--app", name)[0] == EXIT_OK
    assert report(capsys, policies(nowhere), "--app", name)[0] == EXIT_FAILED


def test_a_callable_that_takes_any_keyword_accepts_any_budget_argument(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    anything = budget(
        "notes", 'action == Action::"desk.note"', {"limit": 5, "per": "day", "of": "weight"}
    )

    assert report(capsys, policies(anything), "--app", application())[0] == EXIT_OK


def test_a_budget_on_a_parameter_the_framework_supplies_is_an_error(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    supplied = budget(
        "db", 'action == Action::"desk.refund"', {"limit": 5, "per": "day", "of": "db"}
    )

    code, found = report(capsys, policies(supplied), "--app", application())

    assert code == EXIT_FAILED
    assert "which the framework supplies to" in found["unbound_budget_arguments"][0]  # type: ignore[index]
    assert "so every call it permits is refused" in found["unbound_budget_arguments"][0]  # type: ignore[index]


def test_a_budget_for_an_action_nothing_is_protected_as_is_a_warning(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    elsewhere = budget(
        "other", 'action == Action::"billing.charge"', {"limit": 5, "per": "day", "of": "amount"}
    )

    code, found = report(capsys, policies(elsewhere), "--app", application())

    assert code == EXIT_OK
    assert found["budget_warnings"] == [
        "policy 'other' declares a budget for Action::\"billing.charge\", which no callable in "
        "the application is protected as"
    ]


def test_a_ceiling_finding_still_reads_as_it_always_did(
    application: Callable[..., str],
    policies: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    ceiling = (
        '@id("search-ceiling")\n@constraints("{\\"limt\\": {\\"maximum\\": 100}}")\n'
        'permit (principal, action == Action::"desk.search", resource);\n'
    )
    name = application()

    code, found = report(capsys, policies(ceiling), "--app", name)

    assert code == EXIT_FAILED
    assert found["unbound_ceiling_arguments"] == [
        f"policy 'search-ceiling': the ceiling names 'limt', but {name}.search_orders "
        '(Action::"desk.search") has no parameter of that name, so it bounds nothing '
        "(parameters: limit, query)"
    ]
    assert "budgets" not in found


# --- the starter --------------------------------------------------------------------------


def test_the_budgets_starter_ships_and_is_listed(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["policy", "starter"]) == EXIT_OK

    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[0] for line in lines] == ["admin-actions", "argument-ceilings", "budgets"]
    assert STARTERS["budgets"].summary in lines[-1]


def test_the_starter_declares_both_shapes_of_budget() -> None:
    bundle = PolicyBundle.from_text(pack_starter("budgets"))
    budgets = dict(bundle.budgets)

    assert list(budgets) == ["write-daily-budget", "search-rate-budget"]
    assert budgets["write-daily-budget"].of == "amount"
    assert budgets["write-daily-budget"].scope == "principal"
    assert budgets["search-rate-budget"].of is None
    assert budgets["search-rate-budget"].scope == "everyone"
    assert bundle.shared_budget_ids() == ()


def test_the_starter_prints_and_a_written_copy_validates_where_it_landed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["policy", "starter", "budgets"]) == EXIT_OK
    assert capsys.readouterr().out == pack_starter("budgets")

    assert main(["policy", "starter", "budgets", "--out", str(tmp_path)]) == EXIT_OK
    capsys.readouterr()
    code, lines = printed(capsys, str(tmp_path))

    assert (tmp_path / "budgets.cedar").read_text(encoding="utf-8") == pack_starter("budgets")
    assert code == EXIT_OK
    assert "  budget:   write-daily-budget: 500 of amount per day, for each principal" in lines
    assert "  budget:   search-rate-budget: 20 calls per minute, shared by everyone" in lines
    assert not any("error" in line or "warning" in line for line in lines)


def test_the_starter_explains_what_a_reviewer_has_to_know() -> None:
    text = pack_starter("budgets")

    for said in (
        "counter store",
        "SENTRYKIT_COUNTER_STORE",
        "twice the limit",
        "whole minor units",
        "before the callable runs",
        "`@id`",
        "sentrykit policy validate --app",
    ):
        assert said in text, said
