"""What the pages say about budgets is what the library does.

Every block of output the documentation prints for a budget is produced here by the real code
and compared with the page: the ``--app`` report, the explanation, the audit record, the 429
body. A page that shows a report the command no longer writes is worse than a page that shows
none, so the comparison is exact.

The policies on the page are run as well as read. The first block of the Budgets section is
loaded as it is printed, and the three refunds the page narrates are made against it.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from sentrykit.budgets import Budget
from sentrykit.cedar import Entity, EntityRef, format_policies
from sentrykit.cli import EXIT_FAILED, main
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.decorator import protect
from sentrykit.engine import install
from sentrykit.errors import BudgetExceeded
from sentrykit.integrations.base import error_headers, error_payload, status_for
from sentrykit.policy import STARTERS
from sentrykit.registry import available, register_counter_store
from sentrykit.stores.base import PolicyBundle
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryCounterStore
from sentrykit.stores.sqlite import SqliteCounterStore
from sentrykit.testing import as_principal, explain

pytestmark = pytest.mark.unit

DOCS = Path(__file__).resolve().parents[2] / "docs"
NOON = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
ALICE = Principal(id="alice", roles=("support",))
ENTITIES = [Entity(EntityRef("Role", "support"))]


def page(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def section(text: str, heading: str) -> str:
    """The part of a page from ``heading`` to the next heading of the same or a higher level."""
    level = len(heading) - len(heading.lstrip("#"))
    closes = re.compile(rf"#{{1,{level}}} ")
    kept: list[str] = []
    fenced = False
    for line in text[text.index(f"\n{heading}\n") + 1 :].splitlines(keepends=True):
        if line.startswith("```"):
            fenced = not fenced
        # A comment inside a fenced block starts with ``#`` too, and is not a heading.
        if kept and not fenced and closes.match(line):
            break
        kept.append(line)
    return "".join(kept)


def blocks(text: str, language: str = "") -> list[str]:
    """Every fenced block of ``language`` in ``text``, without its fences."""
    return re.findall(rf"^```{language}\n(.*?)^```$", text, re.M | re.S)


BUDGETS = section(page("policies.md"), "## Budgets")
"""The Budgets section of the policies page, which most of this file reads."""


@protect(action="refunds.issue")
def issue_refund(order_id: str, amount: int) -> dict[str, object]:
    return {"order_id": order_id, "amount": amount}


@pytest.fixture
def sink() -> InMemoryAuditSink:
    return InMemoryAuditSink()


@pytest.fixture
def documented(sink: InMemoryAuditSink) -> InMemoryCounterStore:
    """A governor over the policies the page prints, exactly as it prints them."""
    counters = InMemoryCounterStore()
    install(blocks(BUDGETS)[0], entities=ENTITIES, counters=counters, audit_sink=sink)
    return counters


# --- docs/policies.md: the declaration ----------------------------------------------------


def test_the_policies_on_the_page_declare_the_budgets_it_describes() -> None:
    budgets = dict(PolicyBundle.from_text(blocks(BUDGETS)[0]).budgets)

    assert budgets == {
        "refunds-daily": Budget(Decimal(500), 86400, of="amount"),
        "search-rate": Budget(Decimal(20), 60),
    }
    assert "up to 500 of `amount` a day each" in BUDGETS
    assert "twenty calls a minute each" in BUDGETS


def test_the_table_of_keys_names_every_key_a_budget_has() -> None:
    assert re.findall(r"^\| `(\w+)` \|", BUDGETS, re.M)[:4] == ["limit", "per", "of", "scope"]


def test_the_three_refunds_the_page_narrates_go_as_it_says(
    documented: InMemoryCounterStore, sink: InMemoryAuditSink
) -> None:
    with as_principal(ALICE, now=NOON):
        issue_refund(order_id="o-1", amount=300)
        issue_refund(order_id="o-2", amount=200)
        with pytest.raises(BudgetExceeded):
            issue_refund(order_id="o-3", amount=50)

    assert "# runs: 300 of 500 spent" in BUDGETS
    assert "# runs: 500 of 500 spent" in BUDGETS
    assert "# BudgetExceeded: nothing is spent, nothing runs" in BUDGETS
    assert [record.budgets[0]["used"] for record in sink.records] == ["300", "500", "500"]


def test_the_explanation_on_the_page_is_the_explanation(documented: InMemoryCounterStore) -> None:
    with as_principal(ALICE, now=NOON):
        issue_refund(order_id="o-1", amount=300)
        explanation = explain(issue_refund, order_id="o-2", amount=120)

    assert explanation.render() == blocks(BUDGETS, "text")[0].rstrip("\n")


def test_a_rejected_proposal_spends_the_default_that_replaced_it(
    documented: InMemoryCounterStore, sink: InMemoryAuditSink
) -> None:
    from sentrykit.constraints import ArgumentConstraint, ConstraintSet

    capped = Principal(
        id="cap",
        roles=("support",),
        constraints={
            "refunds.issue": ConstraintSet(
                arguments={"amount": ArgumentConstraint(maximum=100, default=25)}
            )
        },
    )
    assert "A proposal of 400 that is rejected and refilled with the" in BUDGETS

    with as_principal(capped, now=NOON):
        issue_refund(order_id="o-1", amount=400)

    assert sink.records[0].budgets[0]["charged"] == "25"


def test_a_fixed_window_admits_twice_the_limit_across_its_boundary_as_the_page_warns(
    documented: InMemoryCounterStore,
) -> None:
    assert "**twice the\n  limit**" in BUDGETS
    midnight = datetime(2026, 12, 20, tzinfo=UTC)

    with as_principal(ALICE, now=midnight - timedelta(seconds=1)):
        issue_refund(order_id="o-1", amount=500)
    with as_principal(ALICE, now=midnight):
        issue_refund(order_id="o-2", amount=500)


def test_the_page_names_each_check_made_at_load() -> None:
    checks = section(page("policies.md"), "### What is checked at load")

    for said in ("no key repeated", "on a `permit`", "declares an `@id`", "`@budgets`"):
        assert said in checks, said


# --- docs/policies.md: the --app report ---------------------------------------------------

APPLICATION = """
from sentrykit import protect


@protect(action="desk.search")
def search_orders(query: str, limit: int = 10, status: str = "open") -> list[str]:
    return []


@protect(action="desk.refund")
def refund(order_id: str, amount: int) -> None:
    return None
"""

MISSPELLED = """
@id("refunds-daily")
@budget("{\\"limit\\": 500, \\"per\\": \\"day\\", \\"of\\": \\"amuont\\"}")
permit (principal, action == Action::"desk.refund", resource);

@id("search-rate")
@budget("{\\"limit\\": 20, \\"per\\": \\"minute\\", \\"scope\\": \\"everyone\\"}")
permit (principal, action == Action::"desk.search", resource);
"""

SCHEMA = """
entity User;
entity Resource;
action "desk.search", "desk.refund" appliesTo {
  principal: [User],
  resource: [Resource],
};
"""


@pytest.fixture
def service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    package = tmp_path / "myservice"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "api.py").write_text(APPLICATION, encoding="utf-8")
    policies = tmp_path / "policies"
    policies.mkdir()
    (policies / "desk.cedar").write_text(format_policies(MISSPELLED), encoding="utf-8")
    (policies / "desk.cedarschema").write_text(SCHEMA, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))
    before = set(sys.modules)
    yield
    for name in set(sys.modules) - before:
        del sys.modules[name]


@pytest.mark.usefixtures("service")
def test_the_documented_report_is_the_report(capsys: pytest.CaptureFixture[str]) -> None:
    command = "sentrykit policy validate ./policies --app myservice.api"
    after = BUDGETS[BUDGETS.index(command) :]
    documented_report = blocks(after, "text")[0].rstrip("\n").split("\n")

    code = main(["policy", "validate", "policies", "--app", "myservice.api"])

    assert code == EXIT_FAILED
    assert capsys.readouterr().out.rstrip("\n").split("\n") == documented_report


@pytest.mark.usefixtures("service")
def test_the_json_keys_the_page_names_are_the_ones_emitted(
    capsys: pytest.CaptureFixture[str],
) -> None:
    main(["policy", "validate", "policies", "--app", "myservice.api", "--json"])
    emitted = json.loads(capsys.readouterr().out)

    for key in ("budgets", "unbound_budget_arguments", "budget_warnings"):
        assert f"`{key}`" in BUDGETS
        assert key in emitted


# --- docs/policies.md: starters -----------------------------------------------------------


def test_the_starters_section_counts_and_lists_the_budgets_starter() -> None:
    starters = section(page("policies.md"), "### Starters")

    assert starters.startswith("### Starters\n\nThree things do not ship as policy")
    assert len(STARTERS) == 3
    assert "| `budgets` | How much" in starters
    assert "`sentrykit policy starter budgets` prints both shapes" in BUDGETS


# --- docs/audit.md ------------------------------------------------------------------------


def test_the_records_on_the_audit_page_are_the_records(
    documented: InMemoryCounterStore, sink: InMemoryAuditSink
) -> None:
    with as_principal(ALICE, now=NOON):
        issue_refund(order_id="o-1", amount=300)
        issue_refund(order_id="o-2", amount=200)
        with pytest.raises(BudgetExceeded):
            issue_refund(order_id="o-3", amount=50)

    printed = blocks(section(page("audit.md"), "### Budgets"), "python")[0]
    commented = "\n".join(line[1:] for line in printed.splitlines() if line.startswith("#"))
    shown = ast.literal_eval(f"[{commented.replace(chr(10) + ' (', ',' + chr(10) + ' (')}]")

    assert shown == [(record.outcome, record.budgets) for record in sink.records]


def test_the_audit_page_lists_every_key_a_budget_entry_can_carry(
    documented: InMemoryCounterStore, sink: InMemoryAuditSink
) -> None:
    with as_principal(ALICE, now=NOON):
        issue_refund(order_id="o-1", amount=500)
        with pytest.raises(BudgetExceeded):
            issue_refund(order_id="o-2", amount=1)

    documented_keys = set(
        re.findall(
            r"`(\w+)`",
            "".join(re.findall(r"^\| (`.*?) \|", section(page("audit.md"), "### Budgets"), re.M)),
        )
    )
    carried = {key for record in sink.records for budget in record.budgets for key in budget}

    assert carried <= documented_keys
    assert "`budget-exceeded`" in page("audit.md")
    assert "nine materially different refusals" in page("audit.md")


# --- docs/web-frameworks.md ---------------------------------------------------------------


def test_the_429_body_on_the_web_page_is_the_body(documented: InMemoryCounterStore) -> None:
    refusals = section(page("web-frameworks.md"), "## Refusals")
    with as_principal(ALICE, now=NOON):
        issue_refund(order_id="o-1", amount=500)
        with pytest.raises(BudgetExceeded) as refused:
            issue_refund(order_id="o-2", amount=1)

    shown = next(
        body
        for body in map(json.loads, blocks(refusals, "json"))
        if body["error"] == "BudgetExceeded"
    )

    assert error_payload(refused.value) == shown
    assert status_for(refused.value) == 429
    assert error_headers(refused.value) == {"Retry-After": "43200"}
    assert "| `BudgetExceeded` | **429**, with a `Retry-After` header |" in refusals
    assert error_headers(refused.value, settings=Settings(verbosity="off")) == {}


# --- docs/plugins.md and docs/deployment.md ------------------------------------------------


def test_the_plugins_page_lists_the_counter_stores_that_ship(clean_registry: None) -> None:
    # Registered here as well as by entry point, so the listing does not depend on what the
    # installed distribution's metadata advertises.
    register_counter_store("memory")(InMemoryCounterStore)
    register_counter_store("sqlite")(SqliteCounterStore)

    assert available("counter_store") == ("memory", "sqlite")
    plugins = page("plugins.md")
    assert "available(\"counter_store\")  # ('memory', 'sqlite')" in plugins
    assert (
        "| Counter store | `CounterStore` | `sentrykit.counter_stores` | `memory`, `sqlite` |"
        in plugins
    )
    assert "## The five extension points" in plugins


def test_the_deployment_page_says_which_counter_store_fits_which_shape() -> None:
    table = section(page("deployment.md"), "## Which backend fits which shape")
    rows = {
        cells[0]: cells[-1]
        for cells in (
            [cell.strip() for cell in line.strip("|").split("|")]
            for line in table.splitlines()
            if line.startswith("| ") and not line.startswith("| ---")
        )
    }

    assert rows["Shape"] == "Budget counters"
    assert rows["One process"].startswith("`memory://`")
    assert rows["Several worker processes on one host"] == "`sqlite://`"
    assert rows["Many instances that share no disk"] == "a store you supply"


# --- docs/testing.md ----------------------------------------------------------------------
#
# The page's examples are executed, in order and with their output compared, by
# ``test_testing_helpers.py``. What is left to say here is that the budget example is on it.


def test_the_testing_page_has_a_budget_example_that_spends_through_charge() -> None:
    testing = section(page("testing.md"), "## Budgets")

    assert 'charge(issue_refund, order_id="o-1", amount=500)' in testing
    assert "error=BudgetExceeded" in testing
    assert "counters=InMemoryCounterStore()" in testing
    assert len(blocks(testing, "python")) == 2
    assert len(blocks(testing, "text")) == 1


# --- docs/quickstart.md and docs/concepts.md ----------------------------------------------


def test_the_settings_table_lists_the_counter_store() -> None:
    assert "counter_store" in Settings.model_fields
    assert "| `counter_store` |" in section(page("quickstart.md"), "## Configuration")


def test_the_errors_table_lists_the_new_refusal() -> None:
    assert "| `BudgetExceeded` |" in section(page("concepts.md"), "## Errors")
