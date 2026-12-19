"""The ``--app`` report printed in ``docs/policies.md`` is what the command prints.

The page shows a run that finds a misspelled ceiling argument. This builds the application and
the policy directory that run describes, runs the real command, and compares the output line
for line -- so the page cannot show a report the command no longer writes.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from sentrykit.cedar import format_policies
from sentrykit.cli import EXIT_FAILED, main

PAGE = Path(__file__).resolve().parents[2] / "docs" / "policies.md"
COMMAND = "sentrykit policy validate ./policies --app myservice.api"

APPLICATION = """
from sentrykit import protect


@protect(action="desk.search")
def search_orders(query: str, limit: int = 10, status: str = "open") -> list[str]:
    return []


@protect(action="desk.refund")
def refund(order_id: str, amount: int) -> None:
    return None
"""

POLICIES = """
@id("search-ceiling")
@constraints("{\\"limt\\": {\\"maximum\\": 100}}")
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


def documented_report() -> list[str]:
    page = PAGE.read_text(encoding="utf-8")
    after = page[page.index(COMMAND) :]
    block = after[after.index("```text\n") + len("```text\n") :]
    return block[: block.index("```")].rstrip("\n").split("\n")


@pytest.fixture
def service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    package = tmp_path / "myservice"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "api.py").write_text(APPLICATION, encoding="utf-8")
    policies = tmp_path / "policies"
    policies.mkdir()
    (policies / "desk.cedar").write_text(format_policies(POLICIES), encoding="utf-8")
    (policies / "desk.cedarschema").write_text(SCHEMA, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))
    before = set(sys.modules)
    yield
    for name in set(sys.modules) - before:
        del sys.modules[name]


@pytest.mark.usefixtures("service")
def test_the_documented_report_is_the_report(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["policy", "validate", "policies", "--app", "myservice.api"])

    printed = capsys.readouterr().out.rstrip("\n").split("\n")

    assert code == EXIT_FAILED
    assert printed == documented_report()
