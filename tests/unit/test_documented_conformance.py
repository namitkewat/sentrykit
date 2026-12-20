"""`docs/plugins.md` states what each kind of backend owes, and the kit is what says so.

The page carries one table per kind, and each row is a check: its name, the obligation in a
sentence, and when it applies. Those sentences are the kit's own, so the tables here are built
from ``counter_store_checks()``, ``grant_store_checks()`` and ``audit_sink_checks()`` and
compared with the page line for line. An obligation added, reworded or dropped in the kit
fails this file until the page says the same thing.

The worked example on the page is run, too: the counter store it shows fails the check the
page says it fails, with the message the page prints, and the corrected one passes.
"""

from __future__ import annotations

import contextlib
import io
import re
from pathlib import Path

import pytest

from sentrykit.testing.conformance import (
    Check,
    audit_sink_checks,
    counter_store_checks,
    grant_store_checks,
)

pytestmark = pytest.mark.unit

DOCS = Path(__file__).resolve().parents[2] / "docs"
PAGE = DOCS / "plugins.md"

OFFERS = {
    "close": "it offers `close()`",
    "all_grants": "it offers `all_grants()`",
    "exclusive": "it offers `exclusive()`",
    "tail": "it reports its tail",
}
"""How the page words each optional capability a check may be about."""

KINDS = {
    "### What a counter store owes": counter_store_checks,
    "### What a grant store owes": grant_store_checks,
    "### What an audit sink owes": audit_sink_checks,
}


def section(heading: str) -> str:
    """The text of the page under ``heading``, up to the next heading at its level or above."""
    text = PAGE.read_text(encoding="utf-8")
    start = text.index(f"\n{heading}\n") + 1
    level = heading.split(" ", 1)[0]
    following = re.compile(rf"^#{{1,{len(level)}}} ", re.M).search(text, start + len(heading))
    return text[start : following.start() if following else len(text)]


def applies(check: Check) -> str:
    """When a check applies, as the page's last column words it."""
    conditions = []
    if check.needs_peer:
        conditions.append("with `peer`")
    if check.capability is not None:
        conditions.append(f"if {OFFERS[check.capability]}")
    return ", ".join(conditions) or "always"


def table(checks: tuple[Check, ...]) -> list[str]:
    """The table the page should carry for one kind of backend."""
    return [
        "| Check | What the backend must do | Applies |",
        "| --- | --- | --- |",
        *(f"| `{check.name}` | {check.obligation} | {applies(check)} |" for check in checks),
    ]


@pytest.mark.parametrize("heading", KINDS)
def test_the_page_lists_each_obligation_as_the_kit_states_it(heading: str) -> None:
    printed = [line for line in section(heading).splitlines() if line.startswith("|")]

    assert printed == table(KINDS[heading]())


def test_an_obligation_fits_in_one_cell_of_a_table() -> None:
    for make in KINDS.values():
        for check in make():
            assert "|" not in check.obligation and "\n" not in check.obligation, check.name
            assert check.capability is None or check.capability in OFFERS, check.name


def _fenced_blocks(text: str) -> list[tuple[str, str]]:
    """Every fenced block in ``text`` as ``(language, body)``, in order."""
    return re.findall(r"^```([a-z]*)\n(.*?)^```", text, re.S | re.M)


def _run(source: str, namespace: dict[str, object]) -> str:
    """Execute one example and return what a reader would see it produce."""
    printed = io.StringIO()
    try:
        with contextlib.redirect_stdout(printed):
            exec(compile(source, str(PAGE), "exec"), namespace)
    except AssertionError as failure:
        return f"AssertionError: {failure}"
    return printed.getvalue().rstrip("\n")


def test_the_worked_example_fails_and_then_passes_as_the_page_shows() -> None:
    blocks = _fenced_blocks(section("## The conformance kit"))
    namespace: dict[str, object] = {"__name__": "documented_conformance"}
    examples = 0
    shown = 0

    for index, (language, body) in enumerate(blocks):
        if language != "python":
            continue
        examples += 1
        produced = _run(body, namespace)
        following = blocks[index + 1] if index + 1 < len(blocks) else ("", "")
        if following[0] == "text":
            shown += 1
            assert produced == following[1].rstrip("\n"), f"example {examples} on {PAGE.name}"
        else:
            assert produced == "", f"example {examples} on {PAGE.name} printed:\n{produced}"

    assert (examples, shown) == (4, 2)

    # The last example is a parametrized test. Run as pytest would run it, it passes for
    # every obligation of a counter store and skips the three that do not apply.
    documented = namespace["test_our_counter_store"]
    assert callable(documented)
    skipped = []
    for check in counter_store_checks():
        try:
            documented(check)
        except pytest.skip.Exception:
            skipped.append(check.name)
    assert skipped == [
        "peer-handles-share-one-budget",
        "concurrent-peers-respect-the-limit",
        "close-is-idempotent",
    ]


def test_the_section_shows_only_python_and_the_output_of_python() -> None:
    # A block in any other language would be an example nothing runs.
    assert {language for language, _ in _fenced_blocks(section("## The conformance kit"))} == {
        "python",
        "text",
    }


def test_the_testing_page_points_at_the_kit() -> None:
    testing = (DOCS / "testing.md").read_text(encoding="utf-8")

    assert "(plugins.md#the-conformance-kit)" in testing
    assert "\n## The conformance kit\n" in PAGE.read_text(encoding="utf-8")


def test_the_api_reference_lists_the_module_and_counts_it() -> None:
    core = (DOCS / "api" / "core.md").read_text(encoding="utf-8")
    modules = re.findall(r"^\.\. automodule:: (\S+)$", core, re.M)
    spelled = {14: "fourteen", 15: "fifteen", 16: "sixteen", 17: "seventeen"}

    assert "sentrykit.testing.conformance" in modules
    assert len(set(modules)) == len(modules)
    assert f"{spelled[len(modules)]} modules" in " ".join(core.split())
