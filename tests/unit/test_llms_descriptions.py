"""The one-line description `llms.txt` gives each page is a whole sentence of that page.

`scripts/build_llms_txt.py` lifts each page's description from the page itself. A page that
opens with an ``In one minute`` summary used to be described by whatever plain line came after
the summary's label: the second line of a paragraph, or the continuation of a list item. The
result read like a sentence and was the middle of one.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"


def _script() -> ModuleType:
    name = "build_llms_txt"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "build_llms_txt.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SCRIPT = _script()
GUIDE = [page.name for page in SCRIPT.PAGES if page.section == "Guide"]


def test_a_summary_written_as_a_paragraph_is_described_by_its_first_sentence() -> None:
    page = (
        "# Title\n\n"
        "**In one minute.** The suite runs nine attacks twice: once through the layer\n"
        "and once without it. Six of the nine the gate wins.\n\n"
        "**Read this when** you are evaluating it.\n\n"
        "The page proper starts here.\n"
    )
    assert SCRIPT.description_of(page) == (
        "The suite runs nine attacks twice: once through the layer and once without it."
    )


def test_a_summary_written_as_a_list_is_described_by_its_first_item() -> None:
    page = (
        "# Title\n\n"
        "**In one minute.**\n\n"
        "- `@protect` guards a handler with the *same* decorator.\n"
        "  The framework contributes one small object.\n"
        "- The provider establishes who is calling.\n\n"
        "**Read this when** you are wiring a route.\n"
    )
    assert SCRIPT.description_of(page) == "@protect guards a handler with the same decorator."


def test_a_page_with_no_summary_is_described_by_its_opening_paragraph() -> None:
    page = "# Title\n\nOne plain sentence that opens the page. A second one.\n\n- a list\n"
    assert SCRIPT.description_of(page) == "One plain sentence that opens the page."


@pytest.mark.parametrize("name", GUIDE)
def test_every_guide_page_is_described_by_the_start_of_a_sentence(name: str) -> None:
    described = SCRIPT.description_of((DOCS / name).read_text(encoding="utf-8"))

    assert described, name
    assert described[-1] in ".…?!", described
    # The middle of a sentence starts in lower case. A description may open with a name that
    # is written in lower case everywhere, and those are listed rather than guessed at.
    opens_with_a_name = described.startswith(("sentrykit", "examples/", "@protect"))
    assert described[0].isupper() or opens_with_a_name, described


def test_every_guide_page_in_the_toctree_is_in_the_corpus_and_the_reverse() -> None:
    index = (DOCS / "index.md").read_text(encoding="utf-8")
    guide = index.split(":caption: Guide", 1)[1].split("```", 1)[0]
    listed = [f"{line.strip()}.md" for line in guide.splitlines() if line.strip()]

    assert ["index.md", *listed] == GUIDE


def test_a_figure_reaches_the_corpus_as_its_description_and_not_as_a_path() -> None:
    page = (
        "# Title\n\n"
        '![One call, search(region="us", limit=500), ends three ways.](_static/figures/a.*)\n\n'
        "Prose after it.\n"
    )

    cleaned = SCRIPT.clean(page, demote=1, anchors={})

    assert 'Figure: One call, search(region="us", limit=500), ends three ways.' in cleaned
    assert "_static/figures" not in cleaned
    assert "![" not in cleaned
