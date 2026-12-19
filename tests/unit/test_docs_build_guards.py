"""The documentation build cannot be stopped by a value too long to print, and cannot hang.

A constant's value is printed in its heading, a heading is one unbreakable paragraph, and the
PDF builder retries a paragraph taller than a page on a new page without end. Both halves are
pinned here: the value is taken out of the heading, and the PDF build has a time limit.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

pytest.importorskip("sphinx")

from docutils import nodes
from docutils.utils import new_document
from sphinx import addnodes

from sentrykit.policy.loader import PATTERNS

ROOT = Path(__file__).resolve().parents[2]


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def conf() -> ModuleType:
    return load("sentrykit_docs_conf", ROOT / "docs" / "conf.py")


@pytest.fixture(scope="module")
def build_pdf() -> ModuleType:
    return load("sentrykit_build_pdf", ROOT / "scripts" / "build_pdf.py")


def constant(name: str, annotation: str, value: str) -> addnodes.desc_signature:
    """A constant's heading, shaped the way the Python domain builds one."""
    signature = addnodes.desc_signature()
    signature += addnodes.desc_name(name, name)
    signature += addnodes.desc_annotation(
        annotation,
        "",
        addnodes.desc_sig_punctuation("", ":"),
        addnodes.desc_sig_space(),
        nodes.Text(annotation),
    )
    signature += addnodes.desc_annotation(
        value,
        "",
        addnodes.desc_sig_space(),
        addnodes.desc_sig_punctuation("", "="),
        addnodes.desc_sig_space(),
        nodes.Text(value),
    )
    return signature


def test_a_value_too_long_to_be_a_heading_is_not_printed(conf: ModuleType) -> None:
    doctree = new_document("api/policy")
    table = constant("PATTERNS", "Final[Mapping[str, PackPattern]]", repr(dict(PATTERNS)))
    doctree += table

    conf._drop_oversized_values(None, doctree, "api/policy")

    text = table.astext()
    assert text.startswith("PATTERNS: Final[Mapping[str, PackPattern]]")
    assert "PackPattern(" not in text
    assert len(text) < 80


def test_a_short_value_and_a_long_type_are_left_alone(conf: ModuleType) -> None:
    doctree = new_document("api/core")
    short = constant("GENESIS_HASH", "Final", repr("0" * 64))
    long_type = constant("TABLE", "Mapping[str, " * 120 + "int" + "]" * 120, "{}")
    doctree += short
    doctree += long_type
    before = (short.astext(), long_type.astext())

    conf._drop_oversized_values(None, doctree, "api/core")

    assert (short.astext(), long_type.astext()) == before


def test_the_shipped_pattern_table_is_past_the_limit(conf: ModuleType) -> None:
    """The case that stopped a build: thirteen patterns print as more than a page."""
    assert len(repr(dict(PATTERNS))) > conf.LONGEST_PRINTED_VALUE


def test_the_guard_is_registered(conf: ModuleType) -> None:
    connected: list[tuple[str, object]] = []

    class App:
        def add_lexer(self, *args: object) -> None: ...

        def set_translator(self, *args: object, **kwargs: object) -> None: ...

        def connect(self, event: str, handler: object, **kwargs: object) -> None:
            connected.append((event, handler))

    conf.setup(App())

    assert ("doctree-resolved", conf._drop_oversized_values) in connected


def test_a_pdf_build_that_does_not_finish_fails_and_says_why(
    build_pdf: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    seen: dict[str, object] = {}

    def never_finishes(command: tuple[str, ...], **kwargs: object) -> None:
        seen.update(kwargs, command=command)
        raise subprocess.TimeoutExpired(command, build_pdf.TIMEOUT_SECONDS)

    monkeypatch.setattr(build_pdf.subprocess, "run", never_finishes)

    assert build_pdf.main() == 1
    assert seen["timeout"] == build_pdf.TIMEOUT_SECONDS
    assert seen["command"][1:5] == ("-m", "sphinx", "-b", "rinoh")
    assert "taller than a page" in capsys.readouterr().err


def test_a_pdf_build_passes_the_builders_own_status_through(
    build_pdf: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        build_pdf.subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 2),
    )

    assert build_pdf.main() == 2


def test_the_pdf_task_runs_under_the_limit() -> None:
    tasks = (ROOT / "pixi.toml").read_text(encoding="utf-8")

    assert 'docs-pdf = "python scripts/build_pdf.py"' in tasks


@pytest.mark.parametrize(
    ("workflow", "job"),
    [("docs.yml", "build"), ("release.yml", "release")],
)
def test_a_job_that_builds_the_pdf_has_a_time_limit(workflow: str, job: str) -> None:
    text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
    found = re.search(rf"^  {job}:\n(.*?)(?=^  [a-z][a-z-]*:\s*$|\Z)", text, re.M | re.S)
    assert found is not None
    body = found.group(1)

    assert "pixi run -e all docs" in body
    assert "timeout-minutes:" in body
