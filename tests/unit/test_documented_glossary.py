"""The glossary defines each term once, in order, and every link to or from it lands.

`docs/glossary.md` is where a newcomer is sent the first time a page uses a word they have not
met, so a link into it that lands nowhere, or an entry whose "See" points at a section that
was renamed, fails the reader at the moment they asked for help. Both directions are checked
here against the pages as they are written: every "See" link in the glossary resolves to a
file and to a heading on it, and every `glossary.md#term` link on any page resolves to a term.

A heading's anchor is computed the way the docs builder computes it: the heading's text with
its markup removed, lowercased, spaces turned to hyphens, and everything that is not a word
character or a hyphen dropped; a repeated heading gets `-1`, `-2` and so on. Where the builder
is installed, that rule is compared with the builder's own for every heading in the docs.
"""

from __future__ import annotations

import functools
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

DOCS = Path(__file__).resolve().parents[2] / "docs"
GLOSSARY = DOCS / "glossary.md"

REQUIRED = (
    "Action",
    "Allow-set",
    "Argument ceiling",
    "Argument constraint",
    "Audit sink",
    "Audit trail",
    "Budget",
    "Context",
    "Counter store",
    "Default injection",
    "Deny-set",
    "Entity",
    "Envelope",
    "Fail mode",
    "Forbid",
    "Grant",
    "Grant store",
    "Hash chain",
    "Narrowing",
    "Obligation",
    "Permit",
    "Policy",
    "Policy pack",
    "Policy source",
    "Principal",
    "Provider",
    "Resource",
    "Role",
)
"""The terms the Guide pages cannot be read without. The glossary may define more."""

FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
HEADING = re.compile(r"^(#{1,6}) +(.+?)\s*$")
LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")


def prose(text: str) -> list[str]:
    """The lines of a page that are not inside a fenced block.

    A `#` at the start of a line in a code block is a comment, and a bracket in one is code.
    """
    kept: list[str] = []
    fence: str | None = None
    for line in text.splitlines():
        opened = FENCE.match(line)
        if fence is None and opened:
            fence = opened.group(1)
        elif fence is not None and opened and opened.group(1).startswith(fence):
            fence = None
        elif fence is None:
            kept.append(line)
    return kept


def plain(title: str) -> str:
    """A heading's text as a reader sees it: no code marks, no emphasis, no link targets."""
    title = LINK.sub(lambda found: found.group(1), title)
    return re.sub(r"[`*]", "", title)


def slug(title: str) -> str:
    """The anchor a heading with this text is given."""
    return re.sub(r"[^\w一-鿿\- ]", "", title.lower().replace(" ", "-"))


@functools.cache
def anchored_levels() -> int:
    """How deep the docs builder mints heading anchors, read from its configuration."""
    found = re.search(
        r"^myst_heading_anchors\s*=\s*(\d+)", (DOCS / "conf.py").read_text("utf-8"), re.M
    )
    assert found is not None
    return int(found.group(1))


def headings(path: Path) -> list[tuple[int, str]]:
    """Every heading on a page as ``(level, text)``, in page order."""
    found = (HEADING.match(line) for line in prose(path.read_text(encoding="utf-8")))
    return [(len(match.group(1)), plain(match.group(2))) for match in found if match]


def anchors(path: Path) -> set[str]:
    """Every anchor a link may name on a page."""
    minted: set[str] = set()
    for level, title in headings(path):
        if level > anchored_levels():
            continue
        base = unique = slug(title)
        suffix = 0
        while unique in minted:
            suffix += 1
            unique = f"{base}-{suffix}"
        minted.add(unique)
    return minted


def links(path: Path) -> list[tuple[str, str]]:
    """Every Markdown link on a page outside a code block, as ``(file, anchor)``."""
    found: list[tuple[str, str]] = []
    for line in prose(path.read_text(encoding="utf-8")):
        for _, target in LINK.findall(line):
            if "://" in target or target.startswith("mailto:"):
                continue
            file, _, anchor = target.partition("#")
            found.append((file, anchor))
    return found


def entries() -> dict[str, str]:
    """Each term in the glossary with the text of its entry, in page order."""
    text = "\n".join(prose(GLOSSARY.read_text(encoding="utf-8")))
    parts = re.split(r"^### +(.+?)\s*$", text, flags=re.M)
    return {
        parts[index]: re.split(r"^## ", parts[index + 1], maxsplit=1, flags=re.M)[0].strip()
        for index in range(1, len(parts), 2)
    }


def terms() -> list[str]:
    return [title for level, title in headings(GLOSSARY) if level == 3]


# --- the terms ---------------------------------------------------------------------------------


def test_every_term_is_defined_once_and_the_terms_are_in_alphabetical_order() -> None:
    found = terms()
    folded = [term.casefold() for term in found]

    assert len(set(folded)) == len(folded)
    assert folded == sorted(folded)
    # An entry is found by its anchor, so two terms may not share one either.
    assert len({slug(term) for term in found}) == len(found)


def test_each_term_sits_under_its_own_letter() -> None:
    letter = ""
    letters: list[str] = []
    for level, title in headings(GLOSSARY):
        if level == 2:
            letter = title
            letters.append(title)
        elif level == 3:
            assert title[0].upper() == letter, title

    assert letters == sorted(set(letters))
    assert all(len(one) == 1 and one.isupper() for one in letters)


def test_the_terms_the_guide_cannot_be_read_without_are_all_defined() -> None:
    assert set(REQUIRED) - set(terms()) == set()


def test_every_entry_is_a_definition_followed_by_where_to_read_more() -> None:
    for term, body in entries().items():
        paragraphs = [paragraph for paragraph in body.split("\n\n") if paragraph.strip()]

        assert len(paragraphs) == 2, term
        definition, pointer = paragraphs
        assert not definition.startswith("See "), term
        assert pointer.startswith("See ") and pointer.endswith("."), term
        assert LINK.search(pointer) is not None, term
        assert LINK.search(definition) is None, term


# --- the links ---------------------------------------------------------------------------------


def test_every_see_link_names_a_page_and_a_section_that_exist() -> None:
    found = [
        (term, *target.partition("#")[::2])
        for term, body in entries().items()
        for _, target in LINK.findall(body)
    ]

    assert len(found) >= len(terms())
    for term, file, anchor in found:
        target = DOCS / file if file else GLOSSARY
        assert target.is_file(), f"{term}: {file}"
        assert anchor, f"{term}: the link names {file} and no section of it"
        assert anchor in anchors(target), f"{term}: {file}#{anchor}"


def test_every_other_link_on_the_glossary_page_names_a_page_that_exists() -> None:
    for file, anchor in links(GLOSSARY):
        target = DOCS / file if file else GLOSSARY
        assert target.is_file(), file
        assert not anchor or anchor in anchors(target), f"{file}#{anchor}"


def test_every_link_into_the_glossary_from_any_page_lands_on_a_term() -> None:
    defined = {slug(term) for term in terms()}
    pages = [path for path in sorted(DOCS.glob("*.md")) if path != GLOSSARY]
    into = [
        (path.name, anchor)
        for path in pages
        for file, anchor in links(path)
        if file == GLOSSARY.name
    ]

    assert into, "no page links to the glossary, so nothing sends a reader to it"
    for page, anchor in into:
        assert not anchor or anchor in defined, f"{page} links to glossary.md#{anchor}"


def test_the_anchor_rule_here_is_the_one_the_docs_builder_uses() -> None:
    """Compared for every heading in the docs, where the builder is installed."""
    slugs = pytest.importorskip("myst_parser.slugs")
    markdown_it = pytest.importorskip("markdown_it")
    parser = markdown_it.MarkdownIt("commonmark")
    checked = 0

    for path in sorted(DOCS.glob("*.md")):
        for line in prose(path.read_text(encoding="utf-8")):
            match = HEADING.match(line)
            if match is None:
                continue
            inline = parser.parse(line)[1]
            as_built = "".join(
                child.content
                for child in inline.children or []
                if child.type in ("text", "code_inline")
            )
            assert slug(plain(match.group(2))) == slugs.github_slugify(as_built), line
            checked += 1

    assert checked > 100


# --- what an entry may say ----------------------------------------------------------------------


def test_the_glossary_never_says_a_value_is_clamped() -> None:
    assert "clamp" not in GLOSSARY.read_text(encoding="utf-8").lower()


def test_narrowing_is_defined_as_reject_and_refill_and_never_as_reaching_the_bound() -> None:
    entry = " ".join(entries()["Narrowing"].split())

    assert "reject-and-refill" in entry
    assert "their own default fills the gap" in entry
    assert "is not trimmed to the nearest value the principal may have" in entry
    assert "NoValidArguments" in entry
    for word in ("maximum", "bound", "ceiling", "capped", "reduced to", "lowered to"):
        assert word not in entry, word


def test_the_glossary_describes_the_present_and_cites_nothing_a_reader_does_not_have() -> None:
    text = GLOSSARY.read_text(encoding="utf-8")

    assert re.search(r"phase\s*\d|ADR-\d|SA-[A-D]\b|dev-docs", text, re.I) is None
