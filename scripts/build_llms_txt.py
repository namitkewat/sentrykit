#!/usr/bin/env python3
"""Flatten the Markdown documentation build into `llms.txt` and `llms-full.txt`.

`llms.txt` is a convention for handing a language model a curated, plain-Markdown map of a
project instead of leaving it to scrape rendered HTML: an H1 with the project name, a
one-sentence blockquote summary, then H2 sections of `[name](url): description` links.
`llms-full.txt` is its companion — the whole corpus in one file, so an agent can read
everything in a single fetch with no navigation at all.

Both are written here rather than by an extension, and the reason is what goes *into* them.
The maintained extension builds its full text by concatenating `_sources`, which is the raw
MyST input: the API reference comes out as the literal text of an `automodule` directive
rather than the module it stands for, which is the requirement inverted. `sphinx-build -b
markdown` renders the *resolved* doctree, so every signature and every docstring is already
expanded — and reading that output is also what buys control of page **order**, which is the
other thing the extension cannot give. Concepts belong before the API reference; alphabetical
is not a reading order.

The documentation is published twice over — at the root of the hosted site, and as assets
on each release — and one generated file has to be correct in both. Relative link targets
therefore name **siblings of this file**, which holds either way: `llms-full.txt` plus a
fragment for the prose, and the PDF beside it. The rendered HTML is the one entry whose
location differs between the two, so it is an absolute URL to the site, which is reachable
from a release asset as well. `DOCS_BASE_URL` supplies that address, with the same fallback
`docs/conf.py` uses, so the two agree by construction rather than by being kept in step.
Nothing here points at a path that does not exist in the copy being read.

Run after `sphinx-build -b markdown docs dist/docs/markdown` — `pixi run docs-llms` does both.
"""

from __future__ import annotations

import os
import re
import sys
from importlib import metadata
from pathlib import Path
from typing import Final, NamedTuple

from sentrykit import __version__

#: The documentation site. The Pages workflow exports `DOCS_BASE_URL`; a release build
#: has no such step and falls back, exactly as `docs/conf.py` does, so both builds name
#: the same address and the two published copies of this file stay identical.
SITE_URL: Final = (
    os.environ.get("DOCS_BASE_URL") or "https://namitkewat.github.io/sentrykit/"
).rstrip("/") + "/"

ROOT: Final = Path(__file__).resolve().parent.parent
"""Repository root, derived from this file so the script runs from any working directory."""

MARKDOWN_DIR: Final = ROOT / "dist" / "docs" / "markdown"
"""Where `sphinx-build -b markdown` leaves the rendered doctree."""

OUTPUT_DIR: Final = ROOT / "dist" / "docs"
"""Where both files land, alongside the PDF and the HTML archive they are released with."""

MAX_HEADING_LEVEL: Final = 6
"""Markdown's deepest heading. Demotion clamps here rather than emitting `#######`, which is
not a heading at all."""

SUMMARY_LIMIT: Final = 220
"""Longest link description in `llms.txt`, in characters. Descriptions are lifted from each
page's opening sentence, and a page occasionally opens with a long one."""

FALLBACK_SUMMARY: Final = (
    "Lightweight, framework-agnostic authorization for Python web frameworks and agent "
    "tooling, built on AWS Cedar."
)
"""Blockquote summary used when the installed distribution carries no metadata to read it
from — which happens only outside an installed environment."""


class Page(NamedTuple):
    """One page of the corpus, in the order it should be read.

    Attributes:
        name: Path of the rendered Markdown file, relative to `MARKDOWN_DIR`.
        section: The `llms.txt` H2 this page is listed under.
        must_contain: A string that has to appear in the rendered page. Present only for the
            generated API pages, where it is the check that the markdown builder really
            expanded the directives instead of copying them through.
    """

    name: str
    section: str
    must_contain: str = ""


PAGES: Final[tuple[Page, ...]] = (
    Page("index.md", "Guide"),
    Page("cedar-primer.md", "Guide"),
    Page("quickstart.md", "Guide"),
    Page("concepts.md", "Guide"),
    Page("web-frameworks.md", "Guide"),
    Page("agents.md", "Guide"),
    Page("scenarios.md", "Guide"),
    Page("policies.md", "Guide"),
    Page("testing.md", "Guide"),
    Page("audit.md", "Guide"),
    Page("plugins.md", "Guide"),
    Page("deployment.md", "Guide"),
    Page("glossary.md", "Guide"),
    Page("api/index.md", "API reference"),
    Page("api/sentrykit.md", "API reference", "sentrykit.__all__"),
    Page("api/core.md", "API reference", "sentrykit.decorator.protect"),
    Page("api/policy.md", "API reference", "sentrykit.policy.loader.PackPolicySource"),
    Page("api/stores.md", "API reference", "sentrykit.stores.jsonl.JsonlAuditSink"),
    Page("api/remote.md", "API reference", "sentrykit.remote.objectstore.ObjectAuditSink"),
    Page("api/integrations.md", "API reference", "sentrykit.integrations.fastapi"),
)
"""The corpus, in reading order: the prose first, then the generated reference. Someone
implementing against sentrykit from `llms-full.txt` alone meets the concepts before the
signatures, and this tuple is the only place that order is decided."""

FENCE: Final = re.compile(r"^\s*(?:```|~~~)")
"""Opening or closing line of a fenced code block. Nothing inside one is rewritten: the code
in these pages is asserted against by the test suite."""

HEADING: Final = re.compile(r"^(#{1,6})(\s+.*)$")
"""An ATX heading, split into its hashes and the rest of the line."""

DOC_LINK: Final = re.compile(r"\]\((?:\.\./)?([\w./-]+)\.md(#[\w.-]+)?\)")
"""A link to another page of this corpus, with an optional fragment. In one flat file these
become fragment-only links, so nothing points at a file that is no longer separate."""

INLINE_ANCHOR: Final = re.compile(r'<a\s+id="[^"]*"\s*></a>\s*')
"""An anchor the Markdown writer can emit ahead of a heading. Invisible when rendered, pure
noise in a file meant to be read as text."""

LINK_TEXT: Final = re.compile(r"\[([^\]]+)\]\([^)]*\)")
"""A Markdown link, used to reduce one to its text when building a plain description."""

DROPPED_MARKER: Final = re.compile(r"\(, |, , |,\)\s*→")
"""The scar a dropped ``*`` or ``/`` separator leaves in a signature: an empty parameter slot.

`docs/conf.py` overrides the Markdown writer so the separators render, which is where this is
fixed — from the doctree Sphinx built out of the real signature, rather than by a rule here
guessing which one went missing. This pattern exists to prove that override is still in
effect: a signature that lost its marker no longer says its arguments are keyword-only, and
that is exactly the kind of quiet wrongness this file must not ship."""


def slug(title: str) -> str:
    """Turn a heading into the fragment a Markdown renderer would give it.

    Args:
        title: Heading text, without the leading hashes.

    Returns:
        A lowercase, hyphen-separated fragment, without the leading `#`.
    """
    cleaned = LINK_TEXT.sub(r"\1", title).replace("`", "")
    return re.sub(r"[^a-z0-9]+", "-", cleaned.lower()).strip("-")


def _signatures_missing_a_marker(text: str) -> list[str]:
    """Return the signature headings that lost a `*` or `/` separator.

    Only headings are examined: this builder writes every signature as one, and restricting
    the search there keeps a comma in ordinary prose from reading as a defect.

    Args:
        text: One rendered page.

    Returns:
        The offending heading lines, in order. Empty when the page is sound.
    """
    return [
        line for line in text.splitlines() if line.startswith("#") and DROPPED_MARKER.search(line)
    ]


def read_pages() -> dict[str, str]:
    """Read every expected page, failing loudly when one is missing or unexpanded.

    A missing page is not a degraded output to be shipped with a note — it is a corpus that
    no longer answers the questions it exists to answer, and it must stop the release.

    Returns:
        Page name to file contents.

    Raises:
        SystemExit: If a page is absent, empty, carries a signature that lost a `*` or `/`
            separator, does not contain the marker that proves the markdown builder expanded
            its directives, or was rendered and is not in :data:`PAGES` at all.
    """
    if not MARKDOWN_DIR.is_dir():
        sys.exit(f"build_llms_txt: {MARKDOWN_DIR} is missing; run `sphinx-build -b markdown` first")

    contents: dict[str, str] = {}
    problems: list[str] = []

    # Both directions, and the second one is the one that bites. `PAGES` decides the reading
    # order, so it has to be written by hand -- and a page added to `docs/` and to the toctree
    # but not to this tuple builds cleanly and is silently absent from both outputs. That is
    # the whole failure mode `llms-full.txt` exists to not have: a corpus that reads as
    # complete while a documented capability is missing from it. Nothing warns, because nothing
    # was broken; a page simply never arrived.
    rendered = {
        str(path.relative_to(MARKDOWN_DIR)).replace("\\", "/")
        for path in MARKDOWN_DIR.rglob("*.md")
    }
    for unlisted in sorted(rendered - {page.name for page in PAGES}):
        problems.append(
            f"{unlisted}: rendered by the markdown builder and not in PAGES, so it would be "
            f"left out of llms.txt and llms-full.txt -- add it in the order a reader should "
            f"meet it"
        )

    for page in PAGES:
        path = MARKDOWN_DIR / page.name
        if not path.is_file():
            problems.append(f"{page.name}: missing from the markdown build")
            continue
        text = path.read_text(encoding="utf-8").strip()
        if not text:
            problems.append(f"{page.name}: rendered empty")
            continue
        scarred = _signatures_missing_a_marker(text)
        if scarred:
            problems.append(
                f"{page.name}: {len(scarred)} signature(s) lost a `*` or `/` separator, e.g. "
                f"{scarred[0][:90]!r} — the Markdown writer override in docs/conf.py is not "
                f"in effect"
            )
            continue
        if page.must_contain and page.must_contain not in text:
            problems.append(
                f"{page.name}: {page.must_contain!r} is absent — the API reference did not "
                f"expand, so llms-full.txt would not be implementable from"
            )
            continue
        contents[page.name] = text

    if problems:
        sys.exit("build_llms_txt: the corpus is incomplete\n  " + "\n  ".join(problems))
    return contents


def title_of(text: str) -> str:
    """Read a page's H1.

    Args:
        text: The page's full Markdown.

    Returns:
        The H1 text, or the empty string when the page has none.
    """
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return ""


FIGURE: Final = re.compile(r"^!\[(?P<alt>.+)\]\((?P<target>[^()]*)\)$")
"""A figure, as the Markdown builder writes one: its alt text and a path to an image.

The alt text may itself hold parentheses, so the path is matched as the last pair on the
line."""


OPENER: Final = "**In one minute.**"
"""The label a Guide page's summary opens with, directly under its title."""

EMPHASIS: Final = re.compile(r"\*+([^*]+)\*+")


def _opening_summary(lines: list[str]) -> list[str]:
    """The first statement of a page's ``In one minute`` opener, as lines of prose.

    The opener comes in two shapes: the label followed by a paragraph on the same line, or the
    label alone followed by a list. The first is the paragraph; the second is the list's first
    item with its continuation lines. A page with no opener yields nothing.

    Args:
        lines: The page's lines after its title.

    Returns:
        The lines of the summary's first statement, stripped, or an empty list.
    """
    body = [line.rstrip() for line in lines]
    start = next((n for n, line in enumerate(body) if line.strip()), None)
    if start is None or not body[start].strip().startswith(OPENER):
        return []
    rest = body[start].strip()[len(OPENER) :].strip()
    if rest:
        found = [rest]
        for line in body[start + 1 :]:
            if not line.strip():
                break
            found.append(line.strip())
        return found
    found = []
    for line in body[start + 1 :]:
        stripped = line.strip()
        if not stripped:
            if found:
                break
            continue
        if stripped.startswith(("- ", "* ")):
            if found:
                break
            found.append(stripped[2:].strip())
        elif found:
            found.append(stripped)
        else:
            return []
    return found


def description_of(text: str) -> str:
    """Lift a one-sentence description from the top of a page.

    Taken from the page rather than written here so that a rewritten page describes itself,
    instead of drifting away from a summary nobody remembers to update. A page that opens with
    an ``In one minute`` summary is described by that summary's first statement; any other
    page by its opening paragraph.

    Args:
        text: The page's full Markdown.

    Returns:
        A single plain sentence, or the empty string when the page opens with something other
        than a summary or a paragraph.
    """
    lines = text.splitlines()[1:]
    paragraph = _opening_summary(lines)
    for line in [] if paragraph else lines:
        stripped = line.strip()
        if not stripped:
            if paragraph:
                break
            continue
        if stripped.startswith(("#", "|", "```", "*", "-", ">")):
            if paragraph:
                break
            continue
        paragraph.append(stripped)

    if not paragraph:
        return ""

    prose = LINK_TEXT.sub(r"\1", " ".join(paragraph)).replace("`", "")
    prose = EMPHASIS.sub(r"\1", prose)
    prose = re.sub(r"\s+", " ", prose).strip()
    sentence = re.split(r"(?<=[.?!])\s", prose, maxsplit=1)[0]
    if len(sentence) > SUMMARY_LIMIT:
        sentence = sentence[:SUMMARY_LIMIT].rsplit(" ", 1)[0] + "…"
    # A sentence introducing a list or a code block ends in a colon, and the thing it
    # introduces is not coming: the description stands alone here.
    return sentence.removesuffix(":") + "." if sentence.endswith(":") else sentence


def clean(text: str, *, demote: int, anchors: dict[str, str]) -> str:
    """Normalise one rendered page for concatenation.

    Demotes every heading so the page sits under the corpus title, rewrites links to sibling
    pages into fragments of the flattened file, replaces each figure by its description,
    drops the writer's invisible anchors and collapses the blank lines it leaves behind.
    Fenced code is copied through untouched.

    Args:
        text: The page's Markdown, as the builder wrote it.
        demote: How many levels to push every heading down.
        anchors: Page name without its suffix, to the fragment that page's title now has.

    Returns:
        The cleaned Markdown, without a trailing newline.
    """

    def relink(match: re.Match[str]) -> str:
        target, fragment = match.group(1), match.group(2)
        if fragment:
            return f"]({fragment})"
        return f"](#{anchors.get(target, slug(target))})"

    out: list[str] = []
    in_fence = False
    for raw in text.splitlines():
        if FENCE.match(raw):
            in_fence = not in_fence
            out.append(raw.rstrip())
            continue
        if in_fence:
            out.append(raw.rstrip())
            continue

        line = INLINE_ANCHOR.sub("", raw).rstrip()
        heading = HEADING.match(line)
        if heading:
            level = min(len(heading.group(1)) + demote, MAX_HEADING_LEVEL)
            line = "#" * level + heading.group(2)
        figure = FIGURE.match(line)
        if figure:
            # The corpus is one text file with no images beside it. A path to one is a link
            # to nowhere; the description is the figure, as far as this file is concerned.
            line = f"Figure: {figure.group('alt')}"
        line = DOC_LINK.sub(relink, line)

        if not line and out and not out[-1]:
            continue
        out.append(line)

    return "\n".join(out).strip()


def build_full(contents: dict[str, str], titles: dict[str, str], version: str) -> str:
    """Assemble `llms-full.txt`.

    Args:
        contents: Page name to Markdown, from :func:`read_pages`.
        titles: Page name to H1 text.
        version: The version being documented.

    Returns:
        The complete file contents.
    """
    anchors = {page.name.removesuffix(".md"): slug(titles[page.name]) for page in PAGES}
    header = "\n".join(
        (
            f"# sentrykit {version} — complete documentation",
            "",
            f"> {summary()}",
            "",
            "Every page of the sentrykit documentation, in reading order: the guide first, then "
            "the API reference generated from the library's own docstrings. This is the whole "
            "corpus — there is nothing else to fetch.",
        )
    )
    body = (clean(contents[page.name], demote=1, anchors=anchors) for page in PAGES)
    return "\n\n".join((header, *body)) + "\n"


def summary() -> str:
    """The one-sentence project summary, read from the installed distribution.

    Returns:
        The distribution's `Summary` field, or :data:`FALLBACK_SUMMARY` when the package is
        not installed.
    """
    try:
        described = metadata.metadata("sentrykit").get("Summary")
    except metadata.PackageNotFoundError:
        return FALLBACK_SUMMARY
    return described or FALLBACK_SUMMARY


def build_index(contents: dict[str, str], titles: dict[str, str], version: str) -> str:
    """Assemble `llms.txt`.

    Args:
        contents: Page name to Markdown, from :func:`read_pages`.
        titles: Page name to H1 text.
        version: The version being documented.

    Returns:
        The complete file contents.
    """
    archive = f"sentrykit-docs-html-{version}.zip"
    lines = [
        "# sentrykit",
        "",
        f"> {summary()}",
        "",
        "sentrykit sits at the action layer: one `@protect` decorator decides, per call, "
        "whether a principal may invoke a callable, which arguments they may pass and which "
        "defaults to inject, with every decision written to a masked, hash-chained audit "
        "trail. The caller proposes; the Cedar policy decides.",
        "",
        "This file is published twice: at the root of the documentation site, and as an asset "
        "on every release. Every relative link below names a **sibling of this file**, which "
        "holds in either copy — the guide and reference entries point into `llms-full.txt`, "
        "which carries the complete text, and the PDF sits beside it. A release additionally "
        f"carries the rendered HTML as `{archive}`, which the site serves as ordinary pages "
        "instead.",
    ]

    for section in dict.fromkeys(page.section for page in PAGES):
        lines.extend(("", f"## {section}", ""))
        for page in PAGES:
            if page.section != section:
                continue
            title = titles[page.name]
            fragment = slug(title)
            described = description_of(contents[page.name])
            entry = f"- [{title}](llms-full.txt#{fragment})"
            lines.append(f"{entry}: {described}" if described else entry)

    lines.extend(
        (
            "",
            "## Optional",
            "",
            f"- [Rendered HTML]({SITE_URL}): The same documentation as a browsable site, for "
            "a human reader.",
            "- [PDF](sentrykit.pdf): The same documentation as one printable file.",
            "- [Full text](llms-full.txt): Every page above concatenated, which is what the "
            "links in this file point into.",
        )
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    """Write both files and report their sizes.

    Returns:
        `0` on success. Failures exit through :func:`sys.exit` with a message instead.
    """
    contents = read_pages()
    titles = {name: title_of(text) or name for name, text in contents.items()}
    # Read from the package, as `docs/conf.py` does, and not from the installed distribution's
    # metadata. An editable install records the version it had when it was installed, so after
    # a version bump the metadata is one release behind until something reinstalls -- and these
    # two files would then name a different version from the HTML and PDF built beside them.
    version = __version__

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    written: list[tuple[Path, int]] = []
    for filename, text in (
        ("llms.txt", build_index(contents, titles, version)),
        ("llms-full.txt", build_full(contents, titles, version)),
    ):
        path = OUTPUT_DIR / filename
        path.write_text(text, encoding="utf-8", newline="\n")
        written.append((path, len(text.encode("utf-8"))))

    for path, size in written:
        print(f"build_llms_txt: wrote {path.relative_to(ROOT).as_posix()} ({size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
