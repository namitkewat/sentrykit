"""Generate the figures the documentation pages include, as SVG and as PNG.

Run it with `pixi run -e art figures`. `--check` compares what is committed with what this
file would generate and writes nothing; `--directives` prints the MyST block that places each
figure on a page.

**Why the figures are generated.** A figure is a claim. Every label on one restates a
sentence the pages make and a test pins, so the wording has to live somewhere a diff can show
it and a test can read it. Each figure below is therefore a function over the strings and
numbers it draws, a change of wording is a change of one line, and
`tests/unit/test_docs_figures.py` holds those strings to the pages they came from. A drawing
exported by hand from an editor has none of that: nothing says where a label came from, and
nothing notices when the page it illustrates moves on.

**Why both formats are committed.** The pages are built three ways. The HTML build takes the
SVG, which stays sharp at any width. The PDF builder reads only PDF, PNG and JPEG, and stops
on an SVG, so it needs the PNG. A page names a figure as `_static/figures/<name>.*` and each
builder picks the file it can read. Rasterising needs a cairo stack, which lives in the `art`
environment alone, so the PNG cannot be produced where the documentation is built and is
committed beside its source.

**Text is baked to outlines.** A page loads an SVG through an image element, where its text
can be neither selected nor searched, and where it is drawn in whatever font the reader's
machine substitutes, at widths this file never measured. So a label is written as one
`<use>` per glyph, referring to outlines taken from the Ubuntu typeface pinned by
`pixi.lock`: the SVG and the PNG show the same shapes on every machine. Each run keeps its
words in `data-text`, so the file still says what it shows and a test can read it back.

**What `--check` can prove without the typeface.** Baking needs `fonttools` and the font,
which only the `art` environment has. Everything else about a figure -- every label, its
position, size and colour, and every box and arrow -- is decided here with no font at all,
because no position is computed from a glyph's width. So where the font is missing the check
compares that much, by dropping the outlines from the committed file, and says that it did.
Where the font is present it compares the bytes.

A PNG records the SHA-256 of the SVG it was rendered from, in a text chunk, so a PNG left
behind by an edit to its SVG is found without rendering anything.

Every colour comes from `brand/palette.toml`, by role: `structure` for reviewed policy and
what decides, `allowed` for a value or a call that proceeds, `refused` for what policy would
not accept. A role never appears without a word beside it saying the same thing.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import struct
import sys
import tomllib
import zlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from html import escape
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
FIGURES_DIR: Final = REPO_ROOT / "docs" / "_static" / "figures"
PALETTE_FILE: Final = REPO_ROOT / "brand" / "palette.toml"

WIDTH: Final = 1200
"""Every figure's width, in SVG units and in PNG pixels."""

TALLEST: Final = 1320
"""The tallest a figure may be. The PDF builder retries a block taller than a page on a new
page without end, and at the page's text width this is well short of a page."""

DIRECTIVE_PATH: Final = "_static/figures/{name}.*"
"""How a page under `docs/` names a figure: the builder chooses the extension."""

PNG_HASH_KEY: Final = "sentrykit:svg-sha256"
"""The keyword of the PNG text chunk that names the SVG a PNG was rendered from."""

PNG_PIXELS_PER_METRE: Final = 7500
"""Recorded in each PNG so that its natural width is 16 cm, about a page's text width."""

REGULAR: Final = "Ubuntu-R"
MEDIUM: Final = "Ubuntu-M"
MONO: Final = "UbuntuMono-R"
FONT_KEYS: Final = {REGULAR: "r", MEDIUM: "m", MONO: "c"}

TITLE: Final = 26
BODY: Final = 22
SMALL: Final = 20

INK: Final = "ink"
SURFACE: Final = "surface"
STRUCTURE: Final = "structure"
ALLOWED: Final = "allowed"
REFUSED: Final = "refused"

_RUN: Final = re.compile(r'<g class="sk-text"((?: data-[a-z]+="[^"]*")+)[^>]*?(?:/>|>.*?</g>)')
_DEFS: Final = re.compile(r"<defs>.*?</defs>\n", re.S)


class FontsUnavailable(Exception):
    """`fonttools` or the typeface is not in this environment."""


@lru_cache(maxsize=1)
def palette() -> dict[str, str]:
    """The five colours a figure may use, by role, from the light half of the brand palette."""
    data = tomllib.loads(PALETTE_FILE.read_text(encoding="utf-8"))
    colours = {role: str(data["role"][role]["light"]) for role in (STRUCTURE, ALLOWED, REFUSED)}
    colours[INK] = str(data["neutral"]["light"]["ink"])
    colours[SURFACE] = str(data["neutral"]["light"]["surface"])
    return colours


def num(value: float) -> str:
    """A coordinate, written the same way on every platform."""
    return f"{value:.2f}".rstrip("0").rstrip(".")


@dataclass(frozen=True)
class Run:
    """One line of text: what it says, where, and in which face."""

    x: float
    y: float
    string: str
    font: str
    size: float
    role: str
    opacity: float
    anchor: str
    fit: float | None

    def declaration(self) -> str:
        """The attributes that say what this run is, which is all a font-free check reads."""
        declared = (
            f' data-text="{escape(self.string, quote=True)}" data-font="{self.font}"'
            f' data-size="{num(self.size)}" data-at="{num(self.x)} {num(self.y)}"'
            f' data-anchor="{self.anchor}" data-fill="{palette()[self.role]}"'
        )
        if self.opacity != 1.0:
            declared += f' data-opacity="{num(self.opacity)}"'
        return declared


@lru_cache(maxsize=4)
def _face(stem: str) -> tuple[Any, int, dict[int, str], dict[tuple[str, str], int]]:
    """A font from this environment, never the system: its glyphs, em size, map and kerning."""
    try:
        from fontTools.ttLib import TTFont
    except ImportError as error:
        raise FontsUnavailable("fonttools is not installed in this environment") from error
    found = sorted(Path(sys.prefix).rglob(f"{stem}.ttf"))
    if not found:
        raise FontsUnavailable(f"no {stem}.ttf under {sys.prefix}")
    font = TTFont(str(found[0]))
    pairs: dict[tuple[str, str], int] = {}
    if "kern" in font:
        for table in font["kern"].kernTables:
            pairs.update(table.kernTable)
    return font, int(font["head"].unitsPerEm), font.getBestCmap(), pairs


class Baker:
    """Turns runs into outlines, and remembers each glyph it used so it is defined once."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.glyphs: dict[str, str] = {}

    def run(self, run: Run) -> str:
        """One run as a group of references to its glyphs, placed and scaled."""
        from fontTools.pens.svgPathPen import SVGPathPen

        font, upem, cmap, pairs = _face(run.font)
        outlines = font.getGlyphSet()
        uses: list[str] = []
        pen_x = 0
        previous: str | None = None
        for character in run.string:
            glyph = cmap.get(ord(character))
            if glyph is None:
                raise SystemExit(f"{self.name}: {run.font} has no glyph for {character!r}")
            if previous is not None:
                pen_x += pairs.get((previous, glyph), 0)
            key = f"{FONT_KEYS[run.font]}{ord(character):x}"
            if key not in self.glyphs:
                pen = SVGPathPen(outlines)
                outlines[glyph].draw(pen)
                self.glyphs[key] = pen.getCommands()
            if self.glyphs[key]:
                uses.append(f'<use xlink:href="#{key}" x="{pen_x}"/>')
            pen_x += outlines[glyph].width
            previous = glyph

        scale = run.size / upem
        width = pen_x * scale
        if run.fit is not None and width > run.fit:
            raise SystemExit(
                f"{self.name}: {run.string!r} is {width:.0f} wide and has {run.fit:.0f} to fit in"
            )
        left = run.x - {"start": 0.0, "middle": width / 2, "end": width}[run.anchor]
        if left < 12 or left + width > WIDTH - 12:
            raise SystemExit(f"{self.name}: {run.string!r} runs off the canvas")
        fill = palette()[run.role]
        faded = f' opacity="{num(run.opacity)}"' if run.opacity != 1.0 else ""
        return (
            f'<g class="sk-text"{run.declaration()}'
            f' transform="translate({num(left)} {num(run.y)}) scale({scale:.6f} -{scale:.6f})"'
            f' fill="{fill}"{faded}>{"".join(uses)}</g>'
        )

    def definitions(self) -> str:
        """Every glyph used, once, in font units."""
        paths = "".join(
            f'<path id="{key}" d="{commands}"/>'
            for key, commands in sorted(self.glyphs.items())
            if commands
        )
        return f"<defs>{paths}</defs>\n"


@dataclass
class Figure:
    """A figure being drawn: its shapes and its runs of text, in painting order."""

    name: str
    height: int
    alt: str
    caption: str
    parts: list[str | Run] = field(default_factory=list)

    # --- shapes ---------------------------------------------------------------------

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        *,
        fill: str | None = None,
        tint: float = 1.0,
        stroke: str | None = None,
        edge: float = 1.0,
        weight: float = 2.0,
        radius: float = 10.0,
        dash: str | None = None,
    ) -> None:
        """A rounded rectangle. `tint` and `edge` are the fill's and the stroke's opacity."""
        attributes = f'x="{num(x)}" y="{num(y)}" width="{num(w)}" height="{num(h)}"'
        attributes += f' rx="{num(radius)}"'
        if fill is None:
            attributes += ' fill="none"'
        else:
            attributes += f' fill="{palette()[fill]}"'
            if tint != 1.0:
                attributes += f' fill-opacity="{num(tint)}"'
        if stroke is not None:
            attributes += f' stroke="{palette()[stroke]}" stroke-width="{num(weight)}"'
            if edge != 1.0:
                attributes += f' stroke-opacity="{num(edge)}"'
            if dash is not None:
                attributes += f' stroke-dasharray="{dash}"'
        self.parts.append(f"<rect {attributes}/>")

    def card(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        role: str = INK,
        *,
        tint: float | None = None,
        edge: float | None = None,
        dash: str | None = None,
        radius: float = 10.0,
    ) -> None:
        """A box in a role's colour: a faint fill and a border. Neutral boxes are fainter."""
        neutral = role == INK
        self.rect(
            x,
            y,
            w,
            h,
            fill=role,
            tint=tint if tint is not None else (0.03 if neutral else 0.08),
            stroke=role,
            edge=edge if edge is not None else (0.3 if neutral else 1.0),
            dash=dash,
            radius=radius,
        )

    def line(
        self,
        points: Sequence[tuple[float, float]],
        *,
        role: str = INK,
        opacity: float = 1.0,
        weight: float = 2.5,
        dash: str | None = None,
        head: bool = False,
    ) -> None:
        """A line through `points`, ending in an arrowhead when `head` is set."""
        points = list(points)
        colour = palette()[role]
        faded = f' opacity="{num(opacity)}"' if opacity != 1.0 else ""
        (x1, y1), (x2, y2) = points[-2], points[-1]
        length = ((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5
        ux, uy = (x2 - x1) / length, (y2 - y1) / length
        if head:
            # The stroke stops inside the head, so its square end never shows past the tip.
            points[-1] = (x2 - ux * 9, y2 - uy * 9)
        path = "M" + " L".join(f"{num(x)} {num(y)}" for x, y in points)
        dashed = f' stroke-dasharray="{dash}"' if dash is not None else ""
        self.parts.append(
            f'<path d="{path}" fill="none" stroke="{colour}" stroke-width="{num(weight)}"'
            f' stroke-linecap="round" stroke-linejoin="round"{dashed}{faded}/>'
        )
        if head:
            back_x, back_y = x2 - ux * 13, y2 - uy * 13
            corners = (
                (x2, y2),
                (back_x - uy * 6.5, back_y + ux * 6.5),
                (back_x + uy * 6.5, back_y - ux * 6.5),
            )
            outline = " ".join(f"{num(x)},{num(y)}" for x, y in corners)
            self.parts.append(f'<polygon points="{outline}" fill="{colour}"{faded}/>')

    def dot(self, cx: float, cy: float, r: float, role: str) -> None:
        """A filled circle."""
        self.parts.append(
            f'<circle cx="{num(cx)}" cy="{num(cy)}" r="{num(r)}" fill="{palette()[role]}"/>'
        )

    # --- text -----------------------------------------------------------------------

    def text(
        self,
        x: float,
        y: float,
        string: str,
        *,
        font: str = REGULAR,
        size: float = SMALL,
        role: str = INK,
        opacity: float = 1.0,
        anchor: str = "start",
        fit: float | None = None,
    ) -> None:
        """One line of text with its baseline at `y`. `fit` is the width it must not exceed."""
        self.parts.append(Run(x, y, string, font, size, role, opacity, anchor, fit))

    def lines(
        self, x: float, y: float, strings: Sequence[str], *, leading: float = 26, **style: Any
    ) -> None:
        """Several lines, the first with its baseline at `y`."""
        for index, string in enumerate(strings):
            self.text(x, y + index * leading, string, **style)

    # --- output ---------------------------------------------------------------------

    def svg(self, baker: Baker | None) -> str:
        """The whole file. With no baker the runs are declared and carry no outlines."""
        if self.height > TALLEST:
            raise SystemExit(f"{self.name}: {self.height} tall; a page holds {TALLEST}")
        body: list[str] = []
        for part in self.parts:
            if isinstance(part, str):
                body.append(part)
            elif baker is None:
                body.append(f'<g class="sk-text"{part.declaration()}/>')
            else:
                body.append(baker.run(part))
        colours = palette()
        head = (
            f'<svg xmlns="http://www.w3.org/2000/svg"'
            f' xmlns:xlink="http://www.w3.org/1999/xlink" width="{WIDTH}"'
            f' height="{self.height}" viewBox="0 0 {WIDTH} {self.height}" role="img"'
            f' aria-labelledby="title desc">\n'
            f'<title id="title">{escape(self.caption)}</title>\n'
            f'<desc id="desc">{escape(self.alt)}</desc>\n'
        )
        surface = (
            f'<rect x="1" y="1" width="{WIDTH - 2}" height="{self.height - 2}" rx="16"'
            f' fill="{colours[SURFACE]}" stroke="{colours[INK]}" stroke-opacity="0.15"'
            f' stroke-width="2"/>\n'
        )
        definitions = baker.definitions() if baker is not None else ""
        return head + definitions + surface + "\n".join(body) + "\n</svg>\n"

    def directive(self) -> str:
        """The MyST block that places this figure on a page under `docs/`."""
        return (
            f"```{{figure}} {DIRECTIVE_PATH.format(name=self.name)}\n"
            f":alt: {self.alt}\n"
            f":width: 100%\n\n"
            f"{self.caption}\n"
            f"```"
        )


def skeleton(svg: str) -> str:
    """A committed figure with its outlines taken out: what can be compared with no font."""
    return _RUN.sub(r'<g class="sk-text"\1/>', _DEFS.sub("", svg))


# =====================================================================================
# The figures. Each one's words and numbers sit in the constants above its function, and
# `tests/unit/test_docs_figures.py` holds them to the pages they restate.
# =====================================================================================

PIPELINE: Final = (
    ("Gate", STRUCTURE, ("Cedar answers one question:", "may this principal perform this action?")),
    (
        "Filter",
        STRUCTURE,
        ("each proposed argument is checked", "against this principal's constraints"),
    ),
    (
        "Defaults",
        STRUCTURE,
        ("arguments omitted, or just dropped,", "are filled from the principal's defaults"),
    ),
    (
        "Validate",
        STRUCTURE,
        ("the final arguments are checked", "against the callable's own signature"),
    ),
    ("Invoke", ALLOWED, ("the callable runs, and never sees", "a value policy did not sanction")),
    ("Envelope", ALLOWED, ("the caller is told what was", "processed, rejected and defaulted")),
)
"""The six steps of a protected call, in order: name, colour, and what the step does."""

ARGUMENT_LAYER_STEPS: Final = ("Filter", "Defaults", "Validate")
"""The steps bracketed as the argument layer."""


def where_it_sits() -> Figure:
    """One call's path through `@protect`, and the audit record written for its decision."""
    figure = Figure(
        "where-it-sits",
        946,
        alt=(
            "A caller proposes a call. Inside @protect it passes six steps in order: the "
            "Cedar gate, which allows or denies; then filter, defaults and validate, "
            "which together are the argument layer; then invoke and envelope. A denial at "
            "the gate is refused before the side effect. When an audit sink is configured, "
            "the decision, allow or refusal, is written to the audit trail before the "
            "callable runs, masked and hash-chained. The result returns to the caller with "
            "its _authz envelope."
        ),
        caption=(
            "One call through @protect: the gate, the argument layer, the callable, and "
            "the record of the decision."
        ),
    )
    spine = 100

    figure.card(40, 32, 760, 84)
    figure.text(64, 68, "The caller proposes", font=MEDIUM, size=TITLE)
    figure.text(
        64,
        98,
        "a web client or a language model says what it would like to do",
        opacity=0.75,
        fit=712,
    )
    figure.line([(spine, 116), (spine, 150)], head=True)

    figure.card(40, 150, 760, 648, STRUCTURE, tint=0.04)
    figure.text(64, 186, "@protect", font=MONO, size=24, role=STRUCTURE)
    figure.text(
        176,
        186,
        "runs every call through the same six steps, in order",
        opacity=0.75,
        fit=600,
    )

    top, pitch, row = 206, 100, 72
    for index, (name, role, description) in enumerate(PIPELINE):
        y = top + index * pitch
        figure.card(60, y, 720, row, role, tint=0.1)
        figure.dot(spine, y + 36, 18, role)
        figure.text(
            spine, y + 44, str(index + 1), font=MEDIUM, size=BODY, role=SURFACE, anchor="middle"
        )
        figure.text(134, y + 45, name, font=MEDIUM, size=TITLE, role=role, fit=130)
        figure.lines(280, y + 31, description, fit=484)
        if index + 1 < len(PIPELINE):
            figure.line([(spine, y + row), (spine, y + pitch)], role=role, head=True)
    figure.text(spine + 18, top + row + 21, "allow", font=MEDIUM, role=ALLOWED)

    # The gate's other answer.
    figure.line([(780, top + 36), (880, top + 36)], role=REFUSED, head=True)
    figure.text(828, top + 26, "deny", font=MEDIUM, role=REFUSED, anchor="middle")
    figure.card(880, top, 280, row, REFUSED)
    figure.text(900, top + 31, "Refused", font=MEDIUM, size=24, role=REFUSED)
    figure.text(900, top + 57, "before the side effect", fit=240)

    # Steps two to four are the argument layer.
    first, last = top + pitch, top + 3 * pitch + row
    figure.line(
        [(812, first + 4), (826, first + 4), (826, last - 4), (812, last - 4)], role=STRUCTURE
    )
    middle = (first + last) / 2
    figure.text(842, middle - 6, "The argument layer", font=MEDIUM, size=BODY, role=STRUCTURE)
    figure.text(842, middle + 22, "what the call may carry", opacity=0.75)

    # The decision is recorded once it is reached, which is before the callable runs.
    recorded = top + 3 * pitch + row + 14
    figure.card(880, 548, 280, 230)
    figure.text(900, 586, "Audit record", font=MEDIUM, size=24)
    figure.lines(
        900,
        618,
        (
            "when a sink is configured:",
            "one per decision,",
            "allow and refusal;",
            "masked before the write,",
            "hash-chained; written",
            "before the callable runs",
        ),
        leading=28,
        fit=244,
    )
    figure.line([(800, recorded), (880, recorded)], opacity=0.6, dash="7 6", head=True)
    figure.line([(1100, top + row), (1100, 548)], opacity=0.6, dash="7 6", head=True)

    figure.line([(spine, 798), (spine, 830)], role=ALLOWED, head=True)
    figure.card(40, 830, 760, 84, ALLOWED)
    figure.text(64, 866, "The result returns", font=MEDIUM, size=TITLE, role=ALLOWED)
    figure.text(64, 896, "to the caller, with the _authz envelope", opacity=0.75, fit=712)
    return figure


PROPOSED_CALL: Final = 'search_orders(customer_id="c-1", region="us", limit=500)'
"""The call the README and the quickstart make."""

GRANT_ROWS: Final = (
    ("region", 'only "eu"', 'default "eu"'),
    ("limit", "1 to 50", "default 10"),
)
"""The quickstart's grant: each argument, what it permits, and what fills a gap."""

RAN_AS_ASKED: Final = ('region="us"', "limit=500")
RAN_NARROWED: Final = ('region="eu"', "limit=10")
"""What the callable receives in the first and the second lane."""

NARROWING: Final = (
    ('region="us"', "rejected by the allow-set", 'region="eu"'),
    ("limit=500", "rejected: above the maximum of 50", "limit=10"),
)
"""Each over-broad value: what was proposed, why it was rejected, and what ran instead."""


def one_call_three_outcomes() -> Figure:
    """The README's call made by three principals: as asked, narrowed, refused."""
    figure = Figure(
        "one-call-three-outcomes",
        800,
        alt=(
            'One call, search_orders(customer_id="c-1", region="us", limit=500), proposed '
            "by three principals. A support principal with no argument constraints passes "
            'the gate and the call runs as asked. A support principal granted only region "eu" '
            'and a limit of 1 to 50, with defaults "eu" and 10, passes the gate; both values '
            'are rejected, her own defaults fill the gaps, and the call runs with region "eu" '
            "and limit 10, not 50. A guest is denied at the gate and the function never runs."
        ),
        caption=(
            "The same call ends three ways: it runs as asked, it is narrowed and continues, "
            "or it is refused."
        ),
    )
    figure.card(40, 32, 1120, 100)
    figure.text(
        600,
        66,
        "One call, proposed by three different principals",
        opacity=0.75,
        anchor="middle",
    )
    figure.text(600, 106, PROPOSED_CALL, font=MONO, size=TITLE, anchor="middle", fit=1072)

    lanes = ((40, 290), (350, 500), (870, 290))
    passes = (ALLOWED, ALLOWED, REFUSED)
    for (x, w), role in zip(lanes, passes, strict=True):
        centre = x + w / 2
        figure.line([(centre, 132), (centre, 166)], head=True)
        figure.card(x, 166, w, 120)
        figure.line([(centre, 286), (centre, 316)], head=True)
        figure.card(x, 316, w, 56, STRUCTURE)
        figure.text(x + 20, 352, "Cedar gate", font=MEDIUM, size=BODY, role=STRUCTURE)
        figure.rect(x + w - 116, 328, 96, 32, fill=role, tint=0.12, stroke=role, radius=16)
        figure.text(
            x + w - 68,
            351,
            "allow" if role == ALLOWED else "deny",
            font=MEDIUM,
            role=role,
            anchor="middle",
        )
        figure.line([(centre, 372), (centre, 402)], role=role, head=True)
        figure.line([(centre, 608), (centre, 638)], role=role, head=True)

    # Lane one: permitted, and nothing governs these arguments.
    x, w = lanes[0]
    figure.text(x + 20, 202, "Role: support", font=MEDIUM, size=BODY)
    figure.text(x + 20, 234, "no argument constraints", fit=w - 40)
    figure.card(x, 402, w, 206)
    figure.text(x + 20, 438, "Argument layer", font=MEDIUM, size=BODY)
    figure.lines(
        x + 20,
        472,
        ("no constraint governs", "these arguments, so", "nothing is rejected"),
        leading=28,
        fit=w - 40,
    )
    figure.card(x, 638, w, 130, ALLOWED)
    figure.text(x + 20, 674, "Runs as asked", font=MEDIUM, size=24, role=ALLOWED)
    figure.lines(x + 20, 710, RAN_AS_ASKED, leading=30, font=MONO, size=BODY, role=ALLOWED)

    # Lane two: permitted, with a grant narrower than the proposal.
    x, w = lanes[1]
    figure.text(x + 20, 202, "Role: support, with a grant", font=MEDIUM, size=BODY)
    for index, (argument, permits, default) in enumerate(GRANT_ROWS):
        y = 234 + index * 28
        figure.text(x + 20, y, argument, font=MONO, size=BODY)
        figure.text(x + 130, y, permits)
        figure.text(x + 270, y, default)
    figure.card(x, 402, w, 206, STRUCTURE, tint=0.04)
    figure.text(x + 20, 438, "Argument layer", font=MEDIUM, size=BODY, role=STRUCTURE)
    for index, (proposed, reason, refill) in enumerate(NARROWING):
        y = 472 + index * 58
        figure.text(x + 20, y, proposed, font=MONO, size=BODY, role=REFUSED)
        figure.text(x + 152, y, reason, role=REFUSED, fit=w - 172)
        figure.text(x + 20, y + 27, "her default fills the gap:")
        figure.text(x + 262, y + 27, refill, font=MONO, size=BODY, role=ALLOWED)
    figure.text(x + 20, 592, "Refused and refilled, never trimmed to 50.", opacity=0.75, fit=w - 40)
    figure.card(x, 638, w, 130, ALLOWED)
    figure.text(x + 20, 674, "Narrowed, and continues", font=MEDIUM, size=24, role=ALLOWED)
    figure.text(x + 20, 710, "   ".join(RAN_NARROWED), font=MONO, size=BODY, role=ALLOWED)
    figure.text(x + 20, 744, "the envelope says narrowed: true", opacity=0.75)

    # Lane three: no policy permits this principal, so nothing after the gate happens.
    x, w = lanes[2]
    figure.text(x + 20, 202, "Role: guest", font=MEDIUM, size=BODY)
    figure.text(x + 20, 234, "no policy permits it", fit=w - 40)
    figure.card(x, 402, w, 206, dash="7 6")
    figure.text(x + 20, 438, "Argument layer", font=MEDIUM, size=BODY, opacity=0.5)
    figure.lines(
        x + 20,
        472,
        ("never reached: the call", "is not permitted at all"),
        leading=28,
        opacity=0.75,
        fit=w - 40,
    )
    figure.card(x, 638, w, 130, REFUSED)
    figure.text(x + 20, 674, "Refused", font=MEDIUM, size=24, role=REFUSED)
    figure.lines(
        x + 20, 710, ("AuthzDenied is raised;", "the function never runs"), leading=28, fit=w - 40
    )
    return figure


CEILING: Final = 100
GRANT_CAP: Final = 10
"""The README's pair: a grant capped at 10 under a ceiling of 100."""

CEILING_TEXT: Final = '"limit": {"maximum": 100}'
"""The ceiling as the reviewed file spells it, inside its `@constraints` annotation."""


def ceiling_and_grant() -> Figure:
    """A reviewed ceiling and two grants on one axis: the tighter bound applies."""
    figure = Figure(
        "ceiling-and-grant",
        640,
        alt=(
            "Values of the argument limit on one axis. A ceiling in a reviewed .cedar file "
            "says nobody may pass more than 100. A grant in the grant store capped at 10 "
            "stays capped at 10, because the grant is the tighter of the two. A grant with "
            "no maximum of its own is bounded at 100 by the ceiling, and a value above it "
            "is rejected. The two intersect, so the reviewed file states the maximum and a "
            "grant can only tighten it."
        ),
        caption=(
            "A ceiling in reviewed policy text and a grant in the store intersect: the "
            "tighter bound applies."
        ),
    )
    zero, per_unit = 380, 6
    at_cap, at_ceiling = zero + GRANT_CAP * per_unit, zero + CEILING * per_unit

    figure.text(40, 52, "values a caller may pass for", opacity=0.75)
    figure.text(40, 80, "limit", font=MONO, size=24)
    figure.line([(zero, 86), (1140, 86)], opacity=0.5, head=True)
    for value, x in ((0, zero), (GRANT_CAP, at_cap), (CEILING, at_ceiling)):
        figure.line([(x, 80), (x, 92)], opacity=0.5)
        figure.text(x, 68, str(value), font=MONO, size=BODY, anchor="middle")

    figure.text(40, 146, "Ceiling", font=MEDIUM, size=24, role=STRUCTURE)
    figure.lines(40, 174, ("in a reviewed .cedar file:", "what anybody may pass"), opacity=0.75)
    figure.card(zero, 122, at_ceiling - zero, 64, STRUCTURE, tint=0.12)
    figure.text(zero + 20, 162, CEILING_TEXT, font=MONO, size=BODY, role=STRUCTURE)

    figure.text(40, 282, f"A grant capped at {GRANT_CAP}", font=MEDIUM, size=BODY)
    figure.lines(40, 310, ("in the grant store:", "what this principal has"), opacity=0.75)
    figure.rect(zero, 260, at_cap - zero, 64, fill=ALLOWED, tint=0.3, stroke=ALLOWED, radius=6)
    figure.text(
        at_cap + 20, 286, f"applies: up to {GRANT_CAP}", font=MEDIUM, size=BODY, role=ALLOWED
    )
    figure.text(at_cap + 20, 314, "the grant is the tighter of the two", opacity=0.75)

    figure.text(40, 412, "A grant with no maximum", font=MEDIUM, size=BODY)
    figure.lines(40, 440, ("in the grant store:", "only a default"), opacity=0.75)
    figure.rect(at_ceiling, 390, 150, 64, stroke=INK, edge=0.4, dash="7 6", radius=6)
    figure.rect(zero, 390, at_ceiling - zero, 64, fill=ALLOWED, tint=0.3, stroke=ALLOWED, radius=6)
    figure.text(zero + 20, 416, f"applies: up to {CEILING}", font=MEDIUM, size=BODY, role=ALLOWED)
    figure.text(zero + 20, 444, "the ceiling is its only bound", opacity=0.75)
    figure.lines(
        at_ceiling + 16,
        416,
        (f"above {CEILING}:", "rejected"),
        leading=28,
        font=MEDIUM,
        role=REFUSED,
    )

    figure.line([(at_ceiling, 92), (at_ceiling, 478)], role=STRUCTURE, dash="7 6")
    figure.text(
        at_ceiling,
        504,
        f"nobody's limit exceeds {CEILING}",
        font=MEDIUM,
        role=STRUCTURE,
        anchor="middle",
    )

    figure.card(40, 528, 1120, 80)
    figure.text(
        64,
        562,
        "The two intersect: the reviewed file states the maximum, and a grant can only tighten it.",
        font=MEDIUM,
        size=BODY,
        fit=1072,
    )
    figure.text(
        64,
        590,
        "Allow-sets intersect, deny-sets union, bounds move inward.",
        opacity=0.75,
    )
    return figure


CODE_AND_DATA: Final = (
    (
        "What it is",
        ("policy logic: permit and forbid", "rules, and argument ceilings"),
        ("roles, memberships, expiries,", "per-principal argument constraints"),
    ),
    (
        "Where it lives",
        (".cedar files, under version control",),
        ("a grant store",),
    ),
    (
        "Who changes it",
        ("its authors, through review;", "git history is the evidence"),
        ("an operator, with sentrykit grant", "and sentrykit revoke"),
    ),
    (
        "At runtime",
        ("never changes: it needs a deploy",),
        ("mutable: each change is decided", "by policy, and audited"),
    ),
)
"""Policies against grants, row by row: the question, then each side's answer."""


def code_and_data() -> Figure:
    """Policies as code beside grants as data, and which of them governs the other."""
    figure = Figure(
        "code-and-data",
        612,
        alt=(
            "Two columns. Policies are code: policy logic, permit and forbid rules and "
            "argument ceilings, kept in .cedar files under version control, changed by "
            "their authors through review, and never changed at runtime because a change "
            "needs a deploy. Grants are data: roles, memberships, expiries and per-principal "
            "argument constraints, kept in a grant store, changed by an operator with "
            "sentrykit grant and sentrykit revoke, each change decided by policy and "
            "audited. Policy decides who may grant and which grants; the admin surface "
            "changes data only and never rewrites policy text."
        ),
        caption=(
            "Policy logic is reviewed code; grants are data in a store, changed through an "
            "admin surface that policy governs."
        ),
    )
    left, right, wide = 230, 705, 455
    figure.card(left, 32, wide, 70, STRUCTURE, tint=0.12)
    figure.text(left + 24, 77, "Policies are code", font=MEDIUM, size=TITLE, role=STRUCTURE)
    figure.card(right, 32, wide, 70, ALLOWED, tint=0.12)
    figure.text(right + 24, 77, "Grants are data", font=MEDIUM, size=TITLE, role=ALLOWED)

    for index, (question, policy, grant) in enumerate(CODE_AND_DATA):
        y = 118 + index * 94
        figure.text(40, y + 49, question, font=MEDIUM, size=BODY, fit=180)
        for x, answer in ((left, policy), (right, grant)):
            figure.card(x, y, wide, 84)
            first = y + (49 if len(answer) == 1 else 35)
            figure.lines(x + 24, first, answer, leading=28, fit=wide - 48)

    below = 118 + len(CODE_AND_DATA) * 94 - 10
    across = below + 30
    figure.line(
        [
            (left + wide / 2, below),
            (left + wide / 2, across),
            (right + wide / 2, across),
            (right + wide / 2, below + 2),
        ],
        role=STRUCTURE,
        head=True,
    )
    figure.text(
        (left + right + wide) / 2,
        across + 30,
        "policy decides who may grant, and which grants",
        font=MEDIUM,
        role=STRUCTURE,
        anchor="middle",
    )
    figure.text(
        (left + right + wide) / 2,
        across + 60,
        "The admin surface changes data only. It never rewrites policy text.",
        opacity=0.75,
        anchor="middle",
    )
    return figure


CHAIN_LENGTH: Final = 4
"""How many records the figure draws: sequences zero to three."""

TAMPERING: Final = (
    (
        ("A record is edited",),
        (1,),
        "edited",
        True,
        ("re-hashing the record", "catches it, at that record"),
    ),
    (
        ("A record is deleted", "from the middle"),
        (1,),
        "gone",
        True,
        ("the link and the sequence", "no longer line up"),
    ),
    (
        ("Records are deleted", "from the end"),
        (2, 3),
        "gone",
        False,
        ("nothing left behind says", "they were there: that takes", "a hash kept outside the log"),
    ),
)
"""Three ways to tamper: the title, the records touched, how, whether verification sees it,
and why."""


def hash_chain() -> Figure:
    """The audit chain, and what verifying it does and does not detect."""
    figure = Figure(
        "hash-chain",
        690,
        alt=(
            "Four audit records in a row, sequences 0 to 3. Each holds a masked decision, "
            "a prev_hash and a record_hash; each record's prev_hash is the record_hash of "
            "the one before it, and the first is linked to the genesis hash. Below, three "
            "cases: a record edited is detected, at that record; a record deleted from the "
            "middle is detected, because the link and the sequence no longer line up; "
            "records deleted from the end are not detected, because nothing left behind "
            "says they were there, and that takes a hash kept outside the log."
        ),
        caption=(
            "Each audit record carries the hash of the one before it; verification detects "
            "an edit or a gap, and cannot detect records removed from the end."
        ),
    )
    figure.card(40, 100, 120, 72, dash="7 6")
    figure.lines(100, 130, ("genesis", "hash"), leading=24, font=MEDIUM, anchor="middle")

    first, step, wide = 206, 246, 200
    for index in range(CHAIN_LENGTH):
        x = first + index * step
        figure.card(x, 40, wide, 162)
        figure.text(x + 16, 70, f"sequence {index}", font=MEDIUM, size=BODY)
        figure.rect(x + 12, 82, wide - 24, 32, fill=INK, tint=0.06, radius=6)
        figure.text(x + 22, 105, "a masked decision", size=19, fit=wide - 40)
        figure.rect(x + 12, 120, wide - 24, 32, fill=STRUCTURE, tint=0.1, radius=6)
        figure.text(x + 22, 143, "prev_hash", font=MONO, role=STRUCTURE)
        figure.rect(x + 12, 158, wide - 24, 32, fill=STRUCTURE, tint=0.22, radius=6)
        figure.text(x + 22, 181, "record_hash", font=MONO, role=STRUCTURE)
        if index == 0:
            figure.line([(160, 136), (x + 12, 136)], role=STRUCTURE, head=True)
        else:
            bend = x - (step - wide) / 2
            figure.line(
                [(x - step + wide - 12, 174), (bend, 174), (bend, 136), (x + 12, 136)],
                role=STRUCTURE,
                head=True,
            )

    figure.lines(
        600,
        240,
        (
            "Each record's hash covers its content and its predecessor's hash,",
            "so editing any record invalidates every record after it.",
        ),
        leading=28,
        anchor="middle",
    )

    for lane, (title, touched, how, detected, why) in enumerate(TAMPERING):
        x = 40 + lane * 384
        figure.card(x, 300, 352, 324)
        figure.lines(x + 20, 336, title, leading=28, font=MEDIUM, size=BODY)
        for index in range(CHAIN_LENGTH):
            sx = x + 24 + index * 76
            hit = index in touched
            missing = hit and how == "gone"
            if index:
                broken = missing or (index - 1 in touched and how == "gone")
                figure.line(
                    [(sx - 32, 414), (sx, 414)],
                    role=REFUSED if broken else INK,
                    opacity=1.0 if broken else 0.5,
                    dash="4 5" if broken else None,
                )
            if missing:
                figure.rect(sx, 392, 44, 44, stroke=REFUSED, dash="5 5", radius=6)
            elif hit:
                figure.rect(sx, 392, 44, 44, fill=REFUSED, tint=0.2, stroke=REFUSED, radius=6)
            else:
                figure.rect(sx, 392, 44, 44, fill=INK, tint=0.05, stroke=INK, edge=0.4, radius=6)
            figure.text(
                sx + 22,
                421,
                str(index),
                font=MONO,
                size=BODY,
                role=REFUSED if hit else INK,
                opacity=0.6 if missing else 1.0,
                anchor="middle",
            )
        figure.text(
            x + 24 + touched[0] * 76 + (22 if len(touched) == 1 else 60),
            462,
            how,
            role=REFUSED,
            anchor="middle",
        )
        role = ALLOWED if detected else REFUSED
        verdict = "Detected" if detected else "Not detected"
        figure.rect(x + 20, 482, 312, 40, fill=role, tint=0.12, stroke=role, radius=20)
        figure.text(x + 176, 509, verdict, font=MEDIUM, size=BODY, role=role, anchor="middle")
        figure.lines(x + 20, 554, why, leading=27, fit=312)

    figure.text(
        600,
        660,
        "The chain is detection, not prevention: preventing a rewrite is the storage layer's job.",
        opacity=0.75,
        anchor="middle",
    )
    return figure


PRINCIPAL_CHAIN: Final = (
    'User::"alice"',
    'Team::"eu-support"',
    'Division::"emea"',
    'Project::"orders-eu"',
)
"""The principal and each entity it is in, from the nearest edge to the farthest."""

RESOURCE_CHAIN: Final = ('Order::"ord-0003"', 'Project::"orders-eu"')
"""The resource and the entity it is in."""

PERMIT: Final = (
    '@id("project-members-may-read-project-orders")',
    "permit (",
    '  principal in Project::"orders-eu",',
    '  action == Action::"order.read",',
    '  resource in Project::"orders-eu"',
    ");",
)
"""The permit, as the README and the concepts page print it."""


def entity_hierarchy() -> Figure:
    """A relationship resolved by parent edges, and the one permit that reads it."""
    figure = Figure(
        "entity-hierarchy",
        552,
        alt=(
            'An entity hierarchy. User::"alice" is in Team::"eu-support", which is in '
            'Division::"emea", which is in Project::"orders-eu"; Order::"ord-0003" is in '
            "the same project. One reviewed permit lets a principal in that project read "
            "a resource in that project, so alice may read the order. The policy mentions "
            "neither the team nor the division, and severing any one edge removes the access."
        ),
        caption=(
            "Cedar follows parent edges, so one permit that names only the project lets "
            "alice read an order in it."
        ),
    )
    alice, team, division, project = PRINCIPAL_CHAIN
    order = RESOURCE_CHAIN[0]

    figure.card(40, 40, 520, 64)
    figure.text(300, 80, project, font=MONO, size=BODY, anchor="middle", fit=480)
    for label, x, y in ((division, 40, 170), (team, 40, 300), (alice, 40, 430), (order, 320, 170)):
        figure.card(x, y, 240, 64)
        figure.text(x + 120, y + 40, label, font=MONO, size=BODY, anchor="middle", fit=224)
        figure.line([(x + 120, y), (x + 120, y - 66)], role=ALLOWED, head=True)
        figure.text(x + 136, y - 26, "in", font=MONO, size=BODY, role=ALLOWED)
    figure.text(296, 470, "the principal", opacity=0.75)
    figure.text(440, 262, "the resource", opacity=0.75, anchor="middle")
    figure.lines(
        320,
        330,
        ("Each arrow is a parent", "edge: the entity below", "is in the entity above."),
        opacity=0.75,
        fit=240,
    )

    figure.card(620, 40, 540, 232, STRUCTURE, tint=0.05)
    figure.text(644, 74, "One reviewed permit", font=MEDIUM, role=STRUCTURE)
    figure.lines(644, 108, PERMIT, leading=28, font=MONO, size=SMALL, role=STRUCTURE, fit=492)

    figure.dot(630, 305, 5, ALLOWED)
    figure.lines(
        646,
        312,
        ("alice is in the project: through her team,", "and the division her team is in"),
        fit=514,
    )
    figure.dot(630, 371, 5, ALLOWED)
    figure.text(646, 378, "the order is in the project: by one edge", fit=514)
    figure.card(620, 400, 540, 56, ALLOWED, tint=0.12)
    figure.text(
        890,
        436,
        "so alice may read the order",
        font=MEDIUM,
        size=BODY,
        role=ALLOWED,
        anchor="middle",
    )
    figure.lines(
        620,
        492,
        (
            "The policy mentions neither the team nor the division.",
            "Sever any one edge and the access disappears.",
        ),
        leading=28,
        opacity=0.75,
        fit=540,
    )
    return figure


FIGURES: Final[tuple[Callable[[], Figure], ...]] = (
    where_it_sits,
    one_call_three_outcomes,
    ceiling_and_grant,
    code_and_data,
    hash_chain,
    entity_hierarchy,
)
"""Every figure, in the order a reader meets the ideas."""

STEMS: Final = tuple(build().name for build in FIGURES)


# =====================================================================================
# Writing, rasterising and checking
# =====================================================================================


def render(figure: Figure) -> str:
    """A figure's SVG with its text baked, which needs the typeface."""
    return figure.svg(Baker(figure.name))


def _chunk(kind: bytes, payload: bytes) -> bytes:
    """One PNG chunk: length, type, payload and the checksum over the last two."""
    checksum = zlib.crc32(kind + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", checksum)


def png_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    """Every chunk of a PNG, as its type and its payload."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    chunks: list[tuple[bytes, bytes]] = []
    offset = 8
    while offset < len(data):
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        kind = data[offset + 4 : offset + 8]
        chunks.append((kind, data[offset + 8 : offset + 8 + length]))
        offset += 12 + length
    return chunks


def png_source_hash(data: bytes) -> str | None:
    """The SHA-256 a PNG says its SVG had, or `None` where it does not say."""
    prefix = PNG_HASH_KEY.encode("latin-1") + b"\x00"
    for kind, payload in png_chunks(data):
        if kind == b"tEXt" and payload.startswith(prefix):
            return payload[len(prefix) :].decode("latin-1")
    return None


def rasterise(svg: str) -> bytes:
    """Render an SVG to a PNG that records its physical size and the SVG it came from."""
    import cairosvg

    rendered: bytes = cairosvg.svg2png(bytestring=svg.encode("utf-8"), output_width=WIDTH)
    digest = hashlib.sha256(svg.encode("utf-8")).hexdigest()
    extra = _chunk(
        b"pHYs", struct.pack(">IIB", PNG_PIXELS_PER_METRE, PNG_PIXELS_PER_METRE, 1)
    ) + _chunk(b"tEXt", PNG_HASH_KEY.encode("latin-1") + b"\x00" + digest.encode("latin-1"))
    kept = b"".join(
        _chunk(kind, payload)
        for kind, payload in png_chunks(rendered)
        if kind not in (b"pHYs", b"tEXt")
    )
    # Straight after the header chunk, which is 25 bytes long and always first.
    return rendered[:8] + kept[:25] + extra + kept[25:]


def build() -> int:
    """Write every figure's SVG and PNG."""
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    for make in FIGURES:
        figure = make()
        svg = render(figure)
        (FIGURES_DIR / f"{figure.name}.svg").write_bytes(svg.encode("utf-8"))
        png = rasterise(svg)
        (FIGURES_DIR / f"{figure.name}.png").write_bytes(png)
        print(f"  {figure.name:24s} {len(svg):>7,} bytes svg  {len(png):>7,} bytes png")
    return 0


def fonts_available() -> bool:
    """Whether this environment can bake text, and so compare a figure byte for byte."""
    try:
        for stem in FONT_KEYS:
            _face(stem)
    except FontsUnavailable:
        return False
    return True


def problems() -> list[str]:
    """Every way the committed figures differ from what this file generates."""
    exact = fonts_available()
    found: list[str] = []
    for make in FIGURES:
        figure = make()
        svg_path = FIGURES_DIR / f"{figure.name}.svg"
        png_path = FIGURES_DIR / f"{figure.name}.png"
        if not svg_path.is_file() or not png_path.is_file():
            found.append(f"{figure.name}: the .svg or the .png is missing")
            continue
        committed = svg_path.read_bytes()
        text = committed.decode("utf-8")
        if exact:
            if text != render(figure):
                found.append(f"{figure.name}.svg is not what the script generates")
        elif skeleton(text) != figure.svg(None):
            found.append(f"{figure.name}.svg does not say what the script says")
        if png_source_hash(png_path.read_bytes()) != hashlib.sha256(committed).hexdigest():
            found.append(f"{figure.name}.png was not rendered from the committed .svg")
    expected = {f"{stem}{suffix}" for stem in STEMS for suffix in (".svg", ".png")}
    for stray in sorted({path.name for path in FIGURES_DIR.glob("*")} - expected):
        found.append(f"{stray}: no figure in the script has this name")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    """Build the figures, or check them, or print how a page includes them."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="compare the committed figures; write nothing"
    )
    parser.add_argument(
        "--directives", action="store_true", help="print the MyST block for each figure"
    )
    arguments = parser.parse_args(argv)

    if arguments.directives:
        print("\n\n".join(make().directive() for make in FIGURES))
        return 0
    if arguments.check:
        exact = fonts_available()
        found = problems()
        for line in found:
            print(line, file=sys.stderr)
        if found:
            print("run `pixi run -e art figures` and commit the result", file=sys.stderr)
            return 1
        how = (
            "byte for byte"
            if exact
            else "by label and geometry; the typeface is not in this environment"
        )
        print(f"{len(FIGURES)} figures match the script, compared {how}")
        return 0
    try:
        return build()
    except FontsUnavailable as error:
        print(f"{error}; build the figures with `pixi run -e art figures`", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
