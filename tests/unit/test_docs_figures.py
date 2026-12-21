"""The figures the pages include say what the pages say, and are what the script draws.

A figure is a claim, and a claim in a picture is easier to get wrong than one in a sentence:
nothing type-checks a label, and a number on a drawing survives every edit to the paragraph
beside it. So each figure is held three ways. Every label on it is tied to a sentence on a
page, and the sentence has to be there. What the figure shows is run against the library --
the three outcomes, the intersection, the chain, the hierarchy -- because a figure that agrees
with a page that is itself wrong is still wrong. And the committed files are compared with
what `scripts/build_figures.py` generates, so a figure cannot be edited by hand.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import struct
import sys
import tomllib
from collections.abc import Callable, Sequence
from html import unescape
from itertools import pairwise
from pathlib import Path
from types import ModuleType

import pytest

from sentrykit import (
    ArgumentConstraint,
    AuthzDenied,
    ConstraintSet,
    Entity,
    EntityRef,
    Principal,
    establish,
    install,
    protect,
)
from sentrykit.audit import GENESIS_HASH, AuthzAuditRecord, verify_chain
from sentrykit.stores import InMemoryAuditSink, InMemoryGrantStore
from sentrykit.stores.base import GrantSpec

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
FIGURES_DIR = ROOT / "docs" / "_static" / "figures"

EXPECTED = (
    "where-it-sits",
    "one-call-three-outcomes",
    "ceiling-and-grant",
    "code-and-data",
    "hash-chain",
    "entity-hierarchy",
)
"""The file stems the pages refer to. Renaming one breaks every page that includes it."""


def _load() -> ModuleType:
    name = "sentrykit_build_figures"
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "build_figures.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Registered before it runs: a dataclass looks its own module up by name.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


figures = _load()
BY_STEM = {make().name: make for make in figures.FIGURES}


def svg(stem: str) -> str:
    return (FIGURES_DIR / f"{stem}.svg").read_text(encoding="utf-8")


def labels(stem: str) -> list[str]:
    """Every run of text on a committed figure, in drawing order."""
    return [unescape(found) for found in re.findall(r'data-text="([^"]*)"', svg(stem))]


def normalise(text: str) -> str:
    """Text as a reader meets it: no emphasis marks, no escapes, no line wrapping, one case.

    A phrase is invisible to a plain search the moment a `**` lands inside it or a line wrap
    splits it, and a check that cannot see a sentence reports it missing.
    """
    text = text.replace('\\"', '"')
    text = re.sub(r"[*`]", "", text)
    return re.sub(r"\s+", " ", text).lower()


def page(relative: str) -> str:
    return normalise((ROOT / relative).read_text(encoding="utf-8"))


# --- the files -----------------------------------------------------------------------------


def test_the_six_figures_exist_in_both_formats_and_nothing_else_does() -> None:
    found = {path.name for path in FIGURES_DIR.iterdir()}

    assert found == {f"{stem}{suffix}" for stem in EXPECTED for suffix in (".svg", ".png")}
    assert tuple(figures.STEMS) == EXPECTED


@pytest.mark.parametrize("stem", EXPECTED)
def test_a_png_is_a_real_png_the_size_of_its_svg(stem: str) -> None:
    data = (FIGURES_DIR / f"{stem}.png").read_bytes()
    chunks = figures.png_chunks(data)
    kind, header = chunks[0]
    width, height = struct.unpack(">II", header[:8])
    declared = re.search(
        r'<svg[^>]* width="(\d+)" height="(\d+)" viewBox="0 0 (\d+) (\d+)"', svg(stem)
    )

    assert kind == b"IHDR"
    assert chunks[-1][0] == b"IEND"
    assert declared is not None
    assert (width, height) == (int(declared.group(1)), int(declared.group(2)))
    assert (width, height) == (int(declared.group(3)), int(declared.group(4)))
    assert width == figures.WIDTH


@pytest.mark.parametrize("stem", EXPECTED)
def test_a_figure_is_short_enough_for_one_page_of_the_pdf(stem: str) -> None:
    """The PDF builder retries a block taller than a page without end, and prints nothing."""
    assert BY_STEM[stem]().height <= figures.TALLEST
    # A page's text block is about one and a half times as tall as it is wide.
    assert figures.TALLEST < figures.WIDTH * 1.2


@pytest.mark.parametrize("stem", EXPECTED)
def test_a_png_was_rendered_from_the_svg_beside_it(stem: str) -> None:
    recorded = figures.png_source_hash((FIGURES_DIR / f"{stem}.png").read_bytes())

    assert recorded == hashlib.sha256((FIGURES_DIR / f"{stem}.svg").read_bytes()).hexdigest()


@pytest.mark.parametrize("stem", EXPECTED)
def test_a_png_says_how_wide_it_is_on_paper(stem: str) -> None:
    chunks = dict(figures.png_chunks((FIGURES_DIR / f"{stem}.png").read_bytes()))
    across, down, unit = struct.unpack(">IIB", chunks[b"pHYs"])

    # 1200 pixels at 7500 to the metre is 16 cm, a page's text width.
    assert (across, down, unit) == (7500, 7500, 1)


# --- the committed files are the generated ones ---------------------------------------------


@pytest.mark.parametrize("stem", EXPECTED)
def test_a_committed_figure_says_and_places_what_the_script_does(stem: str) -> None:
    """Every label, position, colour, box and arrow -- compared with no typeface installed."""
    assert figures.skeleton(svg(stem)) == BY_STEM[stem]().svg(None)


@pytest.mark.parametrize("stem", EXPECTED)
def test_a_committed_figure_is_byte_for_byte_what_the_script_generates(stem: str) -> None:
    if not figures.fonts_available():
        pytest.skip("baking text needs fonttools and the Ubuntu typeface: `pixi run -e art`")

    assert figures.render(BY_STEM[stem]()) == svg(stem)


def test_the_check_passes_on_what_is_committed() -> None:
    assert figures.problems() == []
    assert figures.main(["--check"]) == 0


def test_the_check_catches_a_label_edited_by_hand_without_the_typeface(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy = tmp_path / "figures"
    shutil.copytree(FIGURES_DIR, copy)
    edited = copy / "one-call-three-outcomes.svg"
    text = edited.read_text(encoding="utf-8")
    assert 'data-text="limit=10"' in text
    edited.write_text(
        text.replace('data-text="limit=10"', 'data-text="limit=50"'), "utf-8", newline="\n"
    )
    monkeypatch.setattr(figures, "FIGURES_DIR", copy)
    monkeypatch.setattr(figures, "fonts_available", lambda: False)

    found = figures.problems()

    assert "one-call-three-outcomes.svg does not say what the script says" in found
    assert "one-call-three-outcomes.png was not rendered from the committed .svg" in found
    assert len(found) == 2
    assert figures.main(["--check"]) == 1


def test_the_check_catches_a_file_no_figure_owns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy = tmp_path / "figures"
    shutil.copytree(FIGURES_DIR, copy)
    (copy / "sketch.svg").write_text("<svg/>", encoding="utf-8")
    (copy / "hash-chain.png").unlink()
    monkeypatch.setattr(figures, "FIGURES_DIR", copy)

    assert figures.problems() == [
        "hash-chain: the .svg or the .png is missing",
        "sketch.svg: no figure in the script has this name",
    ]


# --- what a figure may contain ----------------------------------------------------------------


@pytest.mark.parametrize("stem", EXPECTED)
def test_a_figure_renders_the_same_on_a_machine_with_no_fonts(stem: str) -> None:
    """Text is outlines. A text element is drawn in whatever font the reader's machine finds."""
    text = svg(stem)

    for token in ("<text", "<tspan", "font-family", "font-size", "@font-face", "<style"):
        assert token not in text
    assert text.count('<g class="sk-text"') == len(labels(stem))
    assert "\r" not in text


@pytest.mark.parametrize("stem", EXPECTED)
def test_every_colour_on_a_figure_is_in_the_brand_palette(stem: str) -> None:
    palette = tomllib.loads((ROOT / "brand" / "palette.toml").read_text(encoding="utf-8"))
    allowed = {palette["role"][role]["light"] for role in ("structure", "allowed", "refused")}
    allowed |= set(palette["neutral"]["light"].values())

    assert set(re.findall(r"#[0-9a-fA-F]{6}\b", svg(stem))) <= allowed
    assert f'fill="{palette["neutral"]["light"]["surface"]}"' in svg(stem)


@pytest.mark.parametrize("stem", EXPECTED)
def test_no_figure_says_a_value_is_clamped_or_cites_how_the_code_was_built(stem: str) -> None:
    figure = BY_STEM[stem]()
    said = " ".join([svg(stem), figure.alt, figure.caption, *labels(stem)])

    assert re.search(r"clamp|ADR-|phase\s*\d|SA-[A-D]\b", said, re.I) is None


@pytest.mark.parametrize("stem", EXPECTED)
def test_the_alt_text_says_what_the_figure_shows_by_itself(stem: str) -> None:
    """The Markdown build keeps the alt text and drops the caption, so the alt carries it."""
    figure = BY_STEM[stem]()
    directive = figure.directive()

    assert figure.alt.endswith(".") and figure.alt.count(". ") >= 1
    assert len(figure.alt) > 200
    assert "\n" not in figure.alt
    described = re.search(r'<desc id="desc">(.*?)</desc>', svg(stem))
    assert described is not None and unescape(described.group(1)) == figure.alt
    assert directive.startswith(f"```{{figure}} _static/figures/{stem}.*\n:alt: {figure.alt}\n")
    assert directive.endswith(f"\n\n{figure.caption}\n```")


# --- every label is a sentence on a page -------------------------------------------------------

CONCEPTS = "docs/concepts.md"
QUICKSTART = "docs/quickstart.md"
POLICIES = "docs/policies.md"
AUDIT = "docs/audit.md"
WEB = "docs/web-frameworks.md"
README = "README.md"

Claim = tuple[tuple[str, ...], str, str]

CLAIMS: dict[str, list[Claim]] = {
    "where-it-sits": [
        (("The caller proposes",), CONCEPTS, "The caller proposes; the policy decides"),
        (
            ("a web client or a language model says what it would like to do",),
            CONCEPTS,
            "A web client or a language model says what it would like to do",
        ),
        (
            ("@protect", "runs every call through the same six steps, in order"),
            CONCEPTS,
            "Every protected call runs through the same six steps, in this order",
        ),
        (
            ("Gate", "Cedar answers one question:", "may this principal perform this action?"),
            CONCEPTS,
            "Gate. Cedar answers one boolean question: may this principal perform this action",
        ),
        (("allow", "deny"), QUICKSTART, "the allow or deny at the gate"),
        (
            ("Filter", "each proposed argument is checked", "against this principal's constraints"),
            CONCEPTS,
            "Filter. Each proposed argument is checked against the constraints granted to this "
            "principal",
        ),
        (
            (
                "Defaults",
                "arguments omitted, or just dropped,",
                "are filled from the principal's defaults",
            ),
            CONCEPTS,
            "are filled in from the principal's defaults",
        ),
        (
            ("Validate", "the final arguments are checked", "against the callable's own signature"),
            CONCEPTS,
            "Validate. The final argument set is checked against a pydantic model derived from "
            "the callable's own signature",
        ),
        (
            ("Invoke", "the callable runs, and never sees", "a value policy did not sanction"),
            CONCEPTS,
            "the callable never sees a value policy did not sanction",
        ),
        (
            ("Envelope", "the caller is told what was", "processed, rejected and defaulted"),
            CONCEPTS,
            "Envelope. The caller is told what was processed, rejected and defaulted",
        ),
        (
            ("Refused", "before the side effect"),
            CONCEPTS,
            "or refuses it, before the side effect happens",
        ),
        (
            ("The argument layer", "what the call may carry"),
            CONCEPTS,
            "the argument layer decides what it may carry",
        ),
        (
            ("Audit record", "one per decision,", "allow and refusal;"),
            AUDIT,
            "one hash-chained record per authorization decision — allow and refusal",
        ),
        (
            ("when a sink is configured:",),
            AUDIT,
            "Nothing is written unless a sink is configured",
        ),
        (("masked before the write,",), AUDIT, "Masking runs before the write"),
        (
            ("hash-chained; written", "before the callable runs"),
            AUDIT,
            "A decision record is written before the callable runs",
        ),
        (
            ("The result returns", "to the caller, with the _authz envelope"),
            QUICKSTART,
            "The envelope is attached under _authz when the result is a mapping",
        ),
    ],
    "one-call-three-outcomes": [
        (
            ("One call, proposed by three different principals", figures.PROPOSED_CALL),
            README,
            figures.PROPOSED_CALL,
        ),
        ((figures.PROPOSED_CALL,), QUICKSTART, figures.PROPOSED_CALL),
        (("Cedar gate", "allow", "deny"), QUICKSTART, "the allow or deny at the gate"),
        (
            ("Argument layer",),
            CONCEPTS,
            "The argument layer stands on Cedar's gate",
        ),
        (
            (
                "Role: support",
                "no argument constraints",
                "no constraint governs",
                "these arguments, so",
                "nothing is rejected",
            ),
            CONCEPTS,
            "An argument with no entry is unconstrained — the coarse gate already permitted "
            "the call",
        ),
        (("Runs as asked", 'region="us"', "limit=500"), README, 'region="us", limit=500)'),
        (
            ("Role: support, with a grant", "region", 'only "eu"', 'default "eu"'),
            QUICKSTART,
            '"region": ArgumentConstraint(allow=("eu",), default="eu"',
        ),
        (
            ("limit", "1 to 50", "default 10"),
            QUICKSTART,
            '"limit": ArgumentConstraint(minimum=1, maximum=50, default=10',
        ),
        (
            ('region="us"', "rejected by the allow-set"),
            QUICKSTART,
            '"name": "region", "rule": "allow-set"',
        ),
        (
            ("limit=500", "rejected: above the maximum of 50"),
            QUICKSTART,
            '"name": "limit", "rule": "maximum", "reason": "Value is above the maximum of 50"',
        ),
        (
            ("her default fills the gap:", 'region="eu"', "limit=10"),
            CONCEPTS,
            "their own default fills the gap, so the call proceeds",
        ),
        (
            ("Refused and refilled, never trimmed to 50.",),
            QUICKSTART,
            "the values she may not have are refused, not trimmed to the nearest one she may",
        ),
        (
            ("Narrowed, and continues", 'region="eu"   limit=10'),
            README,
            '"customer_id": "c-1", "region": "eu", "limit": 10,',
        ),
        (('region="eu"   limit=10',), QUICKSTART, '"region": "eu", "limit": 10,'),
        (("the envelope says narrowed: true",), QUICKSTART, '"narrowed": true'),
        (
            ("Role: guest", "no policy permits it"),
            QUICKSTART,
            'mallory = Principal(id="mallory", roles=("guest",))',
        ),
        (
            ("never reached: the call", "is not permitted at all"),
            CONCEPTS,
            "There is no point reasoning about arguments for a call that is not permitted at all",
        ),
        (
            ("Refused", "AuthzDenied is raised;", "the function never runs"),
            QUICKSTART,
            "print(exc.determining_policies) # [] -- nothing permitted it",
        ),
    ],
    "ceiling-and-grant": [
        (
            (
                "values a caller may pass for",
                "limit",
                "Ceiling",
                "in a reviewed .cedar file:",
                "what anybody may pass",
            ),
            CONCEPTS,
            "a ceiling declared in a reviewed .cedar file says what anybody may pass for that "
            "action",
        ),
        ((figures.CEILING_TEXT,), POLICIES, '@constraints("{"limit": {"maximum": 100},'),
        (
            (
                "10",
                "100",
                "A grant capped at 10",
                "applies: up to 10",
                "the grant is the tighter of the two",
            ),
            POLICIES,
            "A grant that permits limit up to 10 stays capped at 10 under a ceiling of 100 — the "
            "tighter of the two always applies",
        ),
        (
            ("in the grant store:", "what this principal has"),
            QUICKSTART,
            "the store says what each principal actually has",
        ),
        (
            (
                "A grant with no maximum",
                "only a default",
                "applies: up to 100",
                "the ceiling is its only bound",
            ),
            WEB,
            "grant sets no maximum at all — only a default — so the reviewed ceiling is her only "
            "bound",
        ),
        (("above 100:", "rejected"), WEB, '"reason":"Value is above the maximum of 100"'),
        (("nobody's limit exceeds 100",), POLICIES, "nobody's limit exceeds 100 for this action"),
        (
            (
                "The two intersect: the reviewed file states the maximum, "
                "and a grant can only tighten it.",
            ),
            CONCEPTS,
            "so the reviewed file states the maximum and can only narrow",
        ),
        (
            (
                "The two intersect: the reviewed file states the maximum, "
                "and a grant can only tighten it.",
            ),
            WEB,
            "so a grant can tighten it and can never loosen it",
        ),
        (
            ("Allow-sets intersect, deny-sets union, bounds move inward.",),
            POLICIES,
            "Allow-sets intersect, deny-sets union, bounds move inward",
        ),
    ],
    "code-and-data": [
        (("Policies are code", "Grants are data"), CONCEPTS, "Policies-as-code, grants-as-data"),
        (
            ("policy logic: permit and forbid", "rules, and argument ceilings"),
            CONCEPTS,
            "Policy logic lives in files and changes through review",
        ),
        (
            ("rules, and argument ceilings",),
            POLICIES,
            "A ceiling is declared in a @constraints annotation",
        ),
        (
            (".cedar files, under version control",),
            QUICKSTART,
            "Cedar policy logic lives in files under version control",
        ),
        (
            ("its authors, through review;", "git history is the evidence"),
            CONCEPTS,
            "changes through review. Git history is the change-control evidence",
        ),
        (
            ("never changes: it needs a deploy",),
            CONCEPTS,
            "reviewed policy logic never changes at runtime",
        ),
        (("never changes: it needs a deploy",), POLICIES, "| no, needs a deploy |"),
        (
            ("roles, memberships, expiries,", "per-principal argument constraints"),
            CONCEPTS,
            "a role is a parent edge, an argument constraint is an attribute, a time-boxed grant",
        ),
        (
            ("roles, memberships, expiries,",),
            POLICIES,
            "Any other parent edge — team, project, delegation target",
        ),
        (("a grant store",), POLICIES, "governed CRUD over the grant store"),
        (
            ("an operator, with sentrykit grant", "and sentrykit revoke"),
            AUDIT,
            "The sentrykit grant and sentrykit revoke commands go through the governed path",
        ),
        (("an operator, with sentrykit grant",), POLICIES, "--as names the operator"),
        (
            ("mutable: each change is decided", "by policy, and audited"),
            POLICIES,
            "governed by the same engine it administers and logged into the same sink",
        ),
        (("mutable: each change is decided",), POLICIES, "| yes, via the admin API |"),
        (
            ("policy decides who may grant, and which grants",),
            POLICIES,
            "So a constraint on the operator decides which grants they may make",
        ),
        (
            ("The admin surface changes data only. It never rewrites policy text.",),
            CONCEPTS,
            "is therefore CRUD on entity data; reviewed policy logic never changes at runtime",
        ),
    ],
    "hash-chain": [
        (
            ("genesis", "hash", "sequence 0"),
            AUDIT,
            "the first record must be sequence zero, linked to the genesis hash",
        ),
        (
            ("sequence 1", "sequence 2", "sequence 3", "prev_hash", "record_hash"),
            AUDIT,
            "recomputes record_hash over the whole record, then checks prev_hash and sequence "
            "against the record before",
        ),
        (("a masked decision",), AUDIT, "masked before it is written, hash-chained"),
        (
            (
                "Each record's hash covers its content and its predecessor's hash,",
                "so editing any record invalidates every record after it.",
            ),
            AUDIT,
            "Each record's hash covers its content and its predecessor's hash, so editing any "
            "record invalidates every record after it.",
        ),
        (
            ("A record is edited", "edited", "Detected"),
            AUDIT,
            "| A record edited | yes, at that record |",
        ),
        (
            ("re-hashing the record", "catches it, at that record"),
            AUDIT,
            "re-hashing each record catches one that was edited",
        ),
        (
            ("A record is deleted", "from the middle", "gone", "Detected"),
            AUDIT,
            "| A record deleted from the middle, two swapped, one duplicated | yes |",
        ),
        (
            ("the link and the sequence", "no longer line up"),
            AUDIT,
            "link and sequence checking catches one that was deleted",
        ),
        (
            ("Records are deleted", "from the end", "gone", "Not detected"),
            AUDIT,
            "| Records deleted from the end | no |",
        ),
        (
            ("nothing left behind says", "they were there: that takes"),
            AUDIT,
            "A record removed from the tail leaves nothing behind that says it was there",
        ),
        (
            ("they were there: that takes", "a hash kept outside the log"),
            AUDIT,
            "Both take something held outside the log: a copy of the last record's hash",
        ),
        (
            (
                "The chain is detection, not prevention: "
                "preventing a rewrite is the storage layer's job.",
            ),
            AUDIT,
            "This is detection, not prevention. Preventing a rewrite is the storage layer's job",
        ),
    ],
    "entity-hierarchy": [
        (
            figures.PRINCIPAL_CHAIN[1:],
            CONCEPTS,
            'alice -> Team::"eu-support" -> Division::"emea" -> Project::"orders-eu"',
        ),
        ((figures.PRINCIPAL_CHAIN[0], "the principal"), AUDIT, "'User::\"alice\"'"),
        (
            (figures.RESOURCE_CHAIN[0], "the resource"),
            CONCEPTS,
            'Order::"ord-0003" -> Project::"orders-eu"',
        ),
        (
            ("in", "Each arrow is a parent", "edge: the entity below", "is in the entity above."),
            CONCEPTS,
            "Roles, teams, projects and delegation edges are all the same thing: a parent edge. "
            "Cedar computes the transitive closure",
        ),
        (
            ("One reviewed permit", *figures.PERMIT),
            CONCEPTS,
            " ".join(line.strip() for line in figures.PERMIT),
        ),
        (figures.PERMIT, README, " ".join(line.strip() for line in figures.PERMIT)),
        (
            (
                "alice is in the project: through her team,",
                "and the division her team is in",
                "the order is in the project: by one edge",
                "so alice may read the order",
            ),
            CONCEPTS,
            "alice may read the order",
        ),
        (
            ("The policy mentions neither the team nor the division.",),
            CONCEPTS,
            "The policy mentions neither the team nor the division.",
        ),
        (
            ("Sever any one edge and the access disappears.",),
            CONCEPTS,
            "Sever any one edge and the access disappears",
        ),
    ],
}
"""For each figure: the runs of text a sentence backs, the page it is on, and the sentence."""

STRUCTURAL: dict[str, set[str]] = {
    "where-it-sits": {"1", "2", "3", "4", "5", "6"},
    "one-call-three-outcomes": set(),
    "ceiling-and-grant": {"0"},
    "code-and-data": {"What it is", "Where it lives", "Who changes it", "At runtime"},
    "hash-chain": {"0", "1", "2", "3"},
    "entity-hierarchy": set(),
}
"""Labels that claim nothing: a step's number, an axis origin, a row's question, an index."""


@pytest.mark.parametrize("stem", EXPECTED)
def test_every_label_on_a_figure_is_tied_to_a_sentence_on_a_page(stem: str) -> None:
    """A label added to a figure with no sentence behind it fails here, by name."""
    on_figure = set(labels(stem))
    backed = {run for runs, _, _ in CLAIMS[stem] for run in runs}

    assert on_figure - backed - STRUCTURAL[stem] == set()
    assert backed - on_figure == set()
    assert STRUCTURAL[stem] <= on_figure


@pytest.mark.parametrize(
    ("relative", "sentence"),
    sorted(
        {(relative, sentence) for claims in CLAIMS.values() for _, relative, sentence in claims}
    ),
)
def test_the_sentence_behind_a_label_is_on_the_page(relative: str, sentence: str) -> None:
    assert normalise(sentence) in page(relative)


# --- where-it-sits ------------------------------------------------------------------------------

SEARCH_POLICY = """
@id("support-may-search-orders")
permit (
  principal in Role::"support",
  action == Action::"tool.search_orders",
  resource == Tool::"orders"
);
"""
"""The README's permit."""

SEARCH_ENTITIES = [Entity(EntityRef("Role", "support")), Entity(EntityRef("Tool", "orders"))]


def test_where_it_sits_names_the_six_steps_in_the_order_the_concepts_page_gives() -> None:
    concepts = (ROOT / CONCEPTS).read_text(encoding="utf-8")
    section = concepts.split("## The pipeline", 1)[1].split("\n## ", 1)[0]
    numbered = re.findall(r"^\d\. \*\*(\w+)\.\*\*", section, re.M)
    sketched = re.search(r"^gate\s+->.*$", section, re.M)
    drawn = [name for name, _, _ in figures.PIPELINE]

    assert numbered == ["Gate", "Filter", "Defaults", "Validate", "Invoke", "Envelope"]
    assert drawn == numbered
    assert sketched is not None and len(sketched.group(0).split("->")) == len(drawn)
    # The order on the committed file, and each step numbered as the page numbers it.
    on_figure = labels("where-it-sits")
    assert [label for label in on_figure if label in numbered] == numbered
    for number, name in enumerate(numbered, start=1):
        assert on_figure.index(str(number)) + 1 == on_figure.index(name)


def test_where_it_sits_brackets_the_three_steps_that_decide_arguments() -> None:
    """Filter, defaults and validate: what `Governor.plan()` does after the gate."""
    names = [name for name, _, _ in figures.PIPELINE]

    assert list(figures.ARGUMENT_LAYER_STEPS) == names[1:4]
    # "plan() performs steps 1 to 4 and invoke() performs 5 and 6", with the page's own dashes.
    assert re.search(
        r"plan\(\) performs steps 1\W4 and governor\.invoke\(\) performs 5\W6", page(CONCEPTS)
    )


def test_the_decision_is_on_record_before_the_callable_runs_and_so_is_a_refusal() -> None:
    sink = InMemoryAuditSink()
    install(SEARCH_POLICY, entities=SEARCH_ENTITIES, audit_sink=sink)
    on_record_when_called: list[int] = []

    @protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
    def search_orders(customer_id: str) -> dict[str, object]:
        on_record_when_called.append(len(sink.records))
        return {"customer_id": customer_id}

    with establish(Principal(id="alice", roles=("support",))):
        search_orders(customer_id="c-1")
    with establish(Principal(id="mallory", roles=("guest",))), pytest.raises(AuthzDenied):
        search_orders(customer_id="c-1")

    assert on_record_when_called == [1]
    assert [record.decision for record in sink.records] == ["allow", "deny"]
    assert verify_chain(sink.records, whole=True).ok


# --- one-call-three-outcomes ----------------------------------------------------------------------


def _documented_search() -> tuple[Callable[..., dict[str, object]], list[str]]:
    """The README's callable over the README's policy, and a note of each time its body ran."""
    install(SEARCH_POLICY, entities=SEARCH_ENTITIES)
    ran: list[str] = []

    @protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
    def search_orders(customer_id: str, region: str = "eu", limit: int = 100) -> dict[str, object]:
        ran.append(customer_id)
        return {"customer_id": customer_id, "region": region, "limit": limit}

    return search_orders, ran


def _propose(search: Callable[..., dict[str, object]]) -> dict[str, object]:
    """Make the call the figure prints, read back out of the figure rather than retyped."""
    arguments = dict(re.findall(r'(\w+)="?([\w-]+)"?', figures.PROPOSED_CALL))
    return search(
        customer_id=arguments["customer_id"],
        region=arguments["region"],
        limit=int(arguments["limit"]),
    )


def _as_drawn(result: dict[str, object]) -> tuple[str, str]:
    return (f'region="{result["region"]}"', f"limit={result['limit']}")


def _granted() -> Principal:
    """A support principal holding the grant the figure prints, read out of the figure."""
    rows = {argument: (permits, default) for argument, permits, default in figures.GRANT_ROWS}
    region_default = rows["region"][1].removeprefix("default ").strip('"')
    low, high = (int(bound) for bound in rows["limit"][0].split(" to "))
    return Principal(
        id="alice",
        roles=("support",),
        constraints={
            'Action::"tool.search_orders"': ConstraintSet(
                arguments={
                    "region": ArgumentConstraint(
                        allow=(rows["region"][0].removeprefix("only ").strip('"'),),
                        default=region_default,
                    ),
                    "limit": ArgumentConstraint(
                        minimum=low,
                        maximum=high,
                        default=int(rows["limit"][1].removeprefix("default ")),
                    ),
                }
            )
        },
    )


def test_three_outcomes_draws_the_call_and_the_grant_the_quickstart_makes() -> None:
    quickstart = page(QUICKSTART)

    assert normalise(figures.PROPOSED_CALL) in quickstart
    assert normalise(figures.PROPOSED_CALL) in page(README)
    assert _granted().constraints == {
        'Action::"tool.search_orders"': ConstraintSet(
            arguments={
                "region": ArgumentConstraint(allow=("eu",), default="eu"),
                "limit": ArgumentConstraint(minimum=1, maximum=50, default=10),
            }
        )
    }
    assert normalise('ArgumentConstraint(allow=("eu",), default="eu"') in quickstart
    assert normalise("ArgumentConstraint(minimum=1, maximum=50, default=10") in quickstart


def test_a_permitted_principal_with_no_constraints_runs_the_call_as_asked() -> None:
    search, ran = _documented_search()

    with establish(Principal(id="alice", roles=("support",))):
        result = _propose(search)

    assert _as_drawn(result) == figures.RAN_AS_ASKED == ('region="us"', "limit=500")
    assert "narrowed" not in result["_authz"]  # type: ignore[operator]
    assert ran == ["c-1"]


def test_the_granted_principal_is_narrowed_to_her_defaults_and_never_to_the_bound() -> None:
    search, ran = _documented_search()

    with establish(_granted()):
        result = _propose(search)

    envelope = result["_authz"]
    assert _as_drawn(result) == figures.RAN_NARROWED == ('region="eu"', "limit=10")
    assert envelope["narrowed"] is True  # type: ignore[index]
    assert [(r["name"], r["rule"], r["reason"]) for r in envelope["rejected"]] == [  # type: ignore[index]
        ("region", "allow-set", "Value is not one of the permitted values"),
        ("limit", "maximum", "Value is above the maximum of 50"),
    ]
    assert ran == ["c-1"]
    # What ran instead of each rejected value is what the figure draws beside it.
    assert tuple(refill for _, _, refill in figures.NARROWING) == figures.RAN_NARROWED
    assert [proposed for proposed, _, _ in figures.NARROWING] == list(figures.RAN_AS_ASKED)
    # The bound appears on the figure as a bound, and never as a value the call ran with.
    on_figure = labels("one-call-three-outcomes")
    assert not [label for label in on_figure if re.search(r"limit\s*=\s*50\b", label)]
    assert [label for label in on_figure if re.search(r"\b50\b", label)] == [
        "1 to 50",
        "rejected: above the maximum of 50",
        "Refused and refilled, never trimmed to 50.",
    ]


def test_a_principal_no_policy_permits_is_refused_and_the_function_never_runs() -> None:
    search, ran = _documented_search()

    with establish(Principal(id="mallory", roles=("guest",))), pytest.raises(AuthzDenied) as denied:
        _propose(search)

    assert list(denied.value.determining_policies) == []
    assert ran == []


# --- ceiling-and-grant --------------------------------------------------------------------------


def _documented_ceiling() -> str:
    """The ceiling the policies page prints, taken off the page so it cannot be mistyped."""
    text = (ROOT / POLICIES).read_text(encoding="utf-8")
    found = re.search(r'@id\("support-may-search"\)\n@constraints\(.*?\n\);', text, re.S)
    assert found is not None
    return found.group(0)


def _under_the_ceiling(grant: ArgumentConstraint, limit: int) -> dict[str, object]:
    install(_documented_ceiling(), entities=SEARCH_ENTITIES)

    @protect(action='Action::"tool.search"', resource='Tool::"orders"')
    def search(q: str, limit: int = 1) -> dict[str, object]:
        return {"limit": limit}

    principal = Principal(
        id="alice",
        roles=("support",),
        constraints={'Action::"tool.search"': ConstraintSet(arguments={"limit": grant})},
    )
    with establish(principal):
        return search(q="open", limit=limit)


def test_ceiling_and_grant_draws_the_numbers_the_pages_print() -> None:
    assert (figures.GRANT_CAP, figures.CEILING) == (10, 100)
    assert figures.CEILING_TEXT.replace('"', '\\"') in _documented_ceiling()
    assert f'"maximum": {figures.CEILING}' in figures.CEILING_TEXT
    assert normalise(_documented_ceiling()) in page(README)
    assert "a grant capped at 10 stays capped at 10 under a ceiling of 100" in page(README)


def test_a_grant_tighter_than_the_ceiling_is_the_bound_that_applies() -> None:
    capped = ArgumentConstraint(maximum=figures.GRANT_CAP, default=3, policy="the-grant")

    at_the_cap = _under_the_ceiling(capped, figures.GRANT_CAP)
    above_it = _under_the_ceiling(capped, figures.GRANT_CAP + 1)

    assert at_the_cap["limit"] == figures.GRANT_CAP
    assert "narrowed" not in at_the_cap["_authz"]  # type: ignore[operator]
    # Inside the ceiling and outside the grant: rejected, and refilled with the default.
    assert above_it["limit"] == 3
    assert [r["rule"] for r in above_it["_authz"]["rejected"]] == ["maximum"]  # type: ignore[index]


def test_a_grant_with_no_maximum_is_bounded_by_the_ceiling_alone() -> None:
    default_only = ArgumentConstraint(default=25, policy="the-grant")

    at_the_ceiling = _under_the_ceiling(default_only, figures.CEILING)
    above_it = _under_the_ceiling(default_only, figures.CEILING + 1)

    assert at_the_ceiling["limit"] == figures.CEILING
    assert "narrowed" not in at_the_ceiling["_authz"]  # type: ignore[operator]
    # Above the ceiling: rejected, and the call runs on the default, not on the ceiling.
    assert above_it["limit"] == 25
    assert above_it["_authz"]["narrowed"] is True  # type: ignore[index]


# --- code-and-data -------------------------------------------------------------------------------


def test_code_and_data_asks_the_same_questions_of_both_sides() -> None:
    assert [question for question, _, _ in figures.CODE_AND_DATA] == sorted(
        STRUCTURAL["code-and-data"], key=labels("code-and-data").index
    )
    assert all(policy and grant for _, policy, grant in figures.CODE_AND_DATA)


def test_a_grant_changes_what_a_principal_may_do_and_leaves_the_policy_as_it_was() -> None:
    """The right-hand column changing, with the left-hand column's hash standing still."""
    sink = InMemoryAuditSink()
    store = InMemoryGrantStore()
    store.add_entity(Entity(EntityRef("Role", "support")))
    install(
        SEARCH_POLICY,
        entities=[Entity(EntityRef("Tool", "orders"))],
        grant_store=store,
        audit_sink=sink,
    )

    @protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
    def search_orders(customer_id: str) -> dict[str, object]:
        return {"customer_id": customer_id}

    assert store.get_principal("bob") is None
    with establish(Principal(id="bob")), pytest.raises(AuthzDenied):
        search_orders(customer_id="c-1")
    store.grant(GrantSpec(principal=EntityRef("User", "bob"), kind="role", subject="support"))
    with establish(store.get_principal("bob")):
        search_orders(customer_id="c-1")

    before, after = sink.records
    assert (before.decision, after.decision) == ("deny", "allow")
    assert before.policy_set_hash == after.policy_set_hash != ""


# --- hash-chain ----------------------------------------------------------------------------------


def _tampered(
    records: Sequence[AuthzAuditRecord], touched: Sequence[int], how: str
) -> list[AuthzAuditRecord]:
    if how == "edited":
        return [
            record.model_copy(update={"reason": "rewritten"}) if index in touched else record
            for index, record in enumerate(records)
        ]
    return [record for index, record in enumerate(records) if index not in touched]


def test_hash_chain_draws_a_chain_that_starts_at_genesis_and_links_record_to_record(
    make_record: Callable[..., AuthzAuditRecord],
    chained: Callable[[Sequence[AuthzAuditRecord]], tuple[AuthzAuditRecord, ...]],
) -> None:
    records = chained([make_record() for _ in range(figures.CHAIN_LENGTH)])

    assert [record.sequence for record in records] == [0, 1, 2, 3]
    assert [f"sequence {record.sequence}" for record in records] == [
        label for label in labels("hash-chain") if label.startswith("sequence ")
    ]
    assert records[0].prev_hash == GENESIS_HASH
    for before, after in pairwise(records):
        assert after.prev_hash == before.record_hash
    assert verify_chain(records, whole=True).ok


@pytest.mark.parametrize(
    ("title", "touched", "how", "detected"),
    [
        (" ".join(title), touched, how, detected)
        for title, touched, how, detected, _ in figures.TAMPERING
    ],
)
def test_hash_chain_gives_each_tampering_the_verdict_verification_gives_it(
    title: str,
    touched: tuple[int, ...],
    how: str,
    detected: bool,
    make_record: Callable[..., AuthzAuditRecord],
    chained: Callable[[Sequence[AuthzAuditRecord]], tuple[AuthzAuditRecord, ...]],
) -> None:
    records = chained([make_record() for _ in range(figures.CHAIN_LENGTH)])

    verdict = verify_chain(_tampered(records, touched, how), whole=True)

    assert verdict.ok is not detected, title
    if how == "edited":
        # "at that record"
        assert verdict.broken_at == touched[0]


def test_hash_chain_draws_one_tampering_of_each_kind_the_page_tabulates() -> None:
    drawn = [(how, touched, detected) for _, touched, how, detected, _ in figures.TAMPERING]

    assert drawn == [("edited", (1,), True), ("gone", (1,), True), ("gone", (2, 3), False)]
    # The middle is not an end, and the end is the last records and nothing before them.
    assert 0 < drawn[1][1][0] < figures.CHAIN_LENGTH - 1
    assert drawn[2][1] == tuple(range(2, figures.CHAIN_LENGTH))


# --- entity-hierarchy ---------------------------------------------------------------------------


def _ref(uid: str) -> EntityRef:
    kind, _, quoted = uid.partition("::")
    return EntityRef(kind, quoted.strip('"'))


def _alice_may_read(severed: tuple[str, str] | None = None) -> bool:
    """Build the drawn graph, less one edge if asked, and make the read the figure concludes."""
    chains = (figures.PRINCIPAL_CHAIN, figures.RESOURCE_CHAIN)
    edges = [edge for chain in chains for edge in pairwise(chain)]
    parent = {child: above for child, above in edges if (child, above) != severed}
    alice, order = figures.PRINCIPAL_CHAIN[0], figures.RESOURCE_CHAIN[0]
    entities = [
        Entity(_ref(uid), parents=(_ref(parent[uid]),) if uid in parent else ())
        for uid in dict.fromkeys(uid for chain in chains for uid in chain)
        if uid != alice
    ]
    install("\n".join(figures.PERMIT), entities=entities)

    @protect(action='Action::"order.read"', resource=order)
    def read_order(order_id: str) -> dict[str, str]:
        return {"order_id": order_id}

    principal = Principal(
        id=_ref(alice).id, parents=(_ref(parent[alice]),) if alice in parent else ()
    )
    with establish(principal):
        try:
            read_order(order_id=_ref(order).id)
        except AuthzDenied:
            return False
    return True


def test_entity_hierarchy_draws_the_chain_and_the_permit_the_concepts_page_prints() -> None:
    concepts = page(CONCEPTS)

    assert normalise(" -> ".join(figures.PRINCIPAL_CHAIN[1:])) in concepts
    assert normalise(" -> ".join(figures.RESOURCE_CHAIN)) in concepts
    assert figures.PRINCIPAL_CHAIN[-1] == figures.RESOURCE_CHAIN[-1]
    assert normalise("\n".join(figures.PERMIT)) in concepts
    assert _ref(figures.PRINCIPAL_CHAIN[0]) == EntityRef("User", "alice")
    # One "in" on the figure for each edge drawn.
    assert labels("entity-hierarchy").count("in") == 4


def test_alice_may_read_the_order_through_the_chain_the_figure_draws() -> None:
    assert _alice_may_read() is True


@pytest.mark.parametrize(
    "severed",
    [
        *pairwise(figures.PRINCIPAL_CHAIN),
        *pairwise(figures.RESOURCE_CHAIN),
    ],
    ids=lambda edge: " -> ".join(edge),
)
def test_severing_any_one_edge_the_figure_draws_removes_the_access(
    severed: tuple[str, str],
) -> None:
    assert _alice_may_read(severed) is False
