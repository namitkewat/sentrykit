"""Behaviours the documentation states and nothing else pinned.

Each of these was true when the documentation was audited and had no test that would fail if
it stopped being true. A sentence in a security document that nothing checks is a sentence
that drifts.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from sentrykit.audit import AuditTrail
from sentrykit.cedar import RENDER_DEPTH_LIMIT, EntityRef, PolicyEngine, coerce_value
from sentrykit.config import Settings
from sentrykit.constraints import ArgumentConstraint
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import UnrepresentableValue
from sentrykit.masking import RECORD_DEPTH_LIMIT, TOO_DEEP, HmacStrategy, Masker
from sentrykit.stores.base import GrantSpec
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryGrantStore

ACTION = EntityRef("Action", "desk.act")


def act(n: int = 0) -> dict[str, object]:
    return {}


def _nested(depth: int) -> object:
    value: object = "x"
    for _ in range(depth):
        value = [value]
    return value


def _governor(sink: object) -> Governor:
    settings = Settings()
    return Governor(
        PolicyEngine("permit (principal, action, resource);"),
        settings,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings)),  # type: ignore[arg-type]
    )


# --- masking -----------------------------------------------------------------------------


def test_a_keyed_digest_binds_the_field_name_as_well_as_the_value() -> None:
    strategy = HmacStrategy(b"k" * 32)

    assert strategy.mask("c-1", field="account") != strategy.mask("c-1", field="customer")
    assert strategy.mask("c-1", field="account") == strategy.mask("c-1", field="account")


def test_a_mutation_record_is_written_as_it_stands() -> None:
    # The documented gap: a grant write declares nothing sensitive, so an attribute's value
    # reaches the sink in clear. Pinned so that closing it is a decision, not an accident.
    sink = InMemoryAuditSink()
    trail = AuditTrail(sink, masker=Masker.from_settings(Settings()))
    store = InMemoryGrantStore()
    record = store.grant(
        GrantSpec(
            principal=EntityRef("User", "bob"), kind="attribute", subject="tier", value="gold"
        )
    )

    trail.record_mutation(record.as_record(), actor=Principal(id="ada"), outcome="granted")

    (written,) = sink.records
    assert written.masked == {}
    assert "gold" in str(written.grant)


# --- depth -------------------------------------------------------------------------------


def test_the_gate_reads_an_argument_up_to_its_depth_limit_and_refuses_one_past_it() -> None:
    assert coerce_value(_nested(RENDER_DEPTH_LIMIT)) == _nested(RENDER_DEPTH_LIMIT)
    with pytest.raises(UnrepresentableValue):
        coerce_value(_nested(RENDER_DEPTH_LIMIT + 1))


def test_a_record_holds_a_value_up_to_its_depth_limit_and_marks_what_lies_beyond() -> None:
    masker = Masker(default="redact")

    within, _ = masker.render("payload", _nested(RECORD_DEPTH_LIMIT))
    beyond, _ = masker.render("payload", _nested(RECORD_DEPTH_LIMIT + 2))

    assert TOO_DEEP not in str(within)
    assert TOO_DEEP in str(beyond)


# --- the JSONL sink ------------------------------------------------------------------------


def test_the_lock_sidecar_sits_beside_the_log(tmp_path: Path) -> None:
    with JsonlAuditSink(tmp_path / "audit.jsonl"):
        assert (tmp_path / "audit.jsonl.lock").is_file()


def test_a_running_writer_exposes_records_removed_underneath_it(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        governor = _governor(sink)
        spec = ArgumentSpec.from_callable(act)
        for n in range(4):
            governor.plan(spec, principal=Principal(id="a"), action=ACTION, proposed={"n": n})

        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        path.write_text("".join(lines[:2]), encoding="utf-8", newline="")

        governor.plan(spec, principal=Principal(id="a"), action=ACTION, proposed={"n": 9})
        verdict = sink.verify()

    # The file now ends at record 1, and the next record still links to record 3.
    assert verdict.ok is False
    assert verdict.broken_at == 4


# --- constraints ---------------------------------------------------------------------------


def test_an_unparseable_pattern_rejects_every_value_and_is_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    constraint = ArgumentConstraint(pattern="(unclosed-claims-test")

    with caplog.at_level(logging.ERROR, logger="sentrykit.constraints"):
        first = constraint.check("x", "anything")
        second = constraint.check("x", "anything else")

    assert first is not None and second is not None
    assert (
        len([r for r in caplog.records if "not a valid regular expression" in r.getMessage()]) == 1
    )


# --- shipped text describes the present ---------------------------------------------------


def test_shipped_text_cites_no_decision_record() -> None:
    # A reader of the installed package or the published docs cannot open ``dev-docs/``, so a
    # reference into it is a dead end, and it dates the text to how the code was built.
    import re

    root = Path(__file__).resolve().parents[2]
    shipped = [
        *root.joinpath("src").rglob("*.py"),
        *root.joinpath("src").rglob("*.cedar"),
        *root.joinpath("docs").glob("*.md"),
        root / "README.md",
        root / "SECURITY.md",
    ]
    cited = [
        f"{path.relative_to(root).as_posix()}:{number}"
        for path in shipped
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if re.search(r"ADR-\d", line)
    ]

    assert cited == []
