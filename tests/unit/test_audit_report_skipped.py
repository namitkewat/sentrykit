"""The audit report says how many decisions a scope left out, and does not call it loss."""

from __future__ import annotations

import pytest

from sentrykit.audit import AuditTrail
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.cli import build_report, render_markdown
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import AuthzDenied
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.memory import InMemoryAuditSink

ACTION = EntityRef("Action", "desk.act")


def act(n: int = 0) -> dict[str, object]:
    return {}


def test_a_report_counts_the_decisions_a_scope_left_out() -> None:
    sink = InMemoryAuditSink()
    settings = Settings(audit_scope="exceptions")
    governor = Governor(
        PolicyEngine('permit (principal == User::"alice", action, resource);'),
        settings,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings)),
    )
    spec = ArgumentSpec.from_callable(act)
    for n in range(3):
        governor.plan(spec, principal=Principal(id="alice"), action=ACTION, proposed={"n": n})
    with pytest.raises(AuthzDenied):
        governor.plan(spec, principal=Principal(id="mallory"), action=ACTION, proposed={"n": 9})

    window = AuditWindow()
    report = build_report(list(sink.query(window)), window=window, sink="memory")

    assert report.total == 1
    assert report.records_skipped == 3
    assert report.records_lost == 0
    assert "Decisions left out: 3" in render_markdown(report)
