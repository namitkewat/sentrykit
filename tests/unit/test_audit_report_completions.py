"""The audit report counts how calls ended once, and says what a limit kept out of the log."""

from __future__ import annotations

import pytest

from sentrykit.audit import AuditTrail
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.cli import build_report, render_markdown
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import NoContext
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.memory import InMemoryAuditSink

pytestmark = pytest.mark.unit

ACTION = EntityRef("Action", "desk.act")
ALICE = Principal(id="alice")


class OutOfStock(Exception):
    """What the callable raises when it is told to fail."""


def act(n: int = 0) -> dict[str, object]:
    if n < 0:
        raise OutOfStock("nothing left")
    return {}


def governed(sink: InMemoryAuditSink, **chosen: object) -> Governor:
    settings = Settings(**chosen)  # type: ignore[arg-type]
    return Governor(
        PolicyEngine("permit (principal, action, resource);"),
        settings,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings)),
    )


def run(governor: Governor, n: int) -> None:
    spec = ArgumentSpec.from_callable(act)
    plan = governor.plan(spec, principal=ALICE, action=ACTION, proposed={"n": n})
    governor.invoke(act, plan)


def rendered_report(sink: InMemoryAuditSink) -> str:
    window = AuditWindow()
    return render_markdown(build_report(list(sink.query(window)), window=window, sink="memory"))


def test_a_completed_call_is_one_decision_and_one_completion() -> None:
    sink = InMemoryAuditSink()
    governor = governed(sink, audit_completion="all")
    run(governor, 1)
    run(governor, 2)
    with pytest.raises(OutOfStock):
        run(governor, -1)

    window = AuditWindow()
    report = build_report(list(sink.query(window)), window=window, sink="memory")

    assert report.total == 6
    assert report.decisions == 3
    assert report.allowed == 3
    assert report.completions == 3
    assert report.raised == 1
    assert report.by_action == {str(ACTION): 3}
    assert report.by_principal == {str(ALICE.uid): 3}
    assert report.by_outcome == {"allowed": 3, "completed": 2, "raised": 1}
    assert report.verified == 6
    assert report.chain is not None
    assert report.chain.ok


def test_the_report_names_the_exception_type_and_never_its_message() -> None:
    sink = InMemoryAuditSink()
    governor = governed(sink, audit_completion="failures")
    with pytest.raises(OutOfStock):
        run(governor, -1)

    rendered = rendered_report(sink)

    assert "## Completions" in rendered
    assert "| Raised | 1 |" in rendered
    assert "| Returned | 0 |" in rendered
    assert f"{OutOfStock.__module__}.{OutOfStock.__qualname__}" in rendered
    assert "nothing left" not in rendered
    assert "| Completions | 1 |" in rendered


def test_a_window_of_completions_can_be_asked_for_by_kind() -> None:
    sink = InMemoryAuditSink()
    governor = governed(sink, audit_completion="all")
    run(governor, 1)

    window = AuditWindow(kind="completion")
    matched = list(sink.query(window))

    assert [record.kind for record in matched] == ["completion"]


def test_a_report_with_no_completion_record_has_no_completions_section() -> None:
    sink = InMemoryAuditSink()
    run(governed(sink), 1)

    rendered = rendered_report(sink)

    assert "Completions" not in rendered
    assert "not recorded" not in rendered


def test_the_report_says_how_many_unauthenticated_refusals_a_limit_kept_out() -> None:
    sink = InMemoryAuditSink()
    governor = governed(sink, audit_unauthenticated=True, audit_unauthenticated_limit=2)
    spec = ArgumentSpec.from_callable(act)
    for _ in range(5):
        governor.record_unauthenticated(
            spec, action=ACTION, resource=None, error=NoContext(str(ACTION))
        )
    # The count travels on the next record the sink accepts, whatever that record is.
    run(governor, 1)

    window = AuditWindow()
    report = build_report(list(sink.query(window)), window=window, sink="memory")

    assert report.by_outcome == {"unauthenticated": 2, "allowed": 1}
    assert report.records_limited == 3
    assert report.records_lost == 0
    assert "Unauthenticated refusals not recorded: 3" in render_markdown(report)
