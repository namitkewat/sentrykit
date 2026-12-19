"""A second record that says how an allowed call ended, and only where it is asked for.

A decision record says a call was allowed. ``audit_completion`` adds a record written after
the callable has run, saying whether it returned or raised. The tests are arranged around
what that record must never do: appear when nobody asked, carry a value anybody passed or
got back, or change what the caller receives.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from sentrykit.audit import AuditTrail, AuthzAuditRecord, canonical_json, verify_chain
from sentrykit.cedar import EntityRef
from sentrykit.config import Settings, configure, get_settings, override_action
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Invocation, Principal, principal_context
from sentrykit.decorator import protect
from sentrykit.engine import ArgumentSpec, Governor, set_governor
from sentrykit.envelope import last_envelope, record_decisions
from sentrykit.errors import AuditUnavailable, AuthzDenied, ConfigurationError
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow, PolicyBundle
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.memory import InMemoryAuditSink
from sentrykit.stores.sqlite import SqliteAuditSink
from sentrykit.testing import explain

POLICIES = """
@id("anyone-but-closed")
permit (principal, action, resource) unless { action == Action::"desk.closed" };
"""
"""Everything is permitted except ``desk.closed``, which nothing permits."""

ARGUMENT_SECRET = "sk-live-4f9a-do-not-log"
RESULT_SECRET = "result-7c1e-do-not-log"
MESSAGE_SECRET = "message-b20d-do-not-log"
ATTRIBUTE_SECRET = "attribute-93fa-do-not-log"

ALICE = Principal(id="alice")
DETAILED = Principal(
    id="dana",
    roles=("support",),
    attributes={"clearance": ATTRIBUTE_SECRET},
    constraints={
        "desk.act": ConstraintSet(arguments={"n": ArgumentConstraint(allow=(1, 2), default=1)})
    },
)
"""A principal with everything a full snapshot would carry."""

NEW_KEYS = frozenset({"error_type", "duration_ms", "limited_since_last_write"})
"""The keys a record written with nothing chosen must not have."""


class Declined(Exception):
    """What the failing callables raise: an application's own error."""


@protect(action="desk.act")
def act(n: int = 0, q: str = "") -> dict[str, object]:
    return {"n": n, "token": RESULT_SECRET}


@protect(action="desk.other")
def other(n: int = 0) -> dict[str, object]:
    return {"n": n}


@protect(action="desk.fail")
def fail(q: str = "") -> dict[str, object]:
    raise Declined(f"could not charge {q}: {MESSAGE_SECRET}")


@protect(action="desk.closed")
def closed(n: int = 0) -> dict[str, object]:
    return {"n": n}


@protect(action="desk.stream")
def stream(n: int = 0) -> Iterator[int]:
    yield n
    raise Declined("raised while the caller was reading")


@protect(action="desk.wait")
async def wait(n: int = 0) -> dict[str, object]:
    return {"n": n, "token": RESULT_SECRET}


@protect(action="desk.stall")
async def stall(q: str = "") -> dict[str, object]:
    raise Declined(f"could not charge {q}: {MESSAGE_SECRET}")


@protect(action="desk.hang")
async def hang() -> dict[str, object]:
    await asyncio.Event().wait()
    return {}


class DownSink:
    """A sink that refuses every record, and remembers how often it was asked."""

    name = "down"

    def __init__(self) -> None:
        self.attempts = 0

    def write(self, record: AuthzAuditRecord) -> None:
        self.attempts += 1
        raise AuditUnavailable(self.name, "disk full")

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        return iter(())


class NoCompletions(InMemoryAuditSink):
    """A sink that takes every record except a completion record, until told otherwise."""

    refusing = True

    def write(self, record: AuthzAuditRecord) -> None:
        if self.refusing and record.kind == "completion":
            raise AuditUnavailable(self.name, "disk full")
        super().write(record)


def _install(sink: object, **settings: object) -> Governor:
    bundle = PolicyBundle.from_text(POLICIES)
    base = Settings(**settings)  # type: ignore[arg-type]
    governor = Governor(
        bundle.engine(),
        base,
        bundle=bundle,
        audit=AuditTrail(
            sink,  # type: ignore[arg-type]
            masker=Masker(default="redact"),
            bundle=bundle,
            strict=base.fail_mode == "closed",
        ),
    )
    set_governor(governor)
    return governor


def _call(fn: Callable[..., object], *args: object, who: Principal = ALICE, **kwargs: object):
    with principal_context(who):
        return fn(*args, **kwargs)


def _written(record: AuthzAuditRecord) -> str:
    """Everything a sink or a hash could see of a record, as one string to search."""
    return (
        json.dumps(record.model_dump(mode="json"))
        + record.model_dump_json()
        + canonical_json(record.payload()).decode()
        + repr(record)
    )


# --- off by default ----------------------------------------------------------------------


def test_the_default_is_off() -> None:
    assert Settings().audit_completion == "off"
    assert get_settings().audit_completion == "off"


def test_an_allowed_call_writes_one_record_and_no_second_one_by_default() -> None:
    sink = InMemoryAuditSink()
    _install(sink)

    _call(act, n=1)
    with pytest.raises(Declined):
        _call(fail, q="x")

    assert [record.kind for record in sink.records] == ["decision", "decision"]
    assert [record.outcome for record in sink.records] == ["allowed", "allowed"]


def test_a_record_written_with_nothing_chosen_has_none_of_the_new_keys(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        _install(sink)
        _call(act, n=1)
        with pytest.raises(AuthzDenied):
            _call(closed)
        with pytest.raises(Declined):
            _call(fail)
        records = list(sink.query(AuditWindow()))

    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    assert len(lines) == 3
    for line, record in zip(lines, records, strict=True):
        assert not NEW_KEYS & set(line)
        assert not NEW_KEYS & set(record.payload())
        assert not NEW_KEYS & set(record.model_dump(mode="json"))
        # In the order they were always written, with nothing new between them.
        assert list(line)[-3:] == ["dropped_since_last_write", "prev_hash", "record_hash"]
        assert list(line)[list(line).index("outcome") + 1] == "reason"


# --- all ---------------------------------------------------------------------------------


def test_under_all_a_call_that_returns_writes_a_completed_record_after_the_decision() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    result = _call(act, n=1)

    decision, completion = sink.records
    assert result["n"] == 1  # type: ignore[index]
    assert (decision.kind, decision.outcome) == ("decision", "allowed")
    assert (completion.kind, completion.outcome) == ("completion", "completed")
    assert completion.decision == "allow"
    assert completion.sequence == decision.sequence + 1


def test_under_all_a_call_that_raises_writes_a_raised_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    with pytest.raises(Declined):
        _call(fail, q="x")

    decision, completion = sink.records
    assert decision.outcome == "allowed"
    assert (completion.kind, completion.outcome) == ("completion", "raised")
    assert completion.decision == "allow"


# --- failures ----------------------------------------------------------------------------


def test_under_failures_a_call_that_returns_writes_no_second_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="failures")

    _call(act, n=1)

    assert [record.kind for record in sink.records] == ["decision"]


def test_under_failures_a_call_that_raises_writes_a_raised_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="failures")

    with pytest.raises(Declined):
        _call(fail, q="x")

    assert [record.outcome for record in sink.records] == ["allowed", "raised"]


# --- what the record holds ---------------------------------------------------------------


def test_the_record_shares_the_decisions_invocation_id() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    _call(act, n=1)
    _call(other, n=2)

    first, first_done, second, second_done = sink.records
    assert first_done.invocation_id == first.invocation_id
    assert second_done.invocation_id == second.invocation_id
    assert first.invocation_id != second.invocation_id
    assert first_done.record_id != first.record_id


def test_a_completed_record_holds_exactly_what_identifies_the_call() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    with principal_context(ALICE, channel="agent"):
        act(n=1)

    decision, completion = sink.records
    assert completion.action == 'Action::"desk.act"'
    assert completion.resource == 'Resource::"desk.act"'
    assert completion.callable_name == decision.callable_name
    assert completion.callable_name.endswith(".act")
    assert completion.channel == "agent"
    assert completion.policy_set_hash == decision.policy_set_hash != ""
    assert isinstance(completion.duration_ms, int)
    assert completion.duration_ms >= 0
    assert completion.reason is None
    assert completion.error_type is None
    assert "error_type" not in completion.payload()
    assert "error_type" not in completion.model_dump(mode="json")
    assert "duration_ms" in completion.payload()


def test_a_completed_record_leaves_everything_else_empty() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    _call(act, n=9, q=ARGUMENT_SECRET, who=DETAILED)

    decision, completion = sink.records
    assert decision.rejected  # the call was narrowed, and the decision says how
    assert completion.environment == {}
    assert completion.proposed == {}
    assert completion.processed == {}
    assert completion.rejected == ()
    assert completion.defaults_applied == {}
    assert completion.signature_defaults == ()
    assert completion.obligations == ()
    assert completion.determining_policies == ()
    assert completion.provenance == ()
    assert completion.engine_errors == ()
    assert completion.masked == {}
    assert completion.grant is None


def test_the_record_snapshots_the_principals_uid_and_nothing_else_about_them() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    _call(act, n=1, who=DETAILED)

    decision, completion = sink.records
    assert decision.principal.roles == ("support",)
    assert completion.principal.model_dump() == {
        "uid": 'User::"dana"',
        "type": "User",
        "id": "dana",
        "roles": (),
        "parents": (),
        "attributes": {},
        "constraints": {},
    }
    assert ATTRIBUTE_SECRET not in _written(completion)


def test_a_raised_record_names_the_exceptions_qualified_type() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    with pytest.raises(Declined):
        _call(fail, q="x")

    completion = sink.records[-1]
    assert completion.error_type == f"{__name__}.Declined"
    assert completion.reason == f"The callable raised {__name__}.Declined"
    assert isinstance(completion.duration_ms, int)
    assert completion.payload()["error_type"] == f"{__name__}.Declined"


def test_a_built_in_exception_is_named_without_a_module() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="failures")

    @protect(action="desk.divide")
    def divide(n: int = 0) -> float:
        return 1 / n

    with pytest.raises(ZeroDivisionError):
        _call(divide, n=0)

    assert sink.records[-1].error_type == "ZeroDivisionError"


def test_the_argument_the_message_and_the_result_are_never_in_the_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    _call(act, n=1, q=ARGUMENT_SECRET)
    with pytest.raises(Declined, match=MESSAGE_SECRET):
        _call(fail, q=ARGUMENT_SECRET)

    _, completed, _, raised = sink.records
    assert (completed.outcome, raised.outcome) == ("completed", "raised")
    for record in (completed, raised):
        written = _written(record)
        assert ARGUMENT_SECRET not in written
        assert MESSAGE_SECRET not in written
        assert RESULT_SECRET not in written
        assert "could not charge" not in written


def test_the_record_is_never_marked_compact_whatever_the_decision_keeps() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all", audit_detail="compact")

    _call(act, n=1)

    decision, completion = sink.records
    assert decision.detail == "compact"
    assert completion.detail == "full"
    assert "detail" not in completion.payload()


def test_a_duration_of_zero_is_a_measurement_and_stays_in_the_record() -> None:
    sink = InMemoryAuditSink()
    trail = AuditTrail(sink)
    invocation = Invocation(
        id="inv-1",
        principal=ALICE,
        action=EntityRef("Action", "desk.act"),
        resource=EntityRef("Resource", "desk.act"),
        callable_name="desk.act",
    )

    instant = trail.record_completion(invocation, policy_set_hash="ab" * 32, duration_ms=0)
    slow = trail.record_completion(invocation, raised=Declined("x"), duration_ms=1234)

    assert instant is not None
    assert slow is not None
    assert instant.duration_ms == 0
    assert instant.payload()["duration_ms"] == 0
    assert instant.policy_set_hash == "ab" * 32
    assert slow.duration_ms == 1234
    assert slow.outcome == "raised"
    assert verify_chain(sink.records, whole=True).ok is True


def test_a_trail_with_no_sink_writes_no_completion_record() -> None:
    trail = AuditTrail(None)
    invocation = Invocation(
        id="inv-1",
        principal=ALICE,
        action=EntityRef("Action", "desk.act"),
        resource=EntityRef("Resource", "desk.act"),
    )

    assert trail.record_completion(invocation, duration_ms=1) is None


# --- the callable's own outcome is what the caller gets ----------------------------------


def test_the_exception_the_caller_gets_is_the_very_one_the_callable_raised() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")
    original = Declined("the application's own error")

    @protect(action="desk.raise")
    def raises() -> None:
        raise original

    with pytest.raises(Declined) as caught:
        _call(raises)

    assert caught.value is original
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit, GeneratorExit])
def test_an_exception_that_is_not_an_error_is_recorded_and_raised_unchanged(
    interrupt: type[BaseException],
) -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="failures")
    original = interrupt()

    @protect(action="desk.interrupt")
    def interrupted() -> None:
        raise original

    with pytest.raises(interrupt) as caught:
        _call(interrupted)

    assert caught.value is original
    decision, completion = sink.records
    assert decision.outcome == "allowed"
    assert completion.outcome == "raised"
    assert completion.error_type == interrupt.__name__


def test_a_callable_that_returns_a_generator_has_completed_whatever_reading_it_does() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    numbers = _call(stream, n=7)
    assert [record.outcome for record in sink.records] == ["allowed", "completed"]

    assert next(numbers) == 7
    with pytest.raises(Declined):
        next(numbers)

    assert [record.outcome for record in sink.records] == ["allowed", "completed"]


# --- async -------------------------------------------------------------------------------


def test_an_async_callable_that_resolves_writes_a_completed_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    async def run() -> object:
        with principal_context(ALICE):
            return await wait(n=3)

    result = asyncio.run(run())

    decision, completion = sink.records
    assert result["n"] == 3  # type: ignore[index]
    assert (completion.kind, completion.outcome) == ("completion", "completed")
    assert completion.invocation_id == decision.invocation_id
    assert RESULT_SECRET not in _written(completion)


def test_an_async_callable_that_raises_writes_a_raised_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="failures")

    async def run() -> object:
        with principal_context(ALICE):
            return await stall(q=ARGUMENT_SECRET)

    with pytest.raises(Declined):
        asyncio.run(run())

    completion = sink.records[-1]
    assert completion.outcome == "raised"
    assert completion.error_type == f"{__name__}.Declined"
    assert ARGUMENT_SECRET not in _written(completion)
    assert MESSAGE_SECRET not in _written(completion)


def test_a_cancelled_coroutine_is_recorded_as_raised_and_stays_cancelled() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="failures")

    async def run() -> bool:
        with principal_context(ALICE):
            task = asyncio.ensure_future(hang())
            await asyncio.sleep(0)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                return task.cancelled()
            return False

    assert asyncio.run(run()) is True
    decision, completion = sink.records
    assert decision.outcome == "allowed"
    assert completion.outcome == "raised"
    assert completion.error_type == "asyncio.exceptions.CancelledError"


def test_an_async_callable_writes_no_second_record_by_default() -> None:
    sink = InMemoryAuditSink()
    _install(sink)

    async def run() -> object:
        with principal_context(ALICE):
            return await wait(n=3)

    asyncio.run(run())

    assert [record.kind for record in sink.records] == ["decision"]


# --- a sink that fails cannot change how the call ends -----------------------------------


@pytest.mark.parametrize("fail_mode", ["closed", "open"])
def test_a_sink_that_refuses_the_completion_record_does_not_take_the_result(
    fail_mode: str, caplog: pytest.LogCaptureFixture
) -> None:
    sink = NoCompletions()
    _install(sink, audit_completion="all", fail_mode=fail_mode)

    with caplog.at_level(logging.ERROR, logger="sentrykit.audit"):
        result = _call(act, n=1)

    assert result["n"] == 1  # type: ignore[index]
    assert [record.kind for record in sink.records] == ["decision"]
    failures = [entry for entry in caplog.records if entry.levelno == logging.ERROR]
    assert len(failures) == 1
    assert failures[0].outcome == "completed"  # type: ignore[attr-defined]


@pytest.mark.parametrize("fail_mode", ["closed", "open"])
def test_a_sink_that_refuses_the_completion_record_does_not_replace_the_exception(
    fail_mode: str,
) -> None:
    sink = NoCompletions()
    _install(sink, audit_completion="failures", fail_mode=fail_mode)

    with pytest.raises(Declined) as caught:
        _call(fail, q="x")

    assert not isinstance(caught.value, AuditUnavailable)
    assert [record.kind for record in sink.records] == ["decision"]


def test_a_completion_record_the_sink_refused_is_admitted_by_the_next_record() -> None:
    sink = NoCompletions()
    _install(sink, audit_completion="all")

    _call(act, n=1)
    _call(act, n=2)
    sink.refusing = False
    _call(other, n=3)

    first, second, third, completion = sink.records
    assert first.dropped_since_last_write == 0
    assert second.dropped_since_last_write == 1
    assert third.dropped_since_last_write == 1
    assert completion.dropped_since_last_write == 0
    assert verify_chain(sink.records, whole=True).ok is True


def test_a_call_whose_decision_is_left_out_still_returns_while_the_sink_is_down() -> None:
    sink = DownSink()
    _install(sink, audit_scope="exceptions", audit_completion="all")

    result = _call(act, n=1)

    assert result["n"] == 1  # type: ignore[index]
    assert sink.attempts == 1  # the completion record was tried, and only that


def test_a_failure_building_the_record_does_not_take_the_result(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    sink = InMemoryAuditSink()
    governor = _install(sink, audit_completion="all")
    trail = governor.audit
    assert trail is not None

    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("not a sink failure")

    monkeypatch.setattr(type(trail), "record_completion", broken)

    with caplog.at_level(logging.ERROR, logger="sentrykit.engine"):
        result = _call(act, n=1)

    assert result["n"] == 1  # type: ignore[index]
    assert [record.kind for record in sink.records] == ["decision"]
    assert any("completion record" in entry.getMessage() for entry in caplog.records)


# --- what is not a completed call --------------------------------------------------------


def test_a_refused_call_writes_no_completion_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    with pytest.raises(AuthzDenied):
        _call(closed)

    (record,) = sink.records
    assert (record.kind, record.outcome) == ("decision", "denied")


def test_asking_what_would_happen_writes_no_completion_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    with principal_context(ALICE):
        explanation = explain(act, n=1)

    assert explanation.allowed is True
    assert sink.records == ()


def test_a_probe_writes_no_completion_record_even_if_its_plan_is_then_invoked() -> None:
    sink = InMemoryAuditSink()
    governor = _install(sink, audit_completion="all")

    def plain(n: int = 0) -> dict[str, object]:
        return {"n": n}

    spec = ArgumentSpec.from_callable(plain)
    action = EntityRef("Action", "desk.act")

    probe = governor.plan(spec, principal=ALICE, action=action, proposed={"n": 1}, record=False)
    assert probe.probe is True
    assert governor.invoke(plain, probe)["n"] == 1
    assert sink.records == ()

    real = governor.plan(spec, principal=ALICE, action=action, proposed={"n": 1})
    assert real.probe is False
    governor.invoke(plain, real)
    assert [record.kind for record in sink.records] == ["decision", "completion"]


def test_a_governor_with_no_trail_runs_the_call_and_writes_nothing() -> None:
    bundle = PolicyBundle.from_text(POLICIES)
    set_governor(Governor(bundle.engine(), Settings(audit_completion="all"), bundle=bundle))

    assert _call(act, n=1)["n"] == 1  # type: ignore[index]
    with pytest.raises(Declined):
        _call(fail)


# --- a probe is not a call, at the boundary either ---------------------------------------


def test_a_probe_the_gate_refuses_is_not_counted_by_the_boundarys_recorder() -> None:
    governor = _install(InMemoryAuditSink())
    spec = ArgumentSpec.from_callable(lambda n=0: {"n": n})
    recorder = record_decisions()
    try:
        with pytest.raises(AuthzDenied):
            governor.plan(
                spec, principal=ALICE, action=EntityRef("Action", "desk.closed"), record=False
            )

        assert recorder.decisions == 0
        assert recorder.envelope is None
        assert last_envelope() is None
    finally:
        recorder.close()


def test_a_probe_the_gate_allows_is_not_counted_either() -> None:
    governor = _install(InMemoryAuditSink())
    spec = ArgumentSpec.from_callable(lambda n=0: {"n": n})
    recorder = record_decisions()
    try:
        governor.plan(spec, principal=ALICE, action=EntityRef("Action", "desk.act"), record=False)

        assert recorder.decisions == 0
    finally:
        recorder.close()


def test_a_call_the_gate_refuses_is_still_counted_and_still_leaves_its_envelope() -> None:
    governor = _install(InMemoryAuditSink())
    spec = ArgumentSpec.from_callable(lambda n=0: {"n": n})
    recorder = record_decisions()
    try:
        with pytest.raises(AuthzDenied):
            governor.plan(spec, principal=ALICE, action=EntityRef("Action", "desk.closed"))

        assert recorder.decisions == 1
        envelope = last_envelope()
        assert envelope is not None
        assert envelope.decision == "deny"
        assert recorder.envelope is envelope
    finally:
        recorder.close()


# --- it answers to its own setting -------------------------------------------------------


def test_it_is_switched_on_for_one_action_and_stays_off_for_the_rest() -> None:
    sink = InMemoryAuditSink()
    _install(sink)
    override_action("desk.act", audit_completion="all")

    _call(other, n=1)
    _call(act, n=1)

    assert [(record.kind, record.action) for record in sink.records] == [
        ("decision", 'Action::"desk.other"'),
        ("decision", 'Action::"desk.act"'),
        ("completion", 'Action::"desk.act"'),
    ]


def test_it_is_switched_off_for_one_action_and_stays_on_for_the_rest() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")
    override_action('Action::"desk.act"', audit_completion="off")

    _call(act, n=1)
    _call(other, n=1)

    assert [record.kind for record in sink.records] == ["decision", "decision", "completion"]


@pytest.mark.parametrize("value", ["always", "ALL", "Failures", "", "true", None, 1])
def test_a_value_that_is_not_one_of_the_three_is_refused_when_it_is_registered(
    value: object,
) -> None:
    with pytest.raises(ConfigurationError, match="audit_completion"):
        override_action("desk.act", audit_completion=value)  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError, match="audit_completion"):
        configure(audit_completion=value)  # type: ignore[arg-type]


def test_a_misspelled_setting_name_is_refused_when_it_is_registered() -> None:
    with pytest.raises(ConfigurationError, match="audit_completions"):
        override_action("desk.act", audit_completions="all")  # type: ignore[call-arg]


def test_a_refused_override_leaves_the_action_as_it_was() -> None:
    sink = InMemoryAuditSink()
    _install(sink)
    with pytest.raises(ConfigurationError):
        override_action("desk.act", audit_completion="always")  # type: ignore[arg-type]

    _call(act, n=1)

    assert [record.kind for record in sink.records] == ["decision"]


@pytest.mark.parametrize("value", ["off", "failures", "all"])
def test_it_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_COMPLETION", value)

    assert Settings().audit_completion == value
    assert configure().audit_completion == value


def test_a_value_the_environment_misspells_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_COMPLETION", "All")

    with pytest.raises(ConfigurationError, match="audit_completion"):
        configure()


# --- independent of what the decision record keeps ---------------------------------------


def test_exceptions_with_failures_is_a_log_of_refusals_and_failed_calls() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_scope="exceptions", audit_completion="failures")

    _call(act, n=1)
    _call(act, n=2)
    with pytest.raises(AuthzDenied):
        _call(closed)
    with pytest.raises(Declined):
        _call(fail, q="x")
    _call(other, n=3)

    refusal, failure = sink.records
    assert (refusal.kind, refusal.outcome) == ("decision", "denied")
    assert (failure.kind, failure.outcome) == ("completion", "raised")
    assert failure.action == 'Action::"desk.fail"'
    # The clean allows are admitted where they always are: on the next record to land.
    assert refusal.skipped_since_last_write == 2
    assert failure.skipped_since_last_write == 1
    assert verify_chain(sink.records, whole=True).ok is True


def test_a_scope_of_none_leaves_out_the_decision_and_not_the_completion() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_scope="none", audit_completion="all")

    _call(act, n=1)

    (completion,) = sink.records
    assert (completion.kind, completion.outcome) == ("completion", "completed")
    assert completion.skipped_since_last_write == 1


# --- the chain, the window and the sinks -------------------------------------------------


def _a_mixed_run() -> None:
    _call(act, n=1)
    with pytest.raises(Declined):
        _call(fail, q=ARGUMENT_SECRET)
    with pytest.raises(AuthzDenied):
        _call(closed)
    _call(other, n=2)


EXPECTED_RUN = [
    ("decision", "allowed"),
    ("completion", "completed"),
    ("decision", "allowed"),
    ("completion", "raised"),
    ("decision", "denied"),
    ("decision", "allowed"),
    ("completion", "completed"),
]


def test_completion_records_chain_with_every_other_kind_in_memory() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    _a_mixed_run()

    assert [(record.kind, record.outcome) for record in sink.records] == EXPECTED_RUN
    assert verify_chain(sink.records, whole=True).ok is True
    assert list(sink.query(AuditWindow())) == list(sink.records)


def test_completion_records_survive_a_round_trip_through_a_jsonl_log(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        _install(sink, audit_completion="all")
        _a_mixed_run()

    with JsonlAuditSink(path) as sink:
        records = list(sink.query(AuditWindow()))
        verdict = sink.verify()

    assert verdict.ok is True
    assert [(record.kind, record.outcome) for record in records] == EXPECTED_RUN
    raised = records[3]
    assert raised.error_type == f"{__name__}.Declined"
    assert isinstance(raised.duration_ms, int)
    assert raised.verify() is True
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert ["error_type" in line for line in lines] == [
        outcome == "raised" for _, outcome in EXPECTED_RUN
    ]
    assert ["duration_ms" in line for line in lines] == [
        kind == "completion" for kind, _ in EXPECTED_RUN
    ]
    assert ARGUMENT_SECRET not in json.dumps(lines[3])


def test_completion_records_survive_a_round_trip_through_a_sqlite_log(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    with SqliteAuditSink(path) as sink:
        _install(sink, audit_completion="all")
        _a_mixed_run()

    with SqliteAuditSink(path) as sink:
        records = list(sink.query(AuditWindow()))
        verdict = sink.verify()
        allowed = list(sink.query(AuditWindow(decision="allow")))
        decisions = list(sink.query(AuditWindow(kind="decision")))

    assert verdict.ok is True
    assert [(record.kind, record.outcome) for record in records] == EXPECTED_RUN
    assert records[3].error_type == f"{__name__}.Declined"
    assert isinstance(records[1].duration_ms, int)
    assert all(record.verify() for record in records)
    assert len(allowed) == 6
    assert [record.kind for record in decisions] == ["decision"] * 4


def test_a_window_selects_and_excludes_completion_records_like_any_other() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="all")

    _a_mixed_run()

    decision, completion = sink.records[0], sink.records[1]
    assert AuditWindow().matches(completion) is True
    assert AuditWindow(action="desk.act").matches(completion) is True
    assert AuditWindow(action="desk.other").matches(completion) is False
    assert AuditWindow(principal='User::"alice"', decision="allow").matches(completion) is True
    assert AuditWindow(decision="deny").matches(completion) is False
    assert AuditWindow(kind="decision").matches(completion) is False
    assert AuditWindow(kind="decision").matches(decision) is True
    assert AuditWindow(kind="mutation").matches(completion) is False


@pytest.mark.parametrize(
    "forged",
    [
        {"outcome": "completed", "error_type": None, "reason": None},
        {"error_type": None},
        {"error_type": "ValueError"},
        {"duration_ms": None},
        {"duration_ms": 0},
        {"kind": "decision"},
    ],
)
def test_editing_a_completion_record_breaks_its_hash(forged: dict[str, object]) -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_completion="failures")
    with pytest.raises(Declined):
        _call(fail, q="x")
    decision, completion = sink.records
    if forged.get("duration_ms") == completion.duration_ms:
        forged = {"duration_ms": 1}

    edited = completion.model_copy(update=forged)

    assert completion.verify() is True
    assert edited.verify() is False
    assert verify_chain([decision, edited], whole=True).ok is False


def test_adding_a_completion_field_to_a_decision_record_breaks_its_hash() -> None:
    sink = InMemoryAuditSink()
    _install(sink)
    _call(act, n=1)
    (decision,) = sink.records

    assert decision.model_copy(update={"duration_ms": 0}).verify() is False
    assert decision.model_copy(update={"error_type": "ValueError"}).verify() is False
