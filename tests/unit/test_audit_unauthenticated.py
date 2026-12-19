"""A call refused for having no principal can be put on the record, and only on request.

Without the setting such a refusal leaves nothing in the trail: it happens before there is
anybody to decide for. With it, one record is written per refused call — and because an
anonymous caller chooses how many calls to make and what to send with them, the record is
built from what the *application* declared and from nothing the caller supplied.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from freezegun import freeze_time

from sentrykit.audit import (
    UNAUTHENTICATED_PRINCIPAL,
    AuditTrail,
    AuthzAuditRecord,
    canonical_json,
    verify_chain,
)
from sentrykit.cedar import EntityRef
from sentrykit.config import Settings, override_action
from sentrykit.context import (
    Principal,
    boundary_channel,
    clear_context,
    current_environment,
    current_principal,
    mark_boundary,
    principal_context,
)
from sentrykit.decorator import protect
from sentrykit.engine import Governor, set_governor
from sentrykit.errors import AuditUnavailable, NoContext
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow, PolicyBundle
from sentrykit.stores.memory import InMemoryAuditSink
from sentrykit.testing import explain

POLICIES = '@id("anyone") permit (principal, action, resource);'

SECRET = "sk-live-4f9a-do-not-log"
HUGE = "A" * 200_000

RESOLVER_CALLS: list[object] = []


@protect(action="desk.act")
def act(n: int = 0, q: str = "") -> dict[str, object]:
    return {"n": n}


@protect(action="desk.other")
def other(n: int = 0) -> dict[str, object]:
    return {"n": n}


@protect(action="desk.read", resource='Ledger::"main"')
def read(n: int = 0) -> dict[str, object]:
    return {"n": n}


def _named(arguments: object) -> EntityRef:
    RESOLVER_CALLS.append(arguments)
    return EntityRef("Order", "17")


@protect(action="desk.order", resource=_named)
def order(order_id: str = "") -> dict[str, object]:
    return {"order_id": order_id}


@protect(action="desk.wait")
async def wait(n: int = 0) -> dict[str, object]:
    return {"n": n}


class DownSink:
    """A sink that refuses every record."""

    name = "down"

    def write(self, record: AuthzAuditRecord) -> None:
        raise AuditUnavailable(self.name, "disk full")

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        return iter(())


def _install(sink: object, **settings: object) -> Governor:
    bundle = PolicyBundle.from_text(POLICIES)
    base = Settings(**settings)  # type: ignore[arg-type]
    governor = Governor(
        bundle.engine(),
        base,
        bundle=bundle,
        audit=AuditTrail(sink, masker=Masker.from_settings(base)),  # type: ignore[arg-type]
    )
    set_governor(governor)
    return governor


def _refused(fn: object, *args: object, **kwargs: object) -> NoContext:
    with pytest.raises(NoContext) as caught:
        fn(*args, **kwargs)  # type: ignore[operator]
    return caught.value


# --- off by default ----------------------------------------------------------------------


def test_a_call_with_no_principal_writes_nothing_by_default() -> None:
    sink = InMemoryAuditSink()
    _install(sink)

    _refused(act, n=1)

    assert sink.records == ()


# --- on ----------------------------------------------------------------------------------


def test_a_call_with_no_principal_writes_exactly_one_record_when_asked_to() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    _refused(act, n=1)

    (record,) = sink.records
    assert record.kind == "decision"
    assert record.decision == "deny"
    assert record.outcome == "unauthenticated"
    assert record.action == 'Action::"desk.act"'
    assert record.resource == 'Resource::"desk.act"'
    assert record.callable_name.endswith(".act")
    assert record.channel == "internal"
    assert record.verify() is True


def test_the_record_names_a_sentinel_principal_that_is_no_real_user() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    _refused(act)
    with principal_context(Principal(id="anonymous")):
        act(n=1)

    anonymous, named = sink.records
    assert UNAUTHENTICATED_PRINCIPAL == 'Unauthenticated::"anonymous"'
    assert anonymous.principal.model_dump() == {
        "uid": UNAUTHENTICATED_PRINCIPAL,
        "type": "Unauthenticated",
        "id": "anonymous",
        "roles": (),
        "parents": (),
        "attributes": {},
        "constraints": {},
    }
    assert named.principal.uid == 'User::"anonymous"'
    assert named.outcome == "allowed"
    matched = list(sink.query(AuditWindow(principal=UNAUTHENTICATED_PRINCIPAL)))
    assert matched == [anonymous]


def test_the_record_holds_no_arguments_and_no_context_of_the_callers() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    _refused(act, 7, q=SECRET)

    (record,) = sink.records
    assert record.proposed == {}
    assert record.processed == {}
    assert record.rejected == ()
    assert record.defaults_applied == {}
    assert record.environment == {}
    assert record.obligations == ()
    assert record.determining_policies == ()
    assert record.provenance == ()
    assert record.masked == {}
    assert SECRET not in json.dumps(record.model_dump(mode="json"))


def test_nothing_an_anonymous_caller_sends_changes_the_size_of_the_record() -> None:
    small_sink, large_sink = InMemoryAuditSink(), InMemoryAuditSink()

    with freeze_time(datetime(2026, 8, 18, 12, 0, tzinfo=UTC)):
        _install(small_sink, audit_unauthenticated=True)
        _refused(act)
        _install(large_sink, audit_unauthenticated=True)
        _refused(act, n=HUGE, q=[SECRET] * 5_000)

    (small,) = small_sink.records
    (large,) = large_sink.records
    assert len(canonical_json(large.payload())) == len(canonical_json(small.payload()))
    assert len(large.model_dump_json()) == len(small.model_dump_json())
    assert set(large.payload()) == set(small.payload())
    written = large.model_dump_json()
    assert SECRET not in written
    assert "AAAA" not in written


def test_arguments_that_do_not_even_fit_the_signature_leave_the_same_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    _refused(act, 1, 2, 3, 4, nonsense=SECRET)

    (record,) = sink.records
    assert record.outcome == "unauthenticated"
    assert SECRET not in record.model_dump_json()
    assert "nonsense" not in record.model_dump_json()


def test_the_caller_is_refused_exactly_as_before() -> None:
    sink = InMemoryAuditSink()
    _install(sink)
    before = _refused(act, n=1)
    _install(sink, audit_unauthenticated=True)

    after = _refused(act, n=1)

    assert type(after) is type(before)
    assert str(after) == str(before)
    assert after.action == before.action == 'Action::"desk.act"'
    assert after.audit_failure is None


def test_the_reason_on_the_record_is_the_refusal_the_caller_got() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    refusal = _refused(act, q=SECRET)

    (record,) = sink.records
    assert record.reason == str(refusal)


# --- the channel is the boundary's, never the caller's -----------------------------------


def test_the_channel_is_the_one_a_boundary_reported_when_it_found_no_principal() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    mark_boundary("agent")
    _refused(act)
    clear_context()
    _refused(act)

    over_agent, in_process = sink.records
    assert over_agent.channel == "agent"
    assert in_process.channel == "internal"


def test_a_boundary_that_found_no_principal_establishes_nothing_a_decision_reads() -> None:
    mark_boundary("http")

    assert boundary_channel() == "http"
    assert current_principal() is None
    assert dict(current_environment()) == {}


# --- the resource is what the application declared ---------------------------------------


def test_a_declared_resource_is_recorded_as_declared() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    _refused(read)

    (record,) = sink.records
    assert record.action == 'Action::"desk.read"'
    assert record.resource == 'Ledger::"main"'


def test_a_resource_resolver_is_never_run_on_what_an_anonymous_caller_sent() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)
    RESOLVER_CALLS.clear()

    _refused(order, order_id=SECRET)

    (record,) = sink.records
    assert RESOLVER_CALLS == []
    assert record.resource == ""
    assert record.action == 'Action::"desk.order"'
    assert SECRET not in record.model_dump_json()


# --- a failing sink changes nothing the caller sees --------------------------------------


@pytest.mark.parametrize("fail_mode", ["closed", "open"])
def test_a_failing_sink_does_not_replace_the_refusal(fail_mode: str) -> None:
    _install(DownSink(), audit_unauthenticated=True, fail_mode=fail_mode)

    refusal = _refused(act, n=1)

    assert isinstance(refusal, NoContext)
    assert isinstance(refusal.audit_failure, AuditUnavailable)


def test_a_record_the_sink_refused_is_admitted_by_the_next_one_that_lands() -> None:
    class Flaky(InMemoryAuditSink):
        down = True

        def write(self, record: AuthzAuditRecord) -> None:
            if self.down:
                raise AuditUnavailable(self.name, "disk full")
            super().write(record)

    sink = Flaky()
    _install(sink, audit_unauthenticated=True)

    _refused(act)
    sink.down = False
    _refused(act)

    (record,) = sink.records
    assert record.dropped_since_last_write == 1


def test_a_masking_key_that_is_not_configured_cannot_stop_the_record() -> None:
    # Nothing in the record is masked, so the default ``hmac`` strategy is never asked for a
    # key it does not have.
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True, mask_default="hmac")

    _refused(act, q=SECRET)

    assert len(sink.records) == 1


# --- it answers to the action's own settings ---------------------------------------------


def test_it_is_switched_on_for_one_action_and_stays_off_for_the_rest() -> None:
    sink = InMemoryAuditSink()
    _install(sink)
    override_action("desk.act", audit_unauthenticated=True)

    _refused(other)
    _refused(act)

    (record,) = sink.records
    assert record.action == 'Action::"desk.act"'


def test_a_scope_of_none_suppresses_it_and_counts_it() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)
    override_action("desk.act", audit_scope="none")

    _refused(act)
    _refused(act)
    assert sink.records == ()

    _refused(other)

    (record,) = sink.records
    assert record.action == 'Action::"desk.other"'
    assert record.skipped_since_last_write == 2


def test_it_is_written_under_exceptions_because_it_is_a_refusal() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True, audit_scope="exceptions")

    _refused(act)

    (record,) = sink.records
    assert record.outcome == "unauthenticated"


def test_it_is_already_as_small_as_a_compact_record_and_is_not_labelled_one() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True, audit_detail="compact")

    _refused(act)

    (record,) = sink.records
    assert record.detail == "full"
    assert "detail" not in record.payload()


# --- every way a protected call is made --------------------------------------------------


def test_an_async_callable_is_recorded_the_same_way() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    with pytest.raises(NoContext):
        asyncio.run(wait(n=1))  # type: ignore[arg-type]

    (record,) = sink.records
    assert record.outcome == "unauthenticated"
    assert record.action == 'Action::"desk.wait"'


def test_a_governor_pinned_to_the_callable_is_the_one_that_records() -> None:
    pinned_sink, default_sink = InMemoryAuditSink(), InMemoryAuditSink()
    pinned = _install(pinned_sink, audit_unauthenticated=True)

    @protect(action="desk.pinned", governor=pinned)
    def pinned_call(n: int = 0) -> dict[str, object]:
        return {"n": n}

    _install(default_sink, audit_unauthenticated=True)

    _refused(pinned_call)

    assert len(pinned_sink.records) == 1
    assert default_sink.records == ()


def test_with_no_governor_installed_the_call_is_still_refused_for_having_no_principal() -> None:
    set_governor(None)

    refusal = _refused(act)

    assert isinstance(refusal, NoContext)
    assert refusal.audit_failure is None


def test_a_governor_with_no_sink_writes_nothing_and_refuses_as_before() -> None:
    bundle = PolicyBundle.from_text(POLICIES)
    trail = AuditTrail(None)
    set_governor(
        Governor(bundle.engine(), Settings(audit_unauthenticated=True), bundle=bundle, audit=trail)
    )

    refusal = _refused(act)

    assert refusal.audit_failure is None


def test_asking_why_a_call_would_be_refused_writes_no_record() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    explanation = explain(act, n=1)

    assert explanation.allowed is False
    assert explanation.error == "NoContext"
    assert sink.records == ()


def test_unauthenticated_records_chain_with_every_other_kind() -> None:
    sink = InMemoryAuditSink()
    _install(sink, audit_unauthenticated=True)

    _refused(act)
    with principal_context(Principal(id="alice")):
        act(n=1)
    _refused(read)

    assert [record.outcome for record in sink.records] == [
        "unauthenticated",
        "allowed",
        "unauthenticated",
    ]
    assert verify_chain(sink.records, whole=True).ok is True
