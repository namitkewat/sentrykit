"""A sink may refuse a position another writer took, and the trail chains the record again.

A log shared by several writers has one chain. A sink over a file keeps it with a lock; a sink
over a store that has no lock keeps it by refusing the second record offered for a position,
with :class:`~sentrykit.errors.AuditConflict`. What the trail owes in return is tested here,
over a small sink that does exactly that:

* the record is chained again on the tail the sink reports, and lands there;
* the counts it carries are the ones it would have carried had it landed first time;
* a conflict that a later attempt resolved is not a lost record;
* past a bound, or with no tail to chain on, the conflict is the failed write it also is.

Nothing here sleeps: the pause between attempts is replaced by a counter.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from uuid import uuid4

import pytest

import sentrykit
from sentrykit import audit
from sentrykit.audit import GENESIS_HASH, AuditTrail, AuthzAuditRecord, verify_chain
from sentrykit.cedar import CedarDecision, EntityRef
from sentrykit.context import Invocation, Principal
from sentrykit.errors import AuditConflict, AuditUnavailable, SentrykitError
from sentrykit.masking import Masker
from sentrykit.stores.base import AuditWindow

pytestmark = pytest.mark.unit

ALICE = Principal(id="alice", roles=("support",))
SEARCH = EntityRef("Action", "tool.search")
ORDERS = EntityRef("Tool", "orders")


class Log:
    """One audit log that several handles write to, and a count of what was tried."""

    def __init__(self) -> None:
        self.records: list[AuthzAuditRecord] = []
        self.attempts = 0
        self.lock = threading.Lock()


class Handle:
    """A sink that cannot be held: a record for a position the log already has is refused."""

    name = "refusing"

    def __init__(self, log: Log | None = None) -> None:
        self.log = log if log is not None else Log()

    def write(self, record: AuthzAuditRecord) -> None:
        with self.log.lock:
            self.log.attempts += 1
            if record.sequence != len(self.log.records):
                raise AuditConflict(self.name)
            self.log.records.append(record)

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        with self.log.lock:
            return iter([record for record in self.log.records if window.matches(record)])

    def tail_hash(self) -> str:
        with self.log.lock:
            return self.log.records[-1].record_hash if self.log.records else GENESIS_HASH

    def tail_sequence(self) -> int:
        with self.log.lock:
            return len(self.log.records) - 1


class Starved(Handle):
    """A handle whose every record loses its position to another writer, until told otherwise.

    While ``starving`` is set, each record offered is refused and somebody else's record
    lands where it was going, so the tail this handle reports keeps moving and the writer
    never gets a turn.
    """

    def __init__(self, log: Log | None = None) -> None:
        super().__init__(log)
        self.starving = True

    def write(self, record: AuthzAuditRecord) -> None:
        if not self.starving:
            super().write(record)
            return
        with self.log.lock:
            self.log.attempts += 1
            last = self.log.records[-1].record_hash if self.log.records else GENESIS_HASH
            other = record.model_copy(update={"record_id": uuid4().hex})
            self.log.records.append(other.chained(prev_hash=last, sequence=len(self.log.records)))
        raise AuditConflict(self.name)


class TakenWithNoTail(Handle):
    """Refuses a taken position and reports no tail at all."""

    tail_hash = tail_sequence = None  # type: ignore[assignment]


class TakenWithAStaleTail(Handle):
    """Refuses a taken position, and reports the tail as it was when the handle was opened."""

    def __init__(self, log: Log | None = None) -> None:
        super().__init__(log)
        self.opened_at = (Handle.tail_hash(self), Handle.tail_sequence(self))

    def tail_hash(self) -> str:
        return self.opened_at[0]

    def tail_sequence(self) -> int:
        return self.opened_at[1]


REAL_PAUSE = audit._pause_before_rechaining
"""The pause as shipped, kept before the fixture below replaces it."""


@pytest.fixture(autouse=True)
def pauses(monkeypatch: pytest.MonkeyPatch) -> list[None]:
    """Replace the pause before a record is chained again with a count of how often it ran."""
    taken: list[None] = []
    monkeypatch.setattr(audit, "_pause_before_rechaining", lambda: taken.append(None))
    return taken


def trail(sink: object, *, strict: bool = True) -> AuditTrail:
    return AuditTrail(sink, masker=Masker(key=b"conflict-tests"), strict=strict)  # type: ignore[arg-type]


def write(through: AuditTrail, label: str = "x") -> AuthzAuditRecord:
    record = through.record_unauthenticated(
        action=str(SEARCH), resource=str(ORDERS), callable_name=f"tests.{label}"
    )
    assert record is not None
    return record


def invocation(position: int = 0) -> Invocation:
    return Invocation(
        id=f"inv-{position}",
        principal=ALICE,
        action=SEARCH,
        resource=ORDERS,
        callable_name="tests.search",
    )


# --- the error ----------------------------------------------------------------------------


def test_a_conflict_is_an_unavailable_sink_to_anything_that_does_not_know_it() -> None:
    conflict = AuditConflict("s3")

    assert isinstance(conflict, AuditUnavailable)
    assert isinstance(conflict, SentrykitError)
    assert conflict.sink == "s3"
    assert "already taken the position" in conflict.reason
    assert str(conflict).startswith("audit sink 's3' could not accept the record: ")
    assert AuditConflict("s3", "record 7 is there").reason == "record 7 is there"


def test_the_error_is_importable_from_the_top_level_beside_the_one_it_extends() -> None:
    assert sentrykit.AuditConflict is AuditConflict
    assert {"AuditConflict", "AuditUnavailable"} <= set(sentrykit.__all__)


# --- a conflict that is resolved ----------------------------------------------------------


def test_a_refused_record_is_chained_again_on_the_new_tail_and_lands(pauses: list[None]) -> None:
    log = Log()
    ours, theirs = trail(Handle(log)), trail(Handle(log))
    first = write(theirs, "theirs")

    landed = write(ours, "ours")

    assert (landed.sequence, landed.prev_hash) == (1, first.record_hash)
    assert landed.verify()
    assert [record.record_id for record in log.records] == [first.record_id, landed.record_id]
    assert log.records[1] == landed, "the record returned is the one that was written"
    # One write for the other trail's record; for ours, the one refused and the one that landed.
    assert log.attempts == 3
    assert len(pauses) == 1
    assert verify_chain(log.records, whole=True).ok


def test_a_trail_follows_as_many_other_records_as_were_written_meanwhile() -> None:
    log = Log()
    ours, theirs = trail(Handle(log)), trail(Handle(log))
    for index in range(5):
        write(theirs, f"theirs-{index}")

    landed = write(ours)

    # One look at the tail was enough: the trail does not walk the five one at a time.
    assert landed.sequence == 5
    assert log.attempts == 5 + 2
    assert verify_chain(log.records, whole=True).ok


def test_a_resolved_conflict_is_not_a_dropped_record() -> None:
    log = Log()
    ours, theirs = trail(Handle(log)), trail(Handle(log))
    write(theirs)

    landed = write(ours)
    following = write(ours)

    assert landed.dropped_since_last_write == 0
    assert following.dropped_since_last_write == 0
    assert (following.sequence, following.prev_hash) == (2, landed.record_hash)


def test_the_counts_ride_on_the_record_that_finally_lands_and_only_on_it() -> None:
    log = Log()
    ours, theirs = trail(Handle(log), strict=False), trail(Handle(log))
    # Two decisions this trail leaves out, and one record its limit turns away.
    ours.record_unauthenticated(action=str(SEARCH), scope="none")
    ours.record_unauthenticated(action=str(SEARCH), scope="none")
    admitted = ours.record_unauthenticated(action=str(SEARCH), limit=1)
    assert admitted is not None and admitted.skipped_since_last_write == 2
    assert ours.record_unauthenticated(action=str(SEARCH), limit=1) is None
    ours.record_unauthenticated(action=str(SEARCH), scope="none")
    write(theirs)

    landed = write(ours)

    assert landed.sequence == 2
    assert (landed.skipped_since_last_write, landed.limited_since_last_write) == (1, 1)
    assert landed.verify(), "the counts are inside the hash of the record as it was re-chained"
    following = write(ours)
    assert (following.skipped_since_last_write, following.limited_since_last_write) == (0, 0)
    assert verify_chain(log.records, whole=True).ok


def test_a_loss_before_the_conflict_is_still_reported_by_the_record_that_lands() -> None:
    log = Log()
    down = [True]

    class Flaky(Handle):
        def write(self, record: AuthzAuditRecord) -> None:
            if down[0]:
                raise AuditUnavailable(self.name, "the store is unreachable")
            super().write(record)

    ours, theirs = trail(Flaky(log), strict=False), trail(Handle(log))
    lost = write(ours)
    assert lost.sequence == 0 and log.records == []
    down[0] = False
    write(theirs)

    landed = write(ours)

    assert (landed.sequence, landed.dropped_since_last_write) == (1, 1)
    assert write(ours).dropped_since_last_write == 0


def test_a_decision_record_is_chained_again_like_any_other() -> None:
    log = Log()
    ours, theirs = trail(Handle(log)), trail(Handle(log))
    write(theirs)

    landed = ours.record(
        audit.build_facts(
            invocation=invocation(),
            decision=CedarDecision(allowed=True, decision="allow", policy_set_hash="ab" * 32),
            outcome="allowed",
            allowed=True,
        )
    )

    assert landed is not None and landed.sequence == 1
    assert log.records[1].invocation_id == "inv-0"
    assert verify_chain(log.records, whole=True).ok


# --- a conflict that is not ---------------------------------------------------------------


def test_past_the_bound_a_strict_trail_raises_and_counts_the_record_as_lost(
    pauses: list[None],
) -> None:
    sink = Starved()
    strict = trail(sink)

    with pytest.raises(AuditConflict) as refused:
        write(strict)

    assert isinstance(refused.value, AuditUnavailable)
    # The first write, and one more for each time the record was chained again.
    assert sink.log.attempts == 1 + audit._CONFLICT_RETRIES
    assert len(pauses) == audit._CONFLICT_RETRIES
    # The record that was lost is admitted by the next one to land.
    sink.starving = False
    landed = write(strict)
    assert landed.dropped_since_last_write == 1
    assert landed.sequence == len(sink.log.records) - 1
    assert verify_chain(sink.log.records, whole=True).ok


def test_past_the_bound_a_lenient_trail_returns_the_record_and_carries_the_loss() -> None:
    sink = Starved()
    lenient = trail(sink, strict=False)

    unwritten = write(lenient)

    assert unwritten.record_id not in {record.record_id for record in sink.log.records}
    assert sink.log.attempts == 1 + audit._CONFLICT_RETRIES
    sink.starving = False
    assert write(lenient).dropped_since_last_write == 1


def test_a_completion_record_never_raises_over_a_conflict_it_could_not_resolve() -> None:
    sink = Starved()
    strict = trail(sink)

    record = strict.record_completion(invocation(), duration_ms=3)

    assert record is not None and record.kind == "completion"
    assert sink.log.attempts == 1 + audit._CONFLICT_RETRIES


@pytest.mark.parametrize("strict", [True, False])
def test_a_sink_that_reports_no_tail_leaves_nothing_to_chain_on(
    strict: bool, pauses: list[None]
) -> None:
    log = Log()
    theirs = trail(Handle(log))
    write(theirs)
    ours = trail(TakenWithNoTail(log), strict=strict)

    if strict:
        with pytest.raises(AuditConflict):
            write(ours)
    else:
        assert write(ours).sequence == 0
    # Offered once and not again: the same record at the same place would be refused the same.
    assert log.attempts == 2
    assert len(log.records) == 1
    assert len(pauses) == 1


def test_a_tail_that_has_not_moved_past_the_trail_is_not_chained_on() -> None:
    log = Log()
    stale = TakenWithAStaleTail(log)
    ours = trail(stale, strict=False)
    write(trail(Handle(log)))

    unwritten = write(ours)

    assert unwritten.sequence == 0
    assert log.attempts == 2
    # Still counted as a loss, and still reported once the sink says where the log ends.
    stale.opened_at = (Handle.tail_hash(stale), Handle.tail_sequence(stale))
    landed = write(ours)
    assert (landed.sequence, landed.dropped_since_last_write) == (1, 1)


def test_a_failure_while_reading_the_new_tail_is_a_failed_write() -> None:
    log = Log()

    class CannotSay(Handle):
        def tail_hash(self) -> str:
            if self.log.records:
                raise AuditUnavailable(self.name, "the listing timed out")
            return GENESIS_HASH

    ours = trail(CannotSay(log))
    write(trail(Handle(log)))

    with pytest.raises(AuditUnavailable, match="the listing timed out"):
        write(ours)

    assert log.attempts == 2


# --- two writers --------------------------------------------------------------------------


def test_two_trails_taking_turns_over_two_handles_write_one_chain() -> None:
    log = Log()
    trails = (trail(Handle(log)), trail(Handle(log)))
    written = [write(trails[turn], f"turn-{turn}").record_id for turn in (0, 1, 1, 0, 1, 0, 0, 1)]

    assert [record.record_id for record in log.records] == written
    assert [record.sequence for record in log.records] == list(range(8))
    assert verify_chain(log.records, whole=True).ok


def test_trails_writing_at_once_from_threads_write_one_chain_with_every_record() -> None:
    log = Log()
    trails = (trail(Handle(log)), trail(Handle(log)), trail(Handle(log)))
    written: list[str] = []
    failures: list[BaseException] = []
    start = threading.Barrier(6)

    def work(through: AuditTrail, label: str) -> Callable[[], None]:
        def run() -> None:
            try:
                start.wait(timeout=30)
                for index in range(10):
                    written.append(write(through, f"{label}-{index}").record_id)
            except BaseException as raised:
                failures.append(raised)

        return run

    threads = [
        threading.Thread(target=work(trails[index % 3], f"thread-{index}")) for index in range(6)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert failures == []
    assert sorted(record.record_id for record in log.records) == sorted(written)
    assert len(log.records) == 60
    assert verify_chain(log.records, whole=True).ok


# --- the pause ----------------------------------------------------------------------------


def test_the_pause_between_attempts_is_a_few_milliseconds_and_not_the_same_each_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    slept: list[float] = []
    monkeypatch.setattr(time, "sleep", slept.append)

    for _ in range(50):
        REAL_PAUSE()

    assert all(0 <= seconds <= audit._CONFLICT_PAUSE for seconds in slept)
    assert audit._CONFLICT_PAUSE <= 0.01
    assert len(set(slept)) > 1
