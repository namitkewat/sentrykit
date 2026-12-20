"""What the object-store audit sink does that the conformance kit cannot ask about.

The kit holds :class:`ObjectAuditSink` to what every sink owes. These are the things only
this sink has: the names it gives records, how it finds the end of a log it has never seen
and of one it has, how many requests each of those costs, what it makes of a write whose
answer was lost, and what it says when the store fails or holds something that is not a
record. Every sink here is written to through an :class:`~sentrykit.audit.AuditTrail`, as a
sink always is.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from sentrykit import audit
from sentrykit.audit import GENESIS_HASH, AuditTrail, AuthzAuditRecord, verify_chain
from sentrykit.errors import AuditConflict, AuditUnavailable, ConfigurationError
from sentrykit.masking import Masker
from sentrykit.remote.objectstore import (
    SEGMENT_SIZE,
    InMemoryObjectStore,
    ObjectAuditSink,
    ObjectStore,
    ObjectStoreError,
    StoredObject,
    decode_record,
    encode_record,
)
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.jsonl import JsonlAuditSink

pytestmark = pytest.mark.unit


class Recording:
    """An object store that notes every request made of it, and can be told to fail one."""

    def __init__(self, inner: ObjectStore | None = None) -> None:
        self.inner: ObjectStore = inner if inner is not None else InMemoryObjectStore()
        self.requests: list[str] = []
        self.failing: set[str] = set()

    def _note(self, operation: str, name: str) -> None:
        self.requests.append(operation)
        if operation in self.failing:
            raise ObjectStoreError(operation, name, "the connection was reset")

    def taken(self) -> list[str]:
        """The requests made since this was last asked, oldest first."""
        made, self.requests = self.requests, []
        return made

    def read(self, name: str) -> StoredObject | None:
        self._note("read", name)
        return self.inner.read(name)

    def write_if_absent(self, name: str, body: bytes) -> bool:
        self._note("write_if_absent", name)
        return self.inner.write_if_absent(name, body)

    def write_if_unchanged(self, name: str, body: bytes, version: str) -> bool:
        self._note("write_if_unchanged", name)
        return self.inner.write_if_unchanged(name, body, version)

    def list_names(self, prefix: str, *, after: str | None = None) -> Iterator[str]:
        self._note("list_names", prefix)
        return self.inner.list_names(prefix, after=after)

    def list_prefixes(self, prefix: str) -> Iterator[str]:
        self._note("list_prefixes", prefix)
        return self.inner.list_prefixes(prefix)


class Spy:
    """A sink that passes everything to another and keeps what that one raised."""

    def __init__(self, inner: ObjectAuditSink) -> None:
        self.inner = inner
        self.raised: list[Exception] = []
        self.name = inner.name

    def write(self, record: AuthzAuditRecord) -> None:
        try:
            self.inner.write(record)
        except Exception as raised:
            self.raised.append(raised)
            raise

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        return self.inner.query(window)

    def tail_hash(self) -> str:
        return self.inner.tail_hash()

    def tail_sequence(self) -> int:
        return self.inner.tail_sequence()


@pytest.fixture(autouse=True)
def no_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit, "_pause_before_rechaining", lambda: None)


def trail(sink: object, *, strict: bool = True) -> AuditTrail:
    return AuditTrail(sink, masker=Masker(key=b"object-sink-tests"), strict=strict)  # type: ignore[arg-type]


def write(through: AuditTrail, count: int = 1, label: str = "x") -> list[AuthzAuditRecord]:
    written = []
    for index in range(count):
        record = through.record_unauthenticated(
            action='Action::"tool.search"',
            resource='Tool::"orders"',
            callable_name=f"tests.{label}",
            reason=f"{label} {index}",
        )
        assert record is not None
        written.append(record)
    return written


def read(sink: ObjectAuditSink, **window: object) -> list[AuthzAuditRecord]:
    return list(sink.query(AuditWindow(**window)))  # type: ignore[arg-type]


def names(store: ObjectStore) -> list[str]:
    return list(store.list_names(""))


# --- names --------------------------------------------------------------------------------


def test_a_record_is_one_object_named_by_its_sequence_number_a_thousand_to_a_prefix() -> None:
    store = InMemoryObjectStore()
    write(trail(ObjectAuditSink(store)), 3)

    assert SEGMENT_SIZE == 1000
    assert names(store) == [
        "audit/000000000000/000000000000.json",
        "audit/000000000000/000000000001.json",
        "audit/000000000000/000000000002.json",
    ]


def test_the_prefix_changes_with_the_sequence_number_and_nothing_else() -> None:
    store = InMemoryObjectStore()
    sink = ObjectAuditSink(store, prefix="/logs/audit", segment_size=2)
    write(trail(sink), 5)

    assert sink.prefix == "logs/audit/"
    assert names(store) == [
        "logs/audit/000000000000/000000000000.json",
        "logs/audit/000000000000/000000000001.json",
        "logs/audit/000000000001/000000000002.json",
        "logs/audit/000000000001/000000000003.json",
        "logs/audit/000000000002/000000000004.json",
    ]
    assert [record.sequence for record in read(sink)] == [0, 1, 2, 3, 4]


@pytest.mark.parametrize("size", [0, -1, True, 2.5, "3"])
def test_a_segment_size_that_is_not_a_positive_whole_number_is_refused(size: object) -> None:
    with pytest.raises(ConfigurationError, match="segment size of one or more"):
        ObjectAuditSink(InMemoryObjectStore(), segment_size=size)  # type: ignore[arg-type]


def test_an_object_holds_exactly_the_line_the_jsonl_sink_writes(tmp_path: Path) -> None:
    # One stored form for a record, whichever sink holds it. The JSONL sink is the reference:
    # the same records go through a trail into a file, and each object's bytes are compared
    # with the line. The log includes text outside the basic plane and a lone surrogate,
    # which UTF-8 cannot encode and both sinks write as its escape.
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as file_sink:
        through = trail(file_sink)
        written = write(through, 2)
        awkward = through.record_unauthenticated(
            action='Action::"tool.search"',
            reason="naïve \U0001d11e and a lone surrogate \udc80 here",
        )
        assert awkward is not None
        written.append(awkward)
    lines = path.read_bytes().splitlines()

    assert [encode_record(record) for record in written] == lines
    assert rb"\udc80" in lines[2], "the surrogate is written as its escape, in both"
    for record, line in zip(written[:2], lines[:2], strict=True):
        assert decode_record(line) == record
        assert decode_record(encode_record(record)).verify()

    store = InMemoryObjectStore()
    mirrored = trail(ObjectAuditSink(store))
    again = write(mirrored, 1)
    stored = store.read("audit/000000000000/000000000000.json")
    assert stored is not None and stored.body == encode_record(again[0])


# --- finding the end ----------------------------------------------------------------------


def test_an_empty_log_is_found_empty_in_one_request() -> None:
    store = Recording()
    sink = ObjectAuditSink(store)

    assert (sink.tail_hash(), sink.tail_sequence()) == (GENESIS_HASH, -1)

    assert store.taken() == ["list_prefixes"]


def test_a_log_never_seen_is_found_in_three_requests_whatever_its_length() -> None:
    store = Recording()
    write(trail(ObjectAuditSink(store, segment_size=3)), 8)
    store.taken()
    cold = ObjectAuditSink(store, segment_size=3)

    tail = (cold.tail_hash(), cold.tail_sequence())

    last = read(cold)[-1]
    store.taken()
    assert tail == (last.record_hash, 7)
    cold = ObjectAuditSink(store, segment_size=3)
    cold.tail_hash()
    cold.tail_sequence()
    # The prefixes, the names under the last one, the last record. Not one per record.
    assert store.taken() == ["list_prefixes", "list_names", "read"]


def test_a_trail_built_over_an_existing_log_resumes_it_for_those_three_requests() -> None:
    store = Recording()
    written = write(trail(ObjectAuditSink(store, segment_size=3)), 4)
    store.taken()

    resumed = trail(ObjectAuditSink(store, segment_size=3))

    assert store.taken() == ["list_prefixes", "list_names", "read"]
    following = write(resumed)[0]
    assert (following.sequence, following.prev_hash) == (4, written[-1].record_hash)
    assert store.taken() == ["write_if_absent"]


def test_a_sink_that_has_looked_asks_only_for_what_came_after() -> None:
    store = Recording()
    ours = ObjectAuditSink(store, segment_size=3)
    theirs = trail(ObjectAuditSink(store, segment_size=3))
    write(trail(ours), 2)
    store.taken()

    assert ours.tail_sequence() == 1
    assert store.taken() == ["list_names"], "nothing new: one listing that comes back empty"

    # Another writer adds five, crossing into two further prefixes.
    added = write(theirs, 5)
    store.taken()

    assert (ours.tail_hash(), ours.tail_sequence()) == (added[-1].record_hash, 6)
    assert store.taken() == ["list_names", "read"], "one listing past record 1, then the last"


def test_the_sequence_asked_straight_after_the_hash_is_read_from_the_same_look() -> None:
    store = Recording()
    sink = ObjectAuditSink(store)
    write(trail(sink), 2)
    store.taken()

    sink.tail_hash()
    sink.tail_sequence()
    assert store.taken() == ["list_names"]

    # Asked on its own, or twice, each is a question about now and looks for itself.
    sink.tail_sequence()
    assert store.taken() == ["list_names"]
    sink.tail_hash()
    sink.tail_hash()
    assert store.taken() == ["list_names", "list_names"]
    sink.tail_sequence()
    sink.tail_sequence()
    assert store.taken() == ["list_names"], "the first was the pair of the hash before it"


def test_a_pair_never_mixes_two_looks_when_a_writer_lands_between_them() -> None:
    store = InMemoryObjectStore()
    ours = ObjectAuditSink(store)
    theirs = trail(ObjectAuditSink(store))
    first = write(theirs)[0]

    seen_hash = ours.tail_hash()
    second = write(theirs)[0]
    seen_sequence = ours.tail_sequence()

    assert (seen_hash, seen_sequence) == (first.record_hash, 0)
    assert ours.tail_sequence() == 1, "the next question is a new look"
    # A sequence number read on its own a while ago does not become half of a later pair.
    third = write(theirs)[0]
    assert (ours.tail_hash(), ours.tail_sequence()) == (third.record_hash, 2)
    assert second.record_hash != third.record_hash


# --- what a record costs ------------------------------------------------------------------


def test_a_record_written_to_a_free_position_is_one_request() -> None:
    store = Recording()
    through = trail(ObjectAuditSink(store))
    store.taken()

    write(through, 3)

    assert store.taken() == ["write_if_absent"] * 3


def test_a_record_that_finds_its_position_taken_costs_four_requests() -> None:
    store = Recording()
    ours = Spy(ObjectAuditSink(store))
    through = trail(ours)
    first = write(trail(ObjectAuditSink(store)))[0]
    store.taken()

    landed = write(through)[0]

    assert (landed.sequence, landed.prev_hash) == (1, first.record_hash)
    assert [type(raised) for raised in ours.raised] == [AuditConflict]
    assert "already written record 0" in str(ours.raised[0])
    # The write that was refused, what is there instead, anything past it, and the write.
    assert store.taken() == ["write_if_absent", "read", "list_names", "write_if_absent"]


def test_a_record_that_fell_several_behind_costs_one_more_to_read_the_new_tail() -> None:
    store = Recording()
    through = trail(ObjectAuditSink(store, segment_size=2))
    others = write(trail(ObjectAuditSink(store, segment_size=2)), 5)
    store.taken()

    landed = write(through)[0]

    assert (landed.sequence, landed.prev_hash) == (5, others[-1].record_hash)
    assert store.taken() == ["write_if_absent", "read", "list_names", "read", "write_if_absent"]
    assert verify_chain(read(ObjectAuditSink(store, segment_size=2)), whole=True).ok


def test_reading_the_log_back_is_one_request_per_record_and_stops_at_a_limit() -> None:
    store = Recording()
    sink = ObjectAuditSink(store, segment_size=4)
    write(trail(sink), 10)
    store.taken()

    assert len(read(sink)) == 10
    assert store.taken() == ["list_names"] + ["read"] * 10

    assert [record.sequence for record in read(sink, limit=3)] == [0, 1, 2]
    assert store.taken() == ["list_names"] + ["read"] * 3

    # A window narrows what comes back, not what is read.
    assert read(sink, principal='User::"nobody"') == []
    assert store.taken() == ["list_names"] + ["read"] * 10


def test_a_query_makes_no_request_until_it_is_consumed() -> None:
    store = Recording()
    sink = ObjectAuditSink(store)
    write(trail(sink), 2)
    store.taken()

    pending = sink.query(AuditWindow())

    assert store.taken() == []
    assert next(pending).sequence == 0
    assert store.taken() == ["list_names", "read"]


# --- a write whose answer was lost --------------------------------------------------------


class AnswersNoAfterWriting(Recording):
    """Accepts a conditional write and reports it refused, once.

    What a writer sees when its request timed out after the store accepted it and the SDK
    sent it again: the second attempt finds the object the first one made.
    """

    def __init__(self) -> None:
        super().__init__()
        self.lose_next = False

    def write_if_absent(self, name: str, body: bytes) -> bool:
        written = super().write_if_absent(name, body)
        if self.lose_next and written:
            self.lose_next = False
            return False
        return written


class FailsAfterWriting(Recording):
    """Accepts a conditional write and then fails, once: the answer never arrived at all."""

    def __init__(self) -> None:
        super().__init__()
        self.lose_next = False

    def write_if_absent(self, name: str, body: bytes) -> bool:
        written = super().write_if_absent(name, body)
        if self.lose_next and written:
            self.lose_next = False
            raise ObjectStoreError("write", name, "the request timed out")
        return written


def test_a_refused_write_that_finds_its_own_record_has_succeeded() -> None:
    store = AnswersNoAfterWriting()
    ours = Spy(ObjectAuditSink(store))
    through = trail(ours)
    write(through)
    store.lose_next = True
    store.taken()

    landed = write(through)[0]

    assert ours.raised == [], "its own record under that name is not another writer's"
    assert store.taken() == ["write_if_absent", "read"]
    assert landed.sequence == 1
    log = read(ours.inner)
    assert [record.record_id for record in log].count(landed.record_id) == 1
    # And the chain goes on from it: nothing was chained a second time behind itself.
    following = write(through)[0]
    assert (following.sequence, following.prev_hash) == (2, landed.record_hash)
    assert following.dropped_since_last_write == 0
    assert verify_chain(read(ours.inner), whole=True).ok


def test_a_write_that_failed_after_it_landed_is_reported_lost_and_the_chain_still_holds() -> None:
    store = FailsAfterWriting()
    sink = ObjectAuditSink(store)
    through = trail(sink, strict=False)
    write(through)
    store.lose_next = True

    unanswered = write(through)[0]
    following = write(through)[0]

    # The store could not say whether it wrote, so the trail counts a loss. The record was
    # in fact written, and the next one finds it there, chains past it and says one was lost.
    # That overstates the loss by one record and breaks nothing: the log is one chain.
    log = read(sink)
    assert [record.record_id for record in log] == [
        log[0].record_id,
        unanswered.record_id,
        following.record_id,
    ]
    assert (following.sequence, following.dropped_since_last_write) == (2, 1)
    assert verify_chain(log, whole=True).ok


# --- the store fails ----------------------------------------------------------------------


def test_a_store_that_fails_a_write_is_an_unavailable_sink_and_never_a_conflict() -> None:
    store = Recording()
    ours = Spy(ObjectAuditSink(store, name="bucket"))
    through = trail(ours)
    store.failing = {"write_if_absent"}

    with pytest.raises(AuditUnavailable) as refused:
        write(through)

    assert not isinstance(refused.value, AuditConflict)
    assert refused.value.sink == "bucket"
    assert "the connection was reset" in refused.value.reason
    assert isinstance(refused.value.__cause__, ObjectStoreError)
    store.failing = set()
    landed = write(through)[0]
    assert (landed.sequence, landed.dropped_since_last_write) == (0, 1)


def test_a_store_that_fails_while_the_taken_position_is_read_is_unavailable() -> None:
    store = Recording()
    through = trail(ObjectAuditSink(store), strict=False)
    write(trail(ObjectAuditSink(store)))
    store.failing = {"read"}
    store.taken()

    unwritten = write(through)[0]

    assert store.taken() == ["write_if_absent", "read"], "no second attempt: nothing is known"
    assert unwritten.record_id not in {record.record_id for record in read_all(store)}


def read_all(store: Recording) -> list[AuthzAuditRecord]:
    store.failing = set()
    return read(ObjectAuditSink(store))


def test_a_store_that_fails_while_the_tail_is_looked_for_stops_the_trail_being_built() -> None:
    store = Recording()
    store.failing = {"list_prefixes"}

    with pytest.raises(AuditUnavailable, match="cannot find the end of the log"):
        trail(ObjectAuditSink(store))


def test_a_store_that_fails_while_a_conflict_is_followed_fails_that_write() -> None:
    store = Recording()
    through = trail(ObjectAuditSink(store))
    write(trail(ObjectAuditSink(store)))
    store.failing = {"list_names"}

    with pytest.raises(AuditUnavailable, match="cannot find the end of the log"):
        write(through)


def test_a_store_that_fails_during_a_read_back_raises_as_the_iterator_is_consumed() -> None:
    store = Recording()
    sink = ObjectAuditSink(store)
    write(trail(sink), 3)
    store.failing = {"read"}

    pending = sink.query(AuditWindow())

    with pytest.raises(AuditUnavailable, match="the connection was reset"):
        list(pending)


# --- what is under the prefix is not what was written -------------------------------------


def test_an_object_that_is_not_a_record_stops_a_read_back() -> None:
    store = InMemoryObjectStore()
    sink = ObjectAuditSink(store)
    write(trail(sink), 2)
    store.write_if_absent("audit/000000000000/notes.txt", b"hello")

    with pytest.raises(AuditUnavailable, match="is not one of its records"):
        read(sink)


def test_an_object_whose_content_is_not_a_record_stops_a_read_back() -> None:
    store = InMemoryObjectStore()
    sink = ObjectAuditSink(store)
    write(trail(sink), 1)
    store.write_if_absent("audit/000000000000/000000000001.json", b"{not json")

    with pytest.raises(AuditUnavailable, match="is not a readable audit record"):
        read(sink)
    with pytest.raises(AuditUnavailable, match="is not a readable audit record"):
        ObjectAuditSink(store).tail_hash()


def test_a_record_under_another_records_name_is_refused() -> None:
    store = InMemoryObjectStore()
    sink = ObjectAuditSink(store)
    written = write(trail(sink), 2)
    store.write_if_absent("audit/000000000000/000000000002.json", encode_record(written[0]))

    with pytest.raises(AuditUnavailable, match="named for record 2 and holds record 0"):
        read(sink)


def test_something_else_at_the_position_a_record_was_going_to_is_not_a_conflict() -> None:
    store = InMemoryObjectStore()
    ours = Spy(ObjectAuditSink(store))
    through = trail(ours, strict=False)
    store.write_if_absent("audit/000000000000/000000000000.json", b"not a record at all")

    write(through)

    # Refused as unavailable: there is no other writer's record to chain past.
    assert [type(raised) for raised in ours.raised] == [AuditUnavailable]


def test_a_log_written_with_another_segment_size_is_refused_and_not_forked() -> None:
    store = InMemoryObjectStore()
    write(trail(ObjectAuditSink(store, segment_size=3)), 7)

    with pytest.raises(AuditUnavailable, match="is not one of its records"):
        trail(ObjectAuditSink(store, segment_size=5))

    assert len(names(store)) == 7


def test_a_prefix_shared_with_something_else_is_refused() -> None:
    store = InMemoryObjectStore()
    write(trail(ObjectAuditSink(store, prefix="shared")), 2)
    store.write_if_absent("shared/zz-other/thing", b"x")

    with pytest.raises(AuditUnavailable, match="is not part of the log"):
        ObjectAuditSink(store, prefix="shared").tail_hash()


def test_a_record_removed_from_the_middle_breaks_verification() -> None:
    store = InMemoryObjectStore()
    sink = ObjectAuditSink(store)
    write(trail(sink), 5)

    assert store.remove("audit/000000000000/000000000002.json")

    verdict = verify_chain(read(sink), whole=True)
    assert (verdict.ok, verdict.broken_at) == (False, 3)


def test_a_record_removed_from_the_end_leaves_nothing_behind_for_a_new_reader() -> None:
    # The limit of any log that carries its own chain, stated so that it cannot drift from
    # the documentation: the storage has to refuse the deletion, because the chain cannot
    # show it.
    store = InMemoryObjectStore()
    sink = ObjectAuditSink(store)
    writer = trail(sink)
    write(writer, 5)

    assert store.remove("audit/000000000000/000000000004.json")

    fresh = ObjectAuditSink(store)
    assert verify_chain(read(fresh), whole=True).ok
    assert fresh.tail_sequence() == 3
    # The writer that wrote it is still running, and its next record gives the removal away:
    # it links to the record that is gone.
    write(writer)
    verdict = verify_chain(read(fresh), whole=True)
    assert (verdict.ok, verdict.broken_at) == (False, 5)


def test_a_record_that_vanishes_between_the_listing_and_the_read_is_reported() -> None:
    inner = InMemoryObjectStore()

    class RemovesAsItLists(Recording):
        def list_names(self, prefix: str, *, after: str | None = None) -> Iterator[str]:
            listed = list(super().list_names(prefix, after=after))
            inner.remove(listed[-1])
            return iter(listed)

    sink = ObjectAuditSink(RemovesAsItLists(inner))
    write(trail(ObjectAuditSink(inner)), 3)

    with pytest.raises(AuditUnavailable, match="was listed and is no longer there"):
        read(sink)


def test_a_prefix_that_was_listed_and_then_holds_nothing_is_reported() -> None:
    class ListsAPrefixWithNothingInIt(Recording):
        def list_names(self, prefix: str, *, after: str | None = None) -> Iterator[str]:
            self._note("list_names", prefix)
            return iter(())

    store = ListsAPrefixWithNothingInIt()
    write(trail(ObjectAuditSink(store.inner)), 2)

    with pytest.raises(AuditUnavailable, match="was listed and holds no records"):
        ObjectAuditSink(store).tail_hash()
