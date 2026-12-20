"""The object-store operations, asked the same questions of every implementation.

The grant store and the audit sink in ``sentrykit.remote.objectstore`` are written against
five operations, and they are tested over :class:`InMemoryObjectStore`. That only says
something about a real store if the in-memory one answers each operation the way the real
adapter does. So every test here runs three times: against the in-memory store; against
:class:`~sentrykit.remote.s3.S3ObjectStore` over a small stand-in for its client, which runs
the adapter's own code in every environment, with listings cut into pages of two; and against
the same adapter over an in-process S3 emulator, wherever ``boto3`` and ``moto`` are
installed.

The emulator stands in for S3; it is not S3. What these tests show is that the
implementations agree with each other.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

import pytest

from sentrykit.remote.objectstore import InMemoryObjectStore, ObjectStore, StoredObject

pytestmark = pytest.mark.unit

BUCKET = "sentrykit-contract"


@dataclass
class Subject:
    """One store under test, and the two things a test needs that are not in the Protocol.

    Attributes:
        store: The implementation.
        remove: Deletes an object behind the store's back, as an operator might.
        again: Opens a second, independent handle on the same objects.
    """

    store: ObjectStore
    remove: Callable[[str], None]
    again: Callable[[], ObjectStore]


def _in_memory() -> Subject:
    store = InMemoryObjectStore()

    def remove(name: str) -> None:
        store.remove(name)

    return Subject(store, remove, lambda: store)


def _s3_emulated(emulator: Any) -> Subject:
    from sentrykit.remote.s3 import S3ObjectStore

    emulator.bucket(BUCKET)
    admin = emulator.client()

    def remove(name: str) -> None:
        admin.delete_object(Bucket=BUCKET, Key=name)

    return Subject(
        S3ObjectStore(BUCKET, emulator.client()),
        remove,
        lambda: S3ObjectStore(BUCKET, emulator.client()),
    )


def _s3_over_a_stand_in(stand_in: Any) -> Subject:
    from sentrykit.remote.s3 import S3ObjectStore

    stand_in.bucket(BUCKET)

    def remove(name: str) -> None:
        stand_in.delete_object(Bucket=BUCKET, Key=name)

    return Subject(
        S3ObjectStore(BUCKET, page_size=2), remove, lambda: S3ObjectStore(BUCKET, page_size=2)
    )


@pytest.fixture(params=["in-memory", "s3-adapter-over-a-stand-in", "s3-emulated"])
def subject(request: pytest.FixtureRequest) -> Subject:
    if request.param == "in-memory":
        return _in_memory()
    # Asked for by name, so that each third depends only on its own fixture: the stand-in
    # needs no SDK, and the emulator's fixture skips where the SDK is not installed.
    if request.param == "s3-adapter-over-a-stand-in":
        return _s3_over_a_stand_in(request.getfixturevalue("stand_in_s3"))
    return _s3_emulated(request.getfixturevalue("emulated_s3"))


@pytest.fixture
def store(subject: Subject) -> ObjectStore:
    return subject.store


def name(suffix: str = "") -> str:
    return f"contract/{uuid4().hex}{suffix}"


def held(store: ObjectStore, wanted: str) -> StoredObject:
    stored = store.read(wanted)
    assert stored is not None
    return stored


# --- reading ------------------------------------------------------------------------------


def test_an_object_that_was_never_written_reads_as_absent(store: ObjectStore) -> None:
    assert store.read(name()) is None


def test_an_object_reads_back_byte_for_byte_with_a_version(store: ObjectStore) -> None:
    wanted = name()
    body = b'{"text":"na\xc3\xafve \xf0\x9d\x84\x9e"}\x00\xff'

    assert store.write_if_absent(wanted, body) is True

    stored = held(store, wanted)
    assert stored.body == body
    assert isinstance(stored.version, str) and stored.version
    assert held(store, wanted).version == stored.version, "reading does not change the version"


def test_an_empty_object_is_an_object(store: ObjectStore) -> None:
    wanted = name()

    assert store.write_if_absent(wanted, b"") is True

    assert held(store, wanted).body == b""
    assert store.write_if_absent(wanted, b"again") is False


# --- write only if absent -----------------------------------------------------------------


def test_a_second_write_if_absent_is_refused_and_changes_nothing(store: ObjectStore) -> None:
    wanted = name()
    assert store.write_if_absent(wanted, b"first") is True
    before = held(store, wanted)

    assert store.write_if_absent(wanted, b"second") is False

    assert held(store, wanted) == before


def test_of_writers_racing_for_one_name_exactly_one_is_told_it_wrote(subject: Subject) -> None:
    wanted = name()
    answers: list[tuple[int, bool]] = []
    start = threading.Barrier(6)

    def race(writer: int, handle: ObjectStore) -> None:
        start.wait(timeout=30)
        answers.append((writer, handle.write_if_absent(wanted, f"writer-{writer}".encode())))

    threads = [threading.Thread(target=race, args=(writer, subject.again())) for writer in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    winners = [writer for writer, wrote in answers if wrote]
    assert len(answers) == 6 and len(winners) == 1
    assert held(subject.store, wanted).body == f"writer-{winners[0]}".encode()


# --- write only if unchanged --------------------------------------------------------------


def test_a_write_if_unchanged_replaces_what_was_read_and_moves_the_version(
    store: ObjectStore,
) -> None:
    wanted = name()
    store.write_if_absent(wanted, b"one")
    read = held(store, wanted)

    assert store.write_if_unchanged(wanted, b"two", read.version) is True

    after = held(store, wanted)
    assert after.body == b"two"
    assert after.version != read.version


def test_a_write_if_unchanged_with_a_stale_version_is_refused(store: ObjectStore) -> None:
    wanted = name()
    store.write_if_absent(wanted, b"one")
    stale = held(store, wanted).version
    assert store.write_if_unchanged(wanted, b"two", stale) is True

    assert store.write_if_unchanged(wanted, b"three", stale) is False

    assert held(store, wanted).body == b"two"


def test_a_write_if_unchanged_to_a_name_that_was_never_written_is_refused(
    store: ObjectStore,
) -> None:
    wanted = name()

    assert store.write_if_unchanged(wanted, b"body", '"0"') is False

    assert store.read(wanted) is None


def test_an_object_that_has_gone_counts_as_changed(subject: Subject) -> None:
    wanted = name()
    subject.store.write_if_absent(wanted, b"one")
    version = held(subject.store, wanted).version
    subject.remove(wanted)

    assert subject.store.write_if_unchanged(wanted, b"two", version) is False

    assert subject.store.read(wanted) is None
    assert subject.store.write_if_absent(wanted, b"three") is True


def test_of_writers_changing_one_version_exactly_one_is_told_it_wrote(subject: Subject) -> None:
    wanted = name()
    subject.store.write_if_absent(wanted, b"start")
    version = held(subject.store, wanted).version
    answers: list[tuple[int, bool]] = []
    start = threading.Barrier(6)

    def race(writer: int, handle: ObjectStore) -> None:
        start.wait(timeout=30)
        body = f"writer-{writer}".encode()
        answers.append((writer, handle.write_if_unchanged(wanted, body, version)))

    threads = [threading.Thread(target=race, args=(writer, subject.again())) for writer in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    winners = [writer for writer, wrote in answers if wrote]
    assert len(winners) == 1
    assert held(subject.store, wanted).body == f"writer-{winners[0]}".encode()


def test_a_write_is_seen_by_another_handle_as_soon_as_it_returns(subject: Subject) -> None:
    wanted = name()
    other = subject.again()

    assert subject.store.write_if_absent(wanted, b"one") is True

    assert held(other, wanted).body == b"one"
    assert list(other.list_names(wanted)) == [wanted]


# --- listing names ------------------------------------------------------------------------


def test_names_are_listed_under_their_prefix_in_order(store: ObjectStore) -> None:
    root = name("/")
    for leaf in ("b/2", "a/10", "a/9", "a", "c", "a/1"):
        store.write_if_absent(root + leaf, b"x")
    store.write_if_absent(root.rstrip("/") + "-beside", b"x")

    assert list(store.list_names(root)) == [
        root + leaf for leaf in ("a", "a/1", "a/10", "a/9", "b/2", "c")
    ]
    assert list(store.list_names(root + "a/")) == [root + "a/1", root + "a/10", root + "a/9"]
    assert list(store.list_names(root + "nothing/")) == []


def test_a_listing_after_a_name_starts_strictly_past_it(store: ObjectStore) -> None:
    root = name("/")
    names = [f"{root}{segment:03d}/{leaf:03d}" for segment in range(3) for leaf in range(3)]
    for wanted in names:
        store.write_if_absent(wanted, b"x")

    assert list(store.list_names(root, after=names[4])) == names[5:]
    assert list(store.list_names(root, after=names[-1])) == []
    # The name it starts after need not exist: only its place in the order matters.
    assert list(store.list_names(root, after=f"{root}001/0005")) == names[4:]
    assert list(store.list_names(root, after=f"{root}000")) == names
    # And the prefix still bounds the listing.
    assert list(store.list_names(f"{root}001/", after=f"{root}000/001")) == names[3:6]


def test_zero_padded_numbers_list_in_numeric_order(store: ObjectStore) -> None:
    root = name("/")
    numbers = [0, 1, 9, 10, 99, 100, 999, 1000, 1001]
    for number in reversed(numbers):
        store.write_if_absent(f"{root}{number:012d}.json", b"x")

    assert list(store.list_names(root)) == [f"{root}{number:012d}.json" for number in numbers]


def test_a_listing_is_an_iterator_that_can_be_left_half_read(store: ObjectStore) -> None:
    root = name("/")
    for leaf in range(5):
        store.write_if_absent(f"{root}{leaf}", b"x")

    listing = store.list_names(root)

    assert next(listing) == f"{root}0"
    assert len(list(store.list_names(root))) == 5


# --- listing prefixes ---------------------------------------------------------------------


def test_prefixes_one_level_down_are_listed_once_each_in_order(store: ObjectStore) -> None:
    root = name("/")
    for leaf in ("b/1", "a/1", "a/2", "a/deeper/3", "c/1", "top-level-object"):
        store.write_if_absent(root + leaf, b"x")

    assert list(store.list_prefixes(root)) == [root + "a/", root + "b/", root + "c/"]
    assert list(store.list_prefixes(root + "a/")) == [root + "a/deeper/"]
    assert list(store.list_prefixes(root + "c/")) == []
    assert list(store.list_prefixes(root + "nothing/")) == []
