"""How the S3 adapter reads an answer, checked in every environment.

``sentrykit.remote.s3`` turns three kinds of request into the five object-store operations,
and the part that can be wrong without anything looking wrong is how it reads what comes
back: which answer is a refused write, which is an absent object, which is neither and must
be raised. That reading is the adapter's own logic and needs no SDK to run, so it is run here
over a stand-in for the client, where ``boto3`` is installed and where it is not.

The same questions are asked of the adapter over an S3 emulator in
``tests/integration/test_s3_backend.py``, where the SDK's real exceptions and a real
implementation of the interface are on the other side.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from sentrykit import audit, build_audit_sink, build_grant_store
from sentrykit.audit import AuditTrail, verify_chain
from sentrykit.cedar import EntityRef
from sentrykit.errors import AuditConflict, AuditUnavailable, ConfigurationError
from sentrykit.masking import Masker
from sentrykit.remote import s3
from sentrykit.remote.objectstore import ObjectStoreError
from sentrykit.remote.s3 import S3AuditSink, S3GrantStore, S3ObjectStore
from sentrykit.stores.base import AuditWindow, GrantSpec
from sentrykit.testing.conformance import check_audit_sink, check_grant_store

pytestmark = pytest.mark.unit

BUCKET = "sentrykit-answers"
ALICE = EntityRef("User", "alice")


@pytest.fixture
def stand_in(stand_in_s3: Any) -> Any:
    stand_in_s3.bucket(BUCKET)
    return stand_in_s3


@pytest.fixture(autouse=True)
def pauses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace both pauses with a note that they were taken, so nothing here waits."""
    taken: list[str] = []
    monkeypatch.setattr(audit, "_pause_before_rechaining", lambda: taken.append("rechain"))
    monkeypatch.setattr(s3, "_pause_before_resending", lambda: taken.append("resend"))
    return taken


def role(subject: str = "support") -> GrantSpec:
    return GrantSpec(principal=ALICE, kind="role", subject=subject)


def trail(sink: object) -> AuditTrail:
    return AuditTrail(sink, masker=Masker(key=b"s3-answers"))  # type: ignore[arg-type]


def write(through: AuditTrail, count: int = 1) -> list[str]:
    ids = []
    for _ in range(count):
        record = through.record_unauthenticated(action='Action::"tool.search"')
        assert record is not None
        ids.append(record.record_id)
    return ids


# --- the answers a caller acts on ---------------------------------------------------------


def test_each_operation_is_one_request_of_the_kind_the_documentation_names(stand_in: Any) -> None:
    store = S3ObjectStore(BUCKET)
    stand_in.taken()

    assert store.write_if_absent("a/1", b"one") is True
    held = store.read("a/1")
    assert held is not None
    assert store.write_if_unchanged("a/1", b"two", held.version) is True
    assert list(store.list_names("a/")) == ["a/1"]
    assert list(store.list_prefixes("")) == ["a/"]

    assert stand_in.taken() == [
        "put_object",
        "get_object",
        "put_object",
        "list_objects_v2",
        "list_objects_v2",
    ]
    assert held.version.startswith('"') and held.body == b"one"


def test_a_failed_precondition_is_a_refused_write_and_a_missing_key_an_absent_object(
    stand_in: Any,
) -> None:
    store = S3ObjectStore(BUCKET)
    store.write_if_absent("a", b"one")

    assert store.write_if_absent("a", b"two") is False
    assert store.write_if_unchanged("a", b"two", '"not-its-etag"') is False
    assert store.write_if_unchanged("never-written", b"two", '"etag"') is False
    assert store.read("never-written") is None


def test_a_412_is_a_refused_write_whatever_code_comes_with_it(stand_in: Any) -> None:
    store = S3ObjectStore(BUCKET)
    stand_in.answers["put_object"] = [stand_in.error("", 412), stand_in.error("SomethingElse", 412)]

    assert store.write_if_absent("a", b"x") is False
    assert store.write_if_absent("a", b"x") is False


def test_a_409_is_sent_again_and_the_write_then_stands(stand_in: Any, pauses: list[str]) -> None:
    store = S3ObjectStore(BUCKET)
    stand_in.answers["put_object"] = [stand_in.error("ConditionalRequestConflict", 409)] * 2
    stand_in.taken()

    assert store.write_if_absent("a", b"body") is True

    assert stand_in.taken() == ["put_object"] * 3
    assert pauses == ["resend", "resend"]
    held = store.read("a")
    assert held is not None and held.body == b"body"


def test_a_409_that_does_not_clear_is_a_failure_and_neither_answer(
    stand_in: Any, pauses: list[str]
) -> None:
    store = S3ObjectStore(BUCKET)
    stand_in.answers["put_object"] = [stand_in.error("ConditionalRequestConflict", 409)] * 5
    stand_in.taken()

    with pytest.raises(ObjectStoreError, match="409 ConditionalRequestConflict to each of 5"):
        store.write_if_absent("a", b"body")

    assert stand_in.taken() == ["put_object"] * 5
    assert pauses == ["resend"] * 4
    assert store.read("a") is None


def test_a_bucket_that_does_not_exist_is_a_failure_and_never_an_absent_object(
    stand_in: Any,
) -> None:
    store = S3ObjectStore("no-such-bucket")

    attempts: list[Callable[[], object]] = [
        lambda: store.read("a"),
        lambda: store.write_if_absent("a", b""),
        lambda: store.write_if_unchanged("a", b"", '"etag"'),
        lambda: list(store.list_names("a/")),
        lambda: list(store.list_prefixes("a/")),
    ]
    for attempt in attempts:
        with pytest.raises(ObjectStoreError, match="NoSuchBucket"):
            attempt()


@pytest.mark.parametrize("failure", ["access-denied", "server-error", "no-answer"])
def test_every_other_answer_and_no_answer_at_all_is_a_failure_of_the_store(
    stand_in: Any, failure: str
) -> None:
    store = S3ObjectStore(BUCKET)
    store.write_if_absent("failing/a", b"body")
    raised = {
        "access-denied": stand_in.error("AccessDenied", 403),
        "server-error": stand_in.error("InternalError", 500),
        "no-answer": stand_in.no_answer(),
    }[failure]
    stand_in.taken()

    attempts: list[tuple[str, Callable[[], object]]] = [
        ("get_object", lambda: store.read("failing/a")),
        ("put_object", lambda: store.write_if_absent("failing/b", b"")),
        ("put_object", lambda: store.write_if_unchanged("failing/a", b"", '"x"')),
        ("list_objects_v2", lambda: list(store.list_names("failing/"))),
        ("list_objects_v2", lambda: list(store.list_prefixes("failing/"))),
    ]
    for request, attempt in attempts:
        stand_in.answers[request] = [raised]
        with pytest.raises(ObjectStoreError) as failed:
            attempt()
        assert failed.value.__cause__ is raised
    assert len(stand_in.taken()) == 5, "none of them was sent a second time"


def test_an_answer_that_makes_no_sense_for_the_request_is_a_failure(stand_in: Any) -> None:
    store = S3ObjectStore(BUCKET)
    store.write_if_absent("a", b"body")

    stand_in.answers["get_object"] = [stand_in.error("PreconditionFailed", 412)]
    with pytest.raises(ObjectStoreError, match="failed precondition"):
        store.read("a")

    stand_in.answers["put_object"] = [stand_in.error("NoSuchKey", 404)]
    with pytest.raises(ObjectStoreError, match="no such key"):
        store.write_if_absent("b", b"body")

    stand_in.answers["list_objects_v2"] = [stand_in.error("NoSuchKey", 404)]
    with pytest.raises(ObjectStoreError, match="did not answer the listing"):
        list(store.list_names("a"))


def test_an_object_returned_without_a_version_is_a_failure(
    stand_in: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = S3ObjectStore(BUCKET)
    store.write_if_absent("a", b"body")
    real = stand_in.get_object
    monkeypatch.setattr(
        stand_in,
        "get_object",
        lambda **arguments: {
            key: value for key, value in real(**arguments).items() if key != "ETag"
        },
    )

    with pytest.raises(ObjectStoreError, match="without an ETag"):
        store.read("a")


def test_a_listing_cut_short_with_nothing_to_continue_from_is_a_failure(
    stand_in: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = S3ObjectStore(BUCKET, page_size=1)
    for leaf in range(3):
        store.write_if_absent(f"cut/{leaf}", b"x")
    real = stand_in.list_objects_v2

    def forgets_its_token(**arguments: Any) -> dict[str, Any]:
        answer = dict(real(**arguments))
        answer.pop("NextContinuationToken", None)
        return answer

    monkeypatch.setattr(stand_in, "list_objects_v2", forgets_its_token)

    with pytest.raises(ObjectStoreError, match="cut the listing short"):
        list(store.list_names("cut/"))


def test_a_listing_is_followed_page_by_page_and_only_as_far_as_it_is_read(stand_in: Any) -> None:
    store = S3ObjectStore(BUCKET, page_size=2)
    names = [f"pages/{segment}/{leaf}" for segment in range(3) for leaf in range(3)]
    for name in reversed(names):
        store.write_if_absent(name, b"x")
    stand_in.taken()

    assert list(store.list_names("pages/")) == names
    assert stand_in.taken() == ["list_objects_v2"] * 5
    assert list(store.list_prefixes("pages/")) == [f"pages/{segment}/" for segment in range(3)]
    assert stand_in.taken() == ["list_objects_v2"] * 2

    listing = store.list_names("pages/", after=names[3])
    assert stand_in.taken() == []
    assert next(listing) == names[4]
    assert stand_in.taken() == ["list_objects_v2"]


# --- the two backends over the adapter ----------------------------------------------------


def test_the_backends_built_from_an_address_use_the_adapter_and_keep_the_documented_names(
    stand_in: Any,
) -> None:
    store = build_grant_store(f"s3://{BUCKET}/desk?region=eu-west-1&cache=1.5")
    sink = build_audit_sink(f"s3://{BUCKET}/desk?endpoint_url=http://localhost:9000")
    assert isinstance(store, S3GrantStore) and isinstance(sink, S3AuditSink)

    record = store.grant(role())
    write(trail(sink), 2)

    assert sorted(stand_in.buckets[BUCKET]) == [
        "desk/audit/000000000000/000000000000.json",
        "desk/audit/000000000000/000000000001.json",
        f"desk/grants/principals/{record.id.partition('.')[2]}.json",
    ]
    assert stand_in.built == [
        (("s3",), {"region_name": "eu-west-1", "endpoint_url": None}),
        (("s3",), {"region_name": None, "endpoint_url": "http://localhost:9000"}),
    ]
    assert store.cache_seconds == 1.5
    assert isinstance(store.store, S3ObjectStore) and store.store.bucket == BUCKET
    assert not hasattr(sink, "exclusive")


@pytest.mark.usefixtures("stand_in")
def test_the_backends_meet_the_whole_kit_over_the_adapter() -> None:
    prefixes = iter(f"kit-{number}" for number in range(1000))
    made: dict[int, str] = {}

    def make_sink() -> S3AuditSink:
        prefix = next(prefixes)
        sink = S3AuditSink(BUCKET, prefix)
        made[id(sink)] = prefix
        return sink

    def make_store() -> S3GrantStore:
        prefix = next(prefixes)
        store = S3GrantStore(BUCKET, prefix)
        made[id(store)] = prefix
        return store

    sinks = check_audit_sink(make_sink, peer=lambda first: S3AuditSink(BUCKET, made[id(first)]))
    stores = check_grant_store(make_store, peer=lambda first: S3GrantStore(BUCKET, made[id(first)]))

    assert [name for name, _ in sinks.not_applicable] == ["close-is-idempotent"]
    assert [name for name, _ in stores.not_applicable] == ["close-is-idempotent"]
    assert (sinks.capabilities, stores.capabilities) == (("tail",), ("all_grants",))


def test_a_409_that_does_not_clear_fails_the_record_and_is_not_read_as_another_writer(
    stand_in: Any,
) -> None:
    through = trail(S3AuditSink(BUCKET, "stuck"))
    stand_in.answers["put_object"] = [stand_in.error("ConditionalRequestConflict", 409)] * 5

    with pytest.raises(AuditUnavailable) as failed:
        write(through)

    assert not isinstance(failed.value, AuditConflict)
    record = through.record_unauthenticated(action='Action::"tool.search"')
    assert record is not None
    assert (record.sequence, record.dropped_since_last_write) == (0, 1)


def test_a_store_failure_is_never_a_principal_with_no_grants_or_an_empty_log(
    stand_in: Any,
) -> None:
    store = S3GrantStore(BUCKET, "failing")
    sink = S3AuditSink(BUCKET, "failing")
    store.grant(role())
    write(trail(sink))

    stand_in.answers["get_object"] = [stand_in.error("AccessDenied", 403)]
    with pytest.raises(ConfigurationError, match="AccessDenied"):
        store.get_principal(ALICE)
    stand_in.answers["list_objects_v2"] = [stand_in.no_answer()]
    with pytest.raises(AuditUnavailable, match="the connection was reset"):
        list(sink.query(AuditWindow()))
    stand_in.answers["put_object"] = [stand_in.error("SlowDown", 503)]
    with pytest.raises(ConfigurationError, match="SlowDown"):
        store.grant(role("auditor"))

    found = store.get_principal(ALICE)
    assert found is not None and found.roles == ("support",)
    assert verify_chain(list(sink.query(AuditWindow())), whole=True).ok


def test_a_client_that_cannot_be_built_is_a_configuration_error(
    stand_in: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuses(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("Invalid endpoint: http://")

    monkeypatch.setattr(stand_in, "client", refuses)

    with pytest.raises(ConfigurationError, match="an S3 client could not be built"):
        S3ObjectStore(BUCKET, endpoint_url="http://")


def test_a_body_that_cannot_be_read_to_its_end_is_a_failure(
    stand_in: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    class BreaksOff:
        def read(self) -> bytes:
            raise OSError("the connection broke off part-way")

    store = S3ObjectStore(BUCKET)
    store.write_if_absent("a", b"body")
    real = stand_in.get_object
    monkeypatch.setattr(
        stand_in, "get_object", lambda **arguments: {**real(**arguments), "Body": BreaksOff()}
    )

    with pytest.raises(ObjectStoreError, match="broke off part-way"):
        store.read("a")


REAL_PAUSE = s3._pause_before_resending
"""The pause as shipped, kept before the fixture above replaces it."""


def test_the_pause_before_a_request_is_sent_again_is_short_and_varies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time

    slept: list[float] = []
    monkeypatch.setattr(time, "sleep", slept.append)

    for _ in range(50):
        REAL_PAUSE()

    assert all(0 <= seconds <= s3._CONFLICT_PAUSE for seconds in slept)
    assert s3._CONFLICT_PAUSE <= 0.1 and s3._CONFLICT_ATTEMPTS == 5
    assert len(set(slept)) > 1
