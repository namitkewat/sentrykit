"""The S3 backends, against an S3 emulator running in this process.

Three things are established here, and one is not.

* :class:`S3GrantStore` and :class:`S3AuditSink` meet every obligation of the conformance
  kit, with the second handle the kit asks for being a second backend with a ``boto3`` client
  of its own on the same bucket and prefix: two instances that share nothing but the bucket.
* The adapter reads S3's answers the way the backends need them read: a failed precondition
  is a refused write, a missing key is an absent object, a missing *bucket* is a failure, a
  409 is sent again, and a listing is followed to its last page.
* An ``s3://`` address builds what it says.

What is not established is anything about S3 itself. The emulator implements the interface;
whether the service behaves as the emulator does is shown only by running against a bucket.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

import pytest

pytest.importorskip("boto3")
pytest.importorskip("moto")

from botocore.exceptions import ClientError, EndpointConnectionError

from sentrykit import audit, build_audit_sink, build_grant_store
from sentrykit.audit import AuditTrail, verify_chain
from sentrykit.cedar import EntityRef
from sentrykit.errors import AuditConflict, AuditUnavailable, ConfigurationError
from sentrykit.masking import Masker
from sentrykit.remote import s3
from sentrykit.remote.objectstore import ObjectAuditSink, ObjectGrantStore, ObjectStoreError
from sentrykit.remote.s3 import S3AuditSink, S3GrantStore, S3ObjectStore
from sentrykit.stores.base import AuditSink, AuditWindow, GrantSpec, GrantStore
from sentrykit.testing.conformance import (
    Check,
    NotApplicable,
    audit_sink_checks,
    check_audit_sink,
    check_grant_store,
    grant_store_checks,
)

pytestmark = pytest.mark.integration

BUCKET = "sentrykit-integration"
ALICE = EntityRef("User", "alice")


@pytest.fixture
def bucket(emulated_s3: Any) -> str:
    return str(emulated_s3.bucket(BUCKET))


@pytest.fixture(autouse=True)
def no_pause(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace both pauses with a note that they were taken, so nothing here waits."""
    taken: list[str] = []
    monkeypatch.setattr(audit, "_pause_before_rechaining", lambda: taken.append("rechain"))
    monkeypatch.setattr(s3, "_pause_before_resending", lambda: taken.append("resend"))
    return taken


class Client:
    """A ``boto3`` client that notes what it is asked and can be told to answer with an error."""

    def __init__(self, real: Any) -> None:
        self.real = real
        self.calls: list[str] = []
        self.answers: dict[str, list[Exception]] = {}

    def taken(self) -> list[str]:
        made, self.calls = self.calls, []
        return made

    def __getattr__(self, name: str) -> Callable[..., Any]:
        method = getattr(self.real, name)

        def call(**arguments: Any) -> Any:
            self.calls.append(name)
            queued = self.answers.get(name)
            if queued:
                raise queued.pop(0)
            return method(**arguments)

        return call


def answered(code: str, status: int, operation: str = "PutObject") -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": f"{code} from the test"},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        operation,
    )


def role(subject: str = "support") -> GrantSpec:
    return GrantSpec(principal=ALICE, kind="role", subject=subject)


def trail(sink: AuditSink) -> AuditTrail:
    return AuditTrail(sink, masker=Masker(key=b"s3-integration"))


def write(through: AuditTrail, count: int = 1) -> list[str]:
    ids = []
    for index in range(count):
        record = through.record_unauthenticated(
            action='Action::"tool.search"', reason=f"record {index}"
        )
        assert record is not None
        ids.append(record.record_id)
    return ids


def keys(emulator: Any, prefix: str = "") -> list[str]:
    listed = emulator.client().list_objects_v2(Bucket=BUCKET, Prefix=prefix)
    return [entry["Key"] for entry in listed.get("Contents", [])]


# --- the conformance kit ------------------------------------------------------------------


@dataclass(frozen=True)
class OverS3:
    """One S3 backend and how the kit is pointed at it."""

    label: str
    checks: tuple[Check, ...]
    build: Callable[[str, Any], Any]
    capabilities: tuple[str, ...]


OVER_S3 = (
    OverS3(
        "s3-grant-store",
        grant_store_checks(),
        lambda prefix, client: S3GrantStore(BUCKET, prefix, client=client),
        ("all_grants",),
    ),
    OverS3(
        "s3-audit-sink",
        audit_sink_checks(),
        lambda prefix, client: S3AuditSink(BUCKET, prefix, client=client),
        ("tail",),
    ),
)

PAIRS = [
    pytest.param(backend, check, id=f"{backend.label}:{check.name}")
    for backend in OVER_S3
    for check in backend.checks
]


def factories(backend: OverS3, emulator: Any) -> tuple[Callable[[], Any], Callable[[Any], Any]]:
    """A factory for a fresh backend under a prefix of its own, and one for a second handle.

    The second handle is built for the same prefix with a client of its own, so the two
    share the bucket's objects and nothing in this process.
    """
    prefixes: dict[int, str] = {}

    def make() -> Any:
        prefix = f"kit/{uuid4().hex}"
        built = backend.build(prefix, emulator.client())
        prefixes[id(built)] = prefix
        return built

    def peer(first: Any) -> Any:
        return backend.build(prefixes[id(first)], emulator.client())

    return make, peer


@pytest.mark.usefixtures("bucket")
@pytest.mark.parametrize(("backend", "check"), PAIRS)
def test_an_s3_backend_meets_the_obligation(
    backend: OverS3, check: Check, emulated_s3: Any
) -> None:
    make, peer = factories(backend, emulated_s3)

    if check.name == "close-is-idempotent":
        with pytest.raises(NotApplicable, match="does not offer close"):
            check.run(make, peer=peer)
        return

    check.run(make, peer=peer)


@pytest.mark.usefixtures("bucket")
@pytest.mark.parametrize("backend", OVER_S3, ids=lambda backend: backend.label)
def test_every_check_but_closing_applies_to_an_s3_backend(
    backend: OverS3, emulated_s3: Any
) -> None:
    make, peer = factories(backend, emulated_s3)
    run = check_grant_store if backend.label == "s3-grant-store" else check_audit_sink

    report = run(make, peer=peer)

    assert report.capabilities == backend.capabilities
    assert [name for name, _ in report.not_applicable] == ["close-is-idempotent"]


# --- where things are kept ----------------------------------------------------------------


@pytest.mark.usefixtures("bucket")
def test_one_address_puts_grants_and_audit_side_by_side_under_its_prefix(
    emulated_s3: Any,
) -> None:
    store = build_grant_store(f"s3://{BUCKET}/sentrykit/prod")
    sink = build_audit_sink(f"s3://{BUCKET}/sentrykit/prod")
    assert isinstance(store, S3GrantStore) and isinstance(sink, S3AuditSink)

    record = store.grant(role())
    write(trail(sink), 2)

    token = record.id.partition(".")[2]
    assert keys(emulated_s3) == [
        "sentrykit/prod/audit/000000000000/000000000000.json",
        "sentrykit/prod/audit/000000000000/000000000001.json",
        f"sentrykit/prod/grants/principals/{token}.json",
    ]
    assert (store.name, sink.name) == ("s3", "s3")
    assert isinstance(store, GrantStore) and isinstance(sink, AuditSink)
    assert isinstance(store, ObjectGrantStore) and isinstance(sink, ObjectAuditSink)
    assert not hasattr(sink, "exclusive")


@pytest.mark.usefixtures("bucket")
def test_an_address_with_no_prefix_keeps_them_at_the_root_of_the_bucket(emulated_s3: Any) -> None:
    store = build_grant_store(f"s3://{BUCKET}")
    sink = build_audit_sink(f"s3://{BUCKET}/")
    assert store is not None and sink is not None

    store.grant(role())
    write(trail(sink))

    assert [key.split("/")[0] for key in keys(emulated_s3)] == ["audit", "grants"]


@pytest.mark.usefixtures("bucket")
def test_the_options_of_an_address_reach_the_client_and_the_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import boto3

    built: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    real = boto3.client

    def client(*args: Any, **kwargs: Any) -> Any:
        built.append((args, kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(boto3, "client", client)

    store = build_grant_store(
        f"s3://{BUCKET}/p?region=eu-west-1&endpoint_url=http://localhost:9000&cache=2.5"
    )
    sink = build_audit_sink(f"s3://{BUCKET}/p?region=eu-west-1&on_error=all-or-nothing")
    plain = build_grant_store(f"s3://{BUCKET}/p")

    assert isinstance(store, S3GrantStore) and isinstance(plain, S3GrantStore)
    assert isinstance(sink, S3AuditSink)
    assert built == [
        (("s3",), {"region_name": "eu-west-1", "endpoint_url": "http://localhost:9000"}),
        (("s3",), {"region_name": "eu-west-1", "endpoint_url": None}),
        (("s3",), {"region_name": None, "endpoint_url": None}),
    ]
    assert (store.cache_seconds, plain.cache_seconds) == (2.5, 0.0)
    assert (store.prefix, sink.prefix) == ("p/grants/", "p/audit/")


@pytest.mark.usefixtures("bucket")
def test_a_cache_on_the_address_delays_another_instances_revocation(emulated_s3: Any) -> None:
    warm = build_grant_store(f"s3://{BUCKET}/cached?cache=3600")
    admin = build_grant_store(f"s3://{BUCKET}/cached")
    assert warm is not None and admin is not None
    record = admin.grant(role())
    assert warm.get_principal(ALICE) is not None

    admin.revoke(record.id)

    stale, fresh = warm.get_principal(ALICE), admin.get_principal(ALICE)
    assert stale is not None and stale.roles == ("support",)
    assert fresh is not None and fresh.roles == ()


# --- what each operation costs ------------------------------------------------------------


@pytest.mark.usefixtures("bucket")
def test_the_requests_an_instance_makes_are_the_ones_the_documentation_counts(
    emulated_s3: Any,
) -> None:
    seeded = S3GrantStore(BUCKET, "costs", client=emulated_s3.client())
    granted = seeded.grant(role())
    write(trail(S3AuditSink(BUCKET, "costs", client=emulated_s3.client())), 3)

    client = Client(emulated_s3.client())
    store = S3GrantStore(BUCKET, "costs", client=client)
    sink = S3AuditSink(BUCKET, "costs", client=client)

    # A cold start: the prefixes, the names under the last one, the last record.
    through = trail(sink)
    assert client.taken() == ["list_objects_v2", "list_objects_v2", "get_object"]

    # A request: one read.
    assert store.get_principal(ALICE) is not None
    assert client.taken() == ["get_object"]

    # A recorded decision: one write.
    write(through)
    assert client.taken() == ["put_object"]

    # ...and when another instance wrote first: the refused write, what is there, anything
    # past it, and the write.
    write(trail(S3AuditSink(BUCKET, "costs", client=emulated_s3.client())))
    client.taken()
    write(through)
    assert client.taken() == ["put_object", "get_object", "list_objects_v2", "put_object"]

    # A grant and a revocation: a read and a conditional write each.
    added = store.grant(role("auditor"))
    assert client.taken() == ["get_object", "put_object"]
    store.revoke(added.id)
    assert client.taken() == ["get_object", "put_object"]
    store.revoke(granted.id)
    assert client.taken() == ["get_object", "put_object"]


# --- how S3's answers are read ------------------------------------------------------------


@pytest.mark.usefixtures("bucket")
def test_a_409_is_sent_again_and_the_write_then_stands(
    emulated_s3: Any, no_pause: list[str]
) -> None:
    client = Client(emulated_s3.client())
    store = S3ObjectStore(BUCKET, client)
    client.answers["put_object"] = [answered("ConditionalRequestConflict", 409)] * 2

    assert store.write_if_absent("retried/a", b"body") is True

    assert client.taken() == ["put_object"] * 3
    assert no_pause == ["resend", "resend"]
    held = store.read("retried/a")
    assert held is not None and held.body == b"body"

    client.answers["put_object"] = [answered("ConditionalRequestConflict", 409)]
    assert store.write_if_unchanged("retried/a", b"again", held.version) is True


@pytest.mark.usefixtures("bucket")
def test_a_409_that_does_not_clear_is_a_failure_of_the_store_and_not_an_answer(
    emulated_s3: Any, no_pause: list[str]
) -> None:
    client = Client(emulated_s3.client())
    store = S3ObjectStore(BUCKET, client)
    client.answers["put_object"] = [answered("ConditionalRequestConflict", 409)] * 5

    with pytest.raises(ObjectStoreError, match="409 ConditionalRequestConflict to each of 5"):
        store.write_if_absent("stuck/a", b"body")

    assert client.taken() == ["put_object"] * 5
    assert no_pause == ["resend"] * 4
    assert store.read("stuck/a") is None


@pytest.mark.usefixtures("bucket")
def test_a_409_that_does_not_clear_fails_the_record_and_is_not_read_as_another_writer(
    emulated_s3: Any,
) -> None:
    client = Client(emulated_s3.client())
    sink = S3AuditSink(BUCKET, "stuck-log", client=client)
    through = trail(sink)
    client.answers["put_object"] = [answered("ConditionalRequestConflict", 409)] * 5

    with pytest.raises(AuditUnavailable) as failed:
        write(through)

    assert not isinstance(failed.value, AuditConflict)
    assert "409 ConditionalRequestConflict" in failed.value.reason
    # The store recovered: the next record lands at the same position and admits the loss.
    record = through.record_unauthenticated(action='Action::"tool.search"')
    assert record is not None
    assert (record.sequence, record.dropped_since_last_write) == (0, 1)


@pytest.mark.usefixtures("bucket")
def test_a_409_that_does_not_clear_fails_a_grant_and_grants_nothing(emulated_s3: Any) -> None:
    client = Client(emulated_s3.client())
    store = S3GrantStore(BUCKET, "stuck-grants", client=client)
    client.answers["put_object"] = [answered("ConditionalRequestConflict", 409)] * 5

    with pytest.raises(ConfigurationError, match="cannot write the grants of"):
        store.grant(role())

    assert store.get_principal(ALICE) is None


def test_a_bucket_that_does_not_exist_is_a_failure_and_never_an_absent_object(
    emulated_s3: Any,
) -> None:
    store = S3ObjectStore("sentrykit-no-such-bucket", emulated_s3.client())

    for attempt in (
        lambda: store.read("grants/principals/x.json"),
        lambda: store.write_if_absent("a", b""),
        lambda: store.write_if_unchanged("a", b"", '"etag"'),
        lambda: list(store.list_names("audit/")),
        lambda: list(store.list_prefixes("audit/")),
    ):
        with pytest.raises(ObjectStoreError, match="NoSuchBucket"):
            attempt()


def test_a_grant_store_over_a_missing_bucket_refuses_to_say_who_anybody_is(
    emulated_s3: Any,
) -> None:
    store = S3GrantStore("sentrykit-no-such-bucket", "p", client=emulated_s3.client())

    with pytest.raises(ConfigurationError, match="NoSuchBucket"):
        store.get_principal(ALICE)
    with pytest.raises(ConfigurationError, match="NoSuchBucket"):
        store.all_grants()


def test_a_sink_over_a_missing_bucket_cannot_start_a_trail(emulated_s3: Any) -> None:
    sink = S3AuditSink("sentrykit-no-such-bucket", "p", client=emulated_s3.client())

    with pytest.raises(AuditUnavailable, match="NoSuchBucket"):
        trail(sink)
    with pytest.raises(AuditUnavailable, match="NoSuchBucket"):
        list(sink.query(AuditWindow()))


@pytest.mark.usefixtures("bucket")
@pytest.mark.parametrize(
    "failure",
    [
        answered("AccessDenied", 403, "GetObject"),
        answered("SlowDown", 503, "GetObject"),
        answered("InternalError", 500, "GetObject"),
        EndpointConnectionError(endpoint_url="https://s3.invalid"),
    ],
    ids=["access-denied", "throttled", "server-error", "no-connection"],
)
def test_every_other_answer_and_no_answer_at_all_is_a_failure_of_the_store(
    emulated_s3: Any, failure: Exception
) -> None:
    client = Client(emulated_s3.client())
    store = S3ObjectStore(BUCKET, client)
    store.write_if_absent("failing/a", b"body")

    for method, attempt in (
        ("get_object", lambda: store.read("failing/a")),
        ("put_object", lambda: store.write_if_absent("failing/b", b"")),
        ("put_object", lambda: store.write_if_unchanged("failing/a", b"", '"x"')),
        ("list_objects_v2", lambda: list(store.list_names("failing/"))),
        ("list_objects_v2", lambda: list(store.list_prefixes("failing/"))),
    ):
        client.answers[method] = [failure]
        with pytest.raises(ObjectStoreError) as raised:
            attempt()
        assert raised.value.__cause__ is failure
    assert client.calls.count("put_object") == 3, "none of them was sent a second time"


@pytest.mark.usefixtures("bucket")
def test_a_precondition_that_fails_on_a_read_is_not_mistaken_for_an_absent_object(
    emulated_s3: Any,
) -> None:
    client = Client(emulated_s3.client())
    store = S3ObjectStore(BUCKET, client)
    client.answers["get_object"] = [answered("PreconditionFailed", 412, "GetObject")]

    with pytest.raises(ObjectStoreError, match="failed precondition"):
        store.read("anything")


# --- listings longer than a page ----------------------------------------------------------


@pytest.mark.usefixtures("bucket")
def test_a_listing_is_followed_past_its_first_page_in_order(emulated_s3: Any) -> None:
    client = Client(emulated_s3.client())
    store = S3ObjectStore(BUCKET, client, page_size=3)
    names = [f"pages/{segment:03d}/{leaf:03d}" for segment in range(4) for leaf in range(3)]
    for name in reversed(names):
        store.write_if_absent(name, b"x")
    client.taken()

    assert list(store.list_names("pages/")) == names
    assert client.taken() == ["list_objects_v2"] * 4

    assert list(store.list_names("pages/", after=names[4])) == names[5:]
    assert client.taken() == ["list_objects_v2"] * 3

    assert list(store.list_prefixes("pages/")) == [f"pages/{segment:03d}/" for segment in range(4)]
    assert client.taken() == ["list_objects_v2"] * 2


@pytest.mark.usefixtures("bucket")
def test_a_listing_asks_for_a_page_only_when_it_is_reached(emulated_s3: Any) -> None:
    client = Client(emulated_s3.client())
    store = S3ObjectStore(BUCKET, client, page_size=2)
    for leaf in range(6):
        store.write_if_absent(f"lazy/{leaf}", b"x")
    client.taken()

    listing = store.list_names("lazy/")
    assert client.taken() == []

    assert [next(listing), next(listing)] == ["lazy/0", "lazy/1"]
    assert client.taken() == ["list_objects_v2"]
    assert next(listing) == "lazy/2"
    assert client.taken() == ["list_objects_v2"]


@pytest.mark.usefixtures("bucket")
def test_a_log_longer_than_a_page_is_found_and_read_back_whole(emulated_s3: Any) -> None:
    def sink() -> ObjectAuditSink:
        paged = S3ObjectStore(BUCKET, emulated_s3.client(), page_size=4)
        return ObjectAuditSink(paged, prefix="long/audit", segment_size=5)

    written = write(trail(sink()), 23)

    cold = sink()
    assert cold.tail_sequence() == 22
    log = list(cold.query(AuditWindow()))
    assert [record.record_id for record in log] == written
    assert verify_chain(log, whole=True).ok
    # And a writer that fell a page and more behind catches up in one look.
    behind = trail(sink())
    write(trail(sink()), 9)
    written += write(behind)[-1:]
    assert sink().tail_sequence() == 32
    assert verify_chain(list(sink().query(AuditWindow())), whole=True).ok


@pytest.mark.usefixtures("bucket")
def test_listing_every_grant_follows_the_listing_past_a_page(emulated_s3: Any) -> None:
    paged = S3ObjectStore(BUCKET, emulated_s3.client(), page_size=3)
    store = ObjectGrantStore(paged, prefix="many/grants")
    for index in range(10):
        store.grant(
            GrantSpec(principal=EntityRef("User", f"user-{index}"), kind="role", subject="r")
        )

    assert len(store.all_grants()) == 10


# --- what the bucket has to refuse --------------------------------------------------------


@pytest.mark.usefixtures("bucket")
def test_on_a_versioned_bucket_a_deleted_record_can_be_written_over(emulated_s3: Any) -> None:
    # Why the audit prefix has to deny deletion even where versioning keeps every version:
    # a delete leaves a marker, a marker reads as no object, and a write that asks for the
    # name to be absent then succeeds. The old version is still in the bucket's history, and
    # the log a reader lists has a different record at that position and verifies.
    admin = emulated_s3.client()
    admin.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    sink = S3AuditSink(BUCKET, "versioned", client=emulated_s3.client())
    write(trail(sink), 3)

    admin.delete_object(Bucket=BUCKET, Key="versioned/audit/000000000000/000000000002.json")
    replaced = write(trail(S3AuditSink(BUCKET, "versioned", client=emulated_s3.client())))

    log = list(sink.query(AuditWindow()))
    assert [record.sequence for record in log] == [0, 1, 2]
    assert log[2].record_id == replaced[0]
    assert verify_chain(log, whole=True).ok
    versions = admin.list_object_versions(Bucket=BUCKET, Prefix="versioned/audit/")
    assert len(versions["Versions"]) == 4 and len(versions["DeleteMarkers"]) == 1


# --- what docs/deployment.md says about a bucket ------------------------------------------


def test_the_conformance_run_on_the_deployment_page_runs_and_prints_what_it_should(
    emulated_s3: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    import re
    from pathlib import Path

    told = (Path(__file__).resolve().parents[2] / "docs" / "deployment.md").read_text("utf-8")
    (snippet,) = [
        block
        for block in re.findall(r"^```python\n(.*?)^```", told, re.S | re.M)
        if "check_audit_sink(" in block
    ]
    # The page's bucket is the reader's own; here it is one in the emulator, under the name
    # the page uses, and the snippet is run exactly as printed.
    emulated_s3.bucket("a-bucket-you-can-write-to")

    exec(compile(snippet, "docs/deployment.md", "exec"), {})

    printed = capsys.readouterr().out.splitlines()
    assert printed == [
        "audit sink: 14 obligations met; optional capabilities: tail",
        "  not applicable: close-is-idempotent: the backend does not offer close()",
        "grant store: 21 obligations met; optional capabilities: all_grants",
        "  not applicable: close-is-idempotent: the backend does not offer close()",
    ]
    left = emulated_s3.client().list_objects_v2(Bucket="a-bucket-you-can-write-to")
    assert all(entry["Key"].startswith("conformance/") for entry in left["Contents"])
    assert 100 < left["KeyCount"] < 1000, "the few hundred objects the page says it leaves"


@pytest.mark.usefixtures("bucket")
def test_the_backends_make_only_the_three_kinds_of_request_the_page_grants(
    emulated_s3: Any,
) -> None:
    # The page lists s3:GetObject, s3:PutObject and s3:ListBucket and says to grant no others.
    # Every obligation of the kit is run through clients that note what they were asked.
    clients: list[Client] = []

    def noted() -> Client:
        clients.append(Client(emulated_s3.client()))
        return clients[-1]

    for backend, run in zip(OVER_S3, (check_grant_store, check_audit_sink), strict=True):
        prefixes: dict[int, str] = {}

        def make(backend: OverS3 = backend, prefixes: dict[int, str] = prefixes) -> Any:
            built = backend.build(f"permissions/{uuid4().hex}", noted())
            prefixes[id(built)] = built.prefix.rsplit("/", 2)[0]
            return built

        def peer(first: Any, backend: OverS3 = backend, prefixes: dict[int, str] = prefixes) -> Any:
            return backend.build(prefixes[id(first)], noted())

        run(make, peer=peer)

    asked = {call for client in clients for call in client.calls}
    assert asked == {"get_object", "put_object", "list_objects_v2"}
