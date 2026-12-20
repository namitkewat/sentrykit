"""The pages that describe the object-storage backend say what the code does.

`docs/deployment.md` tells a reader what `s3://` costs in requests before they choose it,
`docs/audit.md` gives the arrangement for recording less in production, and `docs/plugins.md`
says how a shared sink keeps one chain and what another object store has to implement. Each
of those is a claim somebody will plan around, so each is held to the code here: the request
counts are counted, the examples are run, and the names on the page are the names the
backends write.

What needs the S3 emulator — the conformance run the deployment page prints, and the three
permissions it lists — is held in ``tests/integration/test_s3_backend.py``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import pytest

from sentrykit import (
    Entity,
    EntityRef,
    Principal,
    available,
    establish,
    install,
    protect,
)
from sentrykit import audit as audit_module
from sentrykit.audit import AuditTrail, AuthzAuditRecord, verify_chain
from sentrykit.errors import AuditConflict, AuditUnavailable, AuthzDenied
from sentrykit.masking import Masker
from sentrykit.remote.objectstore import (
    InMemoryObjectStore,
    ObjectAuditSink,
    ObjectGrantStore,
    ObjectStore,
    StoredObject,
)
from sentrykit.stores.base import AuditWindow, GrantSpec
from sentrykit.stores.composite import CompositeAuditSink
from sentrykit.stores.memory import InMemoryAuditSink

pytestmark = pytest.mark.unit

DOCS = Path(__file__).resolve().parents[2] / "docs"


def page(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def section(text: str, heading: str) -> str:
    """The text under ``heading``, up to the next heading at its level or above."""
    start = text.index(f"\n{heading}\n") + 1
    level = heading.split(" ", 1)[0]
    following = re.compile(rf"^#{{1,{len(level)}}} ", re.M).search(text, start + len(heading))
    return text[start : following.start() if following else len(text)]


def prose(text: str) -> str:
    """A page's text with emphasis removed and wrapping collapsed, so a phrase can be found."""
    return " ".join(text.replace("**", "").replace("*", "").split())


def python_blocks(text: str) -> list[str]:
    return re.findall(r"^```python\n(.*?)^```", text, re.S | re.M)


def rows(text: str) -> dict[str, list[str]]:
    """A Markdown table as its first cell to the rest of its cells."""
    table: dict[str, list[str]] = {}
    for line in text.splitlines():
        if line.startswith("| ") and not line.startswith("| ---"):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            table[cells[0]] = cells[1:]
    return table


class Counting:
    """An object store that counts the requests made of it."""

    def __init__(self, inner: ObjectStore | None = None) -> None:
        self.inner: ObjectStore = inner if inner is not None else InMemoryObjectStore()
        self.requests = 0

    def taken(self) -> int:
        made, self.requests = self.requests, 0
        return made

    def read(self, name: str) -> StoredObject | None:
        self.requests += 1
        return self.inner.read(name)

    def write_if_absent(self, name: str, body: bytes) -> bool:
        self.requests += 1
        return self.inner.write_if_absent(name, body)

    def write_if_unchanged(self, name: str, body: bytes, version: str) -> bool:
        self.requests += 1
        return self.inner.write_if_unchanged(name, body, version)

    def list_names(self, prefix: str, *, after: str | None = None) -> Iterator[str]:
        self.requests += 1
        return self.inner.list_names(prefix, after=after)

    def list_prefixes(self, prefix: str) -> Iterator[str]:
        self.requests += 1
        return self.inner.list_prefixes(prefix)


@pytest.fixture(autouse=True)
def no_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit_module, "_pause_before_rechaining", lambda: None)


def trail(sink: object) -> AuditTrail:
    return AuditTrail(sink, masker=Masker(key=b"documented"))  # type: ignore[arg-type]


def write(through: AuditTrail, count: int = 1) -> list[AuthzAuditRecord]:
    written = []
    for _ in range(count):
        record = through.record_unauthenticated(action='Action::"tool.search"')
        assert record is not None
        written.append(record)
    return written


def role(subject: str, who: str = "alice") -> GrantSpec:
    return GrantSpec(principal=EntityRef("User", who), kind="role", subject=subject)


# --- docs/deployment.md: which backend, and what it costs ---------------------------------


def test_the_table_names_the_backend_for_instances_that_share_no_disk() -> None:
    table = rows(section(page("deployment.md"), "## Which backend fits which shape"))

    assert table["Shape"] == ["Policies", "Grants", "Audit", "Budget counters"]
    assert table["Many instances that share no disk"] == [
        "`file://` or `pack://`",
        "`s3://`",
        "`s3://`",
        "a store you supply",
    ]
    assert {"s3"} <= set(available("grant_store")) & set(available("audit_sink"))
    assert "s3" not in available("counter_store")


def test_the_requests_the_page_counts_are_the_requests_the_backends_make() -> None:
    costs = rows(section(page("deployment.md"), "### What it costs"))
    objects = Counting()

    # An instance starts: the entity graph is read and the end of the log is found.
    def start() -> tuple[ObjectGrantStore, AuditTrail]:
        store = ObjectGrantStore(objects)
        store.entities()
        return store, trail(ObjectAuditSink(objects))

    start()
    assert objects.taken() == 2
    assert costs["An instance starts"][0].endswith(
        "Two for a deployment that has written nothing yet."
    )
    store, ours = start()
    record = store.grant(role("support"))
    write(ours, 3)
    objects.taken()
    store, ours = start()
    assert objects.taken() == 4
    assert costs["An instance starts"][0].startswith("Four: one read for the entity graph")

    # A request.
    assert store.get_principal("alice") is not None
    assert objects.taken() == 1
    assert costs["A request"] == ["One read: the caller's grants."]

    # A recorded decision, with and without another instance having written.
    write(ours)
    assert objects.taken() == 1
    assert costs["A recorded decision"][0].startswith("One write,")
    _, theirs = start()
    write(theirs)
    objects.taken()
    write(ours)
    assert objects.taken() == 4
    write(theirs, 2)
    objects.taken()
    write(ours)
    assert objects.taken() == 5
    contended = costs["A recorded decision, after another instance has written"][0]
    assert contended.startswith("Four: the write that is refused, a read of what is there")
    assert contended.endswith("Five if more than one record was written meanwhile.")

    # A grant and a revocation.
    added = store.grant(role("auditor"))
    assert objects.taken() == 2
    store.revoke(added.id)
    assert objects.taken() == 2
    store.revoke(record.id)
    assert objects.taken() == 2
    assert costs["A grant or a revocation"][0].startswith("Two: a read and a conditional write.")

    # Reading the log back.
    log = list(ObjectAuditSink(objects).query(AuditWindow()))
    assert objects.taken() == len(log) + 1
    assert costs["Reading the log back"][0].startswith("One read per record")
    assert verify_chain(log, whole=True).ok


def test_a_grant_that_loses_a_race_costs_the_two_more_requests_the_page_says() -> None:
    costs = rows(section(page("deployment.md"), "### What it costs"))
    objects = Counting()
    ours, theirs = ObjectGrantStore(objects), ObjectGrantStore(objects.inner)
    ours.grant(role("first"))
    raced = []
    original = objects.write_if_unchanged

    def lose_once(name: str, body: bytes, version: str) -> bool:
        if not raced:
            raced.append(theirs.grant(role("theirs")))
        return original(name, body, version)

    objects.write_if_unchanged = lose_once  # type: ignore[method-assign]
    objects.taken()

    ours.grant(role("ours"))

    assert objects.taken() == 4
    assert (
        "Two more each time another administrator changed the same principal"
        in (costs["A grant or a revocation"][0])
    )


def test_a_record_is_chained_again_as_many_times_as_the_pages_say() -> None:
    assert audit_module._CONFLICT_RETRIES == 16
    assert audit_module._CONFLICT_PAUSE <= 0.01

    assert "It happens up to sixteen times for one record" in prose(page("deployment.md"))
    assert "up to sixteen times with a few milliseconds between attempts" in prose(
        page("plugins.md")
    )


def test_the_names_in_the_bucket_are_the_names_the_page_draws() -> None:
    layout = section(page("deployment.md"), "### What is in the bucket")
    objects = InMemoryObjectStore()
    store = ObjectGrantStore(objects, prefix="sentrykit/grants")
    record = store.grant(role("support"))
    store.add_entity(Entity(EntityRef("Role", "support")))
    write(trail(ObjectAuditSink(objects, prefix="sentrykit/audit")), 1524)

    names = list(objects.list_names("sentrykit/"))

    assert "sentrykit/grants/entities.json" in names
    assert "sentrykit/audit/000000000001/000000001523.json" in names
    assert f"sentrykit/grants/principals/{record.id.partition('.')[2]}.json" in names
    for drawn in (
        "sentrykit/grants/principals/<principal>.json",
        "sentrykit/grants/entities.json",
        "sentrykit/audit/000000000001/000000001523.json",
    ):
        assert drawn in layout
    assert "a grant's id ends with the same encoding" in prose(layout)
    # And the graph is what was seeded: the role a grant points at is not added to it.
    store.grant(role("auditor"))
    assert [str(node.uid) for node in store.entities()] == ['Role::"support"']
    assert "does not add the roles and parents that grants point at" in prose(layout)


def test_a_cache_delays_exactly_what_the_page_says_it_delays() -> None:
    told = prose(section(page("deployment.md"), "### `?cache=` and what it delays"))
    objects = InMemoryObjectStore()
    now = [0.0]
    warm = ObjectGrantStore(objects, cache_seconds=30, clock=lambda: now[0])
    admin = ObjectGrantStore(objects)
    record = admin.grant(role("support"))
    assert warm.get_principal("alice") is not None

    admin.revoke(record.id)

    # "keeps being honoured for up to thirty seconds on every instance that holds a copy"
    assert "keeps being honoured for up to thirty seconds" in told
    now[0] = 29.0
    stale = warm.get_principal("alice")
    assert stale is not None and stale.roles == ("support",)
    now[0] = 30.0
    fresh = warm.get_principal("alice")
    assert fresh is not None and fresh.roles == ()

    # "and so does the absence of a grant that was just made"
    assert "so does the absence of a grant that was just made" in told
    assert warm.get_principal("bob") is None
    admin.grant(role("support", "bob"))
    assert warm.get_principal("bob") is None
    now[0] = 60.0
    assert warm.get_principal("bob") is not None

    # "A change made through an instance is seen by that same instance at once."
    assert "A change made through an instance is seen by that same instance at once." in told
    own = warm.grant(role("auditor", "bob"))
    seen = warm.get_principal("bob")
    assert seen is not None and seen.roles == ("support", "auditor")
    warm.revoke(own.id)
    seen = warm.get_principal("bob")
    assert seen is not None and seen.roles == ("support",)


def test_the_page_says_how_far_the_backend_has_been_verified() -> None:
    told = prose(section(page("deployment.md"), "## Grants and audit in a bucket"))

    assert "The project has not run it against a real bucket." in told
    assert "Against an S3 emulator running in the test process" in told
    assert "an in-memory reference" in told


def test_in_a_fan_out_a_taken_position_is_chained_again_as_both_pages_say() -> None:
    fan_out = prose(section(page("deployment.md"), "### In a fan-out"))
    assert "one more listing per record, and a read as well" in fan_out
    assert "the record is chained again and lands in both" in fan_out
    assert "the record is chained again and then written to every member" in prose(
        section(page("audit.md"), "## Fanning out to several sinks")
    )
    objects = Counting()
    other = trail(ObjectAuditSink(objects.inner))
    replica = InMemoryAuditSink()
    fanned = trail(CompositeAuditSink([ObjectAuditSink(objects), replica]))
    objects.taken()

    # Written in turn, a fan-out follows the other writer: it looks before every record.
    write(other)
    assert write(fanned)[0].sequence == 1
    objects.taken()
    write(fanned)
    assert objects.taken() == 2, "the listing the page says each record costs, and the write"
    write(other)
    assert write(fanned)[0].sequence == 4
    assert objects.taken() == 3, "and a read of the last record when another instance wrote"

    # Reaching for one position at the same moment: another instance's record lands between
    # the look and the write.
    original = objects.write_if_absent
    raced = []

    def lose_the_race(name: str, body: bytes) -> bool:
        if not raced:
            raced.extend(write(other))
        return original(name, body)

    objects.write_if_absent = lose_the_race  # type: ignore[method-assign]
    landed = write(fanned)[0]

    # The bucket refused the position before the replica was written, so the replica holds
    # the record that landed and never the one that lost.
    assert raced[0].sequence == 5 and landed.sequence == 6
    log = list(ObjectAuditSink(objects.inner).query(AuditWindow()))
    assert [record.sequence for record in log] == [0, 1, 2, 3, 4, 5, 6]
    assert verify_chain(log, whole=True).ok
    assert [record.sequence for record in replica.records] == [1, 2, 4, 6]
    assert replica.records[-1].record_hash == log[-1].record_hash

    # The same race against the sink alone lands the same way.
    raced.clear()
    alone = trail(ObjectAuditSink(objects))
    landed = write(alone)[0]
    assert landed.sequence == 8 and raced[0].sequence == 7


# --- docs/audit.md: recording less in production ------------------------------------------


def test_the_recipe_records_the_exceptions_and_always_records_the_named_actions() -> None:
    told = section(page("audit.md"), "### Recording less in production")
    recipe, admission = python_blocks(told)
    exec(compile(recipe, "docs/audit.md", "exec"), {})  # the page's own three lines

    sink = InMemoryAuditSink()
    desk = EntityRef("Resource", "desk")
    install(
        """
        @id("staff-may-work")
        permit (principal in Role::"staff", action, resource == Resource::"desk");
        """,
        entities=[Entity(EntityRef("Role", "staff")), Entity(desk)],
        audit_sink=sink,
    )

    @protect(action="orders.search", resource=desk)
    def search(query: str = "") -> str:
        return query

    @protect(action="payments.charge", resource=desk)
    def charge(amount: int = 0) -> int:
        return amount

    @protect(action="users.delete", resource=desk)
    def delete(user: str = "") -> str:
        return user

    with establish(Principal(id="ana", roles=("staff",))):
        for query in ("a", "b", "c"):
            search(query=query)
        assert sink.records == (), "a clean allow of orders.search writes nothing"
        charge(amount=5)
        delete(user="u-1")
    with establish(Principal(id="guest")), pytest.raises(AuthzDenied):
        search(query="d")

    written = [(record.action, record.outcome) for record in sink.records]
    assert written == [
        ('Action::"payments.charge"', "allowed"),
        ('Action::"users.delete"', "allowed"),
        ('Action::"orders.search"', "denied"),
    ]
    # "The next record to land, of any action, says how many decisions were not written".
    assert admission.strip() == "record.skipped_since_last_write   # 3"
    assert [record.skipped_since_last_write for record in sink.records] == [3, 0, 0]
    assert verify_chain(sink.records, whole=True).ok


# --- docs/plugins.md: one chain two ways, and another object store ------------------------


def test_the_page_names_both_ways_a_shared_sink_keeps_one_chain() -> None:
    relied = prose(section(page("plugins.md"), "## What a backend can rely on"))

    assert "It can be held." in relied and "It refuses a taken position." in relied
    assert "`AuditConflict` is an `AuditUnavailable`" in relied
    assert issubclass(AuditConflict, AuditUnavailable)
    assert "The conformance kit checks the outcome and not the mechanism" in relied


def test_the_five_operations_on_the_page_are_the_protocol() -> None:
    told = section(page("plugins.md"), "## Object storage")
    listed = [name.strip("`").partition("(")[0] for name in rows(told) if name.startswith("`")]

    members = [
        name
        for name, member in vars(ObjectStore).items()
        if callable(member) and not name.startswith("_")
    ]
    assert listed == members
    assert listed == [
        "read",
        "write_if_absent",
        "write_if_unchanged",
        "list_names",
        "list_prefixes",
    ]
    assert isinstance(InMemoryObjectStore(), ObjectStore)
    assert "Neither adapter is shipped." in prose(told)


def test_the_examples_under_object_storage_run(clean_registry: None) -> None:
    told = section(page("plugins.md"), "## Object storage")
    over_a_store, registering = python_blocks(told)

    namespace: dict[str, object] = {}
    exec(compile(over_a_store, "docs/plugins.md", "exec"), namespace)
    grants, sink = namespace["grants"], namespace["audit"]
    assert isinstance(grants, ObjectGrantStore) and isinstance(sink, ObjectAuditSink)
    assert (grants.prefix, sink.prefix) == ("grants/", "audit/")
    assert grants.store is sink.store

    # The page's adapter is the reader's to write; the reference store stands in for it.
    namespace = {"OurBlobStore": lambda target: InMemoryObjectStore()}
    exec(compile(registering, "docs/plugins.md", "exec"), namespace)
    assert "ourblob" in available("grant_store") and "ourblob" in available("audit_sink")
    governor = install(
        "permit (principal, action, resource);",
        grant_store="ourblob://container",
        audit_sink="ourblob://container",
    )
    assert type(governor.grants).__name__ == "OurBlobGrantStore"
    assert governor.audit is not None
    assert type(governor.audit.sink).__name__ == "OurBlobAuditSink"


def test_the_pages_list_the_backend_where_backends_are_listed() -> None:
    plugins = page("plugins.md")

    assert (
        "| Grant store | `GrantStore` | `sentrykit.grant_stores` | `jsonfile`, `memory`, "
        "`sqlite`, and `s3` with the `s3` extra |" in plugins
    )
    assert (
        "| Audit sink | `AuditSink` | `sentrykit.audit_sinks` | `jsonl`, `memory`, `sqlite`, "
        "and `s3` with the `s3` extra |" in plugins
    )
    assert "available(\"audit_sink\")     # ('jsonl', 'memory', 's3', 'sqlite')" in plugins
    assert "available(\"grant_store\")    # ('jsonfile', 'memory', 's3', 'sqlite')" in plugins
    assert "pip install 'sentrykit[s3]'" in plugins


def test_the_api_reference_has_a_page_for_the_package_and_the_corpus_lists_it() -> None:
    remote = (DOCS / "api" / "remote.md").read_text(encoding="utf-8")
    index = (DOCS / "api" / "index.md").read_text(encoding="utf-8")
    corpus = (DOCS.parent / "scripts" / "build_llms_txt.py").read_text(encoding="utf-8")

    assert re.findall(r"^\.\. automodule:: (\S+)$", remote, re.M) == [
        "sentrykit.remote",
        "sentrykit.remote.objectstore",
        "sentrykit.remote.s3",
    ]
    assert "\nremote\n" in index
    assert 'Page("api/remote.md", "API reference"' in corpus


@pytest.mark.parametrize("name", ["deployment.md", "audit.md", "plugins.md", "api/remote.md"])
def test_no_page_says_a_value_is_clamped_or_cites_how_the_code_was_built(name: str) -> None:
    told = prose(page(name)).lower()

    assert "clamp" not in told
    assert not re.search(r"phase [0-9]|adr-[0-9]", told)
