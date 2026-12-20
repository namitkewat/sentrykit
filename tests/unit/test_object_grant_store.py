"""What the object-store grant store does that the conformance kit cannot ask about.

The kit holds :class:`ObjectGrantStore` to what every grant store owes. These are the things
only this one has: where it keeps what, that a grant's id leads back to its principal, what
each operation costs in requests, what happens when two writers change one principal at
once, what the cache delays and what it never hides, and that a store which fails is never
read as a principal with no grants.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from sentrykit.cedar import Entity, EntityRef
from sentrykit.constraints import ArgumentConstraint
from sentrykit.errors import ConfigurationError
from sentrykit.remote.objectstore import (
    InMemoryObjectStore,
    ObjectGrantStore,
    ObjectStore,
    ObjectStoreError,
    StoredObject,
)
from sentrykit.stores.base import GrantRecord, GrantSpec, GrantStore, SupportsGrantListing

pytestmark = pytest.mark.unit

ALICE = EntityRef("User", "alice")
BOB = EntityRef("User", "bob")
SEARCH = EntityRef("Action", "tool.search")
NOW = datetime(2026, 9, 1, 12, 0, tzinfo=UTC)


class Recording:
    """An object store that notes every request, can fail one, and can run a hook before one."""

    def __init__(self, inner: ObjectStore | None = None) -> None:
        self.inner: ObjectStore = inner if inner is not None else InMemoryObjectStore()
        self.requests: list[str] = []
        self.failing: set[str] = set()
        self.before: dict[str, Callable[[], None]] = {}

    def _note(self, operation: str, name: str) -> None:
        self.requests.append(operation)
        if operation in self.failing:
            raise ObjectStoreError(operation, name, "the connection was reset")
        hook = self.before.get(operation)
        if hook is not None:
            hook()

    def taken(self) -> list[str]:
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


class Clock:
    """A monotonic clock a test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def role(subject: str = "support", principal: EntityRef = ALICE) -> GrantSpec:
    return GrantSpec(principal=principal, kind="role", subject=subject)


def roles_of(store: GrantStore, principal: EntityRef = ALICE) -> tuple[str, ...]:
    found = store.get_principal(principal, now=NOW)
    return () if found is None else found.roles


def names(store: ObjectStore) -> list[str]:
    return list(store.list_names(""))


# --- where things are kept ----------------------------------------------------------------


def test_a_principals_grants_are_one_document_and_the_graph_is_another() -> None:
    objects = InMemoryObjectStore()
    store = ObjectGrantStore(objects)
    store.grant(role("support"))
    store.grant(role("auditor"))
    store.grant(role("support", BOB))
    store.add_entity(Entity(EntityRef("Role", "support"), parents=(EntityRef("Group", "staff"),)))

    held = names(objects)

    assert len(held) == 3
    assert held[0] == "grants/entities.json"
    assert all(
        name.startswith("grants/principals/") and name.endswith(".json") for name in held[1:]
    )
    assert isinstance(store, GrantStore) and isinstance(store, SupportsGrantListing)


def test_a_document_is_plain_json_that_says_whose_it_is() -> None:
    objects = InMemoryObjectStore()
    record = ObjectGrantStore(objects, prefix="/acme/grants/").grant(role(), now=NOW)

    (name,) = names(objects)
    stored = objects.read(name)
    assert stored is not None
    document = json.loads(stored.body)

    assert name.startswith("acme/grants/principals/")
    assert document["version"] == 1
    assert document["principal"] == {"type": "User", "id": "alice"}
    assert [grant["id"] for grant in document["grants"]] == [record.id]


@pytest.mark.parametrize(
    "principal",
    [
        EntityRef("User", "alice"),
        EntityRef("Agent", "alice"),
        EntityRef("User", 'o"brien'),
        EntityRef("User", "team/alice"),
        EntityRef("User", "../../etc/passwd"),
        EntityRef("User", "alice@example.com"),
        EntityRef("Service::Account", "billing worker #2"),
        EntityRef("User", "zürich-東京-\U0001f600"),
        EntityRef("User", "a" * 300),
        EntityRef("User", ""),
    ],
    ids=lambda principal: f"{principal.type}:{principal.id[:16]!r}",
)
def test_any_principal_has_a_document_of_its_own_and_an_id_that_leads_back_to_it(
    principal: EntityRef,
) -> None:
    objects = InMemoryObjectStore()
    store = ObjectGrantStore(objects)
    other = store.grant(role("bystander", EntityRef("User", "somebody-else")))

    record = store.grant(role("support", principal), now=NOW)

    (name,) = [name for name in names(objects) if other.id.partition(".")[2] not in name]
    token = name.removeprefix("grants/principals/").removesuffix(".json")
    # Safe as one path segment and as one word on a command line.
    assert token.isascii() and all(ch.isalnum() or ch in "-_" for ch in token)
    assert record.id.endswith(f".{token}")
    assert all(ch.isalnum() or ch in "-_." for ch in record.id) and record.id[0].isalnum()
    assert roles_of(store, principal) == ("support",)
    revoked = store.revoke(record.id, now=NOW)
    assert revoked.spec.principal == principal and revoked.revoked_at == NOW
    assert roles_of(store, principal) == ()
    assert roles_of(store, EntityRef("User", "somebody-else")) == ("bystander",)


def test_two_principals_whose_type_and_id_run_together_alike_are_kept_apart() -> None:
    store = ObjectGrantStore(InMemoryObjectStore())
    store.grant(role("one", EntityRef("A", 'b"::"c')))
    store.grant(role("two", EntityRef('A::"b"', "c")))

    assert roles_of(store, EntityRef("A", 'b"::"c')) == ("one",)
    assert roles_of(store, EntityRef('A::"b"', "c")) == ("two",)


def test_a_principal_that_cannot_be_named_holds_nothing_and_cannot_be_granted_to() -> None:
    store = ObjectGrantStore(InMemoryObjectStore())
    unpaired = EntityRef("User", "half-a-pair-" + chr(0xD83D))

    assert store.get_principal(unpaired) is None
    assert store.grants_for(unpaired) == ()
    with pytest.raises(ConfigurationError, match="cannot name a document"):
        store.grant(role("support", unpaired))


# --- the id says where the grant is -------------------------------------------------------


def test_a_revocation_reads_one_document_and_writes_it_back() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    for index in range(20):
        store.grant(role("support", EntityRef("User", f"user-{index}")))
    record = store.grant(role("support"))
    objects.taken()

    store.revoke(record.id)

    assert objects.taken() == ["read", "write_if_unchanged"]


@pytest.mark.parametrize(
    "grant_id",
    [
        "kit-no-such-grant",
        "",
        ".",
        "0123456789abcdef0123456789abcdef",
        "0123456789abcdef0123456789abcdef.",
        "0123456789abcdef0123456789abcdef.not base64!",
        "0123456789abcdef0123456789abcdef.bm90LWpzb24",
        "0123456789abcdef0123456789abcdef.WyJVc2VyIl0",
        "0123456789abcdef0123456789abcdef.WzEsMl0",
        "0123456789ABCDEF0123456789ABCDEF.WyJVc2VyIiwiYWxpY2UiXQ",
        "short.WyJVc2VyIiwiYWxpY2UiXQ",
        "0123456789abcdef0123456789abcdef.WyJVc2VyIiwiYWxpY2UiXQ==",
        "0123456789abcdef0123456789abcdef.../../entities",
    ],
)
def test_an_id_this_store_could_not_have_issued_names_no_grant(grant_id: str) -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    kept = store.grant(role())
    objects.taken()

    with pytest.raises(ConfigurationError, match="holds no grant with id"):
        store.revoke(grant_id)

    assert objects.taken() == [], "an id that cannot be decoded costs no request"
    assert [record.id for record in store.grants_for(ALICE)] == [kept.id]


def test_a_well_formed_id_for_a_grant_that_was_never_made_names_no_grant() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    kept = store.grant(role())
    stranger = "0" * 32 + "." + kept.id.partition(".")[2]
    nobody = "0" * 32 + ".WyJVc2VyIiwibm9ib2R5Il0"
    objects.taken()

    for grant_id in (stranger, nobody):
        with pytest.raises(ConfigurationError, match="holds no grant with id"):
            store.revoke(grant_id)

    # Each was looked for where its id said it would be, and nothing was written.
    assert objects.taken() == ["read", "read"]
    assert store.grants_for(ALICE)[0].revoked_at is None


def test_revoking_twice_returns_the_first_revocation_and_writes_once() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    record = store.grant(role())
    first = store.revoke(record.id, revoked_by="carol", reason="left", now=NOW)
    objects.taken()

    again = store.revoke(record.id, revoked_by="dave", reason="again", now=NOW + timedelta(days=1))

    assert again == first
    assert (again.revoked_by, again.revoked_reason, again.revoked_at) == ("carol", "left", NOW)
    assert objects.taken() == ["read"]


# --- what an operation costs --------------------------------------------------------------


def test_a_request_is_one_read_whether_or_not_the_principal_is_known() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    store.grant(role())
    objects.taken()

    assert roles_of(store) == ("support",)
    assert store.get_principal("nobody") is None

    assert objects.taken() == ["read", "read"]


def test_a_first_grant_is_a_read_and_a_create_and_a_later_one_a_read_and_a_replace() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)

    store.grant(role("support"))
    assert objects.taken() == ["read", "write_if_absent"]

    store.grant(role("auditor"))
    assert objects.taken() == ["read", "write_if_unchanged"]


def test_a_grant_that_would_be_refused_never_reaches_the_store() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)

    with pytest.raises(ConfigurationError, match="cannot be satisfied"):
        store.grant(
            GrantSpec(
                principal=ALICE,
                kind="constraint",
                subject="limit",
                constraint=ArgumentConstraint(minimum=10, maximum=1),
            )
        )

    assert objects.taken() == []


def test_listing_every_grant_is_one_listing_and_one_read_per_principal() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    for index in range(4):
        store.grant(role("support", EntityRef("User", f"user-{index}")))
        store.grant(role("auditor", EntityRef("User", f"user-{index}")))
    objects.taken()

    assert len(store.all_grants()) == 8

    assert objects.taken() == ["list_names"] + ["read"] * 4


def test_every_grant_is_listed_by_when_it_was_made_across_principals() -> None:
    store = ObjectGrantStore(InMemoryObjectStore())
    made = [
        store.grant(role(f"role-{index}", principal), now=NOW + timedelta(minutes=index))
        for index, principal in enumerate([BOB, ALICE, BOB, ALICE, EntityRef("Agent", "x"), BOB])
    ]

    assert [record.id for record in store.all_grants()] == [record.id for record in made]


# --- full fidelity ------------------------------------------------------------------------


def test_a_constraint_comes_back_with_its_default_and_without_one_it_never_had() -> None:
    objects = InMemoryObjectStore()
    store = ObjectGrantStore(objects)
    listed = ArgumentConstraint(allow=("c-1", "c-2"), default="c-1")
    bounded = ArgumentConstraint(minimum=1, maximum=50)
    nothing = ArgumentConstraint(allow=("eu", None), default=None)
    for subject, constraint in (("customer_id", listed), ("limit", bounded), ("region", nothing)):
        store.grant(
            GrantSpec(
                principal=ALICE,
                kind="constraint",
                subject=subject,
                constraint=constraint,
                action='Action::"tool.search"',
                expires_at=NOW + timedelta(days=30),
                granted_by="carol",
                reason="onboarding",
            ),
            now=NOW,
        )

    # Read through a second handle: nothing here was kept in memory by the first.
    reread = ObjectGrantStore(objects)
    principal = reread.get_principal(ALICE, now=NOW)
    assert principal is not None
    held = principal.constraints_for(SEARCH).arguments

    assert held["customer_id"].default == "c-1" and held["customer_id"].has_default
    assert not held["limit"].has_default
    assert held["region"].has_default and held["region"].default is None
    assert held["limit"].model_dump() == bounded.model_dump()
    records = reread.grants_for(ALICE, include_inactive=True)
    assert [record.spec.granted_by for record in records] == ["carol"] * 3
    assert all(record.spec.expires_at == NOW + timedelta(days=30) for record in records)
    assert all(record.granted_at == NOW for record in records)
    # The rendering for an audit record still withholds the default's value, as it always does.
    described = records[0].as_record()["constraint"]
    assert isinstance(described, dict) and "default" not in described
    assert described["has_default"] is True


def test_the_seeded_graph_round_trips_and_is_all_that_entities_returns() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    assert store.entities() == ()
    assert objects.taken() == ["read"]

    staff = Entity(EntityRef("Group", "staff"), attributes={"region": "eu", "tier": 2})
    support = Entity(EntityRef("Role", "support"), parents=(EntityRef("Group", "staff"),))
    store.add_entity(staff)
    store.add_entity(support)
    store.grant(role("auditor"))
    objects.taken()

    graph = ObjectGrantStore(objects).entities()

    assert objects.taken() == ["read"], "the graph is one object, however many grants there are"
    assert [node.uid for node in graph] == [staff.uid, support.uid]
    assert graph[0].as_json() == staff.as_json()
    assert graph[1].parents == (EntityRef("Group", "staff"),)
    # The role a grant points at is not added, and no principal is in the graph.
    assert EntityRef("Role", "auditor") not in {node.uid for node in graph}
    assert ALICE not in {node.uid for node in graph}

    store.add_entity(Entity(EntityRef("Group", "staff"), attributes={"region": "us"}))
    assert [node.attributes for node in store.entities()] == [{"region": "us"}, {}]


# --- two writers at once ------------------------------------------------------------------


def test_a_grant_that_loses_the_write_is_applied_to_what_the_other_writer_wrote() -> None:
    objects = Recording()
    ours = ObjectGrantStore(objects)
    theirs = ObjectGrantStore(objects.inner)
    ours.grant(role("first"))
    interrupted: list[GrantRecord] = []

    def another_writer_gets_in_first() -> None:
        if not interrupted:
            interrupted.append(theirs.grant(role("theirs")))

    objects.before["write_if_unchanged"] = another_writer_gets_in_first
    objects.taken()

    mine = ours.grant(role("ours"))

    assert objects.taken() == ["read", "write_if_unchanged", "read", "write_if_unchanged"]
    assert roles_of(ours) == ("first", "theirs", "ours")
    assert [record.id for record in ours.grants_for(ALICE)][1:] == [interrupted[0].id, mine.id]


def test_a_revocation_that_loses_the_write_keeps_the_grant_the_other_writer_added() -> None:
    objects = Recording()
    ours = ObjectGrantStore(objects)
    theirs = ObjectGrantStore(objects.inner)
    doomed = ours.grant(role("doomed"))
    done: list[None] = []

    def another_writer_gets_in_first() -> None:
        if not done:
            done.append(None)
            theirs.grant(role("added-meanwhile"))

    objects.before["write_if_unchanged"] = another_writer_gets_in_first

    ours.revoke(doomed.id)

    assert roles_of(theirs) == ("added-meanwhile",)
    assert len(theirs.grants_for(ALICE, include_inactive=True)) == 2


def test_two_first_grants_to_one_principal_both_land() -> None:
    objects = Recording()
    ours = ObjectGrantStore(objects)
    theirs = ObjectGrantStore(objects.inner)
    done: list[None] = []

    def another_writer_creates_the_document() -> None:
        if not done:
            done.append(None)
            theirs.grant(role("theirs"))

    objects.before["write_if_absent"] = another_writer_creates_the_document

    ours.grant(role("ours"))

    assert objects.taken() == ["read", "write_if_absent", "read", "write_if_unchanged"]
    assert roles_of(ours) == ("theirs", "ours")


def test_a_writer_that_keeps_losing_gives_up_and_says_so_having_granted_nothing() -> None:
    objects = Recording()
    ours = ObjectGrantStore(objects, name="bucket")
    theirs = ObjectGrantStore(objects.inner)
    ours.grant(role("first"))
    churn = iter(range(1000))
    objects.before["write_if_unchanged"] = lambda: theirs.grant(role(f"churn-{next(churn)}"))
    objects.taken()

    with pytest.raises(ConfigurationError) as gave_up:
        ours.grant(role("ours"))

    assert "another writer changed them on each of 8 attempts" in str(gave_up.value)
    assert "'bucket'" in str(gave_up.value)
    assert objects.taken() == ["read", "write_if_unchanged"] * 8
    assert "ours" not in roles_of(theirs)


def test_a_write_the_store_made_and_reported_refused_is_not_made_twice() -> None:
    # The answer to a write can be lost after the store accepted it; the SDK sends it again
    # and is told the document has changed. It has: this writer changed it.
    class AnswersNoAfterWriting(Recording):
        lose_next = False

        def write_if_unchanged(self, name: str, body: bytes, version: str) -> bool:
            written = super().write_if_unchanged(name, body, version)
            if self.lose_next and written:
                self.lose_next = False
                return False
            return written

    objects = AnswersNoAfterWriting()
    store = ObjectGrantStore(objects)
    first = store.grant(role("first"))
    objects.lose_next = True

    second = store.grant(role("second"))

    assert [record.id for record in store.grants_for(ALICE)] == [first.id, second.id]

    objects.lose_next = True
    revoked = store.revoke(first.id, revoked_by="carol", now=NOW)

    assert (revoked.revoked_by, revoked.revoked_at) == ("carol", NOW)
    assert roles_of(store) == ("second",)


# --- the cache ----------------------------------------------------------------------------


def test_with_no_cache_every_request_reads_the_store() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    store.grant(role())
    objects.taken()

    for _ in range(3):
        roles_of(store)

    assert store.cache_seconds == 0
    assert objects.taken() == ["read"] * 3


def test_a_cache_answers_from_its_copy_for_its_lifetime_and_then_reads_again() -> None:
    objects = Recording()
    clock = Clock()
    store = ObjectGrantStore(objects, cache_seconds=30, clock=clock)
    ObjectGrantStore(objects.inner).grant(role())

    assert roles_of(store) == ("support",)
    clock.now += 29.9
    assert roles_of(store) == ("support",)
    assert objects.taken() == ["read"]

    clock.now += 0.1
    assert roles_of(store) == ("support",)
    assert objects.taken() == ["read"], "at its lifetime the copy is no longer used"


def test_a_cache_delays_another_instances_revocation_by_its_lifetime_and_no_longer() -> None:
    objects = InMemoryObjectStore()
    clock = Clock()
    warm = ObjectGrantStore(objects, cache_seconds=60, clock=clock)
    admin = ObjectGrantStore(objects)
    record = admin.grant(role())
    assert roles_of(warm) == ("support",)

    admin.revoke(record.id)

    assert roles_of(admin) == ()
    assert roles_of(warm) == ("support",), "this is what a cache costs"
    clock.now += 59
    assert roles_of(warm) == ("support",)
    clock.now += 1
    assert roles_of(warm) == ()


def test_a_cache_delays_another_instances_grant_to_an_unknown_principal_too() -> None:
    objects = InMemoryObjectStore()
    clock = Clock()
    warm = ObjectGrantStore(objects, cache_seconds=60, clock=clock)
    assert warm.get_principal(ALICE) is None

    ObjectGrantStore(objects).grant(role())

    assert warm.get_principal(ALICE) is None
    clock.now += 60
    assert roles_of(warm) == ("support",)


def test_a_change_made_through_a_handle_is_never_hidden_from_it_by_its_own_cache() -> None:
    objects = Recording()
    clock = Clock()
    store = ObjectGrantStore(objects, cache_seconds=3600, clock=clock)
    assert store.get_principal(ALICE) is None

    first = store.grant(role("support"))
    assert roles_of(store) == ("support",)
    second = store.grant(role("auditor"))
    assert roles_of(store) == ("support", "auditor")
    store.revoke(first.id)
    assert roles_of(store) == ("auditor",)
    store.revoke(second.id)
    assert roles_of(store) == ()

    # And none of those four answers cost a read: the handle knew what it had written.
    assert objects.taken().count("read") == 1 + 4


def test_the_administrators_listing_is_never_answered_from_the_cache() -> None:
    objects = InMemoryObjectStore()
    warm = ObjectGrantStore(objects, cache_seconds=3600, clock=Clock())
    admin = ObjectGrantStore(objects)
    record = admin.grant(role())
    roles_of(warm)

    admin.revoke(record.id)

    assert warm.grants_for(ALICE) == ()
    assert warm.all_grants() == ()


def test_a_copy_is_dropped_when_a_write_through_the_handle_fails() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects, cache_seconds=3600, clock=Clock())
    store.grant(role("support"))
    ObjectGrantStore(objects.inner).grant(role("added-elsewhere"))
    objects.failing = {"write_if_unchanged"}

    with pytest.raises(ConfigurationError):
        store.grant(role("never"))

    objects.failing = set()
    assert roles_of(store) == ("support", "added-elsewhere")


@pytest.mark.parametrize("lifetime", [-1, -0.5, float("nan"), True, "30", None])
def test_a_cache_lifetime_that_is_not_zero_or_more_seconds_is_refused(lifetime: object) -> None:
    with pytest.raises(ConfigurationError, match="cache lifetime of zero or more seconds"):
        ObjectGrantStore(InMemoryObjectStore(), cache_seconds=lifetime)  # type: ignore[arg-type]


def test_a_cache_does_not_grow_without_bound() -> None:
    clock = Clock()
    store = ObjectGrantStore(InMemoryObjectStore(), cache_seconds=60, clock=clock)

    for index in range(5000):
        store.get_principal(f"visitor-{index}")

    assert len(store._cache) <= 4096


# --- the store fails ----------------------------------------------------------------------


def test_a_store_that_cannot_be_read_is_an_error_and_never_a_principal_with_no_grants() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects, name="bucket")
    store.grant(role())
    objects.failing = {"read"}

    with pytest.raises(ConfigurationError) as failed:
        store.get_principal(ALICE)

    assert "grant store 'bucket' cannot read the grants of" in str(failed.value)
    assert "the connection was reset" in str(failed.value)
    assert isinstance(failed.value.__cause__, ObjectStoreError)
    with pytest.raises(ConfigurationError):
        store.grants_for(ALICE)
    with pytest.raises(ConfigurationError, match="cannot read its entity graph"):
        store.entities()


def test_a_cache_does_not_remember_a_failure_as_an_answer() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects, cache_seconds=3600, clock=Clock())
    ObjectGrantStore(objects.inner).grant(role())
    objects.failing = {"read"}
    with pytest.raises(ConfigurationError):
        store.get_principal(ALICE)

    objects.failing = set()

    assert roles_of(store) == ("support",)


@pytest.mark.parametrize("operation", ["read", "write_if_absent"])
def test_a_store_that_fails_during_a_grant_grants_nothing(operation: str) -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    objects.failing = {operation}

    with pytest.raises(ConfigurationError, match="cannot write the grants of"):
        store.grant(role())

    objects.failing = set()
    assert store.get_principal(ALICE) is None


def test_a_store_that_fails_during_a_revocation_leaves_the_grant_standing() -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    record = store.grant(role())
    objects.failing = {"write_if_unchanged"}

    with pytest.raises(ConfigurationError, match="the connection was reset"):
        store.revoke(record.id)

    objects.failing = set()
    assert roles_of(store) == ("support",)


@pytest.mark.parametrize("operation", ["list_names", "read"])
def test_a_store_that_fails_during_a_listing_does_not_return_part_of_it(operation: str) -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    store.grant(role())
    store.grant(role("support", BOB))
    objects.failing = {operation}

    with pytest.raises(ConfigurationError):
        store.all_grants()


# --- what is in the store is not what was written -----------------------------------------

Document = dict[str, Any]


def document_name(objects: ObjectStore) -> str:
    (name,) = [name for name in names(objects) if "/principals/" in name]
    return name


def rewrite(objects: InMemoryObjectStore, change: Callable[[Document], object]) -> None:
    """Replace the one grant document in a store with what ``change`` returns for it."""
    name = document_name(objects)
    stored = objects.read(name)
    assert stored is not None
    body = json.dumps(change(json.loads(stored.body))).encode()
    assert objects.write_if_unchanged(name, body, stored.version)


def _later_version(document: Document) -> object:
    return {**document, "version": 2}


def _no_version(document: Document) -> object:
    return {key: value for key, value in document.items() if key != "version"}


def _not_an_object(document: Document) -> object:
    return [document]


def _grants_not_a_list(document: Document) -> object:
    return {**document, "grants": {"not": "a list"}}


def _a_grant_with_no_spec(document: Document) -> object:
    del document["grants"][0]["spec"]
    return document


def _a_repeated_id(document: Document) -> object:
    return {**document, "grants": document["grants"] * 2}


def _somebody_elses_grant(document: Document) -> object:
    document["grants"][0]["spec"]["principal"] = ["User", "mallory"]
    return document


@pytest.mark.parametrize(
    ("change", "complaint"),
    [
        (_later_version, "format version 2"),
        (_no_version, "format version None"),
        (_not_an_object, "its top level is a list"),
        (_grants_not_a_list, "'grants' is a dict"),
        (_a_grant_with_no_spec, "grant 1 is unreadable"),
        (_a_repeated_id, "more than once"),
        (_somebody_elses_grant, 'belongs to User::"mallory"'),
    ],
    ids=[
        "a-later-version",
        "no-version",
        "not-an-object",
        "grants-not-a-list",
        "a-grant-with-no-spec",
        "a-repeated-id",
        "somebody-elses-grant",
    ],
)
def test_a_document_that_cannot_be_understood_is_an_error_and_not_an_empty_principal(
    change: Callable[[Document], object], complaint: str
) -> None:
    objects = InMemoryObjectStore()
    store = ObjectGrantStore(objects)
    record = store.grant(role())
    rewrite(objects, change)

    with pytest.raises(ConfigurationError, match=complaint):
        store.get_principal(ALICE)
    with pytest.raises(ConfigurationError, match=complaint):
        store.all_grants()
    # And it is not rewritten by a writer that only half understood it.
    before = objects.read(document_name(objects))
    with pytest.raises(ConfigurationError, match=complaint):
        store.grant(role("auditor"))
    with pytest.raises(ConfigurationError, match=complaint):
        store.revoke(record.id)
    assert objects.read(document_name(objects)) == before


def test_a_document_that_is_not_json_is_an_error() -> None:
    objects = InMemoryObjectStore()
    store = ObjectGrantStore(objects)
    store.grant(role())
    name = document_name(objects)
    stored = objects.read(name)
    assert stored is not None
    objects.write_if_unchanged(name, b"\xff\xfe not json", stored.version)

    with pytest.raises(ConfigurationError, match="it is not JSON"):
        store.get_principal(ALICE)


def test_something_else_among_the_documents_stops_a_listing() -> None:
    objects = InMemoryObjectStore()
    store = ObjectGrantStore(objects)
    store.grant(role())
    objects.write_if_absent("grants/principals/README.txt", b"hello")

    with pytest.raises(ConfigurationError, match="which is not a principal's grants"):
        store.all_grants()
    assert roles_of(store) == ("support",), "one principal's read does not depend on the rest"


@pytest.mark.parametrize(
    ("body", "complaint"),
    [
        (b"{nope", "it is not JSON"),
        (b'{"version": 1, "entities": {}}', "'entities' is a dict"),
        (b'{"version": 1, "entities": [{"uid": "Role::x"}]}', "entity 1 is not an entity"),
        (
            b'{"version": 1, "entities": [{"uid": {"type": "Role", "id": "x"}, "parents": [3]}]}',
            "entity 1 is not an entity",
        ),
        (b'{"version": 7, "entities": []}', "format version 7"),
    ],
)
def test_a_graph_that_cannot_be_understood_is_an_error_and_is_not_rewritten(
    body: bytes, complaint: str
) -> None:
    objects = InMemoryObjectStore()
    objects.write_if_absent("grants/entities.json", body)
    store = ObjectGrantStore(objects)

    with pytest.raises(ConfigurationError, match=complaint):
        store.entities()
    with pytest.raises(ConfigurationError, match=complaint):
        store.add_entity(Entity(EntityRef("Role", "support")))
    stored = objects.read("grants/entities.json")
    assert stored is not None and stored.body == body


# --- what cannot be written down ----------------------------------------------------------


@pytest.mark.parametrize(
    "value", [object(), "half-a-pair-" + chr(0xD83D)], ids=["an-object", "a-lone-surrogate"]
)
def test_a_grant_whose_value_cannot_be_written_as_json_is_refused_and_nothing_is_stored(
    value: object,
) -> None:
    objects = Recording()
    store = ObjectGrantStore(objects)
    store.grant(role("support"))
    objects.taken()

    with pytest.raises(ConfigurationError, match="cannot render the grants of"):
        store.grant(GrantSpec(principal=ALICE, kind="attribute", subject="note", value=value))

    assert "write_if_unchanged" not in objects.taken()
    assert [record.spec.subject for record in store.grants_for(ALICE)] == ["support"]
