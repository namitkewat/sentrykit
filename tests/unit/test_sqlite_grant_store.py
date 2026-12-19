"""The SQLite grant store: the JSON store's meaning, with a database's writes.

Two claims carry this file. The first is that nothing about what a grant *means* changed: a
principal materialized from SQLite is compared, whole, with the one the JSON store and the
in-memory store produce from the same grants, and every refusal a store owes at the write —
an unsatisfiable constraint, a key that names no action — is asserted here against this
backend rather than assumed from the class it extends.

The second is the reason the backend exists. Every mutation is one transaction, so two
processes granting at once both land; a mutation that cannot commit did not happen; and a
change made by anything that can open the file — another store, another process, a person
with a SQL prompt — is seen by a store that is already running.

Time is always fixed, with an explicit ``now=`` where the API takes one and ``freeze_time``
where it reads the clock, because ``grants_for`` consults the wall clock to decide what is
still active.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import textwrap
import threading
from collections.abc import Callable, Generator, Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest
from freezegun import freeze_time

from sentrykit.audit import AuditTrail, AuthzAuditRecord
from sentrykit.cedar import Entity, EntityRef
from sentrykit.constraints import ArgumentConstraint
from sentrykit.context import Principal
from sentrykit.errors import ConfigurationError
from sentrykit.registry import parse_dsn
from sentrykit.stores import sqlite as sqlite_backend
from sentrykit.stores.base import (
    GrantRecord,
    GrantSpec,
    GrantStore,
    SupportsClose,
    SupportsGrantListing,
)
from sentrykit.stores.jsonfile import JsonFileGrantStore
from sentrykit.stores.memory import InMemoryGrantStore
from sentrykit.stores.sqlite import SCHEMA_VERSION, SqliteAuditSink, SqliteGrantStore

pytestmark = pytest.mark.unit

StoreFactory = Callable[..., SqliteGrantStore]

ALICE = EntityRef("User", "alice")
BOB = EntityRef("User", "bob")
SEARCH = EntityRef("Action", "tool.search_orders")

MONDAY = datetime(2026, 8, 17, 12, 0, tzinfo=UTC)
TUESDAY = datetime(2026, 8, 18, 12, 0, tzinfo=UTC)
FRIDAY = datetime(2026, 8, 21, 12, 0, tzinfo=UTC)


@pytest.fixture
def database(tmp_path: Path) -> Path:
    return tmp_path / "grants.db"


@pytest.fixture
def open_store(database: Path) -> Iterator[StoreFactory]:
    """Open stores over the test's database, and close every one of them afterwards.

    A second store over the same path stands in for a second process: it has its own
    connection and its own in-memory state, and shares nothing with the first but the file.
    """
    opened: list[SqliteGrantStore] = []

    def build(path: Path | None = None, **options: object) -> SqliteGrantStore:
        store = SqliteGrantStore(path or database, **options)  # type: ignore[arg-type]
        opened.append(store)
        return store

    yield build
    for store in opened:
        store.close()


@contextlib.contextmanager
def _raw(path: Path) -> Generator[sqlite3.Connection, None, None]:
    """An ordinary connection to the database, as anybody who can open the file would get."""
    connection = sqlite3.connect(str(path), isolation_level=None)
    try:
        yield connection
    finally:
        connection.close()


def _role(subject: str = "support", **extra: object) -> GrantSpec:
    return GrantSpec(principal=ALICE, kind="role", subject=subject, **extra)  # type: ignore[arg-type]


def _limit(maximum: int, action: str = "tool.search_orders") -> GrantSpec:
    return GrantSpec(
        principal=ALICE,
        kind="constraint",
        subject="limit",
        action=action,
        constraint=ArgumentConstraint(maximum=maximum),
    )


def _revision(path: Path) -> int:
    with _raw(path) as connection:
        (revision,) = connection.execute("SELECT revision FROM grant_changes").fetchone()
    return int(revision)


def _edit_records(path: Path, edit: Callable[[dict[str, object]], None]) -> None:
    """Rewrite every stored grant by hand, the way somebody with a SQL prompt would."""
    with _raw(path) as connection:
        for position, text in connection.execute("SELECT position, record FROM grants").fetchall():
            record = json.loads(text)
            edit(record)
            connection.execute(
                "UPDATE grants SET record = ? WHERE position = ?", (json.dumps(record), position)
            )


def _count_loads(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Count how many times a store re-reads the grant table, through the decode step."""
    original = sqlite_backend._decode_grants
    seen: list[int] = []

    def counting(raw: object, path: Path, name: str) -> list[GrantRecord]:
        seen.append(1)
        return original(raw, path, name)

    monkeypatch.setattr(sqlite_backend, "_decode_grants", counting)
    return seen


def _every_kind(store: GrantStore) -> None:
    """Make one grant of each kind, plus a second principal, an expiry and a revocation."""
    store.grant(_role(), now=MONDAY)
    store.grant(_role("auditor", expires_at=TUESDAY), now=MONDAY)
    store.grant(GrantSpec(principal=ALICE, kind="parent", subject='Team::"payments"'), now=MONDAY)
    store.grant(
        GrantSpec(principal=ALICE, kind="attribute", subject="clearance_level", value=7),
        now=MONDAY,
    )
    store.grant(
        GrantSpec(principal=ALICE, kind="attribute", subject="clearance_level", value=9),
        now=TUESDAY,
    )
    store.grant(
        GrantSpec(
            principal=ALICE,
            kind="constraint",
            subject="customer_id",
            constraint=ArgumentConstraint(allow=("c-1", "c-2"), default="c-1"),
            action='Action::"tool.search_orders"',
        ),
        now=MONDAY,
    )
    store.grant(_limit(50, action=" tool.search_orders "), now=MONDAY)
    store.grant(
        GrantSpec(
            principal=ALICE,
            kind="constraint",
            subject="region",
            constraint=ArgumentConstraint(pattern="[a-z]{2}-[a-z]+"),
            action="*",
        ),
        now=MONDAY,
    )
    withdrawn = store.grant(_role("contractor"), now=MONDAY)
    store.revoke(withdrawn.id, revoked_by="root", reason="left", now=TUESDAY)
    store.grant(GrantSpec(principal=BOB, kind="role", subject="guest"), now=MONDAY)


# --- an empty database ---------------------------------------------------------------------


def test_the_store_satisfies_the_grant_store_contract(open_store: StoreFactory) -> None:
    store = open_store()

    assert isinstance(store, GrantStore)
    assert isinstance(store, SupportsClose)
    assert store.name == "sqlite"
    assert store.namespace is None


def test_a_store_over_a_new_database_is_empty(open_store: StoreFactory) -> None:
    store = open_store()

    assert store.get_principal("alice", now=TUESDAY) is None
    assert store.grants_for("alice") == ()
    assert store.entities() == ()


def test_the_store_creates_the_database_and_its_parent_directories(
    tmp_path: Path, open_store: StoreFactory
) -> None:
    path = tmp_path / "var" / "state" / "grants.db"

    open_store(path).grant(_role(), now=MONDAY)

    assert path.is_file()
    with _raw(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (SCHEMA_VERSION,)
        assert connection.execute("PRAGMA journal_mode").fetchone() == ("wal",)


def test_a_principal_the_store_has_never_heard_of_materializes_to_none(
    open_store: StoreFactory,
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)

    assert store.get_principal("mallory", now=TUESDAY) is None


# --- the round trip ------------------------------------------------------------------------


def test_a_role_grant_round_trips_through_the_database(open_store: StoreFactory) -> None:
    open_store().grant(_role(), now=MONDAY)

    reopened = open_store()
    principal = reopened.get_principal("alice", now=TUESDAY)

    assert principal is not None
    assert principal.roles == ("support",)
    assert [record.spec.subject for record in reopened.grants_for("alice")] == ["support"]


def test_a_parent_grant_round_trips_through_the_database(open_store: StoreFactory) -> None:
    open_store().grant(
        GrantSpec(principal=ALICE, kind="parent", subject='Team::"payments"'), now=MONDAY
    )

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    assert principal.parents == (EntityRef("Team", "payments"),)


def test_an_attribute_grant_round_trips_a_non_string_value(open_store: StoreFactory) -> None:
    open_store().grant(
        GrantSpec(principal=ALICE, kind="attribute", subject="clearance_level", value=7),
        now=MONDAY,
    )

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    # Not "7": an integer that came back as a string would silently change what a numeric
    # Cedar comparison decides.
    assert principal.attributes["clearance_level"] == 7


def test_a_later_attribute_grant_overrides_an_earlier_one_after_a_reopen(
    open_store: StoreFactory,
) -> None:
    store = open_store()
    for value in (3, 7, 5):
        store.grant(
            GrantSpec(principal=ALICE, kind="attribute", subject="clearance_level", value=value),
            now=MONDAY,
        )

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    assert principal.attributes["clearance_level"] == 5


def test_a_constraint_grant_round_trips_its_allow_set_and_default(
    open_store: StoreFactory,
) -> None:
    open_store().grant(
        GrantSpec(
            principal=ALICE,
            kind="constraint",
            subject="customer_id",
            constraint=ArgumentConstraint(allow=("c-1", "c-2"), default="c-1"),
            action='Action::"tool.search_orders"',
        ),
        now=MONDAY,
    )

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    constraint = principal.constraints_for(SEARCH).arguments["customer_id"]
    assert constraint.allow == ("c-1", "c-2")
    assert constraint.default == "c-1"
    assert constraint.has_default


def test_a_constraint_with_no_default_does_not_acquire_one_on_the_way_through_the_database(
    open_store: StoreFactory,
) -> None:
    # ``has_default`` is derived from which fields were set, so a row that spelled out
    # ``"default": null`` would read back as a constraint that injects ``None``.
    open_store().grant(
        GrantSpec(
            principal=ALICE,
            kind="constraint",
            subject="customer_id",
            constraint=ArgumentConstraint(allow=("c-1",)),
            action='Action::"tool.search_orders"',
        ),
        now=MONDAY,
    )

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    assert not principal.constraints_for(SEARCH).arguments["customer_id"].has_default


def test_an_aware_expiry_and_the_rest_of_the_lifecycle_round_trip(
    open_store: StoreFactory,
) -> None:
    open_store().grant(
        _role(expires_at=FRIDAY, granted_by="root", reason="on-call rotation"), now=MONDAY
    )

    record = open_store().grants_for("alice", include_inactive=True)[0]

    assert record.granted_at == MONDAY
    assert record.spec.expires_at == FRIDAY
    assert record.spec.expires_at is not None
    assert record.spec.expires_at.tzinfo is not None
    assert record.spec.granted_by == "root"
    assert record.spec.reason == "on-call rotation"


def test_text_a_database_could_not_otherwise_hold_round_trips(open_store: StoreFactory) -> None:
    # A lone surrogate is a legal Python string and not legal UTF-8, so it cannot be bound
    # as it stands; the row carries the escape it reads back from.
    open_store().grant(
        GrantSpec(principal=ALICE, kind="attribute", subject="note", value="x\ud800y — ünï"),
        now=MONDAY,
    )

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    assert principal.attributes["note"] == "x\ud800y — ünï"


def test_a_seeded_entity_round_trips_with_its_attributes_and_parents(
    open_store: StoreFactory,
) -> None:
    open_store().add_entity(
        Entity(
            EntityRef("Team", "payments"),
            attributes={"tier": 2, "region": "eu"},
            parents=(EntityRef("Org", "acme"),),
        )
    )

    entities = {entity.uid: entity for entity in open_store().entities()}

    seeded = entities[EntityRef("Team", "payments")]
    assert seeded.attributes == {"tier": 2, "region": "eu"}
    assert seeded.parents == (EntityRef("Org", "acme"),)


def test_seeding_an_entity_again_replaces_it_rather_than_adding_a_second(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store()
    store.add_entity(Entity(EntityRef("Team", "payments"), attributes={"tier": 1}))
    store.add_entity(Entity(EntityRef("Team", "risk")))
    store.add_entity(Entity(EntityRef("Team", "payments"), attributes={"tier": 2}))

    reopened = open_store().entities()

    assert [entity.uid for entity in reopened] == [
        EntityRef("Team", "payments"),
        EntityRef("Team", "risk"),
    ]
    assert reopened[0].attributes == {"tier": 2}
    assert reopened == store.entities()


def test_a_seeded_principal_materializes_with_its_seeded_attributes(
    open_store: StoreFactory,
) -> None:
    open_store().add_entity(
        Entity(ALICE, attributes={"department": "ops"}, parents=(EntityRef("Team", "ops"),))
    )

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    assert principal.attributes == {"department": "ops"}
    assert principal.parents == (EntityRef("Team", "ops"),)


def test_the_reopened_store_answers_exactly_as_the_first_one_did(
    open_store: StoreFactory,
) -> None:
    first = open_store()
    first.add_entity(Entity(EntityRef("Role", "support")))
    _every_kind(first)
    expected_grants = first.grants_for("alice", include_inactive=True)
    expected_principal = first.get_principal("alice", now=TUESDAY)
    expected_entities = first.entities()

    reopened = open_store()

    assert reopened.grants_for("alice", include_inactive=True) == expected_grants
    assert reopened.get_principal("alice", now=TUESDAY) == expected_principal
    assert reopened.entities() == expected_entities


# --- the same meaning as the other stores ---------------------------------------------------


@pytest.mark.parametrize("moment", [MONDAY, TUESDAY, FRIDAY], ids=["monday", "tuesday", "friday"])
def test_a_principal_materialized_from_sqlite_equals_the_one_from_the_json_store(
    tmp_path: Path, open_store: StoreFactory, moment: datetime
) -> None:
    sqlite_store = open_store()
    json_store = JsonFileGrantStore(tmp_path / "grants.json")
    memory_store = InMemoryGrantStore()
    for store in (sqlite_store, json_store, memory_store):
        store.add_entity(Entity(EntityRef("Team", "payments"), attributes={"tier": 2}))
        _every_kind(store)

    # Reopened, so both are answering from what they persisted rather than from memory.
    from_sqlite = open_store()
    from_json = JsonFileGrantStore(tmp_path / "grants.json")

    for who in ("alice", "bob"):
        expected = memory_store.get_principal(who, now=moment)
        assert expected is not None
        assert from_sqlite.get_principal(who, now=moment) == expected
        assert from_json.get_principal(who, now=moment) == expected
    assert from_sqlite.entities() == from_json.entities() == memory_store.entities()
    assert [
        (record.spec, record.granted_at, record.revoked_at, record.revoked_by)
        for record in from_sqlite.grants_for("alice", include_inactive=True)
    ] == [
        (record.spec, record.granted_at, record.revoked_at, record.revoked_by)
        for record in from_json.grants_for("alice", include_inactive=True)
    ]


def test_the_materialized_principal_carries_every_kind_of_grant(open_store: StoreFactory) -> None:
    store = open_store()
    _every_kind(store)

    principal = open_store().get_principal("alice", now=MONDAY)

    assert principal is not None
    assert principal.roles == ("support", "auditor")
    assert principal.parents == (EntityRef("Team", "payments"),)
    assert principal.attributes == {"clearance_level": 9}
    constraints = principal.constraints_for(SEARCH).arguments
    assert set(constraints) == {"customer_id", "limit", "region"}
    assert constraints["limit"].maximum == 50


# --- lifecycle -----------------------------------------------------------------------------


def test_a_grant_applies_before_it_expires(open_store: StoreFactory) -> None:
    store = open_store()
    store.grant(_role(expires_at=FRIDAY), now=MONDAY)

    principal = store.get_principal("alice", now=TUESDAY)

    assert principal is not None
    assert principal.roles == ("support",)


def test_an_expired_grant_is_not_materialized(open_store: StoreFactory) -> None:
    store = open_store()
    store.grant(_role(expires_at=TUESDAY), now=MONDAY)

    principal = store.get_principal("alice", now=FRIDAY)

    assert principal is not None
    assert principal.roles == ()


def test_a_grant_expires_at_the_instant_it_names_and_not_after(open_store: StoreFactory) -> None:
    store = open_store()
    store.grant(_role(expires_at=TUESDAY), now=MONDAY)

    at_expiry = store.get_principal("alice", now=TUESDAY)

    assert at_expiry is not None
    assert at_expiry.roles == ()


def test_an_expired_grant_is_excluded_from_the_principal_but_kept_in_the_database(
    database: Path, open_store: StoreFactory
) -> None:
    with freeze_time(MONDAY):
        open_store().grant(_role(expires_at=TUESDAY))

    with freeze_time(FRIDAY):
        reopened = open_store()
        principal = reopened.get_principal("alice")

        assert principal is not None
        assert principal.roles == ()
        assert reopened.grants_for("alice") == ()
        assert len(reopened.grants_for("alice", include_inactive=True)) == 1

    with _raw(database) as connection:
        (text,) = connection.execute("SELECT record FROM grants").fetchone()
    assert json.loads(text)["spec"]["expires_at"] == "2026-08-18T12:00:00Z"


def test_a_grant_is_stamped_with_the_clock_when_no_moment_is_passed(
    open_store: StoreFactory,
) -> None:
    with freeze_time(TUESDAY):
        record = open_store().grant(_role())

    assert record.granted_at == TUESDAY


def test_a_revocation_persists_and_marks_rather_than_deletes(open_store: StoreFactory) -> None:
    store = open_store()
    record = store.grant(_role(), now=MONDAY)

    updated = store.revoke(record.id, revoked_by="root", reason="rotation ended", now=TUESDAY)

    reopened = open_store()
    held = reopened.grants_for("alice", include_inactive=True)
    assert held == (updated,)
    assert held[0].revoked_at == TUESDAY
    assert held[0].revoked_by == "root"
    assert held[0].revoked_reason == "rotation ended"
    # The grant is gone from the decision path but not from the record set.
    assert reopened.grants_for("alice") == ()
    principal = reopened.get_principal("alice", now=FRIDAY)
    assert principal is not None
    assert principal.roles == ()


def test_revoking_an_already_revoked_grant_keeps_the_first_revocation_and_writes_nothing(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store()
    record = store.grant(_role(), now=MONDAY)
    first = store.revoke(record.id, revoked_by="root", now=TUESDAY)
    before = _revision(database)

    again = store.revoke(record.id, revoked_by="someone-else", now=FRIDAY)

    assert again == first
    assert _revision(database) == before


def test_revoking_a_grant_that_does_not_exist_is_refused(open_store: StoreFactory) -> None:
    with pytest.raises(ConfigurationError, match="no grant with id"):
        open_store().revoke("no-such-grant")


def test_grants_are_listed_oldest_first(open_store: StoreFactory) -> None:
    store = open_store()
    for subject in ("first", "second", "third"):
        store.grant(_role(subject), now=MONDAY)

    listed = [record.spec.subject for record in open_store().grants_for("alice")]

    assert listed == ["first", "second", "third"]


def test_the_store_can_list_its_grants(open_store: StoreFactory) -> None:
    assert isinstance(open_store(), SupportsGrantListing)


def test_every_principals_grants_are_listed_oldest_first_after_a_reopen(
    open_store: StoreFactory,
) -> None:
    store = open_store()
    first = store.grant(_role("support"), now=MONDAY)
    second = store.grant(GrantSpec(principal=BOB, kind="role", subject="auditor"), now=MONDAY)
    third = store.grant(_role("oncall"), now=MONDAY)

    listed = open_store().all_grants()

    assert [record.id for record in listed] == [first.id, second.id, third.id]


def test_a_revoked_and_an_expired_grant_are_left_out_of_the_listing_by_default(
    open_store: StoreFactory,
) -> None:
    store = open_store()
    revoked = store.grant(_role("support"), now=MONDAY)
    expired = store.grant(_role("oncall", expires_at=TUESDAY), now=MONDAY)
    standing = store.grant(GrantSpec(principal=BOB, kind="role", subject="auditor"), now=MONDAY)
    store.revoke(revoked.id, revoked_by="root", now=TUESDAY)

    with freeze_time(FRIDAY):
        reopened = open_store()
        active = reopened.all_grants()
        history = reopened.all_grants(include_inactive=True)

    assert [record.id for record in active] == [standing.id]
    # The history keeps the order the grants were made in, not the order they ended in.
    assert [record.id for record in history] == [revoked.id, expired.id, standing.id]


def test_the_listing_sees_a_grant_another_store_made(open_store: StoreFactory) -> None:
    reader = open_store()
    assert reader.all_grants() == ()

    made = open_store().grant(_role(), now=MONDAY)

    assert [record.id for record in reader.all_grants()] == [made.id]


def test_a_closed_store_still_lists_its_grants(open_store: StoreFactory) -> None:
    store = open_store()
    made = store.grant(_role(), now=MONDAY)

    store.close()

    assert [record.id for record in store.all_grants()] == [made.id]


def test_the_store_contributes_the_nodes_its_edges_point_at_but_never_principals(
    open_store: StoreFactory,
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)
    store.grant(GrantSpec(principal=ALICE, kind="parent", subject='Team::"payments"'), now=MONDAY)

    uids = {entity.uid for entity in open_store().entities()}

    assert uids == {EntityRef("Role", "support"), EntityRef("Team", "payments")}


# --- what a store refuses at the write ------------------------------------------------------


@pytest.mark.parametrize(
    "constraint",
    [
        ArgumentConstraint(minimum=10, maximum=1),
        ArgumentConstraint(pattern="("),
        ArgumentConstraint(allow=("a", "b"), default="c"),
        ArgumentConstraint(maximum=5, default=50),
        ArgumentConstraint(allow=("a",), deny=("a",)),
    ],
    ids=[
        "inverted-bounds",
        "bad-pattern",
        "default-not-allowed",
        "default-too-large",
        "all-denied",
    ],
)
def test_a_constraint_no_value_can_satisfy_is_refused_at_the_write_and_nothing_is_stored(
    database: Path, open_store: StoreFactory, constraint: ArgumentConstraint
) -> None:
    store = open_store()
    before = _revision(database)

    with pytest.raises(ConfigurationError, match="cannot be satisfied"):
        store.grant(
            GrantSpec(principal=ALICE, kind="constraint", subject="limit", constraint=constraint)
        )

    assert store.grants_for("alice", include_inactive=True) == ()
    assert open_store().get_principal("alice") is None
    assert _revision(database) == before


def test_a_constraint_grant_that_carries_no_constraint_is_refused(
    open_store: StoreFactory,
) -> None:
    with pytest.raises(ConfigurationError, match="carries no constraint"):
        open_store().grant(GrantSpec(principal=ALICE, kind="constraint", subject="limit"))


@pytest.mark.parametrize(
    "spelling", ["Action::tool.search", 'Action::"tool.search', "tool search", "", '"x"']
)
def test_a_key_that_names_no_action_is_refused_at_the_write(
    open_store: StoreFactory, spelling: str
) -> None:
    store = open_store()

    with pytest.raises(ConfigurationError, match="does not name an action"):
        store.grant(_limit(100, spelling))

    assert store.grants_for("alice", include_inactive=True) == ()


@pytest.mark.parametrize(
    "spelling",
    [
        "tool.search_orders",
        " tool.search_orders",
        "tool.search_orders ",
        'Action::"tool.search_orders"',
        ' Action::"tool.search_orders" ',
    ],
)
def test_every_honest_spelling_of_an_action_is_stored_under_one_key(
    open_store: StoreFactory, spelling: str
) -> None:
    record = open_store().grant(_limit(100, spelling), now=MONDAY)

    stored = open_store().grants_for("alice")[0]
    principal = open_store().get_principal("alice", now=TUESDAY)

    assert record.spec.action == stored.spec.action == "tool.search_orders"
    assert principal is not None
    assert principal.constraints_for(SEARCH).arguments["limit"].maximum == 100


def test_a_parent_grant_whose_subject_names_no_entity_type_is_refused(
    open_store: StoreFactory,
) -> None:
    with pytest.raises(ConfigurationError):
        open_store().grant(GrantSpec(principal=ALICE, kind="parent", subject="payments"))


def test_a_grant_with_an_empty_subject_is_refused(open_store: StoreFactory) -> None:
    with pytest.raises(ConfigurationError, match="non-empty subject"):
        open_store().grant(_role("  "))


# --- a row that cannot be read ---------------------------------------------------------------


def test_a_constraint_grant_that_cannot_be_read_restricts_rather_than_frees(
    database: Path, open_store: StoreFactory
) -> None:
    open_store().grant(_limit(100), now=MONDAY)

    def drop_the_constraint(record: dict[str, object]) -> None:
        spec = record["spec"]
        assert isinstance(spec, dict)
        spec["constraint"] = None

    _edit_records(database, drop_the_constraint)

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    constraint = principal.constraints_for(SEARCH).arguments["limit"]
    assert constraint.check("limit", 5) is not None


def test_a_constraint_whose_action_was_edited_into_nonsense_restricts_every_action(
    database: Path, open_store: StoreFactory
) -> None:
    open_store().grant(_limit(100), now=MONDAY)

    def break_the_action(record: dict[str, object]) -> None:
        spec = record["spec"]
        assert isinstance(spec, dict)
        spec["action"] = "tool search orders"

    _edit_records(database, break_the_action)

    principal = open_store().get_principal("alice", now=TUESDAY)

    assert principal is not None
    for action in (SEARCH, EntityRef("Action", "anything.else")):
        constraint = principal.constraints_for(action).arguments["limit"]
        assert constraint.check("limit", 5) is not None


def test_a_row_that_is_not_a_grant_refuses_the_load_rather_than_reading_as_fewer_grants(
    database: Path, open_store: StoreFactory
) -> None:
    # Skipping the row would be the dangerous reading: the grant it held may be the one
    # that restricted something, or the role a forbid was written against.
    store = open_store()
    store.grant(_role(), now=MONDAY)
    store.grant(_limit(100), now=MONDAY)
    with _raw(database) as connection:
        connection.execute("UPDATE grants SET record = '{not json' WHERE position = 2")

    with pytest.raises(ConfigurationError, match=r"grant 2 of .*grants\.db"):
        store.get_principal("alice", now=TUESDAY)
    with pytest.raises(ConfigurationError, match="grant 2"):
        open_store()


def test_a_row_whose_json_is_not_a_grant_record_is_refused(
    database: Path, open_store: StoreFactory
) -> None:
    open_store().grant(_role(), now=MONDAY)
    with _raw(database) as connection:
        connection.execute("""UPDATE grants SET record = '{"id": "x", "spec": {}}'""")

    with pytest.raises(ConfigurationError, match="cannot read grant 1"):
        open_store()


def test_a_database_holding_one_grant_id_twice_is_refused(
    database: Path, open_store: StoreFactory
) -> None:
    open_store().grant(_role(), now=MONDAY)
    with _raw(database) as connection:
        connection.execute(
            "INSERT INTO grants (id, record) SELECT 'second-row', record FROM grants"
        )

    with pytest.raises(ConfigurationError, match="more than once"):
        open_store()


def test_a_seeded_entity_that_cannot_be_read_is_refused(
    database: Path, open_store: StoreFactory
) -> None:
    open_store().add_entity(Entity(EntityRef("Team", "payments")))
    with _raw(database) as connection:
        connection.execute("""UPDATE grant_entities SET entity = '{"uid": "payments"}'""")

    with pytest.raises(ConfigurationError, match="entity 1"):
        open_store()


def test_a_database_from_a_later_schema_version_is_refused(
    database: Path, open_store: StoreFactory
) -> None:
    open_store().close()
    with _raw(database) as connection:
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")

    with pytest.raises(ConfigurationError, match="schema version"):
        SqliteGrantStore(database)


def test_a_file_that_is_not_a_database_is_refused(database: Path) -> None:
    database.write_text("this was never a database, and is long enough to say so\n" * 4)

    with pytest.raises(ConfigurationError, match=r"grants\.db"):
        SqliteGrantStore(database)


def test_an_in_memory_database_is_refused_because_nothing_else_could_see_it() -> None:
    with pytest.raises(ConfigurationError, match=":memory:"):
        SqliteGrantStore(":memory:")


# --- two stores on one database ---------------------------------------------------------------


def test_a_write_through_one_store_is_visible_to_a_read_through_another(
    open_store: StoreFactory,
) -> None:
    writer, reader = open_store(), open_store()
    assert reader.get_principal("alice", now=TUESDAY) is None

    writer.grant(_role(), now=MONDAY)

    principal = reader.get_principal("alice", now=TUESDAY)
    assert principal is not None
    assert principal.roles == ("support",)


def test_a_revocation_through_one_store_is_visible_to_a_read_through_another(
    open_store: StoreFactory,
) -> None:
    writer, reader = open_store(), open_store()
    record = writer.grant(_role(), now=MONDAY)
    assert len(reader.grants_for("alice")) == 1

    writer.revoke(record.id, now=TUESDAY)

    assert reader.grants_for("alice") == ()


def test_a_store_can_revoke_a_grant_another_store_made(open_store: StoreFactory) -> None:
    first, second = open_store(), open_store()
    record = first.grant(_role(), now=MONDAY)

    second.revoke(record.id, revoked_by="root", now=TUESDAY)

    assert first.grants_for("alice") == ()
    assert first.grants_for("alice", include_inactive=True)[0].revoked_by == "root"


def test_grants_made_through_two_stores_interleave_in_the_order_they_were_made(
    open_store: StoreFactory,
) -> None:
    first, second = open_store(), open_store()
    for n in range(4):
        (first if n % 2 == 0 else second).grant(_role(f"r{n}"), now=MONDAY)

    expected = ["r0", "r1", "r2", "r3"]
    assert [record.spec.subject for record in first.grants_for("alice")] == expected
    assert [record.spec.subject for record in second.grants_for("alice")] == expected


def test_a_row_revoked_by_hand_is_seen_by_a_store_that_is_already_running(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)
    assert len(store.grants_for("alice")) == 1

    def revoke(record: dict[str, object]) -> None:
        record["revoked_at"] = "2026-08-18T12:00:00Z"

    _edit_records(database, revoke)

    assert store.grants_for("alice") == ()


def test_a_row_deleted_by_hand_is_seen_by_a_store_that_is_already_running(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)
    with _raw(database) as connection:
        connection.execute("DELETE FROM grants")

    assert store.get_principal("alice", now=TUESDAY) is None


def test_reads_do_not_reread_the_tables_when_nothing_changed(
    open_store: StoreFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)
    loads = _count_loads(monkeypatch)

    for _ in range(5):
        store.get_principal("alice", now=TUESDAY)
        store.grants_for("alice")
        store.entities()

    assert loads == []


def test_a_stores_own_write_does_not_make_it_reread_what_it_just_wrote(
    open_store: StoreFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = open_store()
    loads = _count_loads(monkeypatch)

    record = store.grant(_role(), now=MONDAY)
    store.revoke(record.id, now=TUESDAY)
    store.add_entity(Entity(EntityRef("Team", "payments")))
    store.get_principal("alice", now=TUESDAY)

    assert loads == []


def test_a_change_made_elsewhere_is_reread_exactly_once(
    open_store: StoreFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer, reader = open_store(), open_store()
    loads = _count_loads(monkeypatch)

    writer.grant(_role(), now=MONDAY)
    for _ in range(3):
        reader.get_principal("alice", now=TUESDAY)

    assert loads == [1]


def test_reload_takes_the_state_from_the_database_again(
    open_store: StoreFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)
    loads = _count_loads(monkeypatch)

    store.reload()

    assert loads == [1]
    assert [record.spec.subject for record in store.grants_for("alice")] == ["support"]


def test_reading_grants_while_another_store_writes_them_does_not_fail(
    open_store: StoreFactory,
) -> None:
    writer, reader = open_store(), open_store()
    writer.grant(_limit(100), now=MONDAY)
    failures: list[BaseException] = []
    stop = threading.Event()

    def read() -> None:
        while not stop.is_set():
            try:
                reader.get_principal(ALICE)
            except BaseException as exc:
                failures.append(exc)

    threads = [threading.Thread(target=read) for _ in range(3)]
    for thread in threads:
        thread.start()
    try:
        for n in range(60):
            writer.grant(_role(f"r{n}"))
    except BaseException as exc:
        failures.append(exc)
    finally:
        stop.set()
        for thread in threads:
            thread.join()

    assert failures == []
    principal = reader.get_principal(ALICE)
    assert principal is not None
    assert len(principal.roles) == 60


def test_threads_granting_through_two_stores_all_land(open_store: StoreFactory) -> None:
    stores = [open_store(), open_store()]
    failures: list[BaseException] = []

    def work(index: int) -> None:
        try:
            for n in range(15):
                stores[index % 2].grant(_role(f"t{index}-{n}"))
        except BaseException as exc:
            failures.append(exc)

    threads = [threading.Thread(target=work, args=(index,)) for index in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert failures == []
    subjects = [record.spec.subject for record in open_store().grants_for("alice")]
    assert len(subjects) == 90
    assert set(subjects) == {f"t{index}-{n}" for index in range(6) for n in range(15)}
    assert [record.spec.subject for record in stores[0].grants_for("alice")] == subjects


_WORKER = textwrap.dedent(
    """
    import sys
    from sentrykit.cedar import EntityRef
    from sentrykit.stores.base import GrantSpec
    from sentrykit.stores.sqlite import SqliteGrantStore

    path, who, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    store = SqliteGrantStore(path)
    made = []
    for n in range(count):
        record = store.grant(
            GrantSpec(principal=EntityRef("User", "alice"), kind="role", subject=f"{who}-{n}")
        )
        made.append(record.id)
    # Revoke every third grant this worker made, so updates are contended as well as inserts.
    for grant_id in made[::3]:
        store.revoke(grant_id, revoked_by=who)
    store.close()
    """
)


def test_concurrent_grants_from_two_processes_both_land(
    database: Path, tmp_path: Path, open_store: StoreFactory
) -> None:
    # The workers start together against a file that does not exist yet. A store that
    # replaced a whole document would lose whichever grant was written second.
    script = tmp_path / "worker.py"
    script.write_text(_WORKER, encoding="utf-8")

    workers = [
        subprocess.Popen(
            [sys.executable, str(script), str(database), who, "30"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for who in ("one", "two")
    ]
    failures = [worker.communicate()[1].decode() for worker in workers if worker.wait() != 0]

    assert failures == []
    held = open_store().grants_for("alice", include_inactive=True)
    assert {record.spec.subject for record in held} == {
        f"{who}-{n}" for who in ("one", "two") for n in range(30)
    }
    assert len(held) == 60
    assert sum(1 for record in held if record.revoked_at is not None) == 20
    assert len({record.id for record in held}) == 60


# --- a write that cannot be made ---------------------------------------------------------------


def test_a_grant_that_could_not_be_committed_did_not_happen(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store(timeout=0.1)
    store.grant(_role(), now=MONDAY)

    with _raw(database) as holder:
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(ConfigurationError, match="cannot write"):
            store.grant(_role("auditor"), now=TUESDAY)
        holder.execute("ROLLBACK")

    assert [record.spec.subject for record in store.grants_for("alice")] == ["support"]
    assert [record.spec.subject for record in open_store().grants_for("alice")] == ["support"]
    # And the store is still usable once the other writer has gone.
    store.grant(_role("auditor"), now=TUESDAY)
    assert len(open_store().grants_for("alice")) == 2


@pytest.mark.skipif(
    getattr(os, "geteuid", lambda: 1)() == 0, reason="root writes through file permissions"
)
def test_a_database_that_cannot_be_written_refuses_a_grant_and_still_answers_a_read(
    database: Path, open_store: StoreFactory
) -> None:
    seeded = open_store()
    seeded.grant(_role(), now=MONDAY)
    seeded.close()
    database.chmod(stat.S_IREAD)
    try:
        store = open_store(timeout=0.2)
        with pytest.raises(ConfigurationError, match="cannot write"):
            store.grant(_role("auditor"), now=TUESDAY)

        assert [record.spec.subject for record in store.grants_for("alice")] == ["support"]
        store.close()
    finally:
        database.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_a_mutation_that_fails_part_way_is_rolled_back_in_memory_and_in_the_database(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store()
    record = store.grant(_role(), now=MONDAY)
    with _raw(database) as connection:
        # The row no longer answers to the id the record carries, so the revocation finds
        # nothing to mark after it has already marked the grant in memory.
        connection.execute("UPDATE grants SET id = 'renamed'")

    with pytest.raises(ConfigurationError, match="holds no row"):
        store.revoke(record.id, now=TUESDAY)

    assert len(store.grants_for("alice")) == 1
    assert store.grants_for("alice")[0].revoked_at is None


def test_the_store_supports_close_and_closing_twice_is_harmless(open_store: StoreFactory) -> None:
    store = open_store()

    store.close()
    store.close()


def test_a_closed_store_refuses_a_write_and_still_answers_a_read(
    open_store: StoreFactory,
) -> None:
    store, other = open_store(), open_store()
    store.grant(_role(), now=MONDAY)
    store.close()

    with pytest.raises(ConfigurationError, match="is closed"):
        store.grant(_role("auditor"), now=TUESDAY)
    with pytest.raises(ConfigurationError, match="is closed"):
        store.add_entity(Entity(EntityRef("Team", "payments")))

    assert [record.spec.subject for record in store.grants_for("alice")] == ["support"]
    # And the read is current, not a memory of what the store held when it was closed.
    other.grant(_role("auditor"), now=TUESDAY)
    assert [record.spec.subject for record in store.grants_for("alice")] == ["support", "auditor"]


def test_a_closed_store_over_a_database_that_has_gone_answers_as_an_empty_store(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)
    store.close()
    database.unlink()

    assert store.grants_for("alice") == ()
    assert store.get_principal("alice", now=TUESDAY) is None
    assert not database.exists()


def test_a_closed_store_over_a_file_that_is_no_longer_a_database_refuses_the_read(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)
    store.close()
    database.write_text("this was never a database, and is long enough to say so\n" * 4)

    with pytest.raises(ConfigurationError, match="cannot read"):
        store.get_principal("alice", now=TUESDAY)


def test_a_grant_table_dropped_underneath_a_running_store_refuses_the_read(
    database: Path, open_store: StoreFactory
) -> None:
    # Not an empty store: a principal with no grants and a principal whose grants cannot be
    # read are different answers, and only the first may be given as "nothing is granted".
    store = open_store()
    store.grant(_role(), now=MONDAY)
    with _raw(database) as connection:
        connection.execute("DROP TABLE grants")
        connection.execute("UPDATE grant_changes SET revision = revision + 1")

    with pytest.raises(ConfigurationError, match="cannot read"):
        store.get_principal("alice", now=TUESDAY)


def test_a_store_built_before_a_fork_refuses_to_be_used_after_it(
    open_store: StoreFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = open_store()
    store.grant(_role(), now=MONDAY)
    with monkeypatch.context() as patch:
        patch.setattr(sqlite_backend.os, "getpid", lambda: -1)  # as a child would see

        with pytest.raises(ConfigurationError, match="another process"):
            store.get_principal("alice")
        with pytest.raises(ConfigurationError, match="another process"):
            store.grant(_role("auditor"))

    # Back in the process that built it, the store is as usable as it ever was.
    assert [record.spec.subject for record in store.grants_for("alice")] == ["support"]


# --- one file for both -----------------------------------------------------------------------


def _record(make_record: Callable[..., AuthzAuditRecord], sequence: int) -> AuthzAuditRecord:
    return make_record().chained(prev_hash="0" * 64, sequence=sequence)


def test_one_database_holds_the_audit_log_and_the_grants(
    database: Path, open_store: StoreFactory
) -> None:
    store = open_store()
    with SqliteAuditSink(database) as sink:
        trail = AuditTrail(sink)
        record = store.grant(_role(), now=MONDAY)
        trail.record_mutation(
            record.as_record(), actor=Principal(id="root"), outcome="granted", reason="setup"
        )

        assert sink.verify().ok is True
        assert sink.tail_sequence() == 0

    reopened = open_store()
    assert [held.spec.subject for held in reopened.grants_for("alice")] == ["support"]
    with _raw(database) as connection:
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
    assert {"audit_records", "grants", "grant_entities", "grant_changes"} <= tables


def test_audit_writes_to_the_same_database_do_not_make_the_grant_store_reread(
    database: Path,
    open_store: StoreFactory,
    make_record: Callable[..., AuthzAuditRecord],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # One audit record per decision and one grant read per decision: if the first made the
    # second re-read every grant, sharing a file would cost a table scan per call.
    store = open_store()
    store.grant(_role(), now=MONDAY)
    loads = _count_loads(monkeypatch)

    with SqliteAuditSink(database) as sink:
        for sequence in range(5):
            sink.write(_record(make_record, sequence))
            store.get_principal("alice", now=TUESDAY)

    assert loads == []


# --- wiring ------------------------------------------------------------------------------------


def test_the_store_is_reachable_through_the_stores_package() -> None:
    from sentrykit import stores

    assert stores.SqliteGrantStore is SqliteGrantStore
    assert "SqliteGrantStore" in dir(stores)


def test_from_dsn_builds_a_store_over_the_named_path(database: Path) -> None:
    store = SqliteGrantStore.from_dsn(parse_dsn(f"sqlite://{database.as_posix()}?timeout=3"))
    try:
        assert store.path == database
        assert store.name == "sqlite"
        assert store.namespace is None
    finally:
        store.close()


def test_the_dsn_carries_a_name_and_a_namespace(database: Path) -> None:
    routed = SqliteGrantStore.from_dsn(
        parse_dsn(f"sqlite://{database.as_posix()}?namespace=tenant-a")
    )
    named = SqliteGrantStore.from_dsn(parse_dsn(f"sqlite://{database.as_posix()}?name=grants"))
    try:
        assert routed.namespace == "tenant-a"
        # Named after the namespace, so a routed composite's members are distinguishable in
        # an error message rather than all being called "sqlite".
        assert routed.name == "tenant-a"
        assert named.name == "grants"
    finally:
        routed.close()
        named.close()


def test_a_dsn_that_names_no_file_is_refused() -> None:
    with pytest.raises(ConfigurationError, match="names no database file"):
        SqliteGrantStore.from_dsn(parse_dsn("sqlite://"))


def test_a_dsn_with_a_timeout_that_is_not_a_number_is_refused(database: Path) -> None:
    with pytest.raises(ConfigurationError, match="timeout"):
        SqliteGrantStore.from_dsn(parse_dsn(f"sqlite://{database.as_posix()}?timeout=soon"))


def _specs(records: Sequence[GrantRecord]) -> list[str]:
    return [record.spec.subject for record in records]


def test_a_store_built_from_a_dsn_is_read_back_by_the_next_one(database: Path) -> None:
    dsn = parse_dsn(f"sqlite://{database.as_posix()}")
    first = SqliteGrantStore.from_dsn(dsn)
    first.grant(_role(), now=MONDAY)
    first.close()

    second = SqliteGrantStore.from_dsn(dsn)
    try:
        assert _specs(second.grants_for("alice")) == ["support"]
    finally:
        second.close()
