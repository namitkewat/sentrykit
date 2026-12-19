"""The SQLite backends reached the way a host reaches them: by DSN, through ``install``.

Two different questions are asked here and they are kept apart on purpose.

*Does the wiring work once the scheme resolves?* Every test but one takes the ``sqlite_scheme``
fixture, which registers the two backends in-process through the public ``register_*``
decorators — the route a host uses for a backend that lives in its own application. Those
tests exercise parsing, construction, composition with the other backends and a governed call
end to end, and they do not depend on how the scheme came to be registered.

*Is the scheme advertised by the installed distribution?* That is the last test, alone, and it
reads the entry points and nothing else. A backend that is importable but missing from the
entry-point tables is unreachable by DSN in an installed distribution, and only that test can
say so.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

import pytest

from sentrykit import establish, install, protect
from sentrykit.cedar import EntityRef
from sentrykit.constraints import ArgumentConstraint
from sentrykit.context import Principal
from sentrykit.errors import AuthzDenied, ConfigurationError
from sentrykit.registry import (
    ENTRY_POINT_GROUPS,
    build_audit_sink,
    build_grant_store,
    register_audit_sink,
    register_grant_store,
    resolve,
)
from sentrykit.stores.base import AuditWindow, GrantSpec, SupportsClose
from sentrykit.stores.composite import CompositeAuditSink
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.sqlite import SqliteAuditSink, SqliteGrantStore

pytestmark = pytest.mark.integration

ALICE = EntityRef("User", "alice")
MONDAY = datetime(2026, 8, 17, 12, 0, tzinfo=UTC)

POLICY = """
@id("support-may-search")
permit (principal in Role::"support", action == Action::"orders.search", resource);
"""


@pytest.fixture
def sqlite_scheme(clean_registry: None) -> None:
    """Make ``sqlite://`` resolve for this test, however the distribution was installed.

    Registering a class that is already registered under the name is a no-op, so this holds
    whether or not the entry points have been discovered first.
    """
    register_audit_sink("sqlite")(SqliteAuditSink)
    register_grant_store("sqlite")(SqliteGrantStore)


@pytest.fixture
def closing() -> Iterator[list[object]]:
    """Collect backends a test built, and close them so Windows can remove the directory."""
    built: list[object] = []
    yield built
    for backend in built:
        if isinstance(backend, SupportsClose):
            backend.close()


def _dsn(path: Path, **options: object) -> str:
    query = "&".join(f"{key}={value}" for key, value in options.items())
    return f"sqlite://{path.as_posix()}" + (f"?{query}" if query else "")


def test_the_scheme_builds_the_audit_sink(
    sqlite_scheme: None, tmp_path: Path, closing: list[object]
) -> None:
    path = tmp_path / "sentrykit.db"

    sink = build_audit_sink(_dsn(path, synchronous="normal", timeout=3))
    closing.append(sink)

    assert isinstance(sink, SqliteAuditSink)
    assert sink.path == path
    assert sink.name == "sqlite"


def test_the_scheme_builds_the_grant_store(
    sqlite_scheme: None, tmp_path: Path, closing: list[object]
) -> None:
    path = tmp_path / "sentrykit.db"

    store = build_grant_store(_dsn(path, namespace="tenant-a"))
    closing.append(store)

    assert isinstance(store, SqliteGrantStore)
    assert store.path == path
    assert store.namespace == "tenant-a"


def test_a_dsn_that_names_no_file_is_refused_for_either_kind(sqlite_scheme: None) -> None:
    with pytest.raises(ConfigurationError, match="names no database file"):
        build_audit_sink("sqlite://")
    with pytest.raises(ConfigurationError, match="names no database file"):
        build_grant_store("sqlite://")


def test_a_dsn_with_a_mistyped_durability_option_is_refused(
    sqlite_scheme: None, tmp_path: Path
) -> None:
    with pytest.raises(ConfigurationError, match="synchronous"):
        build_audit_sink(_dsn(tmp_path / "sentrykit.db", synchronous="ful"))


def test_install_wires_both_backends_over_one_database_and_governs_a_call(
    sqlite_scheme: None, tmp_path: Path, closing: list[object]
) -> None:
    path = tmp_path / "var" / "sentrykit.db"
    dsn = _dsn(path)

    seed = SqliteGrantStore(path)
    closing.append(seed)
    seed.grant(GrantSpec(principal=ALICE, kind="role", subject="support"), now=MONDAY)
    seed.grant(
        GrantSpec(
            principal=ALICE,
            kind="constraint",
            subject="region",
            action="orders.search",
            constraint=ArgumentConstraint(allow=("eu",), default="eu"),
        ),
        now=MONDAY,
    )

    governor = install(POLICY, grant_store=dsn, audit_sink=dsn)
    store, trail = governor.grants, governor.audit
    assert isinstance(store, SqliteGrantStore)
    assert trail is not None
    assert isinstance(trail.sink, SqliteAuditSink)
    closing.extend([store, trail.sink])

    @protect(action='Action::"orders.search"', resource='Tool::"orders"')
    def search(region: str = "", limit: int = 10) -> dict[str, object]:
        return {"region": region, "limit": limit}

    alice = store.get_principal("alice")
    assert alice is not None
    with establish(alice):
        # The region is refused and refilled from the grant; the limit is what was asked for.
        result = search(region="us", limit=5)
    assert (result["region"], result["limit"]) == ("eu", 5)
    with establish(Principal(id="mallory")), pytest.raises(AuthzDenied):
        search(region="eu")

    records = list(trail.sink.query(AuditWindow()))
    assert [record.decision for record in records] == ["allow", "deny"]
    assert [record.sequence for record in records] == [0, 1]
    assert trail.sink.verify().ok is True
    # The role the grant points at joined the stable entity graph through the store.
    assert governor.bundle is not None
    assert EntityRef("Role", "support") in {entity.uid for entity in governor.bundle.entities}


def test_a_grant_made_after_install_is_seen_by_the_installed_store(
    sqlite_scheme: None, tmp_path: Path, closing: list[object]
) -> None:
    path = tmp_path / "sentrykit.db"
    governor = install(POLICY, grant_store=_dsn(path))
    admin = SqliteGrantStore(path)
    closing.extend([governor.grants, admin])

    admin.grant(GrantSpec(principal=ALICE, kind="role", subject="support"), now=MONDAY)

    store = governor.grants
    assert store is not None
    principal = store.get_principal("alice")
    assert principal is not None
    assert principal.roles == ("support",)


def test_two_installs_over_one_database_share_one_chain(
    sqlite_scheme: None, tmp_path: Path, closing: list[object]
) -> None:
    dsn = _dsn(tmp_path / "sentrykit.db")
    support = Principal(id="alice", roles=("support",))

    @protect(action='Action::"orders.search"', resource='Tool::"orders"')
    def search(region: str = "") -> dict[str, object]:
        return {}

    sinks: list[SqliteAuditSink] = []
    for _ in range(3):  # three workers starting up, one after another
        governor = install(POLICY, audit_sink=dsn)
        assert governor.audit is not None
        sink = governor.audit.sink
        assert isinstance(sink, SqliteAuditSink)
        sinks.append(sink)
        closing.append(sink)
        with establish(support):
            search(region="eu")
            search(region="us")

    records = list(sinks[0].query(AuditWindow()))
    assert [record.sequence for record in records] == list(range(6))
    assert sinks[0].verify().ok is True


def test_the_sink_fans_out_beside_a_jsonl_log_and_both_hold_the_same_chain(
    sqlite_scheme: None, tmp_path: Path, closing: list[object]
) -> None:
    database, log = tmp_path / "sentrykit.db", tmp_path / "audit.jsonl"

    governor = install(POLICY, audit_sink=[_dsn(database), f"jsonl://{log.as_posix()}"])
    assert governor.audit is not None
    fan_out = governor.audit.sink
    assert isinstance(fan_out, CompositeAuditSink)
    closing.append(fan_out)
    primary, replica = fan_out.sinks
    assert isinstance(primary, SqliteAuditSink)
    assert isinstance(replica, JsonlAuditSink)

    @protect(action='Action::"orders.search"', resource='Tool::"orders"')
    def search(region: str = "") -> dict[str, object]:
        return {}

    with establish(Principal(id="alice", roles=("support",))):
        for _ in range(4):
            search(region="eu")

    assert list(primary.query(AuditWindow())) == list(replica.query(AuditWindow()))
    assert primary.verify().ok is True
    assert replica.verify().ok is True


def test_the_installed_distribution_advertises_the_sqlite_scheme_for_both_kinds() -> None:
    # No fixture: this reads what is installed. It fails until the two ``sqlite`` entry
    # points are in the distribution's metadata, and it is the only test here that does.
    advertised = {
        kind: {entry.name for entry in metadata.entry_points(group=ENTRY_POINT_GROUPS[kind])}
        for kind in ("audit_sink", "grant_store")
    }

    assert "sqlite" in advertised["audit_sink"]
    assert "sqlite" in advertised["grant_store"]
    assert resolve("audit_sink", "sqlite").factory.__self__ is SqliteAuditSink  # type: ignore[attr-defined]
    assert resolve("grant_store", "sqlite").factory.__self__ is SqliteGrantStore  # type: ignore[attr-defined]
