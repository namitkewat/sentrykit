"""Every backend that ships, held to the conformance kit a host's own backend is held to.

`sentrykit.testing.conformance` states what a counter store, a grant store and an audit sink
owe, one named check per obligation. This file is where the shipped backends meet it: each
``(backend, obligation)`` pair is a test of its own, so a regression names the backend and the
obligation it broke.

A check that does not apply to a backend is asserted to be not applicable, never skipped. A
backend that stopped reporting its tail would otherwise turn five failures into five quiet
skips; here it turns them into five failures, because the checks did not run when this file
says they should have.

What is specific to one backend — a file's layout, a rotation, a schema, what happens when
the disk is full — stays in that backend's own test file.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from sentrykit.stores.composite import CompositeAuditSink, CompositeGrantStore
from sentrykit.stores.jsonfile import JsonFileGrantStore
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryCounterStore, InMemoryGrantStore
from sentrykit.stores.sqlite import SqliteAuditSink, SqliteCounterStore, SqliteGrantStore
from sentrykit.testing.conformance import (
    Check,
    NotApplicable,
    Report,
    audit_sink_checks,
    check_audit_sink,
    check_counter_store,
    check_grant_store,
    counter_store_checks,
    grant_store_checks,
)

pytestmark = pytest.mark.unit

NO_PEER = "no peer= was given"
"""What a check about two handles says when it is run without a second one."""

PEER_CHECKS = {
    "counter store": {"peer-handles-share-one-budget", "concurrent-peers-respect-the-limit"},
    "grant store": {"peer-sees-a-grant", "peer-sees-a-revocation"},
    "audit sink": {
        "peer-reads-what-was-written",
        "peer-trail-continues-the-chain",
        "peers-interleave-into-one-chain",
        "concurrent-peers-share-one-chain",
    },
}
"""The checks each kind has about two handles on the same state."""

TAIL_CHECKS = {"tail-agrees-with-the-log", "new-trail-continues-the-chain"}
CLOSE = {"close-is-idempotent"}


@dataclass(frozen=True)
class Shipped:
    """One shipped backend, and how the kit is pointed at it.

    Attributes:
        label: What the backend is called in a test id.
        kind: Which kind of backend it is, as the kit names the kind.
        make: Builds a fresh, empty backend somewhere under the directory it is given.
        peer: Opens a second handle on the state the backend it is given holds, where a
            second handle means anything.
        not_applicable: The checks that do not apply to this backend.
        capabilities: The optional capabilities the kit should find it offers.
    """

    label: str
    kind: str
    make: Callable[[Path], Any]
    peer: Callable[[Any], Any] | None = None
    not_applicable: frozenset[str] = frozenset()
    capabilities: tuple[str, ...] = ()

    @property
    def checks(self) -> tuple[Check, ...]:
        return {
            "counter store": counter_store_checks,
            "grant store": grant_store_checks,
            "audit sink": audit_sink_checks,
        }[self.kind]()

    @property
    def check_all(self) -> Callable[..., Report]:
        return {
            "counter store": check_counter_store,
            "grant store": check_grant_store,
            "audit sink": check_audit_sink,
        }[self.kind]


def _fresh(directory: Path, suffix: str) -> Path:
    """A path nothing has been written to, so every backend made starts empty."""
    return directory / f"{uuid4().hex}{suffix}"


def _composite_over_jsonl(directory: Path) -> CompositeAuditSink:
    return CompositeAuditSink([JsonlAuditSink(_fresh(directory, ".jsonl")), InMemoryAuditSink()])


def _second_composite(first: CompositeAuditSink) -> CompositeAuditSink:
    primary = first.sinks[0]
    assert isinstance(primary, JsonlAuditSink)
    return CompositeAuditSink([JsonlAuditSink(primary.path), InMemoryAuditSink()])


SHIPPED: tuple[Shipped, ...] = (
    Shipped(
        "memory-counter-store",
        "counter store",
        lambda directory: InMemoryCounterStore(),
        not_applicable=frozenset(PEER_CHECKS["counter store"] | CLOSE),
    ),
    Shipped(
        "sqlite-counter-store",
        "counter store",
        lambda directory: SqliteCounterStore(_fresh(directory, ".db")),
        peer=lambda first: SqliteCounterStore(first.path),
        capabilities=("close",),
    ),
    Shipped(
        "memory-grant-store",
        "grant store",
        lambda directory: InMemoryGrantStore(),
        not_applicable=frozenset(PEER_CHECKS["grant store"] | CLOSE),
        capabilities=("all_grants",),
    ),
    Shipped(
        "jsonfile-grant-store",
        "grant store",
        lambda directory: JsonFileGrantStore(_fresh(directory, ".json")),
        peer=lambda first: JsonFileGrantStore(first.path),
        capabilities=("all_grants", "close"),
    ),
    Shipped(
        "sqlite-grant-store",
        "grant store",
        lambda directory: SqliteGrantStore(_fresh(directory, ".db")),
        peer=lambda first: SqliteGrantStore(first.path),
        capabilities=("all_grants", "close"),
    ),
    Shipped(
        "composite-grant-store",
        "grant store",
        lambda directory: CompositeGrantStore([InMemoryGrantStore(), InMemoryGrantStore()]),
        not_applicable=frozenset(PEER_CHECKS["grant store"] | CLOSE),
        capabilities=("all_grants",),
    ),
    Shipped(
        "memory-audit-sink",
        "audit sink",
        lambda directory: InMemoryAuditSink(),
        not_applicable=frozenset(PEER_CHECKS["audit sink"] | TAIL_CHECKS | CLOSE),
    ),
    Shipped(
        "jsonl-audit-sink",
        "audit sink",
        lambda directory: JsonlAuditSink(_fresh(directory, ".jsonl")),
        peer=lambda first: JsonlAuditSink(first.path),
        capabilities=("tail", "exclusive", "close"),
    ),
    Shipped(
        "jsonl-audit-sink-rotating-daily",
        "audit sink",
        lambda directory: JsonlAuditSink(_fresh(directory, ".jsonl"), rotate="daily"),
        peer=lambda first: JsonlAuditSink(first.path, rotate="daily"),
        capabilities=("tail", "exclusive", "close"),
    ),
    Shipped(
        "jsonl-audit-sink-rotating-by-size",
        "audit sink",
        lambda directory: JsonlAuditSink(_fresh(directory, ".jsonl"), rotate="2KB"),
        peer=lambda first: JsonlAuditSink(first.path, rotate="2KB"),
        capabilities=("tail", "exclusive", "close"),
    ),
    Shipped(
        "sqlite-audit-sink",
        "audit sink",
        lambda directory: SqliteAuditSink(_fresh(directory, ".db")),
        peer=lambda first: SqliteAuditSink(first.path),
        capabilities=("tail", "exclusive", "close"),
    ),
    Shipped(
        "composite-audit-sink-over-memory",
        "audit sink",
        lambda directory: CompositeAuditSink([InMemoryAuditSink(), InMemoryAuditSink()]),
        not_applicable=frozenset(PEER_CHECKS["audit sink"] | TAIL_CHECKS),
        capabilities=("exclusive", "close"),
    ),
    Shipped(
        "composite-audit-sink-over-jsonl",
        "audit sink",
        _composite_over_jsonl,
        peer=_second_composite,
        capabilities=("tail", "exclusive", "close"),
    ),
)

PAIRS = [
    pytest.param(shipped, check, id=f"{shipped.label}:{check.name}")
    for shipped in SHIPPED
    for check in shipped.checks
]


@pytest.mark.parametrize(("shipped", "check"), PAIRS)
def test_a_shipped_backend_meets_the_obligation(
    shipped: Shipped, check: Check, tmp_path: Path
) -> None:
    def make() -> Any:
        return shipped.make(tmp_path)

    if check.name in shipped.not_applicable:
        with pytest.raises(NotApplicable):
            check.run(make, peer=shipped.peer)
        return

    check.run(make, peer=shipped.peer)


@pytest.mark.parametrize("shipped", SHIPPED, ids=lambda shipped: shipped.label)
def test_running_every_check_reports_what_was_met_and_what_did_not_apply(
    shipped: Shipped, tmp_path: Path
) -> None:
    report = shipped.check_all(lambda: shipped.make(tmp_path), peer=shipped.peer)

    names = [check.name for check in shipped.checks]
    assert report.kind == shipped.kind
    assert report.capabilities == shipped.capabilities
    assert {name for name, _ in report.not_applicable} == shipped.not_applicable
    assert list(report.passed) == [name for name in names if name not in shipped.not_applicable]
    assert report.render().startswith(f"{shipped.kind}: {len(report.passed)} obligations met")


@pytest.mark.parametrize(
    "shipped",
    [shipped for shipped in SHIPPED if shipped.peer is not None],
    ids=lambda shipped: shipped.label,
)
def test_without_a_peer_only_the_checks_about_two_handles_stop_applying(
    shipped: Shipped, tmp_path: Path
) -> None:
    report = shipped.check_all(lambda: shipped.make(tmp_path))

    assert {name for name, _ in report.not_applicable} == PEER_CHECKS[shipped.kind]
    assert all(NO_PEER in why for _, why in report.not_applicable)
    assert report.capabilities == shipped.capabilities


def test_every_shipped_backend_of_each_kind_is_here() -> None:
    # A backend added to the package and not to this file would be held to nothing.
    from sentrykit import stores

    shipped = {
        name
        for name in stores.__all__
        if name.endswith(("CounterStore", "GrantStore", "AuditSink"))
        and name not in {"CounterStore", "GrantStore", "AuditSink", "NullAuditSink"}
    }
    covered = {type(member).__name__ for entry in SHIPPED for member in _members(entry)}

    assert shipped == covered


def _members(shipped: Shipped) -> list[object]:
    """Build one backend and return it with whatever it is composed of, closing them all."""
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        backend = shipped.make(Path(directory))
        members = [backend, *getattr(backend, "sinks", ()), *getattr(backend, "stores", ())]
        closer = getattr(backend, "close", None)
        if callable(closer):
            closer()
    return members


def test_a_check_names_itself_and_the_kind_it_belongs_to() -> None:
    for kind, checks in (
        ("counter store", counter_store_checks()),
        ("grant store", grant_store_checks()),
        ("audit sink", audit_sink_checks()),
    ):
        names = [check.name for check in checks]
        assert len(set(names)) == len(names), f"two {kind} checks share a name"
        for check in checks:
            assert check.kind == kind
            assert str(check) == check.name
            assert check.name == check.name.lower() and " " not in check.name
            assert check.obligation.endswith(".") and "\n" not in check.obligation
            assert check.needs_peer == (check.name in PEER_CHECKS[kind])
            assert repr(check) == f"Check({kind!r}, {check.name!r})"


def test_the_kit_imports_and_runs_where_no_test_framework_can_be_imported() -> None:
    # ``sys.modules[name] = None`` makes ``import name`` raise, which is the closest a process
    # that has pytest installed can come to one that does not.
    program = textwrap.dedent(
        """
        import sys

        for blocked in ("pytest", "_pytest", "unittest"):
            sys.modules[blocked] = None

        from sentrykit.stores.memory import InMemoryCounterStore
        from sentrykit.testing.conformance import NotApplicable, check_counter_store
        from sentrykit.testing.conformance import counter_store_checks

        print(len(check_counter_store(InMemoryCounterStore).passed))
        try:
            next(check for check in counter_store_checks() if check.needs_peer).run(
                InMemoryCounterStore
            )
        except NotApplicable as why:
            print(why)
        frameworks = {"fastapi", "flask", "starlette", "mcp", "pydantic_ai"}
        print(sorted(frameworks & {name.partition(".")[0] for name in sys.modules}))
        """
    )

    finished = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, check=False
    )

    assert finished.returncode == 0, finished.stderr
    assert finished.stdout.splitlines() == [
        "13",
        "it is about two handles on the same state, and no peer= was given",
        "[]",
    ]
