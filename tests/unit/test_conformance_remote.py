"""The object-storage backends, held to the conformance kit over an in-memory object store.

``sentrykit.remote.objectstore`` holds a grant store and an audit sink written against five
operations on a store of named objects. This file runs every obligation of the kit against
both, over :class:`InMemoryObjectStore`, in every environment: no SDK is needed to check the
logic that decides what is written under which name and what a refused write means.

The second handle the kit asks for is a second backend object over the same store. That is
what two instances of an application are: they share the objects and nothing else, so each
has its own idea of where the log ends and its own cache.

As with the backends that ship in the core, a check that does not apply is asserted to be
not applicable, never skipped, and each ``(backend, obligation)`` pair is a test of its own.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

from sentrykit.remote.objectstore import InMemoryObjectStore, ObjectAuditSink, ObjectGrantStore
from sentrykit.testing.conformance import (
    Check,
    NotApplicable,
    Report,
    audit_sink_checks,
    check_audit_sink,
    check_grant_store,
    grant_store_checks,
)

pytestmark = pytest.mark.unit

CLOSE = frozenset({"close-is-idempotent"})
"""Neither backend holds anything to release, so neither offers ``close()``."""

SINK_PEER_CHECKS = {
    "peer-reads-what-was-written",
    "peer-trail-continues-the-chain",
    "peers-interleave-into-one-chain",
    "concurrent-peers-share-one-chain",
}
GRANT_PEER_CHECKS = {"peer-sees-a-grant", "peer-sees-a-revocation"}


@dataclass(frozen=True)
class Remote:
    """One backend over an object store, and how the kit is pointed at it."""

    label: str
    kind: str
    make: Callable[[], Any]
    peer: Callable[[Any], Any]
    capabilities: tuple[str, ...]

    @property
    def checks(self) -> tuple[Check, ...]:
        return grant_store_checks() if self.kind == "grant store" else audit_sink_checks()

    @property
    def check_all(self) -> Callable[..., Report]:
        return check_grant_store if self.kind == "grant store" else check_audit_sink


def _second_sink(first: ObjectAuditSink) -> ObjectAuditSink:
    return ObjectAuditSink(first.store, prefix=first.prefix, segment_size=first.segment_size)


def _second_store(first: ObjectGrantStore) -> ObjectGrantStore:
    return ObjectGrantStore(first.store, prefix=first.prefix)


REMOTE: tuple[Remote, ...] = (
    Remote(
        "object-grant-store",
        "grant store",
        lambda: ObjectGrantStore(InMemoryObjectStore()),
        _second_store,
        ("all_grants",),
    ),
    Remote(
        "object-grant-store-under-a-nested-prefix",
        "grant store",
        lambda: ObjectGrantStore(InMemoryObjectStore(), prefix="tenants/acme/grants"),
        _second_store,
        ("all_grants",),
    ),
    Remote(
        "object-audit-sink",
        "audit sink",
        lambda: ObjectAuditSink(InMemoryObjectStore()),
        _second_sink,
        ("tail",),
    ),
    # Three records to a prefix, so the eight-record log the kit writes crosses two
    # boundaries and every check about the tail is also a check about finding it there.
    Remote(
        "object-audit-sink-crossing-prefixes",
        "audit sink",
        lambda: ObjectAuditSink(InMemoryObjectStore(), segment_size=3),
        _second_sink,
        ("tail",),
    ),
    Remote(
        "object-audit-sink-at-the-root-of-its-store",
        "audit sink",
        lambda: ObjectAuditSink(InMemoryObjectStore(), prefix="", segment_size=2),
        _second_sink,
        ("tail",),
    ),
)

PAIRS = [
    pytest.param(remote, check, id=f"{remote.label}:{check.name}")
    for remote in REMOTE
    for check in remote.checks
]


@pytest.mark.parametrize(("remote", "check"), PAIRS)
def test_a_backend_over_an_object_store_meets_the_obligation(remote: Remote, check: Check) -> None:
    if check.name in CLOSE:
        with pytest.raises(NotApplicable, match="does not offer close"):
            check.run(remote.make, peer=remote.peer)
        return

    check.run(remote.make, peer=remote.peer)


@pytest.mark.parametrize("remote", REMOTE, ids=lambda remote: remote.label)
def test_every_check_but_closing_applies_and_is_met(remote: Remote) -> None:
    report = remote.check_all(remote.make, peer=remote.peer)

    names = [check.name for check in remote.checks]
    assert report.capabilities == remote.capabilities
    assert {name for name, _ in report.not_applicable} == CLOSE
    assert list(report.passed) == [name for name in names if name not in CLOSE]


def test_the_sink_keeps_one_chain_without_offering_to_be_held() -> None:
    # The two checks about writers sharing a log used to need a sink that could be held.
    # This one cannot be: it refuses a taken position, and the checks pass on the outcome.
    sink = ObjectAuditSink(InMemoryObjectStore())

    assert not hasattr(sink, "exclusive")
    report = check_audit_sink(lambda: ObjectAuditSink(InMemoryObjectStore()), peer=_second_sink)
    assert {"peers-interleave-into-one-chain", "concurrent-peers-share-one-chain"} <= set(
        report.passed
    )


def test_without_a_peer_only_the_checks_about_two_handles_stop_applying() -> None:
    sink = check_audit_sink(lambda: ObjectAuditSink(InMemoryObjectStore()))
    store = check_grant_store(lambda: ObjectGrantStore(InMemoryObjectStore()))

    assert {name for name, _ in sink.not_applicable} == SINK_PEER_CHECKS | CLOSE
    assert {name for name, _ in store.not_applicable} == GRANT_PEER_CHECKS | CLOSE


def test_a_grant_store_that_caches_meets_everything_one_handle_owes() -> None:
    # A cache is a choice to see another handle's writes late, so the two checks about a
    # second handle are the ones it gives up. Everything a single handle owes still holds:
    # a grant or a revocation made through a handle is never hidden from it by its own copy.
    def cached() -> ObjectGrantStore:
        return ObjectGrantStore(InMemoryObjectStore(), cache_seconds=3600)

    report = check_grant_store(cached)

    assert {name for name, _ in report.not_applicable} == GRANT_PEER_CHECKS | CLOSE

    with pytest.raises(AssertionError) as unmet:
        check_grant_store(
            cached, peer=lambda first: ObjectGrantStore(first.store, cache_seconds=3600)
        )
    message = str(unmet.value)
    assert message.startswith("2 of ")
    assert "'peer-sees-a-grant' is not met" in message
    assert "'peer-sees-a-revocation' is not met" in message
