"""The conformance kit fails, on the obligation it names, when a backend breaks one.

A kit every backend passes proves nothing until something fails it. Each backend below is an
honest one with a single thing wrong, and each test asserts *which* checks then fail — by
name, and exactly: the obligation the fault breaks, plus whatever else observably depends on
it, and nothing more. So a check that stopped looking, and a check that started failing for
a reason it does not name, both show up here.

The honest backends come first. They are small, written for this file, and they pass every
check; the broken ones differ from them by one overridden method, which is what makes the
set of failures attributable to the fault.
"""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Callable, Generator, Iterator, Sequence
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any
from uuid import uuid4

import pytest

from sentrykit.audit import GENESIS_HASH, AuthzAuditRecord
from sentrykit.budgets import BudgetCharge, ChargeResult, spend
from sentrykit.cedar import Entity, EntityRef
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal
from sentrykit.errors import AuditConflict, ConfigurationError
from sentrykit.stores.base import AuditWindow, GrantRecord, GrantSpec
from sentrykit.stores.memory import InMemoryGrantStore
from sentrykit.testing.conformance import (
    Check,
    NotApplicable,
    audit_sink_checks,
    check_audit_sink,
    check_counter_store,
    check_grant_store,
    counter_store_checks,
    grant_store_checks,
)

pytestmark = pytest.mark.unit

Factory = Callable[[], Any]
Peer = Callable[[Any], Any]


def failing(checks: Sequence[Check], make: Factory, peer: Peer | None) -> set[str]:
    """Run every check and name the ones that fail. A check that does not apply is not one."""
    failed: set[str] = set()
    for check in checks:
        try:
            check.run(make, peer=peer)
        except NotApplicable:
            continue
        except AssertionError as unmet:
            assert f"obligation {check.name!r} is not met" in str(unmet)
            assert check.obligation in str(unmet)
            failed.add(check.name)
    return failed


# --- counter stores -----------------------------------------------------------------------


class Counters:
    """An honest counter store: one dict, one lock, shared by every handle on it."""

    name = "honest"

    def __init__(self, shared: Counters | None = None) -> None:
        self.counts: dict[tuple[Any, ...], Decimal] = {} if shared is None else shared.counts
        self.lock = threading.Lock() if shared is None else shared.lock

    def key(self, line: BudgetCharge) -> tuple[Any, ...]:
        return (line.key, line.subject, line.window_start)

    def fits(self, used: Decimal, total: Decimal, line: BudgetCharge) -> bool:
        return total <= line.limit

    def add(self, used: Decimal, amount: Decimal) -> Decimal:
        return spend(used, amount)

    def read(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        return tuple(self.counts.get(self.key(line), Decimal(0)) for line in charges)

    def decide(self, charges: Sequence[BudgetCharge]) -> dict[tuple[Any, ...], Decimal] | None:
        """Work out what the charges would leave each counter at, or ``None`` if one is full."""
        pending: dict[tuple[Any, ...], Decimal] = {}
        fits = True
        for line in charges:
            key = self.key(line)
            used = pending.get(key, self.counts.get(key, Decimal(0)))
            total = self.add(used, line.amount)
            fits = fits and self.fits(used, total, line)
            pending[key] = total
        return pending if fits else None

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        with self.lock:
            pending = self.decide(charges)
            if pending is None:
                return ChargeResult(False, self.read(charges))
            self.counts.update(pending)
            return ChargeResult(True, self.read(charges))

    def usage(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        with self.lock:
            return self.read(charges)


class HollowCounters:
    """Has a name and a ``charge``, and no ``usage``."""

    name = "hollow"

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        return ChargeResult(True, tuple(line.amount for line in charges))


class SpendsOnRead(Counters):
    def usage(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        for line in charges:
            if self.key(line) in self.counts:
                self.counts[self.key(line)] += 1
        return super().usage(charges)


class Forgetful(Counters):
    """Says a charge was applied, reports the right usage, and keeps nothing."""

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        pending = self.decide(charges)
        if pending is None:
            return ChargeResult(False, self.read(charges))
        return ChargeResult(True, tuple(pending[self.key(line)] for line in charges))


class StopsShortOfTheLimit(Counters):
    def fits(self, used: Decimal, total: Decimal, line: BudgetCharge) -> bool:
        return total < line.limit


class SpendsWhatIsLeft(Counters):
    """Refuses a charge that does not fit, and takes the room that was left anyway."""

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        result = super().charge(charges, now=now)
        if not result.charged:
            for line in charges:
                self.counts[self.key(line)] = line.limit
        return result


class AppliesUntilOneDoesNotFit(Counters):
    """Applies the charges one at a time and stops at the first that does not fit."""

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        with self.lock:
            before = self.read(charges)
            for line in charges:
                pending = self.decide([line])
                if pending is None:
                    return ChargeResult(False, before)
                self.counts.update(pending)
            return ChargeResult(True, self.read(charges))


class SortsItsAnswer(Counters):
    def read(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        return tuple(sorted(super().read(charges)))


class OneBudgetForEverybody(Counters):
    def key(self, line: BudgetCharge) -> tuple[Any, ...]:
        return (line.key, line.window_start)


class OneWindowForever(Counters):
    def key(self, line: BudgetCharge) -> tuple[Any, ...]:
        return (line.key, line.subject)


class ForgetsEverythingAtAnExpiry(Counters):
    """Drops every counter, open or not, once any window it has seen is over."""

    def __init__(self, shared: Counters | None = None) -> None:
        super().__init__(shared)
        self.ends: list[int] = []

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        if any(end <= now.timestamp() for end in self.ends):
            self.counts.clear()
            self.ends.clear()
        self.ends.extend(line.window_end for line in charges)
        return super().charge(charges, now=now)


class AddsInBinary(Counters):
    def add(self, used: Decimal, amount: Decimal) -> Decimal:
        return Decimal(str(float(used) + float(amount)))


class RefusesAnythingAtTheLimit(Counters):
    def fits(self, used: Decimal, total: Decimal, line: BudgetCharge) -> bool:
        return used < line.limit and total <= line.limit


class Unlocked(Counters):
    """Reads, waits, then writes, with nothing held in between."""

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        pending = self.decide(charges)
        time.sleep(0.002)
        if pending is None:
            return ChargeResult(False, self.read(charges))
        self.counts.update(pending)
        return ChargeResult(True, self.read(charges))


class LocksOnlyItself(Unlocked):
    """Shares its counts with its peers and its lock with nobody."""

    def __init__(self, shared: Counters | None = None) -> None:
        super().__init__(shared)
        self.own = threading.Lock()

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        with self.own:
            return super().charge(charges, now=now)


class ClosesOnce(Counters):
    closed = False

    def close(self) -> None:
        if self.closed:
            raise RuntimeError("already closed")
        self.closed = True


def sharing(kind: type) -> Peer:
    """A second handle of ``kind`` on the first one's state."""
    return lambda first: kind(first)


def apart(kind: type) -> Peer:
    """A "second handle" that is really a second, separate backend."""
    return lambda first: kind()


ALL_COUNTER = {check.name for check in counter_store_checks()}
COUNTER_PEERS = {"peer-handles-share-one-budget", "concurrent-peers-respect-the-limit"}
COUNTER_THREADS = {"concurrent-charges-respect-the-limit", "concurrent-peers-respect-the-limit"}

BROKEN_COUNTERS: dict[str, tuple[Factory, Peer | None, set[str]]] = {
    "has-no-usage-method": (
        HollowCounters,
        None,
        ALL_COUNTER - COUNTER_PEERS - {"close-is-idempotent"},
    ),
    "spends-when-it-is-read": (
        SpendsOnRead,
        sharing(SpendsOnRead),
        {
            "usage-reads-without-spending",
            "charge-that-fits-is-counted",
            "charge-that-does-not-fit-changes-nothing",
            "charge-is-all-or-nothing",
            "counters-are-kept-apart",
            "sums-are-exact",
            *COUNTER_THREADS,
            "peer-handles-share-one-budget",
        },
    ),
    "keeps-nothing-it-charged": (
        Forgetful,
        sharing(Forgetful),
        ALL_COUNTER - {"satisfies-the-protocol", "new-window-starts-empty", "close-is-idempotent"},
    ),
    "stops-short-of-the-limit": (
        StopsShortOfTheLimit,
        sharing(StopsShortOfTheLimit),
        {
            "limit-is-inclusive",
            "charge-that-does-not-fit-changes-nothing",
            "counters-are-kept-apart",
            "new-window-starts-empty",
            "sums-are-exact",
            "zero-charge-is-applied",
            *COUNTER_THREADS,
            "peer-handles-share-one-budget",
        },
    ),
    "spends-what-is-left-on-a-refusal": (
        SpendsWhatIsLeft,
        sharing(SpendsWhatIsLeft),
        {"charge-that-does-not-fit-changes-nothing", "charge-is-all-or-nothing"},
    ),
    "applies-the-first-charge-then-refuses-the-second": (
        AppliesUntilOneDoesNotFit,
        sharing(AppliesUntilOneDoesNotFit),
        {"charge-is-all-or-nothing"},
    ),
    "answers-in-its-own-order": (
        SortsItsAnswer,
        sharing(SortsItsAnswer),
        {
            "usage-reads-without-spending",
            "result-reports-each-window",
            "counters-are-kept-apart",
        },
    ),
    "counts-every-subject-together": (
        OneBudgetForEverybody,
        sharing(OneBudgetForEverybody),
        {"counters-are-kept-apart"},
    ),
    "counts-every-window-together": (
        OneWindowForever,
        sharing(OneWindowForever),
        {"new-window-starts-empty"},
    ),
    "forgets-open-windows-when-one-ends": (
        ForgetsEverythingAtAnExpiry,
        None,
        {"open-window-outlives-an-ended-one"},
    ),
    "adds-in-binary-floating-point": (
        AddsInBinary,
        sharing(AddsInBinary),
        {"sums-are-exact"},
    ),
    "refuses-a-charge-of-nothing-at-the-limit": (
        RefusesAnythingAtTheLimit,
        sharing(RefusesAnythingAtTheLimit),
        {"zero-charge-is-applied"},
    ),
    "holds-no-lock": (Unlocked, sharing(Unlocked), COUNTER_THREADS),
    "is-not-shared-with-its-peer": (Counters, apart(Counters), COUNTER_PEERS),
    "locks-each-handle-on-its-own": (
        LocksOnlyItself,
        sharing(LocksOnlyItself),
        {"concurrent-peers-respect-the-limit"},
    ),
    "cannot-be-closed-twice": (ClosesOnce, sharing(ClosesOnce), {"close-is-idempotent"}),
}


def test_an_honest_counter_store_passes_every_check() -> None:
    report = check_counter_store(Counters, peer=sharing(Counters))

    assert set(report.passed) == ALL_COUNTER - {"close-is-idempotent"}
    assert report.not_applicable == (("close-is-idempotent", "the backend does not offer close()"),)
    assert report.capabilities == ()


@pytest.mark.parametrize("fault", BROKEN_COUNTERS)
def test_a_broken_counter_store_fails_the_obligations_it_breaks(fault: str) -> None:
    make, peer, expected = BROKEN_COUNTERS[fault]

    assert failing(counter_store_checks(), make, peer) == expected


def test_every_counter_store_obligation_is_caught_by_some_broken_store() -> None:
    caught = set().union(*(expected for _, _, expected in BROKEN_COUNTERS.values()))

    assert caught == ALL_COUNTER


# --- grant stores -------------------------------------------------------------------------


class Grants:
    """An honest grant store: a handle on an in-memory store other handles may share."""

    name = "honest"

    def __init__(self, shared: Grants | None = None) -> None:
        self.inner: InMemoryGrantStore = InMemoryGrantStore() if shared is None else shared.inner

    def get_principal(
        self, principal: str | EntityRef, *, now: datetime | None = None
    ) -> Principal | None:
        return self.inner.get_principal(principal, now=now)

    def grants_for(
        self, principal: str | EntityRef, *, include_inactive: bool = False
    ) -> tuple[GrantRecord, ...]:
        return self.inner.grants_for(principal, include_inactive=include_inactive)

    def all_grants(self, *, include_inactive: bool = False) -> tuple[GrantRecord, ...]:
        return self.inner.all_grants(include_inactive=include_inactive)

    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        return self.inner.grant(spec, now=now)

    def revoke(
        self,
        grant_id: str,
        *,
        revoked_by: str | None = None,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> GrantRecord:
        return self.inner.revoke(grant_id, revoked_by=revoked_by, reason=reason, now=now)

    def entities(self) -> tuple[Entity, ...]:
        return self.inner.entities()


class HollowGrants:
    """Can grant and read, and cannot revoke."""

    name = "hollow"

    def __init__(self) -> None:
        self.inner = InMemoryGrantStore()
        self.get_principal = self.inner.get_principal
        self.grants_for = self.inner.grants_for
        self.grant = self.inner.grant
        self.entities = self.inner.entities


class InventsPrincipals(Grants):
    def get_principal(
        self, principal: str | EntityRef, *, now: datetime | None = None
    ) -> Principal | None:
        found = super().get_principal(principal, now=now)
        reference = EntityRef.parse(principal, default_type="User")
        return found or Principal(id=reference.id, type=reference.type)


class StampsItsOwnClock(Grants):
    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        return super().grant(spec)


class HidesItsNewestGrant(Grants):
    """Lists a grant only once a later one has been made."""

    def grants_for(
        self, principal: str | EntityRef, *, include_inactive: bool = False
    ) -> tuple[GrantRecord, ...]:
        newest = self.inner.all_grants(include_inactive=True)[-1:]
        held = super().grants_for(principal, include_inactive=include_inactive)
        return tuple(record for record in held if record not in newest)


class Reshapes(Grants):
    """A grant store that alters the principal it materializes; subclasses say how."""

    def reshape(self, principal: Principal) -> Principal:
        raise NotImplementedError

    def get_principal(
        self, principal: str | EntityRef, *, now: datetime | None = None
    ) -> Principal | None:
        found = super().get_principal(principal, now=now)
        return None if found is None else self.reshape(found)


class DropsRoles(Reshapes):
    def reshape(self, principal: Principal) -> Principal:
        return principal.model_copy(update={"roles": ()})


class DropsParents(Reshapes):
    def reshape(self, principal: Principal) -> Principal:
        return principal.model_copy(update={"parents": ()})


class TurnsAttributesIntoText(Reshapes):
    def reshape(self, principal: Principal) -> Principal:
        return principal.model_copy(
            update={
                "attributes": {name: str(value) for name, value in principal.attributes.items()}
            }
        )


class GivesEveryConstraintADefault(Reshapes):
    """Round-trips a constraint through a full dump, which writes ``default: null`` back."""

    def reshape(self, principal: Principal) -> Principal:
        return principal.model_copy(
            update={
                "constraints": {
                    action: ConstraintSet(
                        arguments={
                            name: ArgumentConstraint.model_validate(constraint.model_dump())
                            for name, constraint in held.arguments.items()
                        }
                    )
                    for action, held in principal.constraints.items()
                }
            }
        )


class ConstrainsEveryAction(Grants):
    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        if spec.kind == "constraint":
            spec = spec.model_copy(update={"action": "*"})
        return super().grant(spec, now=now)


class KnowsOnlyUsers(Grants):
    """Reads every principal as a ``User``, whatever type it was named with."""

    @staticmethod
    def user(principal: str | EntityRef) -> EntityRef:
        return EntityRef("User", EntityRef.parse(principal, default_type="User").id)

    def get_principal(
        self, principal: str | EntityRef, *, now: datetime | None = None
    ) -> Principal | None:
        return super().get_principal(self.user(principal), now=now)

    def grants_for(
        self, principal: str | EntityRef, *, include_inactive: bool = False
    ) -> tuple[GrantRecord, ...]:
        return super().grants_for(self.user(principal), include_inactive=include_inactive)

    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        return super().grant(
            spec.model_copy(update={"principal": self.user(spec.principal)}), now=now
        )


class ListsNewestFirst(Grants):
    def grants_for(
        self, principal: str | EntityRef, *, include_inactive: bool = False
    ) -> tuple[GrantRecord, ...]:
        return super().grants_for(principal, include_inactive=include_inactive)[::-1]


class KeepsReturningARevokedGrant(Grants):
    """Returns the record marked as revoked, and goes on applying the grant."""

    def revoke(
        self,
        grant_id: str,
        *,
        revoked_by: str | None = None,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> GrantRecord:
        for record in self.inner.all_grants(include_inactive=True):
            if record.id == grant_id:
                return record.model_copy(
                    update={"revoked_at": now, "revoked_by": revoked_by, "revoked_reason": reason}
                )
        raise ConfigurationError(f"no grant with id {grant_id!r}")


class DeletesWhatItRevokes(Grants):
    def __init__(self, shared: Grants | None = None) -> None:
        super().__init__(shared)
        self.deleted: set[str] = set()

    def revoke(self, grant_id: str, **how: Any) -> GrantRecord:
        self.deleted.add(grant_id)
        return super().revoke(grant_id, **how)

    def grants_for(
        self, principal: str | EntityRef, *, include_inactive: bool = False
    ) -> tuple[GrantRecord, ...]:
        held = super().grants_for(principal, include_inactive=include_inactive)
        return tuple(record for record in held if record.id not in self.deleted)

    def all_grants(self, *, include_inactive: bool = False) -> tuple[GrantRecord, ...]:
        held = super().all_grants(include_inactive=include_inactive)
        return tuple(record for record in held if record.id not in self.deleted)


class AppliesAGrantThroughItsLastInstant(Grants):
    def get_principal(
        self, principal: str | EntityRef, *, now: datetime | None = None
    ) -> Principal | None:
        moment = None if now is None else now - timedelta(microseconds=1)
        return super().get_principal(principal, now=moment)


class IgnoresTheMomentAskedAbout(Grants):
    def get_principal(
        self, principal: str | EntityRef, *, now: datetime | None = None
    ) -> Principal | None:
        return super().get_principal(principal)


class ShrugsAtAnUnknownGrant(Grants):
    def revoke(self, grant_id: str, **how: Any) -> GrantRecord:
        try:
            return super().revoke(grant_id, **how)
        except ConfigurationError:
            raise KeyError(grant_id) from None


class StoresAnyConstraint(Grants):
    """Takes a constraint grant the honest store refuses, and keeps a record of it."""

    def __init__(self, shared: Grants | None = None) -> None:
        super().__init__(shared)
        self.unchecked: list[GrantRecord] = []

    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        try:
            return super().grant(spec, now=now)
        except ConfigurationError:
            record = GrantRecord(id=uuid4().hex, spec=spec, granted_at=now or datetime.min)
            self.unchecked.append(record)
            return record

    def grants_for(
        self, principal: str | EntityRef, *, include_inactive: bool = False
    ) -> tuple[GrantRecord, ...]:
        held = super().grants_for(principal, include_inactive=include_inactive)
        return (*held, *self.unchecked)


class PutsPrincipalsInTheGraph(Grants):
    def entities(self) -> tuple[Entity, ...]:
        holders = {record.spec.principal for record in self.inner.all_grants(include_inactive=True)}
        return (*super().entities(), *(Entity(uid=holder) for holder in sorted(holders)))


class ListsOnlyTheFirstPrincipal(Grants):
    def all_grants(self, *, include_inactive: bool = False) -> tuple[GrantRecord, ...]:
        held = super().all_grants(include_inactive=include_inactive)
        return tuple(record for record in held if record.spec.principal == held[0].spec.principal)


class ListsInactiveGrantsUnasked(Grants):
    def all_grants(self, *, include_inactive: bool = False) -> tuple[GrantRecord, ...]:
        return super().all_grants(include_inactive=True)


class RevokesOnlyItsOwnGrants(Grants):
    def __init__(self, shared: Grants | None = None) -> None:
        super().__init__(shared)
        self.made: set[str] = set()

    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        record = super().grant(spec, now=now)
        self.made.add(record.id)
        return record

    def revoke(self, grant_id: str, **how: Any) -> GrantRecord:
        if grant_id not in self.made:
            raise ConfigurationError(f"no grant with id {grant_id!r}")
        return super().revoke(grant_id, **how)


class GrantsThatCloseOnce(Grants):
    closed = False

    def close(self) -> None:
        if self.closed:
            raise RuntimeError("already closed")
        self.closed = True


ALL_GRANT = {check.name for check in grant_store_checks()}
GRANT_PEERS = {"peer-sees-a-grant", "peer-sees-a-revocation"}
GRANT_LISTING = {"listing-covers-every-principal", "listing-leaves-out-inactive-unless-asked"}

BROKEN_GRANTS: dict[str, tuple[Factory, Peer | None, set[str]]] = {
    "has-no-revoke-method": (
        HollowGrants,
        None,
        {
            "satisfies-the-protocol",
            "revoked-grant-stops-applying",
            "revocation-marks-the-record",
            "revoking-an-unknown-grant-fails",
        },
    ),
    "invents-a-principal-nobody-granted-to": (
        InventsPrincipals,
        sharing(InventsPrincipals),
        {"unknown-principal-is-none", "principals-are-kept-apart", "peer-sees-a-grant"},
    ),
    "stamps-a-grant-with-its-own-clock": (
        StampsItsOwnClock,
        sharing(StampsItsOwnClock),
        {"grant-returns-its-record"},
    ),
    "lists-a-grant-only-after-the-next-one": (
        HidesItsNewestGrant,
        sharing(HidesItsNewestGrant),
        {
            "grant-is-visible-at-once",
            "principals-are-kept-apart",
            "grants-are-listed-oldest-first",
            "revoked-grant-stops-applying",
            "revocation-marks-the-record",
            "expired-grant-stops-applying",
            "revoking-an-unknown-grant-fails",
            "peer-sees-a-grant",
        },
    ),
    "drops-a-role-on-the-way-to-the-principal": (
        DropsRoles,
        sharing(DropsRoles),
        {
            "grant-is-visible-at-once",
            "role-reaches-the-principal",
            "principals-are-kept-apart",
            "revoked-grant-stops-applying",
            "expired-grant-stops-applying",
            *GRANT_PEERS,
        },
    ),
    "drops-a-parent-edge-on-the-way-to-the-principal": (
        DropsParents,
        sharing(DropsParents),
        {"parent-reaches-the-principal"},
    ),
    "turns-an-attribute-into-text": (
        TurnsAttributesIntoText,
        sharing(TurnsAttributesIntoText),
        {"attribute-reaches-the-principal"},
    ),
    "gives-a-constraint-a-default-it-was-not-granted": (
        GivesEveryConstraintADefault,
        sharing(GivesEveryConstraintADefault),
        {"constraint-reaches-the-principal"},
    ),
    "applies-a-constraint-to-every-action": (
        ConstrainsEveryAction,
        sharing(ConstrainsEveryAction),
        {"constraint-is-scoped-to-its-action"},
    ),
    "reads-every-principal-as-a-user": (
        KnowsOnlyUsers,
        sharing(KnowsOnlyUsers),
        {"principals-are-kept-apart"},
    ),
    "lists-the-newest-grant-first": (
        ListsNewestFirst,
        sharing(ListsNewestFirst),
        {
            "grants-are-listed-oldest-first",
            "revocation-marks-the-record",
            "expired-grant-stops-applying",
        },
    ),
    "keeps-returning-a-revoked-grant": (
        KeepsReturningARevokedGrant,
        sharing(KeepsReturningARevokedGrant),
        {
            "revoked-grant-stops-applying",
            "revocation-marks-the-record",
            "listing-leaves-out-inactive-unless-asked",
            "peer-sees-a-revocation",
        },
    ),
    "deletes-the-record-of-a-revoked-grant": (
        DeletesWhatItRevokes,
        sharing(DeletesWhatItRevokes),
        {"revocation-marks-the-record", "listing-leaves-out-inactive-unless-asked"},
    ),
    "applies-a-grant-through-the-instant-it-expires": (
        AppliesAGrantThroughItsLastInstant,
        sharing(AppliesAGrantThroughItsLastInstant),
        {"expired-grant-stops-applying"},
    ),
    "judges-expiry-by-the-clock-whatever-moment-is-asked-about": (
        IgnoresTheMomentAskedAbout,
        sharing(IgnoresTheMomentAskedAbout),
        {"expired-grant-stops-applying"},
    ),
    "raises-its-own-error-for-an-unknown-grant": (
        ShrugsAtAnUnknownGrant,
        sharing(ShrugsAtAnUnknownGrant),
        {"revoking-an-unknown-grant-fails", "peer-sees-a-revocation"},
    ),
    "stores-a-constraint-nothing-could-satisfy": (
        StoresAnyConstraint,
        sharing(StoresAnyConstraint),
        {"unsatisfiable-constraint-is-refused"},
    ),
    "puts-principals-in-the-entity-graph": (
        PutsPrincipalsInTheGraph,
        sharing(PutsPrincipalsInTheGraph),
        {"entities-never-include-a-principal"},
    ),
    "lists-one-principals-grants-as-all-of-them": (
        ListsOnlyTheFirstPrincipal,
        sharing(ListsOnlyTheFirstPrincipal),
        GRANT_LISTING,
    ),
    "lists-inactive-grants-unasked": (
        ListsInactiveGrantsUnasked,
        sharing(ListsInactiveGrantsUnasked),
        {"listing-leaves-out-inactive-unless-asked"},
    ),
    "is-not-shared-with-its-peer": (Grants, apart(Grants), GRANT_PEERS),
    "revokes-only-the-grants-it-made-itself": (
        RevokesOnlyItsOwnGrants,
        sharing(RevokesOnlyItsOwnGrants),
        {"peer-sees-a-revocation"},
    ),
    "cannot-be-closed-twice": (
        GrantsThatCloseOnce,
        sharing(GrantsThatCloseOnce),
        {"close-is-idempotent"},
    ),
}


def test_an_honest_grant_store_passes_every_check() -> None:
    report = check_grant_store(Grants, peer=sharing(Grants))

    assert set(report.passed) == ALL_GRANT - {"close-is-idempotent"}
    assert report.capabilities == ("all_grants",)


@pytest.mark.parametrize("fault", BROKEN_GRANTS)
def test_a_broken_grant_store_fails_the_obligations_it_breaks(fault: str) -> None:
    make, peer, expected = BROKEN_GRANTS[fault]

    assert failing(grant_store_checks(), make, peer) == expected


def test_every_grant_store_obligation_is_caught_by_some_broken_store() -> None:
    caught = set().union(*(expected for _, _, expected in BROKEN_GRANTS.values()))

    assert caught == ALL_GRANT


def test_a_store_that_cannot_list_its_grants_is_not_asked_to() -> None:
    class LookupOnly(Grants):
        all_grants = None  # type: ignore[assignment]

    report = check_grant_store(LookupOnly)

    assert {name for name, _ in report.not_applicable} == GRANT_LISTING | GRANT_PEERS | {
        "close-is-idempotent"
    }
    assert report.capabilities == ()


# --- audit sinks --------------------------------------------------------------------------


class Log:
    """One audit log, and the lock every honest handle on it shares."""

    def __init__(self) -> None:
        self.records: list[AuthzAuditRecord] = []
        self.lock = threading.RLock()


class Sink:
    """An honest sink that reports its tail and can be held: a handle on a shared log."""

    name = "honest"

    def __init__(self, shared: Sink | None = None) -> None:
        self.log: Log = Log() if shared is None else shared.log

    def write(self, record: AuthzAuditRecord) -> None:
        with self.log.lock:
            self.log.records.append(record)

    def held(self) -> list[AuthzAuditRecord]:
        with self.log.lock:
            return list(self.log.records)

    def matches(self, window: AuditWindow, record: AuthzAuditRecord) -> bool:
        return window.matches(record)

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        matched = [record for record in self.held() if self.matches(window, record)]
        return iter(matched if window.limit is None else matched[: window.limit])

    def tail_hash(self) -> str:
        held = self.held()
        return held[-1].record_hash if held else GENESIS_HASH

    def tail_sequence(self) -> int:
        held = self.held()
        return held[-1].sequence if held else -1

    @contextlib.contextmanager
    def exclusive(self) -> Generator[None, None, None]:
        with self.log.lock:
            yield


class HollowSink:
    """Can be written to, and cannot be read."""

    name = "hollow"

    def write(self, record: AuthzAuditRecord) -> None:
        return None


class CannotReadAnEmptyLog(Sink):
    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        if not self.held():
            raise LookupError("the log does not exist yet")
        return super().query(window)


class RoundsTimestampsToTheSecond(Sink):
    def write(self, record: AuthzAuditRecord) -> None:
        super().write(
            record.model_copy(update={"timestamp": record.timestamp.replace(microsecond=0)})
        )


class RewritesAField(Sink):
    def write(self, record: AuthzAuditRecord) -> None:
        super().write(record.model_copy(update={"channel": record.channel.upper()}))


class DropsARecord(Sink):
    def write(self, record: AuthzAuditRecord) -> None:
        if record.sequence != 2:
            super().write(record)


class WritesARecordTwice(Sink):
    def write(self, record: AuthzAuditRecord) -> None:
        super().write(record)
        if record.sequence == 2:
            super().write(record)


class ReturnsTheNewestFirst(Sink):
    def held(self) -> list[AuthzAuditRecord]:
        return super().held()[::-1]

    def tail_hash(self) -> str:
        return self.log.records[-1].record_hash if self.log.records else GENESIS_HASH

    def tail_sequence(self) -> int:
        return self.log.records[-1].sequence if self.log.records else -1


class ForgetsWhatItHasRead(Sink):
    """Hands each record out once."""

    def __init__(self, shared: Sink | None = None) -> None:
        super().__init__(shared)
        self.served = 0

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        unread = self.held()[self.served :]
        self.served += len(unread)
        matched = [record for record in unread if window.matches(record)]
        return iter(matched if window.limit is None else matched[: window.limit])


class IncludesTheEndOfTheWindow(Sink):
    def matches(self, window: AuditWindow, record: AuthzAuditRecord) -> bool:
        if window.end is not None and record.timestamp == window.end:
            return window.model_copy(update={"end": None}).matches(record)
        return window.matches(record)


class MatchesAnActionOnlyByItsUid(Sink):
    def matches(self, window: AuditWindow, record: AuthzAuditRecord) -> bool:
        if window.action is not None and window.action != record.action:
            return False
        return window.matches(record)


class IgnoresTheLimit(Sink):
    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        return super().query(window.model_copy(update={"limit": None}))


class SaysAnEmptyLogHasARecord(Sink):
    def tail_sequence(self) -> int:
        return max(super().tail_sequence(), 0)


class ReportsTheTailItOpenedWith(Sink):
    """Reads the tail once, when the handle is opened, and never again."""

    def __init__(self, shared: Sink | None = None) -> None:
        super().__init__(shared)
        self.opened_with = (Sink.tail_hash(self), Sink.tail_sequence(self))

    def tail_hash(self) -> str:
        return self.opened_with[0]

    def tail_sequence(self) -> int:
        return self.opened_with[1]


class FollowsOnlyItsOwnWrites(ReportsTheTailItOpenedWith):
    """Reads the tail when opened, then moves it only for records this handle wrote."""

    def write(self, record: AuthzAuditRecord) -> None:
        super().write(record)
        self.opened_with = (record.record_hash, record.sequence)


class ReportsOnlyWhatItWroteItself(Sink):
    """Reports the tail of its own writes, as though no other handle had ever written."""

    def __init__(self, shared: Sink | None = None) -> None:
        super().__init__(shared)
        self.own = (GENESIS_HASH, -1)

    def write(self, record: AuthzAuditRecord) -> None:
        super().write(record)
        self.own = (record.record_hash, record.sequence)

    def tail_hash(self) -> str:
        return self.own[0]

    def tail_sequence(self) -> int:
        return self.own[1]


class ExcludesOnlyItself(Sink):
    """Holds a lock of its own in ``exclusive()``, which no other handle waits on."""

    def __init__(self, shared: Sink | None = None) -> None:
        super().__init__(shared)
        self.own = threading.RLock()

    @contextlib.contextmanager
    def exclusive(self) -> Generator[None, None, None]:
        with self.own:
            yield

    def write(self, record: AuthzAuditRecord) -> None:
        time.sleep(0.002)
        super().write(record)


class RefusesATakenPosition(Sink):
    """An honest sink that cannot be held: it refuses a record whose position is taken.

    The other way several writers keep one chain. Nothing excludes anybody; a record that
    arrives for a sequence number the log already holds is turned away with ``AuditConflict``
    and the trail chains it again on the tail this sink then reports.
    """

    name = "refuses-a-taken-position"
    exclusive = None  # type: ignore[assignment]

    def write(self, record: AuthzAuditRecord) -> None:
        with self.log.lock:
            if record.sequence != len(self.log.records):
                raise AuditConflict(self.name)
            self.log.records.append(record)


class CoordinatesNothing(Sink):
    """Reports its tail, shares its log with a peer, and neither holds it nor refuses."""

    exclusive = None  # type: ignore[assignment]


class RefusesButReportsOnlyItsOwnTail(RefusesATakenPosition):
    """Refuses a taken position, and then cannot say where the log ends for anyone else."""

    def __init__(self, shared: Sink | None = None) -> None:
        super().__init__(shared)
        self.own = (GENESIS_HASH, -1)

    def write(self, record: AuthzAuditRecord) -> None:
        super().write(record)
        self.own = (record.record_hash, record.sequence)

    def tail_hash(self) -> str:
        return self.own[0]

    def tail_sequence(self) -> int:
        return self.own[1]


class SinkThatClosesOnce(Sink):
    closed = False

    def close(self) -> None:
        if self.closed:
            raise RuntimeError("already closed")
        self.closed = True


ALL_SINK = {check.name for check in audit_sink_checks()}
SINK_PEERS = {
    "peer-reads-what-was-written",
    "peer-trail-continues-the-chain",
    "peers-interleave-into-one-chain",
    "concurrent-peers-share-one-chain",
}
SINK_CHAINS = {
    "trail-writes-one-chain",
    "new-trail-continues-the-chain",
    "peer-trail-continues-the-chain",
    "peers-interleave-into-one-chain",
    "concurrent-peers-share-one-chain",
}

BROKEN_SINKS: dict[str, tuple[Factory, Peer | None, set[str]]] = {
    "has-no-query-method": (
        HollowSink,
        None,
        ALL_SINK
        - SINK_PEERS
        - {"tail-agrees-with-the-log", "new-trail-continues-the-chain", "close-is-idempotent"},
    ),
    "cannot-read-an-empty-log": (
        CannotReadAnEmptyLog,
        sharing(CannotReadAnEmptyLog),
        {"empty-sink-reads-back-nothing", "peer-reads-what-was-written"},
    ),
    "rounds-a-timestamp-to-the-second": (
        RoundsTimestampsToTheSecond,
        sharing(RoundsTimestampsToTheSecond),
        {
            "records-read-back-unaltered",
            "window-selects-what-matches-accepts",
            "peer-reads-what-was-written",
            *SINK_CHAINS,
        },
    ),
    "rewrites-a-field": (
        RewritesAField,
        sharing(RewritesAField),
        {"records-read-back-unaltered", "peer-reads-what-was-written", *SINK_CHAINS},
    ),
    "drops-a-record": (
        DropsARecord,
        sharing(DropsARecord),
        {
            "records-read-back-unaltered",
            "records-read-back-in-write-order",
            "reading-changes-nothing",
            "window-selects-what-matches-accepts",
            "window-limit-stops-the-read",
            "tail-agrees-with-the-log",
            "peer-reads-what-was-written",
            *SINK_CHAINS,
        },
    ),
    "writes-a-record-twice": (
        WritesARecordTwice,
        sharing(WritesARecordTwice),
        {
            "records-read-back-unaltered",
            "records-read-back-in-write-order",
            "reading-changes-nothing",
            "window-selects-what-matches-accepts",
            "window-limit-stops-the-read",
            "peer-reads-what-was-written",
            *SINK_CHAINS,
        },
    ),
    "returns-records-out-of-order": (
        ReturnsTheNewestFirst,
        sharing(ReturnsTheNewestFirst),
        {
            "records-read-back-in-write-order",
            "reading-changes-nothing",
            "window-selects-what-matches-accepts",
            "window-limit-stops-the-read",
            "peer-reads-what-was-written",
            *SINK_CHAINS,
        },
    ),
    "hands-each-record-out-once": (
        ForgetsWhatItHasRead,
        sharing(ForgetsWhatItHasRead),
        {
            "reading-changes-nothing",
            "window-selects-what-matches-accepts",
            "window-limit-stops-the-read",
            "trail-writes-one-chain",
        },
    ),
    "includes-the-end-of-a-window": (
        IncludesTheEndOfTheWindow,
        sharing(IncludesTheEndOfTheWindow),
        {"window-selects-what-matches-accepts"},
    ),
    "matches-an-action-only-by-its-uid": (
        MatchesAnActionOnlyByItsUid,
        sharing(MatchesAnActionOnlyByItsUid),
        {"window-selects-what-matches-accepts"},
    ),
    "ignores-the-limit": (
        IgnoresTheLimit,
        sharing(IgnoresTheLimit),
        {"window-limit-stops-the-read"},
    ),
    "says-an-empty-log-has-a-record": (
        SaysAnEmptyLogHasARecord,
        sharing(SaysAnEmptyLogHasARecord),
        {"tail-agrees-with-the-log", *SINK_CHAINS},
    ),
    "reports-the-tail-it-opened-with": (
        ReportsTheTailItOpenedWith,
        sharing(ReportsTheTailItOpenedWith),
        {
            "tail-agrees-with-the-log",
            "new-trail-continues-the-chain",
            "peers-interleave-into-one-chain",
            "concurrent-peers-share-one-chain",
        },
    ),
    "follows-only-its-own-writes": (
        FollowsOnlyItsOwnWrites,
        sharing(FollowsOnlyItsOwnWrites),
        {"peers-interleave-into-one-chain", "concurrent-peers-share-one-chain"},
    ),
    "reports-only-what-it-wrote-itself": (
        ReportsOnlyWhatItWroteItself,
        sharing(ReportsOnlyWhatItWroteItself),
        {
            "peer-trail-continues-the-chain",
            "peers-interleave-into-one-chain",
            "concurrent-peers-share-one-chain",
        },
    ),
    "is-not-shared-with-its-peer": (Sink, apart(Sink), SINK_PEERS),
    "neither-holds-the-log-nor-refuses-a-taken-position": (
        CoordinatesNothing,
        sharing(CoordinatesNothing),
        {"peers-interleave-into-one-chain", "concurrent-peers-share-one-chain"},
    ),
    "refuses-a-taken-position-and-reports-only-its-own-tail": (
        RefusesButReportsOnlyItsOwnTail,
        sharing(RefusesButReportsOnlyItsOwnTail),
        {
            "peer-trail-continues-the-chain",
            "peers-interleave-into-one-chain",
            "concurrent-peers-share-one-chain",
        },
    ),
    "excludes-only-itself": (
        ExcludesOnlyItself,
        sharing(ExcludesOnlyItself),
        {"concurrent-peers-share-one-chain"},
    ),
    "cannot-be-closed-twice": (
        SinkThatClosesOnce,
        sharing(SinkThatClosesOnce),
        {"close-is-idempotent"},
    ),
}


def test_an_honest_sink_passes_every_check() -> None:
    report = check_audit_sink(Sink, peer=sharing(Sink))

    assert set(report.passed) == ALL_SINK - {"close-is-idempotent"}
    assert report.capabilities == ("tail", "exclusive")


@pytest.mark.parametrize("fault", BROKEN_SINKS)
def test_a_broken_sink_fails_the_obligations_it_breaks(fault: str) -> None:
    make, peer, expected = BROKEN_SINKS[fault]

    assert failing(audit_sink_checks(), make, peer) == expected


def test_a_sink_that_refuses_a_taken_position_passes_every_check() -> None:
    # The same obligations, met without a lock: two trails over two handles end up with one
    # chain because the second record offered for a position is turned away and chained
    # again, and the kit asks only what the log looks like afterwards.
    report = check_audit_sink(RefusesATakenPosition, peer=sharing(RefusesATakenPosition))

    assert set(report.passed) == ALL_SINK - {"close-is-idempotent"}
    assert report.capabilities == ("tail",)


def test_every_sink_obligation_is_caught_by_some_broken_sink() -> None:
    caught = set().union(*(expected for _, _, expected in BROKEN_SINKS.values()))

    assert caught == ALL_SINK


def test_a_sink_with_no_tail_and_no_exclusive_block_is_asked_only_what_every_sink_owes() -> None:
    class Plain(Sink):
        tail_hash = tail_sequence = exclusive = None  # type: ignore[assignment]

    report = check_audit_sink(Plain, peer=sharing(Plain))

    assert dict(report.not_applicable) == {
        "tail-agrees-with-the-log": (
            "the backend does not offer a tail to report (tail_hash() with tail_sequence() "
            "or next_sequence)"
        ),
        "new-trail-continues-the-chain": (
            "the backend does not offer a tail to report (tail_hash() with tail_sequence() "
            "or next_sequence)"
        ),
        "peer-trail-continues-the-chain": (
            "the backend does not offer a tail to report (tail_hash() with tail_sequence() "
            "or next_sequence)"
        ),
        "peers-interleave-into-one-chain": (
            "the backend does not offer a tail to report (tail_hash() with tail_sequence() "
            "or next_sequence)"
        ),
        "concurrent-peers-share-one-chain": (
            "the backend does not offer a tail to report (tail_hash() with tail_sequence() "
            "or next_sequence)"
        ),
        "close-is-idempotent": "the backend does not offer close()",
    }
    assert report.capabilities == ()
    assert "peer-reads-what-was-written" in report.passed


def test_a_sink_may_report_the_next_sequence_in_place_of_the_last() -> None:
    # Shared with a peer, so it has to keep one chain; this one does it by refusing a taken
    # position, which shows the trail follows that spelling of the tail after a conflict too.
    class CountsForward(RefusesATakenPosition):
        tail_sequence = None  # type: ignore[assignment]

        @property
        def next_sequence(self) -> int:
            return len(self.held())

    report = check_audit_sink(CountsForward, peer=sharing(CountsForward))

    assert report.capabilities == ("tail",)
    assert {
        "tail-agrees-with-the-log",
        "new-trail-continues-the-chain",
        "peer-trail-continues-the-chain",
        "peers-interleave-into-one-chain",
        "concurrent-peers-share-one-chain",
    } <= set(report.passed)


def test_a_sink_that_reports_the_next_sequence_is_followed_by_a_second_writer() -> None:
    # The trail resumes from either spelling, so it has to follow another writer from either
    # one too: a sink that counted forward used to resume correctly and then fork the chain
    # as soon as two handles wrote in turn.
    class CountsForwardAndExcludes(Sink):
        tail_sequence = None  # type: ignore[assignment]

        @property
        def next_sequence(self) -> int:
            return len(self.held())

    report = check_audit_sink(CountsForwardAndExcludes, peer=sharing(CountsForwardAndExcludes))

    assert {"tail", "exclusive"} <= set(report.capabilities)
    assert {
        "peers-interleave-into-one-chain",
        "concurrent-peers-share-one-chain",
    } <= set(report.passed)


# --- how a failure is reported ------------------------------------------------------------


def test_running_every_check_names_each_obligation_that_is_not_met() -> None:
    with pytest.raises(AssertionError) as failure:
        check_counter_store(SpendsWhatIsLeft, peer=sharing(SpendsWhatIsLeft))

    message = str(failure.value)
    assert message.startswith("2 of 16 counter store obligations are not met")
    assert "counter store obligation 'charge-that-does-not-fit-changes-nothing' is not met" in (
        message
    )
    assert "counter store obligation 'charge-is-all-or-nothing' is not met" in message
    assert "owed:     When one charge in a call does not fit" in message
    assert "observed: after the refusal usage() reads (10); it was 7" in message
    assert (
        "observed: given kit.roomy then kit.tight, the refused call left (kit.roomy, kit.tight) "
        "at (100, 8); both stood at 5"
    ) in message


def test_a_failure_says_what_was_owed_and_what_was_observed() -> None:
    check = next(c for c in counter_store_checks() if c.name == "sums-are-exact")

    with pytest.raises(AssertionError) as failure:
        check.run(AddsInBinary)

    assert str(failure.value).splitlines() == [
        "counter store obligation 'sums-are-exact' is not met",
        "  owed:     Usage is summed exactly: three charges of 0.1 reach a limit of 0.3, and "
        "then nothing more fits.",
        "  observed: charge 3 of three charges of 0.1 against a limit of 0.3 was refused with "
        "usage (0.2)",
    ]


def test_an_exception_the_backend_raises_is_a_failure_of_the_obligation_being_checked() -> None:
    class Explodes(Counters):
        def usage(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
            raise OSError("the counters are on fire")

    check = next(c for c in counter_store_checks() if c.name == "usage-reads-without-spending")

    with pytest.raises(AssertionError) as failure:
        check.run(Explodes)

    assert "the backend raised OSError: the counters are on fire" in str(failure.value)
    assert isinstance(failure.value.__cause__, OSError)


def test_a_factory_that_cannot_build_a_backend_fails_as_itself() -> None:
    def make() -> Counters:
        raise ConfigurationError("no database to count in")

    with pytest.raises(ConfigurationError, match="no database to count in"):
        counter_store_checks()[0].run(make)
    with pytest.raises(ConfigurationError, match="no database to count in"):
        check_counter_store(make)


def test_a_check_about_two_handles_is_not_applicable_without_a_peer() -> None:
    made: list[Counters] = []

    def make() -> Counters:
        made.append(Counters())
        return made[-1]

    check = next(c for c in counter_store_checks() if c.needs_peer)

    with pytest.raises(NotApplicable, match="no peer= was given"):
        check.run(make)
    assert made == [], "no backend is built for a check that cannot run"


def test_a_check_closes_every_backend_it_was_handed_whether_it_passes_or_fails() -> None:
    closed: list[str] = []

    class Tracked(Counters):
        def __init__(self, shared: Counters | None = None) -> None:
            super().__init__(shared)
            self.label = "first" if shared is None else "second"

        def close(self) -> None:
            closed.append(self.label)

    class TrackedAndApart(Tracked):
        pass

    passing = next(c for c in counter_store_checks() if c.name == "peer-handles-share-one-budget")
    passing.run(Tracked, peer=sharing(Tracked))
    assert closed == ["second", "first"]

    closed.clear()
    with pytest.raises(AssertionError):
        passing.run(TrackedAndApart, peer=lambda first: TrackedAndApart())
    assert closed == ["first", "first"]


def test_a_report_says_what_did_not_apply_and_why() -> None:
    report = check_counter_store(Counters)

    assert report.render().splitlines() == [
        "counter store: 13 obligations met; optional capabilities: none",
        "  not applicable: peer-handles-share-one-budget: it is about two handles on the same "
        "state, and no peer= was given",
        "  not applicable: concurrent-peers-respect-the-limit: it is about two handles on the "
        "same state, and no peer= was given",
        "  not applicable: close-is-idempotent: the backend does not offer close()",
    ]
