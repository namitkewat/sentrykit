"""What a backend of your own owes, as checks you run against it in your own test suite.

A :class:`~sentrykit.stores.base.CounterStore`, a :class:`~sentrykit.stores.base.GrantStore`
and an :class:`~sentrykit.stores.base.AuditSink` are Protocols, so a backend satisfies them by
shape. Shape is the small part. A counter store that applies the first of two charges and
then refuses the second has the right methods and lets a budget be overspent; a sink that
returns its records out of order has the right methods and breaks every chain read from it.
This module holds the rest of the contract: each obligation is one named check, and the
backends that ship with sentrykit are held to exactly these.

```python
from sentrykit.testing.conformance import check_counter_store

def test_our_counter_store_keeps_the_contract():
    check_counter_store(lambda: OurCounterStore(fresh_database()))
```

Each kind has two entry points. ``check_counter_store``, ``check_grant_store`` and
``check_audit_sink`` run every check and raise one :class:`AssertionError` naming every
obligation that is not met. ``counter_store_checks``, ``grant_store_checks`` and
``audit_sink_checks`` return the checks themselves, so a test can be parametrized over them
and report one result per obligation:

```python
import pytest
from sentrykit.testing.conformance import NotApplicable, counter_store_checks

@pytest.mark.parametrize("check", counter_store_checks(), ids=str)
def test_our_counter_store(check):
    try:
        check.run(lambda: OurCounterStore(fresh_database()))
    except NotApplicable as why:
        pytest.skip(str(why))
```

Three things a caller supplies or should know:

* ``make`` **returns a fresh, empty backend every time it is called.** Each check builds its
  own, so no check starts from what another left behind. A check closes every backend it
  was handed, when the backend has a ``close()``.
* ``peer`` **is optional, and returns a second handle on the same state** as the backend it
  is given: a second connection to the same database, a second sink on the same file. It
  stands for another worker process, so it should share nothing with the first but that
  state. The checks about two handles sharing state need it; run without one they raise
  :class:`NotApplicable`, and the run-everything functions list them in
  :attr:`Report.not_applicable`.
* **An optional capability is checked only where the backend offers it.** A grant store that
  can list every grant, a sink that reports its tail, a backend with a ``close()``: each has
  checks of its own, which are not applicable to a backend without the capability.
  :attr:`Report.capabilities` says which were found.
* **A sink that several writers share owes one chain, however it gets there.** Given a
  ``peer``, a sink that reports its tail is written to by two trails over two handles, and
  what they wrote must verify as one chain. A sink may keep that by being held, with
  ``exclusive()``, or by refusing a position another writer took, with
  :class:`~sentrykit.errors.AuditConflict`; the checks look at the log, not at which.

Nothing here imports a test framework. A check that fails raises :class:`AssertionError`
with the obligation and what was observed; pytest and unittest both report that as a failure.

The checks read the clock. A counter store may drop a window that has ended and a grant
store judges an expiry against the current time, so the windows and expiries used here are
placed around the moment the check runs.
"""

from __future__ import annotations

import contextlib
import math
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from functools import partial
from typing import Final, Generic, TypeVar

from sentrykit.audit import (
    GENESIS_HASH,
    UNAUTHENTICATED_PRINCIPAL,
    AuditOutcome,
    AuditTrail,
    AuthzAuditRecord,
    DecisionFacts,
    verify_chain,
)
from sentrykit.budgets import Budget, BudgetCharge, BudgetUse, amount_of
from sentrykit.cedar import CedarDecision, Entity, EntityRef
from sentrykit.constraints import ArgumentConstraint, ConstraintSet, RejectedArgument
from sentrykit.context import Invocation, Principal
from sentrykit.errors import ConfigurationError
from sentrykit.masking import Masker
from sentrykit.stores.base import (
    AuditSink,
    AuditWindow,
    CounterStore,
    GrantRecord,
    GrantSpec,
    GrantStore,
)

__all__ = [
    "Check",
    "NotApplicable",
    "Report",
    "audit_sink_checks",
    "check_audit_sink",
    "check_counter_store",
    "check_grant_store",
    "counter_store_checks",
    "grant_store_checks",
]

B = TypeVar("B")
T = TypeVar("T")
CounterStoreT = TypeVar("CounterStoreT", bound=CounterStore)
GrantStoreT = TypeVar("GrantStoreT", bound=GrantStore)
AuditSinkT = TypeVar("AuditSinkT", bound=AuditSink)

_COUNTER: Final = "counter store"
_GRANT: Final = "grant store"
_SINK: Final = "audit sink"

_NO_PEER: Final = "it is about two handles on the same state, and no peer= was given"


class NotApplicable(Exception):
    """Raised by a check that does not apply to the backend it was given.

    Either the check is about two handles sharing state and no ``peer`` was supplied, or it
    is about an optional capability the backend does not offer. Neither is a failure: the
    obligation was not broken, it was never owed. Under pytest, catch it and call
    ``pytest.skip(str(error))``.
    """


# --- capabilities -------------------------------------------------------------------------


def _reported(backend: object, attribute: str) -> object:
    """Read an optional member that may be a method or a plain attribute."""
    value = getattr(backend, attribute, None)
    return value() if callable(value) else value


def _tail(sink: object) -> tuple[str, int] | None:
    """Read where a sink says its log ends, the way an audit trail reads it.

    Returns:
        The hash a new record links to and the sequence number it takes, or ``None`` when
        the sink does not say. An empty answer for the hash means the genesis hash, and a
        last sequence below zero means no record has been written.
    """
    reported = _reported(sink, "tail_hash")
    if not isinstance(reported, str):
        return None
    last = _reported(sink, "tail_sequence")
    if isinstance(last, int) and not isinstance(last, bool):
        return reported or GENESIS_HASH, max(last + 1, 0)
    following = _reported(sink, "next_sequence")
    # ``bool`` is an ``int`` in Python, and ``False`` is not a place in a chain.
    if isinstance(following, int) and not isinstance(following, bool):
        return reported or GENESIS_HASH, max(following, 0)
    return None


def _has(member: str) -> Callable[[object], bool]:
    """Build the test for a backend offering a callable member."""
    return lambda backend: callable(getattr(backend, member, None))


_OFFERS: Final[dict[str, tuple[Callable[[object], bool], str]]] = {
    "close": (_has("close"), "close()"),
    "all_grants": (_has("all_grants"), "all_grants()"),
    "exclusive": (_has("exclusive"), "exclusive()"),
    "tail": (
        lambda backend: _tail(backend) is not None,
        "a tail to report (tail_hash() with tail_sequence() or next_sequence)",
    ),
}
"""Each optional capability: how to tell a backend offers it, and how to name it."""

_CAPABILITIES: Final[dict[str, tuple[str, ...]]] = {
    _COUNTER: ("close",),
    _GRANT: ("all_grants", "close"),
    _SINK: ("tail", "exclusive", "close"),
}
"""The optional capabilities each kind of backend may offer."""


# --- the check and its plumbing -----------------------------------------------------------


class _Scope(Generic[B]):
    """The backends one check was handed, so every one of them is closed when it ends."""

    __slots__ = ("_opened", "_peer")

    def __init__(self, peer: Callable[[B], B] | None) -> None:
        self._peer = peer
        self._opened: list[B] = []

    def track(self, backend: B) -> B:
        """Remember a backend so that :meth:`close` releases it."""
        self._opened.append(backend)
        return backend

    def peer(self, backend: B) -> B:
        """Open a second handle on the state ``backend`` holds.

        Raises:
            NotApplicable: If no ``peer`` was supplied.
        """
        if self._peer is None:
            raise NotApplicable(_NO_PEER)
        return self.track(self._peer(backend))

    def close(self) -> None:
        """Close every backend that has a ``close()``, newest first."""
        for backend in reversed(self._opened):
            closer = getattr(backend, "close", None)
            if callable(closer):
                # Cleanup after a check that has already passed or failed; what closing
                # twice must do is an obligation of its own, checked where it is asked.
                with contextlib.suppress(Exception):
                    closer()
        self._opened.clear()


class Check:
    """One obligation of one kind of backend, and the means to hold a backend to it.

    Run it with a factory: ``check.run(make)`` or ``check.run(make, peer=peer)``. It returns
    nothing when the obligation is met. As text a check is its :attr:`name`, so ``ids=str``
    labels a parametrized test by obligation.

    Args:
        kind: The kind of backend the obligation belongs to.
        name: A short, stable id for the obligation.
        obligation: What a backend must do, in one sentence.
        body: The check itself, given a fresh backend and the scope it runs in.
        needs_peer: Whether the check is about two handles on the same state.
        capability: The optional capability the check is about, if any.
    """

    __slots__ = ("_body", "_capability", "_kind", "_name", "_needs_peer", "_obligation")

    def __init__(
        self,
        kind: str,
        name: str,
        obligation: str,
        body: Callable[..., None],
        *,
        needs_peer: bool = False,
        capability: str | None = None,
    ) -> None:
        self._kind = kind
        self._name = name
        self._obligation = obligation
        self._body = body
        self._needs_peer = needs_peer
        self._capability = capability

    @property
    def kind(self) -> str:
        """The kind of backend this belongs to: ``counter store``, ``grant store`` or
        ``audit sink``."""
        return self._kind

    @property
    def name(self) -> str:
        """A short, stable id, such as ``charge-is-all-or-nothing``. Unique within a kind,
        and what a failure is reported under."""
        return self._name

    @property
    def obligation(self) -> str:
        """What a backend must do, in one sentence."""
        return self._obligation

    @property
    def needs_peer(self) -> bool:
        """Whether the check is about two handles on the same state, and so needs ``peer``."""
        return self._needs_peer

    @property
    def capability(self) -> str | None:
        """The optional capability the check is about, or ``None`` when every backend of
        the kind owes it. One of ``close``, ``all_grants`` and ``tail``."""
        return self._capability

    def run(self, make: Callable[[], T], *, peer: Callable[[T], T] | None = None) -> None:
        """Hold one backend to this obligation.

        Args:
            make: Returns a fresh, empty backend. Called once.
            peer: Returns a second handle on the state the backend it is given holds. Needed
                only where :attr:`needs_peer` is set.

        Raises:
            AssertionError: If the obligation is not met. The message names it, states it,
                and says what was observed. An exception the backend raised where none was
                called for is reported the same way, with the exception as its cause.
            NotApplicable: If the check needs a ``peer`` and none was given, or is about a
                capability the backend does not offer.
        """
        __tracebackhide__ = True
        if self._needs_peer and peer is None:
            raise NotApplicable(_NO_PEER)
        scope: _Scope[T] = _Scope(peer)
        try:
            # Outside the block that words a failure: a factory that cannot build a backend
            # is the caller's fault to see as it was raised, not an obligation left unmet.
            backend = scope.track(make())
            if self._capability is not None:
                offers, described = _OFFERS[self._capability]
                if not offers(backend):
                    raise NotApplicable(f"the backend does not offer {described}")
            try:
                self._body(backend, scope)
            except NotApplicable:
                raise
            except AssertionError as unmet:
                raise AssertionError(self._unmet(str(unmet))) from unmet.__cause__
            except Exception as raised:
                raise AssertionError(
                    self._unmet(f"the backend raised {type(raised).__name__}: {raised}")
                ) from raised
        finally:
            scope.close()

    def _unmet(self, observed: str) -> str:
        """Word a failure: which obligation, what it asks, and what happened instead."""
        return (
            f"{self._kind} obligation {self._name!r} is not met\n"
            f"  owed:     {self._obligation}\n"
            f"  observed: {observed}"
        )

    def __str__(self) -> str:
        """The check's name, so ``ids=str`` labels a parametrized test by obligation."""
        return self._name

    def __repr__(self) -> str:
        return f"Check({self._kind!r}, {self._name!r})"


@dataclass(frozen=True, slots=True)
class Report:
    """What running every check of one kind against one backend found.

    Returned only when every applicable obligation was met; a run that found one unmet
    raises instead.

    Attributes:
        kind: The kind of backend that was checked.
        passed: The names of the obligations that were checked and met, in order.
        not_applicable: The checks that did not apply, each with the reason: no ``peer``
            was supplied, or the backend does not offer the capability the check is about.
        capabilities: The optional capabilities the backend was found to offer, from
            ``close``, ``all_grants``, ``tail`` and ``exclusive``. No check is about
            ``exclusive`` alone: it is one of the two ways a shared sink keeps one chain,
            and it is reported so that a reader can see which way a sink took.
    """

    kind: str
    passed: tuple[str, ...]
    not_applicable: tuple[tuple[str, str], ...]
    capabilities: tuple[str, ...]

    def render(self) -> str:
        """Say the result in a few lines, for a test log.

        Returns:
            How many obligations were met, the capabilities found, and each check that did
            not apply with its reason.
        """
        offered = ", ".join(self.capabilities) or "none"
        lines = [
            f"{self.kind}: {len(self.passed)} obligations met; optional capabilities: {offered}"
        ]
        lines.extend(f"  not applicable: {name}: {why}" for name, why in self.not_applicable)
        return "\n".join(lines)


def _run_all(
    kind: str,
    checks: Sequence[Check],
    make: Callable[[], T],
    peer: Callable[[T], T] | None,
) -> Report:
    """Run every check of one kind, each against a backend of its own."""
    __tracebackhide__ = True
    probe: _Scope[T] = _Scope(None)
    try:
        sample = probe.track(make())
        capabilities = tuple(name for name in _CAPABILITIES[kind] if _OFFERS[name][0](sample))
    finally:
        probe.close()
    passed: list[str] = []
    skipped: list[tuple[str, str]] = []
    unmet: list[str] = []
    for check in checks:
        try:
            check.run(make, peer=peer)
        except NotApplicable as why:
            skipped.append((check.name, str(why)))
        except AssertionError as failure:
            unmet.append(str(failure))
        else:
            passed.append(check.name)
    if unmet:
        raise AssertionError(
            f"{len(unmet)} of {len(checks)} {kind} obligations are not met\n\n" + "\n\n".join(unmet)
        )
    return Report(kind, tuple(passed), tuple(skipped), capabilities)


def _expect(condition: bool, observed: str) -> None:
    """Fail the running check, saying what was observed, unless ``condition`` holds."""
    if not condition:
        raise AssertionError(observed)


def _present(value: T | None, observed: str) -> T:
    """Return a value that must not be ``None``, failing the running check when it is."""
    if value is None:
        raise AssertionError(observed)
    return value


def _refused(error: type[Exception], action: Callable[[], object]) -> str | None:
    """Run something that must raise ``error``.

    Returns:
        ``None`` when it raised ``error``, and otherwise what happened instead.
    """
    try:
        result = action()
    except error:
        return None
    except Exception as other:
        return f"it raised {type(other).__name__}: {other}"
    return f"it returned {result!r}"


def _together(tasks: Sequence[Callable[[], None]]) -> None:
    """Run every task on a thread of its own, started at the same moment.

    Raises:
        AssertionError: If a task raised; the first failure is reported.
    """
    barrier = threading.Barrier(len(tasks))
    failures: list[Exception] = []

    def run(task: Callable[[], None]) -> None:
        try:
            barrier.wait(timeout=60)
            task()
        except Exception as raised:
            failures.append(raised)

    threads = [threading.Thread(target=run, args=(task,)) for task in tasks]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if failures:
        first = failures[0]
        raise AssertionError(
            f"{len(failures)} of {len(tasks)} threads failed; the first raised "
            f"{type(first).__name__}: {first}"
        ) from first


def _clock() -> datetime:
    """The moment a check runs at, to the whole second so any backend can hold it."""
    return datetime.now(UTC).replace(microsecond=0)


def _instant(moment: datetime) -> datetime:
    """Read a timestamp as an instant, taking a naive one as UTC."""
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _satisfies(backend: object, protocol: type, members: Sequence[str]) -> None:
    """Check a backend against its Protocol, naming what is missing."""
    missing = [member for member in members if not hasattr(backend, member)]
    _expect(not missing, f"{type(backend).__name__} has no {', '.join(missing)}")
    _expect(
        isinstance(backend, protocol),
        f"isinstance() does not accept {type(backend).__name__} as a {protocol.__name__}",
    )
    name = getattr(backend, "name", None)
    _expect(isinstance(name, str) and bool(name), f"its name is {name!r}")


def _closes_twice(backend: object, scope: _Scope[object]) -> None:
    closer = getattr(backend, "close", None)
    if not callable(closer):  # pragma: no cover - the capability was checked before the call
        raise NotApplicable("the backend does not offer close()")
    closer()
    try:
        closer()
    except Exception as raised:
        raise AssertionError(
            f"the second close() raised {type(raised).__name__}: {raised}"
        ) from raised


_CLOSE: Final = "A backend that offers `close()` can be closed twice."


# --- counter stores -----------------------------------------------------------------------

_DAY: Final = 86400
_WINDOW: Final = 2 * _DAY
"""The length of the windows charged here. Two days from the last UTC midnight, so the
window a check charges is open for at least a day by any clock a backend might read."""

_ALICE_UID: Final = 'User::"kit-alice"'
_BOB_UID: Final = 'User::"kit-bob"'


def _window_start(now: datetime) -> int:
    """The first second of the window ``now`` falls in: the UTC midnight before it."""
    return math.floor(now.timestamp() / _DAY) * _DAY


def _line(
    amount: int | str = 1,
    *,
    start: int,
    key: str = "kit.budget",
    subject: str = _ALICE_UID,
    limit: int | str = 10,
    seconds: int = _WINDOW,
) -> BudgetCharge:
    """One charge line, as the engine hands one to a counter store."""
    return BudgetCharge(
        key=key,
        subject=subject,
        window_start=start,
        window_seconds=seconds,
        limit=Decimal(str(limit)),
        amount=Decimal(str(amount)),
    )


def _figures(reported: object, expected: int, what: str) -> tuple[Decimal, ...]:
    """Read the usage figures a store answered with, as the engine reads them."""
    if isinstance(reported, str) or not isinstance(reported, Sequence):
        raise AssertionError(f"{what} answered {reported!r}, which is not a sequence of figures")
    _expect(
        len(reported) == expected,
        f"{what} answered {len(reported)} figures for {expected} charges: {list(reported)!r}",
    )
    figures: list[Decimal] = []
    for value in reported:
        figure = amount_of(value)
        if figure is None:
            raise AssertionError(
                f"{what} answered {value!r}, which is not a usage: it is not a finite number "
                "of zero or more, or it is too large or too fine to be summed exactly"
            )
        figures.append(figure)
    return tuple(figures)


def _usage(store: CounterStore, lines: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
    """Read usage through the store, checking the answer's shape."""
    return _figures(store.usage(lines), len(lines), "usage()")


def _charge(
    store: CounterStore, lines: Sequence[BudgetCharge], now: datetime
) -> tuple[bool, tuple[Decimal, ...]]:
    """Charge through the store, checking the answer's shape."""
    result = store.charge(lines, now=now)
    charged = getattr(result, "charged", None)
    if not isinstance(charged, bool):
        raise AssertionError(f"charge() answered {result!r}, whose 'charged' is not true or false")
    return charged, _figures(getattr(result, "usage", None), len(lines), "charge()")


def _numbers(figures: Iterable[Decimal]) -> str:
    """Render figures for a failure message."""
    return "(" + ", ".join(format(figure, "f") for figure in figures) + ")"


def _decimals(*values: int | str) -> tuple[Decimal, ...]:
    return tuple(Decimal(str(value)) for value in values)


def _counter_protocol(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    _satisfies(store, CounterStore, ("name", "charge", "usage"))


def _counter_reads(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    lines = [_line(start=start), _line(start=start, key="kit.other")]
    empty = _usage(store, lines)
    _expect(
        empty == _decimals(0, 0),
        f"two windows nothing was spent in read as {_numbers(empty)}",
    )
    _charge(store, [_line(4, start=start)], now)
    for _ in range(3):
        _usage(store, lines)
    after = _usage(store, lines)
    _expect(
        after == _decimals(4, 0),
        f"after one charge of 4 to the first of two budgets and four reads, they read as "
        f"{_numbers(after)}",
    )
    swapped = _usage(store, lines[::-1])
    _expect(
        swapped == _decimals(0, 4),
        f"asked for the same two budgets in the other order, usage() answered {_numbers(swapped)}",
    )


def _counter_counts(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    charged, usage = _charge(store, [_line(4, start=start)], now)
    _expect(
        charged and usage == _decimals(4),
        f"a charge of 4 against a limit of 10 answered charged={charged}, usage={_numbers(usage)}",
    )
    charged, usage = _charge(store, [_line(3, start=start)], now)
    _expect(
        charged and usage == _decimals(7),
        f"a further charge of 3 answered charged={charged}, usage={_numbers(usage)}",
    )
    held = _usage(store, [_line(start=start)])
    _expect(held == _decimals(7), f"after charges of 4 and 3, usage() reads {_numbers(held)}")


def _counter_inclusive(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    _charge(store, [_line(6, start=start)], now)
    charged, usage = _charge(store, [_line(4, start=start)], now)
    _expect(
        charged and usage == _decimals(10),
        f"a charge of 4 that brings usage from 6 to a limit of 10 answered charged={charged}, "
        f"usage={_numbers(usage)}",
    )
    charged, _ = _charge(store, [_line(10, start=start, key="kit.whole")], now)
    _expect(charged, "a single charge equal to the whole limit was refused")


def _counter_refuses(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    _charge(store, [_line(7, start=start)], now)
    charged, usage = _charge(store, [_line(4, start=start)], now)
    _expect(not charged, "a charge of 4 on top of 7 was applied against a limit of 10")
    _expect(
        usage == _decimals(7),
        f"the refused charge answered usage {_numbers(usage)}; it stood at 7",
    )
    held = _usage(store, [_line(start=start)])
    _expect(held == _decimals(7), f"after the refusal usage() reads {_numbers(held)}; it was 7")
    charged, usage = _charge(store, [_line(3, start=start)], now)
    _expect(
        charged and usage == _decimals(10),
        f"after the refusal a charge of 3 that fits answered charged={charged}, "
        f"usage={_numbers(usage)}",
    )


def _counter_atomic(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    roomy = _line(5, start=start, key="kit.roomy", limit=100)
    tight = _line(5, start=start, key="kit.tight", limit=8)
    charged, _ = _charge(store, [roomy, tight], now)
    _expect(charged, "two charges that both fit were refused")
    for order in ([roomy, tight], [tight, roomy]):
        named = " then ".join(line.key for line in order)
        charged, usage = _charge(store, order, now)
        _expect(not charged, f"given {named}, a call whose second budget is full was applied")
        _expect(
            usage == _decimals(5, 5),
            f"given {named}, the refused call answered usage {_numbers(usage)}; both stood at 5",
        )
        held = _usage(store, [roomy, tight])
        _expect(
            held == _decimals(5, 5),
            f"given {named}, the refused call left (kit.roomy, kit.tight) at {_numbers(held)}; "
            "both stood at 5",
        )


def _counter_shape(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    small = _line(2, start=start, key="kit.small", limit=5)
    large = _line(3, start=start, key="kit.large", limit=100)
    charged, usage = _charge(store, [small, large], now)
    _expect(
        charged and usage == _decimals(2, 3),
        f"charging 2 and 3 to two budgets answered charged={charged}, usage={_numbers(usage)}",
    )
    charged, usage = _charge(store, [large, small], now)
    _expect(
        charged and usage == _decimals(6, 4),
        f"charging them again in the other order answered charged={charged}, "
        f"usage={_numbers(usage)}; the order given is (kit.large, kit.small)",
    )
    charged, usage = _charge(store, [large, small], now)
    _expect(
        not charged and usage == _decimals(6, 4),
        f"a third call, which the smaller budget has no room for, answered charged={charged}, "
        f"usage={_numbers(usage)}",
    )


def _counter_apart(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    alice = _line(10, start=start)
    bob = _line(10, start=start, subject=_BOB_UID)
    other = _line(10, start=start, key="kit.other")
    charged, _ = _charge(store, [alice], now)
    _expect(charged, "a charge of the whole limit to an empty budget was refused")
    held = _usage(store, [alice, bob, other])
    _expect(
        held == _decimals(10, 0, 0),
        "after one subject spent one budget in full, (that budget, the same budget for "
        f"another subject, another budget for the same subject) read {_numbers(held)}",
    )
    for line, whose in ((bob, "another subject"), (other, "another budget")):
        charged, _ = _charge(store, [line], now)
        _expect(charged, f"{whose} was refused because of what the first had spent")


def _counter_windows(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    later = now + timedelta(seconds=_WINDOW)
    following = start + _WINDOW
    _charge(store, [_line(10, start=start)], now)
    fresh = _usage(store, [_line(start=following)])
    _expect(
        fresh == _decimals(0),
        f"the window after a full one reads {_numbers(fresh)} before anything is spent in it",
    )
    charged, usage = _charge(store, [_line(10, start=following)], later)
    _expect(
        charged and usage == _decimals(10),
        f"a charge of the whole limit in the window after a full one answered "
        f"charged={charged}, usage={_numbers(usage)}",
    )


def _counter_outlives(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    hour = math.floor(now.timestamp() / 3600) * 3600
    short = _line(1, start=hour, key="kit.hourly", seconds=3600)
    long = _line(1, start=start, key="kit.daily")
    _charge(store, [short, long], now)
    charged, usage = _charge(store, [long], now + timedelta(hours=2))
    _expect(
        charged and usage == _decimals(2),
        "a budget charged once, then charged again after a shorter window had ended, "
        f"answered charged={charged}, usage={_numbers(usage)}",
    )


def _counter_exact(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    for attempt in range(1, 4):
        charged, usage = _charge(store, [_line("0.1", start=start, limit="0.3")], now)
        _expect(
            charged,
            f"charge {attempt} of three charges of 0.1 against a limit of 0.3 was refused "
            f"with usage {_numbers(usage)}",
        )
    held = _usage(store, [_line(start=start, limit="0.3")])
    _expect(held == _decimals("0.3"), f"three charges of 0.1 read as {_numbers(held)}")
    charged, _ = _charge(store, [_line("0.0000001", start=start, limit="0.3")], now)
    _expect(not charged, "a charge of 0.0000001 was applied to a budget already at its limit")


def _counter_zero(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    now = _clock()
    start = _window_start(now)
    _charge(store, [_line(10, start=start)], now)
    charged, usage = _charge(store, [_line(0, start=start)], now)
    _expect(
        charged and usage == _decimals(10),
        f"a charge of zero to a budget at its limit answered charged={charged}, "
        f"usage={_numbers(usage)}",
    )


def _race(stores: Sequence[CounterStore], *, threads: int, each: int, limit: int) -> None:
    """Charge one budget from several threads, spread across ``stores``."""
    now = _clock()
    start = _window_start(now)
    line = _line(1, start=start, key="kit.contended", limit=limit)
    applied: list[bool] = []

    def worker(store: CounterStore) -> Callable[[], None]:
        def work() -> None:
            for _ in range(each):
                charged, _ = _charge(store, [line], now)
                applied.append(charged)

        return work

    _together([worker(stores[index % len(stores)]) for index in range(threads)])
    held = [_usage(store, [line])[0] for store in stores]
    _expect(
        applied.count(True) == limit and all(figure == Decimal(limit) for figure in held),
        f"{threads * each} charges of 1 against a limit of {limit}: {applied.count(True)} "
        f"were applied and usage reads {_numbers(held)}",
    )


def _counter_threads(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    _race([store], threads=6, each=8, limit=20)


def _counter_peer(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    second = scope.peer(store)
    now = _clock()
    start = _window_start(now)
    line = _line(start=start)
    charged, _ = _charge(store, [_line(6, start=start)], now)
    _expect(charged, "a charge of 6 against a limit of 10 was refused")
    seen = _usage(second, [line])
    _expect(
        seen == _decimals(6),
        f"after the first handle charged 6, the second reads {_numbers(seen)}",
    )
    charged, usage = _charge(second, [_line(4, start=start)], now)
    _expect(
        charged and usage == _decimals(10),
        f"a charge of 4 through the second handle answered charged={charged}, "
        f"usage={_numbers(usage)}; the first had charged 6",
    )
    charged, usage = _charge(store, [_line(1, start=start)], now)
    _expect(
        not charged and usage == _decimals(10),
        f"with the budget spent between two handles, a charge of 1 through the first "
        f"answered charged={charged}, usage={_numbers(usage)}",
    )


def _counter_peer_threads(store: CounterStore, scope: _Scope[CounterStore]) -> None:
    _race([store, scope.peer(store)], threads=6, each=8, limit=20)


_COUNTER_CHECKS: Final[tuple[Check, ...]] = (
    Check(
        _COUNTER,
        "satisfies-the-protocol",
        "The backend has every member of the `CounterStore` protocol, and its `name` is "
        "non-empty text.",
        _counter_protocol,
    ),
    Check(
        _COUNTER,
        "usage-reads-without-spending",
        "`usage` answers one figure per charge in the order given, zero for a window nothing "
        "was spent in, and leaves every count as it was.",
        _counter_reads,
    ),
    Check(
        _COUNTER,
        "charge-that-fits-is-counted",
        "A charge that fits is applied, answers the usage including itself, and reads back "
        "through `usage`.",
        _counter_counts,
    ),
    Check(
        _COUNTER,
        "limit-is-inclusive",
        "Usage may reach its limit exactly; only a sum above the limit is refused.",
        _counter_inclusive,
    ),
    Check(
        _COUNTER,
        "charge-that-does-not-fit-changes-nothing",
        "A charge that would take a window past its limit is refused, answers the usage as it "
        "stood, and spends nothing.",
        _counter_refuses,
    ),
    Check(
        _COUNTER,
        "charge-is-all-or-nothing",
        "When one charge in a call does not fit, no charge in that call is applied, whichever "
        "order they are given in.",
        _counter_atomic,
    ),
    Check(
        _COUNTER,
        "result-reports-each-window",
        "`charge` answers `charged` as true or false and one finite, non-negative usage per "
        "charge, in the order given, whether or not it applied them.",
        _counter_shape,
    ),
    Check(
        _COUNTER,
        "counters-are-kept-apart",
        "Usage is counted separately for each key and each subject, so a budget spent in full "
        "leaves every other where it was.",
        _counter_apart,
    ),
    Check(
        _COUNTER,
        "new-window-starts-empty",
        "Usage is counted separately for each window, so a new window starts at zero however "
        "full the one before it was.",
        _counter_windows,
    ),
    Check(
        _COUNTER,
        "open-window-outlives-an-ended-one",
        "A window that is still open keeps its count when another window ends.",
        _counter_outlives,
    ),
    Check(
        _COUNTER,
        "sums-are-exact",
        "Usage is summed exactly: three charges of 0.1 reach a limit of 0.3, and then nothing "
        "more fits.",
        _counter_exact,
    ),
    Check(
        _COUNTER,
        "zero-charge-is-applied",
        "A charge of zero is applied, even to a window already at its limit, and changes no count.",
        _counter_zero,
    ),
    Check(
        _COUNTER,
        "concurrent-charges-respect-the-limit",
        "Charges made from several threads at once never take a window past its limit and "
        "never lose a count: a limit of M admits exactly M.",
        _counter_threads,
    ),
    Check(
        _COUNTER,
        "peer-handles-share-one-budget",
        "Two handles on the same state spend one budget: what one charges, the other reads "
        "and is refused for.",
        _counter_peer,
        needs_peer=True,
    ),
    Check(
        _COUNTER,
        "concurrent-peers-respect-the-limit",
        "Charges made at once through two handles on the same state admit exactly the limit "
        "between them.",
        _counter_peer_threads,
        needs_peer=True,
    ),
    Check(_COUNTER, "close-is-idempotent", _CLOSE, _closes_twice, capability="close"),
)


def counter_store_checks() -> tuple[Check, ...]:
    """Return every obligation of a :class:`~sentrykit.stores.base.CounterStore`.

    Returns:
        The checks, in the order :func:`check_counter_store` runs them. Each is run with a
        factory, as ``check.run(make, peer=peer)``.
    """
    return _COUNTER_CHECKS


def check_counter_store(
    make: Callable[[], CounterStoreT],
    *,
    peer: Callable[[CounterStoreT], CounterStoreT] | None = None,
) -> Report:
    """Hold a counter store to every obligation of the kind.

    What is checked: a charge that fits is counted and one that does not changes nothing,
    for every charge in the call; usage is exact, is read without spending, and is kept apart
    by key, subject and window; and charges racing from several threads admit exactly the
    limit. With ``peer``, that two handles spend one budget, in turn and at once.

    One rule of the contract is not checked, because nothing backend-neutral provokes it: a
    store that cannot be read or written must raise, and must never answer "no room" or a
    usage of zero.

    Args:
        make: Returns a fresh counter store that has counted nothing. Called once for each
            check, and once more to see which optional capabilities the store offers.
        peer: Returns a second handle on the counts the store it is given holds, standing
            for another worker process. Leave it out for a store that counts in one process
            by design.

    Returns:
        Which obligations were met, which did not apply and why, and the optional
        capabilities found.

    Raises:
        AssertionError: If any obligation is not met. The message names each one.
    """
    __tracebackhide__ = True
    return _run_all(_COUNTER, _COUNTER_CHECKS, make, peer)


# --- grant stores -------------------------------------------------------------------------

_ALICE: Final = EntityRef("User", "kit-alice")
_BOB: Final = EntityRef("User", "kit-bob")
_AGENT: Final = EntityRef("Agent", "kit-alice")
_SEARCH: Final = EntityRef("Action", "kit.search")
_EXPORT: Final = EntityRef("Action", "kit.export")
_OTHER: Final = EntityRef("Action", "kit.other")


class _Times:
    """The moments one grant-store check uses, placed around the moment it runs.

    Grants are made three days back, a minute apart, so that an expiry a day back is both
    after the grant and before the clock a store reads when it is passed no ``now``.
    """

    __slots__ = ("now",)

    def __init__(self) -> None:
        self.now = _clock()

    def made(self, minutes: int = 0) -> datetime:
        """When the grant made ``minutes`` into the check is stamped."""
        return self.now - timedelta(days=3) + timedelta(minutes=minutes)

    @property
    def yesterday(self) -> datetime:
        return self.now - timedelta(days=1)

    @property
    def tomorrow(self) -> datetime:
        return self.now + timedelta(days=1)


def _role(
    subject: str = "support",
    *,
    principal: EntityRef = _ALICE,
    expires_at: datetime | None = None,
) -> GrantSpec:
    return GrantSpec(principal=principal, kind="role", subject=subject, expires_at=expires_at)


def _ids(records: Iterable[GrantRecord]) -> list[str]:
    return [record.id for record in records]


def _edges(principal: Principal | None) -> tuple[EntityRef, ...]:
    """Every parent edge of a materialized principal; none when there is no principal."""
    return () if principal is None else tuple(principal.all_parents())


def _has_role(principal: Principal | None, role: str) -> bool:
    return EntityRef("Role", role) in _edges(principal)


def _grant_protocol(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    _satisfies(
        store, GrantStore, ("name", "get_principal", "grants_for", "grant", "revoke", "entities")
    )


def _grant_unknown(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    found = store.get_principal("kit-nobody", now=times.now)
    _expect(found is None, f"a principal nothing was granted to materialized as {found!r}")
    held = tuple(store.grants_for("kit-nobody", include_inactive=True))
    _expect(held == (), f"a principal nothing was granted to holds {held!r}")


def _grant_record(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    first = store.grant(_role("support"), now=times.made(0))
    second = store.grant(_role("auditor"), now=times.made(1))
    for record in (first, second):
        _expect(
            isinstance(record.id, str) and bool(record.id),
            f"grant() returned a record whose id is {record.id!r}",
        )
    _expect(first.id != second.id, f"two grants were both given the id {first.id!r}")
    spec = first.spec
    _expect(
        (spec.principal, spec.kind, spec.subject) == (_ALICE, "role", "support"),
        f"a role grant of 'support' to {_ALICE} came back as {spec.kind!r} of "
        f"{spec.subject!r} to {spec.principal}",
    )
    _expect(
        _instant(first.granted_at) == times.made(0),
        f"a grant made with now={times.made(0).isoformat()} is stamped "
        f"{first.granted_at.isoformat()}",
    )
    _expect(
        first.revoked_at is None and first.is_active(times.now),
        "a grant that was just made came back revoked or inactive",
    )


def _grant_visible(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    record = store.grant(_role(), now=times.made())
    principal = _present(
        store.get_principal(_ALICE, now=times.now),
        "get_principal() returned None for a principal that was just granted a role",
    )
    _expect(
        principal.uid == _ALICE, f"asked for {_ALICE}, get_principal() returned {principal.uid}"
    )
    _expect(_has_role(principal, "support"), "the role just granted is not on the principal")
    held = _ids(store.grants_for(_ALICE))
    _expect(held == [record.id], f"grants_for() lists {held!r}; the grant made is {record.id!r}")


def _grant_role(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    store.grant(_role("support"), now=times.made())
    edges = _edges(store.get_principal(_ALICE, now=times.now))
    _expect(
        EntityRef("Role", "support") in edges,
        f"after a role grant of 'support' the principal's parent edges are "
        f"{[str(edge) for edge in edges]}",
    )


def _grant_parent(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    store.grant(
        GrantSpec(principal=_ALICE, kind="parent", subject='Team::"kit-payments"'),
        now=times.made(),
    )
    edges = _edges(store.get_principal(_ALICE, now=times.now))
    _expect(
        EntityRef("Team", "kit-payments") in edges,
        'after a parent grant of Team::"kit-payments" the principal\'s parent edges are '
        f"{[str(edge) for edge in edges]}",
    )


def _grant_attribute(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    store.grant(
        GrantSpec(principal=_ALICE, kind="attribute", subject="clearance", value="high"),
        now=times.made(0),
    )
    store.grant(
        GrantSpec(principal=_ALICE, kind="attribute", subject="level", value=3),
        now=times.made(1),
    )
    principal = _present(
        store.get_principal(_ALICE, now=times.now),
        "get_principal() returned None for a principal granted two attributes",
    )
    found = {name: principal.attributes.get(name) for name in ("clearance", "level")}
    _expect(
        found == {"clearance": "high", "level": 3},
        f"attribute grants of clearance='high' and level=3 materialized as {found!r}",
    )


def _rules(constraint: ArgumentConstraint) -> dict[str, object]:
    """A constraint's rules, without the provenance a store is free to stamp on it."""
    return constraint.model_dump(exclude={"policy"})


def _constraint(
    subject: str, constraint: ArgumentConstraint | None, action: str = 'Action::"kit.search"'
) -> GrantSpec:
    return GrantSpec(
        principal=_ALICE, kind="constraint", subject=subject, constraint=constraint, action=action
    )


def _grant_constraint(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    listed = ArgumentConstraint(allow=("c-1", "c-2"), default="c-1")
    bounded = ArgumentConstraint(minimum=1, maximum=50)
    store.grant(_constraint("customer_id", listed), now=times.made(0))
    store.grant(_constraint("limit", bounded), now=times.made(1))
    principal = _present(
        store.get_principal(_ALICE, now=times.now),
        "get_principal() returned None for a principal granted two constraints",
    )
    resolved = principal.constraints_for(_SEARCH).arguments
    _expect(
        set(resolved) == {"customer_id", "limit"},
        f"constraints on customer_id and limit materialized as constraints on {sorted(resolved)}",
    )
    for name, granted in (("customer_id", listed), ("limit", bounded)):
        held = resolved[name]
        _expect(
            _rules(held) == _rules(granted),
            f"the constraint on {name} was granted as {_rules(granted)!r} and materialized "
            f"as {_rules(held)!r}",
        )
        _expect(
            held.has_default == granted.has_default,
            f"the constraint on {name} was granted with has_default={granted.has_default} "
            f"and materialized with has_default={held.has_default}",
        )


def _grant_scoped(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    rule = ArgumentConstraint(allow=("eu",))
    store.grant(_constraint("region", rule, 'Action::"kit.search"'), now=times.made(0))
    store.grant(_constraint("format", rule, "kit.export"), now=times.made(1))
    store.grant(_constraint("tenant", rule, "*"), now=times.made(2))
    principal = _present(
        store.get_principal(_ALICE, now=times.now),
        "get_principal() returned None for a principal granted three constraints",
    )
    found = {
        action.id: sorted(principal.constraints_for(action).arguments)
        for action in (_SEARCH, _EXPORT, _OTHER)
    }
    _expect(
        found
        == {
            "kit.search": ["region", "tenant"],
            "kit.export": ["format", "tenant"],
            "kit.other": ["tenant"],
        },
        'constraints granted on region for Action::"kit.search", on format for kit.export '
        f"and on tenant for * apply as {found!r}",
    )


def _grant_apart(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    human = store.grant(_role("support"), now=times.made(0))
    robot = store.grant(_role("robot", principal=_AGENT), now=times.made(1))
    by_id = _present(
        store.get_principal("kit-alice", now=times.now),
        'get_principal("kit-alice") returned None after a grant to User::"kit-alice"',
    )
    _expect(
        by_id.uid == _ALICE and _has_role(by_id, "support") and not _has_role(by_id, "robot"),
        f'get_principal("kit-alice") returned {by_id.uid} with parent edges '
        f"{[str(edge) for edge in _edges(by_id)]}",
    )
    agent = _present(
        store.get_principal(_AGENT, now=times.now),
        f"get_principal({_AGENT}) returned None after a grant to that principal",
    )
    _expect(
        agent.uid == _AGENT and _has_role(agent, "robot") and not _has_role(agent, "support"),
        f"get_principal({_AGENT}) returned {agent.uid} with parent edges "
        f"{[str(edge) for edge in _edges(agent)]}",
    )
    bystander = store.get_principal(_BOB, now=times.now)
    _expect(
        bystander is None,
        f"a principal nothing was granted to materialized as {bystander!r}",
    )
    held = (_ids(store.grants_for("kit-alice")), _ids(store.grants_for(_AGENT)))
    _expect(
        held == ([human.id], [robot.id]),
        f'grants_for("kit-alice") and grants_for({_AGENT}) list {held!r}; one grant was '
        "made to each",
    )


def _grant_ordered(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    first = store.grant(_role("support"), now=times.made(0))
    store.grant(_role("auditor", principal=_BOB), now=times.made(1))
    second = store.grant(_role("oncall"), now=times.made(2))
    third = store.grant(_role("reviewer"), now=times.made(3))
    made = {first.id: "first", second.id: "second", third.id: "third"}
    held = [made.get(grant_id, grant_id) for grant_id in _ids(store.grants_for(_ALICE))]
    _expect(
        held == ["first", "second", "third"],
        f"three grants made to one principal in turn are listed as {held}",
    )


def _grant_revoked(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    gone = store.grant(_role("support"), now=times.made(0))
    kept = store.grant(_role("auditor"), now=times.made(1))
    store.revoke(gone.id, revoked_by="kit-admin", reason="left the team", now=times.made(2))
    principal = store.get_principal(_ALICE, now=times.now)
    _expect(not _has_role(principal, "support"), "a revoked role is still on the principal")
    _expect(
        _has_role(principal, "auditor"),
        "revoking one grant removed another, which was not revoked, from the principal",
    )
    held = _ids(store.grants_for(_ALICE))
    _expect(
        held == [kept.id],
        f"grants_for() lists {len(held)} grants after one of two was revoked"
        + ("; the revoked one is among them" if gone.id in held else ""),
    )


def _grant_marked(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    gone = store.grant(_role("support"), now=times.made(0))
    kept = store.grant(_role("auditor"), now=times.made(1))
    when = times.made(2)
    revoked = store.revoke(gone.id, revoked_by="kit-admin", reason="left the team", now=when)
    _expect(revoked.id == gone.id, f"revoking {gone.id!r} returned the record {revoked.id!r}")
    stamped = None if revoked.revoked_at is None else _instant(revoked.revoked_at)
    _expect(
        (stamped, revoked.revoked_by, revoked.revoked_reason)
        == (when, "kit-admin", "left the team"),
        f"a revocation at {when.isoformat()} by 'kit-admin' for 'left the team' came back as "
        f"({stamped}, {revoked.revoked_by!r}, {revoked.revoked_reason!r})",
    )
    _expect(not revoked.is_active(times.now), "the revoked record still reports itself active")
    history = tuple(store.grants_for(_ALICE, include_inactive=True))
    _expect(
        _ids(history) == [gone.id, kept.id],
        f"with inactive grants included, grants_for() lists {len(history)} records"
        + ("" if gone.id in _ids(history) else "; the revoked one has been removed")
        + ("; the revoked one has moved" if _ids(history) == [kept.id, gone.id] else ""),
    )
    _expect(
        history[0].revoked_at is not None and history[0].spec.subject == "support",
        "the revoked record in the history does not carry its revocation and its grant",
    )


def _grant_expiry(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    lapsed = store.grant(_role("oncall", expires_at=times.yesterday), now=times.made(0))
    standing = store.grant(_role("support", expires_at=times.tomorrow), now=times.made(1))

    def roles(now: datetime | None) -> tuple[bool, bool]:
        principal = (
            store.get_principal(_ALICE) if now is None else store.get_principal(_ALICE, now=now)
        )
        return _has_role(principal, "oncall"), _has_role(principal, "support")

    moments: tuple[tuple[str, datetime | None, tuple[bool, bool]], ...] = (
        ("a minute before the first expires", times.yesterday - timedelta(minutes=1), (True, True)),
        ("the instant the first expires", times.yesterday, (False, True)),
        ("the moment the check runs", times.now, (False, True)),
        ("no moment at all", None, (False, True)),
        ("the instant the second expires", times.tomorrow, (False, False)),
    )
    for described, moment, expected in moments:
        found = roles(moment)
        _expect(
            found == expected,
            f"two grants expiring a day back and a day ahead: asked about {described}, the "
            f"principal (holds the first, holds the second) is {found}; expected {expected}",
        )
    held = _ids(store.grants_for(_ALICE))
    _expect(
        held == [standing.id],
        f"grants_for() lists {len(held)} grants where one of two has expired"
        + ("; the expired one is among them" if lapsed.id in held else ""),
    )
    history = _ids(store.grants_for(_ALICE, include_inactive=True))
    _expect(
        history == [lapsed.id, standing.id],
        f"with inactive grants included, grants_for() lists {len(history)} of the two grants",
    )


def _grant_no_such(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    kept = store.grant(_role(), now=times.made())
    outcome = _refused(ConfigurationError, lambda: store.revoke("kit-no-such-grant"))
    _expect(outcome is None, f"revoking an id the store does not hold: {outcome}")
    held = tuple(store.grants_for(_ALICE))
    _expect(
        _ids(held) == [kept.id] and held[0].revoked_at is None,
        "after the refused revocation the one grant the store holds is no longer standing",
    )


def _grant_unsatisfiable(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    cases: tuple[tuple[str, ArgumentConstraint | None], ...] = (
        ("no constraint", None),
        ("a minimum above its maximum", ArgumentConstraint(minimum=10, maximum=1)),
        ("a default its own allow-set rejects", ArgumentConstraint(allow=("eu",), default="us")),
    )
    for position, (described, constraint) in enumerate(cases):
        attempt = partial(store.grant, _constraint("limit", constraint), now=times.made(position))
        outcome = _refused(ConfigurationError, attempt)
        _expect(outcome is None, f"a constraint grant carrying {described}: {outcome}")
    held = tuple(store.grants_for(_ALICE, include_inactive=True))
    _expect(held == (), f"after three refused grants the store holds {len(held)} of them")
    principal = store.get_principal(_ALICE, now=times.now)
    constrained = [] if principal is None else sorted(principal.constraints_for(_SEARCH).arguments)
    _expect(constrained == [], f"a refused constraint materialized on {constrained}")


def _grant_entities(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    store.grant(_role("support"), now=times.made(0))
    store.grant(
        GrantSpec(principal=_ALICE, kind="parent", subject='Team::"kit-payments"'),
        now=times.made(1),
    )
    store.grant(_role("auditor", principal=_BOB), now=times.made(2))
    nodes = tuple(store.entities())
    strangers = [type(node).__name__ for node in nodes if not isinstance(node, Entity)]
    _expect(not strangers, f"entities() returned {strangers}, which are not Entity nodes")
    leaked = sorted(str(node.uid) for node in nodes if node.uid in (_ALICE, _BOB))
    _expect(not leaked, f"entities() includes the principals {leaked}")


def _all_grants(store: GrantStore, *, include_inactive: bool = False) -> tuple[GrantRecord, ...]:
    """List every grant through the optional listing method."""
    listing = getattr(store, "all_grants", None)
    if not callable(listing):  # pragma: no cover - the capability was checked before the call
        raise NotApplicable("the backend does not offer all_grants()")
    listed: Iterable[GrantRecord] = listing(include_inactive=include_inactive)
    return tuple(listed)


def _grant_listing(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    empty = _all_grants(store, include_inactive=True)
    _expect(empty == (), f"a store nothing was granted in lists {len(empty)} grants")
    first = store.grant(_role("support"), now=times.made(0))
    second = store.grant(_role("auditor", principal=_BOB), now=times.made(1))
    third = store.grant(_role("oncall"), now=times.made(2))
    listed = _all_grants(store)
    _expect(
        _ids(listed) == [first.id, second.id, third.id],
        f"three grants to two principals are listed as {len(listed)} grants to "
        f"{[str(record.spec.principal) for record in listed]}",
    )


def _grant_listing_inactive(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    times = _Times()
    revoked = store.grant(_role("support"), now=times.made(0))
    lapsed = store.grant(_role("oncall", expires_at=times.yesterday), now=times.made(1))
    standing = store.grant(_role("auditor", principal=_BOB), now=times.made(2))
    store.revoke(revoked.id, now=times.made(3))
    named = {revoked.id: "revoked", lapsed.id: "expired", standing.id: "standing"}
    listed = [named.get(record.id, record.id) for record in _all_grants(store)]
    _expect(
        listed == ["standing"],
        f"of a revoked, an expired and a standing grant, all_grants() lists {listed}",
    )
    history = [
        named.get(record.id, record.id) for record in _all_grants(store, include_inactive=True)
    ]
    _expect(
        history == ["revoked", "expired", "standing"],
        f"with inactive grants included, all_grants() lists {history}",
    )


def _grant_peer(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    second = scope.peer(store)
    times = _Times()
    before = second.get_principal(_ALICE, now=times.now)
    _expect(before is None, f"a second handle on an empty store materialized {before!r}")
    record = store.grant(_role(), now=times.made())
    seen = second.get_principal(_ALICE, now=times.now)
    _expect(
        _has_role(seen, "support"),
        "a role granted through one handle is not on the principal the other materializes",
    )
    held = _ids(second.grants_for(_ALICE))
    _expect(
        held == [record.id],
        f"the second handle lists {len(held)} grants after the first made one",
    )


def _grant_peer_revokes(store: GrantStore, scope: _Scope[GrantStore]) -> None:
    second = scope.peer(store)
    times = _Times()
    record = store.grant(_role(), now=times.made(0))
    _expect(
        _has_role(store.get_principal(_ALICE, now=times.now), "support"),
        "the role just granted is not on the principal",
    )
    outcome = _refused(
        ConfigurationError, lambda: second.revoke("kit-no-such-grant", now=times.made(1))
    )
    _expect(outcome is None, f"revoking an unknown id through the second handle: {outcome}")
    revoked = second.revoke(record.id, revoked_by="kit-admin", now=times.made(2))
    _expect(
        revoked.id == record.id and revoked.revoked_at is not None,
        "revoking through the second handle a grant made through the first did not return "
        "that grant marked as revoked",
    )
    _expect(
        not _has_role(store.get_principal(_ALICE, now=times.now), "support"),
        "a role revoked through one handle is still on the principal the other materializes",
    )
    held = _ids(store.grants_for(_ALICE))
    _expect(
        held == [],
        f"the first handle still lists {len(held)} grants after the second revoked the only one",
    )


_GRANT_CHECKS: Final[tuple[Check, ...]] = (
    Check(
        _GRANT,
        "satisfies-the-protocol",
        "The backend has every member of the `GrantStore` protocol, and its `name` is "
        "non-empty text.",
        _grant_protocol,
    ),
    Check(
        _GRANT,
        "unknown-principal-is-none",
        "A principal the store holds nothing about materializes as `None` and has no grants; "
        "neither is an error.",
        _grant_unknown,
    ),
    Check(
        _GRANT,
        "grant-returns-its-record",
        "`grant` returns a record with a non-empty id of its own, the grant as given, and the "
        "`now` it was passed as `granted_at`.",
        _grant_record,
    ),
    Check(
        _GRANT,
        "grant-is-visible-at-once",
        "A grant is visible through `get_principal` and `grants_for` as soon as `grant` returns.",
        _grant_visible,
    ),
    Check(
        _GRANT,
        "role-reaches-the-principal",
        "A `role` grant reaches the materialized principal as a parent edge to the `Role` "
        "its subject names.",
        _grant_role,
    ),
    Check(
        _GRANT,
        "parent-reaches-the-principal",
        "A `parent` grant reaches the materialized principal as a parent edge to the entity "
        "its subject names.",
        _grant_parent,
    ),
    Check(
        _GRANT,
        "attribute-reaches-the-principal",
        "An `attribute` grant reaches the materialized principal as an attribute holding the "
        "granted value.",
        _grant_attribute,
    ),
    Check(
        _GRANT,
        "constraint-reaches-the-principal",
        "A `constraint` grant reaches the materialized principal with its rules intact, and "
        "one granted without a default does not gain one.",
        _grant_constraint,
    ),
    Check(
        _GRANT,
        "constraint-is-scoped-to-its-action",
        "A constraint applies to the action it was granted for, spelled as a uid or as a bare "
        "id, to every action when granted for `*`, and to no other.",
        _grant_scoped,
    ),
    Check(
        _GRANT,
        "principals-are-kept-apart",
        "Grants belong to one principal: a bare id means a `User`, and the same id under "
        "another entity type is somebody else.",
        _grant_apart,
    ),
    Check(
        _GRANT,
        "grants-are-listed-oldest-first",
        "`grants_for` lists a principal's grants in the order they were made.",
        _grant_ordered,
    ),
    Check(
        _GRANT,
        "revoked-grant-stops-applying",
        "A revoked grant is left out of the materialized principal and out of `grants_for`, "
        "and no other grant is.",
        _grant_revoked,
    ),
    Check(
        _GRANT,
        "revocation-marks-the-record",
        "`revoke` returns the record marked with when, by whom and why, and the record keeps "
        "its place in `grants_for(include_inactive=True)`.",
        _grant_marked,
    ),
    Check(
        _GRANT,
        "expired-grant-stops-applying",
        "A grant applies until the instant its `expires_at` names and not from then on: "
        "`get_principal` judges that against the `now` it is passed, or the clock when passed "
        "none, and `grants_for` leaves the grant out unless asked for inactive ones.",
        _grant_expiry,
    ),
    Check(
        _GRANT,
        "revoking-an-unknown-grant-fails",
        "Revoking an id the store does not hold raises `ConfigurationError` and changes nothing.",
        _grant_no_such,
    ),
    Check(
        _GRANT,
        "unsatisfiable-constraint-is-refused",
        "A `constraint` grant that carries no constraint, or one no value could satisfy, is "
        "refused with `ConfigurationError` at the write, and nothing is stored.",
        _grant_unsatisfiable,
    ),
    Check(
        _GRANT,
        "entities-never-include-a-principal",
        "`entities()` returns `Entity` nodes, and never a principal the store holds grants for.",
        _grant_entities,
    ),
    Check(
        _GRANT,
        "listing-covers-every-principal",
        "`all_grants` lists every principal's grants in the order they were made.",
        _grant_listing,
        capability="all_grants",
    ),
    Check(
        _GRANT,
        "listing-leaves-out-inactive-unless-asked",
        "`all_grants` leaves out revoked and expired grants unless `include_inactive` is set, "
        "and then lists them where they were.",
        _grant_listing_inactive,
        capability="all_grants",
    ),
    Check(
        _GRANT,
        "peer-sees-a-grant",
        "A grant made through one handle is seen by another handle on the same state the next "
        "time it reads.",
        _grant_peer,
        needs_peer=True,
    ),
    Check(
        _GRANT,
        "peer-sees-a-revocation",
        "A grant made through one handle can be revoked through another, and the first sees "
        "the revocation the next time it reads.",
        _grant_peer_revokes,
        needs_peer=True,
    ),
    Check(_GRANT, "close-is-idempotent", _CLOSE, _closes_twice, capability="close"),
)


def grant_store_checks() -> tuple[Check, ...]:
    """Return every obligation of a :class:`~sentrykit.stores.base.GrantStore`.

    Returns:
        The checks, in the order :func:`check_grant_store` runs them. Each is run with a
        factory, as ``check.run(make, peer=peer)``.
    """
    return _GRANT_CHECKS


def check_grant_store(
    make: Callable[[], GrantStoreT],
    *,
    peer: Callable[[GrantStoreT], GrantStoreT] | None = None,
) -> Report:
    """Hold a grant store to every obligation of the kind.

    What is checked: a grant is returned with an id and is visible at once; each kind of
    grant reaches the materialized principal the way the engine reads it; a revoked or
    expired grant stops applying and stays on the record; a revocation of an unknown id and
    a constraint no value could satisfy are refused; and ``entities()`` never includes a
    principal. Where the store offers ``all_grants``, the listing is checked too. With
    ``peer``, that a grant or a revocation made through one handle is seen through another.

    Args:
        make: Returns a fresh grant store holding no grants. Called once for each check,
            and once more to see which optional capabilities the store offers.
        peer: Returns a second handle on the grants the store it is given holds, standing
            for another worker process. Leave it out for a store that lives in one process.

    Returns:
        Which obligations were met, which did not apply and why, and the optional
        capabilities found.

    Raises:
        AssertionError: If any obligation is not met. The message names each one.
    """
    __tracebackhide__ = True
    return _run_all(_GRANT, _GRANT_CHECKS, make, peer)


# --- audit sinks --------------------------------------------------------------------------

_LOG_START: Final = datetime(2026, 3, 2, 9, 0, tzinfo=UTC)
"""When the first decision of the log written here was made."""

_LOG_STEP: Final = timedelta(hours=7)
"""The gap between its decisions, so that a log of a few records spans several UTC days."""

_MASKING_KEY: Final = b"sentrykit-conformance-kit"
"""Keys the digests in the records written here. They hold no value anybody passed."""

_ORDERS: Final = EntityRef("Tool", "kit-orders")
_REPORTS: Final = EntityRef("Tool", "kit-reports")
_POLICY_SET: Final = "ab" * 32

_ALICE_ACTS: Final = Principal(
    id="kit-alice",
    roles=("support",),
    constraints={
        "kit.search": ConstraintSet(
            arguments={
                "customer_id": ArgumentConstraint(allow=("c-1", "c-2")),
                "limit": ArgumentConstraint(minimum=1, maximum=50, default=10),
            }
        )
    },
)
_BOB_ACTS: Final = Principal(
    id="kit-bob",
    parents=(EntityRef("Team", "kit-payments"),),
    attributes={"clearance": "high", "level": 3, "tags": ["a", "b"]},
)


def _trail(sink: AuditSink) -> AuditTrail:
    """An audit trail over a sink, with a masker of its own so that it reads no settings."""
    return AuditTrail(sink, masker=Masker(key=_MASKING_KEY))


def _facts(
    position: int,
    *,
    principal: Principal = _ALICE_ACTS,
    action: EntityRef = _SEARCH,
    resource: EntityRef = _ORDERS,
    allowed: bool = True,
    outcome: AuditOutcome = "allowed",
    channel: str = "internal",
    when: datetime | None = None,
    reason: str | None = None,
) -> DecisionFacts:
    """One decision as the engine hands it to the trail, made ``position`` steps into the log."""
    return DecisionFacts(
        invocation=Invocation(
            id=f"kit-invocation-{position}",
            principal=principal,
            action=action,
            resource=resource,
            environment={
                "now": when if when is not None else _LOG_START + position * _LOG_STEP,
                "channel": channel,
            },
            callable_name="kit.orders",
        ),
        decision=CedarDecision(
            allowed=allowed,
            decision="allow" if allowed else "deny",
            determining_policies=("kit-permit",) if allowed else ("kit-forbid",),
            policy_set_hash=_POLICY_SET,
        ),
        outcome=outcome,
        allowed=allowed,
        reason=reason,
    )


def _narrowed() -> DecisionFacts:
    """A decision that sets every field a sink might be tempted to drop or reshape."""
    plain = _facts(2, channel="agent")
    return replace(
        plain,
        invocation=plain.invocation.model_copy(
            update={
                "proposed": {
                    "customer_id": "c-1",
                    "limit": 500,
                    "tags": ["x", {"deep": "y"}],
                    "ratio": 2.5,
                    "note": None,
                    "flag": True,
                },
                "environment": {
                    **plain.invocation.environment,
                    "request_id": "r-2",
                    "nested": {"z": 1, "a": [1, 2.5, None, True]},
                },
            }
        ),
        decision=replace(plain.decision, errors=("kit: a policy could not be evaluated",)),
        engine_errors=("kit: a policy could not be evaluated",),
        processed={"customer_id": "c-1", "limit": 10},
        rejected=(
            RejectedArgument(
                name="limit",
                rule="maximum",
                reason="Must be at most 50",
                policy="kit-grant",
                value=500,
            ),
        ),
        defaults_applied={"limit": 10},
        signature_defaults=("region",),
        obligations=("notify:secops",),
        declared_sensitive={"customer_id": "hmac"},
        budgets=(
            BudgetUse(
                policy="kit-permit",
                budget=Budget(limit=Decimal(500), per=_DAY, of="amount"),
                window_start=0,
                amount=Decimal("0.30"),
                value=Decimal("0.30"),
                status="charged",
                used=Decimal("0.30"),
            ),
        ),
    )


def _write_log(
    trail: AuditTrail, after: Callable[[AuthzAuditRecord], None] | None = None
) -> tuple[AuthzAuditRecord, ...]:
    """Write a short log through an audit trail, and return the records it wrote.

    Eight records: five decisions seven hours apart, that allow and deny, by two principals,
    on two actions and two resources; a grant mutation; a refusal of a call with no
    principal; and a completion. Between them they set the fields a record leaves out
    unless something filled them, among them the count of decisions left out before it, and
    the values include nested containers, a float, a masked argument, text outside the basic
    plane and a timestamp written with an offset and microseconds.

    Every record reaches the sink through the trail, as a record always does: a sink is
    handed nothing here that it would not be handed in service.

    Args:
        trail: The trail to write through.
        after: Called with each record once the sink has accepted it.

    Returns:
        The records as the trail wrote them, in write order.
    """
    written: list[AuthzAuditRecord] = []

    def keep(record: AuthzAuditRecord | None) -> None:
        if record is None:  # pragma: no cover - every call below is one the trail writes
            raise AssertionError("the audit trail wrote no record for a decision it was given")
        written.append(record)
        if after is not None:
            after(record)

    keep(trail.record(_facts(0)))
    keep(
        trail.record(
            _facts(
                1,
                principal=_BOB_ACTS,
                action=_EXPORT,
                resource=_REPORTS,
                allowed=False,
                outcome="denied",
                channel="http",
                reason="No policy permits it \u2014 na\u00efve caf\u00e9 \U0001d11e\nsecond line",
            )
        )
    )
    keep(trail.record(_narrowed()))
    # Left out by its scope and counted, so the record after it says one decision was.
    trail.record(replace(_facts(3), scope="none"))
    offset = (_LOG_START + 3 * _LOG_STEP + timedelta(microseconds=123456)).astimezone(
        timezone(timedelta(hours=5, minutes=30))
    )
    compact = _facts(
        3, principal=_BOB_ACTS, allowed=False, outcome="no-valid-arguments", when=offset
    )
    keep(trail.record(replace(compact, detail="compact")))
    last = _facts(4, action=_EXPORT, channel="http")
    keep(trail.record(last))
    keep(
        trail.record_mutation(
            {"id": "kit-grant", "principal": _BOB_UID, "kind": "role", "subject": "support"},
            actor=_BOB_ACTS,
            outcome="granted",
            invocation_id="kit-mutation",
            reason="joined the team",
        )
    )
    keep(
        trail.record_unauthenticated(
            action=str(_SEARCH),
            resource=str(_ORDERS),
            callable_name="kit.orders",
            channel="http",
            reason="No principal",
        )
    )
    keep(
        trail.record_completion(
            last.invocation,
            policy_set_hash=_POLICY_SET,
            raised=ValueError("kit"),
            duration_ms=0,
        )
    )
    return tuple(written)


def _written(sink: AuditSink) -> tuple[AuthzAuditRecord, ...]:
    """Write the log to a sink and return what was written."""
    return _write_log(_trail(sink))


def _read(sink: AuditSink, window: AuditWindow | None = None) -> list[AuthzAuditRecord]:
    """Read a window back, checking that what comes back is records."""
    found = list(sink.query(window if window is not None else AuditWindow()))
    strangers = [type(item).__name__ for item in found if not isinstance(item, AuthzAuditRecord)]
    _expect(not strangers, f"query() yielded {strangers}, which are not audit records")
    return found


def _sequences(records: Iterable[AuthzAuditRecord]) -> list[int]:
    return [record.sequence for record in records]


def _sink_protocol(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    _satisfies(sink, AuditSink, ("name", "write", "query"))


def _sink_empty(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    found = _read(sink)
    _expect(found == [], f"a sink nothing was written to reads back {len(found)} records")


def _sink_unaltered(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    written = _written(sink)
    found = _read(sink)
    by_id: dict[str, list[AuthzAuditRecord]] = {}
    for record in found:
        by_id.setdefault(record.record_id, []).append(record)
    missing = [record.sequence for record in written if record.record_id not in by_id]
    repeated = sorted(_sequences(copies[0] for copies in by_id.values() if len(copies) > 1))
    unknown = sorted(set(by_id) - {record.record_id for record in written})
    _expect(
        not (missing or repeated or unknown),
        f"{len(written)} records were written and {len(found)} read back: sequences {missing} "
        f"are missing, sequences {repeated} came back more than once, and {len(unknown)} "
        "records were never written",
    )
    for record in written:
        held = by_id[record.record_id][0]
        _expect(
            held.record_hash == record.record_hash,
            f"the record written at sequence {record.sequence} came back with a different "
            "record_hash",
        )
        _expect(
            held.verify(),
            f"the record written at sequence {record.sequence} ({record.kind}, "
            f"{record.outcome}) came back with content its record_hash no longer matches",
        )


def _sink_ordered(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    written = _written(sink)
    found = _sequences(_read(sink))
    _expect(
        found == _sequences(written),
        f"records written at sequences {_sequences(written)} read back in the order {found}",
    )


def _sink_rereads(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    written = _written(sink)
    first = _sequences(_read(sink))
    partial = iter(sink.query(AuditWindow()))
    next(partial, None)
    closer = getattr(partial, "close", None)
    if callable(closer):
        closer()
    second = _sequences(_read(sink))
    third = _sequences(_read(sink))
    _expect(
        first == second == third == _sequences(written),
        f"{len(written)} records were written; three reads in a row, with one left half-read "
        f"between the first two, returned {len(first)}, {len(second)} and {len(third)} records",
    )


def _windows(records: Sequence[AuthzAuditRecord]) -> tuple[AuditWindow, ...]:
    """Windows that between them use every field of a window but its limit."""
    # The decisions' own moments. The records after them are stamped by the clock.
    moments = [record.timestamp for record in records[:5]]
    return (
        AuditWindow(),
        AuditWindow(start=moments[2]),
        AuditWindow(end=moments[2]),
        AuditWindow(start=moments[1], end=moments[4]),
        AuditWindow(start=moments[3], end=moments[3] + timedelta(microseconds=1)),
        AuditWindow(start=moments[1].replace(tzinfo=None), end=moments[4].replace(tzinfo=None)),
        AuditWindow(principal=_BOB_UID),
        AuditWindow(principal=UNAUTHENTICATED_PRINCIPAL),
        AuditWindow(principal='User::"kit-nobody"'),
        AuditWindow(action='Action::"kit.export"'),
        AuditWindow(action="kit.search"),
        AuditWindow(action="grant"),
        AuditWindow(resource='Tool::"kit-reports"'),
        AuditWindow(decision="deny"),
        AuditWindow(decision="allow"),
        AuditWindow(kind="decision"),
        AuditWindow(kind="mutation"),
        AuditWindow(kind="completion"),
        AuditWindow(principal=_ALICE_UID, decision="allow", start=moments[1]),
        AuditWindow(principal=_BOB_UID, action="kit.search", kind="decision", end=moments[4]),
    )


def _described(window: AuditWindow) -> str:
    """Render a window by the fields it sets."""
    return (
        "AuditWindow("
        + ", ".join(
            f"{name}={value.isoformat() if isinstance(value, datetime) else repr(value)}"
            for name, value in window.model_dump(exclude_none=True).items()
        )
        + ")"
    )


def _sink_window(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    written = _written(sink)
    for window in _windows(written):
        expected = [record.sequence for record in written if window.matches(record)]
        found = _sequences(_read(sink, window))
        _expect(
            found == expected,
            f"{_described(window)} returned the records at sequences {found}; "
            f"AuditWindow.matches accepts those at {expected}",
        )


def _sink_limit(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    written = _written(sink)
    windows = (
        AuditWindow(limit=1),
        AuditWindow(limit=3),
        AuditWindow(limit=len(written) + 5),
        AuditWindow(decision="allow", limit=2),
        AuditWindow(start=written[2].timestamp, limit=2),
    )
    for window in windows:
        matching = [record.sequence for record in written if window.matches(record)]
        expected = matching[: window.limit]
        found = _sequences(_read(sink, window))
        _expect(
            found == expected,
            f"{_described(window)} returned the records at sequences {found}; the oldest "
            f"{window.limit} that match are at {expected}",
        )


def _trail_writes(trail: AuditTrail, count: int, label: str) -> list[str]:
    """Write ``count`` records through a trail and return their ids."""
    written: list[str] = []
    for index in range(count):
        record = trail.record_unauthenticated(
            action='Action::"kit.search"',
            resource='Tool::"kit-orders"',
            callable_name=f"kit.{label}",
            reason=f"{label} {index}",
        )
        if record is None:  # pragma: no cover - a trail with a sink and no limit always writes
            raise AssertionError("the audit trail wrote no record")
        written.append(record.record_id)
    return written


def _one_chain(sink: AuditSink, expected: Sequence[str], how: str) -> None:
    """Check that a sink holds exactly the expected records, as one whole chain."""
    found = _read(sink)
    held = sorted(record.record_id for record in found)
    _expect(
        held == sorted(expected),
        f"{how}: {len(expected)} records were written and the log holds {len(found)}, at "
        f"sequences {_sequences(found)}",
    )
    verdict = verify_chain(found, whole=True)
    _expect(
        verdict.ok,
        f"{how}: the log holds sequences {_sequences(found)} and verify_chain reports, at "
        f"sequence {verdict.broken_at}: {verdict.reason}",
    )


def _sink_chain(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    written = _trail_writes(_trail(sink), 5, "trail")
    _one_chain(sink, written, "one trail wrote five records")
    found = _read(sink)
    _expect(
        [record.record_id for record in found] == written,
        "the records one trail wrote do not read back in the order it wrote them",
    )


def _sink_tail(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    empty = _tail(sink)
    _expect(
        empty == (GENESIS_HASH, 0),
        "for an empty log the sink reports "
        + (
            "no tail"
            if empty is None
            else f"the hash {empty[0]!r} and {empty[1]} as the next sequence"
        ),
    )

    def agrees(record: AuthzAuditRecord) -> None:
        tail = _tail(sink)
        if tail is None:
            reports = "no tail"
        else:
            whose = "that record's hash" if tail[0] == record.record_hash else "another hash"
            reports = f"{whose} and {tail[1]} as the next sequence"
        _expect(
            tail == (record.record_hash, record.sequence + 1),
            f"after the record at sequence {record.sequence} was written the sink reports "
            f"{reports}",
        )

    _write_log(_trail(sink), after=agrees)


def _sink_resumes(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    written = _trail_writes(_trail(sink), 3, "first")
    written += _trail_writes(_trail(sink), 2, "second")
    _one_chain(sink, written, "one trail wrote three records and a second, built after, two")


def _sink_peer_reads(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    second = scope.peer(sink)
    before = _read(second)
    _expect(before == [], f"a second handle on an empty log reads {len(before)} records")
    written = _written(sink)
    found = _read(second)
    _expect(
        [record.record_hash for record in found] == [record.record_hash for record in written],
        f"{len(written)} records were written through one handle and the other reads "
        f"sequences {_sequences(found)}",
    )
    _expect(
        all(record.verify() for record in found),
        "a record read through the second handle no longer matches its record_hash",
    )


def _sink_peer_resumes(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    written = _trail_writes(_trail(sink), 3, "first")
    second = scope.peer(sink)
    if _tail(second) is None:  # pragma: no cover - a handle on the same log offers what it does
        raise NotApplicable("the second handle does not report its tail")
    written += _trail_writes(_trail(second), 2, "second")
    _one_chain(
        sink,
        written,
        "one trail wrote three records and a trail over a second handle, opened after, two",
    )


def _sink_interleaves(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    second = scope.peer(sink)
    trails = (_trail(sink), _trail(second))
    written: list[str] = []
    for turn, writer in enumerate((0, 1, 0, 1, 1, 0, 0, 1)):
        written += _trail_writes(trails[writer], 1, f"turn-{turn}")
    for handle, named in ((sink, "first"), (second, "second")):
        _one_chain(
            handle,
            written,
            f"two trails over two handles took turns to write eight records, read through "
            f"the {named} handle",
        )


def _sink_peer_threads(sink: AuditSink, scope: _Scope[AuditSink]) -> None:
    second = scope.peer(sink)
    trails = (_trail(sink), _trail(second))
    written: list[str] = []

    def worker(trail: AuditTrail, label: str) -> Callable[[], None]:
        def work() -> None:
            written.extend(_trail_writes(trail, 5, label))

        return work

    _together([worker(trails[index % 2], f"thread-{index}") for index in range(4)])
    _one_chain(
        sink, written, "four threads wrote five records each through two trails over two handles"
    )


_SINK_CHECKS: Final[tuple[Check, ...]] = (
    Check(
        _SINK,
        "satisfies-the-protocol",
        "The backend has every member of the `AuditSink` protocol, and its `name` is "
        "non-empty text.",
        _sink_protocol,
    ),
    Check(
        _SINK,
        "empty-sink-reads-back-nothing",
        "A sink nothing has been written to reads back no records.",
        _sink_empty,
    ),
    Check(
        _SINK,
        "records-read-back-unaltered",
        "Every record written is read back, once, and the `record_hash` it was written with "
        "still verifies against its content.",
        _sink_unaltered,
    ),
    Check(
        _SINK,
        "records-read-back-in-write-order",
        "`query` yields records oldest first, in the order they were written.",
        _sink_ordered,
    ),
    Check(
        _SINK,
        "reading-changes-nothing",
        "Reading does not consume the log: a second `query`, or one after a read left "
        "half-finished, returns the same records.",
        _sink_rereads,
    ),
    Check(
        _SINK,
        "window-selects-what-matches-accepts",
        "`query(window)` returns exactly the records `AuditWindow.matches` accepts, in write "
        "order.",
        _sink_window,
    ),
    Check(
        _SINK,
        "window-limit-stops-the-read",
        "`query` returns no more records than the window's `limit`, and they are the oldest "
        "that match.",
        _sink_limit,
    ),
    Check(
        _SINK,
        "trail-writes-one-chain",
        "The records an `AuditTrail` writes to the sink read back as one hash chain that "
        "`verify_chain` accepts as a whole log.",
        _sink_chain,
    ),
    Check(
        _SINK,
        "tail-agrees-with-the-log",
        "A sink that reports its tail reports the genesis hash and no record for an empty "
        "log, and the last record's hash and sequence after each write.",
        _sink_tail,
        capability="tail",
    ),
    Check(
        _SINK,
        "new-trail-continues-the-chain",
        "A second `AuditTrail` built over a sink that reports its tail continues the chain "
        "where the log ends.",
        _sink_resumes,
        capability="tail",
    ),
    Check(
        _SINK,
        "peer-reads-what-was-written",
        "A record written through one handle is read back, unaltered and in order, through "
        "another handle on the same log.",
        _sink_peer_reads,
        needs_peer=True,
    ),
    Check(
        _SINK,
        "peer-trail-continues-the-chain",
        "A trail over a second handle, opened after the first has written, continues the same "
        "chain.",
        _sink_peer_resumes,
        needs_peer=True,
        capability="tail",
    ),
    Check(
        _SINK,
        "peers-interleave-into-one-chain",
        "Two trails over two handles, writing in turn, interleave their records into one "
        "chain that verifies, whether the sink is held with `exclusive()` or refuses a taken "
        "position with `AuditConflict`.",
        _sink_interleaves,
        needs_peer=True,
        capability="tail",
    ),
    Check(
        _SINK,
        "concurrent-peers-share-one-chain",
        "Trails writing at once from several threads, through two handles, produce one chain "
        "with every record in it, by either of those two means.",
        _sink_peer_threads,
        needs_peer=True,
        capability="tail",
    ),
    Check(_SINK, "close-is-idempotent", _CLOSE, _closes_twice, capability="close"),
)


def audit_sink_checks() -> tuple[Check, ...]:
    """Return every obligation of an :class:`~sentrykit.stores.base.AuditSink`.

    Returns:
        The checks, in the order :func:`check_audit_sink` runs them. Each is run with a
        factory, as ``check.run(make, peer=peer)``.
    """
    return _SINK_CHECKS


def check_audit_sink(
    make: Callable[[], AuditSinkT],
    *,
    peer: Callable[[AuditSinkT], AuditSinkT] | None = None,
) -> Report:
    """Hold an audit sink to every obligation of the kind.

    What is checked: every record written is read back once, unaltered, in write order, as
    often as it is asked for; a window selects what
    :meth:`~sentrykit.stores.base.AuditWindow.matches` accepts and stops at its limit; and
    what an :class:`~sentrykit.audit.AuditTrail` writes verifies as one chain. Where the sink
    reports its tail, that the tail agrees with the log and a new trail continues from it.
    With ``peer``, that a second handle reads the same log and continues the same chain, and
    that two trails over two handles interleave into one chain, in turn and at once. A sink
    meets that last by being held with ``exclusive()`` or by refusing a taken position with
    :class:`~sentrykit.errors.AuditConflict`; one that does neither forks the chain, and
    fails.

    One rule of the contract is not checked, because nothing backend-neutral provokes it: a
    write that could not be made durable raises
    :class:`~sentrykit.errors.AuditUnavailable`.

    Args:
        make: Returns a fresh sink over an empty log. Called once for each check, and once
            more to see which optional capabilities the sink offers.
        peer: Returns a second handle on the log the sink it is given writes to, standing
            for another worker process. Leave it out for a sink with one writer by design.

    Returns:
        Which obligations were met, which did not apply and why, and the optional
        capabilities found.

    Raises:
        AssertionError: If any obligation is not met. The message names each one.
    """
    __tracebackhide__ = True
    return _run_all(_SINK, _SINK_CHECKS, make, peer)
