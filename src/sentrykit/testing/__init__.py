"""Helpers for testing your own policies, in your own test suite.

A policy set is code, and the questions worth asking of it are short: *may this principal
make this call*, *what happens to the arguments they pass*, and *is the answer still the one
it was last week*. Everything here asks one of those of a callable guarded with
:func:`~sentrykit.decorator.protect`, and none of it runs the callable or writes an audit
record — a test about a refund policy must not issue a refund to find out. One helper,
:func:`charge`, changes something: it spends a call's declared budgets, so that a test can
bring a budget to its limit without making the calls that would.

```python
from sentrykit.testing import as_principal, assert_narrowed, assert_refused

with as_principal(alice):
    assert_narrowed(search_orders, customer_id="c-1", limit=500, to={"limit": 10})
assert_refused(search_orders, customer_id="c-1", _as=mallory)
```

Each helper decides the call exactly as the decorator would — same governor, same ambient
principal, same binding of arguments to parameters — and reads the answer off an
:class:`~sentrykit.engine.Explanation`. A failed assertion prints that explanation, so the
failure says which policy decided, which rule rejected what, and what the principal may pass,
without a debugger.

Two things are worth knowing before leaning on them. An explanation never carries the value of
a sensitive argument, so a helper cannot compare one: assert on those through the callable
itself. And a keyword that is not the callable's own is the helper's — ``_as`` everywhere,
plus ``error``, ``to`` and ``rejected`` where a helper takes them; a callable with a parameter
of the same name is asked about through :func:`explain` instead.

Nothing here depends on a test framework. The helpers raise :class:`AssertionError`, which
pytest and unittest both report as a failure.

A backend of your own — a grant store, an audit sink, a counter store — is tested against the
contract of its kind, which :mod:`sentrykit.testing.conformance` holds as named checks.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Collection, Generator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import copy_context
from datetime import UTC, datetime
from itertools import islice
from typing import overload

from sentrykit.audit import AuthzAuditRecord
from sentrykit.cedar import EntityRef
from sentrykit.context import Principal, principal_context
from sentrykit.decorator import AS_KEYWORD, ProtectedMeta, protected_meta, resolve_call
from sentrykit.engine import Explanation, Governor, Plan, get_governor
from sentrykit.errors import ConfigurationError, NoContext, SentrykitError
from sentrykit.stores.base import AuditSink, AuditWindow

__all__ = [
    "as_principal",
    "assert_allowed",
    "assert_narrowed",
    "assert_not_narrowed",
    "assert_refused",
    "charge",
    "explain",
    "recorded",
]


def _principal(who: Principal | str) -> Principal:
    """Read a principal, or the bare id of one with no roles, grants or attributes."""
    return who if isinstance(who, Principal) else Principal(id=who)


@contextmanager
def as_principal(
    principal: Principal | str, **environment: object
) -> Generator[Principal, None, None]:
    """Make somebody the ambient principal for a block, as a framework boundary would.

    The test-suite spelling of :func:`~sentrykit.context.principal_context`: every protected
    call inside the block, and every helper in this module, is decided for this principal.

    A bare id is a principal with that id and nothing else — no roles, no grants, no
    attributes. That is enough for a policy written about the principal itself and for the
    question "is a stranger refused"; anything that depends on what somebody was granted
    needs the :class:`~sentrykit.context.Principal` your grant store would have produced.

    Args:
        principal: Who the block acts as, or their id.
        **environment: Request environment, as for :func:`~sentrykit.context.establish` —
            ``channel``, ``now``, ``break_glass`` and whatever else your policies read.

    Yields:
        The principal, so a block opened with a bare id can still name who it is.
    """
    resolved = _principal(principal)
    with principal_context(resolved, **environment):
        yield resolved


def _meta(fn: object) -> ProtectedMeta:
    """Return what ``@protect`` recorded on ``fn``, or say that it recorded nothing."""
    meta = protected_meta(fn)
    if meta is None:
        name = getattr(fn, "__qualname__", None) or repr(fn)
        raise ConfigurationError(
            f"{name} is not a protected callable: the helpers in sentrykit.testing ask about "
            "a function decorated with @protect, and this one carries no decision to explain"
        )
    return meta


def _claim(helper: str, meta: ProtectedMeta, **options: object) -> None:
    """Refuse a keyword that could be the helper's option or the callable's argument.

    A helper's own keywords are taken out of the call before the rest is proposed. Where the
    protected callable has a parameter of the same name there is no telling which was meant,
    and guessing would test a different call from the one the developer wrote.
    """
    for name, value in options.items():
        if value is not None and name in meta.spec.parameters:
            raise ConfigurationError(
                f"{name}= is an option of {helper}() and also a parameter of {meta.spec.name}, "
                "so it cannot be told which one this call means; use explain() for this "
                "callable and assert on the Explanation it returns"
            )


def explain(
    fn: Callable[..., object],
    /,
    *args: object,
    _as: Principal | str | None = None,
    **kwargs: object,
) -> Explanation:
    """Say what a call to a protected callable would be decided as, without making it.

    Written the way the call itself is written: the callable, then the arguments it would be
    passed. The governor, the principal and the proposal are resolved exactly as the
    ``@protect`` wrapper resolves them, and :meth:`~sentrykit.engine.Governor.explain` does
    the rest — so nothing is recorded in the audit trail and ``fn`` is not invoked, whether
    it is a function, a coroutine function or a method.

    A call with no principal behind it is refused, as it is for real, and that refusal is
    part of the answer: the explanation's ``error`` is ``NoContext``.

    Args:
        fn: The protected callable. A bound method is asked about on the object it is bound
            to.
        *args: The positional arguments the call would pass.
        _as: Who the call acts as, or their id, overriding the ambient principal for this
            one question. Left out, the principal is the one :func:`as_principal` or a
            framework boundary established.
        **kwargs: The keyword arguments the call would pass.

    Returns:
        The explanation, for an allow and for a refusal alike.

    Raises:
        ConfigurationError: If ``fn`` is not protected, no governor is installed, or the
            arguments do not fit the callable's signature.
    """
    meta = _meta(fn)
    if inspect.ismethod(fn):
        # The wrapper sees a bound method's object as its first positional argument, and
        # takes it for the receiver. Asked about from outside, it has to be put back.
        args = (fn.__self__, *args)
    call = dict(kwargs)
    if _as is not None:
        call[AS_KEYWORD] = _principal(_as)
    try:
        governor, principal, _, proposed = resolve_call(fn, meta, args, call)
    except NoContext as refused:
        # Refused before there is anybody to decide for, so no governor was consulted and
        # there is no proposal to report: only that the call fails closed.
        return Explanation(
            allowed=False,
            outcome="unauthenticated",
            action=str(meta.action),
            resource=str(meta.resource) if isinstance(meta.resource, EntityRef) else None,
            error=type(refused).__name__,
            message=str(refused),
        )
    return governor.explain(
        meta.spec,
        principal=principal,
        action=meta.action,
        resource=meta.resource,
        proposed=proposed,
    )


def charge(
    fn: Callable[..., object],
    /,
    *args: object,
    _as: Principal | str | None = None,
    **kwargs: object,
) -> Explanation:
    """Spend what a call would spend from its budgets, without making the call.

    For a test about a declared budget: what happens at the limit, who shares it, when it
    comes back. Reaching the limit through the callable would mean issuing every refund on
    the way there, so this counts the call against each budget its permitting policies
    declare — exactly the amounts a real call would be charged, in one all-or-nothing step —
    and does nothing else. The callable is not invoked and no audit record is written.

    ```python
    with as_principal(alice):
        charge(issue_refund, order_id="o-1", amount=500)
        assert_refused(issue_refund, order_id="o-2", amount=1, error=BudgetExceeded)
    ```

    The window a charge lands in follows the ambient ``now``, so
    ``as_principal(alice, now=tomorrow)`` is how a test moves to the next one.

    Args:
        fn: The protected callable.
        *args: The positional arguments the call would pass.
        _as: Who the call acts as, or their id, overriding the ambient principal.
        **kwargs: The keyword arguments the call would pass.

    Returns:
        The explanation of the call as it stood before it was charged.

    Raises:
        AssertionError: If the call would be refused, or a budget has no room for it. Nothing
            was spent. The message is the explanation.
        ConfigurationError: If the question cannot be asked — see :func:`explain` — or no
            policy that permits the call declares a budget, so there is nothing to spend.
    """
    __tracebackhide__ = True
    explanation = explain(fn, *args, _as=_as, **kwargs)
    if not explanation.allowed:
        raise _failure(
            "expected the call to be allowed so that its budgets could be charged, and it "
            "would be refused",
            explanation,
        )
    meta = _meta(fn)
    if inspect.ismethod(fn):
        args = (fn.__self__, *args)
    call = dict(kwargs)
    if _as is not None:
        call[AS_KEYWORD] = _principal(_as)
    governor, principal, _, proposed = resolve_call(fn, meta, args, call)

    def probe() -> Plan:
        return governor.plan(
            meta.spec,
            principal=principal,
            action=meta.action,
            resource=meta.resource,
            proposed=proposed,
            record=False,
        )

    try:
        # In a copy of the context, as an explanation is made, so nothing the probe leaves
        # behind is read as the result of a call the test made.
        plan = copy_context().run(probe)
    except SentrykitError as refused:  # pragma: no cover - the explanation said allowed
        raise _failure(f"the call could not be charged: {refused}", explanation) from refused
    counters = governor.counters
    if not plan.budgets or counters is None:
        raise ConfigurationError(
            f"charge() spends the budgets a call to {meta.spec.name} is counted against, and "
            "no policy that permits this call declares one"
        )
    uid = str(principal.uid)
    result = counters.charge(
        [use.charge(uid) for use in plan.budgets],
        now=plan.invocation.now or datetime.now(UTC),
    )
    if not result.charged:
        raise _failure(
            "expected the call's budgets to have room for it, and one of them does not",
            explanation,
        )
    return explanation


def _failure(expectation: str, explanation: Explanation) -> AssertionError:
    """Build an assertion failure that says what was expected and shows what was decided."""
    return AssertionError(f"{expectation}\n\n{explanation.render()}")


def assert_allowed(
    fn: Callable[..., object],
    /,
    *args: object,
    _as: Principal | str | None = None,
    **kwargs: object,
) -> Explanation:
    """Assert that a call would run.

    Narrowed or not: a call whose arguments policy adjusts is still a call that runs. Use
    :func:`assert_narrowed` or :func:`assert_not_narrowed` to say which.

    Args:
        fn: The protected callable.
        *args: The positional arguments the call would pass.
        _as: Who the call acts as, or their id, overriding the ambient principal.
        **kwargs: The keyword arguments the call would pass.

    Returns:
        The explanation, for any further assertion the test wants to make.

    Raises:
        AssertionError: If the call would be refused. The message is the explanation.
        ConfigurationError: If the question cannot be asked — see :func:`explain`.
    """
    __tracebackhide__ = True
    explanation = explain(fn, *args, _as=_as, **kwargs)
    if not explanation.allowed:
        raise _failure("expected the call to be allowed, and it would be refused", explanation)
    return explanation


def _names_of(error: type[BaseException]) -> set[str]:
    """Name an exception class and everything that inherits from it."""
    names = {error.__name__}
    for child in error.__subclasses__():
        names |= _names_of(child)
    return names


def assert_refused(
    fn: Callable[..., object],
    /,
    *args: object,
    _as: Principal | str | None = None,
    error: type[BaseException] | str | None = None,
    **kwargs: object,
) -> Explanation:
    """Assert that a call would be refused, and optionally how.

    Args:
        fn: The protected callable.
        *args: The positional arguments the call would pass.
        _as: Who the call acts as, or their id, overriding the ambient principal.
        error: What the refusal has to be. An exception class matches that error and any
            subclass of it, so ``AuthzDenied`` is a refusal at the gate and
            ``SentrykitError`` is any refusal at all. Text matches the audit outcome
            (``"no-valid-arguments"``) or the error's name (``"NoValidArguments"``).
        **kwargs: The keyword arguments the call would pass.

    Returns:
        The explanation, for any further assertion the test wants to make.

    Raises:
        AssertionError: If the call would run, or would be refused some other way. The
            message is the explanation.
        ConfigurationError: If the question cannot be asked — see :func:`explain` — or
            ``error`` is neither an exception class nor text.
    """
    __tracebackhide__ = True
    _claim("assert_refused", _meta(fn), error=error)
    if not (
        error is None
        or isinstance(error, str)
        or (isinstance(error, type) and issubclass(error, BaseException))
    ):
        raise ConfigurationError(
            "error= must be an exception class, an audit outcome or an error's name, "
            f"got {type(error).__name__}"
        )
    explanation = explain(fn, *args, _as=_as, **kwargs)
    if explanation.allowed:
        raise _failure("expected the call to be refused, and it would be allowed", explanation)
    if error is None:
        return explanation
    if isinstance(error, str):
        matched = error in (explanation.outcome, explanation.error)
        wanted = repr(error)
    else:
        matched = explanation.error in _names_of(error)
        wanted = error.__name__
    if not matched:
        raise _failure(
            f"expected the refusal to be {wanted}, and it would be {explanation.error} "
            f"(outcome {explanation.outcome!r})",
            explanation,
        )
    return explanation


def _hidden(name: str, explanation: Explanation) -> bool:
    """Whether an explanation redacted an argument, or something inside it."""
    return any(
        path == name or path.startswith((f"{name}.", f"{name}[")) for path in explanation.redacted
    )


def _same(expected: object, actual: object) -> bool:
    """Compare an expected value with a decided one, without letting ``True`` equal ``1``."""
    if isinstance(expected, bool) is not isinstance(actual, bool):
        return False
    try:
        return bool(expected == actual)
    except Exception:
        return False


def assert_narrowed(
    fn: Callable[..., object],
    /,
    *args: object,
    _as: Principal | str | None = None,
    to: Mapping[str, object] | None = None,
    rejected: Collection[str] | str | None = None,
    **kwargs: object,
) -> Explanation:
    """Assert that a call would run on something other than what was proposed.

    Narrowing is defined against the proposal: at least one argument the caller supplied
    would reach the callable with a different value, or with none. A default filled in for an
    argument the caller never mentioned is not narrowing, because nothing was taken away.

    Args:
        fn: The protected callable.
        *args: The positional arguments the call would pass.
        _as: Who the call acts as, or their id, overriding the ambient principal.
        to: Values the callable would have to receive, by parameter name —
            ``{"limit": 10}``. Only the names given are checked.
        rejected: Exactly the arguments policy would have to refuse — ``("limit",)``. A
            default policy withheld counts, since it is reported as a rejection too.
        **kwargs: The keyword arguments the call would pass.

    Returns:
        The explanation, for any further assertion the test wants to make.

    Raises:
        AssertionError: If the call would be refused, would run exactly as proposed, or would
            not match ``to`` or ``rejected``. The message names every mismatch and then gives
            the explanation.
        ConfigurationError: If the question cannot be asked — see :func:`explain` — or
            ``to`` names a sensitive argument, whose value an explanation does not hold.
    """
    __tracebackhide__ = True
    _claim("assert_narrowed", _meta(fn), to=to, rejected=rejected)
    explanation = explain(fn, *args, _as=_as, **kwargs)
    if not explanation.allowed or explanation.arguments is None:
        raise _failure(
            "expected the call to run on narrowed arguments, and it would be refused",
            explanation,
        )
    if not explanation.narrowed:
        raise _failure(
            "expected at least one argument to be narrowed, and every proposed value would "
            "be passed as it was proposed",
            explanation,
        )

    mismatches: list[str] = []
    for name, expected in (to or {}).items():
        if _hidden(name, explanation):
            raise ConfigurationError(
                f"to= names {name!r}, which is sensitive: an explanation holds no value for "
                "it to be compared with. Assert on it through the callable's own result, or "
                "through Governor.plan(..., record=False)"
            )
        if name not in explanation.arguments:
            mismatches.append(f"{name}: expected {expected!r}, and no value would be passed for it")
        elif not _same(expected, explanation.arguments[name]):
            mismatches.append(
                f"{name}: expected {expected!r}, and it would be {explanation.arguments[name]!r}"
            )
    if rejected is not None:
        wanted = {rejected} if isinstance(rejected, str) else set(rejected)
        actual = {item.name for item in explanation.rejected}
        if wanted != actual:
            mismatches.append(
                f"rejected: expected {sorted(wanted)}, and it would be {sorted(actual)}"
            )
    if mismatches:
        raise _failure(
            "the call would be narrowed, but not as expected:\n  " + "\n  ".join(mismatches),
            explanation,
        )
    return explanation


def assert_not_narrowed(
    fn: Callable[..., object],
    /,
    *args: object,
    _as: Principal | str | None = None,
    **kwargs: object,
) -> Explanation:
    """Assert that a call would run with every proposed argument exactly as proposed.

    The counterpart of :func:`assert_narrowed`, and defined against the proposal in the same
    way: an argument the caller left out may still be filled in from a default.

    Args:
        fn: The protected callable.
        *args: The positional arguments the call would pass.
        _as: Who the call acts as, or their id, overriding the ambient principal.
        **kwargs: The keyword arguments the call would pass.

    Returns:
        The explanation, for any further assertion the test wants to make.

    Raises:
        AssertionError: If the call would be refused, or any proposed argument would be
            replaced or dropped. The message is the explanation.
        ConfigurationError: If the question cannot be asked — see :func:`explain`.
    """
    __tracebackhide__ = True
    explanation = explain(fn, *args, _as=_as, **kwargs)
    if not explanation.allowed:
        raise _failure("expected the call to run as proposed, and it would be refused", explanation)
    if explanation.narrowed:
        raise _failure(
            "expected every proposed argument to be passed as proposed, and "
            f"{', '.join(explanation.narrowed)} would be narrowed",
            explanation,
        )
    return explanation


class _Recorded(Sequence[AuthzAuditRecord]):
    """The audit records a sink has gained since this view was opened.

    Read from the sink each time it is looked at, so an assertion made halfway through a
    block sees what has been written so far, and fixed when the block ends, so one made
    afterwards is not moved by what a later test writes.
    """

    __slots__ = ("_final", "_sink", "_skip")

    def __init__(self, sink: AuditSink) -> None:
        self._sink = sink
        self._skip = sum(1 for _ in sink.query(AuditWindow()))
        self._final: tuple[AuthzAuditRecord, ...] | None = None

    def _records(self) -> tuple[AuthzAuditRecord, ...]:
        if self._final is not None:
            return self._final
        return tuple(islice(self._sink.query(AuditWindow()), self._skip, None))

    def close(self) -> None:
        """Stop following the sink, keeping what was written while the view was open."""
        self._final = self._records()

    def __len__(self) -> int:
        return len(self._records())

    @overload
    def __getitem__(self, index: int) -> AuthzAuditRecord: ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[AuthzAuditRecord]: ...

    def __getitem__(self, index: int | slice) -> AuthzAuditRecord | Sequence[AuthzAuditRecord]:
        return self._records()[index]

    def __repr__(self) -> str:
        return repr(list(self._records()))


@contextmanager
def recorded(
    governor: Governor | None = None,
) -> Generator[Sequence[AuthzAuditRecord], None, None]:
    """Collect the audit records written while a block runs.

    For a test about the trail itself: that a refusal was recorded, under which outcome, with
    which values masked. The records are read back from the sink the governor already writes
    to, so they are exactly what was written — masked, chained and in order — and nothing
    about the governor is changed to collect them. The trail is read and not diverted: what
    the block writes stays in the sink afterwards.

    ```python
    with recorded() as records:
        search_orders(customer_id="c-1", _as=alice)
    assert [record.outcome for record in records] == ["allowed"]
    ```

    The helpers in this module record nothing, so a block that only explains and asserts
    collects nothing; it takes a real call to write a record.

    Args:
        governor: The governor whose trail to read. Defaults to the installed one, which is
            the one a protected callable uses unless it was pinned to another.

    Yields:
        The records written since the block was entered, oldest first. It can be read inside
        the block, where it shows what has been written so far, and after it.

    Raises:
        ConfigurationError: If no governor is installed, or the governor has no audit sink
            to read — wire one with ``install(..., audit_sink="memory://")``.
    """
    active = governor or get_governor()
    sink = active.audit.sink if active.audit is not None else None
    if sink is None:
        raise ConfigurationError(
            "recorded() reads the governor's audit sink, and this governor has none; wire "
            'one for the test, for example install(..., audit_sink="memory://")'
        )
    view = _Recorded(sink)
    try:
        yield view
    finally:
        view.close()
