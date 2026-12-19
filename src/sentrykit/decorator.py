"""``@protect`` — one decorator, and N context providers behind it.

Everything a framework contributes is a context provider. Everything a developer writes is
this decorator. A Flask view, a background reconciliation job and an MCP tool are all
guarded by the same three lines of code, because the decorator only supplies the *action*
and the *proposed arguments*; who is acting comes from the ambient context.

```python
@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
async def search_orders(customer_id: str, limit: int = 10) -> list[Order]: ...
```

The wrapper is signature-preserving, so type checkers, IDEs, and — importantly — FastAPI's
and Pydantic-AI's signature introspection see the original function.
"""

from __future__ import annotations

import functools
import itertools
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Final, ParamSpec, TypeVar, cast, overload

from sentrykit.cedar import EntityRef
from sentrykit.context import Principal, boundary_channel, current_principal
from sentrykit.engine import (
    ArgumentSpec,
    Governor,
    ResourceResolver,
    current_governor,
    derive_action,
    get_governor,
)
from sentrykit.envelope import set_last_envelope
from sentrykit.errors import ConfigurationError, NoContext

__all__ = [
    "AS_KEYWORD",
    "ProtectedMeta",
    "is_protected",
    "protect",
    "protected_callables",
    "protected_meta",
]

P = ParamSpec("P")
T = TypeVar("T")

_P = ParamSpec("_P")
_T = TypeVar("_T")
_R = TypeVar("_R")

AS_KEYWORD: str = "_as"
"""Call keyword that overrides the ambient principal for a single invocation."""

_META_ATTR: Final = "__sentrykit__"
"""Attribute under which :class:`ProtectedMeta` is stashed on the wrapper."""

_ABSENT: Final = object()
"""Sentinel distinguishing ``_as=None`` from no ``_as`` at all."""

_PROTECTED: Final[weakref.WeakValueDictionary[int, Callable[..., Any]]] = (
    weakref.WeakValueDictionary()
)
"""Every callable ``@protect`` has wrapped, keyed by the order it was wrapped in.

Held weakly: a callable protected inside a function, or in a module that has since been
unloaded, leaves when nothing else refers to it, so decorating in a loop does not grow this.
"""

_WRAPPED: Final = itertools.count()
"""The next key in :data:`_PROTECTED`."""


@dataclass(frozen=True, slots=True)
class ProtectedMeta:
    """What ``@protect`` records on the callable it wraps.

    Attached as ``__sentrykit__`` so that tooling can introspect a protected callable without
    calling it — which is exactly what the agent-side ``list_tools`` filtering does to decide
    whether a principal should be shown a tool at all.

    Attributes:
        action: The action this callable is authorized as.
        resource: The declared resource, a resolver that derives it from each call's
            arguments, or ``None`` to let the governor synthesize one.
        spec: The cached argument spec.
        governor: A governor pinned to this callable, or ``None`` to use the process default
            at call time.
    """

    action: EntityRef
    resource: EntityRef | ResourceResolver | None
    spec: ArgumentSpec
    governor: Governor | None


@overload
def protect(fn: Callable[P, T], /) -> Callable[P, T]: ...


@overload
def protect(
    *,
    action: str | EntityRef | None = None,
    resource: str | EntityRef | ResourceResolver | None = None,
    governor: Governor | None = None,
) -> Callable[[Callable[P, T]], Callable[P, T]]: ...


def protect(
    fn: Callable[P, T] | None = None,
    /,
    *,
    action: str | EntityRef | None = None,
    resource: str | EntityRef | ResourceResolver | None = None,
    governor: Governor | None = None,
) -> Callable[P, T] | Callable[[Callable[P, T]], Callable[P, T]]:
    """Guard a callable with pre-action authorization.

    On every call the wrapper resolves the principal, binds the proposed arguments to
    parameter names, and hands both to the governor, which gates, filters, defaults,
    validates and only then invokes. Sync and async callables are both supported; the
    wrapper matches whichever it wraps.

    Usable bare (``@protect``) or with arguments (``@protect(action=...)``).

    The principal comes from the ambient context established by a provider. It can be
    overridden for one call by passing ``_as=<Principal>``, which the wrapper strips before
    binding — useful for a scheduled job that acts for a specific user, and for tests.
    Because the wrapper preserves the wrapped signature, a strictly type-checked caller
    passing ``_as=`` needs a ``type: ignore[call-arg]``; prefer
    :func:`~sentrykit.context.establish` where that matters.

    **No ambient principal and no ``_as=`` means the call is denied**, not run unguarded.
    That is the fail-closed rule, and it is why forgetting to wire a provider surfaces
    immediately rather than as a silent hole.

    Args:
        fn: The callable, when used bare as ``@protect``.
        action: The Cedar action. Accepts a full uid (``Action::"tool.search"``) or a bare
            id, which is read as an ``Action``. Defaults to
            ``Action::"<module>.<qualname>"``.
        resource: The Cedar resource. Accepts a full uid or a bare id read as a
            ``Resource``. Defaults to a resource derived from the action, so that a callable
            with no natural resource still fits Cedar's principal/action/resource model.

            Pass a **function** when the resource is whatever the call names. It receives the
            call's arguments and returns the :class:`~sentrykit.cedar.EntityRef` to decide
            against — a reference and never text, so that what the caller sent supplies the
            id and cannot supply the type:

            ```python
            @protect(action="orders.read",
                     resource=lambda arguments: EntityRef("Order", arguments["order_id"]))
            def read_order(order_id: str) -> dict: ...
            ```

            A fixed resource on a callable that takes an id authorizes the *fixed* one and
            then serves whichever the caller asked for.
        governor: Pin a governor to this callable. Defaults to the process-installed one,
            resolved at call time so wiring order does not matter.

    Returns:
        The guarded callable, with the original signature and an attached
        :class:`ProtectedMeta`.

    Raises:
        ConfigurationError: If ``action`` or ``resource`` cannot be parsed, or the callable's
            signature cannot be introspected.
    """

    def decorate(target: Callable[_P, _T]) -> Callable[_P, _T]:
        spec = ArgumentSpec.from_callable(target)
        meta = ProtectedMeta(
            action=(
                EntityRef.parse(action, default_type="Action")
                if action is not None
                else derive_action(target)
            ),
            resource=(
                resource
                if resource is None or (callable(resource) and not isinstance(resource, EntityRef))
                else EntityRef.parse(resource, default_type="Resource")
            ),
            spec=spec,
            governor=governor,
        )
        if spec.is_async:
            asynchronous = _wrap_async(cast("Callable[_P, Awaitable[Any]]", target), meta)
            wrapped = cast("Callable[_P, _T]", asynchronous)
        else:
            wrapped = _wrap_sync(target, meta)
        setattr(wrapped, _META_ATTR, meta)
        _PROTECTED[next(_WRAPPED)] = wrapped
        return wrapped

    if fn is not None:
        return decorate(fn)
    return decorate


def protected_meta(fn: object) -> ProtectedMeta | None:
    """Return the metadata ``@protect`` attached to ``fn``, if it is protected.

    Args:
        fn: Any object, typically a callable.

    Returns:
        The metadata, or ``None`` when ``fn`` is not protected.
    """
    meta = getattr(fn, _META_ATTR, None)
    return meta if isinstance(meta, ProtectedMeta) else None


def is_protected(fn: object) -> bool:
    """Whether ``fn`` carries a ``@protect`` wrapper."""
    return protected_meta(fn) is not None


def protected_callables() -> tuple[Callable[..., Any], ...]:
    """Every callable ``@protect`` has wrapped in this process and that is still alive.

    Importing an application is what protects its callables, so this is how a tool learns
    what an application protects without knowing which framework it is written for:
    import it, then ask. ``sentrykit policy validate --app`` does exactly that to compare the
    arguments a reviewed ceiling names with the parameters the callables really have.

    Returns:
        The wrapped callables, in the order they were protected. Each carries its
        :class:`ProtectedMeta`; read it with :func:`protected_meta`.
    """
    return tuple(wrapped for _, wrapped in sorted(_PROTECTED.items()))


def _resolve_principal(meta: ProtectedMeta, override: object) -> Principal:
    """Decide who this call acts as.

    Args:
        meta: The protected callable's metadata, for the error message.
        override: Whatever came in as ``_as=``, or the absent sentinel.

    Returns:
        The explicit override when one was passed, otherwise the ambient principal.

    Raises:
        ConfigurationError: If ``_as=`` was passed something other than a
            :class:`~sentrykit.context.Principal`.
        NoContext: If nothing was passed and no principal is ambient. Fail-closed, and
            deliberately independent of ``fail_mode``: an engine that cannot
            tell who is calling has nothing to authorize.
    """
    if override is not _ABSENT:
        if not isinstance(override, Principal):
            raise ConfigurationError(
                f"{AS_KEYWORD}= must be a Principal, got {type(override).__name__}"
            )
        return override
    principal = current_principal()
    if principal is None:
        raise NoContext(str(meta.action))
    return principal


def _on_receiver(
    fn: Callable[..., _R],
    spec: ArgumentSpec,
    args: tuple[object, ...],
    kwargs: dict[str, object],
) -> tuple[Callable[..., _R], tuple[object, ...]]:
    """Bind a method's receiver, and hand back what is left to be decided about.

    ``self`` is the object a call is made on, not an argument anyone proposed. It is bound
    here, before the plan is made, so the governor sees only the arguments — and the call it
    then makes is on the same object.

    Args:
        fn: The protected callable.
        spec: Its argument spec, which says whether it has a receiver.
        args: The positional arguments as passed, receiver first where there is one.
        kwargs: The keyword arguments as passed. A receiver passed by name is removed.

    Returns:
        The callable to invoke, and the positional arguments that are the caller's.
    """
    target: Callable[..., _R] = fn
    if spec.receiver is not None:
        if spec.receiver in kwargs:
            target = functools.partial(fn, **{spec.receiver: kwargs.pop(spec.receiver)})
        elif args:
            target, args = functools.partial(fn, args[0]), args[1:]
    if not spec.injected:
        return target, args

    # What a framework supplied is handed straight to the callable, by name. It is taken out
    # of the keywords, and out of the positional arguments where a plain Python call passed
    # it that way -- from the highest position down, so the ones before it stay put.
    held = {name: kwargs.pop(name) for name in spec.injected if name in kwargs}
    remaining = list(args)
    for index in range(min(len(remaining), len(spec.positional)) - 1, -1, -1):
        if spec.positional[index] in spec.injected:
            held[spec.positional[index]] = remaining.pop(index)
    return functools.partial(target, **held), tuple(remaining)


def resolve_call(
    fn: Callable[..., _R],
    meta: ProtectedMeta,
    args: tuple[object, ...],
    kwargs: dict[str, object],
) -> tuple[Governor, Principal, Callable[..., _R], dict[str, object]]:
    """Work out who a call acts as, which governor decides it, and what it proposes.

    Everything the wrapper settles before a decision is made, in the order it settles it:
    the principal first, so a call with nobody behind it is refused before anything else is
    looked at; then the governor; then the proposal, with the receiver and whatever a
    framework injected taken out of it. One function so that anything asking "what would
    this call be decided as" — :mod:`sentrykit.testing` does — reads the answer from the
    code the wrapper runs, not from a second copy of it.

    Args:
        fn: The callable the wrapper guards.
        meta: Its metadata.
        args: The positional arguments as passed, receiver first where there is one.
        kwargs: The keyword arguments as passed. ``_as=``, a receiver passed by name and any
            injected parameter are removed from it.

    Returns:
        The governor that decides the call, the principal it acts as, the callable to invoke
        once it is decided, and the proposed arguments by parameter name.

    Raises:
        NoContext: If no principal is ambient and none was passed as ``_as=``.
        ConfigurationError: If ``_as=`` is not a principal, no governor is installed, or the
            arguments do not fit the signature.
    """
    # Stripped before binding: ``_as`` is sentrykit's keyword, not the callable's.
    principal = _resolve_principal(meta, kwargs.pop(AS_KEYWORD, _ABSENT))
    active = meta.governor or get_governor()
    target, proposed = _on_receiver(fn, meta.spec, args, kwargs)
    return active, principal, target, meta.spec.bind(proposed, kwargs)


def _admit_unauthenticated(meta: ProtectedMeta, refused: NoContext) -> None:
    """Hand a refusal for having no principal to the governor, which may record it.

    Called by the wrapper and not by :func:`resolve_call`, because that function also answers
    "what would this call be decided as" for a caller that is only asking, and a question is
    not a call somebody made. The governor writes a record only where the action's
    ``audit_unauthenticated`` setting asks for one, and it is handed the callable's own
    declaration and never the call's arguments.

    The refusal is raised whatever happens here: with no governor installed there is nowhere
    to record anything, and that is not this refusal's problem to report.

    Args:
        meta: The protected callable's metadata.
        refused: The refusal about to be raised.
    """
    governor = meta.governor or current_governor()
    if governor is None:
        return
    governor.record_unauthenticated(
        meta.spec,
        action=meta.action,
        resource=meta.resource,
        error=refused,
        channel=boundary_channel() or "internal",
    )


def _wrap_sync(
    fn: Callable[P, T],
    meta: ProtectedMeta,
) -> Callable[P, T]:
    """Build the synchronous wrapper for ``fn``."""

    @functools.wraps(fn)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
        # Before anything can refuse: a call that is turned away for having no principal
        # must not leave the previous caller's envelope readable as if it were its own.
        set_last_envelope(None)
        try:
            active, principal, target, proposed = resolve_call(fn, meta, args, kwargs)
        except NoContext as refused:
            _admit_unauthenticated(meta, refused)
            raise
        plan = active.plan(
            meta.spec,
            principal=principal,
            action=meta.action,
            resource=meta.resource,
            proposed=proposed,
        )
        return active.invoke(target, plan)

    return wrapper


def _wrap_async(
    fn: Callable[P, Awaitable[T]],
    meta: ProtectedMeta,
) -> Callable[P, Awaitable[T]]:
    """Build the asynchronous wrapper for ``fn``."""

    @functools.wraps(fn)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
        set_last_envelope(None)
        try:
            active, principal, target, proposed = resolve_call(fn, meta, args, kwargs)
        except NoContext as refused:
            _admit_unauthenticated(meta, refused)
            raise
        plan = active.plan(
            meta.spec,
            principal=principal,
            action=meta.action,
            resource=meta.resource,
            proposed=proposed,
        )
        return await active.ainvoke(target, plan)

    return wrapper
