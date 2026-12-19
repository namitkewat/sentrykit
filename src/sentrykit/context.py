"""Ambient authorization context: who is acting, and under what circumstances.

A protected callable almost never receives the principal as an argument — a Flask view takes
a request, an agent tool takes the arguments the model proposed, a background job takes
none. Threading a principal through every signature between the boundary and the call would
be the tax that stops teams from protecting the inner functions at all.

So sentrykit makes the principal ambient instead: a context provider calls
:func:`establish` once at the boundary, and ``@protect`` reads the ambient principal
wherever the callable happens to live. Three rules follow from that, and they are load-bearing:

* An explicit ``_as=`` on the call beats the ambient principal.
* **No principal means deny.** Not "run unauthenticated", not "skip the check".
* ``ContextVar`` values propagate across ``await`` and across ``asyncio.to_thread``, but
  *not* across a bare ``ThreadPoolExecutor.submit``. Offloading through an executor without
  :func:`bind_context` would silently lose the principal — and, because of the previous
  rule, fail closed rather than fail open.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar, Token, copy_context
from datetime import datetime
from types import MappingProxyType, TracebackType
from typing import Final, Literal, ParamSpec, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from sentrykit.cedar import EntityRef
from sentrykit.constraints import ConstraintSet
from sentrykit.envelope import set_last_envelope
from sentrykit.errors import ConfigurationError, NoContext

__all__ = [
    "Channel",
    "ContextScope",
    "Invocation",
    "Principal",
    "bind_context",
    "boundary_channel",
    "clear_context",
    "current_environment",
    "current_principal",
    "establish",
    "mark_boundary",
    "principal_context",
    "require_principal",
]

P = ParamSpec("P")
T = TypeVar("T")
V = TypeVar("V")

_logger: Final = logging.getLogger("sentrykit.context")

Channel = Literal["http", "agent", "internal"]
"""Where the invocation came from. Policies can condition on it via ``context.channel``."""

WILDCARD_ACTION: str = "*"
"""Key under which a :class:`Principal` may carry constraints that apply to every action."""

_ACTION_UID: Final = re.compile(
    r'(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)::"(?P<id>.*)"'
)
"""An action written as a Cedar uid."""


def action_key(action: str) -> str:
    """Reduce the action a constraint is keyed by to its one stored spelling.

    A constraint names its action as ``"*"``, a bare id (``tool.search``) or a full uid
    (``Action::"tool.search"``), and :meth:`Principal.constraints_for` looks all three up.
    Stored exactly as typed, the same action could sit under two keys — and a key with a
    stray space, or a uid missing its quotes, under one nothing ever looks up, which is a
    restriction that silently does not apply. So surrounding whitespace is dropped, an
    ``Action::"x"`` uid is folded to the bare ``x`` every other spelling of it means, and
    anything that is neither a bare id nor a uid is refused.

    Args:
        action: The key as written.

    Returns:
        ``"*"``, a bare action id, or a uid of some entity type other than ``Action``.

    Raises:
        ConfigurationError: If ``action`` is empty or is not one of those three shapes.
    """
    key = action.strip()
    if key == WILDCARD_ACTION:
        return key
    matched = _ACTION_UID.fullmatch(key)
    if matched is not None:
        return matched.group("id") if matched.group("type") == "Action" else key
    if not key or "::" in key or '"' in key or any(character.isspace() for character in key):
        raise ConfigurationError(
            f"{action!r} does not name an action; expected '*', a bare action id, or a "
            'Cedar uid such as Action::"tool.search"'
        )
    return key


_DEFAULT_CHANNEL: Final = "internal"
"""Channel assumed when a provider established none — a plain in-process call."""

_EMPTY_ENVIRONMENT: Final[Mapping[str, object]] = MappingProxyType({})
"""The environment seen before anything is established.

A read-only proxy rather than a plain ``dict``, so a caller that pokes at the ambient
environment cannot mutate the default that every other context starts from.
"""

_principal_var: ContextVar[Principal | None] = ContextVar("sentrykit_principal", default=None)
_environment_var: ContextVar[Mapping[str, object]] = ContextVar(
    "sentrykit_environment", default=_EMPTY_ENVIRONMENT
)
_boundary_var: ContextVar[Channel | None] = ContextVar("sentrykit_boundary", default=None)
"""The channel of a boundary that looked for a principal and found none.

Kept apart from the environment on purpose. The environment is what a decision is made
against, and it is established together with a principal or not at all; this is only a label
for the record of a call that never reached a decision.
"""


def _restore(variable: ContextVar[V], token: Token[V], empty: V) -> None:
    """Reset one context variable, clearing it outright if its token belongs elsewhere.

    A scope reset from a different ``Context`` than the one that established it — a provider
    whose teardown hook runs on another task — cannot use its token. Leaving the
    establishment in place would be failing *open*, so the variable is cleared instead and
    the anomaly is logged.

    Args:
        variable: The context variable to restore.
        token: The token captured when the variable was set.
        empty: The value meaning "nothing established", used when the token is unusable.
    """
    try:
        variable.reset(token)
    except ValueError:
        variable.set(empty)
        _logger.warning(
            "Context scope for %s was reset outside its originating context; cleared instead",
            variable.name,
        )


class Principal(BaseModel):
    """Who is acting, as sentrykit sees them.

    A principal is a Cedar entity plus the argument constraints that have been granted to
    them. Roles, teams and delegation edges are all just parent edges: Cedar computes the
    transitive closure, which is how a multi-hop relationship — user in team, team on
    project, project owns resource — gets resolved by policy rather than by a chain of
    ``if`` statements in the application.

    Attributes:
        id: The entity id.
        type: The entity type. ``User`` covers the common case; an agent acting for a human
            is still modelled as that human, with the delegation recorded in
            :attr:`attributes`.
        roles: Convenience for the most common parent edge. Each entry ``r`` becomes a
            parent ``Role::"r"``.
        parents: Any other direct parent edges — teams, projects, delegation targets.
        attributes: Cedar attributes for this principal, snapshotted at decision time.
            Values are coerced for Cedar, so ``None`` entries are dropped.
        constraints: Argument constraints keyed by action. The key may be a full uid
            (``Action::"tool.search"``), a bare action id (``tool.search``), or ``"*"`` for
            constraints that apply to every action. In a wired application these are
            materialized from the grant store rather than constructed by hand.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    type: str = "User"
    roles: tuple[str, ...] = ()
    parents: tuple[EntityRef, ...] = ()
    attributes: dict[str, object] = Field(default_factory=dict)
    constraints: dict[str, ConstraintSet] = Field(default_factory=dict)

    @property
    def uid(self) -> EntityRef:
        """This principal as a Cedar entity reference."""
        return EntityRef(self.type, self.id)

    def all_parents(self) -> tuple[EntityRef, ...]:
        """Every parent edge — :attr:`roles` expanded to ``Role::"..."`` plus :attr:`parents`."""
        # A dict keyed by the reference deduplicates while preserving first-seen order, so a
        # role also listed explicitly in ``parents`` produces one edge rather than two.
        edges: dict[EntityRef, None] = {}
        for role in self.roles:
            edges.setdefault(EntityRef("Role", role), None)
        for parent in self.parents:
            edges.setdefault(parent, None)
        return tuple(edges)

    def constraints_for(self, action: EntityRef) -> ConstraintSet:
        """Resolve the argument constraints that apply to ``action``.

        Lookup runs from least to most specific: the ``"*"`` wildcard set first, then the
        bare action id, then the full uid — each layered over the previous, so a
        wildcard baseline can be refined per action.

        Args:
            action: The action being authorized.

        Returns:
            The merged constraint set, empty when nothing applies.
        """
        resolved = ConstraintSet()
        if not self.constraints:
            return resolved
        for key in (WILDCARD_ACTION, action.id, str(action)):
            layer = self.constraints.get(key)
            if layer is not None:
                resolved = resolved.merged_with(layer)
        return resolved


class Invocation(BaseModel):
    """One normalized call, as the core sees it — independent of how it arrived.

    This is the object architecture §1 describes: the decorator supplies the action and the
    proposed arguments, a context provider supplies the principal and the environment, and
    nothing downstream can tell whether it came from an HTTP route, an MCP tool dispatch, or
    a plain function call.

    Attributes:
        id: Correlation id, shared by the Cedar result, the operational logs and the audit
            record.
        principal: Who is acting.
        action: What they propose to do.
        resource: What they propose to do it to.
        proposed: The arguments as supplied — untrusted input, before any filtering.
        environment: Cedar request context: ``now``, ``channel``, request id, auth strength,
            delegation chain, break-the-glass flag.
        callable_name: Qualified name of the protected callable, for diagnostics.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    principal: Principal
    action: EntityRef
    resource: EntityRef
    proposed: dict[str, object] = Field(default_factory=dict)
    environment: dict[str, object] = Field(default_factory=dict)
    callable_name: str = ""

    @property
    def channel(self) -> str:
        """The channel from :attr:`environment`, defaulting to ``internal``."""
        return str(self.environment.get("channel", _DEFAULT_CHANNEL))

    @property
    def now(self) -> datetime | None:
        """The decision timestamp from :attr:`environment`, if one was established."""
        established = self.environment.get("now")
        return established if isinstance(established, datetime) else None


class ContextScope:
    """The handle :func:`establish` returns: undo the establishment when the boundary ends.

    Usable two ways, because the two boundaries need different shapes. A framework hook that
    has no enclosing block — Flask's ``before_request``, an MCP dispatch callback — keeps the
    handle and calls :meth:`reset`. Everything else uses it as a context manager, which
    resets even when the body raises.

    Example:
        ```python
        with establish(principal, channel="agent"):
            await run_tool()
        ```
    """

    __slots__ = ("_environment", "_environment_token", "_principal_token", "_reset")

    def __init__(
        self,
        principal_token: Token[Principal | None],
        environment_token: Token[Mapping[str, object]],
        environment: Mapping[str, object],
    ) -> None:
        """Capture what is needed to undo one establishment.

        Constructed by :func:`establish`; there is no reason for application code to build
        one directly.

        Args:
            principal_token: Token returned when the principal was set.
            environment_token: Token returned when the environment was set.
            environment: The environment object this scope made ambient. Unique to the
                establishment, so its identity says whether the ambient state is still this
                scope's own.
        """
        self._principal_token = principal_token
        self._environment_token = environment_token
        self._environment = environment
        self._reset = False

    def reset(self) -> None:
        """Undo this establishment, and never restore one that has itself been closed.

        When what is ambient is still what this scope established, the previous principal
        and environment come back — the ordinary nested case. When it is not, something else
        has run since: an outer scope was reset first, or this is a different context from
        the one that established it. A token restores whatever was ambient *when it was
        taken*, and by then that may be a scope somebody has already closed; resetting an
        inner scope after its outer one used to put the outer principal back with both
        scopes closed. So in that case the context is cleared instead, which is the
        fail-closed answer: the next protected call finds no principal rather than a stale
        one.

        Idempotent once it has undone its own establishment. A reset that found something
        else ambient does not count as that: if it ran in the wrong context, the right one
        still holds this scope's principal, and a later reset from there has to be able to
        remove it.
        """
        if self._reset:
            return
        if _environment_var.get() is not self._environment:
            _principal_var.set(None)
            _environment_var.set(_EMPTY_ENVIRONMENT)
            _logger.warning(
                "Context scope was reset out of order or outside its originating context; "
                "cleared the ambient principal instead of restoring an earlier one"
            )
            return
        self._reset = True
        _restore(_principal_var, self._principal_token, None)
        _restore(_environment_var, self._environment_token, _EMPTY_ENVIRONMENT)

    def __enter__(self) -> ContextScope:
        """Return this scope, for use as a context manager."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Reset the scope, whether or not the block raised."""
        self.reset()


def establish(principal: Principal, **environment: object) -> ContextScope:
    """Make ``principal`` the ambient principal for this context.

    Called by a context provider at the framework boundary. The environment keys become the
    Cedar request context, so policies can condition on them directly.

    Args:
        principal: Who the subsequent protected calls are acting as.
        **environment: Request environment — ``channel``, ``request_id``, ``auth_strength``,
            ``break_glass``, a delegation chain, and anything else the policy pack expects.
            ``now`` is filled in by the engine at decision time unless supplied here.

    Returns:
        A scope handle. Use it as a context manager, or call :meth:`ContextScope.reset` when
        the boundary has no enclosing block.
    """
    principal_token = _principal_var.set(principal)
    # Snapshot behind a read-only proxy: the environment a decision was made against should
    # not be able to change under the decision.
    snapshot = MappingProxyType(dict(environment))
    environment_token = _environment_var.set(snapshot)
    return ContextScope(principal_token, environment_token, snapshot)


@contextmanager
def principal_context(principal: Principal, **environment: object) -> Generator[None, None, None]:
    """Establish ``principal`` for the duration of a ``with`` block.

    The generator-based twin of :func:`establish`, for callers who prefer an explicit
    context manager over a handle that happens to be one.

    Args:
        principal: Who the block is acting as.
        **environment: Request environment, as for :func:`establish`.

    Yields:
        ``None``, with the context established.
    """
    with establish(principal, **environment):
        yield


def current_principal() -> Principal | None:
    """Return the ambient principal, or ``None`` if none has been established."""
    return _principal_var.get()


def require_principal(action: str) -> Principal:
    """Return the ambient principal, or refuse the call.

    Args:
        action: The action being attempted, for the error message.

    Returns:
        The ambient principal.

    Raises:
        NoContext: If no principal is ambient. This is the fail-closed rule, and it holds
            regardless of ``fail_mode``: an engine that cannot tell who is calling
            has nothing to authorize.
    """
    principal = _principal_var.get()
    if principal is None:
        # A missing principal is normal operation for an unauthenticated caller, not an
        # operator-actionable error — hence INFO, per the logging standards.
        _logger.info("No principal in context for action %s; denying", action)
        raise NoContext(action)
    return principal


def current_environment() -> Mapping[str, object]:
    """Return the ambient request environment, empty when nothing was established."""
    return _environment_var.get()


def mark_boundary(channel: Channel) -> None:
    """Say which boundary a request with no principal arrived at.

    Called by a context provider when it has looked for a principal and found none. It
    establishes nothing a decision reads: no principal, no environment. It exists so that the
    record of the refusal that follows, where ``audit_unauthenticated`` asks for one, can say
    the call came over ``http`` or from an ``agent`` instead of looking like an in-process
    call. The channel is the provider's own configuration, never something the caller sent.

    :func:`clear_context` removes it, so releasing the request removes it too.

    Args:
        channel: The channel the provider establishes for the requests it does authenticate.
    """
    _boundary_var.set(channel)


def boundary_channel() -> Channel | None:
    """Return the channel :func:`mark_boundary` recorded for this context, if any.

    Returns:
        The channel of the boundary that found no principal, or ``None`` when no boundary
        said so — which is the case for a plain in-process call.
    """
    return _boundary_var.get()


def clear_context() -> None:
    """Drop the ambient principal, the environment, and the last decision envelope.

    For tests and for long-lived workers that reuse a context between units of work. The
    envelope goes too: a worker that has finished one unit of work should not be able to
    report the previous one's decision as if it were its own.
    """
    _principal_var.set(None)
    _environment_var.set(_EMPTY_ENVIRONMENT)
    _boundary_var.set(None)
    set_last_envelope(None)


def bind_context(fn: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs) -> Callable[[], T]:
    """Bind a call to a copy of the current context, for offload to a thread pool.

    ``ContextVar`` values follow ``await`` and ``asyncio.to_thread`` on their own, so most
    code needs nothing. A bare ``ThreadPoolExecutor.submit`` or ``loop.run_in_executor`` is
    the exception: the worker thread starts from an empty context, the ambient principal is
    gone, and every protected call inside it denies. Wrapping the call here carries the
    context across.

    Example:
        ```python
        executor.submit(bind_context(reconcile_orders, batch_id))
        ```

    Args:
        fn: The callable to run in the other thread.
        *args: Positional arguments for ``fn``.
        **kwargs: Keyword arguments for ``fn``.

    Returns:
        A zero-argument thunk that runs ``fn`` inside a copy of the calling context.
    """
    context = copy_context()

    def run_bound() -> T:
        """Run the bound call inside the copied context."""
        return context.run(fn, *args, **kwargs)

    return run_bound
