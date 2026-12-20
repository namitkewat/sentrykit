"""Exception hierarchy for sentrykit.

Every error carries structured, machine-readable detail so context providers can render a
useful response (and so the audit record is precise). Never raise a bare ``Exception``.
"""

from __future__ import annotations

from typing import Any


class SentrykitError(Exception):
    """Base class for all sentrykit errors.

    When :attr:`audit_failure` is set, both halves of it matter. The refusal is *correct*: it
    is the one the decision produced, it stands, and it is not softened because nobody could
    write it down — deciding and recording are separate guarantees, and losing the second does
    not forfeit the first. And the refusal is *unrecorded*: there is no audit record that this
    boundary was tested, so nothing in the trail will later show a caller probing which
    actions exist and which argument values are accepted.

    It lives on the base class because any refusal can arrive this way, and it travels with
    the exception so that whoever renders the refusal — a provider's response, a host's own
    error handler, a report — can say so at the point a reader is looking. The alternative is
    to leave the fact in an operational log, and the operational channel is deliberately not
    the audit trail: a fact that only ever lands there is a fact nobody can prove afterwards.

    Attributes:
        audit_failure: The audit sink failure that stopped this refusal from being recorded,
            or ``None`` — which is what it is on every refusal a reachable sink accepted, so
            on all but a vanishing fraction of them.
        sensitive: The names of the arguments the refused call marked sensitive, when
            ``redaction`` is on. An error is rendered into a refusal body by a boundary that
            knows nothing about the callable, so the error itself has to say which of the
            values it carries — a rejected input, an allow-set, a pattern — must not be shown.
    """

    audit_failure: AuditUnavailable | None = None
    sensitive: frozenset[str] = frozenset()
    verbosity: str | None = None
    """The verbosity the refused decision ran under, stamped by the governor. A boundary
    renders the refusal at this level rather than resolving the settings a second time."""


class ConfigurationError(SentrykitError):
    """Raised when sentrykit is misconfigured (bad settings, missing backend, etc.)."""


class NoContext(SentrykitError):
    """Raised when a protected callable is invoked with no resolvable principal.

    This is a fail-closed condition: no ambient context and no explicit override means the
    call is denied.
    """

    def __init__(self, action: str) -> None:
        self.action = action
        super().__init__(f"no principal in context for action {action!r}; denying (fail-closed)")


class AuthzDenied(SentrykitError):
    """Raised when the coarse Cedar gate denies the invocation.

    ``engine_errors`` separates the two ways a call can fail to be authorized. A plain
    denial has none: a policy said no, or no policy said yes. A denial carrying engine
    errors means Cedar could not evaluate cleanly -- an unparseable policy, a missing
    attribute -- and ``fail_mode="closed"`` turned that failure into a refusal. Operators
    need to tell those apart, because the second is a bug in the policy set, not a correctly
    enforced boundary.
    """

    def __init__(
        self,
        action: str,
        resource: str | None,
        determining_policies: list[str],
        engine_errors: list[str] | None = None,
    ) -> None:
        """Record a refusal.

        Args:
            action: The full Cedar uid of the refused action, e.g. ``Action::"tool.search"``
                -- always the uid spelling, never the bare id, so an error message is
                unambiguous about which entity type was involved.
            resource: The full Cedar uid of the resource, in the same spelling.
            determining_policies: Ids of the policies that decided it, named by their ``@id``
                annotation where they declare one. Empty on a default deny, which means no
                policy matched at all.
            engine_errors: Cedar's own errors when this refusal came from an engine failure,
                and empty when it is an ordinary policy denial.
        """
        self.action = action
        self.resource = resource
        self.determining_policies = determining_policies
        self.engine_errors = engine_errors or []
        # The message says what was refused and nothing about why. Policy ids and engine
        # errors stay on the attributes, where a boundary shows them at the verbosity that
        # allows it; a message is what a framework prints when nothing renders the error,
        # and that printed them to every caller at every verbosity.
        detail = f"denied: action={action!r} resource={resource!r}"
        if self.engine_errors:
            detail += " (the authorization engine failed)"
        super().__init__(detail)


class ReservedKey(SentrykitError):
    """Raised when caller-supplied data spells one of Cedar's reserved ``__`` keys.

    Cedar's request JSON reserves record keys beginning with ``__`` for its own escape
    forms: ``__entity`` promotes a plain record into a typed entity reference, and
    ``__extn`` into an extension value. A caller who can put either key inside an argument
    can therefore hand the evaluator an entity reference of their own choosing, and an
    argument-aware ``forbid`` will read it as a genuine one -- so
    ``forbid ... when { !(context.args.region in Group::"approved") }`` is satisfied by
    passing the approved group itself as the region, because Cedar's ``in`` is reflexive.

    sentrykit refuses the request instead of deciding it, and the refusal is deliberately
    *not* arbitrated by ``fail_mode``: a forged request is not a broken policy set, and
    ``fail_mode="open"`` exists to tolerate operator error, never caller input.

    This closes the *spelling*, not the general question of who chooses an entity's type. A
    parameter a callable annotates as :class:`~sentrykit.cedar.EntityRef` is a caller-chosen
    entity by construction, and the same reflexive ``in`` applies to it -- see
    :func:`~sentrykit.cedar.coerce_value` for how a policy pins that down.

    Attributes:
        key: The reserved key that was supplied.
        path: Where it appeared inside the request context, e.g. ``args.region`` or
            ``args.regions[2].id``. Empty when the value was coerced on its own.
    """

    def __init__(self, key: str, path: str = "") -> None:
        self.key = key
        self.path = path
        located = f" at {path!r}" if path else ""
        super().__init__(
            f"reserved key {key!r}{located} is not permitted in supplied data: keys "
            "beginning with '__' are Cedar's own escape forms and may not be spelled by "
            "a caller"
        )


class UnrepresentableValue(SentrykitError):
    """Raised when supplied data has no form the Cedar evaluator can read.

    Cedar's request is JSON with a 64-bit integer, a bounded nesting depth and well-formed
    Unicode. A value nested past what is rendered, a structure that contains itself, or text
    holding a lone surrogate would reach the evaluator as a request it cannot parse — and an
    unparseable request comes back as an *engine failure*, which tells the operator their
    policy set is broken when it was the caller's input that could not be read.

    So the request is refused instead of decided, on the same terms as
    :class:`ReservedKey` and for the same reason: an engine failure is the operator's to
    hear about, and caller input must never be able to produce one.

    The message names where the value was and never what it was. It travels into logs, the
    audit record's ``reason`` and a refusal body, and the value is caller data nobody has
    masked yet.

    Attributes:
        path: Where the value appeared inside the request context, e.g. ``args.payload[2]``.
            Empty when the value was coerced on its own.
        reason: Why it cannot be represented, as the tail of a sentence.
    """

    def __init__(self, path: str, reason: str) -> None:
        self.path = path
        self.reason = reason
        located = f" at {path!r}" if path else ""
        super().__init__(f"supplied value{located} cannot be evaluated: {reason}")


class ArgumentRejected(SentrykitError):
    """Raised when an argument violates its policy constraint and is not narrowed instead.

    Under ``arg_handling="strict"`` that is the first argument the caller proposed that policy
    refuses. Under either setting it is also a value that satisfied its constraint as proposed
    and no longer does once validated — a validator changed it, or a policy default coerced
    into something its own rule refuses. Narrowing refines what a caller *proposed*; a value
    that only became unacceptable on the way to the callable is nobody's proposal, so there is
    nothing to refine and the call is refused.
    """

    def __init__(self, name: str, reason: str, policy: str | None = None) -> None:
        self.name = name
        self.reason = reason
        self.policy = policy
        super().__init__(f"argument {name!r} rejected: {reason}")


class SignatureDefaultRejected(SentrykitError):
    """Raised when the only value left for a governed argument is one the policy refuses.

    The argument has a constraint, nothing the caller supplied survived it, no policy default
    applies — and the callable's own signature default does not satisfy the constraint either.
    Python would otherwise fill the slot from that default, which is how a bound could be
    exceeded by a value no rule ever saw.

    This is the same rule a *policy* default has always been held to: a default is checked
    against the constraint that governs it, so omitting an argument is not a way around that
    rule. A signature default is a default from a different source, and it answers to the
    same check.

    ``declared`` says whose mistake it is. When it is true the refusing rule came from an
    argument ceiling — reviewed, version-controlled policy text — so the operator's policy file
    and their application code disagree about the same parameter, and every caller of the
    action is affected equally. When it is false the rule came from this principal's own grant
    data, so the refusal is specific to them and is ordinary authorization rather than a
    misconfiguration.

    Not a :class:`ConfigurationError` even in the ``declared`` case, for two reasons: it
    refuses one call rather than failing the wiring, and there is no moment at which it could
    fail the wiring instead, since nothing enumerates protected callables for a policy load to
    check against. Classifying it with configuration faults would also make it unqueryable in
    the audit trail, where it has its own outcome.
    """

    def __init__(
        self, name: str, reason: str, policy: str | None = None, *, declared: bool = False
    ) -> None:
        """Record the refusal.

        Args:
            name: The governed parameter with no usable value.
            reason: Why the signature default was refused, from the rejection that produced
                it — the rule's own sentence, so the caller reads the same explanation they
                would have got had they proposed the value themselves.
            policy: Id of the grant or the reviewed policy that carried the constraint.
            declared: Whether that constraint came from an argument ceiling rather than from
                grant data.
        """
        self.name = name
        self.reason = reason
        self.policy = policy
        self.declared = declared
        source = "a reviewed argument ceiling" if declared else "this principal's grant"
        super().__init__(
            f"argument {name!r} has no value that may be used: nothing the caller supplied "
            f"survived, no policy default applies, and the callable's own default is refused "
            f"by {source} ({reason})"
        )


class NoValidArguments(SentrykitError):
    """Raised when the caller supplied arguments and the policy rejected every one of them.

    Deliberately raised even when defaults could complete the call. Filling in defaults after
    discarding everything the caller asked for would answer a question they did not ask --
    the caller wanted orders for one customer and would silently get their own. Partial
    rejection is different: some of the request stood, so narrowing the rest to what the
    principal is entitled to is a refinement rather than a substitution.

    ``allowed`` describes what the principal *may* pass, so the caller can retry correctly.
    """

    def __init__(self, allowed: dict[str, Any], rejected: list[dict[str, Any]]) -> None:
        self.allowed = allowed
        self.rejected = rejected
        super().__init__("no valid arguments remain after policy filtering")


class DefaultUnavailable(SentrykitError):
    """Raised when a required argument is missing and no policy default is configured."""

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"argument {name!r} is required but no policy default is configured")


class ValidationFailed(SentrykitError):
    """Raised when the filtered/defaulted arguments fail the callable's pydantic model.

    ``errors`` mirrors pydantic's structured ``ValidationError.errors()`` output.
    """

    def __init__(self, errors: list[dict[str, Any]]) -> None:
        self.errors = errors
        super().__init__(f"argument validation failed with {len(errors)} error(s)")


class BudgetExceeded(SentrykitError):
    """Raised when a call is permitted and a declared budget has no room left for it.

    Everything else about the call was in order: a policy permitted it and its arguments
    were decided and validated. What refused it is a count — the reviewed permit says how
    much of the action may be spent in a window, and this call would take the window past
    that. Nothing was spent by the attempt, on this budget or on any other the call would
    have been charged against.

    The error says when to try again and nothing else about the budget's state. How much has
    been spent is, for a shared budget, other callers' activity, so it is not carried here at
    all; the audit record holds it for the operator.

    Attributes:
        action: The full Cedar uid of the refused action.
        resource: The full Cedar uid of the resource.
        retry_after_seconds: Whole seconds until the window that is full has ended. Where
            more than one budget has no room it is the longest of their waits. A call that
            asks for more than a budget's whole limit is refused in every window, and this is
            still when the current one ends.
        budgets: The budgets with no room, each as the id of the policy that declares it,
            its limit, its window in seconds, its scope and the argument it sums where it
            sums one. A boundary shows the limit from ``verbose`` and the policy id only at
            ``debug``.
    """

    def __init__(
        self,
        action: str,
        resource: str | None,
        retry_after_seconds: int,
        budgets: list[dict[str, Any]] | None = None,
    ) -> None:
        self.action = action
        self.resource = resource
        self.retry_after_seconds = retry_after_seconds
        self.budgets = budgets or []
        # What was refused and when to come back. The policy ids stay on the attribute, for
        # the reason a denial's do: a message is what a framework prints when nothing renders
        # the error, and that would print them at every verbosity.
        super().__init__(
            f"budget exceeded: action={action!r} resource={resource!r}; the window resets "
            f"in {retry_after_seconds} second(s)"
        )


class AuditUnavailable(SentrykitError):
    """Raised when an audit record could not be written to its sink.

    An operational failure, not an authorization one — but under ``fail_mode="closed"`` it
    still refuses the governed call, because an action nobody can prove happened is an action
    that should not have happened ("can't prove it, don't do it", per the logging standards).

    ``sink`` names the backend that failed; ``failures`` carries one entry per sink when a
    fan-out composite raised, so an operator can see whether one replica or all of them are
    down.
    """

    def __init__(
        self, sink: str, reason: str, failures: list[dict[str, Any]] | None = None
    ) -> None:
        self.sink = sink
        self.reason = reason
        self.failures = failures or []
        super().__init__(f"audit sink {sink!r} could not accept the record: {reason}")


class AuditConflict(AuditUnavailable):
    """Raised by a sink whose log already holds a record at the position this one was given.

    A record reaches a sink already chained: it names its sequence number and carries the
    hash of the record before it. A sink shared by several writers that cannot hold its log
    for one of them — an object store has no lock, only a write that can refuse — says with
    this error that another writer got to that position first. Nothing was written. The
    record cannot be placed anywhere else as it stands, because its own hash covers the
    position, so :class:`~sentrykit.audit.AuditTrail` reads the sink's tail, chains the
    record again on it and writes again, a bounded number of times.

    It is an :class:`AuditUnavailable` on purpose. A caller that has never heard of it reads
    a write that failed, which is true and is the safe reading; only a caller that can chain
    the record again treats it as anything else.

    A sink that raises it must also report its tail, with ``tail_hash()`` and
    ``tail_sequence()`` or ``next_sequence``, and that report must reflect what other
    writers have written. Without one there is nothing to chain again on, and the trail
    treats the conflict as the failed write it also is.
    """

    def __init__(
        self,
        sink: str,
        reason: str = "another writer has already taken the position this record was chained on",
    ) -> None:
        super().__init__(sink, reason)


class CounterUnavailable(SentrykitError):
    """Raised by a counter store that could not read or apply a budget charge.

    An operational failure, like :class:`AuditUnavailable`, and the engine never lets it out
    as it stands. A charge that could not be made is an engine failure: under
    ``fail_mode="closed"`` the governed call is refused with an :class:`AuthzDenied` that
    carries the failure among its engine errors, and under ``"open"`` the call goes ahead
    with the budget recorded as not charged.

    Attributes:
        store: The name of the counter store that failed.
        reason: Why, as the store reported it.
    """

    def __init__(self, store: str, reason: str) -> None:
        self.store = store
        self.reason = reason
        super().__init__(f"counter store {store!r} could not charge the budget: {reason}")
