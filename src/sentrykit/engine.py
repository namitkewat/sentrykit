"""The Governor — the decision pipeline every protected call runs through.

One pass, in a fixed order, described in architecture §2:

```
gate  ->  filter args  ->  inject defaults  ->  validate  ->  invoke  ->  envelope
```

The order is not arbitrary. The coarse Cedar gate runs first because there is no point
reasoning about arguments for a call that is not permitted at all. Filtering precedes
defaults so that a dropped argument can be *replaced* by the principal's default rather than
leaving a hole. Validation runs last, on the final argument set, so the callable never sees
a value that policy did not sanction — and so a validation failure is genuinely about types,
not about authorization.

Where a policy that permitted the call declares a budget, the call is also *counted*, between
validation and the invocation. It comes after everything else has allowed the call and
settled the values it will run on, so a call that was going to be refused anyway spends
nothing, and what is summed is what the callable receives.

The split between :meth:`Governor.plan` and :meth:`Governor.invoke` exists so the decision
can be made without performing the side effect. Agent-side ``list_tools`` filtering plans a
call it never invokes, to decide whether to show the tool to a model at all.
"""

from __future__ import annotations

import inspect
import logging
import math
import time
from collections.abc import Awaitable, Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import copy_context
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from decimal import Decimal
from types import UnionType
from typing import (
    Annotated,
    Any,
    Final,
    NoReturn,
    TypeVar,
    Union,
    cast,
    get_args,
    get_origin,
    get_type_hints,
)
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, ValidationError, create_model

from sentrykit.audit import AuditOutcome, AuditTrail, build_facts
from sentrykit.budgets import Budget, BudgetUse, amount_of, decimal_text, spend
from sentrykit.cedar import CedarDecision, CedarRequest, Entity, EntityRef, PolicyEngine
from sentrykit.config import AuditCompletion, Settings, apply_overrides, get_settings
from sentrykit.constraints import ConstraintSet, RejectedArgument
from sentrykit.context import Invocation, Principal, current_environment
from sentrykit.envelope import (
    AuthzEnvelope,
    attach_envelope,
    build_envelope,
    record_decisions,
    set_last_envelope,
)
from sentrykit.errors import (
    ArgumentRejected,
    AuditUnavailable,
    AuthzDenied,
    BudgetExceeded,
    ConfigurationError,
    DefaultUnavailable,
    NoContext,
    NoValidArguments,
    ReservedKey,
    SentrykitError,
    SignatureDefaultRejected,
    UnrepresentableValue,
    ValidationFailed,
)
from sentrykit.masking import (
    REDACTED,
    Masker,
    MaskStrategyName,
    sensitive_fields,
    sensitive_paths,
    withhold_pattern,
)
from sentrykit.registry import (
    Configured,
    build_audit_sink,
    build_context_provider,
    build_counter_store,
    build_grant_store,
    build_policy_source,
)
from sentrykit.stores.base import (
    AuditSink,
    ContextProvider,
    CounterStore,
    GrantStore,
    PolicyBundle,
    PolicySource,
)

__all__ = [
    "ArgumentSpec",
    "Explanation",
    "Governor",
    "Injected",
    "Plan",
    "current_governor",
    "get_governor",
    "install",
    "set_governor",
    "use_governor",
]

T = TypeVar("T")
_B = TypeVar("_B")

ResourceResolver = Callable[[Mapping[str, object]], EntityRef]
"""Derives the resource a call is about from the arguments it was made with.

It returns an :class:`~sentrykit.cedar.EntityRef`, and not text: the text would be built from
what the caller sent, and reading it as a Cedar uid would let the caller choose the resource's
type."""

_UNIONS: Final = (Union, UnionType)

_LOGGER: Final = logging.getLogger("sentrykit.engine")

DEFAULT_RESOURCE_TYPE: str = "Resource"
"""Entity type used for the synthetic resource when a protected callable declares none."""


class Injected:
    """Marks a parameter the framework supplies, as opposed to one the caller proposes.

    ```python
    @protect(action="orders.search")
    def search(region: str, db: Annotated[Session, Injected]) -> dict: ...
    ```

    A protected callable's parameters are, by default, the caller's proposal: they are shown
    to policy as ``context.args``, filtered against the principal's constraints, and written
    to the audit record. A database session, the current request, a dependency a framework
    resolved — none of those was proposed by anyone, and treating them as if they were puts
    whatever they hold, an ``Authorization`` header included, in front of policy and into a
    log that cannot be edited. A marked parameter is passed straight through to the callable
    and appears nowhere else.

    The parameters a web framework injects are recognised without the marker: one annotated
    with a Starlette, FastAPI, Flask or Werkzeug type, and one whose default is FastAPI's
    ``Depends``, ``Security``, ``Header`` or ``Cookie``. Use the marker for your own.
    """


_FRAMEWORK_PACKAGES: Final = frozenset({"starlette", "fastapi", "flask", "werkzeug"})
"""Packages whose types, as a parameter's annotation, mean "the framework hands me this".
Named as text and never imported: the core depends on no web framework."""

_DEPENDENCY_MARKERS: Final = frozenset({"Depends", "Security", "Header", "Cookie"})
"""FastAPI's parameter markers for a value that is not the caller's business argument: a
resolved dependency, or a header or cookie, which is where credentials travel."""


def _unwrapped(annotation: object) -> tuple[list[object], list[object]]:
    """Split an annotation into the types it may be and the ``Annotated`` metadata it carries."""
    metadata: list[object] = []
    while get_origin(annotation) is Annotated:
        base, *extra = get_args(annotation)
        metadata.extend(extra)
        annotation = base
    members = list(get_args(annotation)) if get_origin(annotation) in _UNIONS else [annotation]
    return members, metadata


def _is_injected(parameter: inspect.Parameter, annotation: object) -> bool:
    """Whether a parameter is supplied by a framework rather than proposed by the caller."""
    members, metadata = _unwrapped(annotation)
    for item in (*metadata, parameter.default):
        if item is Injected or isinstance(item, Injected):
            return True
        kind = type(item)
        if kind.__name__ in _DEPENDENCY_MARKERS and kind.__module__.split(".")[0] == "fastapi":
            return True
    return any(
        isinstance(member, type) and member.__module__.split(".")[0] in _FRAMEWORK_PACKAGES
        for member in members
    )


_RECEIVERS: Final = frozenset({"self", "cls"})
"""The conventional names of a method's receiver. A convention, and the only signal there
is: a function is decorated before it is bound to anything, so its first parameter's name is
all that says it is a method."""

_UNSET: Final = object()
"""Default of every field of :attr:`ArgumentSpec.partial`, so that no field is required."""

_ENVELOPE_MASKER: Final = Masker(default="redact")
"""Redacts sensitive values out of a caller-facing envelope. Keyless on purpose: see
:meth:`Plan.envelope`."""

_GOVERNOR: Governor | None = None
"""The process-default governor. A plain global, not a ``ContextVar``: wiring is a
process-lifetime concern, and :func:`use_governor` covers the scoped case."""


def _same_value(left: object, right: object) -> bool:
    """Compare two argument values without letting ``True`` equal ``1``.

    The same rule :func:`sentrykit.constraints._same_value` applies to set membership, and
    for the same reason: Python's ``bool`` is an ``int``, so a plain ``==`` would report
    "unchanged" for a proposed ``True`` that reached the callable as ``1``. Restated here
    rather than imported because ``constraints`` is a pure function from constraints to a
    verdict and owes the engine nothing — and because a *report* that quietly disagrees with
    the *filter* about whether a value changed is worse than three duplicated lines.
    """
    if left is right:
        # Identity first: a NaN is not equal to itself, and an argument that reached the
        # callable as the very object that was proposed has not changed.
        return True
    if isinstance(left, bool) is not isinstance(right, bool):
        return False
    try:
        return bool(left == right)
    except Exception:
        return False


_REFUSAL_OUTCOMES: Final[dict[type[BaseException], AuditOutcome]] = {
    AuthzDenied: "denied",
    ArgumentRejected: "arguments-rejected",
    NoValidArguments: "no-valid-arguments",
    DefaultUnavailable: "default-unavailable",
    SignatureDefaultRejected: "signature-default-rejected",
    ValidationFailed: "validation-failed",
    BudgetExceeded: "budget-exceeded",
}
"""How each typed refusal is classified in the audit trail.

Deliberately finer-grained than allow/deny: "Cedar permitted the call and then every argument
the caller proposed was refused" is a different event to an auditor than "no policy permits
this at all", even though the caller experiences both as a denial.
"""


def _refusal_outcome(error: SentrykitError) -> AuditOutcome:
    """Classify one refusal in the audit trail's outcome vocabulary.

    The single place the mapping is applied, so the record of a refusal and an
    :class:`Explanation` of the same call cannot name it differently.

    Args:
        error: The refusal the pipeline raised.

    Returns:
        The outcome, ``denied`` for a refusal with no finer classification of its own.
    """
    outcome: AuditOutcome = _REFUSAL_OUTCOMES.get(type(error), "denied")
    if isinstance(error, AuthzDenied) and error.engine_errors:
        # A refusal because the engine could not evaluate is a different event from one
        # because a policy said no: the first is a broken policy set.
        outcome = "engine-error"
    return outcome


def _qualified_name(fn: Callable[..., object]) -> str:
    """Render ``<module>.<qualname>`` for a callable, tolerating exotic ones.

    Args:
        fn: Any callable, including one that carries no ``__qualname__`` (a
            ``functools.partial``, a callable instance).

    Returns:
        The qualified name used as the derived action id and in diagnostics.
    """
    module = getattr(fn, "__module__", None) or "<unknown>"
    qualname = getattr(fn, "__qualname__", None) or getattr(fn, "__name__", None) or repr(fn)
    return f"{module}.{qualname}"


@dataclass(frozen=True, slots=True)
class ArgumentSpec:
    """Everything the engine needs to know about a protected callable's arguments.

    Derived once per callable and cached on the decorator's wrapper, because building a
    pydantic model from a signature is far more expensive than the authorization decision
    it supports.

    Attributes:
        name: Qualified name, used as the derived action id and in diagnostics.
        signature: The callable's signature, used to bind proposed positional arguments to
            parameter names.
        parameters: Every parameter name the callable accepts, in declaration order.
        positional_only: The subset that must be passed positionally.
        required: Parameters with no Python-level default, which the call cannot omit.
        model: A pydantic model over the parameters, for validating the final argument set.
        partial: The same model with every parameter optional, for bringing a *proposal* to
            the declared types before anything decides about it. A proposal omits whatever
            policy will default, so it cannot be validated against :attr:`model`.
        is_async: Whether the callable is a coroutine function.
        accepts_var_keyword: Whether the callable declares ``**kwargs``, in which case a
            policy default for an unlisted name is still deliverable.
        receiver: The name of the leading ``self`` or ``cls`` parameter, when the callable
            is written as a method. It is not one of the callable's *arguments* — nobody
            proposes it and no policy governs it — so it is left out of everything above,
            and the decorator binds it before the call is planned.
        injected: The parameters a framework supplies — see :class:`Injected`. Left out of
            everything above on the same terms as the receiver.
        positional: Every positional parameter the callable declares after its receiver, in
            order, injected ones included — what the decorator needs in order to pick an
            injected argument out of a call that passed it by position.
    """

    name: str
    signature: inspect.Signature
    parameters: tuple[str, ...]
    positional_only: tuple[str, ...]
    required: frozenset[str]
    model: type[BaseModel]
    partial: type[BaseModel]
    is_async: bool
    accepts_var_keyword: bool
    receiver: str | None = None
    injected: frozenset[str] = frozenset()
    positional: tuple[str, ...] = ()

    @classmethod
    def from_callable(cls, fn: Callable[..., object]) -> ArgumentSpec:
        """Derive a spec by introspecting ``fn``.

        Unannotated parameters are typed as ``object`` so that an untyped callable is still
        protectable — sentrykit's job is authorization, not enforcing that its users annotate
        their code. ``*args`` and ``**kwargs`` are not modelled as fields.

        Args:
            fn: The callable being protected.

        Returns:
            The derived spec.

        Raises:
            ConfigurationError: If the signature cannot be introspected or its annotations
                cannot be resolved into a model.
        """
        name = _qualified_name(fn)
        try:
            signature = inspect.signature(fn)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(f"Cannot introspect the signature of {name}: {exc}") from exc
        try:
            hints = get_type_hints(fn, include_extras=True)
        except (NameError, TypeError, AttributeError) as exc:
            # An unresolvable forward reference is a wiring mistake, not a runtime condition:
            # surface it at decoration time rather than on the first protected call.
            raise ConfigurationError(f"Cannot resolve the annotations of {name}: {exc}") from exc

        # A method's receiver is the object the call is made *on*, not something the caller
        # proposed. Left in, it reached Cedar as ``context.args.self``, was written to every
        # audit record, and counted as an argument that survived filtering — so a method
        # whose only governed argument was refused ran on its default, where the same
        # function would have been refused for having nothing of the caller's left.
        receiver: str | None = None
        declared = list(signature.parameters.values())
        if (
            declared
            and declared[0].name in _RECEIVERS
            and declared[0].kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ):
            receiver = declared[0].name
            signature = signature.replace(parameters=declared[1:])

        # What a framework hands the callable is not the caller's proposal either. Left in,
        # a route's ``request: Request`` reached policy and the audit record as the whole
        # request, ``Authorization`` header and all.
        declared = list(signature.parameters.values())
        positional = tuple(
            parameter.name
            for parameter in declared
            if parameter.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        )
        injected = frozenset(
            parameter.name
            for parameter in declared
            if parameter.kind
            not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
            and _is_injected(parameter, hints.get(parameter.name, object))
        )
        if injected:
            if any(item.kind is inspect.Parameter.VAR_POSITIONAL for item in declared):
                raise ConfigurationError(
                    f"{name} declares *args beside injected parameters "
                    f"({', '.join(sorted(injected))}); an injected parameter is passed by "
                    "name, which a variadic positional signature cannot guarantee"
                )
            signature = signature.replace(
                parameters=[item for item in declared if item.name not in injected]
            )

        parameters: list[str] = []
        positional_only: list[str] = []
        required: set[str] = set()
        # ``Any`` because ``create_model`` types its field definitions that way; the values
        # here are always ``(annotation, default_or_Ellipsis)`` pairs.
        fields: dict[str, Any] = {}
        accepts_var_keyword = False

        for parameter_name, parameter in signature.parameters.items():
            if parameter.kind is inspect.Parameter.VAR_KEYWORD:
                accepts_var_keyword = True
                continue
            if parameter.kind is inspect.Parameter.VAR_POSITIONAL:
                continue
            parameters.append(parameter_name)
            if parameter.kind is inspect.Parameter.POSITIONAL_ONLY:
                positional_only.append(parameter_name)
            annotation = hints.get(parameter_name, object)
            if parameter.default is inspect.Parameter.empty:
                required.add(parameter_name)
                fields[parameter_name] = (annotation, ...)
            else:
                fields[parameter_name] = (annotation, parameter.default)

        stem = getattr(fn, "__name__", "Protected")
        # The same annotations with every parameter optional, so a proposed value is coerced
        # exactly as the final validation will coerce it. A default is not validated, so the
        # sentinel is never mistaken for a value of the parameter's type.
        optional: dict[str, Any] = {
            field_name: (annotation, _UNSET) for field_name, (annotation, _) in fields.items()
        }
        try:
            model = create_model(
                f"{stem}Arguments",
                # ``extra="allow"`` rather than ``"forbid"``: the engine has already narrowed
                # the mapping to this callable's own parameters, and forbidding extras would
                # turn a policy default for a ``**kwargs`` callable into a hard failure.
                __config__=ConfigDict(arbitrary_types_allowed=True, extra="allow"),
                **fields,
            )
            partial = create_model(
                f"{stem}Proposal",
                __config__=ConfigDict(arbitrary_types_allowed=True, extra="allow"),
                **optional,
            )
        except Exception as exc:  # re-raised with context below, never swallowed
            raise ConfigurationError(f"Cannot build an argument model for {name}: {exc}") from exc

        return cls(
            name=name,
            signature=signature,
            parameters=tuple(parameters),
            positional_only=tuple(positional_only),
            required=frozenset(required),
            model=model,
            partial=partial,
            is_async=inspect.iscoroutinefunction(fn),
            accepts_var_keyword=accepts_var_keyword,
            receiver=receiver,
            injected=injected,
            positional=positional,
        )

    def bind(self, args: Sequence[object], kwargs: Mapping[str, object]) -> dict[str, object]:
        """Map a call's positional and keyword arguments onto parameter names.

        Uses ``bind_partial``, so a call that omits arguments the policy will default is not
        an error here.

        Args:
            args: Positional arguments as passed.
            kwargs: Keyword arguments as passed.

        Returns:
            Parameter name to proposed value.

        Raises:
            ConfigurationError: If the arguments cannot be bound to the signature at all.
        """
        try:
            bound = self.signature.bind_partial(*args, **kwargs)
        except TypeError as exc:
            raise ConfigurationError(f"Cannot bind arguments for {self.name}: {exc}") from exc

        proposed: dict[str, object] = {}
        for parameter_name, value in bound.arguments.items():
            kind = self.signature.parameters[parameter_name].kind
            if kind is inspect.Parameter.VAR_KEYWORD and isinstance(value, Mapping):
                # ``bind_partial`` nests **kwargs under the parameter's own name. Flatten it,
                # so policy sees the names the caller actually used and :meth:`split` can
                # reconstruct the call.
                proposed.update(value)
                continue
            proposed[parameter_name] = value
        return proposed

    def coerce(self, proposed: Mapping[str, object]) -> dict[str, object]:
        """Bring a proposal to the callable's declared types, before anything decides about it.

        Validation coerces — ``"5"`` becomes ``5`` for an ``int`` parameter, ``b"prod"``
        becomes ``"prod"`` for a ``str`` one, ``"prod"`` becomes ``Env.PROD`` — and it runs
        last, on the final argument set. A rule that judged the spelling the caller chose
        would be deciding about a different value from the one the callable receives, and a
        deny-set, whose "no match" outcome is *keep*, would be the rule that paid for it. So
        the gate and the filter are both handed what this returns.

        A value that does not validate is left exactly as it was sent. It is then judged as
        sent: a rule that governs it rejects it, and one that does not leaves it for the
        final validation to refuse, which is what happened to it before this step existed.

        Args:
            proposed: The arguments as supplied, by parameter name.

        Returns:
            The same names in the same order, each value coerced where it could be.
        """
        pending = dict(proposed)
        validated: BaseModel | None = None
        # Each failed pass sets aside at least one name, so this ends within ``len`` passes;
        # in practice pydantic reports every failing field at once and it ends in two.
        while pending:
            try:
                validated = self.partial(**pending)
                break
            except ValidationError as exc:
                failing = {
                    str(error["loc"][0]) for error in exc.errors(include_url=False) if error["loc"]
                } & pending.keys()
                if not failing:
                    # A failure that names no argument cannot be set aside, so nothing here
                    # can be trusted as coerced. Leave the whole proposal as it was sent.
                    return dict(proposed)
                for failed in failing:
                    del pending[failed]
        if validated is None:
            return dict(proposed)
        fields = type(validated).model_fields
        return {
            key: (getattr(validated, key) if key in pending and key in fields else value)
            for key, value in proposed.items()
        }

    def split(self, arguments: Mapping[str, object]) -> tuple[list[object], dict[str, object]]:
        """Split a final argument mapping back into positional and keyword form.

        Necessary because positional-only parameters cannot be passed by name; calling
        ``fn(**arguments)`` would fail on them.

        Args:
            arguments: The processed arguments.

        Returns:
            Positional arguments in declaration order, and the keyword remainder.
        """
        positional: list[object] = []
        keyword: dict[str, object] = {}
        # Values bound to ``*args`` force every preceding parameter to be passed
        # positionally too, otherwise Python cannot reach the variadic slot.
        variadic: tuple[object, ...] = ()
        for parameter_name, parameter in self.signature.parameters.items():
            if parameter.kind is inspect.Parameter.VAR_POSITIONAL:
                value = arguments.get(parameter_name, ())
                variadic = tuple(value) if isinstance(value, list | tuple) else (value,)
                break
        force_positional = bool(variadic)

        # Positional slots the caller omitted are held back until a later slot turns out to
        # be present; only then must their Python default be emitted to keep the order.
        pending: list[object] = []
        for parameter_name, parameter in self.signature.parameters.items():
            if parameter.kind is inspect.Parameter.VAR_KEYWORD:
                continue
            if parameter.kind is inspect.Parameter.VAR_POSITIONAL:
                positional.extend(variadic)
                pending.clear()
                continue
            takes_slot = parameter.kind is inspect.Parameter.POSITIONAL_ONLY or (
                force_positional and parameter.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
            )
            if not takes_slot:
                if parameter_name in arguments:
                    keyword[parameter_name] = arguments[parameter_name]
                continue
            if parameter_name in arguments:
                positional.extend(pending)
                pending.clear()
                positional.append(arguments[parameter_name])
            elif parameter.default is not inspect.Parameter.empty:
                pending.append(parameter.default)

        # Names the signature does not declare reach here only for a ``**kwargs`` callable.
        known = set(self.signature.parameters)
        for parameter_name, value in arguments.items():
            if parameter_name not in known:
                keyword[parameter_name] = value
        return positional, keyword

    def validate(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Validate the final argument set against the callable's model.

        Args:
            arguments: The processed arguments.

        Returns:
            The validated arguments, coerced by pydantic where the annotations call for it.

        Raises:
            ValidationFailed: Carrying pydantic's structured field errors.
        """
        try:
            validated = self.model(**arguments)
        except ValidationError as exc:
            # Without ``ctx``: for a failure raised by a validator it holds the live
            # exception object, which no JSON refusal body can carry. ``msg`` already says
            # what ``ctx`` would.
            raise ValidationFailed(
                [dict(error) for error in exc.errors(include_url=False, include_context=False)]
            ) from exc

        # Only the keys that were actually passed come back. Letting the model's own
        # parameter defaults through would make the envelope report values Python would have
        # supplied anyway, blurring the line between "policy defaulted this" and "the
        # signature did".
        fields = type(validated).model_fields
        return {
            key: (getattr(validated, key) if key in fields else value)
            for key, value in arguments.items()
        }


@dataclass(frozen=True, slots=True)
class Plan:
    """A decided-but-not-yet-performed invocation.

    Holding the decision separately from the side effect is what lets the same pipeline
    answer "may this run?" for a tool manifest and "run this" for a real call.

    Attributes:
        invocation: The normalized invocation the decision was made about.
        decision: What Cedar said.
        settings: The effective settings for this action.
        spec: The target callable's argument spec.
        processed: The final arguments, filtered, defaulted and validated.
        rejected: Arguments the policy refused.
        defaults_applied: Arguments filled in from the principal's defaults.
        signature_defaults: Governed parameters whose value came from the callable's own
            signature, after the constraint that governs them checked it and accepted it.
            Deliberately *not* merged into :attr:`processed`: that is the set sentrykit
            decided and passed, and a signature-sourced value is one it declined to fill, so
            folding them together would lose the distinction. Names only.
        obligations: Obligations the policy attached.
        budgets: The declared budgets this call met and what came of each. For a call that
            is being made, every one was charged — or, where the counter store failed under
            ``fail_mode="open"``, is marked as not charged. For a probe they were read and
            nothing was spent.
        trace: Debug detail, populated only at ``debug`` verbosity.
        probe: Whether this answers a question rather than a call — it was made with
            ``record=False``, so the audit trail holds no decision for it. Invoking a probe
            runs the callable and writes no completion record, because a record that
            completes a decision the trail never held would complete nothing.
    """

    invocation: Invocation
    decision: CedarDecision
    settings: Settings
    spec: ArgumentSpec
    processed: dict[str, object] = field(default_factory=dict)
    rejected: tuple[RejectedArgument, ...] = ()
    defaults_applied: dict[str, object] = field(default_factory=dict)
    signature_defaults: tuple[str, ...] = ()
    obligations: tuple[str, ...] = ()
    trace: dict[str, object] = field(default_factory=dict)
    probe: bool = False
    budgets: tuple[BudgetUse, ...] = ()

    @property
    def allowed(self) -> bool:
        """Whether the call may proceed, which is whether Cedar answered ``Allow``.

        ``fail_mode="open"`` never makes this true on its own. It lets a plan exist when
        Cedar allowed the call *and* some policy failed to evaluate beside the permit — read
        :attr:`~sentrykit.cedar.CedarDecision.failed` to tell that from a clean allow. A
        denial never reaches here: :meth:`Governor.plan` raises instead of returning a
        refused plan.
        """
        return self.decision.allowed

    def narrowing(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Name the arguments whose proposed value did not survive, and which lost it entirely.

        Narrowing is defined against the *proposal*, not against ``rejected``, because the
        two differ in both directions. A rejection whose argument kept a surviving value of
        the caller's own is not narrowing; a withheld default — a rejection for an argument
        the caller never mentioned — is not narrowing either; and an argument dropped with no
        replacement *is* narrowing even though nothing was injected to mark it.

        Returns:
            The narrowed parameter names, and the subset of them that reached the callable
            with no sentrykit-supplied value — so the callable's own signature default
            applied, which no constraint ever checked.
        """
        narrowed: list[str] = []
        unsupplied: list[str] = []
        for name, proposed in self.invocation.proposed.items():
            if name not in self.processed:
                narrowed.append(name)
                unsupplied.append(name)
            elif not _same_value(self.processed[name], proposed):
                narrowed.append(name)
        return tuple(narrowed), tuple(unsupplied)

    def envelope(self) -> AuthzEnvelope | None:
        """Build the caller-facing envelope for this plan, honoring its verbosity.

        Under ``redaction`` — the default — an argument marked
        :class:`~sentrykit.masking.Sensitive`, or named by a masking obligation, is replaced
        outright wherever the envelope would have carried its value. Replaced rather than
        digested: the audit trail keeps a keyed digest so records correlate, but an envelope
        travels to the caller and into a model's context, where nothing needs to correlate
        and a digest of a low-entropy value is one more thing to guess at.
        """
        narrowed, unsupplied = self.narrowing()
        processed: Mapping[str, object] = self.processed
        rejected = self.rejected
        defaults_applied: Mapping[str, object] = self.defaults_applied
        if self.settings.redaction and self.settings.verbosity in ("verbose", "debug"):
            # Only the two verbosities that carry values at all, so the default ``summary``
            # never pays for introspecting the argument model.
            redaction = _Redaction.of(self.spec, self.obligations)
            processed = redaction.values(processed)
            defaults_applied = redaction.values(defaults_applied)
            rejected = redaction.rejections(rejected)
        elif self.settings.redaction and rejected:
            # ``summary`` carries no values, but it does carry each rejection's reason, and a
            # reason quotes the pattern. Paid for only when something was rejected.
            rejected = _Redaction.of(self.spec, self.obligations).rejections(rejected)
        return build_envelope(
            decision="allow" if self.allowed else "deny",
            action=str(self.invocation.action),
            resource=str(self.invocation.resource),
            principal=str(self.invocation.principal.uid),
            processed=processed,
            rejected=rejected,
            defaults_applied=defaults_applied,
            signature_defaults=self.signature_defaults,
            narrowed_arguments=narrowed,
            narrowed_without_replacement=unsupplied,
            obligations=self.obligations,
            determining_policies=self.decision.determining_policies,
            trace=self.trace or None,
            verbosity=self.settings.verbosity,
        )


@dataclass(frozen=True, slots=True)
class _Redaction:
    """Which of one call's arguments are sensitive, and how their values stay out of a view.

    Shared by the two things that show a decision's values to somebody — the caller-facing
    envelope and an :class:`Explanation` — so that the two cannot disagree about what is
    hidden. Always a redaction and never a digest: neither view is bound for a sink, so
    nothing needs to correlate.

    Attributes:
        named: The arguments masked whole — marked :class:`~sentrykit.masking.Sensitive` on
            the signature, or named by a masking obligation.
        types: Each parameter's declared type, which is where a marked field *inside* a
            structured argument is found when the value never became an instance of it.
    """

    named: Mapping[str, MaskStrategyName]
    types: Mapping[str, object]

    @classmethod
    def of(cls, spec: ArgumentSpec, obligations: Sequence[str]) -> _Redaction:
        """Read what one decision has to hide off its callable and its obligations."""
        named = _ENVELOPE_MASKER.plan(
            declared=sensitive_fields(spec.model), obligations=obligations
        )
        redact: dict[str, MaskStrategyName] = dict.fromkeys(named, "redact")
        types = {name: info.annotation for name, info in spec.model.model_fields.items()}
        return cls(named=redact, types=types)

    def split(self, values: Mapping[str, object]) -> tuple[dict[str, object], tuple[str, ...]]:
        """Redact ``values``, and name every place something was hidden.

        Returns:
            The values with every sensitive one replaced, and the name or dotted path of
            each replacement.
        """
        # ``only_masked``: a value with nothing sensitive inside it is passed on as it is.
        # Neither reader is a sink, so there is no reason to render what nobody asked to hide.
        safe, nested = _ENVELOPE_MASKER.render_mapping(
            values, self.named, hints=self.types, force="redact", only_masked=True
        )
        return safe, (*(name for name in safe if name in self.named), *nested)

    def values(self, values: Mapping[str, object]) -> dict[str, object]:
        """Return ``values`` with every sensitive one replaced."""
        return self.split(values)[0]

    def rejections(self, rejected: Sequence[RejectedArgument]) -> tuple[RejectedArgument, ...]:
        """Return the rejections with what a sensitive argument's rejection discloses replaced.

        That is the offending value, and for an argument masked whole also the pattern its
        reason quotes: a pattern over a sensitive argument can embed the very value it fences
        off, which is why the audit record and a refusal body withhold it too.
        """
        shown: list[RejectedArgument] = []
        for item in rejected:
            update: dict[str, object] = {}
            if item.value is not None:
                update["value"] = self.values({item.name: item.value})[item.name]
            if item.name in self.named:
                update["reason"] = withhold_pattern(item.reason)
            shown.append(item.model_copy(update=update) if update else item)
        return tuple(shown)


@dataclass(slots=True)
class _Notes:
    """What one pass through the pipeline resolved, kept for whoever asked to see it.

    :meth:`Governor.plan` returns a :class:`Plan` or raises, and a raised refusal carries
    only what a caller may be shown. An :class:`Explanation` has to account for a refusal as
    fully as for an allow, so the pipeline writes down what it resolved as it goes. Filled
    only when :meth:`Governor.explain` hands one in: an ordinary decision passes ``None`` and
    pays for none of it.

    Attributes:
        invocation: The normalized invocation, once the resource was settled.
        decision: What Cedar said, or the synthesized deny for a request refused unread.
        constraints: The grant intersected with every contributing ceiling, once the gate
            let the call through.
        rejected: Every rejection made before the call was refused.
        budgets: The declared budgets the call met, once it had been metered, with the usage
            the counter store reported for each.
    """

    invocation: Invocation | None = None
    decision: CedarDecision | None = None
    constraints: ConstraintSet | None = None
    rejected: tuple[RejectedArgument, ...] = ()
    budgets: tuple[BudgetUse, ...] = ()


_SHAPE_RULES: Final = frozenset({"minimum", "maximum", "policy", "required", "has_default"})
"""The rules of a described constraint that state a shape and hold no value.

A bound identifies nobody, and neither does a flag or a policy id. Everything else a
constraint describes — an allow-set, a deny-set, a pattern, and any rule this list has not
been taught about — is treated as holding values, so for a sensitive argument it is hidden.
Naming the safe rules rather than the unsafe ones is what makes a rule nobody listed fall on
the hidden side."""

_EXPLANATION_LABEL_WIDTH: Final = 22
"""Column the values of :meth:`Explanation.render` start in, past the longest label."""


def _pairs(values: Mapping[str, object]) -> str:
    """Render arguments as ``name=value`` pairs on one line, or say there are none."""
    return ", ".join(f"{name}={value!r}" for name, value in values.items()) or "(none)"


@dataclass(frozen=True, slots=True)
class Explanation:
    """Why one call would be allowed or refused, and what its principal may pass.

    What :meth:`Governor.explain` returns. It describes a decision that was *made* and a call
    that was *not*: the whole pipeline ran, nothing was written to the audit trail, and the
    callable was never invoked. A refusal is reported here rather than raised, so the two
    questions a developer or an operator actually asks — "why was this refused?" and "what
    may this principal pass?" — are answered by reading one object.

    **This is a diagnostic for the people who run the system, and it must not be returned to
    a caller.** It names the determining policies, the rule behind every rejection and the
    whole constraint set whatever ``verbosity`` is configured, because that is what makes it
    useful in a terminal and in a failing test — and it is exactly what ``verbosity`` exists
    to keep from the other side of the boundary. The caller-facing account of a decision is
    the envelope.

    It is written to end up in terminals and CI logs, so the value of a sensitive argument
    never appears in it. An argument marked :class:`~sentrykit.masking.Sensitive`, a marked
    field inside a structured argument, and an argument named by a masking obligation are
    replaced wherever a value would have been shown — in :attr:`proposed`,
    :attr:`arguments`, :attr:`defaults_applied` and on each rejection — and the rules that
    enumerate such an argument's values are replaced in :attr:`constraints`. That holds
    whatever the ``redaction`` setting says: the setting governs what a caller is shown, and
    a log has no caller to trust. A value that is not sensitive is shown as it is.

    Attributes:
        allowed: Whether the call would run.
        outcome: What would happen, in the vocabulary of the audit record's ``outcome`` —
            ``allowed``, ``denied``, ``engine-error``, ``no-valid-arguments`` and the rest —
            so an explanation and the record of the same call name it identically.
        action: The action, as a Cedar uid.
        principal: Who the call was decided for, as a Cedar uid, or ``None`` when it was
            refused for having no principal at all.
        resource: The resource the call was decided against, as a Cedar uid, or ``None``
            when it was refused before one could be settled.
        determining_policies: The policies that decided the gate, by their ``@id``. Empty on
            a default deny, which means no policy matched.
        engine_errors: Cedar's own errors, when a policy failed to evaluate, and the failure
            of a budget counter store that could not be consulted. Present on an
            ``engine-error`` refusal and beside an allow that ``fail_mode="open"`` let
            through.
        proposed: The arguments as proposed, brought to the callable's declared types —
            which is what the gate and the filter were shown.
        arguments: What the callable would receive: filtered, defaulted and validated.
            ``None`` when the call is refused. A parameter absent from it is left to the
            callable's own signature default.
        narrowed: The proposed arguments whose value would not survive, whether a default
            replaced it or nothing did.
        rejected: Every argument policy refused, with the rule, the reason and the id of the
            grant or reviewed policy that carried it.
        defaults_applied: The arguments policy would fill in from the principal's defaults.
        signature_defaults: Governed parameters left to the callable's own default, after the
            constraint that governs them accepted it.
        constraints: What this principal may pass for this action, argument by argument: the
            grant intersected with every ceiling the permitting policies declare, described
            as an error payload describes it. ``None`` when the call was refused before its
            constraints were read, and empty when nothing is constrained.
        obligations: The obligations the determining policies attached.
        budgets: Each declared budget the call would be counted against, as a small mapping:
            the declaring ``policy``, the ``budget`` in words, its ``limit``, how much is
            ``used`` and how much is ``left`` in the current window, what this call would
            ``charge``, and whether that ``fits``. Read from the counter store and never
            charged to it. The amounts of a budget that sums a sensitive argument are
            replaced, and a usage the store could not report is ``None``.
        redacted: The name or dotted path of every value this explanation hid.
        error: The name of the exception a real call would raise, when refused.
        message: That exception's message, with each field error named for a validation
            failure and a sensitive argument's pattern withheld.
    """

    allowed: bool
    outcome: AuditOutcome
    action: str
    principal: str | None = None
    resource: str | None = None
    determining_policies: tuple[str, ...] = ()
    engine_errors: tuple[str, ...] = ()
    proposed: Mapping[str, object] = field(default_factory=dict)
    arguments: Mapping[str, object] | None = None
    narrowed: tuple[str, ...] = ()
    rejected: tuple[RejectedArgument, ...] = ()
    defaults_applied: Mapping[str, object] = field(default_factory=dict)
    signature_defaults: tuple[str, ...] = ()
    constraints: Mapping[str, Mapping[str, object]] | None = None
    obligations: tuple[str, ...] = ()
    redacted: tuple[str, ...] = ()
    error: str | None = None
    message: str | None = None
    budgets: tuple[Mapping[str, object], ...] = ()

    def render(self) -> str:
        """Render the explanation as a few lines of plain text.

        The form an assertion failure prints and a terminal shows: the verdict first, then
        only the sections that have something in them. It holds what the attributes hold and
        nothing else, so it is as safe to log as the object is.

        Returns:
            The text, one fact to a line, with no trailing newline.
        """
        verdict = "allowed" if self.allowed else "refused"
        if self.narrowed:
            verdict += ", narrowed"
        target = self.action if self.resource is None else f"{self.action} on {self.resource}"
        lines = [f"{verdict}: {target}"]

        def row(label: str, text: str) -> None:
            lines.append(f"  {label + ':':<{_EXPLANATION_LABEL_WIDTH}}{text}")

        row("principal", self.principal or "(none established)")
        row("outcome", self.outcome)
        if self.error is not None:
            row("refused by", f"{self.error}: {self.message}")
        row("determining policies", ", ".join(self.determining_policies) or "(none)")
        if self.engine_errors:
            row("engine errors", "; ".join(self.engine_errors))
        row("proposed", _pairs(self.proposed))
        if self.arguments is not None:
            row("arguments", _pairs(self.arguments))
        if self.narrowed:
            row("narrowed", ", ".join(self.narrowed))
        if self.rejected:
            lines.append("  rejected:")
            for item in self.rejected:
                source = item.rule if item.policy is None else f"{item.rule}, {item.policy}"
                offered = "" if item.value is None else f", proposed {item.value!r}"
                lines.append(f"    {item.name}: {item.reason} [{source}]{offered}")
        if self.defaults_applied:
            row("defaults applied", _pairs(self.defaults_applied))
        if self.signature_defaults:
            row("signature defaults", ", ".join(self.signature_defaults))
        if self.obligations:
            row("obligations", ", ".join(self.obligations))
        if self.budgets:
            lines.append("  budgets:")
            for budget in self.budgets:
                state = (
                    "usage unknown"
                    if budget.get("used") is None
                    else f"{budget['used']} used, {budget['left']} left"
                )
                verdict = "" if budget.get("fits") else ", which does not fit"
                lines.append(
                    f"    {budget['policy']}: {budget['budget']}; {state}; "
                    f"this call charges {budget['charge']}{verdict}"
                )
        if self.constraints is None:
            row("may pass", "(not resolved: refused before the constraints were read)")
        elif not self.constraints:
            row("may pass", "(anything: no argument is constrained)")
        else:
            lines.append("  may pass:")
            for name, rules in self.constraints.items():
                lines.append(f"    {name}: {_pairs(rules)}")
        if self.redacted:
            row("redacted", ", ".join(self.redacted))
        return "\n".join(lines)

    def __str__(self) -> str:
        """Return :meth:`render`, so printing an explanation prints the readable form."""
        return self.render()


def _refusal_message(error: SentrykitError, sensitive: frozenset[str]) -> str:
    """Return a refusal's message as an :class:`Explanation` may carry it.

    Two refusals need more than their own text. A validation failure says only how many
    fields failed, which is no use to somebody deciding what to fix, so each field error is
    named — by pydantic's message, or by the error's type alone where the field is sensitive,
    since a validator's message is free to quote the value it refused. And a refusal about
    one sensitive argument quotes the pattern that argument failed, which can embed the very
    value it fences off, so the pattern is withheld.

    Args:
        error: The refusal.
        sensitive: The names and dotted paths the refused call marked sensitive.

    Returns:
        The message.
    """
    text = str(error)
    if isinstance(error, ValidationFailed):
        details: list[str] = []
        for item in error.errors:
            location = item.get("loc")
            parts = list(location) if isinstance(location, tuple | list) else []
            names = [str(part) for part in parts if not isinstance(part, int)]
            prefixes = {".".join(names[: end + 1]) for end in range(len(names))}
            said = item.get("type") if prefixes & sensitive else item.get("msg")
            where = ".".join(str(part) for part in parts) or "arguments"
            details.append(f"{where}: {said}")
        return f"{text}: {'; '.join(details)}" if details else text
    if getattr(error, "name", None) in sensitive:
        withheld = withhold_pattern(text)
        # The pattern sits inside a parenthesis in one of the two messages that quote it.
        return f"{withheld})" if text.endswith(")") and withheld != text else withheld
    return text


class Governor:
    """Runs the authorization pipeline against one policy engine.

    Args:
        policy: The Cedar policy set and entity graph to decide against.
        settings: Base settings. Defaults to the process-wide configuration, resolved per
            action at decision time so a per-action override still applies.
        audit: Where decisions are recorded. ``None`` — the default — means no records are
            built at all, so a governor wired without a sink costs exactly what it did before
            the audit trail existed.
        bundle: The loaded policy bundle, when the governor was built from a
            :class:`~sentrykit.stores.base.PolicySource`. Supplies the per-policy annotation
            index obligations are read from, and the provenance the audit record carries.
            Without one, obligations stay empty and provenance is unavailable, which is
            exactly how a governor wired from raw policy text behaves.
        grants: The grant store principals were materialized from, when there is one. The
            decision path never consults it — a principal arrives already materialized, by
            way of :func:`~sentrykit.context.establish` — but the admin surface needs to
            reach the store it is governing, and holding the wiring in one object beats a
            second process-global.
        context_provider: The framework provider wired for this process, if one was.
        counters: The counter store declared budgets are charged against. Required when
            ``bundle`` declares a budget, and never defaulted: a counter kept in this process
            is one of as many as there are workers, and each would allow the budget in full.

    Raises:
        ConfigurationError: If ``bundle`` declares a budget and ``counters`` is ``None``, or
            if two policies in it declare a budget under one id.
    """

    __slots__ = (
        "_audit",
        "_bundle",
        "_counters",
        "_grants",
        "_policy",
        "_provider",
        "_settings",
    )

    def __init__(
        self,
        policy: PolicyEngine,
        settings: Settings | None = None,
        *,
        audit: AuditTrail | None = None,
        bundle: PolicyBundle | None = None,
        grants: GrantStore | None = None,
        context_provider: ContextProvider | None = None,
        counters: CounterStore | None = None,
    ) -> None:
        if bundle is not None and bundle.declares_budgets:
            # Checked where a governor is built, which is every place a policy set starts
            # deciding: the first wiring and each reload alike.
            shared = bundle.shared_budget_ids()
            if shared:
                raise ConfigurationError(
                    f"more than one policy declares a budget under @id({shared[0]!r}); a "
                    "budget is counted under its policy's id, so two under one id would be "
                    "charged to one counter"
                )
            if counters is None:
                raise ConfigurationError(
                    f"policy {bundle.budgets[0][0]!r} declares a budget and no counter store "
                    "is wired; pass install(counters=...) or set SENTRYKIT_COUNTER_STORE. "
                    "None is assumed, because a counter kept in each worker process would "
                    "allow the budget once per worker"
                )
        self._policy = policy
        self._settings = settings
        self._audit = audit
        self._bundle = bundle
        self._grants = grants
        self._provider = context_provider
        self._counters = counters

    @property
    def policy(self) -> PolicyEngine:
        """The policy engine this governor decides against."""
        return self._policy

    @property
    def audit(self) -> AuditTrail | None:
        """The audit trail this governor records to, if any."""
        return self._audit

    @property
    def bundle(self) -> PolicyBundle | None:
        """The policy bundle this governor's policies came from, if any."""
        return self._bundle

    @property
    def grants(self) -> GrantStore | None:
        """The grant store backing this governor's principals, if one was wired."""
        return self._grants

    @property
    def context_provider(self) -> ContextProvider | None:
        """The framework provider wired for this process, if one was.

        Held here for the same reason :attr:`grants` is: the decision path never touches
        it -- a principal reaches the governor already established -- but the boundary
        adapter has to find the wiring somewhere, and one object beats a second
        process-global. It is what lets ``SentrykitMiddleware(app)`` be spelled with no
        arguments once ``install(context_provider=...)`` has run.
        """
        return self._provider

    @property
    def counters(self) -> CounterStore | None:
        """The counter store declared budgets are charged against, if one was wired."""
        return self._counters

    def plan(
        self,
        spec: ArgumentSpec,
        *,
        principal: Principal,
        action: EntityRef,
        resource: EntityRef | ResourceResolver | None = None,
        proposed: Mapping[str, object] | None = None,
        environment: Mapping[str, object] | None = None,
        invocation_id: str | None = None,
        record: bool = True,
    ) -> Plan:
        """Decide an invocation without performing it.

        Runs the gate, the argument filter, default injection and validation, in that order,
        and then charges the call against every budget the permitting policies declare.

        Args:
            spec: The target callable's argument spec.
            principal: Who is acting. Resolving the ambient principal — and refusing when
                there is none — happens in the decorator, before this point.
            action: What they propose to do.
            resource: What they propose to do it to. Defaults to
                ``Resource::"<action id>"`` so that a callable which declares no resource is
                still expressible in Cedar's three-part model. A callable is handed the
                proposed arguments, brought to their declared types, and returns the
                resource *this* call is about — which is what makes "may they read order 17"
                a different question from "may they read order 3".
            proposed: The arguments as supplied.
            environment: Request environment. Merged over the ambient environment, with
                ``now`` and ``channel`` filled in when absent.
            invocation_id: Correlation id. Generated when omitted; pass one to keep an audit
                trail deterministic in tests.
            record: Whether this decision is written to the audit trail. A decision about a
                call somebody is making always is. A *probe* is not: filtering a tool
                manifest asks "would this be refused" about a call nobody has proposed, and
                recording the answer as ``allowed`` would put a call that never happened into
                the trail, indistinguishable from one that did. For the same reason a probe
                the gate refuses publishes no deny envelope: a boundary counting the
                decisions made while serving a request does not count it, and has no refusal
                of a call nobody made to report. And a probe spends nothing: a declared
                budget is read, so the answer says whether the call would fit, and is never
                charged.

        Returns:
            The decided plan.

        Raises:
            AuthzDenied: If the gate denied, or if the engine failed under
                ``fail_mode="closed"``.
            ArgumentRejected: If an argument violated its constraint under
                ``arg_handling="strict"``.
            NoValidArguments: If the caller supplied arguments, every one was rejected, and
                defaults cannot complete the call.
            DefaultUnavailable: If a required argument has neither a supplied value nor a
                default.
            ValidationFailed: If the final argument set does not satisfy the callable's
                model.
            BudgetExceeded: If a budget a permitting policy declares has no room for the
                call. Nothing was spent.
        """
        return self._decide(
            spec,
            principal=principal,
            action=action,
            resource=resource,
            proposed=proposed,
            environment=environment,
            invocation_id=invocation_id,
            record=record,
            notes=None,
        )

    def explain(
        self,
        spec: ArgumentSpec,
        *,
        principal: Principal,
        action: EntityRef,
        resource: EntityRef | ResourceResolver | None = None,
        proposed: Mapping[str, object] | None = None,
        environment: Mapping[str, object] | None = None,
        invocation_id: str | None = None,
    ) -> Explanation:
        """Say what :meth:`plan` would decide about a call, and why, without making it.

        Runs the same pipeline on the same inputs, with four differences. Nothing is
        written to the audit trail, because the call is not being made and a record of it
        would be a record of something that did not happen. The callable is never invoked.
        Nothing is charged to a budget: each one the call would be counted against is read,
        and the answer says how much is left and whether the call would fit. And a refusal
        comes back as part of the answer rather than as an exception, so asking why a call is
        refused does not itself have to be wrapped in a ``try``.

        It also leaves no trace in the ambient state a real decision writes:
        :func:`~sentrykit.envelope.last_envelope` is what it was before, and a boundary that
        is counting the decisions made while serving a request does not count this one.

        The answer is an :class:`Explanation`, which is a diagnostic for a developer or an
        operator and is not to be handed to a caller — read its own description before
        putting one anywhere a caller can reach.

        Args:
            spec: The target callable's argument spec.
            principal: Who the call would be made as.
            action: What they would propose to do.
            resource: What they would propose to do it to, on the terms :meth:`plan` takes
                it: a fixed reference, a resolver over the proposed arguments, or ``None``
                for the resource derived from the action.
            proposed: The arguments as they would be supplied.
            environment: Request environment, merged over the ambient one as for
                :meth:`plan`. A policy that reads ``context.now`` is explained against the
                clock unless one is passed here.
            invocation_id: Correlation id for the operational log lines the pipeline writes.
                Generated when omitted.

        Returns:
            The explanation, for an allow and for a refusal alike.

        Raises:
            ConfigurationError: If the question could not be decided at all — arguments that
                do not fit the signature, a resource resolver that failed. That is a fault in
                the wiring, and reporting it as a refusal would hide it.
        """
        notes = _Notes()
        plan: Plan | None = None
        refusal: SentrykitError | None = None

        def decide() -> Plan:
            # A throwaway account, installed in the copied context this runs in. The gate
            # reports a refusal to whichever recorder is ambient, and the boundary's own must
            # not hear about a call nobody made.
            record_decisions()
            return self._decide(
                spec,
                principal=principal,
                action=action,
                resource=resource,
                proposed=proposed,
                environment=environment,
                invocation_id=invocation_id,
                record=False,
                notes=notes,
            )

        try:
            # In a copy of the context, so that the envelope a decision leaves behind is left
            # in the copy. The ambient principal and environment are read through it as usual.
            plan = copy_context().run(decide)
        except (ConfigurationError, AuditUnavailable):
            raise
        except SentrykitError as exc:
            refusal = exc

        decision = notes.decision
        invocation = notes.invocation
        obligations: tuple[str, ...] = ()
        if decision is not None:
            # Both effects, where a real decision reads one. A determining set is all permits
            # or all forbids, so this is simply "what the deciding policies attached" -- and
            # a masking obligation is honored whichever way the call went.
            obligations = tuple(
                dict.fromkeys(
                    (
                        *self._obligations(decision, allowed=True),
                        *self._obligations(decision, allowed=False),
                    )
                )
            )
        redaction = _Redaction.of(spec, obligations)
        sensitive = frozenset(redaction.named) | sensitive_paths(spec.model)
        hidden: dict[str, None] = {}

        def shown(values: Mapping[str, object]) -> dict[str, object]:
            safe, paths = redaction.split(values)
            hidden.update(dict.fromkeys(paths))
            return safe

        # In reading order, so ``redacted`` names what was hidden in the order it appears.
        offered = shown(
            invocation.proposed if invocation is not None else spec.coerce(proposed or {})
        )
        arguments = shown(plan.processed) if plan is not None else None
        rejected: list[RejectedArgument] = []
        for item in plan.rejected if plan is not None else notes.rejected:
            update: dict[str, object] = {}
            if item.value is not None:
                update["value"] = shown({item.name: item.value})[item.name]
            if item.name in sensitive:
                # The sentence quotes the pattern the value failed, and a sensitive
                # argument's pattern can embed the very value it fences off.
                update["reason"] = withhold_pattern(item.reason)
            rejected.append(item.model_copy(update=update) if update else item)
        defaults_applied = shown(plan.defaults_applied) if plan is not None else {}
        budgets: list[dict[str, object]] = []
        for use in plan.budgets if plan is not None else notes.budgets:
            # A budget that sums a sensitive argument holds that argument's values: what
            # this call would add is one, and the usage is a sum of others.
            masked = use.budget.of is not None and use.budget.of in sensitive
            if masked:
                hidden.setdefault(str(use.budget.of))
            left = use.remaining
            budgets.append(
                {
                    "policy": use.policy,
                    "budget": use.budget.describe(),
                    "limit": decimal_text(use.budget.limit),
                    "used": (
                        None if use.used is None else REDACTED if masked else decimal_text(use.used)
                    ),
                    "left": None if left is None else REDACTED if masked else decimal_text(left),
                    "charge": REDACTED if masked else decimal_text(use.amount),
                    "fits": use.fits,
                }
            )
        constraints: dict[str, dict[str, object]] | None = None
        if notes.constraints is not None:
            constraints = {
                name: {
                    rule: (value if name not in sensitive or rule in _SHAPE_RULES else REDACTED)
                    for rule, value in constraint.describe().items()
                }
                for name, constraint in notes.constraints.arguments.items()
            }

        return Explanation(
            allowed=plan is not None,
            outcome="allowed" if refusal is None else _refusal_outcome(refusal),
            action=str(action),
            principal=str(principal.uid),
            resource=str(invocation.resource) if invocation is not None else None,
            determining_policies=decision.determining_policies if decision is not None else (),
            engine_errors=decision.errors if decision is not None else (),
            proposed=offered,
            arguments=arguments,
            narrowed=plan.narrowing()[0] if plan is not None else (),
            rejected=tuple(rejected),
            defaults_applied=defaults_applied,
            signature_defaults=plan.signature_defaults if plan is not None else (),
            constraints=constraints,
            obligations=obligations,
            redacted=tuple(hidden),
            error=type(refusal).__name__ if refusal is not None else None,
            message=_refusal_message(refusal, sensitive) if refusal is not None else None,
            budgets=tuple(budgets),
        )

    def _decide(
        self,
        spec: ArgumentSpec,
        *,
        principal: Principal,
        action: EntityRef,
        resource: EntityRef | ResourceResolver | None,
        proposed: Mapping[str, object] | None,
        environment: Mapping[str, object] | None,
        invocation_id: str | None,
        record: bool,
        notes: _Notes | None,
    ) -> Plan:
        """Run the pipeline once. The body of :meth:`plan`, which documents it.

        Separate from :meth:`plan` only so that :meth:`explain` can run the very same code
        and be handed what it resolved along the way.

        Args:
            spec: As for :meth:`plan`.
            principal: As for :meth:`plan`.
            action: As for :meth:`plan`.
            resource: As for :meth:`plan`.
            proposed: As for :meth:`plan`.
            environment: As for :meth:`plan`.
            invocation_id: As for :meth:`plan`.
            record: As for :meth:`plan`.
            notes: Where to write down what was resolved, or ``None`` to keep none of it.

        Returns:
            The decided plan.
        """
        # A new decision begins, so nothing an earlier one left behind may be read as this
        # one's. Most refusals raise without recording an envelope of their own.
        set_last_envelope(None)
        settings = apply_overrides(self._settings or get_settings(), action.id)
        invocation_id = invocation_id or uuid4().hex
        # Coerced before the gate as well as before the filter. An argument-aware ``forbid``
        # is a rule about a value too, and one that compared the caller's spelling would be
        # defeated by the same ``"5"`` that defeats a deny-set.
        proposed_arguments = spec.coerce(proposed or {})
        resource = _resolved(resource, action, proposed_arguments)
        env = merge_environment(current_environment(), environment, proposed=proposed_arguments)

        context = {
            "invocation_id": invocation_id,
            "action": str(action),
            "resource": str(resource),
            "principal": str(principal.uid),
        }

        # Built before the gate rather than alongside the returned plan, because a refusal has
        # to be as auditable as an allow and the record describes an *attempted* invocation
        # either way.
        invocation = Invocation(
            id=invocation_id,
            principal=principal,
            action=action,
            resource=resource,
            proposed=proposed_arguments,
            environment=env,
            callable_name=spec.name,
        )
        if notes is not None:
            notes.invocation = invocation

        try:
            decision = self._policy.evaluate(
                CedarRequest(
                    principal=principal.uid,
                    action=action,
                    resource=resource,
                    context=env,
                    # The principal snapshot is a per-request delta so a concurrent decision
                    # for a different principal never sees it.
                    entities=(
                        Entity(principal.uid, principal.attributes, principal.all_parents()),
                    ),
                    correlation_id=invocation_id,
                )
            )
        except (ReservedKey, UnrepresentableValue) as exc:
            # Refused before Cedar is consulted, so there is no Cedar verdict to report and
            # nothing for ``fail_mode`` to arbitrate: the request is forged or unreadable,
            # not the policy set broken, and fail-open exists to tolerate operator error
            # rather than caller input. The synthesized decision exists only so the refusal
            # is as auditable as any other -- a clean deny with no determining policy, which
            # is what a default deny already looks like.
            if isinstance(exc, ReservedKey):
                _LOGGER.error(
                    "Supplied data spelled a reserved Cedar key; refusing the request",
                    extra={**context, "reserved_key": exc.key, "path": exc.path},
                )
            else:
                _LOGGER.warning(
                    "Supplied data has no form Cedar can read; refusing the request",
                    extra={**context, "path": exc.path, "reason": exc.reason},
                )
            exc.verbosity = settings.verbosity
            refused = CedarDecision(
                allowed=False,
                decision="deny",
                correlation_id=invocation_id,
                policy_set_hash=self._policy.policy_set_hash,
            )
            if notes is not None:
                notes.decision = refused
            if record:
                self._audit_refusal(invocation, refused, spec, exc, settings)
            raise

        if notes is not None:
            notes.decision = decision
        rejected: tuple[RejectedArgument, ...] = ()
        met: tuple[BudgetUse, ...] = ()
        try:
            self._gate(
                decision, settings, action, resource, principal, context, env, publish=record
            )

            obligations = self._obligations(decision, allowed=True)
            granted = principal.constraints_for(action)
            ceilings = self._ceilings(decision)
            # Two views of the same layering, each doing what it is good at. Filtering runs
            # layer by layer so every rejection keeps the id of the grant or the reviewed
            # policy that produced it. ``constraints`` is the intersection, and it is what
            # decides defaults, required arguments and the "here is what you may pass" half
            # of an error -- questions that need the combined answer rather than a trail.
            constraints = granted
            for ceiling in ceilings:
                constraints = constraints.intersected_with(ceiling)
            if notes is not None:
                notes.constraints = constraints

            kept, rejected = granted.filter(proposed_arguments)
            for ceiling in ceilings:
                kept, narrowed = ceiling.filter(kept)
                rejected += narrowed
            if rejected:
                self._report_rejections(rejected, settings, context)

            if proposed_arguments and not kept:
                # Every argument the caller asked for was refused. Completing the call from
                # defaults would answer a question they did not ask, so refuse instead.
                _LOGGER.info(
                    "Every proposed argument was rejected",
                    extra={**context, "arguments": sorted(proposed_arguments)},
                )
                raise NoValidArguments(
                    allowed=constraints.describe(),
                    rejected=[item.as_detail() for item in rejected],
                )

            # ``accept_unlisted`` is what makes ``accepts_var_keyword`` mean something. A
            # callable declaring ``**kwargs`` accepts names its signature does not list, so a
            # default for one of them is deliverable -- and without this the constraint on
            # such a name was a pure reject-everything rule: the proposal was filtered, the
            # default was skipped for not being a parameter, and the call died with nothing
            # left to run on.
            arguments, defaults_applied, withheld = constraints.inject_defaults(
                kept, spec.parameters, accept_unlisted=spec.accepts_var_keyword
            )
            if withheld:
                # Reported alongside the caller's own rejections so the envelope and the
                # audit record show why an argument has no value -- but deliberately not
                # routed through ``_report_rejections``: ``arg_handling`` arbitrates what
                # happens to the *caller's proposal*, and an unusable default is not theirs.
                rejected += withheld

            missing = self._missing_arguments(spec, constraints, arguments)
            if missing:
                unknown = sorted(
                    name
                    for name in missing
                    if name not in spec.parameters and not spec.accepts_var_keyword
                )
                if unknown:
                    # The operator's actual mistake, which the refusal alone does not name: a
                    # grant or a reviewed ceiling requires an argument this callable has no
                    # parameter for. One transposed character -- ``limti`` for ``limit`` --
                    # refuses every call to the action, and the error names an argument that
                    # cannot exist. The refusal stands; the reason is now on the record.
                    _LOGGER.error(
                        "A required constraint names an argument the callable does not accept",
                        extra={**context, "arguments": unknown, "callable": spec.name},
                    )
                _LOGGER.info(
                    "Required argument has no value and no default",
                    extra={**context, "arguments": list(missing)},
                )
                raise DefaultUnavailable(missing[0])

            # The slot nobody filled. Everything above decides what sentrykit *passes*; what
            # Python does with a parameter it was passed nothing for is fill it from the
            # signature -- a value no constraint had ever seen. A policy default answers to
            # the constraint that governs it; this applies the same rule
            # to a default from the other source. Last, so a call that some other rule
            # already refuses keeps the error it has always raised.
            signature_defaults = self._check_signature_defaults(
                spec, constraints, ceilings, arguments, context
            )

            processed = spec.validate(arguments)
            self._hold_validated(processed, (granted, *ceilings), context)

            # Last, and only where a permitting policy declares a budget. Everything above
            # has allowed the call and settled the values it will run on, so what is counted
            # is what will happen -- and a call some other rule refuses has spent nothing.
            declared = self._budgets(decision)
            if declared:
                met = self._metered(declared, invocation, spec, processed, context)
                try:
                    met = self._counted(met, invocation, charge=record)
                except Exception as failure:
                    # Deliberately broad: a counter store is third-party code, and whatever
                    # it raises means the same thing here -- the budget could not be
                    # consulted. That is an engine failure beside a permit, which is what
                    # ``fail_mode`` arbitrates.
                    decision = self._counter_failure(decision, failure, settings, context)
                    if notes is not None:
                        notes.decision = decision
                    if settings.fail_mode == "closed":
                        self._refuse(
                            decision,
                            settings,
                            action,
                            resource,
                            principal,
                            env,
                            invocation_id=invocation_id,
                            reason=(
                                "The budget counter store failed; refused under fail_mode=closed"
                            ),
                            engine_errors=list(decision.errors),
                            publish=record,
                        )
                    if record:
                        met = tuple(replace(use, status="not-charged") for use in met)
                if notes is not None:
                    notes.budgets = met
                exhausted = tuple(use for use in met if use.status == "exhausted")
                if exhausted:
                    _LOGGER.info(
                        "A declared budget has no room for the call",
                        extra={**context, "policies": [use.policy for use in exhausted]},
                    )
                    raise BudgetExceeded(
                        str(action),
                        str(resource),
                        _retry_after(exhausted, _moment(invocation)),
                        [_budget_detail(use) for use in exhausted],
                    )
        except SentrykitError as exc:
            exc.verbosity = settings.verbosity
            if settings.redaction:
                # The refusal is rendered by a boundary that has never seen the callable, so
                # the error carries what must not be shown. Computed only here, on a refusal.
                exc.sensitive = sensitive_paths(spec.model)
            if notes is not None:
                notes.rejected = rejected
            if record:
                self._audit_refusal(
                    invocation,
                    decision,
                    spec,
                    exc,
                    settings,
                    rejected=rejected,
                    # The budgets with no room, on the refusal they caused and on no other.
                    budgets=(
                        tuple(use for use in met if use.status == "exhausted")
                        if isinstance(exc, BudgetExceeded)
                        else ()
                    ),
                )
            raise

        trace: dict[str, object] = {}
        if settings.verbosity == "debug":
            trace = {
                **decision.as_trace(),
                "invocation_id": invocation_id,
                "channel": env.get("channel", "internal"),
                "settings": settings.model_dump(),
            }

        _LOGGER.debug(
            "Authorized invocation",
            extra={
                **context,
                "decision": decision.decision,
                "arguments": sorted(processed),
                "defaulted": sorted(defaults_applied),
                "rejected": [item.name for item in rejected],
            },
        )

        plan = Plan(
            invocation=invocation,
            decision=decision,
            settings=settings,
            spec=spec,
            processed=processed,
            rejected=rejected,
            defaults_applied=defaults_applied,
            signature_defaults=signature_defaults,
            obligations=obligations,
            trace=trace,
            probe=not record,
            budgets=met,
        )
        if record:
            # After the charge, deliberately. If the record cannot be written and the trail
            # is strict, the call is refused and the budget stays spent: there is no refund,
            # and counting a call that did not happen is the safe way to be wrong.
            self._audit_decision(plan)
        return plan

    def _gate(
        self,
        decision: CedarDecision,
        settings: Settings,
        action: EntityRef,
        resource: EntityRef,
        principal: Principal,
        context: Mapping[str, str],
        environment: Mapping[str, object],
        *,
        publish: bool = True,
    ) -> None:
        """Apply the coarse Cedar gate, refusing unless the call may proceed.

        Separates the two ways a call fails to be authorized. An *engine failure* — a Cedar
        error, or ``no-decision`` — is a bug in the policy set and is logged at ``ERROR``;
        ``fail_mode`` decides whether it also refuses. A plain *policy denial* is normal
        operation, logged at ``INFO``, and refuses under either fail mode.

        What ``fail_mode="open"`` tolerates is an error **beside** a permit, never one in
        place of a permit. Cedar skips a policy that fails to evaluate and still answers, so
        there are three failed outcomes and only one of them proceeds:

        * ``Allow`` with errors — a permit matched cleanly and something else, typically a
          ``forbid``, failed. Fail-open proceeds; fail-closed refuses.
        * ``Deny`` with errors — no permit matched cleanly. Refused under either mode. The
          failed policy may have been the permit, but an authorization that exists only
          because its condition could not be evaluated is not one, and a policy that reads
          an argument fails on a type the *caller* chooses.
        * ``NoDecision`` — the request itself could not be decided. Refused under either
          mode, for the same reason: nothing permitted the call.

        So fail-open can decline to treat a diagnostic as a refusal, and it cannot invent a
        permit.

        It has one further exception, and it lives here rather than at wiring time because
        ``fail_mode`` is overridable per action on every call. A ceiling binds through the
        permit that declares it, so a declared ceiling whose permit failed to evaluate does
        not apply — the call would proceed on some other permit without the bound, at
        exactly the moment the engine is least trustworthy. A governor over a bundle that
        declares any ceiling therefore refuses an engine failure under either fail mode.
        A budget binds the same way and gets the same answer: one whose permit failed to
        evaluate would not be charged while the call went ahead on another permit.

        Args:
            decision: What Cedar returned.
            settings: The effective settings for this action.
            action: The action being authorized.
            resource: The resource it was authorized against.
            principal: Who is acting.
            context: Pre-built log context.
            environment: The merged Cedar request context, for the debug trace.
            publish: Whether a refusal leaves a deny envelope behind for a boundary to
                render. False for a probe, which is a question and not a call.

        Raises:
            AuthzDenied: If the gate denied; if the engine failed under
                ``fail_mode="closed"``; or if it failed and Cedar did not answer ``Allow``.
        """
        if decision.failed:
            _LOGGER.error(
                "Cedar evaluation failed",
                extra={
                    **context,
                    "decision": decision.decision,
                    "engine_errors": list(decision.errors),
                    "fail_mode": settings.fail_mode,
                },
            )
            declares_ceilings = self._bundle is not None and self._bundle.declares_ceilings
            declares_budgets = self._bundle is not None and self._bundle.declares_budgets
            if not decision.allowed:
                reason = "Authorization engine failed and no policy permitted the call"
            elif declares_ceilings:
                reason = (
                    "Authorization engine failed and the policy set declares argument "
                    "ceilings, which a failed decision cannot resolve"
                )
            elif declares_budgets:
                reason = (
                    "Authorization engine failed and the policy set declares budgets, "
                    "which a failed decision cannot resolve"
                )
            elif settings.fail_mode == "closed":
                reason = "Authorization engine failed; refused under fail_mode=closed"
            else:
                # fail_mode="open", and Cedar allowed the call: a permit matched cleanly and
                # the failure sat beside it. Proceed, with the errors kept in the debug trace
                # and on the audit record.
                return
            self._refuse(
                decision,
                settings,
                action,
                resource,
                principal,
                environment,
                invocation_id=context["invocation_id"],
                reason=reason,
                engine_errors=list(decision.errors),
                publish=publish,
            )

        if decision.allowed:
            return

        _LOGGER.info(
            "Authorization denied",
            extra={
                **context,
                "decision": decision.decision,
                "determining_policies": list(decision.determining_policies),
            },
        )
        self._refuse(
            decision,
            settings,
            action,
            resource,
            principal,
            environment,
            invocation_id=context["invocation_id"],
            reason=(
                "Denied by an explicit forbid policy"
                if decision.determining_policies
                else "No policy permits this action"
            ),
            engine_errors=None,
            publish=publish,
        )

    @staticmethod
    def _refuse(
        decision: CedarDecision,
        settings: Settings,
        action: EntityRef,
        resource: EntityRef,
        principal: Principal,
        environment: Mapping[str, object],
        *,
        invocation_id: str,
        reason: str,
        engine_errors: list[str] | None,
        publish: bool = True,
    ) -> NoReturn:
        """Record the deny envelope and raise.

        The envelope is recorded even though nothing is returned to the caller: a framework
        provider rendering the 403 reads it from :func:`~sentrykit.envelope.last_envelope`,
        so a denial is as reportable as an allow.

        A probe is the exception. Nobody made the call it asks about, so there is no 403 to
        render, and recording an envelope would have the boundary's
        :class:`~sentrykit.envelope.EnvelopeRecorder` count a decision about a call that did
        not happen — once for every tool a manifest hides.

        Args:
            decision: What Cedar returned.
            settings: The effective settings for this action.
            action: The action that was refused.
            resource: The resource it was refused against.
            principal: Who was acting.
            environment: The merged Cedar request context, for the debug trace.
            invocation_id: Correlation id, so the deny trace joins the operational logs.
            reason: One-sentence explanation for the envelope.
            engine_errors: Cedar errors when this refusal came from an engine failure, and
                ``None`` when it is an ordinary policy denial.
            publish: Whether to record the deny envelope. False for a probe.

        Raises:
            AuthzDenied: Always.
        """
        if publish:
            trace: dict[str, object] | None = None
            if settings.verbosity == "debug":
                trace = {
                    **decision.as_trace(),
                    "invocation_id": invocation_id,
                    "channel": environment.get("channel", "internal"),
                    "settings": settings.model_dump(),
                }
            set_last_envelope(
                build_envelope(
                    decision="deny",
                    action=str(action),
                    resource=str(resource),
                    principal=str(principal.uid),
                    processed={},
                    rejected=(),
                    defaults_applied={},
                    reason=reason,
                    determining_policies=decision.determining_policies,
                    trace=trace,
                    verbosity=settings.verbosity,
                )
            )
        raise AuthzDenied(
            str(action),
            str(resource),
            list(decision.determining_policies),
            engine_errors=engine_errors,
        )

    @staticmethod
    def _report_rejections(
        rejected: tuple[RejectedArgument, ...],
        settings: Settings,
        context: Mapping[str, str],
    ) -> None:
        """Log, and under ``strict`` handling raise on, the arguments policy refused.

        Only names, rules and reasons are logged. The offending *value* is exactly the kind
        of caller-supplied data the logging standards keep out of the operational channel.

        Args:
            rejected: The rejections the constraint set produced. Never empty.
            settings: The effective settings for this action.
            context: Pre-built log context.

        Raises:
            ArgumentRejected: If ``arg_handling`` is ``strict``.
        """
        if settings.arg_handling == "strict":
            first = rejected[0]
            _LOGGER.info(
                "Argument rejected under strict handling",
                extra={**context, "argument": first.name, "rule": first.rule},
            )
            raise ArgumentRejected(first.name, first.reason, first.policy)
        for item in rejected:
            _LOGGER.warning(
                "Argument dropped by policy",
                extra={
                    **context,
                    "argument": item.name,
                    "rule": item.rule,
                    "reason": item.reason,
                    "policy": item.policy,
                },
            )

    @staticmethod
    def _hold_validated(
        processed: Mapping[str, object],
        layers: Sequence[ConstraintSet],
        context: Mapping[str, object],
    ) -> None:
        """Hold the validated arguments to the rules, immediately before they are handed over.

        The property the whole pipeline exists for is that the callable never receives a
        governed value its constraint refuses. Everything upstream establishes that about
        the values it was looking at; this states it about the ones that are about to be
        passed, which is the only place it can be stated outright. The proposal was coerced
        before it was filtered, so for an ordinary signature the two are the same values and
        nothing here fires. It fires when they are not: a validator that is not idempotent
        changed a value on its second pass, or a policy default — checked as the grant wrote
        it — validated into something its own rule refuses.

        A refusal rather than a second round of narrowing, under either ``arg_handling``.
        Narrowing refines what a caller proposed; a value that became unacceptable only on
        the way to the callable is nobody's proposal, and re-filtering it would mean
        validating again, which is the step that just moved it.

        Layer by layer, like the filter, so the refusal names the grant or the reviewed
        policy whose rule it is.

        Args:
            processed: The validated arguments, as they will be passed.
            layers: The principal's grant and each contributing ceiling.
            context: Log context for the operational channel.

        Raises:
            ArgumentRejected: If a validated value does not satisfy a rule that governs it.
        """
        for layer in layers:
            for name, constraint in layer.arguments.items():
                if name not in processed:
                    continue
                rejection = constraint.check(name, processed[name])
                if rejection is not None:
                    _LOGGER.error(
                        "A validated argument does not satisfy its constraint; refusing",
                        extra={**context, "argument": name, "rule": rejection.rule},
                    )
                    raise ArgumentRejected(name, rejection.reason, rejection.policy)

    @staticmethod
    def _check_signature_defaults(
        spec: ArgumentSpec,
        constraints: ConstraintSet,
        ceilings: Sequence[ConstraintSet],
        arguments: Mapping[str, object],
        context: Mapping[str, object],
    ) -> tuple[str, ...]:
        """Hold the callable's own default to the constraint that governs its parameter.

        Runs on the gap the rest of the pipeline leaves: a parameter with a constraint, no
        surviving caller value and no policy default. ``arguments`` has no entry for it, so
        :meth:`ArgumentSpec.validate` and :meth:`ArgumentSpec.split` both omit it and Python
        fills the slot from the signature. That value had never been checked, which is how a
        declared bound could be exceeded — and exceeded *upward*, since a caller asking for
        more than a ceiling allows got the signature's number instead of the ceiling's.

        Nothing here changes ``arguments``. A default that satisfies its constraint is
        reported and left to Python exactly as before, so a correct deployment runs
        identically; one that does not is refused.

        Ceilings are checked first and separately, because the two sources mean different
        things to whoever has to act on the refusal. A ceiling lives in reviewed,
        version-controlled policy text, so a conflict with the signature is a disagreement
        between an operator's policy file and their own code, it affects every caller of the
        action equally, and it is worth saying so in those terms. A grant is per-principal
        mutable data, so the same conflict there is ordinary authorization.

        Args:
            spec: The target callable's argument spec, read for its signature defaults.
            constraints: The resolved grant-intersect-ceiling set.
            ceilings: The ceilings on their own, for the provenance distinction above.
            arguments: The completed argument mapping, after defaults were injected.
            context: Log context for the operational channel.

        Returns:
            The governed parameters whose signature default was checked and accepted.

        Raises:
            SignatureDefaultRejected: If a governed parameter's only available value is one
                the constraint refuses.
        """
        gaps = {
            name: parameter.default
            for name, constraint in constraints.arguments.items()
            if name not in arguments
            # ``bool(constraint)`` is not the test: an empty constraint governs nothing, but
            # ``arguments`` is keyed by name and a name present here with no rules cannot
            # refuse anything either, so ``check`` returning ``None`` covers both.
            and (parameter := spec.signature.parameters.get(name)) is not None
            and parameter.default is not inspect.Parameter.empty
        }
        if not gaps:
            return ()

        for ceiling in ceilings:
            for name, default in gaps.items():
                declared = ceiling.arguments.get(name)
                if declared is None:
                    continue
                rejection = declared.check(name, default)
                if rejection is not None:
                    _LOGGER.error(
                        "A declared ceiling and the callable's own default disagree",
                        extra={**context, "argument": name, "rule": rejection.rule},
                    )
                    raise SignatureDefaultRejected(
                        name, rejection.reason, declared.policy, declared=True
                    )

        accepted: list[str] = []
        for name, default in gaps.items():
            constraint = constraints.arguments[name]
            rejection = constraint.check(name, default)
            if rejection is None:
                accepted.append(name)
                continue
            _LOGGER.info(
                "No value remains for a governed argument",
                extra={**context, "argument": name, "rule": rejection.rule},
            )
            raise SignatureDefaultRejected(name, rejection.reason, constraint.policy)
        return tuple(accepted)

    @staticmethod
    def _missing_arguments(
        spec: ArgumentSpec,
        constraints: ConstraintSet,
        arguments: Mapping[str, object],
    ) -> tuple[str, ...]:
        """Name the arguments that still have no value once defaults have been injected.

        Two sources, because they mean different things: ``spec.required`` is what *Python*
        cannot call without, and ``ConstraintSet.missing_required`` is what *policy* insists
        on. Either one unsatisfied is a :class:`~sentrykit.errors.DefaultUnavailable`.

        Args:
            spec: The target callable's argument spec.
            constraints: The principal's constraints for this action.
            arguments: The completed argument mapping.

        Returns:
            The missing names, ordered by the callable's declaration order so the error
            names the first hole a reader would notice.
        """
        missing = {name for name in spec.required if name not in arguments}
        # Deliberately NOT filtered by the signature, unlike ``inject_defaults``. That filter
        # exists so a stale grant cannot make a call fail with an unexpected keyword
        # argument, which is a different concern: a ``required`` rule naming a parameter the
        # callable does not accept can never be satisfied, and refusing is the fail-closed
        # answer. Dropping it would mean an operator's rule silently did not apply -- the
        # same class of fault as a governed argument falling through to its signature
        # default. What the operator needs is a diagnosis, which is below, not leniency.
        missing.update(constraints.missing_required(arguments))
        if not missing:
            return ()
        ordered = [name for name in spec.parameters if name in missing]
        ordered.extend(sorted(name for name in missing if name not in spec.parameters))
        return tuple(ordered)

    # --- audit ---------------------------------------------------------------------------
    #
    # The whole reach of the audit trail into the decision pipeline is these methods plus the
    # calls that reach them. They are no-ops unless a trail was wired, so a bare
    # ``Governor(policy_engine)`` takes exactly the path it would without auditing at all,
    # allocating nothing and touching no masking code.
    #
    # What a host chose to record -- ``audit_scope``, ``audit_detail`` -- is handed to the
    # trail with the facts and decided there. Nothing in the pipeline asks whether a decision
    # will be written. ``audit_completion`` is the one setting read here, by ``invoke`` and
    # ``ainvoke``, because it decides whether the callable is timed and wrapped at all.

    def _ceilings(self, decision: CedarDecision) -> tuple[ConstraintSet, ...]:
        """The argument ceilings declared by the policies that permitted this call.

        Empty for a governor wired without a bundle — a bare
        :class:`~sentrykit.cedar.PolicyEngine` carries policy text but not the annotation
        index a ceiling is read out of.

        Args:
            decision: The Cedar decision, whose determining policies name the declarants.

        Returns:
            One set per contributing policy, in the order Cedar reported them.
        """
        if self._bundle is None:
            return ()
        return self._bundle.ceilings_for(
            decision.determining_policies, cedar_ids=decision.determining_ids or None
        )

    def _budgets(self, decision: CedarDecision) -> tuple[tuple[str, Budget], ...]:
        """The budgets declared by the policies that permitted this call.

        Empty for a governor wired without a bundle, for the reason :meth:`_ceilings` is: a
        bare :class:`~sentrykit.cedar.PolicyEngine` carries policy text and not the
        annotation index a budget is read out of.

        Args:
            decision: The Cedar decision, whose determining policies name the declarants.

        Returns:
            One ``(policy id, budget)`` pair per contributing policy, in the order Cedar
            reported them.
        """
        if self._bundle is None:
            return ()
        return self._bundle.budgets_for(
            decision.determining_policies, cedar_ids=decision.determining_ids or None
        )

    @staticmethod
    def _metered(
        declared: Sequence[tuple[str, Budget]],
        invocation: Invocation,
        spec: ArgumentSpec,
        processed: Mapping[str, object],
        context: Mapping[str, object],
    ) -> tuple[BudgetUse, ...]:
        """Work out what one call would spend against each budget that applies to it.

        A budget that counts calls is charged one. A budget that sums an argument is charged
        the value the callable is about to receive for it: the decided value where sentrykit
        passes one, and the callable's own signature default where it passes none and Python
        will fill the slot. Nothing is read from the proposal, so a value that was rejected
        and replaced is never the one counted.

        Args:
            declared: The budgets the permitting policies declare, by policy id.
            invocation: The invocation, read for the moment it is decided at.
            spec: The target callable's argument spec, read for its signature defaults.
            processed: The validated arguments, as they will be passed.
            context: Log context for the operational channel.

        Returns:
            One entry per budget, with its window and amount settled and nothing read from
            the counter store yet.

        Raises:
            ArgumentRejected: If a metered argument has no value the call will run on, or a
                value that is not a finite number of zero or more. A call that cannot be
                counted is not let through uncounted, and a negative amount would add room.
        """
        now = _moment(invocation)
        uses: list[BudgetUse] = []
        for policy_id, budget in declared:
            value: object = None
            amount = Decimal(1)
            if budget.of is not None:
                value = _received(spec, processed, budget.of)
                metered = None if value is _UNSET else amount_of(value)
                if metered is None:
                    if budget.of not in spec.parameters and not spec.accepts_var_keyword:
                        # The operator's mistake, which the refusal alone does not name: the
                        # budget sums an argument this callable has no parameter for, so
                        # every call the policy permits is refused.
                        _LOGGER.error(
                            "A budget meters an argument the callable does not accept",
                            extra={
                                **context,
                                "argument": budget.of,
                                "callable": spec.name,
                                "policy": policy_id,
                            },
                        )
                    _LOGGER.info(
                        "A metered argument cannot be counted against its budget",
                        extra={**context, "argument": budget.of, "policy": policy_id},
                    )
                    raise ArgumentRejected(
                        budget.of,
                        (
                            "a budget meters this argument and the call has no value for it"
                            if value is _UNSET
                            else "a budget meters this argument, so it must be a finite "
                            "number that is not negative"
                        ),
                        policy_id,
                    )
                amount = metered
            uses.append(
                BudgetUse(
                    policy=policy_id,
                    budget=budget,
                    window_start=budget.window_start(now),
                    amount=amount,
                    value=value,
                )
            )
        return tuple(uses)

    def _counted(
        self, met: Sequence[BudgetUse], invocation: Invocation, *, charge: bool
    ) -> tuple[BudgetUse, ...]:
        """Put one call's budgets to the counter store: charge them, or only read them.

        A call that is being made is charged, all of its budgets in one atomic step, so that
        either every one is spent or none is. A probe and an explanation only read, and are
        answered from the usage as it stands.

        Args:
            met: The budgets the call meets, with their amounts settled.
            invocation: The invocation, read for the principal and the moment.
            charge: Whether to spend. False for a probe.

        Returns:
            The same budgets with what the store reported: ``charged`` with the usage after
            the call, or ``available`` or ``exhausted`` with the usage as it stood.

        Raises:
            Exception: Whatever the counter store raised, or a complaint about an answer of
                the wrong shape. The caller treats either as an engine failure.
        """
        counters = self._counters
        if counters is None:  # pragma: no cover - refused when the governor was built
            raise ConfigurationError("a budget is declared and no counter store is wired")
        principal = str(invocation.principal.uid)
        lines = [use.charge(principal) for use in met]
        refused = False
        if charge:
            result = counters.charge(lines, now=_moment(invocation))
            reported = _usage(result.usage, len(lines))
            if result.charged:
                return tuple(
                    replace(use, status="charged", used=used)
                    for use, used in zip(met, reported, strict=True)
                )
            refused = True
        else:
            reported = _usage(counters.usage(lines), len(lines))
        counted = tuple(
            replace(
                use,
                used=used,
                status="available" if spend(used, use.amount) <= use.budget.limit else "exhausted",
            )
            for use, used in zip(met, reported, strict=True)
        )
        if refused and not any(use.status == "exhausted" for use in counted):
            # The store said no and its figures do not say why. Its verdict is the one that
            # was made atomically, so it stands: nothing was spent and the call is refused.
            counted = tuple(replace(use, status="exhausted") for use in counted)
        return counted

    def _counter_failure(
        self,
        decision: CedarDecision,
        failure: Exception,
        settings: Settings,
        context: Mapping[str, object],
    ) -> CedarDecision:
        """Report a counter store that could not be consulted, and put it on the decision.

        The failure joins the decision's errors, which is where an engine failure beside a
        permit already lives: it reaches the audit record, the debug trace and an
        explanation by the path a failed policy does.

        The exception's type is recorded and its message is not. A message is the store's to
        word, and it is free to quote what it was asked to count.

        Args:
            decision: What Cedar returned.
            failure: What the counter store raised.
            settings: The effective settings for this action.
            context: Log context for the operational channel.

        Returns:
            The decision, with the failure among its errors.
        """
        store = getattr(self._counters, "name", "unknown")
        _LOGGER.error(
            "The budget counter store failed",
            extra={
                **context,
                "store": store,
                "error": type(failure).__name__,
                "fail_mode": settings.fail_mode,
            },
        )
        return replace(
            decision,
            errors=(
                *decision.errors,
                f"budget counter store {store!r} failed: {type(failure).__name__}",
            ),
        )

    def _obligations(self, decision: CedarDecision, *, allowed: bool) -> tuple[str, ...]:
        """Read the obligations the determining policies attached to this decision.

        Obligations live in an ``@obligations`` annotation, which Cedar exposes only through
        the policy *text*. The bundle owns that index, so a governor wired from raw policy
        text — with no bundle — reports no obligations.

        Args:
            decision: What Cedar returned.
            allowed: Whether the call is proceeding, which selects the determining permit
                policies rather than the determining forbids.

        Returns:
            The obligations, or empty when no bundle is wired.
        """
        if self._bundle is None:
            return ()
        return self._bundle.obligations_for(
            decision.determining_policies,
            allowed=allowed,
            cedar_ids=decision.determining_ids or None,
        )

    def _declared_sensitive(self, spec: ArgumentSpec) -> dict[str, MaskStrategyName | None]:
        """Read the ``Sensitive`` markers off the protected callable's signature.

        Computed only when a trail is wired: introspecting the argument model costs more than
        the decision does, and an unaudited governor has no use for the answer.
        """
        return sensitive_fields(spec.model)

    @staticmethod
    def _argument_types(spec: ArgumentSpec) -> dict[str, object]:
        """Each parameter's declared type, so a record can mask inside a structured argument.

        A ``Sensitive`` marker on a field *of* a model is read off the instance wherever one
        exists; this is for the value that never became one.
        """
        return {name: info.annotation for name, info in spec.model.model_fields.items()}

    def _audit_decision(self, plan: Plan) -> None:
        """Record a decision that permitted the call.

        A sink failure propagates here. That is the point: under ``fail_mode="closed"`` an
        action whose authorization cannot be proven must not happen, so the
        :class:`~sentrykit.errors.AuditUnavailable` refuses the call before the side effect
        rather than after it.

        That holds for a decision the trail writes. One the action's ``audit_scope`` leaves
        out never reaches the sink, so a sink that is down cannot refuse it.
        """
        trail = self._audit
        if trail is None or not trail.enabled:
            return
        trail.record(
            build_facts(
                invocation=plan.invocation,
                decision=plan.decision,
                outcome="allowed",
                allowed=True,
                processed=plan.processed,
                rejected=plan.rejected,
                defaults_applied=plan.defaults_applied,
                signature_defaults=plan.signature_defaults,
                obligations=plan.obligations,
                declared_sensitive=self._declared_sensitive(plan.spec),
                argument_types=self._argument_types(plan.spec),
                scope=plan.settings.audit_scope,
                detail=plan.settings.audit_detail,
                budgets=plan.budgets,
            )
        )

    def _audit_refusal(
        self,
        invocation: Invocation,
        decision: CedarDecision,
        spec: ArgumentSpec,
        error: SentrykitError,
        settings: Settings,
        *,
        rejected: tuple[RejectedArgument, ...] = (),
        budgets: tuple[BudgetUse, ...] = (),
    ) -> None:
        """Record a decision that refused the call.

        Unlike :meth:`_audit_decision`, a sink failure here is logged and swallowed. The call
        is already being refused, so raising
        :class:`~sentrykit.errors.AuditUnavailable` would replace a precise
        :class:`~sentrykit.errors.AuthzDenied` — the answer the caller actually needs — with
        an operational error. Failing closed is already the outcome; the only thing left to
        protect is the diagnosis.
        """
        trail = self._audit
        if trail is None or not trail.enabled:
            return
        outcome = _refusal_outcome(error)
        try:
            trail.record(
                build_facts(
                    invocation=invocation,
                    decision=decision,
                    outcome=outcome,
                    allowed=False,
                    reason=str(error),
                    rejected=rejected,
                    # Read off the policies that decided the *gate*, which is not the same
                    # question as whether the call ran. A permit can carry a masking
                    # obligation and the argument layer can still refuse the call; selecting
                    # the forbids there found none, and the values the reviewed policy said
                    # to mask were written to the log in clear.
                    obligations=self._obligations(decision, allowed=decision.allowed),
                    declared_sensitive=self._declared_sensitive(spec),
                    argument_types=self._argument_types(spec),
                    argument=getattr(error, "name", None),
                    scope=settings.audit_scope,
                    detail=settings.audit_detail,
                    budgets=budgets,
                )
            )
        except ConfigurationError as misconfigured:
            # The record could not be *built* -- a sensitive argument whose masking strategy
            # is not configured, say. On a call that is being allowed that refuses the call,
            # which is right. Here the call is already refused, and letting this out would
            # replace the refusal the caller needs with a complaint about a masking key.
            error.audit_failure = AuditUnavailable("audit", str(misconfigured))
            _LOGGER.error(
                "A refusal record could not be built; the refusal itself still stands",
                extra={"invocation_id": invocation.id, "error": str(misconfigured)},
            )
        except AuditUnavailable as audit_failure:
            # Attached to the error as well as logged, because the operational channel is
            # deliberately not the audit trail: a refusal whose only trace is an ERROR line
            # is a refusal nobody can prove happened. Carrying it on the exception puts the
            # fact where the refusal is rendered, so whoever answers the caller can say the
            # boundary was tested and the test went unrecorded.
            error.audit_failure = audit_failure
            _LOGGER.error(
                "Audit sink rejected a refusal record; the refusal itself still stands",
                extra={
                    "invocation_id": invocation.id,
                    "action": str(invocation.action),
                    "outcome": outcome,
                },
            )

    def record_unauthenticated(
        self,
        spec: ArgumentSpec,
        *,
        action: EntityRef,
        resource: EntityRef | ResourceResolver | None,
        error: NoContext,
        channel: str = "internal",
    ) -> None:
        """Record a call that was refused because it had no principal, where the host asked.

        Called by the ``@protect`` wrapper as it refuses, before any decision exists. It
        writes nothing unless a sink is wired and the action's effective
        ``audit_unauthenticated`` is on, and what it writes is built from the callable's own
        declaration: the action, the callable's name and the resource. The call's arguments
        are not passed in and are not read. Where the action's effective
        ``audit_unauthenticated_limit`` is set, the trail writes at most that many of these
        records for the action in any sixty seconds and counts the rest.

        A resource that is resolved from the arguments is recorded as empty. Resolving it
        would mean running the application's resolver on input nobody has vouched for, and
        naming the synthesized default would state a resource the call was never going to be
        decided against.

        Nothing raised here is allowed to replace the refusal. A sink that is down, or
        settings that cannot be read, are attached to ``error`` as its ``audit_failure`` and
        logged, and the caller still receives the :class:`~sentrykit.errors.NoContext` it
        was always going to.

        Args:
            spec: The protected callable's argument spec, read for its name only.
            action: The action the callable declares.
            resource: The resource it declares, a resolver, or ``None`` for the default.
            error: The refusal being raised. A recording failure is attached to it.
            channel: The channel the boundary reported for this request, where one did.
        """
        trail = self._audit
        if trail is None or not trail.enabled:
            return
        try:
            settings = apply_overrides(self._settings or get_settings(), action.id)
            if not settings.audit_unauthenticated:
                return
            declared = (
                ""
                if callable(resource) and not isinstance(resource, EntityRef)
                else str(resource or EntityRef(DEFAULT_RESOURCE_TYPE, action.id))
            )
            trail.record_unauthenticated(
                action=str(action),
                resource=declared,
                callable_name=spec.name,
                channel=channel,
                reason=str(error),
                scope=settings.audit_scope,
                limit=settings.audit_unauthenticated_limit,
            )
        except (AuditUnavailable, ConfigurationError) as failure:
            error.audit_failure = (
                failure
                if isinstance(failure, AuditUnavailable)
                else AuditUnavailable("audit", str(failure))
            )
            _LOGGER.error(
                "A call refused for having no principal could not be recorded; the refusal "
                "itself still stands",
                extra={"action": str(action), "error": str(failure)},
            )

    def invoke(self, fn: Callable[..., T], plan: Plan) -> T:
        """Perform a planned call and attach its envelope.

        Where the action's effective ``audit_completion`` asks for it, a second audit record
        says how the call ended: under ``all`` whether ``fn`` returned or raised, under
        ``failures`` only that it raised. "Returned" means the call to ``fn`` came back. A
        callable that returns a generator, an awaitable or a stream has returned, and
        whatever happens while the caller consumes that object is not part of the record.

        Whatever ``fn`` raises is raised from here unchanged, and nothing about writing that
        second record can take its place or the place of a result.

        Args:
            fn: The protected callable.
            plan: The :class:`Plan` produced by :meth:`plan` for this call.

        Returns:
            Whatever ``fn`` returned, with the ``_authz`` envelope attached when the result
            is a mapping and ``envelope_on_success`` is set.
        """
        positional, keyword = plan.spec.split(plan.processed)
        completion = self._completion(plan)
        if completion == "off":
            result = fn(*positional, **keyword)
            return attach_envelope(result, self._success_envelope(plan))
        started = time.perf_counter()
        try:
            result = fn(*positional, **keyword)
        except BaseException as raised:
            # ``BaseException``: an interrupt is as much "did not run to the end" as an
            # error is. The bare ``raise`` hands on the very object the callable raised.
            self._audit_completion(plan, started, raised)
            raise
        if completion != "failures":
            self._audit_completion(plan, started, None)
        return attach_envelope(result, self._success_envelope(plan))

    async def ainvoke(self, fn: Callable[..., Awaitable[T]], plan: Plan) -> T:
        """Await a planned call and attach its envelope.

        The decision itself is synchronous — Cedar evaluation is in-process and cheap — so
        this differs from :meth:`invoke` only in awaiting the callable. Hosts that need the
        decision off the event loop wrap it with
        :func:`~sentrykit.context.bind_context`.

        A completion record is written on the terms :meth:`invoke` describes, once the
        awaited call has resolved or raised. A task cancelled while it waits is recorded as
        raised, and the cancellation is then handed on.

        Args:
            fn: The protected coroutine function.
            plan: The :class:`Plan` produced by :meth:`plan` for this call.

        Returns:
            Whatever ``fn`` resolved to, with the envelope attached where applicable.
        """
        positional, keyword = plan.spec.split(plan.processed)
        completion = self._completion(plan)
        if completion == "off":
            result = await fn(*positional, **keyword)
            return attach_envelope(result, self._success_envelope(plan))
        started = time.perf_counter()
        try:
            result = await fn(*positional, **keyword)
        except BaseException as raised:
            # A cancelled task arrives here as ``CancelledError``, which is not an
            # ``Exception``. Nothing below awaits, so the cancellation is handed on at once.
            self._audit_completion(plan, started, raised)
            raise
        if completion != "failures":
            self._audit_completion(plan, started, None)
        return attach_envelope(result, self._success_envelope(plan))

    def _completion(self, plan: Plan) -> AuditCompletion:
        """Which completion records this call writes: ``off``, ``failures`` or ``all``.

        ``off`` whenever there is nowhere to write one, and for a probe, so the path a call
        takes with the setting unset is the path it always took: no clock is read and
        nothing is wrapped around the callable.

        Args:
            plan: The plan about to be invoked.

        Returns:
            The action's effective ``audit_completion``, or ``off``.
        """
        trail = self._audit
        if trail is None or not trail.enabled or plan.probe:
            return "off"
        return plan.settings.audit_completion

    def _audit_completion(self, plan: Plan, started: float, raised: BaseException | None) -> None:
        """Record how an allowed call ended, without letting the record change how it ends.

        Called after the callable has run, so there is no refusing the call from here: the
        side effect has happened. A record that cannot be written is counted by the trail,
        which reports it on the next record that lands, and is logged; the caller still gets
        the callable's result, or the callable's own exception.

        Only the invocation and the exception are handed over, and the trail reads the
        exception's type alone. The arguments and the result never reach it.

        Args:
            plan: The plan that was invoked.
            started: The reading of the clock taken immediately before the callable ran.
            raised: What the callable raised, or ``None`` when it returned.
        """
        trail = self._audit
        if trail is None:  # pragma: no cover - ``_completion`` answered ``off``
            return
        try:
            trail.record_completion(
                plan.invocation,
                policy_set_hash=plan.decision.policy_set_hash,
                raised=raised,
                duration_ms=max(0, round((time.perf_counter() - started) * 1000)),
            )
        except Exception as failure:
            # Deliberately broad. The trail already absorbs a sink that refuses the record;
            # this is for whatever else could go wrong building one. An error raised here
            # would replace the result of a call that ran, and a caller who is told a call
            # failed makes it again.
            _LOGGER.error(
                "A completion record could not be written; the call's own outcome stands",
                extra={
                    "invocation_id": plan.invocation.id,
                    "action": str(plan.invocation.action),
                    "error": type(failure).__name__,
                },
            )

    @staticmethod
    def _success_envelope(plan: Plan) -> AuthzEnvelope | None:
        """Build the envelope for a call that ran.

        Not recorded here: :func:`~sentrykit.envelope.attach_envelope` records every
        envelope it is handed, whether or not the result can carry it, and recording it
        twice made a boundary's :class:`~sentrykit.envelope.EnvelopeRecorder` count one call
        as two decisions.

        Args:
            plan: The :class:`Plan` that was invoked.

        Returns:
            The envelope, or ``None`` when ``envelope_on_success`` is off or verbosity is
            ``off``.
        """
        return plan.envelope() if plan.settings.envelope_on_success else None


def install(
    policies: str | None = None,
    *,
    entities: Sequence[Entity] = (),
    schema: str | None = None,
    settings: Settings | None = None,
    policy_source: str | PolicySource | Sequence[str | PolicySource] | None = None,
    grant_store: str | GrantStore | Sequence[str | GrantStore] | None = None,
    audit_sink: str | AuditSink | Sequence[str | AuditSink] | None = None,
    context_provider: str | ContextProvider | None = None,
    masker: Masker | None = None,
    counters: str | CounterStore | None = None,
) -> Governor:
    """Wire a governor and make it the process default.

    One call covers both ends of the range. Hand it a policy string and it wires an in-memory
    governor — the shape for tests and for a service whose policy fits in a literal.
    Hand it DSNs instead and the same call assembles the pluggable substrate: policy sources
    unioned, grant stores merged, audit sinks fanned out, each resolved through the registry
    so a third-party backend is reachable by name alone.

    Either way the result is one :class:`Governor`, because multiplicity is a composite that
    satisfies the same Protocol — the decision path never learns how many sources were
    configured.

    Args:
        policies: Cedar policy text. Mutually exclusive with ``policy_source``.
        entities: Extra stable entities — roles, teams, resources — merged on top of whatever
            the sources and the grant store contribute.
        schema: Optional Cedar schema text, for inline policies.
        settings: Base settings, defaulting to the process configuration.
        policy_source: One DSN (``"file://./policies"``), several, an already-built source,
            or a sequence mixing the two — ``["pack://", LinkedPolicySource(links)]`` unions
            the shipped pack with something the host constructed itself.
        grant_store: One DSN (``"memory://"``), several, or an already-built store. Its stable
            entities join the graph; its principals do not, since those are per-request.
        audit_sink: One DSN (``"jsonl://./audit.jsonl"``), several, or an already-built sink.
            Defaults to ``SENTRYKIT_AUDIT_SINK``. Nothing configured means no audit trail —
            a library must not begin writing files merely because it was imported.
        context_provider: One DSN (``"fastapi://"``) or an already-built provider, wired so a
            framework adapter can find it with no second configuration step. Exactly one, and
            never a sequence: a process serves one boundary, and there is no composite that
            could guess which framework an incoming request belongs to.
        masker: How sensitive values are masked before an audit write. Defaults to one built
            from the settings.
        counters: One DSN (``"sqlite://./var/counters.db"``) or an already-built counter
            store, which declared budgets are charged against. Defaults to
            ``SENTRYKIT_COUNTER_STORE``. Exactly one, and never a sequence: a call is charged
            against every budget that applies or against none, which cannot be promised
            across two stores. Needed only where a policy declares a budget, and required
            there.

    Returns:
        The installed governor.

    Raises:
        ConfigurationError: If neither or both of ``policies``/``policy_source`` were given,
            if a DSN names an unknown backend, if the policies, entities or schema fail to
            parse, or if a policy declares a budget and no counter store was configured.
    """
    if (policies is None) == (policy_source is None):
        raise ConfigurationError(
            "install() needs exactly one of policies= (inline Cedar text) or "
            "policy_source= (a DSN or a built PolicySource)"
        )

    effective = settings or get_settings()
    source = _as_backend(policy_source, build_policy_source, PolicySource, "policy source")
    store = _as_backend(grant_store, build_grant_store, GrantStore, "grant store")

    if source is not None:
        bundle = source.load()
    else:
        # Inline policies get a bundle too, rather than a bare engine. It costs one extra
        # parse at wiring time and buys the annotation index, which is what makes obligations
        # work for a policy literal exactly as they do for a policy directory.
        bundle = PolicyBundle.from_text(policies or "", schema=schema, source="inline")

    graph: list[Entity] = list(bundle.entities)
    if store is not None:
        graph.extend(store.entities())
    graph.extend(entities)
    bundle = replace(bundle, entities=tuple(graph))

    sink = _as_backend(audit_sink, build_audit_sink, AuditSink, "audit sink")
    if sink is None and effective.audit_sink:
        sink = build_audit_sink(effective.audit_sink)
    trail = AuditTrail(
        sink,
        masker=masker or Masker.from_settings(effective),
        bundle=bundle,
        strict=effective.fail_mode == "closed",
    )

    provider = _as_backend(
        context_provider, build_context_provider, ContextProvider, "context provider"
    )
    counter_store = _as_backend(counters, build_counter_store, CounterStore, "counter store")
    if counter_store is None and effective.counter_store:
        counter_store = build_counter_store(effective.counter_store)
    governor = Governor(
        bundle.engine(),
        settings,
        audit=trail,
        bundle=bundle,
        grants=store,
        context_provider=provider,
        counters=counter_store,
    )
    set_governor(governor)
    _LOGGER.debug(
        "Installed the process-default governor",
        extra={
            "entities": len(bundle.entities),
            "policies": len(bundle.provenance),
            "policy_set_hash": bundle.bundle_hash,
            "audited": trail.enabled,
            "context_provider": provider.name if provider is not None else None,
            "counters": getattr(counter_store, "name", None),
        },
    )
    return governor


def _as_backend(
    configured: Configured | _B | None,
    build: Callable[[Configured | None], _B | None],
    protocol: type,
    label: str,
) -> _B | None:
    """Accept DSNs, already-built backends, or a mix of the two, and return one backend.

    Letting a caller pass an instance matters more than it looks: a test wants an
    :class:`~sentrykit.stores.memory.InMemoryAuditSink` it still holds a reference to, and a
    host with its own credentials wants to construct its backend itself. A DSN is the
    convenience, not the only door — and that has to hold *inside* a sequence too, or a
    union is closed to any backend that cannot be spelled as a DSN.

    Args:
        configured: A DSN, a built backend, a sequence mixing the two, or ``None``.
        build: The registry factory for this kind.
        protocol: The Protocol an instance must satisfy.
        label: Human name for the error message.

    Returns:
        The backend, or ``None`` when nothing was configured.

    Raises:
        ConfigurationError: If an instance was given that does not satisfy ``protocol``.
    """
    if configured is None:
        return None
    if isinstance(configured, str):
        return build(configured)
    if isinstance(configured, Sequence):
        return build(list(configured))
    if not isinstance(configured, protocol):
        raise ConfigurationError(
            f"the {label} passed to install() does not satisfy the {protocol.__name__} protocol"
        )
    # ``Configured`` widens to ``object`` so that one normalization path serves every
    # extension point; the isinstance above is the check the cast stands on.
    return cast("_B", configured)


def _moment(invocation: Invocation) -> datetime:
    """The moment a call is counted at: the request's own ``now``.

    The clock a budget's window is read from is the one the decision used, so a record's
    timestamp, a policy's ``context.now`` and the window a call was charged to all agree. An
    environment that carries ``now`` as epoch seconds is read as such; one that carries
    something that is not a time falls back to the wall clock.

    Args:
        invocation: The invocation being decided.

    Returns:
        The moment, timezone-aware.
    """
    established = invocation.environment.get("now")
    if isinstance(established, datetime):
        return established if established.tzinfo is not None else established.replace(tzinfo=UTC)
    if (
        isinstance(established, int | float)
        and not isinstance(established, bool)
        and math.isfinite(established)
    ):
        try:
            return datetime.fromtimestamp(established, UTC)
        except (OverflowError, OSError, ValueError):
            pass
    return datetime.now(UTC)


def _received(spec: ArgumentSpec, processed: Mapping[str, object], name: str) -> object:
    """The value a callable is about to receive for one parameter, or :data:`_UNSET`.

    Args:
        spec: The target callable's argument spec.
        processed: The validated arguments sentrykit passes.
        name: The parameter.

    Returns:
        The decided value where there is one; otherwise the callable's own signature default,
        which is what Python fills an unpassed parameter with; otherwise :data:`_UNSET`. A
        parameter the framework supplies is never read: nobody proposed it and no rule sees
        it.
    """
    if name in processed:
        return processed[name]
    if name in spec.injected:
        return _UNSET
    parameter = spec.signature.parameters.get(name)
    # ``*args`` and ``**kwargs`` carry no default, so they fall out here with the rest.
    if parameter is None or parameter.default is inspect.Parameter.empty:
        return _UNSET
    return parameter.default


def _usage(reported: Sequence[object], expected: int) -> tuple[Decimal, ...]:
    """Read the usage figures a counter store answered with, refusing a malformed answer.

    Args:
        reported: What the store returned, one figure per charge.
        expected: How many charges it was given.

    Returns:
        The figures as exact decimals.

    Raises:
        ValueError: If there are not as many figures as charges, or one is not a finite
            number of zero or more. A store's answer decides whether a call fits, so one
            that cannot be read is a failure and never "nothing spent".
    """
    if len(reported) != expected:
        raise ValueError("the counter store did not report one usage for each budget")
    figures: list[Decimal] = []
    for value in reported:
        figure = amount_of(value)
        if figure is None:
            raise ValueError("the counter store reported a usage that is not a number")
        figures.append(figure)
    return tuple(figures)


def _retry_after(exhausted: Sequence[BudgetUse], now: datetime) -> int:
    """Whole seconds until every budget with no room has begun a new window.

    Args:
        exhausted: The budgets that refused the call.
        now: The moment the call was decided at.

    Returns:
        The wait, rounded up, and at least one second.
    """
    latest = max(use.resets_at for use in exhausted)
    return max(1, math.ceil(latest - now.timestamp()))


def _budget_detail(use: BudgetUse) -> dict[str, object]:
    """Describe one exhausted budget for the refusal, without its usage.

    Args:
        use: The budget that refused the call.

    Returns:
        The declaring policy, the limit, the window in seconds, the scope, and the argument
        summed where there is one.
    """
    detail: dict[str, object] = {
        "policy": use.policy,
        "limit": decimal_text(use.budget.limit),
        "per": use.budget.per,
        "scope": use.budget.scope,
    }
    if use.budget.of is not None:
        detail["of"] = use.budget.of
    return detail


def set_governor(governor: Governor | None) -> None:
    """Install ``governor`` as the process default, or clear it with ``None``."""
    global _GOVERNOR
    _GOVERNOR = governor


def current_governor() -> Governor | None:
    """Return the process-default governor, or ``None`` if none is installed."""
    return _GOVERNOR


def get_governor() -> Governor:
    """Return the process-default governor.

    Returns:
        The installed governor.

    Raises:
        ConfigurationError: If none is installed. Protecting a callable without wiring a
            policy is a configuration mistake, and it fails loudly at call time rather than
            quietly allowing.
    """
    if _GOVERNOR is None:
        raise ConfigurationError(
            "No governor is installed; call sentrykit.install(...) or set_governor(...) "
            "before invoking a protected callable"
        )
    return _GOVERNOR


@contextmanager
def use_governor(governor: Governor) -> Generator[Governor, None, None]:
    """Install ``governor`` for the duration of a block, then restore the previous one.

    Args:
        governor: The governor to use.

    Yields:
        The governor, for convenience.
    """
    previous = current_governor()
    set_governor(governor)
    try:
        yield governor
    finally:
        set_governor(previous)


def _resolved(
    resource: EntityRef | ResourceResolver | None,
    action: EntityRef,
    proposed: Mapping[str, object],
) -> EntityRef:
    """Settle the resource one call is decided against.

    Args:
        resource: A fixed reference, a resolver, or ``None`` for the synthesized default.
        action: The action, which names the default resource.
        proposed: The proposed arguments, already brought to their declared types.

    Returns:
        The resource.

    Raises:
        DefaultUnavailable: If a resolver needs an argument the call did not carry.
        ConfigurationError: If a resolver fails otherwise, or returns something that is not
            an entity reference.
    """
    if resource is None:
        return EntityRef(DEFAULT_RESOURCE_TYPE, action.id)
    if isinstance(resource, EntityRef):
        return resource
    try:
        named = resource(proposed)
    except KeyError as missing:
        # The resolver asked for an argument the caller did not send. Nothing can be decided
        # about a resource nobody named, and it is the caller's to supply.
        raise DefaultUnavailable(str(missing.args[0]) if missing.args else "resource") from None
    except Exception as exc:
        raise ConfigurationError(
            f"the resource for {action} could not be derived from the call's arguments: {exc}"
        ) from exc
    if isinstance(named, EntityRef):
        return named
    # Text is refused, a uid included. It was built from the caller's arguments, and parsing
    # it would hand the caller the resource's type: ``Vault::"main"`` sent as an order id
    # would be decided as a vault. The type is the application's to state.
    raise ConfigurationError(
        f"the resource resolver for {action} returned {type(named).__name__}; it must return "
        'an EntityRef, such as EntityRef("Order", arguments["order_id"])'
    )


def derive_action(fn: Callable[..., object]) -> EntityRef:
    """Derive an action id for a callable that declares none.

    Uses ``<module>.<qualname>``, which is stable across refactors that do not move the
    function and unique within a process — so a policy written against it keeps meaning what
    it meant.

    Args:
        fn: The protected callable.

    Returns:
        ``Action::"<module>.<qualname>"``.
    """
    return EntityRef("Action", _qualified_name(fn))


def merge_environment(
    ambient: Mapping[str, object],
    explicit: Mapping[str, object] | None,
    *,
    proposed: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Build the Cedar request context for one decision.

    Layers the explicit environment over the ambient one, fills in ``now`` and ``channel``
    when neither supplied them, and exposes the proposed arguments under ``args`` so a Cedar
    ``forbid`` can inspect them directly. That last part is the defense in depth: the
    Python-side filter is the enforcement, and an argument-aware ``forbid`` is the backstop
    that catches a filter that was never configured.

    Everything under ``args`` is **caller data**, including its Cedar type where the callable
    annotates a parameter as an entity reference. A policy that tests such an argument has to
    pin the type it expects, because Cedar's ``in`` is reflexive and a caller who names the
    group is trivially in it; :func:`~sentrykit.cedar.coerce_value` states the rule and the
    three ways to hold it.

    Args:
        ambient: The environment established at the boundary.
        explicit: Per-call overrides.
        proposed: The proposed arguments, exposed to policy under ``args``.

    Returns:
        The merged environment, ready for coercion into a Cedar context.
    """
    environment = dict(ambient)
    if explicit:
        environment.update(explicit)
    environment.setdefault("channel", "internal")
    # ``is None`` and not ``setdefault``: a ``now`` that was passed as ``None`` is dropped on
    # the way to Cedar, which has no null, so the request would carry no clock at all — and
    # every expiry a policy guards with ``context has now`` would quietly not apply.
    if environment.get("now") is None:
        environment["now"] = datetime.now(UTC)
    # Always the *current* proposal: an ``args`` key left over from an enclosing scope would
    # let a policy decide about the wrong call.
    environment["args"] = dict(proposed or {})
    return environment
