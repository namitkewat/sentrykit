"""Per-(principal, action) argument constraints: the layer that filters what a caller may pass.

Cedar's gate is boolean — it answers "may this principal perform this action on this
resource", not "with which arguments". So argument-level enforcement stays in Python, driven
by attribute data resolved from the grant store, with a Cedar ``forbid`` backstop as defense
in depth. This module is that enforcement, and nothing in it knows about Cedar, the
engine, or the decorator: it is a pure function from constraints plus proposed arguments to
kept, rejected and defaulted arguments.

That purity is the point. The caller — a web client or a language model — *proposes*
arguments; the constraint set *decides* which of them survive. A rejection is data, not an
exception, so the engine can drop it (``arg_handling="lenient"``) or raise on it
(``"strict"``) without this module knowing which mode is in force.

A constraint is *data*, which means one can be written that no value satisfies, or whose own
default it would reject. Both are faults of the moment a constraint is **written**, not of
the call that happens to run into them, so :meth:`ArgumentConstraint.inconsistencies` states
them as sentences an operator can act on and a grant store runs it at the write. The decision
path stays fail-closed regardless: :meth:`ConstraintSet.inject_defaults` re-checks every
default against its own constraint and withholds one that fails, because an argument nobody
proposed must not be a way around the rule that governs it.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import numbers
import os
import re
from collections.abc import Callable, Collection, Iterator, Mapping
from decimal import Decimal
from itertools import chain
from typing import Final, Literal, NamedTuple, TypeAlias

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretBytes,
    SecretStr,
    StrictInt,
    ValidationError,
)
from pydantic_core import to_jsonable_python

from sentrykit.errors import ConfigurationError

__all__ = [
    "CEILING_RULES",
    "ArgumentConstraint",
    "ConstraintSet",
    "DefaultsResult",
    "FilterResult",
    "RejectedArgument",
    "Rule",
    "parse_ceiling",
]

_LOGGER: Final = logging.getLogger("sentrykit.constraints")

_PATTERN_CACHE: Final[dict[str, re.Pattern[str] | None]] = {}

_PROBE: Final = "value"
"""Stand-in argument name for a self-consistency probe.

:meth:`ArgumentConstraint.inconsistencies` reads only a rejection's ``reason``, which
never spells the argument name -- and a constraint does not know what it is attached to.
"""


def _compiled(pattern: str) -> re.Pattern[str] | None:
    """Compile and memoize ``pattern``, returning ``None`` if it is not a valid regex.

    Constraint checking runs on every protected call, so the compile is cached by pattern
    text. An uncompilable pattern is cached too, and reported as ``None`` rather than raised:
    :meth:`ConstraintSet.filter` promises not to raise, so a malformed grant fails *closed*
    (the value is rejected) instead of taking the call path down with it.
    """
    if pattern in _PATTERN_CACHE:
        return _PATTERN_CACHE[pattern]
    try:
        compiled: re.Pattern[str] | None = re.compile(pattern)
    except re.error as exc:
        _LOGGER.error(
            "Argument constraint pattern is not a valid regular expression",
            extra={"pattern": pattern, "error": str(exc)},
        )
        compiled = None
    _PATTERN_CACHE[pattern] = compiled
    return compiled


def _same_value(candidate: object, member: object) -> bool:
    """Compare a proposed value with a set member without letting ``True`` equal ``1``.

    Python's ``bool`` is an ``int``, so a plain ``==`` would let a caller slip ``True`` past
    an allow-set of ``(1,)``. Membership decides authorization here, so the types must match
    as well as the values.

    A comparison that raises is a non-match. ``__eq__`` is third-party code running over
    caller data — an array type raises when asked for a single truth value — and
    :meth:`ArgumentConstraint.check` promises not to raise. Reading it as "not equal" is safe
    in both directions that matter: an allow-set then rejects the value, and a deny-set goes
    on to read it as a container or refuse it as unreadable.
    """
    if isinstance(candidate, bool) is not isinstance(member, bool):
        return False
    try:
        return bool(candidate == member)
    except Exception:
        return False


_JSON_NATIVE: Final = (str, int, float, Decimal, numbers.Real, type(None))
"""Types a grant member is compared against as they are.

A grant is data, so its members are what JSON can spell. A value of one of these types is
already in that vocabulary and is only ever itself: ``1`` is not ``"1"``. ``bool`` is covered
by ``int``, and ``Decimal`` and the other reals stay numbers rather than becoming the strings
JSON would write them as, because a bound and an allow-set of numbers compare them exactly.
"""


def _structured(value: object) -> bool:
    """Whether ``value`` has members of its own, rather than being one value."""
    if isinstance(value, str | bytes | bytearray):
        return False
    if isinstance(value, Mapping | Collection | BaseModel):
        return True
    return dataclasses.is_dataclass(value) and not isinstance(value, type)


def _spelled(value: object) -> object:
    """Return a typed value as a grant could have spelled it, or the value itself.

    By the time a value reaches a rule it has been validated against the callable's
    annotations, so it is as likely to be an ``Enum`` member, a ``UUID`` or a ``Path`` as a
    string — and a grant, being JSON, can spell none of those. The two meet in the form the
    value serializes to: an enum member is its value, a ``UUID`` and a ``Path`` are their
    text, ``bytes`` are the text they encode, a date is its ISO form. A secret is read as the
    value it wraps, since that is what the callable will use.

    The reading runs one way. A value already in JSON's vocabulary is returned untouched, so
    a number is never read as its decimal string, and a value with members of its own is left
    for the caller to walk or refuse. Anything that has no JSON form comes back as it was.
    """
    if isinstance(value, _JSON_NATIVE) or _structured(value):
        return value
    if isinstance(value, SecretStr | SecretBytes):
        return _spelled(value.get_secret_value())
    if isinstance(value, Iterator):
        # Rendering an iterator would consume what the callable is about to receive.
        return value
    try:
        if isinstance(value, os.PathLike):
            # Any path, not only the concrete ones a serializer happens to know about.
            return _spelled(os.fspath(value))
        return to_jsonable_python(value)
    except Exception:
        return value


def _opaque(value: object) -> bool:
    """Whether nothing can be read out of ``value`` at all.

    True for an object with no JSON form whose equality is identity: it cannot equal a grant
    member, it has no spelling that could, and it has no members to look inside. A value
    object that defines its own ``__eq__`` is not opaque — comparing it *is* reading it.
    """
    return type(value).__eq__ is object.__eq__


_Number: TypeAlias = int | float | Decimal | numbers.Real
"""A value a numeric bound can be tested against.

Wider than the ``int | float`` a bound is *written* as, because ``Decimal`` is the type money
is held in and a bound on a refund amount is this library's own canonical example. ``Decimal``
compares exactly against both ``int`` and ``float``, so the bound stays ``int | float`` and
only the value side widens -- a ``Decimal`` bound would reach
:meth:`ArgumentConstraint.describe` and from there a JSON error body, which ``Decimal`` cannot
be serialized into.
"""


def _is_nan(value: _Number) -> bool:
    """Whether ``value`` is a NaN, whichever numeric type spells it.

    It matters that a NaN never reaches the bound, and the two spellings of one have to be
    stopped for opposite reasons. A ``Decimal`` NaN *raises* ``InvalidOperation`` from an
    ordering comparison -- and a *signalling* one raises from ``!=`` as well, which is why this
    asks it rather than comparing it -- while :meth:`ConstraintSet.filter` promises not to
    raise. A ``float`` NaN answers ``False`` to every ordering comparison instead, which would
    quietly satisfy a lone ``maximum``. Neither is a value a bound has anything to say about,
    so both are refused as not comparable.

    Everything else is tested by self-inequality, the one property a NaN has whatever type
    holds it, and the only one that needs no conversion -- ``math.isnan`` would overflow on a
    large ``int``.
    """
    if isinstance(value, Decimal):
        return value.is_nan()
    return bool(value != value)


def _as_number(value: object) -> _Number | None:
    """Return ``value`` as a number for range comparison, or ``None`` if it is not one.

    ``bool`` is deliberately not a number: comparing ``True >= 1`` would make a boolean
    satisfy a numeric bound by accident. The value is returned as it arrived rather than
    coerced to ``float``, so an exact type keeps its precision in the comparison that follows.

    A type can be registered as ``numbers.Real`` without having an ordering -- registration
    is a claim, and nothing checks it. Such a value is asked both questions a bound will ask
    of it, here, and is not a number if either raises: :meth:`ArgumentConstraint.check`
    promises an answer, never an exception from the value it was handed.
    """
    if isinstance(value, bool):
        return None
    if not isinstance(value, int | float | Decimal | numbers.Real):
        # ``complex`` lands here: it is a number and it is not ordered, so a bound cannot be
        # tested against it -- and asking would raise rather than answer.
        return None
    try:
        if _is_nan(value):
            return None
        _ = value < 0, value <= 0
    except Exception:
        return None
    return value


def _exceeds(number: _Number, maximum: int | float) -> bool:
    """Whether ``number`` is above ``maximum``.

    Written as a negated ``<=`` rather than a ``>`` because the value side of a bound is wider
    than the bound itself, and ``numbers.Real`` guarantees its ordering in the ``<`` direction
    only. The two spellings agree for everything that reaches here: a NaN is the one value
    they would differ over, and :func:`_as_number` has already refused it.
    """
    return not number <= maximum


_DENY_DEPTH_LIMIT: Final = 16
"""How far into a proposed container a deny-set is read.

A proposal is untrusted input -- a request body, or a model's tool call -- so it can be
self-referential or nested past any plausible depth. The walk stops here and the value is
rejected *unsearched*, which is the fail-closed direction and the reason this is a limit
rather than a recursion error: :meth:`ConstraintSet.filter` promises not to raise.
"""

_DenyHit = Literal["value", "element", "depth", "unreadable"]
"""Where a deny-set matched, or why the walk could not finish looking."""


def _elements(value: object) -> Iterator[object] | None:
    """Return the sub-values a deny-set should be read against, or ``None`` for a leaf.

    A mapping contributes its keys as well as its values, because a denied name used as a key
    is as much a reference to it as one used as a value. A pydantic model and a dataclass
    contribute their field *values* only: a field name was written by the host, not by the
    caller, so a deny-set of ``("env",)`` must not refuse every model that has an ``env``
    field. The exception is a model that keeps undeclared keys (``extra="allow"``), whose
    extra keys are caller data like any mapping's.

    ``str`` and ``bytes`` are leaves: reading a string element-wise would turn a deny-set of
    whole values into a substring rule. So is anything that is not a sized, iterable
    container -- a generator among them, which keeps the walk from consuming an iterator the
    callable is about to receive.

    Lazily, and one level at a time, because the container is the caller's: copying it to
    walk it -- which is what ``model_dump`` and ``asdict`` do -- would double the cost of a
    large proposal before deciding anything about it, and would recurse past the depth limit
    the walk exists to enforce.
    """
    if isinstance(value, str | bytes | bytearray):
        return None
    if isinstance(value, Mapping):
        return chain(value.values(), value.keys())
    if isinstance(value, BaseModel):
        return chain((item for _, item in value), (value.model_extra or {}).keys())
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return (getattr(value, item.name) for item in dataclasses.fields(value))
    if isinstance(value, Collection):
        return iter(value)
    return None


def _deny_hit(value: object, deny: Collection[object], *, depth: int = 0) -> _DenyHit | None:
    """Find a denied value in ``value`` itself or anywhere inside it.

    Denial is the one rule read element-wise, because it is the fail-closed direction. A
    scalar never equals a container, so a deny-set that compared whole values only would be
    defeated by wrapping the forbidden value in a one-element list -- which is the shape a
    language model proposing ``targets=["dev", "prod"]`` sends. Permission is deliberately not
    read this way; :meth:`ArgumentConstraint.check` says why.

    A value with no members is matched twice: as it is, and as a grant could have spelled it
    (:func:`_spelled`). One that can be read neither way is reported as ``"unreadable"``
    rather than admitted. That is the same rule the depth limit applies, for the same reason:
    a deny-set that cannot see a value cannot show it is not denied.

    Args:
        value: The proposed value, or a sub-value of one.
        deny: The members no value may be.
        depth: How far inside the original proposal ``value`` sits.

    Returns:
        Where the match was; ``"depth"`` if a container was left unsearched at
        :data:`_DENY_DEPTH_LIMIT`; ``"unreadable"`` if a value could not be read at all; or
        ``None`` if nothing in ``value`` is denied.
    """
    hit: _DenyHit = "value" if depth == 0 else "element"
    if any(_same_value(value, member) for member in deny):
        return hit
    elements = _elements(value)
    if elements is None:
        spelled = _spelled(value)
        if spelled is value:
            return "unreadable" if not isinstance(value, _JSON_NATIVE) and _opaque(value) else None
        if any(_same_value(spelled, member) for member in deny):
            return hit
        # A type whose JSON form is itself a container: read that form like any other.
        elements = _elements(spelled)
        if elements is None:
            return None
    if depth >= _DENY_DEPTH_LIMIT:
        return "depth"
    for element in elements:
        found = _deny_hit(element, deny, depth=depth + 1)
        if found is not None:
            return found
    return None


def _union(
    first: tuple[object, ...] | None, second: tuple[object, ...] | None
) -> tuple[object, ...] | None:
    """Combine two deny-sets, preserving first-seen order and dropping repeats."""
    if first is None or second is None:
        return first if first is not None else second
    combined = list(first)
    combined += [
        member for member in second if not any(_same_value(member, seen) for seen in combined)
    ]
    return tuple(combined)


def _tighter(
    first: int | float | None,
    second: int | float | None,
    *,
    loosen: Callable[[int | float, int | float], int | float],
) -> int | float | None:
    """Return whichever bound is tighter, or the only one that is set.

    ``loosen`` is the function that would *widen* the bound -- ``min`` for a lower bound and
    ``max`` for an upper one -- so whichever value it does not pick is the tighter one.
    """
    if first is None or second is None:
        return first if first is not None else second
    return second if loosen(first, second) == first else first


def _both_patterns(first: str | None, second: str | None) -> str | None:
    """Return a pattern matching exactly the strings that both of these match in full.

    Each side is asserted as a zero-width lookahead anchored at the end of the string, which
    is what :meth:`ArgumentConstraint.check`'s ``fullmatch`` means, and a permissive
    consuming tail satisfies the match itself. Composing this way rather than concatenating
    keeps each pattern's own anchors and alternation inside its own group.

    A capturing group in either pattern is renumbered by the composition, so a backreference
    would resolve to the wrong group. :func:`parse_ceiling` refuses a declared pattern
    carrying one, which is the layer that can: a pattern in a grant is the operator's own.
    """
    if first is None or second is None:
        return first if first is not None else second
    if first == second:
        return first
    return f"(?=(?:{first})\\Z)(?=(?:{second})\\Z)(?s:.*)"


_EACH_DEPTH_LIMIT: Final = 3
"""How many levels of ``each`` a constraint may nest.

Three reads a list of lists of lists, which is as far as a callable's signature plausibly
goes and short enough for a reviewer to hold in their head. The limit is on the *constraint*,
so it is a fault of the moment one is written: :meth:`ArgumentConstraint.inconsistencies`
reports a deeper one, and :meth:`ArgumentConstraint.check` refuses any value nested far
enough to reach the level past it rather than applying rules a store would have turned away.
"""

_COLLECTIONS: Final = (list, tuple, set, frozenset)
"""The types ``each`` reads element by element.

A closed list rather than "anything iterable", because the rule has to see every element to
admit the value. A ``str`` and ``bytes`` are single values here as everywhere else in this
module; a mapping has keys *and* values and no one reading of "each element"; an iterator
would be consumed before the callable received it. Anything not on the list is refused.
"""


def _item_count(value: object) -> int | None:
    """Count the items a collection or a mapping holds, or ``None`` if it is neither.

    A mapping is counted by its keys, which is what its length is. A container whose
    ``__len__`` raises is not counted: :meth:`ArgumentConstraint.check` promises not to
    raise, and a size that cannot be read cannot be shown to be within a limit.
    """
    if not isinstance(value, _COLLECTIONS) and not isinstance(value, Mapping):
        return None
    try:
        return len(value)
    except Exception:
        return None


def _text_length(value: object, spelled: object) -> int | None:
    """Measure a string-like value for ``max_length``, or ``None`` if it has no length.

    ``bytes`` are measured as they arrived, in bytes, because that is the size the callable
    receives. Everything else is measured in characters of the text a grant could have
    spelled it as -- a ``str`` is itself, an enum member is its value, a ``UUID`` and a
    ``Path`` are their text -- which is the same reading ``pattern`` matches against.
    """
    if isinstance(value, bytes | bytearray):
        return len(value)
    return len(spelled) if isinstance(spelled, str) else None


Rule = Literal[
    "allow-set",
    "deny-set",
    "max-length",
    "pattern",
    "minimum",
    "maximum",
    "min-items",
    "max-items",
    "each",
    "not-comparable",
]
"""Which kind of constraint a value violated."""


class RejectedArgument(BaseModel):
    """One argument the policy would not accept, and why.

    Carried on the ``_authz`` envelope, on
    :class:`~sentrykit.errors.NoValidArguments`, and into the audit record, so the reason a
    value was dropped is reportable rather than guessable.

    Attributes:
        name: The argument's parameter name.
        rule: Which constraint it violated.
        reason: A sentence-case explanation suitable for showing to the caller.
        policy: Id of the policy or grant that carried the constraint, when known.
        value: The offending value. Emitted only at ``verbose`` verbosity or above, and
            masked before any audit write — never assume this is safe to log.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    rule: Rule
    reason: str
    policy: str | None = None
    value: object | None = None

    def as_detail(self) -> dict[str, object]:
        """Render without the value, for ``summary`` verbosity and for error payloads."""
        return self.model_dump(exclude={"value"}, exclude_none=True)


class FilterResult(NamedTuple):
    """What :meth:`ConstraintSet.filter` decided.

    Attributes:
        kept: The proposed arguments that satisfy their constraints.
        rejected: One entry per argument that does not.
    """

    kept: dict[str, object]
    rejected: tuple[RejectedArgument, ...]


class DefaultsResult(NamedTuple):
    """What :meth:`ConstraintSet.inject_defaults` produced.

    Attributes:
        arguments: The kept arguments plus every injected default.
        applied: Only the defaults that were injected, for the envelope's
            ``defaults_applied``.
        withheld: One entry per default that was *not* injected because it does not satisfy
            its own constraint. A grant store refuses such a constraint at the write, so
            reaching this is an operator fault in a constraint set built some other way --
            and the fault is reported rather than resolved in the caller's favour.
    """

    arguments: dict[str, object]
    applied: dict[str, object]
    withheld: tuple[RejectedArgument, ...] = ()


class ArgumentConstraint(BaseModel):
    """The rules that govern one argument for one principal and action.

    Every rule is optional and they compose: a value must satisfy all of the ones that are
    present. An unconstrained argument is one with no entry in the
    :class:`ConstraintSet` at all — an empty constraint here permits everything, which is
    deliberately different from *forbidding* everything, since the coarse Cedar gate has
    already decided the call itself is permitted.

    The rules fall into two vocabularies, and a constraint uses one of them. ``allow``,
    ``pattern``, ``max_length`` and the bounds are written about **one value** and reject a
    container outright. ``each``, ``min_items`` and ``max_items`` are written about **a
    collection** and reject anything else. Nothing is read element-wise unless the constraint
    says ``each``, so a rule written about one value never silently becomes a rule about a
    list of them. ``deny`` belongs to both: it reads the value and everything inside it.

    ``each`` judges the collection as a whole: one element that fails its rules rejects the
    entire argument, and the principal's default then fills the gap like any other rejection.
    Offending elements are never filtered out and the rest kept. That would be a repair, and
    a repair changes what the caller asked for in a direction nobody chose — a list is as
    often an exclusion list as an inclusion list, and dropping an entry from
    ``exclude_regions`` *widens* what the callable does. Reject-and-refill hands the callable
    either the caller's own list, every element of it permitted, or the default the grant
    wrote down; it never hands it a third list that neither of them proposed.

    The constraint under ``each`` governs one element, so ``default`` and ``required`` mean
    nothing on it and :meth:`inconsistencies` reports them. It may itself carry ``each`` for
    a list of lists, to at most three levels in all.

    Attributes:
        allow: If set, the value must be one of these. The value is compared as a whole, so a
            container is rejected outright rather than read element-wise: admitting a list
            because each of its elements is permitted would *widen* a rule written about one
            value. Say ``each`` with an ``allow`` inside it to permit a list of these.
        deny: If set, neither the value nor anything inside it may be one of these. This is
            the one rule read element-wise, because denial is the fail-closed direction — a
            scalar never equals a container, so comparing whole values only would let a caller
            defeat the rule by wrapping the forbidden value in a one-element list.
        pattern: If set, a regular expression the value must match in full. Non-string
            values are rejected as not comparable rather than coerced.
        minimum: If set, the lower bound (inclusive) for a numeric value. Written as an
            ``int`` or a ``float``; a ``Decimal`` or any other real number is compared against
            it at its own precision.
        maximum: If set, the upper bound (inclusive) for a numeric value, on the same terms as
            :attr:`minimum`.
        max_length: If set, the longest a string may be. A ``str`` is counted in characters
            and ``bytes`` in bytes; a typed value is counted as the text ``pattern`` would
            match. Anything that is not a string is rejected as not comparable.
        min_items: If set, the fewest items a collection may hold. Counts the elements of a
            list, tuple, set or frozenset and the keys of a mapping; any other value is
            rejected as not comparable.
        max_items: If set, the most items a collection may hold, on the same terms as
            :attr:`min_items`.
        each: If set, the value must be a list, tuple, set or frozenset, and every element
            must satisfy this nested constraint. One failing element rejects the whole
            argument; an empty collection has no element to fail and is accepted, so pair it
            with :attr:`min_items` where an empty one must not pass.
        default: Value to inject when the caller supplies none, or when theirs was dropped.
            Distinguished from "no default configured" by :attr:`has_default`, so a default
            of ``None`` is expressible.
        required: Whether the call cannot proceed without this argument. A required argument
            with no supplied value and no default raises
            :class:`~sentrykit.errors.DefaultUnavailable`.
        policy: Id of the policy or grant this constraint came from, recorded on rejections
            for provenance.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    allow: tuple[object, ...] | None = None
    deny: tuple[object, ...] | None = None
    pattern: str | None = None
    minimum: int | float | None = None
    maximum: int | float | None = None
    # Strict, because a count is an integer: ``true`` and ``"3"`` are not ways to spell one,
    # and a lax field would read both as numbers in a reviewed ceiling.
    max_length: StrictInt | None = None
    min_items: StrictInt | None = None
    max_items: StrictInt | None = None
    each: ArgumentConstraint | None = None
    default: object | None = None
    required: bool = False
    policy: str | None = None

    @property
    def has_default(self) -> bool:
        """Whether a default was configured, including an explicit default of ``None``."""
        return "default" in self.model_fields_set

    def _reject(self, name: str, rule: Rule, reason: str, value: object) -> RejectedArgument:
        """Build a rejection carrying this constraint's provenance."""
        return RejectedArgument(
            name=name, rule=rule, reason=reason, policy=self.policy, value=value
        )

    def check(self, name: str, value: object) -> RejectedArgument | None:
        """Test one value against every rule in this constraint.

        Rules are evaluated allow-set, deny-set, max-length, pattern, minimum, maximum,
        min-items, max-items, each, and the first violation is returned: reporting one
        concrete reason is more actionable than a list, and the order runs from the coarsest
        rule to the finest. Membership comes first; then size before content, for a string
        (its length, then its pattern — which also bounds what a regular expression is run
        over) and again for a collection (how many items, then each of them).

        The single-value rules are scalar-only but for one asymmetry: ``deny`` is read
        element-wise and they are not. It walks a proposed container — a mapping's values and
        its keys, the fields of a pydantic model or a dataclass, any other collection that is
        not a ``str`` or ``bytes``, and on through nesting as far as
        :data:`_DENY_DEPTH_LIMIT` — and rejects the value if anything inside it is denied, if
        the container was too deep to finish reading, or if it holds an object nothing can be
        read out of. ``allow``, ``pattern``, ``max_length`` and the bounds compare the value
        as a whole and so reject a container outright, ``allow`` as ``allow-set`` and the
        others as ``not-comparable``. That is deliberate and not an oversight to tidy up:
        reading denial element-wise only ever *narrows* what a principal may pass, while
        reading permission the same way would widen it.

        Permission is read element-wise only where the constraint asks for it, with ``each``.
        The value must then be a list, tuple, set or frozenset, and every element is checked
        against the nested constraint exactly as a lone value would be. The first element
        that fails rejects the whole argument under the rule ``each``, with a reason naming
        that element's own rejection — and, for a list or a tuple, its index; a set has no
        order to count in. No element is dropped to make the rest acceptable.

        Every rule reads a typed value as a grant could have spelled it. A grant is JSON and
        a validated argument is a Python object, so an ``Enum`` member is compared as its
        value, a ``UUID`` and a ``Path`` as their text, ``bytes`` as the text they encode —
        without which an allow-set over such a parameter refuses everything and a deny-set
        over it refuses nothing. The elements under ``each`` are read the same way.

        Args:
            name: The parameter name, used to label a rejection.
            value: The proposed value.

        Returns:
            ``None`` if the value is acceptable, otherwise the rejection describing the first
            rule it violated. Never raises, whatever the proposal holds.
        """
        return self._check(name, value, depth=0)

    def _check(self, name: str, value: object, *, depth: int) -> RejectedArgument | None:
        """Apply :meth:`check`, ``depth`` levels of ``each`` below the argument itself."""
        # The scalar rules read a typed value as a grant could have spelled it. For a value
        # already in JSON's vocabulary, and for a container, ``spelled`` is the value itself.
        spelled = _spelled(value)

        if self.allow is not None and not any(
            _same_value(value, m) or _same_value(spelled, m) for m in self.allow
        ):
            return self._reject(
                name, "allow-set", "Value is not one of the permitted values", value
            )

        if self.deny is not None:
            try:
                hit = _deny_hit(value, self.deny)
            except Exception:
                # A container whose iteration raises is one that could not be read, and this
                # method promises not to raise. Fail closed, like every other unread value.
                hit = "unreadable"
            match hit:
                case "value":
                    return self._reject(name, "deny-set", "Value is explicitly denied", value)
                case "element":
                    return self._reject(
                        name, "deny-set", "Value contains an explicitly denied value", value
                    )
                case "depth":
                    # Fail closed: part of the proposal was never read, so nothing in it can
                    # be shown to be permitted.
                    return self._reject(
                        name,
                        "deny-set",
                        "Value is nested too deeply to be read against the denied values",
                        value,
                    )
                case "unreadable":
                    # The same rule, for an object rather than a depth: nothing can be read
                    # out of it, so nothing shows it is not one of the denied values.
                    return self._reject(
                        name,
                        "deny-set",
                        "Value cannot be read against the denied values",
                        value,
                    )

        if self.max_length is not None:
            length = _text_length(value, spelled)
            if length is None:
                return self._reject(
                    name,
                    "not-comparable",
                    "Value is not a string and cannot be compared against a maximum length",
                    value,
                )
            if length > self.max_length:
                return self._reject(
                    name,
                    "max-length",
                    f"Value is longer than the maximum length of {self.max_length}",
                    value,
                )

        if self.pattern is not None:
            if not isinstance(spelled, str):
                return self._reject(
                    name,
                    "not-comparable",
                    "Value is not a string and cannot be matched against a pattern",
                    value,
                )
            compiled = _compiled(self.pattern)
            if compiled is None:
                # Fail closed: the grant is malformed, so nothing can be shown to satisfy it.
                return self._reject(
                    name,
                    "pattern",
                    "Value cannot be checked because the configured pattern is invalid",
                    value,
                )
            if compiled.fullmatch(spelled) is None:
                return self._reject(
                    name,
                    "pattern",
                    f"Value does not match the required pattern {self.pattern!r}",
                    value,
                )

        if self.minimum is not None:
            number = _as_number(spelled)
            if number is None:
                return self._reject(
                    name,
                    "not-comparable",
                    "Value is not a number and cannot be compared against a minimum",
                    value,
                )
            # A bound that is itself NaN answers False to every comparison, so ``<`` alone
            # would refuse nothing. It is tested for first and refuses everything, which is
            # what a NaN ``maximum`` already does through :func:`_exceeds`.
            if self.minimum != self.minimum or number < self.minimum:
                return self._reject(
                    name, "minimum", f"Value is below the minimum of {self.minimum}", value
                )

        if self.maximum is not None:
            number = _as_number(spelled)
            if number is None:
                return self._reject(
                    name,
                    "not-comparable",
                    "Value is not a number and cannot be compared against a maximum",
                    value,
                )
            if _exceeds(number, self.maximum):
                return self._reject(
                    name, "maximum", f"Value is above the maximum of {self.maximum}", value
                )

        if self.min_items is not None or self.max_items is not None:
            count = _item_count(spelled)
            if count is None:
                limit = "minimum" if self.min_items is not None else "maximum"
                return self._reject(
                    name,
                    "not-comparable",
                    f"Value is not a collection and cannot be compared against a {limit} "
                    "number of items",
                    value,
                )
            if self.min_items is not None and count < self.min_items:
                return self._reject(
                    name,
                    "min-items",
                    f"Value holds fewer than the minimum of {self.min_items} items",
                    value,
                )
            if self.max_items is not None and count > self.max_items:
                return self._reject(
                    name,
                    "max-items",
                    f"Value holds more than the maximum of {self.max_items} items",
                    value,
                )

        if self.each is not None:
            return self._check_elements(name, value, spelled, self.each, depth)

        return None

    def _check_elements(
        self,
        name: str,
        value: object,
        spelled: object,
        each: ArgumentConstraint,
        depth: int,
    ) -> RejectedArgument | None:
        """Hold every element of a proposed collection to ``each``, and reject it whole.

        The rejection carries the collection, not the element: it is the argument that is
        refused, and the argument is what a default replaces. The reason ends with the
        element's own reason so that whatever that sentence quotes -- a pattern, a bound --
        sits where it always sits, at the end, for a reader that withholds it.
        """
        if not isinstance(spelled, _COLLECTIONS):
            return self._reject(
                name, "each", "Value is not a collection, so its elements cannot be checked", value
            )
        if depth >= _EACH_DEPTH_LIMIT:
            # Fail closed on a constraint nested past what could have been reviewed. A store
            # refuses one at the write, so this is the backstop for one built some other way.
            return self._reject(
                name,
                "each",
                "Value cannot be checked because its element rules nest too deep",
                value,
            )
        ordered = isinstance(spelled, list | tuple)
        try:
            for index, element in enumerate(spelled):
                found = each._check(name, element, depth=depth + 1)
                if found is not None:
                    which = f"Element at index {index}" if ordered else "An element"
                    return self._reject(
                        name, "each", f"{which} is not acceptable: {found.reason}", value
                    )
        except Exception:
            # A collection whose iteration raises could not be read to the end, and this
            # method promises not to raise. Fail closed, like every other unread value.
            return self._reject(name, "each", "Value could not be read element by element", value)
        return None

    def intersected_with(self, other: ArgumentConstraint) -> ArgumentConstraint:
        """Return the constraint satisfying both this one and ``other``.

        The counterpart to :meth:`ConstraintSet.merged_with`, which *overrides*. Layering a
        ceiling declared in reviewed policy text over a principal's grant must never widen
        what they may pass, so every rule composes in the tightening direction: allow-sets
        intersect, deny-sets union, bounds and the length and item limits move inward,
        ``required`` is sticky, and two patterns must both match in full. ``each`` composes
        the same way one level down: where both sides govern the elements the two element
        constraints intersect, and where only one does, its rule on them stands.

        ``default`` and ``policy`` come from the receiver where it has them. A ceiling
        declares no default -- a per-principal default is grant data, not reviewed logic --
        and the receiver's ``policy`` names the specific, per-principal layer, while the
        layer being intersected in is already named by the decision's determining policies,
        which the envelope and the audit record carry.

        Args:
            other: The constraint to narrow by.

        Returns:
            A constraint no value satisfies unless it satisfies both. It may well be
            unsatisfiable -- two disjoint allow-sets intersect to none, and nothing then
            passes, which is the fail-closed direction.
        """
        fields: dict[str, object] = {
            "deny": _union(self.deny, other.deny),
            "pattern": _both_patterns(self.pattern, other.pattern),
            "minimum": _tighter(self.minimum, other.minimum, loosen=min),
            "maximum": _tighter(self.maximum, other.maximum, loosen=max),
            "max_length": _tighter(self.max_length, other.max_length, loosen=max),
            "min_items": _tighter(self.min_items, other.min_items, loosen=min),
            "max_items": _tighter(self.max_items, other.max_items, loosen=max),
            "required": self.required or other.required,
            "policy": self.policy or other.policy,
        }
        if self.each is None or other.each is None:
            fields["each"] = self.each if self.each is not None else other.each
        else:
            fields["each"] = self.each.intersected_with(other.each)
        if self.allow is None or other.allow is None:
            fields["allow"] = self.allow if self.allow is not None else other.allow
        else:
            fields["allow"] = tuple(
                member
                for member in self.allow
                if any(_same_value(member, permitted) for permitted in other.allow)
            )
        # Named only when one side configured one, because ``has_default`` is read off
        # ``model_fields_set``: naming the field unconditionally would turn "no default" into
        # "a default of None" and start injecting it.
        if self.has_default:
            fields["default"] = self.default
        elif other.has_default:
            fields["default"] = other.default
        return ArgumentConstraint.model_validate(fields)

    def inconsistencies(self) -> tuple[str, ...]:
        """Every way this constraint contradicts itself, as sentences an operator can act on.

        A constraint is *data*, so nothing stops one being written that no value can satisfy
        -- ``minimum=100, maximum=10`` constructs without complaint -- or one whose own
        default it would reject. Left alone, both are discovered at call time as a refusal of
        everything, by whoever happens to call next. This is the check that moves that
        discovery to the moment the grant is written, and
        :meth:`~sentrykit.stores.base.GrantStore.grant` runs it there.

        These things are checked:

        1. The ``pattern`` compiles.
        2. ``minimum`` is not above ``maximum``, ``min_items`` is not above ``max_items``,
           and no length or item limit is negative.
        3. The rules agree on what kind of value they govern. A pattern, a length or a bound
           is written about one value and ``each`` and the item limits about a collection,
           so a constraint carrying both refuses everything; so does a ``pattern`` or a
           ``max_length`` beside a numeric bound, since those two govern a string and a bound
           a number.
        4. The constraint under ``each`` is itself coherent, carries no ``default`` and no
           ``required`` -- an element is never refilled and never required, only the argument
           is -- and nests no deeper than three levels.
        5. Every ``allow`` member satisfies this constraint's other rules. A permitted value
           the pattern or the bounds reject is dead configuration: a reviewer reading the
           allow-set believes it is reachable. This is also what reports ``allow`` beside
           ``each``: a permitted single value is not a collection.
        6. A configured ``default`` satisfies this constraint. Without this the way to defeat
           a constraint is to *stop proposing a value*, since an omitted argument is filled
           from the default rather than filtered.

        The last two delegate to :meth:`check`, so what a grant promises at the write and
        what the filter enforces at the call cannot drift apart.

        Returns:
            One sentence per problem, or an empty tuple when the constraint is coherent. A
            fault in the rules themselves -- the first four checks -- short-circuits the
            value-level ones: :meth:`check` rejects nearly everything under such a fault, so
            probing the allow-set and the default would restate it once per value.
        """
        return self._inconsistencies(element=False)

    def _each_levels(self) -> int:
        """Count how many levels of ``each`` this constraint nests, itself included."""
        levels, node = 0, self.each
        while node is not None:
            levels, node = levels + 1, node.each
        return levels

    def _inconsistencies(self, *, element: bool) -> tuple[str, ...]:
        """Apply :meth:`inconsistencies`, to an argument's constraint or to one under ``each``."""
        structural: list[str] = []
        for bound, value in (("minimum", self.minimum), ("maximum", self.maximum)):
            if value is not None and value != value:
                structural.append(f"{bound} is not a number, so no value can satisfy it")
        if self.pattern is not None and _compiled(self.pattern) is None:
            structural.append(f"pattern {self.pattern!r} is not a valid regular expression")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            structural.append(
                f"minimum {self.minimum} is above maximum {self.maximum}, "
                "so no value can satisfy both"
            )
        if self.allow is not None and not self.allow:
            # The one rule that can never be satisfied, and the quietest: ``allow: []``
            # constructs and stores without complaint, then rejects every value. It is
            # reported here rather than left to :meth:`check` for the same reason inverted
            # bounds are -- the fault is in the written constraint, not in whoever calls next.
            #
            # Only a *written* constraint reaches this method (a grant write and
            # :func:`parse_ceiling`); an allow-set emptied by
            # :meth:`intersected_with` is never re-checked, so narrowing two disjoint
            # allow-sets to none stays the fail-closed outcome it is meant to be.
            structural.append("an empty allow-set permits no value, so no value can satisfy it")
        structural.extend(self._shape_inconsistencies(element=element))
        if structural:
            return tuple(structural)

        problems: list[str] = []
        for member in self.allow or ():
            rejection = self.check(_PROBE, member)
            if rejection is not None:
                problems.append(
                    f"permitted value {member!r} does not satisfy the constraint's own "
                    f"rules: {rejection.reason}"
                )
        if self.has_default and not element:
            rejection = self.check(_PROBE, self.default)
            if rejection is not None:
                # The default *value* is deliberately absent from the message, for the same
                # reason :meth:`describe` withholds it: a per-principal default can itself be
                # sensitive, and this sentence travels into logs and error payloads.
                problems.append(
                    f"the configured default does not satisfy the constraint's own rules: "
                    f"{rejection.reason}"
                )
        return tuple(problems)

    def _shape_inconsistencies(self, *, element: bool) -> list[str]:
        """Name the faults in the length, item and element rules. See :meth:`inconsistencies`."""
        found: list[str] = []
        limits = (
            ("max_length", self.max_length, "length"),
            ("min_items", self.min_items, "number of items"),
            ("max_items", self.max_items, "number of items"),
        )
        for rule, limit, measure in limits:
            if limit is not None and limit < 0:
                found.append(f"{rule} is {limit}, and a {measure} cannot be negative")
        if (
            self.min_items is not None
            and self.max_items is not None
            and self.min_items > self.max_items
        ):
            found.append(
                f"min_items {self.min_items} is above max_items {self.max_items}, "
                "so no collection can satisfy both"
            )

        def present(*rules: str) -> str:
            return ", ".join(rule for rule in rules if getattr(self, rule) is not None)

        single = present("pattern", "max_length", "minimum", "maximum")
        plural = present("min_items", "max_items", "each")
        if single and plural:
            found.append(
                f"a rule about one value ({single}) is combined with a rule about a "
                f"collection ({plural}), so no value can satisfy both"
            )
        bounds = present("minimum", "maximum")
        if self.max_length is not None and bounds:
            found.append(
                f"max_length governs a string and {bounds} a number, so no value can satisfy both"
            )
        if self.pattern is not None and bounds:
            # The same contradiction through the other string rule: a pattern is matched
            # against text and nothing else, and a bound refuses whatever is not a number.
            found.append(
                f"pattern governs a string and {bounds} a number, so no value can satisfy both"
            )

        if element and self.has_default:
            found.append(
                "a default is set on an element rule, where it is never applied: "
                "an element is not refilled, only the argument is"
            )
        if element and self.required:
            found.append(
                "required is set on an element rule, where it means nothing: "
                "it is the argument that is required, not an element of it"
            )
        if self.each is not None:
            # Counted once, from the argument's own constraint, which is also what bounds
            # the recursion below: an element constraint is only reached through a parent
            # that has already been found shallow enough.
            levels = 0 if element else self._each_levels()
            if levels > _EACH_DEPTH_LIMIT:
                found.append(
                    f"each is nested {levels} levels deep, and at most {_EACH_DEPTH_LIMIT} "
                    "are applied"
                )
            else:
                found.extend(
                    f"each: {problem}" for problem in self.each._inconsistencies(element=True)
                )
        return found

    def describe(self) -> dict[str, object]:
        """Summarize the rules, for the "here is what you *may* pass" half of an error.

        Only the rules that were actually configured appear. The default *value* never does —
        a caller is told that one exists, not what it is, since a per-principal default can
        itself be sensitive (someone else's tenant id, say).

        The constraint under ``each`` is described as its rules alone, nested under that key:
        ``policy``, ``required`` and ``has_default`` are facts about the argument, and an
        element has none of them.
        """
        described = self._described_rules()
        if self.policy is not None:
            described["policy"] = self.policy
        described["required"] = self.required
        described["has_default"] = self.has_default
        return described

    def _described_rules(self) -> dict[str, object]:
        """Render the configured rules, without the facts that belong to the argument."""
        described: dict[str, object] = {}
        if self.allow is not None:
            described["allow"] = list(self.allow)
        if self.deny is not None:
            described["deny"] = list(self.deny)
        if self.pattern is not None:
            described["pattern"] = self.pattern
        if self.minimum is not None:
            described["minimum"] = self.minimum
        if self.maximum is not None:
            described["maximum"] = self.maximum
        if self.max_length is not None:
            described["max_length"] = self.max_length
        if self.min_items is not None:
            described["min_items"] = self.min_items
        if self.max_items is not None:
            described["max_items"] = self.max_items
        if self.each is not None:
            described["each"] = self.each._described_rules()
        return described


class ConstraintSet(BaseModel):
    """Every argument constraint that applies to one principal for one action.

    Attributes:
        arguments: Parameter name to its constraint. Parameters absent from this mapping are
            unconstrained.
    """

    model_config = ConfigDict(frozen=True)

    arguments: dict[str, ArgumentConstraint] = Field(default_factory=dict)

    def __bool__(self) -> bool:
        """Whether this set constrains anything at all."""
        return bool(self.arguments)

    def merged_with(self, other: ConstraintSet) -> ConstraintSet:
        """Return this set with ``other`` layered on top, per argument.

        Used to let a wildcard (``"*"``) constraint set supply the baseline that an
        action-specific set refines. Overriding is whole-constraint, not field-by-field: an
        action-specific entry for an argument replaces the wildcard entry for it outright,
        which keeps "what applies here" answerable by reading one object.
        """
        return ConstraintSet(arguments={**self.arguments, **other.arguments})

    def intersected_with(self, other: ConstraintSet) -> ConstraintSet:
        """Return the set satisfying both, argument by argument.

        Where both sets constrain an argument, the two constraints intersect; where only one
        does, that one applies unchanged. Unlike :meth:`merged_with` this can only ever
        narrow, which is what makes it the safe direction for layering a ceiling declared in
        reviewed policy text over a principal's grants.

        Args:
            other: The set to narrow by.

        Returns:
            The intersected set.
        """
        arguments = dict(self.arguments)
        for name, constraint in other.arguments.items():
            existing = arguments.get(name)
            arguments[name] = (
                constraint if existing is None else existing.intersected_with(constraint)
            )
        return ConstraintSet(arguments=arguments)

    def filter(self, proposed: Mapping[str, object]) -> FilterResult:
        """Split proposed arguments into those the policy accepts and those it does not.

        Args:
            proposed: What the caller asked for.

        Returns:
            The kept arguments and the rejections. Never raises — turning a rejection into an
            error is ``arg_handling``'s decision, made by the engine.
        """
        kept: dict[str, object] = {}
        rejected: list[RejectedArgument] = []
        for name, value in proposed.items():
            constraint = self.arguments.get(name)
            if constraint is None:
                # Unconstrained: the coarse Cedar gate already permitted this call, and an
                # empty constraint set must not mean "forbid everything".
                kept[name] = value
                continue
            rejection = constraint.check(name, value)
            if rejection is None:
                kept[name] = value
            else:
                rejected.append(rejection)
        return FilterResult(kept=kept, rejected=tuple(rejected))

    def inject_defaults(
        self,
        kept: Mapping[str, object],
        parameters: Collection[str],
        *,
        accept_unlisted: bool = False,
    ) -> DefaultsResult:
        """Fill in per-principal defaults for arguments the caller did not supply.

        A default never overrides a value that survived filtering — the caller's own valid
        input wins. Defaults are injected for dropped arguments too, which is what makes
        ``lenient`` handling useful: an over-broad request is narrowed rather than refused.
        Nothing is trimmed to a bound — the value the principal may not have was already
        rejected by :meth:`filter`, and what lands here is the gap it left.

        Every default is checked against its own constraint before it is injected, and one
        that fails is withheld rather than substituted. Without that check the way to defeat
        a constraint would be to *stop proposing a value*: a supplied value is filtered, an
        omitted one is filled in, and only the first path ran a check. The write-time check
        in :meth:`ArgumentConstraint.inconsistencies` is what a grant store enforces so this
        situation cannot be stored at all; this is the backstop for a constraint set that
        reached the decision path some other way, and like :meth:`filter` it reports rather
        than raises.

        Args:
            kept: Arguments that survived :meth:`filter`.
            parameters: Parameter names the target callable actually accepts. Defaults for
                anything else are skipped, so a stale grant cannot make a call fail with an
                unexpected keyword argument.
            accept_unlisted: Whether a default may be injected for a name ``parameters`` does
                not list. A callable declaring ``**kwargs`` accepts names its signature never
                spells, so a default for one of them is deliverable and withholding it would
                turn every constraint on a kwargs-only argument into a rule that rejects and
                refills nothing. It defaults to ``False`` because the caller is the only side
                that knows: for an ordinary signature the name filter above is what keeps a
                stale grant from making a call fail with an unexpected keyword argument, and
                that protection has to stay on unless it is explicitly stood down.

        Returns:
            The completed argument mapping, the subset that was injected, and the defaults
            that were withheld.
        """
        arguments: dict[str, object] = dict(kept)
        applied: dict[str, object] = {}
        withheld: list[RejectedArgument] = []
        for name, constraint in self.arguments.items():
            if name in arguments or not constraint.has_default:
                continue
            if name not in parameters and not accept_unlisted:
                continue
            rejection = constraint.check(name, constraint.default)
            if rejection is not None:
                # Withheld, not substituted and not coerced: the constraint says this value
                # may not be used, and it does not stop saying so because the policy is the
                # one proposing it. The argument then falls to ``missing_required`` if the
                # constraint requires it, and to the callable's own default if it does not.
                _LOGGER.error(
                    "Configured default does not satisfy its own constraint; not injecting",
                    extra={"argument": name, "rule": rejection.rule, "policy": constraint.policy},
                )
                withheld.append(
                    RejectedArgument(
                        name=name,
                        rule=rejection.rule,
                        reason=(
                            "The configured default does not satisfy its own constraint "
                            "and was not applied"
                        ),
                        policy=constraint.policy,
                    )
                )
                continue
            arguments[name] = constraint.default
            applied[name] = constraint.default
        return DefaultsResult(arguments=arguments, applied=applied, withheld=tuple(withheld))

    def missing_required(self, present: Collection[str]) -> tuple[str, ...]:
        """Name the required arguments that are still absent after defaults were injected.

        Args:
            present: Argument names that now have a value.

        Returns:
            The names of required arguments with neither a supplied value nor a default —
            each one a :class:`~sentrykit.errors.DefaultUnavailable`.
        """
        return tuple(
            name
            for name, constraint in self.arguments.items()
            if constraint.required and name not in present
        )

    def inconsistencies(self) -> tuple[str, ...]:
        """Every self-contradiction across the whole set, each labelled with its argument.

        The set-level entry point for :meth:`ArgumentConstraint.inconsistencies`, used where
        a whole set is written or loaded at once rather than one constraint at a time.

        Returns:
            One sentence per problem, or an empty tuple when every constraint is coherent.
        """
        return tuple(
            f"argument {name!r}: {problem}"
            for name, constraint in self.arguments.items()
            for problem in constraint.inconsistencies()
        )

    def describe(self) -> dict[str, object]:
        """Summarize every constraint, for the allowed-set half of an error payload."""
        return {name: constraint.describe() for name, constraint in self.arguments.items()}


CEILING_RULES: Final = (
    "allow",
    "deny",
    "pattern",
    "minimum",
    "maximum",
    "max_length",
    "min_items",
    "max_items",
    "each",
    "required",
)
"""The rules a policy-declared ceiling may set.

``default`` is absent on purpose. :meth:`ArgumentConstraint.describe` already withholds a
default *value* from callers because a per-principal default can itself be sensitive -- it is
someone's tenant id, not a rule -- so it is grant data, and reviewed policy text is where
rules live. ``policy`` is absent because sentrykit fills it in with the id of the policy that
carried the declaration; a self-reported provenance would be unverifiable.
"""

_BACKREFERENCE: Final = re.compile(r"\\[1-9]")
"""A numbered backreference, which cannot survive being composed with another pattern."""

_ELEMENT_RULES: Final = tuple(rule for rule in CEILING_RULES if rule != "required")
"""The rules a ceiling may set on the elements of a collection, under ``each``.

Every rule but ``required``: it is the argument that a call cannot proceed without, and an
element of it is never required on its own.
"""


def _declared_rules(rules: object, *, policy: str, name: str, element: bool) -> dict[str, object]:
    """Read one declared object of rules into constraint fields, refusing unknown names.

    Applied to the rules for an argument and again, through ``each``, to the rules for its
    elements, so a name a ceiling may not set is refused at whatever depth it was written.

    Args:
        rules: The JSON value declared for the argument, or for its elements.
        policy: Id of the policy that carried the declaration.
        name: The argument the declaration is for.
        element: Whether these are the rules under ``each`` rather than the argument's own.

    Returns:
        The fields to build an :class:`ArgumentConstraint` from.

    Raises:
        ConfigurationError: If ``rules`` is not a JSON object, or names a rule that may not
            be set there.
    """
    where = f"the elements of argument {name!r}" if element else f"argument {name!r}"
    if not isinstance(rules, dict):
        raise ConfigurationError(
            f"policy {policy!r} declares a ceiling for {where} that is not a JSON object of rules"
        )
    permitted = _ELEMENT_RULES if element else CEILING_RULES
    fields: dict[str, object] = {}
    for rule, value in rules.items():
        if rule not in permitted:
            raise ConfigurationError(
                f"policy {policy!r} declares {rule!r} for {where}; "
                f"{'an element rule' if element else 'a ceiling'} "
                f"may set only {', '.join(permitted)}"
                + (
                    " -- a default is per-principal grant data, not reviewed logic"
                    if rule == "default"
                    else ""
                )
            )
        if rule == "each":
            fields[rule] = _declared_rules(value, policy=policy, name=name, element=True)
        else:
            # Sequences arrive from JSON as lists; the model wants tuples, and coercing here
            # keeps a later error about the *rule* rather than about a container type.
            fields[rule] = tuple(value) if isinstance(value, list) else value
    return fields


def parse_ceiling(declaration: str | None, *, policy: str) -> ConstraintSet:
    """Parse an argument ceiling declared in reviewed policy text.

    A ceiling is a compact JSON object mapping an argument name to the rules that bound it::

        {"limit": {"maximum": 100}, "region": {"allow": ["eu", "us"]}}

    A collection argument is bounded through ``each``, whose value is another object of
    rules, for its elements::

        {"regions": {"max_items": 5, "each": {"allow": ["eu", "us"]}}}

    It reaches sentrykit as a Cedar annotation value, and Cedar type-checks annotation values
    not at all -- a policy carrying a nonsense one validates clean. Every check is therefore
    ours, and every one of them happens **here**, at load, so a malformed declaration fails
    at wiring rather than silently enforcing nothing at decision time.

    Args:
        declaration: The annotation's value. A valueless annotation arrives as ``None``.
        policy: Id of the policy that carried it, recorded on every constraint so a rejection
            names the reviewed file it came from.

    Returns:
        The declared ceiling.

    Raises:
        ConfigurationError: If the declaration is absent, is not a JSON object of objects,
            names a rule a ceiling may not set, carries a value of the wrong type, declares a
            pattern that will not compile or that carries a backreference, or describes a
            constraint no value could satisfy.
    """
    if declaration is None or not declaration.strip():
        # An annotation that declares nothing enforces nothing, and a reviewer reading the
        # file would believe a ceiling exists. That is the silent failure this whole function
        # is arranged to prevent, so it is an error rather than an empty set.
        raise ConfigurationError(f"policy {policy!r} declares an empty argument ceiling")

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        # JSON allows a key twice and a parser keeps the last. In a ceiling that reads
        # ``{"maximum": 100, "maximum": 999999999}`` as the larger number, with the smaller
        # one sitting first in the file for a reviewer to find.
        keys = [key for key, _ in pairs]
        repeated = sorted({key for key in keys if keys.count(key) > 1})
        if repeated:
            raise ConfigurationError(
                f"policy {policy!r} declares an argument ceiling that names "
                f"{', '.join(map(repr, repeated))} more than once"
            )
        return dict(pairs)

    try:
        parsed = json.loads(declaration, object_pairs_hook=unique)
    except json.JSONDecodeError as exc:
        raise ConfigurationError(
            f"policy {policy!r} declares an argument ceiling that is not valid JSON: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ConfigurationError(
            f"policy {policy!r} declares an argument ceiling that is not a JSON object; "
            'expected {"<argument>": {"<rule>": <value>}}'
        )

    arguments: dict[str, ArgumentConstraint] = {}
    for name, rules in parsed.items():
        fields = _declared_rules(rules, policy=policy, name=name, element=False)
        try:
            constraint = ArgumentConstraint.model_validate({**fields, "policy": policy})
        except ValidationError as exc:
            raise ConfigurationError(
                f"policy {policy!r} declares a ceiling for argument {name!r} that does not "
                f"type-check: {exc.errors()[0]['msg']}"
            ) from exc
        governed: ArgumentConstraint | None = constraint
        while governed is not None:
            # The element patterns too: ``each`` intersects with a grant's ``each``, and
            # the patterns inside compose exactly as the argument's own do.
            if governed.pattern is not None and _BACKREFERENCE.search(governed.pattern):
                raise ConfigurationError(
                    f"policy {policy!r} declares a pattern carrying a backreference for "
                    f"argument {name!r}; a ceiling's pattern is composed with the "
                    "principal's own, which renumbers its groups"
                )
            governed = governed.each
        problems = constraint.inconsistencies()
        if problems:
            raise ConfigurationError(
                f"policy {policy!r} declares a ceiling for argument {name!r} that cannot be "
                "satisfied: " + "; ".join(problems)
            )
        arguments[name] = constraint

    if not arguments:
        raise ConfigurationError(f"policy {policy!r} declares an empty argument ceiling")
    return ConstraintSet(arguments=arguments)
