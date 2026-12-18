"""Masking — the step that runs immediately before every audit write.

The reasoning in one line: anything written to an append-only store is permanent, so a raw
sensitive value written there cannot be withdrawn, and masking at read or report time is too
late by definition. The consequence: masking on the audit path is *not* configurable. The
``redaction`` setting governs the caller-facing envelope and the operational logs; it cannot
switch off the mask before an immutable write.

Four strategies, trading recoverability against exposure:

``redact``
    Replace the value outright. Nothing survives — use it for values that have no analytical
    use at all.
``partial``
    Keep a short suffix (``****4321``). Enough for a human to recognize a record, not enough
    to reconstruct the value.
``hmac``
    Keyed digest. **The default**, because it is the only one that lets an auditor correlate
    records — "the same account appears in these fourteen decisions" — without the store ever
    holding the account number. Unkeyed hashing would not do: a low-entropy value like a
    customer id is trivially recovered from a plain digest by enumeration.
``tokenize``
    Reversible, via a mapping held in a separate vault. The audit store holds only the token;
    the vault is mutable and can honor an erasure request, which is exactly why the two must
    not be the same store.

A field selects its strategy three ways, most specific first:

1. **A policy obligation** — ``@obligations("mask:customer_id, redact:ssn")`` on a
   determining policy. Policy wins, because an obligation is reviewed logic.
2. **A signature annotation** — ``Annotated[str, Sensitive("hmac")]`` on the protected
   callable's parameter. The developer's declared default.
3. **The configured default strategy**, for anything an obligation named without a verb.
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import hmac
import math
import os
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import (
    Annotated,
    Final,
    Literal,
    Protocol,
    get_args,
    get_origin,
    get_type_hints,
    runtime_checkable,
)

from pydantic import BaseModel
from pydantic_core import to_jsonable_python

from sentrykit.config import Settings
from sentrykit.constraints import RejectedArgument
from sentrykit.errors import ConfigurationError

__all__ = [
    "MASK_VERBS",
    "RECORD_DEPTH_LIMIT",
    "TOO_DEEP",
    "HmacStrategy",
    "MaskStrategy",
    "MaskStrategyName",
    "Masker",
    "PartialStrategy",
    "RedactStrategy",
    "Sensitive",
    "TokenVault",
    "TokenizeStrategy",
    "sensitive_fields",
    "sensitive_paths",
]

MaskStrategyName = Literal["redact", "partial", "hmac", "tokenize"]
"""The four masking strategies a value can be written through."""

MASK_VERBS: Final[frozenset[str]] = frozenset({"mask", "redact", "partial", "hmac", "tokenize"})
"""Obligation verbs that select a masking strategy.

``mask`` means "use the configured default"; the other four name a strategy outright. An
obligation whose verb is not in this set — ``notify:secops``, ``justify`` — is not a masking
instruction and passes through untouched, to be discharged by the host.
"""

REDACTED: Final = "[redacted]"
"""What :class:`RedactStrategy` substitutes. A fixed marker, so it is greppable in a log."""

_STRATEGY_BY_VERB: Final[dict[str, MaskStrategyName]] = {
    "redact": "redact",
    "partial": "partial",
    "hmac": "hmac",
    "tokenize": "tokenize",
}
"""The obligation verbs that name a strategy outright.

``mask`` is deliberately absent: it means "whatever the configuration says", so it resolves
against :attr:`Masker._default` rather than against a fixed name.
"""

RECORD_DEPTH_LIMIT: Final = 32
"""How many containers deep a value is rendered into a record.

A proposal is caller input and can be nested without bound or contain itself. Past this the
rest is replaced by :data:`TOO_DEEP` — a refusal record has to describe the very proposal
that was refused for being unreadable, so the renderer cannot refuse it too.
"""

TOO_DEEP: Final = "<nested too deeply>"
"""What stands in for the part of a value that sits below :data:`RECORD_DEPTH_LIMIT`."""

_PATTERN_TAIL: Final = re.compile(r"(the required pattern)\b.*", re.DOTALL)
"""A rejection reason from its pattern onward, which is where it quotes the pattern."""

_UNAVAILABLE_HINT: Final[dict[MaskStrategyName, str]] = {
    "hmac": "set SENTRYKIT_HMAC_KEY, or pass key= when building the masker",
    "tokenize": "pass vault= when building the masker",
}
"""What to tell an operator when a strategy was asked for but could not be built."""


def _render(value: object) -> str:
    """Render a value for a strategy that works on text.

    One place, so ``partial``, ``hmac`` and ``tokenize`` agree on what "the value" is — a
    digest that depended on which strategy rendered it would not correlate with itself.
    """
    return value if isinstance(value, str) else str(value)


def _well_formed(text: str) -> str:
    """Return ``text`` as something every JSON reader accepts.

    A Python ``str`` can hold a lone surrogate — a request body produces one from an escape —
    and UTF-8 cannot encode it. Writing it as a JSON escape is not enough either: a strict
    reader refuses the escape too, and a record that cannot be read back cannot be verified.
    So the surrogate is spelled out as the visible text of its escape. Everything else in
    the string is untouched.
    """
    if text.isascii():
        return text
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")
    return text


def type_marker(value: object) -> str:
    """Name a value's type, for a record that cannot hold the value itself.

    The type and nothing else. A ``repr`` is the object's own choice of what to say about
    itself and routinely says too much — a connection string, a token — and a record is the
    one place a leak cannot be taken back.
    """
    kind = type(value)
    return f"<{kind.__module__}.{kind.__qualname__}>"


def withhold_pattern(reason: str) -> str:
    """Return a rejection reason with the pattern it quotes removed.

    A per-principal pattern can embed the very value it fences off, which is why a sensitive
    argument's pattern is masked where the record describes the constraint. The sentence
    explaining a rejection quotes the same pattern, and it reaches the record by another
    road.
    """
    return _PATTERN_TAIL.sub(r"\1", reason)


def _markers_in(annotation: object) -> Sensitive | None:
    """Return the last :class:`Sensitive` marker in an ``Annotated`` annotation, if any."""
    found: Sensitive | None = None
    if get_origin(annotation) is Annotated:
        for item in get_args(annotation)[1:]:
            if isinstance(item, Sensitive):
                found = item
    return found


@functools.lru_cache(maxsize=512)
def _structure_of(kind: type) -> tuple[dict[str, Sensitive], dict[str, object]]:
    """Read where a model or a dataclass declares its sensitive fields, and its field types.

    Cached per class: the answer is a property of the type, and the walk that asks runs on
    every audited decision.

    Returns:
        Field name to its marker, for the fields that carry one; and field name to its
        annotation, for every field, so the walk can carry a declared type down into a value
        that never became an instance of it.
    """
    markers: dict[str, Sensitive] = {}
    hints: dict[str, object] = {}
    if isinstance(kind, type) and issubclass(kind, BaseModel):
        for name, info in kind.model_fields.items():
            hints[name] = info.annotation
            for item in info.metadata:
                if isinstance(item, Sensitive):
                    markers[name] = item
        return markers, hints
    try:
        declared = get_type_hints(kind, include_extras=True)
    except Exception:
        return markers, hints
    for name, annotation in declared.items():
        hints[name] = annotation
        marker = _markers_in(annotation)
        if marker is not None:
            markers[name] = marker
    return markers, hints


def _structured_type(annotation: object) -> type | None:
    """Find the model or dataclass an annotation is built around, if there is one.

    ``Order``, ``Order | None``, ``list[Order]`` and ``Annotated[Order, ...]`` all answer
    ``Order``. Used only for a value that did *not* validate into its declared type — a raw
    mapping where a model was expected — which has no instance to read markers off.
    """
    if isinstance(annotation, type):
        if issubclass(annotation, BaseModel) or dataclasses.is_dataclass(annotation):
            return annotation
        return None
    for argument in get_args(annotation):
        found = _structured_type(argument)
        if found is not None:
            return found
    return None


@dataclass(frozen=True, slots=True)
class Sensitive:
    """Marks a parameter as sensitive, in the signature of the protected callable.

    Written as annotation metadata, so it travels with the type rather than living in a
    registry someone has to keep in sync:

    ```python
    @protect(action='Action::"tool.lookup"')
    def lookup(account: Annotated[str, Sensitive("hmac")], note: str = "") -> dict[str, str]:
        ...
    ```

    Attributes:
        strategy: Which strategy to apply. ``None`` means "sensitive, use the configured
            default", which is the right spelling when a codebase wants to declare *what* is
            sensitive without deciding *how* it is masked.
    """

    strategy: MaskStrategyName | None = None


@runtime_checkable
class MaskStrategy(Protocol):
    """One way of turning a sensitive value into something safe to persist forever."""

    @property
    def name(self) -> MaskStrategyName:
        """The strategy's name, recorded on the audit record so a reader knows what was done."""
        ...

    def mask(self, value: object, *, field: str) -> object:
        """Mask one value.

        Args:
            value: The raw value. May be of any type the callable accepted.
            field: The argument name, used by keyed strategies so that the same raw value
                under two different field names does not produce the same digest.

        Returns:
            The masked value. Always JSON-renderable, because it is bound for a sink.
        """
        ...


class RedactStrategy:
    """Replace the value with a fixed marker. Nothing survives."""

    name: MaskStrategyName = "redact"

    def mask(self, value: object, *, field: str) -> object:
        """Return :data:`REDACTED`.

        The marker is fixed rather than shaped like the input — no length hint, no type hint
        — because anything derived from the value is something an attacker can work with.
        """
        return REDACTED


class PartialStrategy:
    """Keep a short suffix of the rendered value, mask the rest.

    Args:
        keep: How many trailing characters to preserve.
        placeholder: The character standing in for each masked position.
    """

    name: MaskStrategyName = "partial"

    def __init__(self, keep: int = 4, placeholder: str = "*") -> None:
        # A negative ``keep`` would slice from the wrong end and reveal a prefix, so it is
        # clamped rather than trusted.
        self._keep = max(keep, 0)
        self._placeholder = placeholder

    def mask(self, value: object, *, field: str) -> object:
        """Return the value with everything but its last ``keep`` characters replaced.

        A value at or below ``keep`` characters is fully masked rather than partially
        revealed: the short-value case is exactly where a partial mask would leak the whole
        thing.
        """
        rendered = _render(value)
        if len(rendered) <= self._keep:
            return self._placeholder * len(rendered)
        return self._placeholder * (len(rendered) - self._keep) + rendered[-self._keep :]


class HmacStrategy:
    """Keyed SHA-256 digest — correlatable, not recoverable. The default.

    Args:
        key: The HMAC key, from ``SENTRYKIT_HMAC_KEY``.
        digest_size: How many hex characters of the digest to keep. 32 is ample for
            correlation and keeps a record readable.

    Raises:
        ConfigurationError: If ``key`` is empty. An unkeyed digest of a low-entropy value —
            a customer id, an account number — is recoverable by enumeration, so a missing
            key is a configuration fault rather than something to silently degrade over.
    """

    name: MaskStrategyName = "hmac"

    def __init__(self, key: bytes, *, digest_size: int = 32) -> None:
        if not key:
            raise ConfigurationError(
                "The hmac masking strategy needs a key: an unkeyed digest of a low-entropy "
                "value is recoverable by enumeration. Set SENTRYKIT_HMAC_KEY."
            )
        self._key = key
        self._digest_size = max(digest_size, 1)

    def mask(self, value: object, *, field: str) -> object:
        """Return ``hmac:<hex>``, keyed by the configured key and bound to ``field``.

        The field name is hashed alongside the value with a separator that cannot occur in
        an identifier, so ``customer_id="c-1"`` and ``account="c-1"`` do not collide and a
        correlation across records is a correlation of the *same* field.
        """
        message = f"{field}\x00{_render(value)}".encode()
        digest = hmac.new(self._key, message, hashlib.sha256).hexdigest()
        return f"hmac:{digest[: self._digest_size]}"


class TokenVault(Protocol):
    """The reversible mapping behind :class:`TokenizeStrategy`.

    Deliberately *not* an audit store: it is mutable, so a subject-erasure request can drop
    the mapping and leave the audit chain intact but no longer resolvable. Putting it in the
    append-only store would make the erasure impossible, which is the whole point of masking
    upstream of the write.
    """

    def tokenize(self, value: str, *, field: str) -> str:
        """Return a stable token for ``value``, minting one if this is the first sighting."""
        ...

    def resolve(self, token: str) -> str | None:
        """Return the raw value behind ``token``, or ``None`` if it is unknown or erased."""
        ...


class TokenizeStrategy:
    """Replace the value with a stable token, keeping the mapping in a separate vault.

    Args:
        vault: Where the reversible mapping lives.
    """

    name: MaskStrategyName = "tokenize"

    def __init__(self, vault: TokenVault) -> None:
        self._vault = vault

    def mask(self, value: object, *, field: str) -> object:
        """Return ``token:<id>``, recording the mapping in the vault."""
        return f"token:{self._vault.tokenize(_render(value), field=field)}"


def sensitive_fields(model: type[BaseModel]) -> dict[str, MaskStrategyName | None]:
    """Read the :class:`Sensitive` markers off a protected callable's argument model.

    :class:`~sentrykit.engine.ArgumentSpec` builds that model with
    ``get_type_hints(include_extras=True)``, so ``Annotated`` metadata survives onto
    ``model_fields[...].metadata`` and can be read back here without the engine knowing
    anything about masking.

    Args:
        model: The generated argument model.

    Returns:
        Field name to its declared strategy, ``None`` where the marker named no strategy.
        Fields with no marker are absent.
    """
    declared: dict[str, MaskStrategyName | None] = {}
    for name, info in model.model_fields.items():
        for marker in info.metadata:
            # Last marker wins, so ``Annotated[str, Sensitive(), Sensitive("redact")]`` reads
            # left to right like every other refinement in an annotation.
            if isinstance(marker, Sensitive):
                declared[name] = marker.strategy
    return declared


def sensitive_paths(model: type[BaseModel]) -> frozenset[str]:
    """Name every sensitive place in a callable's arguments, nested ones included.

    The static counterpart of the walk :meth:`Masker.render` makes over values: a top-level
    argument marked :class:`Sensitive` is its own name, and a marked field inside a model or
    a dataclass argument is its dotted path, ``card.number``. Used where there is no value to
    walk — a refusal body is built from an exception, and has to know which locations to
    hide before it has seen anything else.

    Args:
        model: The generated argument model.

    Returns:
        The names and dotted paths. List positions do not appear: ``cards[].number`` in a
        record is ``cards.number`` here.
    """
    found: set[str] = set(sensitive_fields(model))

    def walk(kind: type, prefix: str, depth: int) -> None:
        if depth > RECORD_DEPTH_LIMIT:
            return
        markers, hints = _structure_of(kind)
        for name in markers:
            found.add(f"{prefix}.{name}")
        for name, annotation in hints.items():
            inner = _structured_type(annotation)
            if inner is not None and inner is not kind:
                walk(inner, f"{prefix}.{name}", depth + 1)

    for name, info in model.model_fields.items():
        inner = _structured_type(info.annotation)
        if inner is not None:
            walk(inner, name, 0)
    return frozenset(found)


class Masker:
    """Applies the masking policy for one decision.

    Args:
        strategies: Strategy instances by name. Defaults to the built-in four, with
            ``tokenize`` present only when a vault was supplied.
        default: Which strategy an unqualified ``mask:`` obligation or a bare
            ``Sensitive()`` marker resolves to.
        key: HMAC key, used to build the default :class:`HmacStrategy`.
        vault: Token vault, used to build :class:`TokenizeStrategy`.

    Raises:
        ConfigurationError: If a strategy the configuration needs cannot be built — an
            ``hmac`` default with no key, a ``tokenize`` default with no vault. That check is
            deferred to the moment a field actually resolves to the strategy, not made at
            construction: a masker with no key still masks correctly with ``redact`` and
            ``partial``, and a process that declares nothing sensitive must not be stopped
            from auditing because it never set a key it does not use.
    """

    __slots__ = ("_default", "_strategies")

    def __init__(
        self,
        strategies: Mapping[MaskStrategyName, MaskStrategy] | None = None,
        *,
        default: MaskStrategyName = "hmac",
        key: bytes | None = None,
        vault: TokenVault | None = None,
    ) -> None:
        if default not in _STRATEGY_BY_VERB:
            raise ConfigurationError(
                f"Unknown default masking strategy {default!r}; "
                f"expected one of {sorted(_STRATEGY_BY_VERB)}"
            )
        # ``redact`` and ``partial`` need nothing from the environment, so they are always
        # present; the other two are built only when their dependency was supplied.
        built: dict[MaskStrategyName, MaskStrategy] = {
            "redact": RedactStrategy(),
            "partial": PartialStrategy(),
        }
        if key:
            built["hmac"] = HmacStrategy(key)
        if vault is not None:
            built["tokenize"] = TokenizeStrategy(vault)
        if strategies:
            built.update(strategies)
        self._strategies: dict[MaskStrategyName, MaskStrategy] = built
        self._default: MaskStrategyName = default

    @classmethod
    def from_settings(cls, settings: Settings, *, vault: TokenVault | None = None) -> Masker:
        """Build a masker from :class:`~sentrykit.config.Settings`.

        Args:
            settings: The effective settings, read for ``hmac_key`` and ``mask_default``.
            vault: Token vault, when tokenization is wanted.

        Returns:
            The configured masker.

        Raises:
            ConfigurationError: If the settings ask for a strategy that cannot be built.
        """
        secret = settings.hmac_key
        key = secret.get_secret_value().encode("utf-8") if secret is not None else None
        return cls(default=settings.mask_default, key=key, vault=vault)

    def plan(
        self,
        *,
        declared: Mapping[str, MaskStrategyName | None] | None = None,
        obligations: Sequence[str] = (),
    ) -> dict[str, MaskStrategyName]:
        """Decide which strategy applies to which field, for one decision.

        Args:
            declared: :func:`sensitive_fields` output for the protected callable.
            obligations: The obligations the determining policies attached. Masking verbs are
                consumed; anything else is ignored here and left for the host.

        Returns:
            Field name to the strategy that will mask it. An obligation beats a declaration.
        """
        resolved: dict[str, MaskStrategyName] = {}
        for name, declared_strategy in (declared or {}).items():
            resolved[name] = declared_strategy or self._default

        # Applied second, and unconditionally, so policy overrides code: an obligation is
        # reviewed logic, a ``Sensitive`` marker is one developer's default.
        for obligation in obligations:
            verb, separator, target = obligation.partition(":")
            verb = verb.strip().lower()
            target = target.strip()
            if not separator or verb not in MASK_VERBS or not target:
                # Not a masking instruction — ``notify:secops``, ``justify`` — or a masking
                # verb naming nothing. Either way it is the host's to discharge, not ours.
                continue
            named = _STRATEGY_BY_VERB.get(verb)
            resolved[target] = named if named is not None else self._default
        return resolved

    def mask_value(self, field: str, value: object, strategy: MaskStrategyName) -> object:
        """Mask one value with a named strategy.

        Raises:
            ConfigurationError: If the strategy is not available on this masker. Refusing is
                the only safe answer: the alternative is to fall back to a weaker strategy
                and write the value into a store that cannot be corrected.
        """
        implementation = self._strategies.get(strategy)
        if implementation is None:
            hint = _UNAVAILABLE_HINT.get(strategy, "configure it on the masker")
            raise ConfigurationError(
                f"Masking strategy {strategy!r} was asked for but is not configured; {hint}"
            )
        return implementation.mask(value, field=field)

    def mask_mapping(
        self,
        values: Mapping[str, object],
        plan: Mapping[str, MaskStrategyName],
    ) -> dict[str, object]:
        """Mask every field in ``values`` that ``plan`` names, leaving the rest as they are.

        Args:
            values: Raw argument values.
            plan: The output of :meth:`plan`.

        Returns:
            A new mapping. The input is never mutated — the caller still has to hand the raw
            values to the protected callable.
        """
        if not plan:
            return dict(values)
        return {
            name: (self.mask_value(name, value, plan[name]) if name in plan else value)
            for name, value in values.items()
        }

    def render(
        self,
        name: str,
        value: object,
        *,
        hint: object = None,
        force: MaskStrategyName | None = None,
    ) -> tuple[object, dict[str, MaskStrategyName]]:
        """Render one value into plain JSON, masking the sensitive fields it holds.

        Total, bounded and read-only, because a record has to be buildable for *any*
        argument and must be the same thing each time it is read:

        * what JSON can spell is kept; a model and a dataclass become a record of their
          fields; a typed scalar becomes the form it serializes to;
        * an object with no such form becomes :func:`type_marker` — never its ``repr``;
        * an iterator is named, not read: reading it would consume what the callable is
          about to receive, and a second reading would differ from the first;
        * nesting past :data:`RECORD_DEPTH_LIMIT`, which is also how a structure that
          contains itself ends, becomes :data:`TOO_DEEP`.

        A field marked :class:`Sensitive` *inside* a model or a dataclass is masked where it
        sits. The marker is read off the instance's own class, so it is found at any depth
        and inside any container; ``hint`` supplies the declared type for a value that never
        became an instance — a body that failed validation is still a body full of whatever
        the caller put in it.

        Args:
            name: The argument's name, which roots the path a masked field is reported under.
            value: The value to render.
            hint: The parameter's declared type, when known.
            force: Mask every sensitive field with this strategy instead of its own. The
                caller-facing envelope redacts where the audit trail would digest.

        Returns:
            The rendering, and the path of every field that was masked with the strategy
            that masked it — ``order.card.number``, ``cards[].number``.
        """
        found: dict[str, MaskStrategyName] = {}
        return self._walk(value, name, 0, _structured_type(hint), force, found), found

    def _walk(
        self,
        value: object,
        path: str,
        depth: int,
        hint: type | None,
        force: MaskStrategyName | None,
        found: dict[str, MaskStrategyName],
    ) -> object:
        """Render ``value`` and everything inside it. See :meth:`render`."""
        if isinstance(value, str):
            return _well_formed(value)
        if value is None or isinstance(value, bool | int):
            return value
        if isinstance(value, float):
            # JSON has no NaN and no infinity; a record that drops them to null loses the
            # one thing worth knowing about the proposal.
            return value if math.isfinite(value) else repr(value)
        if depth > RECORD_DEPTH_LIMIT:
            return TOO_DEEP

        members: Iterable[tuple[object, object]] | None = None
        kind: type | None = None
        if isinstance(value, BaseModel):
            members, kind = iter(value), type(value)
        elif dataclasses.is_dataclass(value) and not isinstance(value, type):
            kind = type(value)
            members = ((item.name, getattr(value, item.name)) for item in dataclasses.fields(value))
        elif isinstance(value, Mapping):
            members, kind = value.items(), hint
        if members is not None:
            markers, hints = _structure_of(kind) if kind is not None else ({}, {})
            rendered: dict[str, object] = {}
            for key, item in members:
                field = _well_formed(str(key))
                where = f"{path}.{field}"
                marker = markers.get(field)
                if marker is not None and item is not None:
                    strategy = force or marker.strategy or self._default
                    rendered[field] = self.mask_value(where, item, strategy)
                    found[where] = strategy
                    continue
                # A key the declared type does not name keeps the type itself as its hint,
                # which is what carries ``dict[str, Card]`` down to each ``Card``.
                below = _structured_type(hints[field]) if field in hints else hint
                rendered[field] = self._walk(item, where, depth + 1, below, force, found)
            return rendered

        if isinstance(value, list | tuple | set | frozenset):
            # A set has no order of its own, and a record has to be the same bytes whenever
            # it is rebuilt from the same decision.
            items = sorted(value, key=repr) if isinstance(value, set | frozenset) else value
            return [self._walk(item, f"{path}[]", depth + 1, hint, force, found) for item in items]
        if isinstance(value, Iterator):
            return type_marker(value)
        try:
            if isinstance(value, os.PathLike):
                # Any path, not only the concrete ones a serializer happens to know about.
                return self._walk(os.fspath(value), path, depth + 1, None, force, found)
            spelled = to_jsonable_python(value)
        except Exception:
            return type_marker(value)
        if spelled is value:
            return type_marker(value)
        # A serializer's output is JSON-native, so this terminates; walking it again applies
        # the same rules to a type whose JSON form is a container or a non-finite number.
        return self._walk(spelled, path, depth + 1, None, force, found)

    def render_mapping(
        self,
        values: Mapping[str, object],
        plan: Mapping[str, MaskStrategyName],
        *,
        hints: Mapping[str, object] | None = None,
        force: MaskStrategyName | None = None,
        only_masked: bool = False,
    ) -> tuple[dict[str, object], dict[str, MaskStrategyName]]:
        """Render every value in ``values``, masking what ``plan`` names and what is marked.

        The record-building counterpart to :meth:`mask_mapping`. A name in ``plan`` is
        masked whole, as before; every other value goes through :meth:`render`, which is
        what makes the result safe to hash and to write whatever the values were.

        Args:
            values: Raw values, by argument name.
            plan: The output of :meth:`plan`.
            hints: Each argument's declared type, by name.
            force: As for :meth:`render`.
            only_masked: Return a value's rendering only where something inside it was
                masked, and the value itself otherwise. For a caller that wants the masking
                without the rendering — the envelope, whose values are not bound for a sink.

        Returns:
            The rendered mapping, and the path of every nested field that was masked.
        """
        rendered: dict[str, object] = {}
        nested: dict[str, MaskStrategyName] = {}
        for name, value in values.items():
            key = _well_formed(str(name))
            if key in plan:
                rendered[key] = self.mask_value(key, value, force or plan[key])
                continue
            hint = hints.get(key) if hints else None
            safe, found = self.render(key, value, hint=hint, force=force)
            rendered[key] = value if only_masked and not found else safe
            nested.update(found)
        return rendered, nested

    def render_rejections(
        self,
        rejected: Iterable[RejectedArgument],
        plan: Mapping[str, MaskStrategyName],
        *,
        hints: Mapping[str, object] | None = None,
    ) -> tuple[tuple[RejectedArgument, ...], dict[str, MaskStrategyName]]:
        """Render the rejections for a record: values made safe, sensitive ones masked.

        Does what :meth:`mask_rejections` does and two things more. A value ``plan`` does
        not name is still rendered, so it cannot fail the record or hide a marked field. And
        a rejection of a planned argument has its pattern withheld from the ``reason``: the
        sentence quotes the pattern, and a sensitive argument's pattern is masked everywhere
        else the record describes it.

        Returns:
            The rendered rejections in their original order, and the nested paths masked.
        """
        rendered: list[RejectedArgument] = []
        nested: dict[str, MaskStrategyName] = {}
        for rejection in rejected:
            update: dict[str, object] = {}
            strategy = plan.get(rejection.name)
            if strategy is not None:
                update["reason"] = withhold_pattern(rejection.reason)
                if rejection.value is not None:
                    update["value"] = self.mask_value(rejection.name, rejection.value, strategy)
            elif rejection.value is not None:
                hint = hints.get(rejection.name) if hints else None
                update["value"], found = self.render(rejection.name, rejection.value, hint=hint)
                nested.update(found)
            rendered.append(rejection.model_copy(update=update) if update else rejection)
        return tuple(rendered), nested

    def mask_rejections(
        self,
        rejected: Iterable[RejectedArgument],
        plan: Mapping[str, MaskStrategyName],
    ) -> tuple[RejectedArgument, ...]:
        """Mask the ``value`` carried on each
        :class:`~sentrykit.constraints.RejectedArgument`.

        A rejection is exactly where raw sensitive data hides: the argument was refused, but
        the value the caller proposed is still attached to explain why.

        Args:
            rejected: The rejections from the decision.
            plan: The output of :meth:`plan`.

        Returns:
            New rejections with masked values, in the original order.
        """
        masked: list[RejectedArgument] = []
        for rejection in rejected:
            strategy = plan.get(rejection.name)
            if strategy is None or rejection.value is None:
                # Nothing to mask: either the field is not sensitive, or the rejection
                # carries no value in the first place (``None`` leaks nothing).
                masked.append(rejection)
                continue
            replacement = self.mask_value(rejection.name, rejection.value, strategy)
            masked.append(rejection.model_copy(update={"value": replacement}))
        return tuple(masked)
