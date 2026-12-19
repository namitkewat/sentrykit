"""Thin wrapper over ``cedarpy`` — the only module in sentrykit that imports Cedar.

Everything else in the core talks to :class:`CedarDecision`, a normalized value object, so
the decision path stays unit-testable without a policy set and so a future engine binding —
partial evaluation, when Cedar exposes it — can be swapped in behind this seam.

Three things this module owns that callers should not re-implement:

1. **Pre-parsed handles.** ``cedarpy`` exposes reusable ``PolicySet`` / ``Entities`` /
   ``Schema`` handles. :class:`PolicyEngine` parses once at construction — so a bad policy
   raises :class:`~sentrykit.errors.ConfigurationError` at wiring time rather than silently
   denying every request at runtime — and reuses the handles per call.
2. **Determining-policy naming.** Cedar reports parser-generated ids (``policy0``) in its
   diagnostics; the human-meaningful name is the policy's ``@id("...")`` annotation.
   :attr:`CedarDecision.determining_policies` carries the annotation when one exists and the
   generated id otherwise, so denial messages and audit records stay readable.
3. **Value coercion, and the boundary it defends.** Cedar's type system has no
   floating-point and no null. A stray ``None`` in the request context turns the whole
   decision into ``NoDecision``, and a ``None`` in an entity attribute makes the entity set
   fail to parse outright. Every value handed to Cedar passes through :func:`coerce_value`
   first. The same function owns the one boundary that matters for forgery: a supplied
   *mapping* can never spell Cedar's reserved ``__`` escape keys, so it cannot promote itself
   into a typed entity reference. An :class:`EntityRef` object still becomes one — which is
   what that type is for, and what makes it the application's decision rather than the
   library's. See :func:`coerce_value` for the consequence when an application annotates a
   caller-facing parameter with it.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import logging
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
from typing import Final, Literal, NamedTuple

import cedarpy
from pydantic import BaseModel

from sentrykit.errors import ConfigurationError, ReservedKey, UnrepresentableValue

__all__ = [
    "RESERVED_KEY_PREFIX",
    "ActionScope",
    "CedarDecision",
    "CedarRequest",
    "Entity",
    "EntityRef",
    "PolicyAnnotation",
    "PolicyEngine",
    "PolicyValidation",
    "PolicyValidationError",
    "coerce_value",
    "format_policies",
    "policy_annotations",
    "validate_policies",
]

_LOGGER: Final = logging.getLogger("sentrykit.cedar")

_UID_RE: Final = re.compile(
    r'^(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)::"(?P<id>.*)"$'
)

RESERVED_KEY_PREFIX: Final = "__"
"""Prefix Cedar reserves for its own escape forms in request and entity JSON.

``__entity`` and ``__extn`` are the two Cedar defines today, and the prefix as a whole is
reserved — so the check is on the prefix, not on the two spellings, and stays correct if
Cedar adds a third.
"""

_TYPE_NAME_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*")
"""The shape of a Cedar entity type name: identifiers joined by ``::``."""

_RESERVED_NAMES: Final = frozenset(
    {"true", "false", "if", "then", "else", "in", "like", "has", "is", "__cedar"}
)
"""Identifiers Cedar reserves, none of which may be a segment of an entity type name.

Established against the evaluator rather than read off its grammar: each of these, as a type
or as one segment of a namespaced type, makes Cedar reject the whole request.
"""

_LONG_MIN: Final = -(2**63)
_LONG_MAX: Final = 2**63 - 1
"""The range of Cedar's only integer type, a signed 64-bit ``Long``."""

RENDER_DEPTH_LIMIT: Final = 32
"""How many containers deep a supplied value is rendered for Cedar.

A request is caller input, so it can be nested past any plausible depth or contain itself.
Cedar's own JSON reader stops at a fixed depth and answers a request beyond it with
``NoDecision`` — an engine failure that blames the policy set for the caller's input — so the
walk stops well short of that and the value is refused with
:class:`~sentrykit.errors.UnrepresentableValue` instead. No policy reads thirty records down.
"""

DecisionLiteral = Literal["allow", "deny", "no-decision"]
"""Normalized spelling of Cedar's ``Allow`` / ``Deny`` / ``NoDecision``."""

_DECISIONS: Final[dict[cedarpy.Decision, DecisionLiteral]] = {
    cedarpy.Decision.Allow: "allow",
    cedarpy.Decision.Deny: "deny",
    cedarpy.Decision.NoDecision: "no-decision",
}


class EntityRef(NamedTuple):
    """A Cedar entity reference — an entity type plus an id.

    Rendered as ``Type::"id"`` and sent to Cedar in its structured ``{"type", "id"}`` form,
    which sidesteps the surface-syntax normalization rules that would otherwise reject ids
    containing awkward characters. That matters because resource ids reach us from callers
    and from language models.
    """

    type: str
    id: str

    @classmethod
    def parse(cls, value: str | EntityRef, *, default_type: str | None = None) -> EntityRef:
        """Parse ``Type::"id"``, or a bare id when ``default_type`` is supplied.

        Args:
            value: A Cedar uid string, a bare id, or an already-parsed reference.
            default_type: Entity type to assume when ``value`` carries no ``Type::`` prefix.

        Returns:
            The parsed reference.

        Raises:
            ConfigurationError: If ``value`` has no type prefix and no ``default_type`` was
                given, or if it is malformed.
        """
        if isinstance(value, EntityRef):
            return value
        match = _UID_RE.match(value)
        if match is not None:
            return cls(match.group("type"), match.group("id"))
        if default_type is not None and "::" not in value:
            return cls(default_type, value)
        raise ConfigurationError(
            f'cannot parse entity reference {value!r}; expected Type::"id"'
            + ("" if default_type is not None else " (no default entity type was supplied)")
        )

    def __str__(self) -> str:
        """Render the Cedar surface form, ``Type::"id"``."""
        return f'{self.type}::"{self.id}"'

    def as_json(self) -> dict[str, str]:
        """Return the structured ``{"type": ..., "id": ...}`` form ``cedarpy`` accepts."""
        return {"type": self.type, "id": self.id}


@dataclass(frozen=True, slots=True)
class Entity:
    """One node of the Cedar entity graph.

    Args:
        uid: This entity's reference.
        attributes: Cedar attributes. Values are coerced by :func:`coerce_value`, so
            ``None`` entries are dropped rather than making the entity set unparseable.
        parents: Direct parent edges. Cedar computes the transitive closure, so a role, a
            team and a delegation edge are all just parents — this is the mechanism that
            lets multi-hop relationships be resolved by policy instead of by application
            code.
    """

    uid: EntityRef
    attributes: Mapping[str, object] = field(default_factory=dict)
    parents: tuple[EntityRef, ...] = ()

    def as_json(self) -> dict[str, object]:
        """Return the Cedar entity-JSON form: ``{"uid", "attrs", "parents"}``."""
        return {
            "uid": self.uid.as_json(),
            "attrs": _coerce_mapping(self.attributes),
            "parents": [parent.as_json() for parent in self.parents],
        }


@dataclass(frozen=True, slots=True)
class CedarRequest:
    """One authorization question, in sentrykit's own terms.

    Args:
        principal: Who is acting.
        action: What they propose to do.
        resource: What they propose to do it to.
        context: Cedar request context — ``now``, ``channel``, the proposed arguments, and
            whatever else the provider established. Coerced before evaluation.
        entities: Per-request entities merged on top of the engine's base graph, typically
            the principal snapshot. A delta entity whose uid duplicates a *different* base
            entity is an error, so the base graph should hold only stable, shared nodes.
        correlation_id: Invocation id, echoed back on the decision so operational logs, the
            Cedar result and the audit record share one key.
    """

    principal: EntityRef
    action: EntityRef
    resource: EntityRef
    context: Mapping[str, object] = field(default_factory=dict)
    entities: tuple[Entity, ...] = ()
    correlation_id: str | None = None


@dataclass(frozen=True, slots=True)
class CedarDecision:
    """A Cedar authorization result, normalized.

    Attributes:
        allowed: Whether Cedar returned ``Allow``. ``Deny`` and ``NoDecision`` are both
            ``False``; read :attr:`decision` to tell them apart.
        decision: The raw verdict, lower-cased.
        determining_policies: The policies that decided it, named by their ``@id``
            annotation where they declare one. Empty on a default deny — which is itself
            diagnostic: it means no policy matched at all.
        determining_ids: The same policies by Cedar's generated id, in the same order. That
            id is positional in the policy text, so unlike a declared ``@id`` — which Cedar
            does not require to be unique — it names exactly one policy. It is what a
            decision is joined to its policies by; the name above is what a reader sees.
        errors: Cedar parse or evaluation errors. Cedar folds these into the result instead
            of raising; a non-empty list is an *engine failure*, distinct from a policy
            denial, and is what ``fail_mode`` arbitrates. The governor adds one failure of
            its own to a decision it carries on: a budget counter store that could not be
            consulted.
        correlation_id: Echoed from the request.
        policy_set_hash: Digest of the policy text the decision was evaluated against, so a
            decision can be replayed later against the same logic.
    """

    allowed: bool
    decision: DecisionLiteral
    determining_policies: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    correlation_id: str | None = None
    policy_set_hash: str = ""
    determining_ids: tuple[str, ...] = ()

    @property
    def failed(self) -> bool:
        """Whether the engine failed, as opposed to reaching a clean allow or deny."""
        return bool(self.errors) or self.decision == "no-decision"

    def as_trace(self) -> dict[str, object]:
        """Render the decision for the envelope's debug trace and the audit record."""
        return {
            "allowed": self.allowed,
            "decision": self.decision,
            "determining_policies": list(self.determining_policies),
            "errors": list(self.errors),
            "correlation_id": self.correlation_id,
            "policy_set_hash": self.policy_set_hash,
        }


class PolicyEngine:
    """A parsed, reusable Cedar policy set plus a base entity graph.

    The in-memory policy source: hand it policy text and the stable entities, and it answers
    questions. A ``PolicySource`` or a ``GrantStore`` changes *where the text comes from*
    without changing this class.

    Args:
        policies: Cedar policy text. Parsed eagerly.
        entities: The stable part of the entity graph — roles, teams, resources. Per-request
            entities such as the principal snapshot go on :class:`CedarRequest` instead.
        schema: Optional Cedar schema text, used to validate entities and requests.

    Raises:
        ConfigurationError: If the policies, entities or schema fail to parse.
    """

    __slots__ = ("_entity_handle", "_hash", "_policies", "_policy_set", "_schema", "_schema_text")

    _policies: str
    _schema_text: str | None
    _policy_set: cedarpy.PolicySet
    _entity_handle: cedarpy.Entities
    _schema: cedarpy.Schema | None
    _hash: str

    def __init__(
        self,
        policies: str,
        entities: Sequence[Entity] = (),
        *,
        schema: str | None = None,
    ) -> None:
        try:
            policy_set = cedarpy.PolicySet.from_str(policies)
        except ValueError as exc:
            raise ConfigurationError(f"cedar policy set failed to parse: {exc}") from exc

        try:
            entity_handle = cedarpy.Entities.from_json_str(_entities_json(entities))
        except ValueError as exc:
            raise ConfigurationError(f"cedar entities failed to parse: {exc}") from exc

        parsed_schema: cedarpy.Schema | None = None
        if schema is not None:
            try:
                parsed_schema = cedarpy.Schema.from_str(schema)
            except ValueError as exc:
                raise ConfigurationError(f"cedar schema failed to parse: {exc}") from exc

        self._policies = policies
        self._schema_text = schema
        self._policy_set = policy_set
        self._entity_handle = entity_handle
        self._schema = parsed_schema
        self._hash = _policy_set_hash(policies, schema)

    @classmethod
    def _rebound(cls, source: PolicyEngine, entity_handle: cedarpy.Entities) -> PolicyEngine:
        """Build an engine sharing ``source``'s parsed policy set and schema.

        Bypasses ``__init__`` deliberately: re-running it would re-parse policy text that is
        already known good, which is the cost :meth:`with_entities` exists to avoid.
        """
        engine = cls.__new__(cls)
        engine._policies = source._policies
        engine._schema_text = source._schema_text
        engine._policy_set = source._policy_set
        engine._entity_handle = entity_handle
        engine._schema = source._schema
        engine._hash = source._hash
        return engine

    @property
    def policy_set_hash(self) -> str:
        """Stable digest of the policy text and schema this engine evaluates against."""
        return self._hash

    @property
    def policies(self) -> str:
        """The Cedar policy text this engine was built from."""
        return self._policies

    def with_entities(self, entities: Iterable[Entity]) -> PolicyEngine:
        """Return a new engine with ``entities`` added to the base graph.

        The receiver is unchanged and its parsed handles are reused, so this is cheap enough
        to call when a tenant's entities are loaded alongside the shared ones.
        """
        added = tuple(entities)
        if not added:
            return self
        try:
            entity_handle = self._entity_handle.with_added_json_str(_entities_json(added))
        except ValueError as exc:
            raise ConfigurationError(f"cedar entities failed to merge: {exc}") from exc
        return self._rebound(self, entity_handle)

    def evaluate(self, request: CedarRequest) -> CedarDecision:
        """Ask Cedar whether ``request`` is authorized.

        Never raises on a denial or on a Cedar evaluation error: both come back on the
        returned decision, because deciding what an engine failure *means* is the
        :class:`~sentrykit.engine.Governor`'s job, governed by ``fail_mode``.

        Args:
            request: The question to answer.

        Returns:
            The normalized decision.

        Raises:
            ConfigurationError: If the request's per-request entities cannot be merged onto
                the base graph — for example a delta uid that duplicates a different base
                entity. That is a wiring fault, not a decision.
            ReservedKey: If supplied data spells one of Cedar's reserved ``__`` keys.
            UnrepresentableValue: If supplied data has no form Cedar can read. Both are
                raised before the evaluator is asked, so neither is an engine failure and
                neither is ``fail_mode``'s to arbitrate.
        """
        entity_handle = self._entity_handle
        if request.entities:
            try:
                entity_handle = entity_handle.with_added_json_str(_entities_json(request.entities))
            except ValueError as exc:
                raise ConfigurationError(
                    f"per-request cedar entities failed to merge: {exc}"
                ) from exc

        payload: dict[str, object] = {
            "principal": _reference(request.principal, "principal"),
            "action": _reference(request.action, "action"),
            "resource": _reference(request.resource, "resource"),
            "context": _coerce_mapping(request.context),
        }
        if request.correlation_id is not None:
            payload["correlation_id"] = request.correlation_id

        result = cedarpy.is_authorized(payload, self._policy_set, entity_handle, self._schema)

        decision = _DECISIONS.get(result.decision, "no-decision")
        errors = tuple(result.diagnostics.errors)
        determining = _determining_policies(result.diagnostics)
        determining_ids = tuple(str(policy_id) for policy_id in result.diagnostics.reasons)

        if errors:
            # An engine failure, not a policy denial: the operator has a broken policy set or
            # an entity missing an attribute a policy reads. Argument values never appear
            # here -- only ids, the action, and Cedar's own messages.
            _LOGGER.error(
                "cedar evaluation reported errors",
                extra={
                    "correlation_id": request.correlation_id,
                    "action": str(request.action),
                    "decision": decision,
                    "cedar_errors": list(errors),
                    "policy_set_hash": self._hash,
                },
            )
        else:
            _LOGGER.debug(
                "cedar decision",
                extra={
                    "correlation_id": request.correlation_id,
                    "action": str(request.action),
                    "decision": decision,
                    "determining_policies": list(determining),
                    "policy_set_hash": self._hash,
                },
            )

        return CedarDecision(
            allowed=result.allowed,
            decision=decision,
            determining_policies=determining,
            errors=errors,
            correlation_id=request.correlation_id,
            policy_set_hash=self._hash,
            determining_ids=determining_ids,
        )


def coerce_value(value: object) -> object | None:
    """Coerce a Python value into something Cedar's type system accepts.

    Cedar has integers, booleans, strings, sets, records and entity references — and no
    floating-point type and no null. Feeding it either produces a ``NoDecision`` with the
    unhelpful message ``failed to parse schema from request``, or, in an entity attribute,
    makes the whole entity set fail to parse. Coercing at this boundary is what keeps a
    caller-supplied ``None`` from quietly denying every request.

    The mapping: ``None`` becomes ``None`` and is dropped by the caller; ``bool`` and ``str``
    pass through, and so does an ``int`` that fits Cedar's 64-bit ``Long``; ``datetime`` and
    ``date`` become epoch seconds so policies can compare them against ``context.now``;
    ``float``, ``Decimal`` and an ``int`` outside the ``Long`` range are rendered as strings,
    since silently truncating them would change what a policy decides; ``bytes`` become the
    text they spell; :class:`EntityRef` becomes Cedar's ``{"__entity": ...}`` form; mappings
    and sequences recurse, dropping any element or entry that coerces to ``None``; a pydantic
    model and a dataclass are rendered as a record of their fields, so a policy can read
    ``context.args.body.region`` whether the body arrived as a ``dict`` or as the model a web
    framework validated it into. Anything else is stringified.

    **Rendering is total.** Every supplied value either has a Cedar representation or is
    refused here with :class:`~sentrykit.errors.UnrepresentableValue` — one nested past
    :data:`RENDER_DEPTH_LIMIT` or containing itself, text that is not well-formed Unicode, an
    entity reference whose type is not a Cedar name. None of those may reach the evaluator,
    because an unreadable *request* comes back as ``NoDecision``, which the governor can only
    classify as an engine failure: the operator would be told their policy set is broken
    when it was the caller's input that could not be read.

    **A supplied mapping is never an escape form.** A record key beginning with ``__`` is
    reserved by Cedar — ``__entity`` promotes a record into a typed entity reference,
    ``__extn`` into an extension value — so a mapping that spells one would be
    indistinguishable from a reference the application built itself. Any such key raises
    :class:`~sentrykit.errors.ReservedKey` rather than being coerced, dropped or escaped:
    dropping it would silently turn off an argument-aware ``forbid`` that tests
    ``context.args has ...``, and escaping it would leave a value that only fails downstream
    as a Cedar *type* error, which ``fail_mode="open"`` would tolerate. Refusing here refuses
    under either fail mode.

    **An :class:`EntityRef` object, by contrast, is always promoted, and that is a decision
    about types rather than about provenance.** ``isinstance`` cannot tell where an object
    came from, and every web and agent integration validates a caller's JSON against the
    protected callable's annotations *before* the decorator runs — so a parameter annotated
    ``EntityRef`` is a caller-chosen entity, **type included**. Cedar's ``in`` is reflexive,
    which makes ``!(context.args.region in Group::"approved")`` satisfiable by passing the
    approved group itself. A policy reading an entity-valued argument must pin its type
    (``context.args.region is Region && ...``), bound it with a constraint or a declared
    ceiling, or sit behind a Cedar schema that types ``context.args``. Annotate a parameter
    ``EntityRef`` only where the caller really is meant to name the entity.

    Naive ``datetime`` values are read as UTC rather than as local time, so a decision does
    not depend on the timezone of the host that happened to evaluate it.

    Args:
        value: The value to coerce.

    Returns:
        A Cedar-safe value, or ``None`` when the value has no Cedar representation and
        should be omitted.

    Raises:
        ReservedKey: If a mapping anywhere inside ``value`` carries a key beginning with
            ``__``.
        UnrepresentableValue: If ``value``, or anything inside it, has no form Cedar can
            read.
    """
    return _coerce(value, "", 0)


def _coerce(value: object, path: str, depth: int) -> object | None:
    """Coerce one value, carrying where it sits so a refusal can say so.

    Split from :func:`coerce_value` only to keep ``path`` and ``depth`` out of the public
    signature: a caller coercing a single value has neither to give, and the recursion needs
    both.
    """
    if value is None:
        return None
    # bool before int: bool is a subclass of int, and Cedar distinguishes the two.
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        # Cedar's Long is 64-bit, and a request carrying a larger integer does not parse.
        # Rendered exactly, like a float: truncating would change what a policy decides.
        return value if _LONG_MIN <= value <= _LONG_MAX else str(value)
    if isinstance(value, str):
        return _text(value, path)
    if isinstance(value, EntityRef):
        return {"__entity": _reference(value, path)}
    if isinstance(value, Enum):
        return _coerce(value.value, path, depth)
    # datetime before date: datetime is a subclass of date.
    if isinstance(value, dt.datetime):
        moment = value if value.tzinfo is not None else value.replace(tzinfo=dt.UTC)
        return int(moment.timestamp())
    if isinstance(value, dt.date):
        return int(dt.datetime.combine(value, dt.time.min, tzinfo=dt.UTC).timestamp())
    # Cedar has no floating-point type. Truncating to int would silently change what a
    # policy decides (a 1.5 threshold becoming 1), so render the exact value as a string.
    if isinstance(value, float | Decimal):
        return str(value)
    if isinstance(value, bytes | bytearray):
        # The text they spell where they spell any, which is how the argument filter reads
        # them too; a policy and a constraint must not disagree about what a value is.
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return str(bytes(value))
    if isinstance(value, Mapping):
        return _coerce_mapping({str(key): item for key, item in value.items()}, path, depth + 1)
    # A model and a dataclass are records. Rendered field by field rather than through
    # ``model_dump`` or ``asdict``: both copy the whole tree before anything has decided how
    # deep it may be read, and the walk below already knows how to stop.
    if isinstance(value, BaseModel):
        return _coerce_mapping(dict(value), path, depth + 1)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        fields = {item.name: getattr(value, item.name) for item in dataclasses.fields(value)}
        return _coerce_mapping(fields, path, depth + 1)
    if isinstance(value, set | frozenset):
        return _coerce_sequence(sorted(value, key=repr), path, depth + 1)
    if isinstance(value, Sequence):
        return _coerce_sequence(value, path, depth + 1)
    return _text(str(value), path)


def _text(value: str, path: str) -> str:
    """Return ``value`` if it is text a JSON request can carry, and refuse it otherwise.

    A Python ``str`` may hold a lone surrogate — ``json.loads`` produces one from an escape
    such as ``"\\ud800"`` — and Cedar's reader rejects the whole request over it.

    Raises:
        UnrepresentableValue: If ``value`` cannot be encoded as UTF-8.
    """
    if value.isascii():
        return value
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise UnrepresentableValue(path, "it is not well-formed Unicode text") from None
    return value


def _reference(reference: EntityRef, path: str) -> dict[str, str]:
    """Render an entity reference, refusing one Cedar's reader would reject.

    An id is free text; a type has to be a Cedar name. Both can be the caller's — a parameter
    annotated :class:`EntityRef` is a caller-chosen reference, type included.

    Raises:
        UnrepresentableValue: If the type is not a Cedar name or either part is not
            well-formed text.
    """
    name = reference.type
    if (
        not isinstance(name, str)
        or not _TYPE_NAME_RE.fullmatch(name)
        or not _RESERVED_NAMES.isdisjoint(name.split("::"))
    ):
        raise UnrepresentableValue(path, "it names an entity type that is not a Cedar name")
    return {"type": reference.type, "id": _text(str(reference.id), path)}


def _too_deep(path: str, depth: int) -> None:
    """Refuse a container that sits deeper than :data:`RENDER_DEPTH_LIMIT`.

    Raises:
        UnrepresentableValue: If ``depth`` is past the limit, which is also how a structure
            that contains itself ends.
    """
    if depth > RENDER_DEPTH_LIMIT:
        raise UnrepresentableValue(path, "it is nested too deeply to be read, or contains itself")


def _coerce_mapping(
    mapping: Mapping[str, object], path: str = "", depth: int = 0
) -> dict[str, object]:
    """Coerce every value of ``mapping``, dropping the keys with no Cedar representation.

    Dropping rather than substituting is deliberate: Cedar has no null, so a record with a
    ``None`` member is unrepresentable, while a record with the member *absent* is exactly
    what ``has`` tests for in a policy.

    Reserved keys are checked *before* anything is coerced, so a forged escape form never
    reaches the evaluator and never reaches the record being built either.

    Raises:
        ReservedKey: If any key begins with ``__``.
        UnrepresentableValue: If the record sits too deep, or a key or a value inside it has
            no form Cedar can read.
    """
    _too_deep(path, depth)
    coerced: dict[str, object] = {}
    for key, value in mapping.items():
        # The key is checked against the *parent's* path: a key that is not text must not be
        # spelled into the message that reports it.
        name = _text(str(key), path)
        if name.startswith(RESERVED_KEY_PREFIX):
            raise ReservedKey(name, path)
        item = _coerce(value, _within(path, name), depth)
        if item is not None:
            coerced[name] = item
    return coerced


def _coerce_sequence(values: Iterable[object], path: str = "", depth: int = 0) -> list[object]:
    """Coerce every element of ``values``, dropping the ones with no Cedar representation."""
    _too_deep(path, depth)
    coerced = (_coerce(value, f"{path}[{index}]", depth) for index, value in enumerate(values))
    return [item for item in coerced if item is not None]


def _within(path: str, key: str) -> str:
    """Extend a dotted path with one record member, for a rejection's ``path``."""
    return f"{path}.{key}" if path else key


def _entities_json(entities: Iterable[Entity]) -> str:
    """Render entities as the Cedar entity-JSON document ``cedarpy`` parses."""
    return json.dumps([entity.as_json() for entity in entities])


def _policy_set_hash(policies: str, schema: str | None) -> str:
    """Digest the policy text and schema so a decision can be replayed against the same logic."""
    digest = hashlib.sha256()
    digest.update(policies.encode("utf-8"))
    digest.update(b"\x00")
    digest.update((schema or "").encode("utf-8"))
    return digest.hexdigest()


def _determining_policies(diagnostics: cedarpy.Diagnostics) -> tuple[str, ...]:
    """Name the policies that decided a request, preferring their ``@id`` annotation.

    Cedar's own reasons are parser-generated positional ids (``policy0``), which change when
    an unrelated policy is inserted above. The ``@id("...")`` annotation is the stable,
    human-meaningful name, so it wins wherever a policy declares a non-empty one.
    """
    annotations = diagnostics.id_annotations_by_reason
    named: list[str] = []
    for policy_id in diagnostics.reasons:
        annotation = annotations.get(policy_id)
        named.append(annotation if isinstance(annotation, str) and annotation else policy_id)
    return tuple(named)


@dataclass(frozen=True, slots=True)
class ActionScope:
    """Which actions the head of a policy names.

    Read from the head only -- ``permit (principal, action == Action::"search", resource)`` --
    and never from a ``when`` clause, so it says which actions a policy *can* apply to, not
    which calls it decides.

    Attributes:
        kind: ``"exact"`` for ``action == A``: the policy applies to that action and no other.
            ``"listed"`` for ``action in A`` and ``action in [A, B]``: it applies to the
            actions named, and to any action the entity graph makes a member of one -- so
            ``A`` may be an action a callable is protected as, or a group of them, and the
            head alone does not say which. ``"open"`` for a head that names no action: the
            policy may apply to any.
        actions: The actions named. Empty when the scope is open.
    """

    kind: Literal["exact", "listed", "open"] = "open"
    actions: tuple[EntityRef, ...] = ()


def _action_scope(head: object) -> ActionScope:
    """Read the ``action`` part of a policy head, as Cedar renders it in JSON.

    Anything in a shape this does not recognise is read as open: a scope that claims too
    much makes a check look at more callables, and one that claims too little would make it
    skip some.
    """
    if not isinstance(head, dict):
        return ActionScope()
    operator = head.get("op")
    named: object = None
    if operator in ("==", "in"):
        # Cedar renders ``in [A]`` exactly as it renders ``in A``, under ``entity``; a longer
        # list arrives under ``entities``.
        named = head["entities"] if "entities" in head else [head.get("entity")]
    if not isinstance(named, list) or not named:
        return ActionScope()
    actions: list[EntityRef] = []
    for entity in named:
        if not isinstance(entity, dict):
            return ActionScope()
        kind, name = entity.get("type"), entity.get("id")
        if not isinstance(kind, str) or not isinstance(name, str):
            return ActionScope()
        actions.append(EntityRef(kind, name))
    return ActionScope(kind="exact" if operator == "==" else "listed", actions=tuple(actions))


@dataclass(frozen=True, slots=True)
class PolicyAnnotation:
    """One policy's identity and annotations, read out of the policy text.

    Cedar's ``PolicySet`` handle is opaque — it cannot be walked — but
    ``cedarpy.policies_to_json_str`` renders the parsed set as JSON carrying *every*
    annotation, not just ``@id``. That is the only way to see an ``@obligations(...)``
    declaration, which is why :func:`policy_annotations` exists and why obligations are
    declared as annotations at all.

    Attributes:
        cedar_id: Cedar's generated id (``policy0``). Positional in the policy text, and the
            key that ``diagnostics.reasons`` reports.
        effect: ``permit`` or ``forbid``.
        annotations: Every annotation on the policy. A valueless annotation
            (``@obligations`` with no parentheses) maps to ``None``.
        action_scope: The actions the policy's head names.
    """

    cedar_id: str
    effect: Literal["permit", "forbid"]
    annotations: Mapping[str, str | None] = field(default_factory=dict)
    action_scope: ActionScope = field(default_factory=ActionScope)

    @property
    def declared_id(self) -> str:
        """The ``@id`` annotation when the policy declares a non-empty one, else :attr:`cedar_id`.

        Matches how :attr:`CedarDecision.determining_policies` names a policy, so the two can
        be joined.
        """
        declared = self.annotations.get("id")
        return declared if isinstance(declared, str) and declared else self.cedar_id

    def annotation(self, key: str) -> str | None:
        """Return one annotation's value, or ``None`` when it is absent or valueless."""
        value = self.annotations.get(key)
        return value if isinstance(value, str) and value else None


def policy_annotations(policies: str) -> tuple[PolicyAnnotation, ...]:
    """Read the effect and annotations of every static policy in ``policies``.

    The generated ids this returns are positional in ``policies``, so the result is only
    joinable with a decision if it was produced from **exactly** the text the
    :class:`PolicyEngine` was built from. Callers that concatenate policy fragments must
    concatenate once, deterministically, and derive both the engine and this index from that
    one string.

    Templates and template links are ignored: only static policies can be determining.

    Args:
        policies: Cedar policy text.

    Returns:
        One entry per static policy, in the order Cedar numbered them.

    Raises:
        ConfigurationError: If the text does not parse.
    """
    if not policies.strip():
        return ()
    try:
        rendered = json.loads(cedarpy.policies_to_json_str(policies))
    except ValueError as exc:
        raise ConfigurationError(f"cedar policy set failed to parse: {exc}") from exc

    read: list[PolicyAnnotation] = []
    for cedar_id, policy in rendered.get("staticPolicies", {}).items():
        # A policy with no annotations renders ``"annotations": null`` rather than ``{}``,
        # and an annotation written without parentheses renders a null value — both mean
        # "absent" and neither can be assumed to be a dict or a str.
        annotations = policy.get("annotations") or {}
        effect = policy.get("effect")
        read.append(
            PolicyAnnotation(
                cedar_id=str(cedar_id),
                effect="forbid" if effect == "forbid" else "permit",
                annotations={str(key): value for key, value in annotations.items()},
                action_scope=_action_scope(policy.get("action")),
            )
        )
    return tuple(read)


@dataclass(frozen=True, slots=True)
class PolicyValidationError:
    """One complaint Cedar's validator made about a policy set.

    Attributes:
        cedar_id: The generated id of the offending policy, or empty when the failure was a
            parse error and no policy could be identified.
        policy_id: That policy's ``@id`` annotation where it declares one, else
            :attr:`cedar_id`, else ``"<parse>"`` — so a report names policies the way the
            author does.
        message: Cedar's own wording.
    """

    cedar_id: str
    policy_id: str
    message: str


@dataclass(frozen=True, slots=True)
class PolicyValidation:
    """The outcome of validating a policy set against a schema.

    Attributes:
        passed: Whether Cedar found nothing to complain about.
        errors: Every complaint, in the order Cedar reported them.
    """

    passed: bool
    errors: tuple[PolicyValidationError, ...] = ()

    def grouped(self) -> dict[str, list[str]]:
        """Group the messages by the policy they belong to.

        One mistake routinely produces several errors — an unrecognized action yields both
        "unrecognized action" and "unable to find an applicable action" — so error count is
        not policy count, and a flat list reads as worse than the problem is.
        """
        grouped: dict[str, list[str]] = {}
        for error in self.errors:
            grouped.setdefault(error.policy_id, []).append(error.message)
        return grouped

    def describe(self) -> str:
        """Render every complaint as one line, policies in sorted order."""
        return "; ".join(
            f"{policy_id}: {' / '.join(messages)}"
            for policy_id, messages in sorted(self.grouped().items())
        )


def validate_policies(policies: str, schema: str) -> PolicyValidation:
    """Type-check ``policies`` against ``schema``, normalizing Cedar's result.

    Cedar's validator **never raises**: an unparseable policy, an unparseable schema and a
    genuine type error all come back as entries in ``errors`` with ``validation_passed``
    false. Branching on the flag is the only way to notice, and getting that wrong means a
    policy set that cannot possibly permit anything sails through wiring and denies every
    request at runtime instead.

    Args:
        policies: Cedar policy text.
        schema: Cedar schema text. The JSON schema form is not accepted — ``Schema.from_str``
            rejects it — so this is the ``.cedarschema`` surface syntax.

    Returns:
        The normalized outcome. Callers decide what a failure means; this function does not
        raise for one, because "the policy set is invalid" is a finding to report for
        ``sentrykit policy validate`` and a :class:`~sentrykit.errors.ConfigurationError` for
        a policy source.
    """
    result = cedarpy.validate_policies(policies, schema)
    declared = dict(result.id_annotations_by_policy_id or {})
    errors = tuple(
        PolicyValidationError(
            cedar_id=str(error.policy_id or ""),
            policy_id=str(declared.get(str(error.policy_id or "")) or error.policy_id or "<parse>"),
            message=str(error.error),
        )
        for error in result.errors
    )
    return PolicyValidation(passed=bool(result.validation_passed), errors=errors)


def format_policies(policies: str, *, line_width: int = 80, indent_width: int = 2) -> str:
    """Render ``policies`` the way Cedar's own formatter would write them.

    The lint half of ``sentrykit policy validate``. A policy file that does not equal its own
    formatting is reported as a warning and never rewritten, because reviewed policy text is
    not something a validation command edits — so the only thing a caller needs is the
    formatting Cedar *would* produce, to compare against.

    It lives here for the reason the module docstring gives: ``cedarpy`` is imported by
    exactly one module, and a second import in the CLI would turn that claim into a comment.

    Args:
        policies: Cedar policy text.
        line_width: Column the formatter wraps at.
        indent_width: Spaces per indent level.

    Returns:
        The formatted text, ending in a newline.

    Raises:
        ConfigurationError: If the text does not parse. Cedar's own message here is terse
            (``cannot parse input policies``), so a caller holding a filename should name the
            file it came from.
    """
    try:
        return str(cedarpy.format_policies(policies, line_width, indent_width))
    except ValueError as exc:
        raise ConfigurationError(f"cedar policy text failed to parse: {exc}") from exc
