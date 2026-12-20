"""The audit record, the hash chain, and the one path from a decision to a sink.

An audit log has to survive scrutiny, which means four properties this module owns:

* **Reproducible.** The record pins ``policy_set_hash`` and snapshots the principal's
  *effective* attributes at decision time, so a replay is possible even after the policy set
  and the grants have both moved on.
* **Attributable.** Per-policy provenance names which source and which artifact produced each
  determining policy — not just its id.
* **Tamper-evident.** Each record carries the previous record's hash, so altering any record
  invalidates every record after it. Detection, not prevention; prevention is the sink's job
  (S3 Object Lock, WORM).
* **Safe to keep forever.** A *decision's* sensitive values are masked before the write and
  never after: its arguments, the principal's attributes, and the allow-sets, deny-sets and
  patterns of the constraints that governed it. A grant mutation is the exception, and is
  written as it stands — nothing on that path declares which of its fields are sensitive, so
  there is no plan to mask by, and an attribute grant's value reaches the sink in the clear.

Masking is structural rather than conventional: :class:`AuditTrail` is the only thing in
sentrykit that calls :meth:`~sentrykit.stores.base.AuditSink.write`, and it masks on the way
in. A unit test asserts that statically — the audit-side analogue of the import scan that
keeps web frameworks out of the core — so a future caller that reaches around it fails the
suite rather than the compliance review.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import random
import threading
import time
from collections import deque
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final, Literal, NamedTuple, TypeGuard
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
)

from sentrykit.budgets import BudgetUse
from sentrykit.cedar import CedarDecision
from sentrykit.config import AuditDetail, AuditScope, get_settings
from sentrykit.constraints import RejectedArgument
from sentrykit.context import Invocation, Principal
from sentrykit.errors import AuditConflict, AuditUnavailable
from sentrykit.masking import Masker, MaskStrategyName, withhold_pattern
from sentrykit.stores.base import AuditSink, AuditWindow, PolicyBundle

__all__ = [
    "GENESIS_HASH",
    "UNAUTHENTICATED_PRINCIPAL",
    "AuditKind",
    "AuditOutcome",
    "AuditTrail",
    "AuthzAuditRecord",
    "ChainVerdict",
    "DecisionFacts",
    "PrincipalSnapshot",
    "canonical_json",
    "verify_chain",
]

_LOGGER: Final = logging.getLogger("sentrykit.audit")
"""The *operational* logger. Audit records never travel through it — see the logging
standards' "two channels, never conflated". It reports on the trail, not from it."""

GENESIS_HASH: Final = "0" * 64
"""The ``prev_hash`` of the first record in a chain. Fixed width, so a chain is scannable."""

UNAUTHENTICATED_PRINCIPAL: Final = 'Unauthenticated::"anonymous"'
"""The principal uid on the record of a call refused for having no principal at all.

A sentinel, and not anybody: there was no caller to snapshot, so the record names an entity
type no principal is materialized as. It cannot be mistaken for ``User::"anonymous"``, which
is a real id a grant store may hold, and an :class:`~sentrykit.stores.base.AuditWindow`
filtering on this uid selects exactly the calls that arrived with nobody behind them. Keep
the ``Unauthenticated`` type out of your own entity model so that stays true.
"""

_UNAUTHENTICATED_TYPE: Final = "Unauthenticated"
_UNAUTHENTICATED_ID: Final = "anonymous"

AuditKind = Literal["decision", "mutation", "completion"]
"""Whether a record describes an authorization decision, an admin grant mutation, or how a
call that was allowed then ended."""

AuditOutcome = Literal[
    "allowed",
    "denied",
    "engine-error",
    "arguments-rejected",
    "no-valid-arguments",
    "default-unavailable",
    "signature-default-rejected",
    "validation-failed",
    "budget-exceeded",
    "unauthenticated",
    "granted",
    "revoked",
    "completed",
    "raised",
]
"""What actually happened.

Finer-grained than ``decision`` on purpose. "Cedar permitted the call but every argument the
caller proposed was refused" and "no policy permitted the call" are both denials to the
caller and completely different events to an auditor.

``budget-exceeded`` is a refusal of a call that was otherwise in order: a policy permitted it,
its arguments were decided, and a budget the permit declares had no room left for it.

``unauthenticated`` is the one outcome no decision produced: the call was refused because it
had no principal, before any policy was consulted. It is written only where
``audit_unauthenticated`` asks for it.

``completed`` and ``raised`` are not decisions either. They are the two outcomes of a
``completion`` record, which says what an allowed call did once it ran: the callable returned,
or it raised. They are written only where ``audit_completion`` asks for them.
"""

_UNAUTHENTICATED_WINDOW: Final = 60.0
"""Seconds over which ``audit_unauthenticated_limit`` is counted."""

_CONFLICT_RETRIES: Final = 16
"""How many times one record is chained again after a sink refused its position as taken.

Each refusal means another writer's record landed, so the log as a whole is moving; what
this bounds is how long one record of this process can keep losing. Past it the write has
failed, and is handled as any failed write is.
"""

_CONFLICT_PAUSE: Final = 0.005
"""The longest pause, in seconds, before a record is chained again after a conflict."""


def _pause_before_rechaining() -> None:
    """Wait a short, random moment before chaining a record again.

    Writers that lost the same position would otherwise read the same new tail and collide
    again on the position after it. The pause differs for each of them, so one reads the
    tail first and the others then see what it wrote. It is a few milliseconds at most: the
    trail's lock is held throughout, so every other record of this process waits behind it.
    """
    # Jitter between writers, and nothing an attacker gains by predicting.
    time.sleep(random.uniform(0.0, _CONFLICT_PAUSE))  # noqa: S311


_MUTATION_ACTIONS: Final[dict[str, str]] = {
    "granted": 'Action::"grant"',
    "revoked": 'Action::"revoke"',
}
"""The Cedar action a grant mutation is recorded under.

Spelled as a uid so an :class:`~sentrykit.stores.base.AuditWindow` filtering on ``action``
treats a mutation exactly like a decision — the admin surface is governed by the same engine
and belongs in the same query (architecture §5).
"""

_ELEMENT_RULE: Final = "each"
"""The key a described constraint nests its per-element rules under."""

_VALUE_BEARING_RULES: Final[frozenset[str]] = frozenset({"allow", "deny", "pattern"})
"""The rules of a described constraint that hold values rather than describe a shape.

An allow-set enumerates the very values the constraint exists to fence off — a permitted
peer's tenant id is as sensitive as the caller's own — and a per-principal ``pattern`` can
embed one as a literal, so both are masked before the write.

``minimum`` and ``maximum`` are deliberately absent: a bound is a rule, not a value, and an
auditor has to be able to read what the principal was permitted to pass as well as what they
tried to. So are ``policy``, ``required`` and ``has_default``, which carry no caller data in
the first place.
"""


def canonical_json(payload: Mapping[str, object]) -> bytes:
    """Render a payload to the exact bytes the chain hashes.

    Determinism is the whole requirement: sorted keys, no insignificant whitespace, UTF-8,
    and no dependence on dict insertion order or platform. Anything unrenderable falls back
    to its ``repr`` rather than raising — an audit record must not be able to fail the
    decision it describes.

    That includes text that is not well-formed Unicode. A ``str`` can hold a lone surrogate
    — a request body produces one from an escape — and a refusal record carries the proposal
    it refused, so the encoder writes a surrogate as a backslash escape instead of
    raising. Well-formed text never reaches that path, so the bytes of every other record are
    exactly what they were, and a string that literally spells those six characters stays
    distinct because the JSON writer has already doubled its backslash.

    Args:
        payload: The record payload, already JSON-normalized.

    Returns:
        The canonical encoding.
    """
    return json.dumps(
        dict(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=repr,
    ).encode("utf-8", "backslashreplace")


class PrincipalSnapshot(BaseModel):
    """The acting principal exactly as the decision saw them.

    A snapshot, not a reference. Grants change, roles are revoked, attributes are corrected —
    and a record that merely *pointed* at a principal would silently start describing a
    different one. This is what makes a decision replayable long after the fact.

    Attributes:
        uid: The principal's Cedar uid.
        type: Entity type.
        id: Entity id.
        roles: Role names, expanded to ``Role::"..."`` edges at decision time.
        parents: Every other parent edge, as uids — the teams, projects and delegation edges
            a multi-hop relationship was resolved through.
        attributes: Effective Cedar attributes, masked.
        constraints: The argument constraints in force, by action, as
            :meth:`~sentrykit.constraints.ConstraintSet.describe` renders them — which
            withholds the default *value* but emits every other rule as written.
            :meth:`of` therefore does not mask them; :class:`AuditTrail` does, masking the
            rules that carry values — the allow-set, the deny-set and the pattern — under
            the name of the argument they govern. ``minimum`` and ``maximum`` reach the sink
            as written, because a bound is a rule rather than a value.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    uid: str
    type: str
    id: str
    roles: tuple[str, ...] = ()
    parents: tuple[str, ...] = ()
    attributes: dict[str, object] = Field(default_factory=dict)
    constraints: dict[str, object] = Field(default_factory=dict)

    @classmethod
    def of(cls, principal: Principal) -> PrincipalSnapshot:
        """Snapshot a principal. Does **not** mask — :class:`AuditTrail` does that.

        That includes the constraints. They arrive *described* rather than dumped, which
        withholds the default value, but an allow-set, a deny-set and a pattern still hold
        the very values the constraint exists to fence off. :class:`AuditTrail` masks those
        three on the way to the sink and leaves the bounds as written — so a caller using
        this snapshot for anything else is holding raw values and has to treat them as such.
        """
        return cls(
            uid=str(principal.uid),
            type=principal.type,
            id=principal.id,
            roles=principal.roles,
            parents=tuple(str(parent) for parent in principal.parents),
            attributes=dict(principal.attributes),
            constraints={
                action: constraints.describe()
                for action, constraints in principal.constraints.items()
            },
        )


class AuthzAuditRecord(BaseModel):
    """One decision, one admin mutation, or how one allowed call ended, as written to a sink.

    Every field is either something an auditor asks for or something a replay needs. The
    record is frozen: chaining produces a new record rather than mutating this one, so a
    record that has been written can never be edited in place by construction.

    One field is there to contradict the others. The chain advances solely on a successful
    write, so the records either side of a sink outage link perfectly and :func:`verify_chain`
    calls the run intact — which is true, nothing was altered, and is also exactly what a
    caller probing the policy boundary while the sink was down would want it to say. So a
    contiguous chain across a record does **not** mean nothing happened before it;
    :attr:`dropped_since_last_write` says how much did. It is inside :attr:`record_hash`
    whenever it is set, which puts the admission on the channel that counts as evidence rather
    than in an operational log nobody can prove anything from afterwards.

    Attributes:
        record_id: Unique id for this record.
        sequence: Position in the chain, starting at 0.
        timestamp: When the decision was made.
        invocation_id: Correlation id, shared with the Cedar result, the ``_authz`` envelope
            and the operational logs.
        kind: ``decision``, ``mutation`` or ``completion``. A completion record is the second
            record of a call that was allowed: it shares the decision's :attr:`invocation_id`,
            says in :attr:`outcome` whether the callable returned or raised, and holds the
            principal's uid, the action, the resource, the callable's name, the channel and
            :attr:`policy_set_hash` — and no argument, no result and no environment.
        detail: ``full``, or ``compact`` when the action's ``audit_detail`` setting said to
            keep less. A compact record holds the principal's uid and none of their roles,
            parents, attributes or constraints, and leaves :attr:`proposed` and
            :attr:`provenance` empty, so it **cannot be replayed from its own snapshot** — an
            empty field on it means "not kept", where on a full record it means "there was
            none". Covered by :attr:`record_hash` whenever it is not ``full``.
        principal: The effective-principal snapshot.
        action: The action uid.
        resource: The resource uid.
        callable_name: Qualified name of the protected callable.
        channel: ``http``, ``agent`` or ``internal``.
        environment: The Cedar request context, masked. The proposed arguments are stripped
            from it — they are carried in :attr:`proposed`, and duplicating them would mean
            masking the same values twice, in two shapes, with two chances to miss one.
        decision: ``allow`` or ``deny``, as the caller experienced it.
        outcome: The finer-grained reason, see :data:`AuditOutcome`.
        reason: One sentence, for a human reading the log.
        error_type: The qualified type of the exception the callable raised, on a completion
            record whose outcome is ``raised`` — ``ValueError``, ``httpx.ConnectTimeout``. The
            type and never the message: a message is free to quote an argument, and nothing
            unmasked reaches the write. Left out of the record, and of what
            :attr:`record_hash` covers, when it is not set.
        duration_ms: How long the callable ran, in whole milliseconds, on a completion
            record. Left out of the record, and of what :attr:`record_hash` covers, when it
            is not set.
        proposed: What the caller asked for, masked. Untrusted input, recorded as evidence.
        processed: The final argument set the policy decided and sentrykit passed,
            masked. A parameter it left to the callable's own default is absent here and
            named in :attr:`signature_defaults` instead.
        rejected: Arguments the policy refused, with reasons and masked values.
        defaults_applied: Arguments filled in from the principal's grants, masked.
        signature_defaults: Governed parameters whose value came from the callable's own
            signature rather than from the caller or from policy — names only, never values,
            because the value is the application's own literal and the name is what an
            auditor needs. :attr:`processed` does not carry these, by design: it is the set
            sentrykit decided, and blurring the two would cost the distinction
            :attr:`defaults_applied` exists to make. A non-empty tuple means the policy
            checked that value and accepted it; a call where it was *refused* is a refusal,
            with its own outcome.
        obligations: Obligations the determining policies attached.
        determining_policies: The policies that decided it.
        provenance: Where each determining policy came from.
        policy_set_hash: Digest of the policy logic evaluated, so the decision replays.
        engine_errors: Cedar errors, when the engine failed rather than decided. A counter
            store that could not charge a budget is reported here too.
        budgets: The declared budgets this call met, one small mapping each, every value
            text. On a call that was allowed: the declaring policy's id, a ``status`` of
            ``charged``, what was charged, the window's usage after it, the limit, the window
            in seconds and where it started. On a ``budget-exceeded`` refusal: the budgets
            with no room, with a ``status`` of ``exhausted`` and the usage as it stood. A
            ``status`` of ``not-charged`` marks a budget the counter store could not charge
            on a call that went ahead under ``fail_mode="open"``. Where the metered argument
            is sensitive, the charged amount and the usage are masked as that argument is.
            Left out of the record, and of what :attr:`record_hash` covers, when the call met
            no budget.
        masked: Which fields were masked and with which strategy. Without this an auditor
            cannot tell an ``hmac:...`` string from a value that genuinely looked like one.
        grant: The grant record, for ``kind="mutation"``.
        dropped_since_last_write: How many records were built, masked and then refused by the
            sink between the previous record that landed and this one — the only thing that
            tells a quiet log from a log with a hole in it. Zero on all but a vanishing
            number of records, and covered by :attr:`record_hash` whenever it is not.
        skipped_since_last_write: How many decisions the trail left out, because the
            ``audit_scope`` of their action said to, between the previous record that landed
            and this one. It is what tells a quiet log from a thinned one, and it is covered
            by :attr:`record_hash` whenever it is not zero.
        limited_since_last_write: How many records of a call refused for having no principal
            the trail did not write, because ``audit_unauthenticated_limit`` had been reached
            for their action, between the previous record that landed and this one. It is
            what keeps a limit from making a flood of anonymous calls look like a trickle,
            and it is covered by :attr:`record_hash` whenever it is not zero.
        prev_hash: The previous record's :attr:`record_hash`, or :data:`GENESIS_HASH`.
        record_hash: This record's digest, over everything above.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    record_id: str
    sequence: int = 0
    timestamp: datetime
    invocation_id: str
    kind: AuditKind = "decision"
    detail: AuditDetail = "full"

    principal: PrincipalSnapshot
    action: str = ""
    resource: str = ""
    callable_name: str = ""
    channel: str = "internal"
    environment: dict[str, object] = Field(default_factory=dict)

    decision: Literal["allow", "deny"]
    outcome: AuditOutcome
    reason: str | None = None
    error_type: str | None = None
    duration_ms: int | None = None

    proposed: dict[str, object] = Field(default_factory=dict)
    processed: dict[str, object] = Field(default_factory=dict)
    rejected: tuple[RejectedArgument, ...] = ()
    defaults_applied: dict[str, object] = Field(default_factory=dict)
    signature_defaults: tuple[str, ...] = ()

    obligations: tuple[str, ...] = ()
    determining_policies: tuple[str, ...] = ()
    provenance: tuple[dict[str, object], ...] = ()
    policy_set_hash: str = ""
    engine_errors: tuple[str, ...] = ()
    budgets: tuple[dict[str, str], ...] = ()

    masked: dict[str, MaskStrategyName] = Field(default_factory=dict)
    grant: dict[str, object] | None = None
    dropped_since_last_write: int = 0
    skipped_since_last_write: int = 0
    limited_since_last_write: int = 0

    prev_hash: str = GENESIS_HASH
    record_hash: str = ""

    @model_serializer(mode="wrap")
    def _omit_unset(self, handler: SerializerFunctionWrapHandler) -> dict[str, object]:
        """Leave out each field that only a chosen setting fills, where it is not set.

        Those are :attr:`detail`, :attr:`skipped_since_last_write`,
        :attr:`limited_since_last_write`, :attr:`error_type` and :attr:`duration_ms` — and
        :attr:`budgets`, which only a policy that declares a budget fills.

        Every rendering of a record goes through here — the payload the hash covers and the
        line a sink writes alike — so a record made under the default settings is, key for
        key, the record it was before any of these fields existed. That keeps two things
        true at once: a log written earlier still verifies, and a log written now with
        nothing chosen can still be read by an install that has never heard of them.
        """
        rendered: dict[str, object] = handler(self)
        if self.detail == "full":
            rendered.pop("detail", None)
        if not self.skipped_since_last_write:
            rendered.pop("skipped_since_last_write", None)
        if not self.limited_since_last_write:
            rendered.pop("limited_since_last_write", None)
        if self.error_type is None:
            rendered.pop("error_type", None)
        if self.duration_ms is None:
            rendered.pop("duration_ms", None)
        if not self.budgets:
            rendered.pop("budgets", None)
        return rendered

    def payload(self) -> dict[str, object]:
        """Render everything the hash covers — that is, every field but :attr:`record_hash`.

        :attr:`prev_hash` **is** covered, which is what binds the chain: re-pointing a record
        at a different predecessor changes its own hash too.

        :attr:`dropped_since_last_write`, :attr:`signature_defaults`,
        :attr:`skipped_since_last_write`, :attr:`limited_since_last_write`,
        :attr:`error_type`, :attr:`duration_ms`, :attr:`budgets` and a :attr:`detail` other
        than ``full`` are covered only when they are set, and that asymmetry is deliberate. A
        log written before a field existed hashed a payload without the key, so a key that
        always appeared — even at its default — would change every one of those digests and
        make an existing log fail re-verification. Omitting an unset one is still
        tamper-evident in both directions: forging a count to zero drops the key and forging
        one onto a clean record adds it, and either way the payload, and so the hash, is no
        longer the one that was written.

        Any field added here from now on follows the same rule, and the reason is worth
        keeping in mind rather than re-deriving: this method is the canonical pre-image, so
        every key it emits is part of the integrity claim for every record ever written.
        """
        # ``warnings=False`` because a record must never raise or nag about the decision it
        # describes; anything pydantic cannot render in JSON mode is caught by
        # :func:`canonical_json`'s ``default=repr`` instead.
        rendered: dict[str, object] = self.model_dump(mode="json", warnings=False)
        rendered.pop("record_hash", None)
        if not self.dropped_since_last_write:
            rendered.pop("dropped_since_last_write", None)
        if not self.signature_defaults:
            rendered.pop("signature_defaults", None)
        # The serializer has already left these out of a record that set none of them.
        # Stated again here because this method is the pre-image, and what it emits should
        # be readable from it without knowing how the model serializes.
        if self.detail == "full":
            rendered.pop("detail", None)
        if not self.skipped_since_last_write:
            rendered.pop("skipped_since_last_write", None)
        if not self.limited_since_last_write:
            rendered.pop("limited_since_last_write", None)
        # ``is None`` and not falsiness for these two: a callable that ran for less than a
        # millisecond has a duration of zero, and that is a measurement, not an absence.
        if self.error_type is None:
            rendered.pop("error_type", None)
        if self.duration_ms is None:
            rendered.pop("duration_ms", None)
        if not self.budgets:
            rendered.pop("budgets", None)
        return rendered

    def compute_hash(self) -> str:
        """Compute this record's digest from :meth:`payload`."""
        return hashlib.sha256(canonical_json(self.payload())).hexdigest()

    def chained(
        self,
        *,
        prev_hash: str,
        sequence: int,
        dropped_since_last_write: int = 0,
        skipped_since_last_write: int = 0,
        limited_since_last_write: int = 0,
    ) -> AuthzAuditRecord:
        """Return a copy positioned in a chain, with :attr:`record_hash` computed.

        Every argument is the record's position in the log rather than anything the
        decision knew, which is why the three counts arrive here and not at build time: what
        was lost or left out before a record is only knowable when it is about to be written.
        Carrying them through this method is what keeps them inside the digest — a count
        applied after the hash was computed could be stripped off without trace, and a count
        applied by a second ``model_copy`` at the call site would put chain state in two
        places.

        Args:
            prev_hash: The predecessor's hash, or :data:`GENESIS_HASH` for the first record.
            sequence: Position in the chain.
            dropped_since_last_write: Records the sink refused since the last one it accepted.
            skipped_since_last_write: Decisions left out by their action's ``audit_scope``
                since the last record the sink accepted.
            limited_since_last_write: Records of a call with no principal left unwritten by
                their action's ``audit_unauthenticated_limit`` since the last record the sink
                accepted.

        Returns:
            The chained record, ready to write.
        """
        # Two copies rather than one mutation: the model is frozen, and it has to stay that
        # way for "a written record cannot be edited in place" to be a property of the type.
        positioned = self.model_copy(
            update={
                "prev_hash": prev_hash,
                "sequence": sequence,
                "dropped_since_last_write": dropped_since_last_write,
                "skipped_since_last_write": skipped_since_last_write,
                "limited_since_last_write": limited_since_last_write,
                "record_hash": "",
            }
        )
        return positioned.model_copy(update={"record_hash": positioned.compute_hash()})

    def verify(self) -> bool:
        """Whether :attr:`record_hash` still matches this record's content."""
        return bool(self.record_hash) and self.record_hash == self.compute_hash()


class ChainVerdict(NamedTuple):
    """The result of verifying a chain.

    Attributes:
        ok: Whether the chain is intact.
        broken_at: Sequence number of the first bad record, or ``None``.
        reason: What was wrong — a rewritten record, a broken link, a gap in the sequence.
    """

    ok: bool
    broken_at: int | None = None
    reason: str | None = None


def verify_chain(records: Iterable[AuthzAuditRecord], *, whole: bool = False) -> ChainVerdict:
    """Verify a run of records: each hash matches its content, and each link matches.

    Checks both, because they catch different attacks. Re-hashing catches an edited record;
    link checking catches a *deleted* one, which would otherwise leave every remaining record
    individually valid.

    Link checking alone cannot see a deletion at either *end* of what it was handed: every
    record that remains still links to its neighbour. ``whole`` closes the front end — it
    says the run is meant to be an entire log, so it must begin at sequence zero, linked to
    :data:`GENESIS_HASH`. Nothing inside a log can close the back end. A record removed from
    the tail leaves nothing behind that says it was there, so detecting that takes something
    held outside the log: a retained tail hash, or storage that cannot be truncated.

    Args:
        records: The records, in write order.
        whole: Whether ``records`` is a complete log rather than a window over one. Leave it
            unset for a filtered or time-bounded run, whose first record legitimately links
            to something outside the run.

    Returns:
        The verdict, naming the first record that fails. An empty run is intact by
        definition, whole or not — an emptied log is the back-end case above.
    """
    previous: AuthzAuditRecord | None = None
    for record in records:
        if not record.verify():
            return ChainVerdict(False, record.sequence, "Record hash does not match its content")
        if (
            previous is None
            and whole
            and (record.sequence != 0 or record.prev_hash != GENESIS_HASH)
        ):
            return ChainVerdict(
                False,
                record.sequence,
                "The log does not begin at its first record; earlier records are missing",
            )
        if previous is not None:
            if record.prev_hash != previous.record_hash:
                return ChainVerdict(
                    False,
                    record.sequence,
                    "Record does not link to its predecessor; a record was removed or altered",
                )
            if record.sequence != previous.sequence + 1:
                return ChainVerdict(
                    False,
                    record.sequence,
                    "Sequence numbers are not contiguous; a record is missing",
                )
        previous = record
    return ChainVerdict(True)


def _probe(sink: AuditSink, attribute: str) -> object:
    """Read an optional tail attribute off a sink, tolerating either shape.

    A sink may expose its tail as a method (``tail_hash()``) or as a property
    (``next_sequence``); neither is part of the :class:`~sentrykit.stores.base.AuditSink`
    contract, because a sink that posts to an HTTP endpoint has no tail to report. Absent
    means "cannot say", which leaves the trail starting a fresh chain.
    """
    value = getattr(sink, attribute, None)
    return value() if callable(value) else value


@contextlib.contextmanager
def _exclusively(sink: AuditSink) -> Generator[bool, None, None]:
    """Enter a sink's exclusive block when it offers one, and say whether it did.

    ``exclusive()`` is not part of the :class:`~sentrykit.stores.base.AuditSink` contract,
    for the reason the tail probes are not: most sinks have one writer by construction and
    nothing to exclude. A sink whose log can be appended to by several processes offers it,
    and the trail then reads the tail, chains and writes with nothing in between.

    Yields:
        Whether the sink is shared, and so whether its tail should be re-read.
    """
    exclusive = getattr(sink, "exclusive", None)
    if not callable(exclusive):
        yield False
        return
    with exclusive():
        yield True


def _is_sequence_number(value: object) -> TypeGuard[int]:
    """Whether a probed value is usable as a chain position.

    ``bool`` is excluded explicitly: it is an ``int`` in Python, and a sink that returned
    ``False`` would otherwise silently reset the chain to sequence zero.
    """
    return isinstance(value, int) and not isinstance(value, bool)


def _mask_described_rules(
    argument: str,
    rules: Mapping[str, object],
    masker: Masker,
    strategy: MaskStrategyName,
) -> dict[str, object]:
    """Mask the value-bearing rules of one described constraint, leaving the rest alone.

    Every value is masked under ``argument`` rather than under the rule's name, which is what
    keeps an allow-set comparable with the same value masked as an argument: a digest in the
    set still answers "was what the caller proposed something they were permitted to pass"
    long after neither string can be read.

    A rule whose value is not the list :meth:`~sentrykit.constraints.ConstraintSet.describe`
    renders is masked whole rather than member by member. The value ends up unreadable either
    way, so that is the direction a shape surprise should fall in.
    """
    masked: dict[str, object] = {}
    for rule, value in rules.items():
        if rule == _ELEMENT_RULE and isinstance(value, Mapping):
            # The rules a list's elements are held to are described one level down, and they
            # enumerate the same values. Left alone, a sensitive list argument's permitted
            # members would be written in clear beside its masked value.
            masked[rule] = _mask_described_rules(argument, value, masker, strategy)
        elif rule not in _VALUE_BEARING_RULES:
            masked[rule] = value
        elif isinstance(value, list):
            masked[rule] = [masker.mask_value(argument, member, strategy) for member in value]
        else:
            masked[rule] = masker.mask_value(argument, value, strategy)
    return masked


def _mask_described_constraints(
    constraints: Mapping[str, object],
    masker: Masker,
    plan: Mapping[str, MaskStrategyName],
) -> dict[str, object]:
    """Mask every described constraint whose argument ``plan`` names.

    ``describe`` renders ``{action: {argument: {rule: value}}}`` and a masking plan is keyed
    by argument name, so the rules governing an argument and the argument itself mask under
    the same key with nothing in between.

    Anything not shaped that way falls through unchanged, for the reason
    :func:`canonical_json` falls back to ``repr``: an audit record must not be able to fail
    the decision it describes.
    """
    masked: dict[str, object] = {}
    for action, described in constraints.items():
        if not isinstance(described, Mapping):
            masked[action] = described
            continue
        masked[action] = {
            argument: (
                _mask_described_rules(argument, rules, masker, plan[argument])
                if argument in plan and isinstance(rules, Mapping)
                else rules
            )
            for argument, rules in described.items()
        }
    return masked


@dataclass(frozen=True, slots=True)
class DecisionFacts:
    """Everything the engine knows about one decision, handed to the trail.

    A value object rather than the ``Plan`` itself, so :mod:`sentrykit.audit` does not import
    :mod:`sentrykit.engine` — the dependency runs one way, and the trail stays testable
    without a governor.

    Attributes:
        invocation: The normalized invocation, including the raw proposed arguments.
        decision: What Cedar returned.
        outcome: What happened, finer-grained than allow/deny.
        allowed: Whether the call proceeded.
        reason: One-sentence explanation, matching the envelope's.
        processed: The final argument set, when the call proceeded.
        rejected: Arguments the policy refused.
        defaults_applied: Arguments filled from the principal's grants.
        signature_defaults: Governed parameters the callable's own signature default filled,
            having been checked against the constraint and accepted. Names only.
        obligations: Obligations from the determining policies.
        declared_sensitive: :func:`~sentrykit.masking.sensitive_fields` for the protected
            callable, so a signature-level ``Sensitive`` marker is honored.
        engine_errors: Cedar errors, when the engine failed.
        budgets: The declared budgets the call met and what came of each. Unmasked here; the
            trail masks the amount and the usage of a budget that sums a sensitive argument.
        argument_types: Each parameter's declared type, by name. A value that never became
            an instance of its type — a body that failed validation — has no markers of its
            own to read, so the declared type says where its sensitive fields are.
        argument: The argument a refusal is about, when it is about one. If that argument is
            sensitive, the pattern its ``reason`` quotes is withheld from the record.
        scope: The effective ``audit_scope`` of the action. The trail reads it to decide
            whether this decision is written or counted as left out; the engine only reports
            it.
        detail: The effective ``audit_detail`` of the action, which decides how much of the
            decision a written record keeps.
    """

    invocation: Invocation
    decision: CedarDecision
    outcome: AuditOutcome
    allowed: bool
    reason: str | None = None
    processed: Mapping[str, object] = field(default_factory=dict)
    rejected: tuple[RejectedArgument, ...] = ()
    defaults_applied: Mapping[str, object] = field(default_factory=dict)
    signature_defaults: tuple[str, ...] = ()
    obligations: tuple[str, ...] = ()
    declared_sensitive: Mapping[str, MaskStrategyName | None] = field(default_factory=dict)
    engine_errors: tuple[str, ...] = ()
    argument_types: Mapping[str, object] = field(default_factory=dict)
    argument: str | None = None
    scope: AuditScope = "all"
    detail: AuditDetail = "full"
    budgets: tuple[BudgetUse, ...] = ()


def _is_left_out(facts: DecisionFacts) -> bool:
    """Whether the action's ``audit_scope`` says this decision is not written.

    ``none`` leaves out everything. ``exceptions`` leaves out one thing only, the decision
    nobody would come looking for: the call was allowed, nothing the caller proposed was
    refused or replaced, the engine reported no error, and the policies that permitted it
    attached no obligation. An obligation — ``notify:secops``, a masking instruction — is a
    reviewed policy saying somebody cares about this decision, so it is written.

    Anything that is not exactly one of those two scopes is written. A scope this function
    does not recognise has to fall on the side of the record, not away from it.
    """
    if facts.scope == "none":
        return True
    if facts.scope != "exceptions":
        return False
    return (
        facts.allowed
        and facts.outcome == "allowed"
        and not facts.rejected
        and not facts.engine_errors
        and not facts.obligations
    )


def _exception_type(raised: BaseException) -> str:
    """Name the type of an exception, and read nothing else off it.

    The one thing a completion record says about a failure. The type is the application's
    own code; the message, the arguments and the traceback are where a caller's values
    travel, so none of them is looked at.

    Args:
        raised: The exception the callable raised.

    Returns:
        The qualified name, ``<module>.<qualname>``, or the bare name for a built-in.
    """
    kind = type(raised)
    module = str(getattr(kind, "__module__", "") or "")
    name = str(getattr(kind, "__qualname__", "") or kind.__name__)
    return name if module in ("", "builtins") else f"{module}.{name}"


class AuditTrail:
    """Masks, chains, and writes — the only path from a decision to an
    :class:`~sentrykit.stores.base.AuditSink`.

    Funnelling every write through one object is what makes masking-before-the-write
    enforceable rather than aspirational. Nothing else in sentrykit calls ``sink.write``, so
    "masking runs before the write" is a property of one function instead of a rule every
    future caller has to remember.

    Args:
        sink: Where records go. ``None`` disables auditing entirely — the trail then builds
            no records at all, which is what keeps an unaudited governor as cheap as it was
            before this hook existed.
        masker: How sensitive values are masked. Defaults to a masker built from the
            process settings.
        bundle: The loaded policy bundle, for per-policy provenance and obligations. Omitted
            when the governor was wired from raw policy text rather than from a source.
        strict: Whether a sink failure refuses the governed call. Defaults to the effective
            ``fail_mode`` — "can't prove it, don't do it".
        clock: Reads a monotonic time in seconds, for counting records against
            ``audit_unauthenticated_limit``. Defaults to :func:`time.monotonic`; pass another
            to make a test of the limit independent of the wall clock.
    """

    __slots__ = (
        "_admitted",
        "_bundle",
        "_clock",
        "_dropped",
        "_limit_lock",
        "_limited",
        "_limiting",
        "_lock",
        "_masker",
        "_prev_hash",
        "_sequence",
        "_sink",
        "_skip_lock",
        "_skipped",
        "_strict",
    )

    def __init__(
        self,
        sink: AuditSink | None = None,
        *,
        masker: Masker | None = None,
        bundle: PolicyBundle | None = None,
        strict: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._sink = sink
        self._masker = masker
        self._bundle = bundle
        self._strict = strict
        self._clock = clock
        self._prev_hash: str = GENESIS_HASH
        self._sequence: int = 0
        # Starts at zero and is never resumed from the sink: a dropped record by definition
        # never reached it, so there is nothing there to read. The consequence is worth being
        # plain about — a process that dies while its sink is down takes its unreported count
        # with it. This narrows the window in which a loss is invisible; it does not close it.
        self._dropped: int = 0
        # One trail is shared by every thread the host serves a request on, and advancing the
        # chain is read-modify-write state. Taken in :meth:`_append` only: nothing can reach a
        # trail before its constructor returns, so :meth:`_resume` needs no protection.
        self._lock = threading.Lock()
        # Decisions left out by their action's ``audit_scope`` and not yet admitted by a
        # record. Like ``_dropped`` it starts at zero and lives only here: a count no record
        # has carried when the process exits goes with it, and each process counts its own.
        self._skipped: int = 0
        # Its own lock, and not the one above. That one is held across the sink's write, and
        # the point of leaving a decision out is that it does not wait on the sink — a
        # skipped decision that queued behind another record's ``fsync`` would have saved
        # the write and kept the latency.
        self._skip_lock = threading.Lock()
        # When each unauthenticated record of the last minute was let through, by action.
        # Keyed by the action a protected callable declares, never by anything a caller
        # sent, so it holds one entry per protected action and at most the limit's worth of
        # readings in each. Nothing is kept for an action that has no limit.
        self._admitted: dict[str, deque[float]] = {}
        # The actions whose limit is currently being enforced, so the operational log says
        # so once when it starts and not once per call an anonymous caller chooses to make.
        self._limiting: set[str] = set()
        # Unauthenticated records left unwritten by a limit and not yet admitted by a
        # record. In memory only and per process, on the terms ``_skipped`` is.
        self._limited: int = 0
        # Its own lock for the reason ``_skip_lock`` is: a record the limit turns away must
        # not wait behind another record's write.
        self._limit_lock = threading.Lock()
        if sink is not None:
            self._resume(sink)

    def _resume(self, sink: AuditSink) -> None:
        """Pick the chain up where a previous process left it, when the sink can say.

        Probed with :func:`getattr` rather than by importing a concrete backend: a chain that
        restarts at :data:`GENESIS_HASH` on every process start is not a chain, but only some
        sinks can cheaply report their tail, and the core must not know which ones. Both
        halves matter — ``tail_hash`` alone would keep the links intact while the sequence
        restarted at zero, which :func:`verify_chain` reads as a deleted record.

        Two spellings of the sequence half are accepted: ``tail_sequence`` reports the last
        record written (``-1`` for an empty log) and ``next_sequence`` reports the one to
        write next. Both are optional, and a sink that offers neither simply starts at zero.
        """
        resumed = _probe(sink, "tail_hash")
        if isinstance(resumed, str) and resumed:
            self._prev_hash = resumed
        last = _probe(sink, "tail_sequence")
        if _is_sequence_number(last) and last >= 0:
            self._sequence = last + 1
            return
        following = _probe(sink, "next_sequence")
        if _is_sequence_number(following) and following >= 0:
            self._sequence = following

    @property
    def sink(self) -> AuditSink | None:
        """The configured sink, or ``None`` when auditing is off."""
        return self._sink

    @property
    def enabled(self) -> bool:
        """Whether a sink is configured. False means :meth:`record` does no work at all."""
        return self._sink is not None

    def _require_masker(self) -> Masker:
        """Return the masker, building the settings-derived default on first use.

        Deferred so that constructing a trail reads no configuration — and so a host that
        calls :func:`~sentrykit.config.configure` after wiring still gets the key it set.
        """
        masker = self._masker
        if masker is None:
            masker = Masker.from_settings(get_settings())
            self._masker = masker
        return masker

    def record(self, facts: DecisionFacts) -> AuthzAuditRecord | None:
        """Build, mask, chain and write one decision record — or leave it out, and count it.

        Whether a decision is written is decided here, before anything is built and before
        the chain is touched, from the ``audit_scope`` the facts carry. It is never decided
        in a sink: a sink that dropped a record it had been handed would leave a hole in the
        sequence, and verification would rightly call that tampering. A decision left out
        here took no place in the chain, so the chain stays whole, and the next record the
        trail writes says how many there were in
        :attr:`AuthzAuditRecord.skipped_since_last_write`.

        A decision left out never reaches the sink, which has a consequence a host choosing
        ``exceptions`` or ``none`` is choosing with it: that call cannot be refused because
        the sink is down, and no record is built for it, so nothing about building one — a
        masking key that is not configured — can refuse it either.

        Args:
            facts: What the engine decided, and the audit settings of the action it decided.

        Returns:
            The written record, or ``None`` when auditing is disabled or the decision was
            left out by its action's ``audit_scope``.

        Raises:
            AuditUnavailable: If the sink refused the write and ``strict`` is set.
        """
        if self._sink is None:
            # Disabled: return before anything is built. An unaudited governor pays nothing.
            return None
        if _is_left_out(facts):
            self._count_skipped(facts.invocation.action, facts.scope)
            return None
        record, context = self._mask(facts)
        written = self._append(record)
        _LOGGER.debug("Recorded an authorization decision", extra=context)
        return written

    def record_mutation(
        self,
        grant: Mapping[str, object],
        *,
        actor: Principal,
        outcome: AuditOutcome,
        invocation_id: str | None = None,
        reason: str | None = None,
    ) -> AuthzAuditRecord | None:
        """Write a record for an admin grant mutation.

        The admin surface is governed by the same engine and logged into the same sink
        (architecture §5), so a role assignment is as auditable as the call it later permits.

        Args:
            grant: The :meth:`~sentrykit.stores.base.GrantRecord.as_record` rendering.
            actor: Who made the change.
            outcome: ``granted`` or ``revoked``.
            invocation_id: Correlation id; generated when omitted.
            reason: The justification.

        Returns:
            The written record, or ``None`` when auditing is disabled.

        Raises:
            AuditUnavailable: If the sink refused the write and ``strict`` is set.
        """
        if self._sink is None:
            return None
        masker = self._require_masker()
        # A mutation has no callable signature and no determining policies, so nothing
        # declares which of its fields are sensitive and this plan comes back empty every
        # time. The consequence, stated rather than left to be discovered: a mutation record
        # reaches the sink unmasked -- an attribute grant's raw ``value``, the actor's own
        # snapshot attributes, the grant's own described constraint. The values still pass
        # through the masker rather than around it, so the day a plan can be derived here
        # this call site is already the one that applies it; deriving one is a design change,
        # not an oversight at this line.
        plan = masker.plan()
        rendered, nested = masker.render_mapping(grant, plan)
        record = AuthzAuditRecord(
            record_id=uuid4().hex,
            timestamp=datetime.now(UTC),
            invocation_id=invocation_id or uuid4().hex,
            kind="mutation",
            principal=self._snapshot(actor, masker, plan),
            action=_MUTATION_ACTIONS.get(outcome, ""),
            channel="internal",
            decision="allow",
            outcome=outcome,
            reason=reason,
            grant=rendered,
            masked={**plan, **nested},
        )
        return self._append(record)

    def record_unauthenticated(
        self,
        *,
        action: str,
        resource: str = "",
        callable_name: str = "",
        channel: str = "internal",
        reason: str | None = None,
        scope: AuditScope = "all",
        limit: int | None = None,
    ) -> AuthzAuditRecord | None:
        """Write a record for a call refused because it had no principal.

        No decision was made about such a call, so there are no facts to mask: the record is
        assembled from what the application declared and from nothing the caller sent. It
        holds no arguments, no environment and no correlation id of the caller's, which is
        what keeps an anonymous caller from choosing how large a record in an append-only log
        is. The principal is the :data:`UNAUTHENTICATED_PRINCIPAL` sentinel and the outcome
        is ``unauthenticated``.

        No policy was evaluated, so the record names no determining policy and pins no
        policy set. It is never marked compact, whatever the action's ``audit_detail``:
        there is nothing in it for that setting to leave out.

        The size of each record is fixed; ``limit`` is what bounds how many there are. With
        one set, this trail writes at most that many of these records for one action in any
        sixty seconds. A record past that is not built and takes no place in the chain: it
        is counted, and the next record the sink accepts, of any kind, carries the count in
        :attr:`AuthzAuditRecord.limited_since_last_write`. The count is kept by this trail
        and so by this process, which means several worker processes writing one log allow
        that many times the limit between them.

        Args:
            action: The action the protected callable declares, as a uid.
            resource: The resource it declares, as a uid, or empty when the resource depends
                on the call's arguments and so was never settled.
            callable_name: Qualified name of the protected callable.
            channel: The channel a boundary reported for the request. Never taken from the
                caller.
            reason: The refusal, as the caller received it.
            scope: The effective ``audit_scope`` of the action. ``none`` leaves the record
                out and counts it; under ``exceptions`` it is written, because it is a
                refusal.
            limit: The effective ``audit_unauthenticated_limit`` of the action: the most of
                these records to write for it in any sixty seconds, or ``None`` for no limit.
                A record a scope of ``none`` leaves out is not counted against it.

        Returns:
            The written record, or ``None`` when auditing is disabled, the action's scope is
            ``none``, or the action's limit has been reached.

        Raises:
            AuditUnavailable: If the sink refused the write and ``strict`` is set. The caller
                of this method is already refusing the call and must not let this replace
                that refusal.
        """
        if self._sink is None:
            return None
        if scope == "none":
            self._count_skipped(action, scope)
            return None
        if limit is not None and self._is_over_limit(action, limit):
            return None
        record = AuthzAuditRecord(
            record_id=uuid4().hex,
            timestamp=datetime.now(UTC),
            # Generated, never the request's own id: that one is a header the caller sets.
            invocation_id=uuid4().hex,
            kind="decision",
            principal=PrincipalSnapshot(
                uid=UNAUTHENTICATED_PRINCIPAL,
                type=_UNAUTHENTICATED_TYPE,
                id=_UNAUTHENTICATED_ID,
            ),
            action=action,
            resource=resource,
            callable_name=callable_name,
            channel=channel,
            decision="deny",
            outcome="unauthenticated",
            reason=reason,
        )
        written = self._append(record)
        _LOGGER.debug(
            "Recorded a call refused for having no principal",
            extra={"invocation_id": record.invocation_id, "action": action},
        )
        return written

    def record_completion(
        self,
        invocation: Invocation,
        *,
        policy_set_hash: str = "",
        raised: BaseException | None = None,
        duration_ms: int | None = None,
    ) -> AuthzAuditRecord | None:
        """Write the record of how an allowed call ended: it returned, or it raised.

        A second record for the same call, joined to the decision that allowed it by
        :attr:`AuthzAuditRecord.invocation_id`. It always has one small shape, whatever the
        action's ``audit_detail`` says about the decision: the principal's uid, the action,
        the resource, the callable's name, the channel and the policy-set hash, the outcome,
        and how long the callable ran. For a failure it adds the exception's type.

        Nothing in it needs masking, because nothing in it is a value anybody passed. The
        arguments and the result are not handed to this method at all, and of the exception
        only the type is read: its message can quote an argument, and a message written
        here could not be withdrawn.

        A sink that refuses this record never raises out of here, under either fail mode.
        The callable has already run, so refusing now would not prevent the side effect; it
        would hand the caller an error for a call that happened, and a caller retries those.
        The refusal is counted and reported like any other refused write, so the next record
        to land carries it in :attr:`AuthzAuditRecord.dropped_since_last_write`.

        Args:
            invocation: The invocation the decision was made about, read for its id, its
                principal's uid, its action, its resource, its callable's name and its channel.
            policy_set_hash: Digest of the policy logic the decision was made under.
            raised: What the callable raised, or ``None`` when it returned. A
                :class:`BaseException` counts: a cancelled coroutine did not complete.
            duration_ms: How long the callable ran, in whole milliseconds.

        Returns:
            The record, or ``None`` when auditing is disabled. Like any record written under
            a lenient trail it is returned even when the sink refused it.
        """
        if self._sink is None:
            return None
        error_type = None if raised is None else _exception_type(raised)
        principal = invocation.principal
        record = AuthzAuditRecord(
            record_id=uuid4().hex,
            # When the callable finished, which is the moment this record is about. The
            # decision's own record holds the moment the call was allowed.
            timestamp=datetime.now(UTC),
            invocation_id=invocation.id,
            kind="completion",
            # The uid alone, the way a compact decision record holds its principal.
            principal=PrincipalSnapshot(
                uid=str(principal.uid), type=principal.type, id=principal.id
            ),
            action=str(invocation.action),
            resource=str(invocation.resource),
            callable_name=invocation.callable_name,
            channel=invocation.channel,
            decision="allow",
            outcome="completed" if raised is None else "raised",
            reason=None if error_type is None else f"The callable raised {error_type}",
            error_type=error_type,
            duration_ms=duration_ms,
            policy_set_hash=policy_set_hash,
        )
        written = self._append(record, strict=False)
        _LOGGER.debug(
            "Recorded how an allowed call ended",
            extra={
                "invocation_id": record.invocation_id,
                "action": record.action,
                "outcome": record.outcome,
            },
        )
        return written

    def _is_over_limit(self, action: str, limit: int) -> bool:
        """Count one unauthenticated record against its action's limit, and say if it is over.

        A sliding minute and not a fixed one: what is compared with ``limit`` is how many
        records were let through in the sixty seconds ending now, so no minute anybody
        chooses to measure holds more than the limit. A record that is let through is
        counted whether or not the sink then accepts it, because an attempt that fails still
        costs a write and an error line, and those are what the limit is there to bound.

        Args:
            action: The action the refused call was for, as the callable declares it.
            limit: The most records to let through for that action in any sixty seconds.

        Returns:
            True when the record is over the limit, in which case it has been counted as
            limited and must not be written.
        """
        now = self._clock()
        with self._limit_lock:
            admitted = self._admitted.setdefault(action, deque())
            while admitted and now - admitted[0] >= _UNAUTHENTICATED_WINDOW:
                admitted.popleft()
            if len(admitted) < limit:
                admitted.append(now)
                self._limiting.discard(action)
                return False
            self._limited += 1
            announce = action not in self._limiting
            self._limiting.add(action)
        if announce:
            _LOGGER.warning(
                "Reached the limit on records of calls with no principal; further ones for "
                "this action are counted and not written until the limit allows",
                extra={"action": action, "audit_unauthenticated_limit": limit},
            )
        return True

    def _count_skipped(self, action: object, scope: str) -> None:
        """Count one decision left out by its action's ``audit_scope``.

        The count is carried out on the next record :meth:`_append` lands. Only calls about
        an invocation somebody made reach here; an explanation and an unrecorded probe never
        come to the trail at all, so they are not counted as something it left out.
        """
        with self._skip_lock:
            self._skipped += 1
        if _LOGGER.isEnabledFor(logging.DEBUG):
            _LOGGER.debug(
                "Left an authorization decision out of the audit trail",
                extra={"action": str(action), "audit_scope": scope},
            )

    def query(self, window: AuditWindow) -> Iterable[AuthzAuditRecord]:
        """Read records back from the sink.

        Args:
            window: The filter.

        Returns:
            The matching records, oldest first. Empty when auditing is disabled.
        """
        if self._sink is None:
            return ()
        return self._sink.query(window)

    @staticmethod
    def _snapshot(
        principal: Principal,
        masker: Masker,
        plan: Mapping[str, MaskStrategyName],
    ) -> PrincipalSnapshot:
        """Snapshot a principal with its attributes and its constraints masked.

        :meth:`PrincipalSnapshot.of` deliberately does not mask, so that the masking step
        lives on this side of the sink boundary with every other one.

        Both halves run off the same plan and in the same copy. An attribute and the
        allow-set that governs the argument of the same name are the same secret in two
        shapes, and masking one without the other writes it in the clear two fields from its
        own digest — into a sink where it cannot be withdrawn.
        """
        snapshot = PrincipalSnapshot.of(principal)
        # Rendered even when nothing is sensitive: an attribute or an allow-set member is
        # whatever the host put there, and the record has to be writable regardless.
        attributes, _ = masker.render_mapping(snapshot.attributes, plan)
        constraints, _ = masker.render_mapping(
            _mask_described_constraints(snapshot.constraints, masker, plan), {}
        )
        return snapshot.model_copy(update={"attributes": attributes, "constraints": constraints})

    def _mask(self, facts: DecisionFacts) -> tuple[AuthzAuditRecord, dict[str, object]]:
        """Build the record with every sensitive value already masked.

        Private, and the only place raw values are touched. Kept as one method so the
        masking step cannot be bypassed by a future overload of :meth:`record`.

        Returns:
            The unchained record, and the operational-log context describing it — correlation
            id, action, outcome, and which fields were masked. The context carries no values,
            only names, so it is safe for the ephemeral channel.
        """
        masker = self._require_masker()
        plan = masker.plan(declared=facts.declared_sensitive, obligations=facts.obligations)
        invocation = facts.invocation
        decision = facts.decision
        determining = tuple(decision.determining_policies)
        # A compact record keeps less; it does not mask less. Everything it keeps goes
        # through the same plan in the same order as below, and what it leaves out — the
        # snapshot's detail, the proposal, the provenance — is never rendered at all, so no
        # value is touched on the way to being discarded.
        compact = facts.detail == "compact"

        # The proposed arguments are already carried in ``proposed``; leaving Cedar's copy of
        # them in the environment would mean masking the same values twice, in two shapes,
        # with two chances to miss one.
        environment = {
            name: value for name, value in invocation.environment.items() if name != "args"
        }

        # Every value is rendered here, once, into plain JSON. The record, its hash and the
        # line the sink writes are all made from that one rendering, so they cannot disagree
        # — and none of them can fail on, or consume, whatever the caller passed.
        types = facts.argument_types
        nested: dict[str, MaskStrategyName] = {}

        def rendered(values: Mapping[str, object], *, typed: bool = True) -> dict[str, object]:
            safe, found = masker.render_mapping(values, plan, hints=types if typed else None)
            nested.update(found)
            return safe

        rejected, found = masker.render_rejections(facts.rejected, plan, hints=types)
        nested.update(found)
        reason = facts.reason
        if reason is not None and facts.argument is not None and facts.argument in plan:
            reason = withhold_pattern(reason)

        def masking(argument: str | None) -> Callable[[str, object], object] | None:
            # A budget that sums a sensitive argument holds that argument's values: the
            # amount is one, and the usage is a running sum of them. Both are masked under
            # the argument's own name and strategy, before the write like everything else.
            if argument is None or argument not in plan:
                return None
            strategy = plan[argument]
            return lambda name, value: masker.mask_value(name, value, strategy)

        budgets = tuple(use.as_record(masking(use.budget.of)) for use in facts.budgets)

        provenance: tuple[dict[str, object], ...] = ()
        if self._bundle is not None and not compact:
            provenance = tuple(
                entry.as_record()
                for entry in self._bundle.provenance_for(
                    determining, cedar_ids=decision.determining_ids or None
                )
            )

        record = AuthzAuditRecord(
            record_id=uuid4().hex,
            # The decision's own ``now`` where the environment established one, so the record
            # and the Cedar evaluation agree on when this happened.
            timestamp=invocation.now or datetime.now(UTC),
            invocation_id=invocation.id,
            kind="decision",
            detail="compact" if compact else "full",
            principal=(
                # The uid alone. ``type`` and ``id`` are the uid in two halves, and every
                # other field is left at its empty default so the snapshot keeps its shape.
                PrincipalSnapshot(
                    uid=str(invocation.principal.uid),
                    type=invocation.principal.type,
                    id=invocation.principal.id,
                )
                if compact
                else self._snapshot(invocation.principal, masker, plan)
            ),
            action=str(invocation.action),
            resource=str(invocation.resource),
            callable_name=invocation.callable_name,
            channel=invocation.channel,
            environment=rendered(environment, typed=False),
            decision="allow" if facts.allowed else "deny",
            outcome=facts.outcome,
            reason=reason,
            proposed={} if compact else rendered(invocation.proposed),
            processed=rendered(facts.processed),
            rejected=rejected,
            defaults_applied=rendered(facts.defaults_applied),
            # Names, not values, so there is nothing here for the masker to do.
            signature_defaults=facts.signature_defaults,
            obligations=facts.obligations,
            determining_policies=determining,
            provenance=provenance,
            policy_set_hash=decision.policy_set_hash,
            engine_errors=facts.engine_errors,
            budgets=budgets,
            # The top-level plan, plus the path of every marked field found inside a value.
            masked={**plan, **nested},
        )
        context: dict[str, object] = {
            "invocation_id": invocation.id,
            "action": str(invocation.action),
            "outcome": facts.outcome,
            "masked": sorted(plan),
        }
        return record, context

    def _append(self, record: AuthzAuditRecord, *, strict: bool | None = None) -> AuthzAuditRecord:
        """Chain ``record`` onto the trail and hand it to the sink.

        The single ``sink.write`` call in sentrykit. Everything upstream of this line has
        already masked; nothing downstream of it is allowed to unmask.

        Serialized on one lock, because the chain is read-modify-write state and a host puts
        concurrent requests on threads sharing one trail.

        Also counts what the sink would not take. A refused record is lost, and because the
        chain advances only on success the records either side of the loss link cleanly — so
        the next record to land carries the count out in
        :attr:`AuthzAuditRecord.dropped_since_last_write`, and the hole stops being invisible
        to everyone but whoever was reading the operational log at the time.

        And it carries out what was left out on purpose. The decisions an ``audit_scope``
        skipped since the last record landed ride on this one as
        :attr:`AuthzAuditRecord.skipped_since_last_write`, and are taken off the count only
        once the sink has accepted it — a record the sink refused has admitted nothing, so
        the next one to land carries the same decisions again. The records an
        ``audit_unauthenticated_limit`` turned away ride out the same way, as
        :attr:`AuthzAuditRecord.limited_since_last_write`.

        A sink shared by several writers keeps one chain in one of two ways, and both end
        here. One that can be held offers ``exclusive()``: the tail is read, the record
        chained and the write made with every other writer held out. One that cannot refuses
        a position another writer took first, with
        :class:`~sentrykit.errors.AuditConflict`: the tail is read again, the record chained
        again on it with the same three counts, and the write made again, a bounded number
        of times. A record that lands on a later attempt is a record that landed. One that
        never does is a failed write like any other.

        Args:
            record: The record to write, already masked.
            strict: Whether a refused write raises. ``None`` means as the trail was built;
                a completion record passes ``False``, because the call it describes has
                already run.

        Returns:
            The chained record. It is returned even when a non-strict write failed, because
            the record still describes the decision — but the chain does not advance, so the
            next record links to the last one that actually landed.

        Raises:
            AuditUnavailable: If the sink refused the record and the write is strict.
        """
        sink = self._sink
        if sink is None:  # pragma: no cover - callers check ``enabled`` first
            return record
        strict = self._strict if strict is None else strict
        # Chaining and writing are one critical section, not two, and that choice has a price:
        # audit writes are fully serialized, so a sink that forces a durability call per record
        # — ``jsonl://path?fsync=true`` — puts every authorization decision in the process
        # behind that call. It is still the right boundary. Holding the lock only long enough
        # to reserve ``(prev_hash, sequence)`` would buy the concurrency back at the cost of
        # both properties the chain has: records would land in an order their links do not
        # describe, and a refused write could no longer leave the chain where it was, because
        # the next record would already have linked past it.
        with self._lock:
            # Read once, and the same number is taken off again below. A decision skipped
            # while this record is being written is not on it, so it must stay counted for
            # the next one; zeroing the count on success would lose it.
            with self._skip_lock:
                skipped = self._skipped
            with self._limit_lock:
                limited = self._limited

            def positioned() -> AuthzAuditRecord:
                # Every positioning of this record carries the same three counts. They
                # describe what happened before it, and that does not change because the
                # place it is given in the log does.
                return record.chained(
                    prev_hash=self._prev_hash,
                    sequence=self._sequence,
                    dropped_since_last_write=self._dropped,
                    skipped_since_last_write=skipped,
                    limited_since_last_write=limited,
                )

            # Positioned more than once on purpose. This first one is what a failure reports
            # and returns if the sink cannot even be entered; the ones inside are the record
            # that is written, built on the tail the sink reports.
            chained = positioned()
            try:
                with _exclusively(sink) as shared:
                    if shared:
                        self._follow(sink)
                        chained = positioned()
                    rechained = 0
                    while True:
                        try:
                            sink.write(chained)
                            break
                        except AuditConflict:
                            # Another writer's record is where this one was going. Nothing
                            # was written, so nothing is lost yet: read where the log ends
                            # now and chain this record there. A sink that cannot say, or
                            # whose tail has not moved past this trail, leaves nothing to
                            # chain on, and the refusal then stands as a failed write.
                            if rechained >= _CONFLICT_RETRIES:
                                raise
                            _pause_before_rechaining()
                            if not self._follow(sink):
                                raise
                            rechained += 1
                            chained = positioned()
            except AuditUnavailable as exc:
                # Counted under both fail modes. Strict refuses the governed call as well, but
                # a strict failure on a decision that was *already* being refused is swallowed
                # by the caller rather than surfaced — it must not replace the precise refusal
                # the caller needs — and that is exactly the loss this count exists to carry.
                # A conflict that a later attempt resolved never arrives here: that record
                # landed, and is not a loss.
                self._dropped += 1
                self._report_failure(chained, exc)
                if strict:
                    raise
                return chained
            except Exception as exc:
                # A sink is third-party code. Whatever it raises, the decision path has to
                # classify it as "this could not be proven" rather than let it surface as an
                # unrelated failure of the protected call.
                failure = AuditUnavailable(getattr(sink, "name", "unknown"), str(exc) or repr(exc))
                self._dropped += 1
                self._report_failure(chained, failure)
                if strict:
                    raise failure from exc
                return chained
            # Advanced only on success: a record the sink refused is not in the log, so the
            # next one must link to the last that actually landed rather than to a phantom.
            # The count clears here and only here, so it reads "since the last record that
            # landed" and no loss is reported by two records.
            self._prev_hash = chained.record_hash
            self._sequence += 1
            self._dropped = 0
            if skipped:
                with self._skip_lock:
                    self._skipped -= skipped
            if limited:
                with self._limit_lock:
                    self._limited -= limited
        return chained

    def _follow(self, sink: AuditSink) -> bool:
        """Move this trail's position up to the sink's tail, when another writer advanced it.

        Called where the sink's tail is current: inside its exclusive block, or straight
        after it refused a position as taken. A log shared by several writers has one chain,
        so each writer chains on what the log ends with rather than on the last record it
        wrote itself.

        Only ever forwards. A tail that is *behind* this trail, or level with it under a
        different hash, means records this process wrote are no longer where it left them —
        and the honest continuation is the one that shows it. The trail keeps its own
        position, so the next record links to a predecessor the log no longer has and
        :func:`verify_chain` breaks exactly there, instead of a fresh chain starting cleanly
        on top of the gap.

        Returns:
            Whether the position moved. After a conflict that is the only thing that makes
            another attempt worth making: a sink that reports no tail, or one no further on
            than this trail already is, would be handed the same record at the same place.
        """
        tail = _probe(sink, "tail_hash")
        if not (isinstance(tail, str) and tail):
            return False
        # The same two spellings :meth:`_resume` accepts. A sink that reports the next
        # sequence in place of the last one resumes correctly, and if it were not followed
        # here as well, two writers on it would each keep their own count and fork the chain.
        last = _probe(sink, "tail_sequence")
        if _is_sequence_number(last):
            following = last + 1
        else:
            reported = _probe(sink, "next_sequence")
            if not _is_sequence_number(reported):
                return False
            following = reported
        if following > self._sequence:
            self._prev_hash, self._sequence = tail, following
            return True
        if following < self._sequence or tail != self._prev_hash:
            _LOGGER.error(
                "Audit log no longer ends where this writer left it; continuing its own chain "
                "so the gap is visible to verification",
                extra={"expected_sequence": self._sequence - 1, "found_sequence": following - 1},
            )
        return False

    @staticmethod
    def _report_failure(record: AuthzAuditRecord, failure: AuditUnavailable) -> None:
        """Report a sink failure on the *operational* channel, naming no values.

        Logged under both fail modes, per the logging standards: under ``strict`` the call is
        refused as well, but the operator still needs to see why the sink is down.
        """
        _LOGGER.error(
            "Audit sink could not accept the record",
            extra={
                "invocation_id": record.invocation_id,
                "action": record.action,
                "outcome": record.outcome,
                "sink": failure.sink,
                "error": failure.reason,
            },
        )


def build_facts(
    *,
    invocation: Invocation,
    decision: CedarDecision,
    outcome: AuditOutcome,
    allowed: bool,
    reason: str | None = None,
    processed: Mapping[str, object] | None = None,
    rejected: Sequence[RejectedArgument] = (),
    defaults_applied: Mapping[str, object] | None = None,
    signature_defaults: Sequence[str] = (),
    obligations: Sequence[str] = (),
    declared_sensitive: Mapping[str, MaskStrategyName | None] | None = None,
    argument_types: Mapping[str, object] | None = None,
    argument: str | None = None,
    scope: AuditScope = "all",
    detail: AuditDetail = "full",
    budgets: Sequence[BudgetUse] = (),
) -> DecisionFacts:
    """Assemble :class:`DecisionFacts`, filling the engine-error list from ``decision``.

    A convenience so the governor's five exit points each read as one call rather than ten
    keyword arguments, and so ``engine_errors`` cannot be forgotten at one of them.

    Args:
        invocation: The normalized invocation.
        decision: What Cedar returned; its ``errors`` become ``engine_errors``.
        outcome: What happened, finer-grained than allow/deny.
        allowed: Whether the call proceeded.
        reason: One-sentence explanation, matching the envelope's.
        processed: The final argument set, when the call proceeded.
        rejected: Arguments the policy refused.
        defaults_applied: Arguments filled from the principal's grants.
        signature_defaults: Governed parameters the callable's own default filled.
        obligations: Obligations from the determining policies.
        declared_sensitive: The callable's ``Sensitive`` markers.
        argument_types: Each parameter's declared type, by name.
        argument: The argument a refusal is about, when it is about one.
        scope: The effective ``audit_scope`` of the action.
        detail: The effective ``audit_detail`` of the action.
        budgets: The declared budgets the call met.

    Returns:
        The assembled facts, with every collection copied so a later mutation of the
        governor's working state cannot rewrite what was recorded.
    """
    return DecisionFacts(
        invocation=invocation,
        decision=decision,
        outcome=outcome,
        allowed=allowed,
        reason=reason,
        processed=dict(processed or {}),
        rejected=tuple(rejected),
        defaults_applied=dict(defaults_applied or {}),
        signature_defaults=tuple(signature_defaults),
        obligations=tuple(obligations),
        declared_sensitive=dict(declared_sensitive or {}),
        engine_errors=tuple(decision.errors),
        argument_types=dict(argument_types or {}),
        argument=argument,
        scope=scope,
        detail=detail,
        budgets=tuple(budgets),
    )
