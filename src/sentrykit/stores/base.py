"""The three store contracts, and the value objects that cross them.

Architecture §4 insists on *three* stores rather than one, because they have three different
change profiles and three different guarantees:

* :class:`PolicySource` — Cedar policy **logic**. Read-mostly, authored in git, distributed
  as a versioned artifact. Multiple sources compose by **union**; ordering them cannot change
  a decision, because an override is expressed as a Cedar ``forbid`` and forbid always wins.
* :class:`GrantStore` — roles, group edges, per-argument constraints, expiries. **Mutable**;
  the only thing an admin surface ever writes. Multiple stores merge by precedence or route
  by namespace.
* :class:`AuditSink` — the decision log. **Append-only and hash-chained.** Multiple sinks
  fan out.

A fourth contract sits beside them, for a deployment whose policies declare a budget:

* :class:`CounterStore` — how much of each budget has been spent in the current window. The
  one store the decision path *writes*, one small atomic update per budgeted call. Exactly
  one is wired, because a charge that must be all-or-nothing cannot span two.

They are :class:`~typing.Protocol` s, not base classes, so a third-party backend satisfies
them structurally without importing anything from sentrykit — the discovery half of the
plugin mechanism.
Every reference implementation in this package registers through the same decorator a
third-party package would use, so the core cannot tell them apart.

This module holds only contracts and value objects. It deliberately imports no backend, so
``registry.py`` can talk about a sink it has not yet loaded.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Final, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from sentrykit.budgets import BUDGET_ANNOTATION, Budget, BudgetCharge, ChargeResult, parse_budget
from sentrykit.cedar import Entity, EntityRef, PolicyAnnotation, PolicyEngine, policy_annotations
from sentrykit.constraints import ArgumentConstraint, ConstraintSet, parse_ceiling
from sentrykit.context import Principal
from sentrykit.errors import ConfigurationError

if TYPE_CHECKING:  # pragma: no cover - imported for annotations only, and audit imports us
    from sentrykit.audit import AuthzAuditRecord

_LOGGER: Final = logging.getLogger("sentrykit.stores.base")

__all__ = [
    "CONSTRAINTS_ANNOTATION",
    "OBLIGATIONS_ANNOTATION",
    "WILDCARD_ACTION",
    "AuditSink",
    "AuditWindow",
    "ContextProvider",
    "CounterStore",
    "GrantKind",
    "GrantRecord",
    "GrantSpec",
    "GrantStore",
    "NullAuditSink",
    "PolicyBundle",
    "PolicyEffect",
    "PolicyProvenance",
    "PolicySource",
    "SupportsClose",
    "SupportsGrantListing",
]

PolicyEffect = Literal["permit", "forbid"]
"""Whether a policy permits or forbids."""

GrantKind = Literal["role", "parent", "attribute", "constraint"]
"""What a grant confers.

``role`` and ``parent`` are both parent edges — ``role`` is the shorthand that becomes
``Role::"<subject>"`` — and they are what make a multi-hop relationship resolvable by Cedar.
``attribute`` sets a principal attribute. ``constraint`` attaches an
:class:`~sentrykit.constraints.ArgumentConstraint` for one argument of one action.
"""

OBLIGATIONS_ANNOTATION: Final = "obligations"
"""The Cedar annotation obligations are declared in.

One comma-separated value, because Cedar rejects a repeated annotation key outright
(``ValueError: duplicate annotation``).
"""

CONSTRAINTS_ANNOTATION: Final = "constraints"
"""The Cedar annotation an argument ceiling is declared in.

One JSON object per policy, for the reason ``@obligations`` carries one comma-separated
value: Cedar rejects a repeated annotation key outright.
"""

WILDCARD_ACTION: Final = "*"
"""Constraint key meaning "every action", matching :mod:`sentrykit.context`'s spelling."""


# --- policy source -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PolicyProvenance:
    """Where one policy came from, and what it declares.

    One of these per static policy in a loaded bundle. The audit record carries the entries
    matching a decision's determining policies, which is what lets an auditor answer "which
    file, at which version, in which store, produced this denial" without re-deriving it.

    Attributes:
        cedar_id: Cedar's generated id (``policy0``), positional in the bundle's policy text.
        policy_id: The ``@id`` annotation, namespaced by the composite when more than one
            source contributes. Falls back to :attr:`cedar_id`. This is the spelling
            :attr:`~sentrykit.cedar.CedarDecision.determining_policies` reports.
        effect: ``permit`` or ``forbid``.
        source: Name of the :class:`PolicySource` that contributed it.
        origin: Artifact-level provenance — a file path, an S3 version id, a git commit.
        annotations: Every annotation on the policy.
        obligations: The parsed ``@obligations`` annotation, split and stripped.
        ceiling: The parsed ``@constraints`` annotation -- the argument bounds this policy
            declares -- or ``None`` when it declares none. Parsed once at load, never at
            decision time, so a malformed declaration fails at wiring.
        budget: The parsed ``@budget`` annotation -- how much of the action this policy lets
            be spent in a window -- or ``None`` when it declares none. Parsed once at load,
            like the ceiling.
    """

    cedar_id: str
    policy_id: str
    effect: PolicyEffect
    source: str = ""
    origin: str = ""
    annotations: Mapping[str, str | None] = field(default_factory=dict)
    obligations: tuple[str, ...] = ()
    ceiling: ConstraintSet | None = None
    budget: Budget | None = None

    def as_record(self) -> dict[str, object]:
        """Render for the audit record's ``provenance`` list.

        The declaring annotations are carried through when the policy has any, because
        ``@risk("high")`` on the policy that refused a call is exactly the kind of thing an
        auditor reads the provenance for. Empty collections are omitted so a record stays
        readable.
        """
        rendered: dict[str, object] = {
            "cedar_id": self.cedar_id,
            "policy_id": self.policy_id,
            "effect": self.effect,
            "source": self.source,
            "origin": self.origin,
        }
        if self.obligations:
            rendered["obligations"] = list(self.obligations)
        if self.annotations:
            rendered["annotations"] = dict(self.annotations)
        return rendered


@dataclass(frozen=True, slots=True)
class PolicyBundle:
    """Everything a :class:`PolicySource` load produced, ready to become a policy engine.

    The bundle owns the join between a decision and the policies that made it. Cedar numbers
    policies positionally in the text it parsed, so :attr:`provenance` is only meaningful
    alongside the *exact* :attr:`policies` string it was derived from — which is why the two
    travel together in one immutable object rather than being reassembled by a caller.

    Attributes:
        policies: The concatenated Cedar policy text.
        schema: Cedar schema text, when the source supplies one.
        entities: The stable entity graph the source contributes — roles, teams, resources.
            Principals come from a :class:`GrantStore`, never from here.
        provenance: One entry per static policy, in Cedar's numbering order.
        bundle_hash: Digest pinning the exact logic a decision was made against, so the
            decision replays.
        source: Name of the source (or composite) that produced this bundle.
    """

    policies: str
    schema: str | None = None
    entities: tuple[Entity, ...] = ()
    provenance: tuple[PolicyProvenance, ...] = ()
    bundle_hash: str = ""
    source: str = ""

    def engine(self) -> PolicyEngine:
        """Build the Cedar engine for this bundle.

        Returns:
            An engine over :attr:`policies`, :attr:`entities` and :attr:`schema`.

        Raises:
            ConfigurationError: If any of the three fail to parse.
        """
        return PolicyEngine(self.policies, self.entities, schema=self.schema)

    def _named(self) -> dict[str, tuple[PolicyProvenance, ...]]:
        """Key the provenance entries by every name a decision could report them under.

        Three names per entry: the (possibly namespaced)
        :attr:`~PolicyProvenance.policy_id`, Cedar's generated id, and — the awkward one —
        the *raw* ``@id`` annotation. The third is needed because namespacing happens on our
        side of Cedar: a bundle loaded with ``namespace="hr"`` records ``hr/btg-read`` while
        Cedar keeps reporting ``btg-read``.

        A name maps to **every** entry that carries it. Cedar does not require ``@id`` to be
        unique, so one name can belong to several policies, and answering for only the first
        of them is how a declared ceiling used to go missing.
        """
        index: dict[str, dict[str, PolicyProvenance]] = {}
        for entry in self.provenance:
            declared = entry.annotations.get("id")
            names = [entry.policy_id, entry.cedar_id]
            if isinstance(declared, str) and declared:
                names.append(declared)
            for name in names:
                index.setdefault(name, {}).setdefault(entry.cedar_id, entry)
        return {name: tuple(entries.values()) for name, entries in index.items()}

    def provenance_for(
        self, determining: Sequence[str], *, cedar_ids: Sequence[str] | None = None
    ) -> tuple[PolicyProvenance, ...]:
        """Resolve the provenance of the policies that decided a request.

        Args:
            determining: :attr:`~sentrykit.cedar.CedarDecision.determining_policies`, which
                names policies by their ``@id`` where they declare one and by Cedar's
                generated id otherwise.
            cedar_ids: :attr:`~sentrykit.cedar.CedarDecision.determining_ids` — the same
                policies by Cedar's own positional id. When given, the join is on these and
                is exact, because a generated id names one policy by construction. Pass it
                whenever a decision is in hand.

        Returns:
            The matching entries, in the order given. Without ``cedar_ids`` a name shared by
            several policies resolves to all of them: a caller that knows only a name gets
            every policy that might be meant, and every use of the result — intersecting
            ceilings, collecting obligations — is the stricter for it. Names with no match
            are skipped rather than raising: an audit record must never fail the decision it
            describes.
        """
        if not self.provenance:
            return ()
        if cedar_ids is not None:
            exact = {entry.cedar_id: entry for entry in self.provenance}
            return tuple(exact[cedar_id] for cedar_id in cedar_ids if cedar_id in exact)
        if not determining:
            return ()
        named = self._named()
        resolved: dict[str, PolicyProvenance] = {}
        for name in determining:
            for entry in named.get(name, ()):
                resolved.setdefault(entry.cedar_id, entry)
        return tuple(resolved.values())

    def obligations_for(
        self,
        determining: Sequence[str],
        *,
        allowed: bool,
        cedar_ids: Sequence[str] | None = None,
    ) -> tuple[str, ...]:
        """Collect the obligations attached to the policies that decided a request.

        Only the determining **permit** policies contribute obligations to a call that
        proceeds — an obligation on a ``forbid`` describes what must happen about a
        refusal, and belongs to the denial record instead.

        Args:
            determining: The determining policy names from the decision.
            allowed: Whether the decision permitted the call. Selects ``permit`` policies
                when true and ``forbid`` policies when false.
            cedar_ids: The same policies by Cedar's positional id, as for
                :meth:`provenance_for`.

        Returns:
            The obligations, de-duplicated, first-seen order preserved.
        """
        wanted: PolicyEffect = "permit" if allowed else "forbid"
        # A dict deduplicates while preserving first-seen order, which matters because
        # obligations are discharged in the order they are reported.
        collected: dict[str, None] = {}
        for entry in self.provenance_for(determining, cedar_ids=cedar_ids):
            if entry.effect != wanted:
                continue
            for obligation in entry.obligations:
                collected.setdefault(obligation, None)
        return tuple(collected)

    def ceilings_for(
        self, determining: Sequence[str], *, cedar_ids: Sequence[str] | None = None
    ) -> tuple[ConstraintSet, ...]:
        """Collect the argument ceilings declared by the policies that permitted a call.

        Cedar's gate can only *deny*. A ceiling reaches sentrykit's narrow-and-continue path
        instead, so "you asked for 500, you may not have that -- here is the call at what you
        may have" becomes expressible in the reviewed policy file rather than only in mutable
        grant data. The value is not clamped to the bound: it is rejected, and the principal's
        own default fills the hole.

        Only determining **permit** policies contribute. A determining ``forbid`` never
        coexists with an allow, so a ceiling there could never apply -- which is why one is
        refused at load rather than ignored here.

        Args:
            determining: The determining policy names from the decision.
            cedar_ids: The same policies by Cedar's positional id, as for
                :meth:`provenance_for`.

        Returns:
            One entry per contributing policy, in the order reported. Returned separately
            rather than pre-merged so the caller decides how they compose; they intersect,
            because a second layer may only narrow.
        """
        return tuple(
            entry.ceiling
            for entry in self.provenance_for(determining, cedar_ids=cedar_ids)
            if entry.effect == "permit" and entry.ceiling is not None
        )

    @property
    def declares_ceilings(self) -> bool:
        """Whether any policy in this bundle declares an argument ceiling.

        Read on the fail-open path. A ceiling binds through the permit that declares it, so
        one whose permit failed to evaluate silently stops applying, at exactly the moment
        the engine is least trustworthy. A governor over a bundle that declares any refuses
        an engine failure instead of proceeding on some other permit without the bound.
        """
        return any(entry.ceiling is not None for entry in self.provenance)

    def budgets_for(
        self, determining: Sequence[str], *, cedar_ids: Sequence[str] | None = None
    ) -> tuple[tuple[str, Budget], ...]:
        """Collect the budgets declared by the policies that permitted a call.

        Every determining permit that declares a budget contributes it, and a call is
        charged against all of them: a second permit never buys room the first did not
        leave, which is the rule ceilings follow.

        Args:
            determining: The determining policy names from the decision.
            cedar_ids: The same policies by Cedar's positional id, as for
                :meth:`provenance_for`.

        Returns:
            One ``(policy id, budget)`` pair per contributing policy, in the order reported.
            The id is the entry's :attr:`~PolicyProvenance.policy_id`, which is what a
            counter is kept under.
        """
        return tuple(
            (entry.policy_id, entry.budget)
            for entry in self.provenance_for(determining, cedar_ids=cedar_ids)
            if entry.effect == "permit" and entry.budget is not None
        )

    @property
    def budgets(self) -> tuple[tuple[str, Budget], ...]:
        """Every budget this bundle declares, with the id of the policy that declares it."""
        return tuple(
            (entry.policy_id, entry.budget) for entry in self.provenance if entry.budget is not None
        )

    @property
    def declares_budgets(self) -> bool:
        """Whether any policy in this bundle declares a budget.

        Read at wiring, where a bundle that declares one needs a counter store, and on the
        fail-open path for the reason :attr:`declares_ceilings` is: a budget binds through
        the permit that declares it, so one whose permit failed to evaluate would stop being
        charged while the call went ahead on some other permit.
        """
        return any(entry.budget is not None for entry in self.provenance)

    def shared_budget_ids(self) -> tuple[str, ...]:
        """Name every policy id that more than one budget in this bundle is declared under.

        A counter is kept under the declaring policy's id, so two budgets under one id would
        be charged to one counter and each would read the other's spending as its own. A
        governor refuses to be built over a bundle where this is not empty.

        Returns:
            The ids, sorted.
        """
        seen: dict[str, int] = {}
        for policy_id, _ in self.budgets:
            seen[policy_id] = seen.get(policy_id, 0) + 1
        return tuple(sorted(name for name, count in seen.items() if count > 1))

    @classmethod
    def from_text(
        cls,
        policies: str,
        *,
        schema: str | None = None,
        entities: Sequence[Entity] = (),
        source: str = "",
        origin: str = "",
        namespace: str | None = None,
    ) -> PolicyBundle:
        """Build a bundle from policy text, reading the annotation index out of it.

        Args:
            policies: Cedar policy text.
            schema: Cedar schema text, if any.
            entities: The stable entity graph.
            source: Name of the contributing source, recorded on every provenance entry.
            origin: Artifact-level provenance, recorded on every provenance entry.
            namespace: When set, declared ids are rewritten as ``<namespace>/<id>`` so that
                two sources declaring the same ``@id`` stay distinguishable. Cedar does not
                enforce ``@id`` uniqueness, so this is sentrykit's hygiene, not Cedar's.

        Returns:
            The bundle, with :attr:`bundle_hash` computed.

        Raises:
            ConfigurationError: If the policy text does not parse, or if a policy declares a
                malformed ``@constraints`` ceiling or a malformed ``@budget``. Cedar
                type-checks annotation values not at all, so a bad one would otherwise sit in
                a validated policy set enforcing nothing.
        """
        # One parse of one string produces both halves: the annotation index is keyed by
        # Cedar's *positional* generated ids, so deriving it from anything other than the
        # exact text the engine will be built from silently mis-joins every decision.
        provenance = tuple(
            _provenance_of(annotation, source=source, origin=origin, namespace=namespace)
            for annotation in policy_annotations(policies)
        )
        _report_shared_ids(provenance, source=source)
        return cls(
            policies=policies,
            schema=schema,
            entities=tuple(entities),
            provenance=provenance,
            bundle_hash=_bundle_hash(policies, schema),
            source=source,
        )


@runtime_checkable
class PolicySource(Protocol):
    """Where Cedar policy logic comes from.

    Read-mostly by construction: policy *logic* is reviewed in version control, so a
    source's job is to fetch an artifact and say which artifact it fetched — never to
    author or mutate policy at runtime.

    Implementations are addressed by DSN and registered under the
    ``sentrykit.policy_sources`` entry-point group.
    """

    @property
    def name(self) -> str:
        """Short name for this source, used to namespace policy ids and tag provenance."""
        ...

    def load(self) -> PolicyBundle:
        """Fetch the current policy artifact.

        Returns:
            The loaded bundle, ready to build a :class:`~sentrykit.cedar.PolicyEngine`.

        Raises:
            ConfigurationError: If the artifact is missing, unparseable, or fails schema
                validation.
        """
        ...

    def current_hash(self) -> str:
        """Return the digest of the artifact that :meth:`load` would return right now.

        Cheap enough to poll: a caller uses it to decide whether a reload is needed without
        paying for a parse. Equal to the loaded bundle's :attr:`PolicyBundle.bundle_hash`.
        """
        ...


# --- grant store -------------------------------------------------------------------------


class GrantSpec(BaseModel):
    """A grant to make: what to confer on whom, and for how long.

    Grants are *data*, never logic. Nothing here changes reviewed policy — a role is a
    parent edge, an expiry is a timestamp the store enforces at materialization, and an
    argument constraint is an attribute of the grant. That separation is what lets an admin
    API exist without an approval workflow around every call.

    Attributes:
        principal: Who receives the grant.
        kind: What is being conferred.
        subject: The role name, parent uid, attribute name, or argument name, depending on
            :attr:`kind`.
        value: The attribute value, for ``kind="attribute"``.
        constraint: The argument constraint, for ``kind="constraint"``.
        action: Which action a ``constraint`` applies to — a full uid, a bare action id, or
            ``"*"`` for every action, matching
            :meth:`~sentrykit.context.Principal.constraints_for`.
        granted_by: The actor making the grant, recorded for the audit trail.
        expires_at: When the grant stops applying. ``None`` means it does not expire.
        reason: Why the grant was made — the justification an auditor asks for.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    principal: EntityRef
    kind: GrantKind
    subject: str
    value: object | None = None
    constraint: ArgumentConstraint | None = None
    action: str = WILDCARD_ACTION
    granted_by: str | None = None
    expires_at: datetime | None = None
    reason: str | None = None


class GrantRecord(BaseModel):
    """A grant as stored: a :class:`GrantSpec` plus its lifecycle.

    Returned by every mutation so the caller — and the audit trail — sees exactly what
    changed, including the id needed to revoke it later.

    Attributes:
        id: Stable identifier for this grant.
        spec: What was granted.
        granted_at: When it was made.
        revoked_at: When it was withdrawn, or ``None`` while it stands.
        revoked_by: The actor who withdrew it.
        revoked_reason: Why it was withdrawn.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    spec: GrantSpec
    granted_at: datetime
    revoked_at: datetime | None = None
    revoked_by: str | None = None
    revoked_reason: str | None = None

    def is_active(self, now: datetime) -> bool:
        """Whether this grant applies at ``now`` — neither revoked nor expired.

        A naive timestamp on either side is read as UTC rather than as local time, for the
        same reason :func:`~sentrykit.cedar.coerce_value` does it: whether a grant has
        expired must not depend on the timezone of the host that happened to ask.
        """
        if self.revoked_at is not None:
            return False
        expires_at = self.spec.expires_at
        return expires_at is None or _as_utc(expires_at) > _as_utc(now)

    def as_record(self) -> dict[str, object]:
        """Render for an audit mutation record.

        Rendered by hand rather than dumped, because two fields need shaping: the principal
        is written as its Cedar uid (a bare ``model_dump`` would emit the underlying
        two-tuple), and a constraint is *described* rather than dumped, so a per-principal
        default value cannot leak into the log through the back door.
        """
        spec = self.spec
        rendered: dict[str, object] = {
            "id": self.id,
            "principal": str(spec.principal),
            "kind": spec.kind,
            "subject": spec.subject,
            "action": spec.action,
            "granted_at": self.granted_at.isoformat(),
            "granted_by": spec.granted_by,
            "reason": spec.reason,
            "expires_at": spec.expires_at.isoformat() if spec.expires_at is not None else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at is not None else None,
            "revoked_by": self.revoked_by,
            "revoked_reason": self.revoked_reason,
        }
        if spec.value is not None:
            rendered["value"] = spec.value
        if spec.constraint is not None:
            rendered["constraint"] = spec.constraint.describe()
        return rendered


@runtime_checkable
class GrantStore(Protocol):
    """Where principals, their edges, and their argument constraints live.

    The mutable store, and the admin surface's only write target. Because
    ``Action::"admin.grant"`` is an ordinary Cedar action, an admin surface built on this is
    governed by the same engine it administers and logged into the same sink.

    Implementations are addressed by DSN and registered under the
    ``sentrykit.grant_stores`` entry-point group.
    """

    @property
    def name(self) -> str:
        """Short name for this store, used for namespace routing and audit provenance."""
        ...

    def get_principal(
        self,
        principal: str | EntityRef,
        *,
        now: datetime | None = None,
    ) -> Principal | None:
        """Materialize a principal with its roles, parents, attributes and constraints.

        "Materialized" is the whole contract: the returned
        :class:`~sentrykit.context.Principal` is ready to hand to the engine, with expired
        and revoked grants already excluded, so the decision path never reasons about grant
        lifecycles.

        Args:
            principal: The principal id (assumed type ``User``) or a full reference.
            now: The moment to evaluate expiries against. Defaults to the current UTC time;
                pass one to make a test deterministic.

        Returns:
            The principal, or ``None`` when the store knows nothing about them. ``None`` is
            not an error — the caller fails closed on it.
        """
        ...

    def grants_for(
        self,
        principal: str | EntityRef,
        *,
        include_inactive: bool = False,
    ) -> tuple[GrantRecord, ...]:
        """List the grants held by ``principal``.

        Args:
            principal: The principal id or reference.
            include_inactive: Whether to include revoked and expired grants, which an audit
                report needs and a decision does not.

        Returns:
            The grants, oldest first.
        """
        ...

    def grant(self, spec: GrantSpec, *, now: datetime | None = None) -> GrantRecord:
        """Confer a grant.

        A store refuses a grant it could not honour, and an
        :class:`~sentrykit.constraints.ArgumentConstraint` that contradicts itself is one of
        those: inverted bounds, an uncompilable pattern, a pattern beside a numeric bound, a
        permitted value the constraint's own other rules reject, or a default it would
        refuse. Left to be discovered at call time, each of those is a refusal of everything,
        found by whoever calls next. The check is
        :meth:`~sentrykit.constraints.ArgumentConstraint.inconsistencies` and it belongs at
        the write, where the operator who wrote it is still present.

        Args:
            spec: What to confer.
            now: The grant timestamp. Defaults to the current UTC time.

        Returns:
            The stored record, carrying the id needed to revoke it.

        Raises:
            ConfigurationError: If the spec is inconsistent — a ``constraint`` grant with no
                constraint, or one carrying a constraint no value could satisfy.
        """
        ...

    def revoke(
        self,
        grant_id: str,
        *,
        revoked_by: str | None = None,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> GrantRecord:
        """Withdraw a grant.

        Revocation marks the record rather than deleting it: "who had what, when" has to
        survive the withdrawal or the audit trail has a hole in it.

        Args:
            grant_id: The id returned by :meth:`grant`.
            revoked_by: The actor withdrawing it.
            reason: Why.
            now: The revocation timestamp. Defaults to the current UTC time.

        Returns:
            The updated record.

        Raises:
            ConfigurationError: If no such grant exists.
        """
        ...

    def entities(self) -> tuple[Entity, ...]:
        """Return the stable entities this store contributes to the Cedar graph.

        Roles, teams and projects that grants point at — the nodes a parent edge needs to
        resolve. Principals are *not* included: they are per-request deltas, so one
        principal's snapshot can never leak into another's decision.
        """
        ...


@runtime_checkable
class SupportsGrantListing(Protocol):
    """A grant store that can list every grant it holds, whoever holds it.

    Kept separate from :class:`GrantStore` on purpose. A decision only ever asks about one
    principal, so a store over a directory that can look a person up and cannot enumerate
    everybody is a complete grant store, and requiring this of it would be contract for
    contract's sake. What needs the whole population is a check *across* principals:
    ``sentrykit policy validate --app ... --grants`` reads every constraint grant to find one
    that names an argument no protected callable accepts. A store without this method is
    refused there by name, never passed over as though it held nothing.
    """

    def all_grants(self, *, include_inactive: bool = False) -> tuple[GrantRecord, ...]:
        """List every grant in the store, for every principal.

        Args:
            include_inactive: Whether to include revoked and expired grants. Left out by
                default, as of the moment of the call, because a grant that no longer applies
                no longer governs anything.

        Returns:
            The grants, oldest first.

        Raises:
            ConfigurationError: If the store cannot be read.
        """
        ...


# --- audit sink --------------------------------------------------------------------------


class AuditWindow(BaseModel):
    """A filter over an audit log — the query half of "the yearly report is a query".

    Every field narrows; an empty window matches everything. Filtering lives on the window
    rather than in each sink so that a third-party backend can push down what it can and lean
    on :meth:`matches` for the rest, without the semantics drifting per backend.

    Attributes:
        start: Inclusive lower bound on ``timestamp``.
        end: Exclusive upper bound on ``timestamp``.
        principal: Match this principal uid exactly.
        action: Match this action, as either a full uid or a bare id.
        resource: Match this resource uid exactly.
        decision: ``allow`` or ``deny``.
        kind: ``decision``, ``mutation`` or ``completion``.
        limit: Stop after this many records.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    start: datetime | None = None
    end: datetime | None = None
    principal: str | None = None
    action: str | None = None
    resource: str | None = None
    decision: Literal["allow", "deny"] | None = None
    kind: Literal["decision", "mutation", "completion"] | None = None
    limit: int | None = Field(default=None, ge=1)

    def matches(self, record: AuthzAuditRecord) -> bool:
        """Whether ``record`` falls inside this window, ignoring :attr:`limit`.

        The time bounds are half-open — ``start`` inclusive, ``end`` exclusive — so adjacent
        windows tile a log without double-counting a record on the boundary.
        """
        if self.start is not None and _as_utc(record.timestamp) < _as_utc(self.start):
            return False
        if self.end is not None and _as_utc(record.timestamp) >= _as_utc(self.end):
            return False
        if self.principal is not None and record.principal.uid != self.principal:
            return False
        if self.action is not None and not _names_action(self.action, record.action):
            return False
        if self.resource is not None and record.resource != self.resource:
            return False
        if self.decision is not None and record.decision != self.decision:
            return False
        return not (self.kind is not None and record.kind != self.kind)


@runtime_checkable
class AuditSink(Protocol):
    """Where audit records are written, and read back from.

    Append-only and hash-chained: the chain makes an edited or deleted record *visible*,
    which is detection rather than prevention — durable immutability comes from the storage
    layer behind this protocol. A sink never updates or deletes a record, and never
    masks one: by the time a record reaches :meth:`write` its sensitive values are already
    masked, because masking runs upstream of the immutable write and
    :class:`~sentrykit.audit.AuditTrail` is the only thing that calls this method.

    Implementations are addressed by DSN and registered under the ``sentrykit.audit_sinks``
    entry-point group.
    """

    @property
    def name(self) -> str:
        """Short name for this sink, used in fan-out error reporting."""
        ...

    def write(self, record: AuthzAuditRecord) -> None:
        """Append one record.

        Args:
            record: The record, already masked and already chained.

        Raises:
            AuditUnavailable: If the record could not be durably appended. The caller
                decides what that means: under ``fail_mode="closed"`` the governed call is
                refused, because an action that cannot be proven cannot be taken.
            AuditConflict: If the log already holds a record at this record's sequence
                number, written by another writer, and so nothing was written. Only a sink
                several writers share without holding it raises this, in place of offering
                ``exclusive()``, and such a sink must also report a tail that reflects the
                other writers. :class:`~sentrykit.audit.AuditTrail` then chains the record
                again on that tail and writes again; it is an ``AuditUnavailable``, so any
                other caller reads a write that failed.
        """
        ...

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Read back the records matching ``window``, oldest first.

        Returns:
            An iterator, so a sink over a large log need not materialize it.

        Raises:
            AuditUnavailable: If the log cannot be read.
        """
        ...


@runtime_checkable
class SupportsClose(Protocol):
    """A backend holding a resource that should be released.

    Kept separate from :class:`AuditSink` on purpose: a third-party sink that posts to an
    HTTP endpoint has nothing to close, and requiring a no-op ``close`` from it would be
    contract for contract's sake. Composites and the registry close what supports closing.
    """

    def close(self) -> None:
        """Release the backend's resources. Idempotent."""
        ...


class NullAuditSink:
    """The sink that discards everything — the default when none is configured.

    A governor with no sink does not construct records at all, so this exists for the case
    where a sink is *wanted* structurally (a composite with nothing configured, a test
    asserting the write path runs) but nothing should be persisted.
    """

    name: str = "null"

    def write(self, record: AuthzAuditRecord) -> None:
        """Discard ``record``."""

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        """Yield nothing."""
        return iter(())


# --- counter store ------------------------------------------------------------------------


@runtime_checkable
class CounterStore(Protocol):
    """Where the usage of each declared budget is counted.

    One number per budget, per subject, per window, and two operations on it. The engine
    works out everything else — which budgets apply to a call, which window the call falls
    in, how much it spends — and hands the store finished
    :class:`~sentrykit.budgets.BudgetCharge` lines, so a backend holds no policy and does no
    arithmetic beyond one sum and one comparison per line.

    What a backend owes is **atomicity**. :meth:`charge` reads, compares and writes as one
    step that no other charge can interleave with, across every process sharing the store:
    two calls racing for the last unit of a budget must not both be told it was theirs.
    That is the whole reason this is a store and not a dictionary, and it is why a
    deployment of several workers cannot use a counter that lives in one of them.

    Implementations are addressed by DSN and registered under the
    ``sentrykit.counter_stores`` entry-point group.
    """

    @property
    def name(self) -> str:
        """Short name for this store, used in error reporting."""
        ...

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        """Spend every charge, or none of them.

        Each charge is applied only if its window's usage plus its amount does not exceed
        its limit, and all of them are applied only if every one can be. Add with
        :func:`~sentrykit.budgets.spend`, so that every backend makes the same exact sum.

        Args:
            charges: The budgets one call is counted against. Never empty.
            now: The moment the call was decided at. A window whose end is at or before it
                is over, and a store may drop its counter.

        Returns:
            Whether the charges were applied, and each window's usage: including this call
            when they were, as it stood when they were not.

        Raises:
            Exception: If the store cannot be read or written. Whatever is raised, the
                engine treats it as an engine failure: the call is refused under
                ``fail_mode="closed"`` and goes ahead uncharged, on the record, under
                ``"open"``. A store must not report a failure as "no room".
        """
        ...

    def usage(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        """Read each window's current usage, changing nothing.

        What an explanation and an unrecorded probe are answered from: how much is left,
        with nothing spent finding out.

        Args:
            charges: The budgets to read, as :meth:`charge` would be given them.

        Returns:
            One number per charge, in order; zero for a window nothing has been spent in.
        """
        ...


# --- context provider ---------------------------------------------------------------------


@runtime_checkable
class ContextProvider(Protocol):
    """How a framework establishes ambient context and renders sentrykit's refusals.

    Declared here, with the store contracts, so the plugin machinery is uniform across
    every entry-point group. The implementations live under ``sentrykit/integrations/``,
    behind optional extras, and the core must not import them to know the contract.
    Registered under the ``sentrykit.context_providers`` entry-point group.
    """

    @property
    def name(self) -> str:
        """Short name for this provider, e.g. ``fastapi``."""
        ...

    def establish(self, request: object) -> object:
        """Resolve the principal and environment from a framework request and establish them.

        Args:
            request: The framework's request object.

        Returns:
            A :class:`~sentrykit.context.ContextScope` to reset at the end of the boundary.
        """
        ...

    def render_error(self, error: Exception) -> object:
        """Render a sentrykit refusal as the framework's error response.

        Args:
            error: A :class:`~sentrykit.errors.SentrykitError`.

        Returns:
            The framework-native response, carrying the ``_authz`` envelope at whatever the
            effective verbosity allows.
        """
        ...


# --- helpers -----------------------------------------------------------------------------


def _as_utc(moment: datetime) -> datetime:
    """Read a naive timestamp as UTC so two timestamps are always comparable.

    Mixing an aware and a naive ``datetime`` is a ``TypeError`` in Python, and the places
    that compare them here — grant expiry, an audit window — must not be able to raise from
    a caller passing ``datetime.now()`` instead of ``datetime.now(UTC)``.
    """
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _names_action(wanted: str, actual: str) -> bool:
    """Whether ``wanted`` names ``actual``, as either a full uid or a bare action id.

    Compared textually rather than through :meth:`~sentrykit.cedar.EntityRef.parse`, because
    a mutation record carries an empty action and an unparseable name must read as "does not
    match" rather than as a configuration fault raised from inside a report query.
    """
    if wanted == actual:
        return True
    _, separator, quoted = actual.partition('::"')
    return bool(separator) and quoted.endswith('"') and quoted[:-1] == wanted


def _bundle_hash(policies: str, schema: str | None) -> str:
    """Digest the policy text and schema that a bundle pins.

    Mirrors :func:`sentrykit.cedar.PolicyEngine.policy_set_hash`'s construction — the policy
    bytes, a separator, then the schema bytes — so a bundle's hash and the hash recorded on a
    decision made against it agree. Computed here rather than imported, because a digest
    format the audit trail depends on should not be a private detail of another module.
    """
    digest = hashlib.sha256()
    digest.update(policies.encode("utf-8"))
    digest.update(b"\x00")
    digest.update((schema or "").encode("utf-8"))
    return digest.hexdigest()


_NEAR_MISSES: Final = {
    "constraints": CONSTRAINTS_ANNOTATION,
    "constraint": CONSTRAINTS_ANNOTATION,
    "obligations": OBLIGATIONS_ANNOTATION,
    "obligation": OBLIGATIONS_ANNOTATION,
    "budget": BUDGET_ANNOTATION,
    "budgets": BUDGET_ANNOTATION,
}
"""Annotation names, lower-cased, that are one slip away from one sentrykit reads."""


def _report_shared_ids(provenance: Sequence[PolicyProvenance], *, source: str) -> None:
    """Warn when two policies in one load declare the same ``@id``.

    Not an error. Decisions are joined to policies by position, so a shared name no longer
    costs anything in enforcement. It costs in reading: a refusal that names ``orders`` and
    an audit report that counts by policy id cannot say which ``orders`` was meant. It is
    also what a stale copy of a policy file left in the directory looks like.
    """
    seen: dict[str, int] = {}
    for entry in provenance:
        if entry.policy_id != entry.cedar_id:
            seen[entry.policy_id] = seen.get(entry.policy_id, 0) + 1
    shared = sorted(name for name, count in seen.items() if count > 1)
    if shared:
        _LOGGER.warning(
            "More than one policy declares the same @id; each is still enforced as written, "
            "but a decision naming it is ambiguous to a reader",
            extra={"policy_ids": shared, "source": source},
        )


def _provenance_of(
    annotation: PolicyAnnotation,
    *,
    source: str,
    origin: str,
    namespace: str | None,
) -> PolicyProvenance:
    """Turn one parsed policy's annotations into a provenance entry.

    Args:
        annotation: One entry from :func:`~sentrykit.cedar.policy_annotations`.
        source: Name of the contributing source.
        origin: Artifact-level provenance for this policy.
        namespace: Prefix for the declared id, per :meth:`PolicyBundle.from_text`.

    Returns:
        The entry, with the ``@obligations`` annotation split on commas and stripped (an
        empty segment is dropped, so a trailing comma is not an obligation named ``""``),
        the ``@constraints`` annotation parsed into a ceiling and the ``@budget`` annotation
        parsed into a budget.

    Raises:
        ConfigurationError: If a ``@constraints`` or ``@budget`` declaration is malformed or
            is attached to a ``forbid``, or if a policy declares a budget and no ``@id``.
    """
    declared = annotation.declared_id
    policy_id = f"{namespace}/{declared}" if namespace else declared
    for key in annotation.annotations:
        intended = _NEAR_MISSES.get(key.lower())
        if intended is not None and key != intended:
            # Cedar accepts any annotation name and attaches no meaning to one, so
            # ``@constraint`` or ``@Obligations`` parses, validates, and enforces nothing —
            # while a reviewer reading the file believes the bound is there.
            raise ConfigurationError(
                f"policy {policy_id!r} carries @{key}, which sentrykit does not read; "
                f"did you mean @{intended}?"
            )
    declared_obligations = annotation.annotation(OBLIGATIONS_ANNOTATION)
    obligations = (
        tuple(part.strip() for part in declared_obligations.split(",") if part.strip())
        if declared_obligations
        else ()
    )
    ceiling: ConstraintSet | None = None
    if CONSTRAINTS_ANNOTATION in annotation.annotations:
        if annotation.effect == "forbid":
            # Dead metadata, and dangerous as a silent no-op: a reviewer reading the file
            # believes the bound is enforced. A forbid that is determining has already
            # refused the call, so there is no narrowed call left to bound.
            raise ConfigurationError(
                f"policy {policy_id!r} is a forbid and cannot declare an argument ceiling; "
                "a ceiling narrows a call that proceeds"
            )
        ceiling = parse_ceiling(annotation.annotations[CONSTRAINTS_ANNOTATION], policy=policy_id)
    budget: Budget | None = None
    if BUDGET_ANNOTATION in annotation.annotations:
        if annotation.effect == "forbid":
            # The same silent no-op a ceiling on a forbid would be: a forbid that is
            # determining has already refused the call, so there is nothing left to count.
            raise ConfigurationError(
                f"policy {policy_id!r} is a forbid and cannot declare a budget; a budget "
                "meters a call that proceeds"
            )
        if annotation.annotation("id") is None:
            # The counter is kept under the declared id. Cedar's generated one is positional,
            # so a policy inserted above this one would move the count to a different budget
            # and start this one again from nothing.
            raise ConfigurationError(
                f"policy {policy_id!r} declares a budget and no @id; a budget is counted "
                "under its policy's declared id, so that editing the file does not move or "
                "reset the count"
            )
        budget = parse_budget(annotation.annotations[BUDGET_ANNOTATION], policy=policy_id)
    return PolicyProvenance(
        cedar_id=annotation.cedar_id,
        policy_id=policy_id,
        effect=annotation.effect,
        source=source,
        origin=origin,
        annotations=dict(annotation.annotations),
        obligations=obligations,
        ceiling=ceiling,
        budget=budget,
    )
