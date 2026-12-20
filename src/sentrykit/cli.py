"""``sentrykit`` — the maintenance and audit command line.

Three things an operator needs that a library API is the wrong shape for: checking that a
policy directory is sound *before* it is deployed, moving a grant, and turning a year of
decisions into a document somebody can read.

```bash
sentrykit policy validate ./policies
sentrykit policy validate ./policies --app myservice.api
sentrykit policy validate ./policies --app myservice.api --grants jsonfile://./var/grants.json
sentrykit grant 'User::"ana"' --role oncall --expires 2026-09-01 \
    --store memory:// --as 'User::"root"'
sentrykit grant 'User::"ana"' --constraint 'limit={"maximum": 50, "default": 20}' \
    --action orders.search --app myservice.api --store memory:// --as 'User::"root"'
sentrykit revoke 4f2c... --reason "shift ended" --store memory:// --as 'User::"root"'
sentrykit audit-report --from 2026-01-01 --to 2026-12-31 \
    --out audit.md --sink jsonl://./audit.jsonl
```

Reachable as the ``sentrykit`` console script and as ``python -m sentrykit.cli``; both call
:func:`main`.

## No CLI framework

:mod:`argparse` from the standard library, and nothing else. Three command groups over a
stdlib parser is a few dozen lines of wiring, and a dependency bought with every install of a
library whose entire pitch is that it is thin is a bad trade. Nothing here imports a web
framework or an agent SDK either: the CLI is part of the core, and the core stays
framework-free.

## The admin surface governs itself

``grant`` and ``revoke`` are not privileged back doors into the store. Each one is a
``@protect``-ed callable, decided by the same :class:`~sentrykit.engine.Governor` the
application uses, against ``Action::"admin.grant"`` / ``Action::"admin.revoke"`` on
``Resource::"admin.grants"`` — so a policy can say who may administer grants, *and which
grants they may make*, because the proposed subject, role and argument constraint are ordinary
arguments subject to ordinary argument filtering. The mutation is then written to the audit
sink as its own record (architecture §5).

That means an allowed ``grant`` writes **two** audit records — the decision that permitted it,
and the mutation that happened — and a refused one writes **one**, the refusal. The scenario
tests assert those counts, because a decision that is right and a log that is wrong is still
a failure for an audit-first library.
"""

from __future__ import annotations

import argparse
import getpass
import importlib
import inspect
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final, Literal, NamedTuple, cast

from pydantic import BaseModel, ValidationError

from sentrykit import __version__
from sentrykit.audit import AuthzAuditRecord, ChainVerdict, verify_chain
from sentrykit.budgets import Budget, decimal_text
from sentrykit.cedar import (
    ActionScope,
    EntityRef,
    PolicyEngine,
    format_policies,
    policy_annotations,
    validate_policies,
)
from sentrykit.config import ENV_PREFIX, get_settings
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal, action_key, establish
from sentrykit.decorator import ProtectedMeta, protect, protected_callables, protected_meta
from sentrykit.engine import install
from sentrykit.envelope import ENVELOPE_KEY, last_envelope
from sentrykit.errors import AuditUnavailable, ConfigurationError, SentrykitError
from sentrykit.masking import Sensitive
from sentrykit.policy.loader import STARTERS, pack_root, pack_starter
from sentrykit.registry import build_audit_sink, build_grant_store
from sentrykit.stores.base import (
    WILDCARD_ACTION,
    AuditWindow,
    GrantSpec,
    PolicyBundle,
    SupportsClose,
    SupportsGrantListing,
)
from sentrykit.stores.memory import check_grant

if TYPE_CHECKING:  # pragma: no cover - imported for annotations only
    from collections.abc import Callable, Iterable, Sequence

    from sentrykit.engine import Governor
    from sentrykit.stores.base import GrantKind, GrantRecord, GrantStore

__all__ = [
    "ADMIN_RESOURCE",
    "GRANT_ACTION",
    "REVOKE_ACTION",
    "AuditReport",
    "build_parser",
    "build_report",
    "main",
    "render_markdown",
]

GRANT_ACTION: Final = 'Action::"admin.grant"'
"""The Cedar action a ``sentrykit grant`` asks permission for."""

REVOKE_ACTION: Final = 'Action::"admin.revoke"'
"""The Cedar action a ``sentrykit revoke`` asks permission for."""

ADMIN_RESOURCE: Final = 'Resource::"admin.grants"'
"""The resource both admin actions are decided against."""

EXIT_OK: Final = 0
"""Everything asked for succeeded."""

EXIT_FAILED: Final = 1
"""The command ran and reported a failure — invalid policies, a refusal, a missing grant."""

ACTOR_ENV: Final = "SENTRYKIT_ACTOR"
"""Environment variable naming the operator, when ``--as`` is omitted."""

DEFAULT_POLICY_GLOB: Final = "*.cedar"
"""Which files ``policy validate`` reads, unless ``--pattern`` says otherwise."""

SCHEMA_GLOB: Final = "*.cedarschema"
"""Which files supply the schema a directory is validated against."""

PARSE_SENTINEL: Final = "<parse>"
"""``policy_id`` Cedar reports when a failure could not be attributed to a policy.

:func:`~sentrykit.cedar.validate_policies` uses it for a parse error, which by definition has
no ``@id`` to name. Printing "policy ``<parse>`` failed" would tell an operator nothing, so
these are reported at file level instead.
"""

CHANNEL: Final = "cli"
"""``context.channel`` the admin decisions are made under, so a policy can require it."""

_DATE_ONLY: Final = re.compile(r"^\d{4}-\d{2}-\d{2}$")
"""A bare date, as opposed to a full timestamp. The two are windowed differently."""

_GRANT_COLUMNS: Final = ("id", "kind", "subject", "value", "action", "expires_at", "revoked_at")
"""Fields ``sentrykit grants`` prints for every grant, all of them read off
:meth:`~sentrykit.stores.base.GrantRecord.as_record` so the listing cannot show anything a
grant record does not already expose. A constraint grant's line ends with its ``constraint``,
read off the same rendering."""


# --- report model --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuditReport:
    """A period's decisions, aggregated — the yearly audit report as a query, not as manual
    log-reading.

    Aggregated by **outcome** rather than by decision, because ``allow``/``deny`` collapses
    nine materially different refusals (and both admin mutations) into two buckets, and an
    auditor asking "how often did a call fail validation" cannot get that back out again.

    Attributes:
        window: The query this report answers.
        sink: The name of the sink that answered it.
        generated_at: When the report was built.
        total: How many records the window matched.
        decisions: How many of them were authorization decisions.
        mutations: How many were admin grant mutations.
        allowed: Decisions that permitted the call.
        denied: Decisions that refused it.
        by_outcome: Record count per :data:`~sentrykit.audit.AuditOutcome`, descending.
        by_action: Record count per action uid, descending.
        by_principal: Record count per principal uid, descending.
        by_policy: Refusal *and* allow count per determining policy id, descending — the
            column that answers "which rule is actually doing the work".
        by_obligation: How often each obligation was raised.
        refusals: The refusals themselves, newest first, capped by the caller's ``--top``.
        chain: The tamper-evidence verdict over the matched records, or ``None`` when the
            window filtered by identity and the records are therefore a non-contiguous slice
            of the chain rather than a run of it.
        verified: How many records' own ``record_hash`` recomputed correctly. Always
            meaningful, filtered window or not.
        records_lost: How many records the window's own records admit were built, masked and
            then refused by the sink — the sum of their ``dropped_since_last_write``. An
            intact chain says nothing about these: the chain advances only on a successful
            write, so the records that survived an outage link perfectly across it. This is
            the only number in the report that can say the log is incomplete.
        records_skipped: How many decisions the matched records say were left out on purpose,
            by an action's ``audit_scope`` — the sum of their ``skipped_since_last_write``.
            Not a loss: it is what tells a quiet period from one that was thinned.
        records_limited: How many refusals for having no principal the matched records say
            were not written because an action's ``audit_unauthenticated_limit`` was reached
            — the sum of their ``limited_since_last_write``. Not a loss either: it is the
            size of a flood the limit kept out of the log.
        completions: How many records say how an allowed call ended. They are counted here
            and in :attr:`by_outcome` and nowhere else, because each one describes a call a
            decision record already counted.
        raised: How many of those calls ended by raising.
        by_error: Count per exception type among the calls that raised, descending.
    """

    window: AuditWindow
    sink: str = ""
    generated_at: datetime | None = None
    total: int = 0
    decisions: int = 0
    mutations: int = 0
    allowed: int = 0
    denied: int = 0
    by_outcome: Mapping[str, int] = field(default_factory=dict)
    by_action: Mapping[str, int] = field(default_factory=dict)
    by_principal: Mapping[str, int] = field(default_factory=dict)
    by_policy: Mapping[str, int] = field(default_factory=dict)
    by_obligation: Mapping[str, int] = field(default_factory=dict)
    refusals: tuple[AuthzAuditRecord, ...] = ()
    chain: ChainVerdict | None = None
    verified: int = 0
    records_lost: int = 0
    records_skipped: int = 0
    records_limited: int = 0
    completions: int = 0
    raised: int = 0
    by_error: Mapping[str, int] = field(default_factory=dict)


def build_report(
    records: Iterable[AuthzAuditRecord],
    *,
    window: AuditWindow,
    sink: str = "",
    generated_at: datetime | None = None,
    top: int = 20,
) -> AuditReport:
    """Aggregate a window's worth of records.

    Pure: it reads an iterable and returns a value, touching no sink and no clock. That is
    what lets the report be asserted exactly in a test over a seeded log.

    Args:
        records: The records, oldest first, as :meth:`~sentrykit.stores.base.AuditSink.query`
            returns them.
        window: The query they answer, carried onto the report.
        sink: The sink's name, for the report header.
        generated_at: The report timestamp. Pass one to make a test deterministic.
        top: How many refusals to carry through to :attr:`AuditReport.refusals`.

    Returns:
        The aggregate.
    """
    matched = tuple(records)

    outcomes: Counter[str] = Counter()
    actions: Counter[str] = Counter()
    principals: Counter[str] = Counter()
    policies: Counter[str] = Counter()
    obligations: Counter[str] = Counter()
    errors: Counter[str] = Counter()

    decisions = mutations = allowed = denied = verified = 0
    completions = raised = 0
    records_lost = 0
    records_skipped = 0
    records_limited = 0
    refusals: list[AuthzAuditRecord] = []

    for record in matched:
        outcomes[record.outcome] += 1
        records_lost += record.dropped_since_last_write
        records_skipped += record.skipped_since_last_write
        records_limited += record.limited_since_last_write
        if record.verify():
            verified += 1
        if record.kind == "completion":
            # Counted before the per-action and per-principal tallies, and kept out of them:
            # the decision record for this call is already there, and counting its ending
            # as well would show every completed call as two.
            completions += 1
            if record.outcome == "raised":
                raised += 1
                errors[record.error_type or "unknown"] += 1
            continue
        if record.action:
            actions[record.action] += 1
        principals[record.principal.uid] += 1
        policies.update(record.determining_policies)
        obligations.update(record.obligations)
        if record.kind == "mutation":
            # Counted here and nowhere else. Folding a grant into "allowed" would collapse
            # two different things: an admin conferring a role is not a call that was
            # permitted, it is a change to what will be permitted next.
            mutations += 1
            continue
        decisions += 1
        if record.decision == "allow":
            allowed += 1
        else:
            denied += 1
            refusals.append(record)

    return AuditReport(
        window=window,
        sink=sink,
        generated_at=generated_at,
        total=len(matched),
        decisions=decisions,
        mutations=mutations,
        allowed=allowed,
        denied=denied,
        by_outcome=_ranked(outcomes),
        by_action=_ranked(actions),
        by_principal=_ranked(principals),
        by_policy=_ranked(policies),
        by_obligation=_ranked(obligations),
        # Newest first, so the section an operator reads top-down opens on what just happened.
        refusals=tuple(reversed(refusals))[: max(top, 0)],
        chain=verify_chain(matched) if _spans_the_chain(window) else None,
        verified=verified,
        records_lost=records_lost,
        records_skipped=records_skipped,
        records_limited=records_limited,
        completions=completions,
        raised=raised,
        by_error=_ranked(errors),
    )


def _ranked(counts: Counter[str]) -> dict[str, int]:
    """Order a tally by descending count, ties broken by key.

    Deterministic on purpose: ``Counter.most_common`` leaves ties in insertion order, which
    depends on the order records happened to be written, and a report a test cannot assert
    exactly is a report nobody can diff between two periods either.
    """
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return dict(ordered)


def _spans_the_chain(window: AuditWindow) -> bool:
    """Whether ``window``'s records are a contiguous run of the log rather than a slice.

    Time bounds keep a run contiguous; every other filter picks records out of the middle. A
    ``broken_at`` over a filtered set would mean "you filtered", not "somebody tampered", and
    a tamper-evidence line that cries wolf is worse than none — so
    :attr:`AuditReport.chain` is left unset instead.
    """
    return (
        window.principal is None
        and window.action is None
        and window.resource is None
        and window.decision is None
        and window.kind is None
    )


def render_markdown(report: AuditReport) -> str:
    """Render a report as markdown.

    Markdown rather than PDF: it is diffable, it renders in every forge and doc site, and it
    costs no dependency. Anyone who needs a PDF runs the markdown through the converter they
    already have.

    Args:
        report: The aggregate.

    Returns:
        The document, ending in a newline.
    """
    return _document(report)


def _document(report: AuditReport, title: str | None = None) -> str:
    """Render ``report``, optionally under an operator-supplied title.

    :class:`AuditReport` carries no title of its own — it is the aggregate, not the
    presentation — so ``--title`` is threaded through here rather than onto the value object,
    and :func:`render_markdown` stays a pure function of the report.

    Args:
        report: The aggregate.
        title: The document heading. Defaults to one naming the window.

    Returns:
        The document, ending in a newline.
    """
    window = report.window
    lines: list[str] = [
        f"# {title or _default_title(window)}",
        "",
        f"- Window: {_moment(window.start)} to {_moment(window.end)} (end exclusive)",
        f"- Sink: {report.sink or 'unknown'}",
        f"- Generated: {_moment(report.generated_at)}",
        f"- Filters: {_describe_filters(window)}",
        "",
        "## Summary",
        "",
        "| Measure | Count |",
        "| --- | ---: |",
        f"| Records | {report.total} |",
        f"| Decisions | {report.decisions} |",
        f"| Mutations | {report.mutations} |",
        f"| Allowed | {report.allowed} |",
        f"| Denied | {report.denied} |",
    ]
    if report.completions:
        lines.append(f"| Completions | {report.completions} |")
    lines.append("")
    lines += _counts("Outcomes", "Outcome", report.by_outcome)
    lines += _counts("Actions", "Action", report.by_action)
    lines += _counts("Principals", "Principal", report.by_principal)
    lines += _counts("Determining policies", "Policy", report.by_policy)
    lines += _counts("Obligations", "Obligation", report.by_obligation)
    lines += _mutations(report)
    lines += _completions(report)
    lines += _refusals(report)
    lines += _tamper_evidence(report)
    return "\n".join(lines).rstrip("\n") + "\n"


def _default_title(window: AuditWindow) -> str:
    """Name the report after the period it covers, or say it covers everything."""
    if window.start is None or window.end is None:
        return "Audit report"
    return f"Audit report: {window.start.date().isoformat()} to {window.end.date().isoformat()}"


def _moment(value: datetime | None) -> str:
    """Render a timestamp for the report header, or ``unbounded`` when there is none."""
    return "unbounded" if value is None else value.isoformat()


def _describe_filters(window: AuditWindow) -> str:
    """List the identity filters in force, so a reader knows what the counts exclude."""
    named = {
        "principal": window.principal,
        "action": window.action,
        "resource": window.resource,
        "decision": window.decision,
        "kind": window.kind,
    }
    applied = [f"{key}={value}" for key, value in named.items() if value is not None]
    return ", ".join(applied) if applied else "none"


def _cell(value: object) -> str:
    """Render one table cell, escaping the pipe that would otherwise split the row."""
    return str(value).replace("|", "\\|")


def _counts(heading: str, column: str, counts: Mapping[str, int]) -> list[str]:
    """Render one aggregate as its own section, saying so when it is empty."""
    lines = [f"## {heading}", ""]
    if not counts:
        return [*lines, "None recorded in this window.", ""]
    lines += [f"| {column} | Count |", "| --- | ---: |"]
    lines += [f"| {_cell(key)} | {value} |" for key, value in counts.items()]
    lines.append("")
    return lines


def _mutations(report: AuditReport) -> list[str]:
    """Render admin mutations as their own section.

    Separate from the decisions, because a grant is not a permitted call, and a report that
    showed one as an "allow" would understate both.
    """
    lines = ["## Mutations", ""]
    counted = {
        outcome: count
        for outcome, count in report.by_outcome.items()
        if outcome in ("granted", "revoked")
    }
    if not counted:
        return [*lines, "No grants were made or withdrawn in this window.", ""]
    lines += ["| Mutation | Count |", "| --- | ---: |"]
    lines += [f"| {_cell(outcome)} | {count} |" for outcome, count in counted.items()]
    lines.append("")
    return lines


def _completions(report: AuditReport) -> list[str]:
    """Render how the allowed calls ended, where the log says.

    The section is absent, not empty, when the window holds no completion record: they are
    written only where an action's ``audit_completion`` asks for them, and "none raised"
    under a heading would read as a finding about calls nothing was recording.
    """
    if not report.completions:
        return []
    lines = [
        "## Completions",
        "",
        "| Ending | Count |",
        "| --- | ---: |",
        f"| Returned | {report.completions - report.raised} |",
        f"| Raised | {report.raised} |",
        "",
    ]
    if report.by_error:
        lines += ["| Exception | Count |", "| --- | ---: |"]
        lines += [f"| {_cell(error)} | {count} |" for error, count in report.by_error.items()]
        lines.append("")
    return lines


def _refusals(report: AuditReport) -> list[str]:
    """Render the refusals, newest first, saying so when the list was capped."""
    lines = ["## Refusals", ""]
    if not report.refusals:
        return [*lines, "No call was refused in this window.", ""]
    if report.denied > len(report.refusals):
        lines += [
            f"Showing the {len(report.refusals)} most recent of {report.denied} refusals.",
            "",
        ]
    lines += [
        "| Time | Principal | Action | Outcome | Reason |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines += [
        "| "
        + " | ".join(
            (
                _cell(record.timestamp.isoformat()),
                _cell(record.principal.uid),
                _cell(record.action),
                _cell(record.outcome),
                _cell(record.reason or ""),
            )
        )
        + " |"
        for record in report.refusals
    ]
    lines.append("")
    return lines


def _tamper_evidence(report: AuditReport) -> list[str]:
    """Render what can be said about tampering, and be explicit about what cannot.

    The per-record check is always meaningful. The chain check is only meaningful over a
    contiguous run, so a filtered window says why it was skipped rather than reporting an
    intact chain it did not verify.

    An intact chain and a complete log are different claims, and this section must not let
    the first be read as the second. The chain advances only on a write that landed, so
    records written either side of a sink outage link to each other perfectly — which is why
    a window whose records admit losses says so beside the verdict rather than under it.
    """
    lines = [
        "## Tamper evidence",
        "",
        f"- Records whose own hash recomputes: {report.verified} of {report.total}.",
    ]
    verdict = report.chain
    if verdict is None:
        lines.append(
            "- Chain: not verified. This window filters by identity, so its records are a "
            "non-contiguous slice of the log rather than a run of it."
        )
    elif verdict.ok and report.records_lost:
        lines.append(
            "- Chain: intact across the records that were written — but this window is "
            "**incomplete**, and the chain cannot show that."
        )
    elif verdict.ok:
        lines.append("- Chain: intact across the window.")
    else:
        lines.append(f"- Chain: BROKEN at record {verdict.broken_at}. {verdict.reason}.")
    if report.records_lost:
        lines.append(
            f"- Records lost: {report.records_lost}. The sink refused that many records, "
            "which were built and masked and never stored. The decisions they described still "
            "happened, and nothing here says what they were."
        )
    if report.records_skipped:
        lines.append(
            f"- Decisions left out: {report.records_skipped}. An action's `audit_scope` said "
            "not to write them. That is configuration, not loss, and they were allowed calls "
            "unless a scope of `none` is in use."
        )
    if report.records_limited:
        lines.append(
            f"- Unauthenticated refusals not recorded: {report.records_limited}. An action's "
            "`audit_unauthenticated_limit` was reached. Each was a call refused for having no "
            "principal; none of them ran."
        )
    lines.append("")
    return lines


# --- the self-governed admin surface ---------------------------------------------------------


class _ProposedConstraint(ArgumentConstraint):
    """The shape of the argument constraint a grant proposes, with its default marked sensitive.

    :class:`~sentrykit.constraints.ArgumentConstraint` field for field. A grant record
    describes its constraint and says only *that* a default exists, because a per-principal
    default is a value -- someone's tenant id -- and not a rule. The decision that permits the
    grant records the proposal as an argument, and unmarked it would carry that same value
    into the log in the clear.

    The proposal itself travels as a plain mapping, so that an operator's own grant can match
    it against a set of permitted mappings and refill it like any other argument. This type
    stands beside ``dict`` in the parameter's annotation to say where in that mapping the
    sensitive field is: the audit trail reads a declared type's markers onto a mapping that
    never became an instance of it. Policy still decides on the real value -- the marker
    shapes what is written down, not what is evaluated.
    """

    # Redacted outright rather than by the configured default strategy: a digest needs a key,
    # and a grant must not become impossible to make because none is configured.
    default: Annotated[object | None, Sensitive("redact")] = None


@protect(action=GRANT_ACTION, resource=ADMIN_RESOURCE)
def _propose_grant(
    *,
    principal: str,
    kind: str,
    subject: str,
    value: str | None = None,
    constraint: dict[str, object] | _ProposedConstraint | None = None,
    action: str = WILDCARD_ACTION,
    expires_at: datetime | None = None,
    reason: str | None = None,
) -> dict[str, object]:
    """Ask the policy whether this grant may be made, and in what shape.

    The body is deliberately a mirror: everything it returns came *back* through the
    pipeline, so the caller builds its :class:`~sentrykit.stores.base.GrantSpec` from what
    policy processed rather than from ``argv``. That is what makes the admin surface
    argument-*filtered* and not merely gated — an operator entitled to grant ``oncall`` and
    nothing else has their proposal narrowed here, by the same constraint machinery that
    narrows any other protected call.

    Args:
        principal: Who is to receive the grant, as a Cedar uid or a bare id.
        kind: ``role``, ``parent``, ``attribute`` or ``constraint``.
        subject: The role name, parent uid, attribute name or argument name.
        value: The attribute value, for ``kind="attribute"``.
        constraint: The argument constraint, for ``kind="constraint"``, proposed as a mapping
            of :class:`~sentrykit.constraints.ArgumentConstraint` fields. A policy reads it as
            ``context.args.constraint``.
        action: Which action the grant applies to; ``*`` for every action.
        expires_at: When the grant stops applying.
        reason: The justification recorded on the grant and in the audit trail.

    Returns:
        The same fields, as policy processed them.
    """
    return {
        "principal": principal,
        "kind": kind,
        "subject": subject,
        "value": value,
        "constraint": constraint,
        "action": action,
        "expires_at": expires_at,
        "reason": reason,
    }


@protect(action=REVOKE_ACTION, resource=ADMIN_RESOURCE)
def _propose_revoke(*, grant_id: str, reason: str | None = None) -> dict[str, object]:
    """Ask the policy whether this grant may be withdrawn.

    Args:
        grant_id: The grant to withdraw.
        reason: Why.

    Returns:
        The same fields, as policy processed them.
    """
    return {"grant_id": grant_id, "reason": reason}


def _processed(proposal: Mapping[str, object]) -> dict[str, object]:
    """Strip the ``_authz`` envelope the decorator attached to a mapping result.

    The envelope is a report *about* the call; treating it as one of the call's fields would
    put it into the grant spec.
    """
    return {name: value for name, value in proposal.items() if name != ENVELOPE_KEY}


# --- shared wiring -----------------------------------------------------------------------


def _resolve_sink_dsn(requested: str | None) -> str | None:
    """Decide which audit sink to use: the flag, else ``SENTRYKIT_AUDIT_SINK``."""
    return requested or get_settings().audit_sink


def _resolve_actor(store: GrantStore, requested: str | None) -> Principal:
    """Resolve the operator this command acts as, refusing when there is none.

    Fails closed twice over, because both halves are ways to end up acting as nobody: an
    unnamed actor, and a named actor the grant store has never heard of. Neither is allowed
    to fall back on a synthesized principal — an admin surface that invents its own caller
    has no admin surface at all.

    Args:
        store: The grant store the actor is materialized from.
        requested: Whatever ``--as`` carried, or ``None``.

    Returns:
        The materialized principal.

    Raises:
        ConfigurationError: If no actor was named, or the store holds nothing for them.
    """
    named = requested or os.environ.get(ACTOR_ENV) or ""
    if not named.strip():
        raise ConfigurationError(
            f"no actor was named; pass --as 'User::\"you\"' or set {ACTOR_ENV}. "
            "Refusing to administer grants as nobody."
        )
    actor = store.get_principal(named)
    if actor is None:
        raise ConfigurationError(
            f"grant store {store.name!r} holds no principal {named!r}; refusing (fail-closed)"
        )
    return actor


def _report_refusal(exc: SentrykitError) -> int:
    """Print a refusal the way an operator needs to read it, and fail the command.

    The envelope carries the decision and the one-sentence reason; the exception carries the
    typed detail. Printing both means a denial and an argument rejection do not read alike.

    Args:
        exc: The refusal raised by the protected callable.

    Returns:
        :data:`EXIT_FAILED`, so the caller can ``return`` this directly.
    """
    envelope = last_envelope()
    print(f"sentrykit: refused: {exc}", file=sys.stderr)
    if envelope is not None:
        print(f"  decision: {envelope.decision}", file=sys.stderr)
        if envelope.reason:
            print(f"  reason: {envelope.reason}", file=sys.stderr)
        if envelope.determining_policies:
            print(
                f"  determining policies: {', '.join(envelope.determining_policies)}",
                file=sys.stderr,
            )
        else:
            # No determining policy means nothing permitted it, which is a default deny —
            # and the overwhelmingly likely cause is that no policy for the admin actions
            # has been written yet. The shipped pack deliberately contains none: a permit
            # for the action that hands out authority is not something a library gets to
            # ship on your behalf. Saying so here saves an operator staring at an empty
            # list wondering which rule refused them.
            print(
                # ASCII only: this goes to a terminal, and a cp1252 console renders an
                # em-dash as a replacement character. Every other line the CLI prints is
                # already ASCII, and a test keeps it that way.
                "  no policy permitted this action. The shipped pack does not include one "
                "for the admin actions, by design. Write a permit for "
                f"{GRANT_ACTION} / {REVOKE_ACTION} on {ADMIN_RESOURCE} and point --policy "
                "at it. See docs/policies.md, 'Administering grants'.",
                file=sys.stderr,
            )
    print("The grant store was not touched.", file=sys.stderr)
    return EXIT_FAILED


def _close(backend: object) -> None:
    """Release a backend that holds a resource, and leave the rest alone."""
    if isinstance(backend, SupportsClose):
        backend.close()


def _emit(payload: Mapping[str, object], *, as_json: bool, lines: Sequence[str]) -> None:
    """Print either the JSON document or the human lines, never both."""
    if as_json:
        print(json.dumps(dict(payload), indent=2, sort_keys=True, default=str))
        return
    for line in lines:
        print(line)


def _parse_instant(value: str, flag: str) -> tuple[datetime, bool]:
    """Read a bare date or a full ISO-8601 timestamp, as UTC.

    Args:
        value: What the operator typed.
        flag: The flag it came from, for the error message.

    Returns:
        The instant, and whether it was written as a bare date — which is what decides
        whether an exclusive upper bound has to be nudged to the following day.

    Raises:
        ConfigurationError: If the value is neither.
    """
    text = value.strip()
    bare = bool(_DATE_ONLY.match(text))
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ConfigurationError(
            f"{flag} is {value!r}; expected a date (2026-09-01) or an ISO-8601 timestamp"
        ) from exc
    # Naive means UTC, for the reason ``coerce_value`` gives: which records a report covers
    # must not depend on the timezone of the host that happened to run it.
    return (parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)), bare


# --- policy validate ---------------------------------------------------------------------


def _validate_policies(args: argparse.Namespace) -> int:
    """Validate and lint a policy directory.

    Args:
        args: The parsed ``policy validate`` arguments.

    Returns:
        :data:`EXIT_FAILED` when validation failed, :data:`EXIT_OK` otherwise. Formatting
        warnings never fail the command: reviewed policy text that is merely untidy still
        decides correctly, and a gate that failed on it would be turned off.

    Raises:
        ConfigurationError: If the directory does not exist or matches no policy files, if an
            application named with ``--app`` cannot be loaded, or if the store named with
            ``--grants`` cannot be opened or cannot list its grants.
    """
    requested: str | None = args.directory
    pattern: str = args.pattern
    requested_schema: str | None = args.schema
    format_check: bool = args.format_check
    as_json: bool = args.json
    applications: list[str] = list(args.app or ())
    grants_dsn: str | None = args.grants
    directory = Path(requested) if requested else pack_root()
    if not directory.is_dir():
        raise ConfigurationError(f"{str(directory)!r} is not a directory")

    files = sorted(path for path in directory.glob(pattern) if path.is_file())
    if not files:
        raise ConfigurationError(f"no file in {str(directory)!r} matches {pattern!r}")

    schema_path = _schema_for(directory, requested_schema)
    combined = "\n\n".join(path.read_text(encoding="utf-8") for path in files)

    # Always probed, even with --no-format-check: this is the only thing that can attribute
    # a parse failure to a *file*, since validation sees one concatenated policy set.
    unparseable, unformatted = _lint(files)

    file_errors: list[str] = []
    # Cedar's validator ignores unknown annotations entirely, so an argument ceiling declared
    # in one is type-checked by nobody unless this command does it. Reported as a file-level
    # error because the message names the policy itself.
    ceiling_error = _ceiling_error(combined)
    # Imported before anything is reported, so an application that does not load fails the
    # command rather than leaving half a report above the error.
    protected = _protected_by(applications) if applications else ()
    # Read before anything is reported, for the same reason: a store that will not open, or
    # cannot say what it holds, fails the command rather than passing for an empty one.
    store_name: str | None = None
    held: tuple[GrantRecord, ...] = ()
    unbound_grants: list[str] = []
    grant_warnings: list[str] = []
    if grants_dsn is not None:
        store_name, held = _constraint_grants(grants_dsn)
        unbound_grants, grant_warnings = _unbound_grants(held, protected)
    unbound: list[str] = []
    unbound_warnings: list[str] = []
    unbound_budgets: list[str] = []
    budget_warnings: list[str] = []
    compared = bool(applications) and ceiling_error is None and not unparseable
    if compared:
        try:
            unbound, unbound_warnings = _unbound_ceilings(combined, protected)
            unbound_budgets, budget_warnings = _unbound_budgets(combined, protected)
        except ConfigurationError:
            # The text does not parse, which is reported below in Cedar's own words.
            compared = False
    # What the directory meters, said back in words: a budget is a number in an annotation,
    # and a reviewer should not have to read escaped JSON to learn what it is.
    budgets = _declared_budgets(combined) if ceiling_error is None and not unparseable else ()
    policy_errors: dict[str, list[str]] = {}
    validated = schema_path is not None
    passed = False
    if schema_path is not None:
        schema_text = schema_path.read_text(encoding="utf-8")
        try:
            # The same parse a deployment makes. The validator below accepts a schema in
            # Cedar's JSON form; the engine does not, so without this a directory could pass
            # here and refuse to load.
            PolicyEngine("", schema=schema_text)
        except ConfigurationError as exc:
            file_errors.append(f"{schema_path.name}: {exc}")
        outcome = validate_policies(combined, schema_text)
        passed = outcome.passed
        for policy_id, messages in sorted(outcome.grouped().items()):
            if policy_id == PARSE_SENTINEL:
                file_errors.extend(messages)
            else:
                policy_errors[policy_id] = messages

    lines = [
        f"policy validate: {directory}",
        f"  policies: {len(files)} file(s) matching {pattern!r}",
        f"  schema:   {schema_path.name if schema_path is not None else 'none found'}",
    ]
    if applications:
        lines.append(
            f"  app:      {', '.join(applications)} ({len(protected)} protected callable(s))"
        )
    if store_name is not None:
        lines.append(f"  store:    {store_name} ({len(held)} active constraint grant(s))")
    lines += [f"  budget:   {policy_id}: {budget.describe()}" for policy_id, budget in budgets]
    lines += [f"  error: the policy set does not parse: {message}" for message in file_errors]
    if ceiling_error is not None:
        lines.append(f"  error: {ceiling_error}")
    lines += [f"  error: {name} does not parse" for name in unparseable]
    lines += [f"  error: {message}" for message in unbound]
    lines += [f"  warning: {message}" for message in unbound_warnings]
    lines += [f"  error: {message}" for message in unbound_budgets]
    lines += [f"  warning: {message}" for message in budget_warnings]
    lines += [f"  error: {message}" for message in unbound_grants]
    lines += [f"  warning: {message}" for message in grant_warnings]
    lines += [
        f"  error: policy {policy_id!r}: {message}"
        for policy_id, messages in sorted(policy_errors.items())
        for message in messages
    ]
    lines += [
        f"  warning: more than one policy declares @id({name!r}); each is enforced as written, "
        "but a decision naming it is ambiguous"
        for name in _shared_ids(combined)
    ]
    if format_check:
        lines += [
            f"  warning: {name} is not formatted as cedar would write it (not rewritten)"
            for name in unformatted
        ]

    if ceiling_error is not None:
        # A declaration that will not load is a refusal at wiring time, so it fails the
        # command whether or not a schema was there to type-check the rest.
        if "ceiling" in ceiling_error:
            what = "an argument ceiling"
        elif "budget" in ceiling_error and "carries @" not in ceiling_error:
            what = "a budget"
        else:
            what = "a policy annotation"
        lines.append(f"  validation: failed - {what} does not load")
        exit_code = EXIT_FAILED
    elif unparseable or file_errors:
        # A file that does not parse fails the command with or without a schema. Without
        # one there is nothing to type-check against, but "does not parse" needs no schema
        # to be true, and a policy set that will not load is not one to ship.
        lines.append("  validation: failed - a policy file does not parse")
        exit_code = EXIT_FAILED
    elif not validated:
        lines.append(
            f"  validation: skipped - no {SCHEMA_GLOB} in the directory and no --schema; "
            "nothing was type-checked"
        )
        exit_code = EXIT_OK
    elif passed:
        lines.append("  validation: passed")
        exit_code = EXIT_OK
    else:
        counted = sum(len(messages) for messages in policy_errors.values())
        parts: list[str] = []
        if policy_errors:
            parts.append(f"{counted} error(s) in {len(policy_errors)} policy/policies")
        if file_errors:
            parts.append(f"{len(file_errors)} file-level error(s)")
        lines.append(f"  validation: failed - {' and '.join(parts)}")
        exit_code = EXIT_FAILED

    if unbound:
        lines.append(
            f"  arguments:  failed - {len(unbound)} ceiling argument(s) no protected "
            "callable accepts"
        )
        exit_code = EXIT_FAILED
    elif compared:
        lines.append("  arguments:  passed - every ceiling argument is one a callable accepts")
    elif applications:
        lines.append("  arguments:  not compared - the policy set does not load")

    metered = [policy_id for policy_id, budget in budgets if budget.of is not None]
    if unbound_budgets:
        lines.append(
            f"  budgets:    failed - {len(unbound_budgets)} budget argument(s) no protected "
            "callable accepts"
        )
        exit_code = EXIT_FAILED
    elif compared and metered:
        lines.append("  budgets:    passed - every budget argument is one a callable accepts")

    if unbound_grants:
        lines.append(
            f"  grants:     failed - {len(unbound_grants)} constraint grant argument(s) no "
            "protected callable accepts"
        )
        exit_code = EXIT_FAILED
    elif store_name is not None and held:
        lines.append(
            "  grants:     passed - every constraint grant argument is one a callable accepts"
        )
    elif store_name is not None:
        # Said in so many words: a pass over nothing reads like a pass over everything.
        lines.append("  grants:     passed - the store holds no active constraint grant")

    # Present only with --grants, so the document a run without it prints is the one it
    # always printed.
    about_grants: dict[str, object] = {}
    if store_name is not None:
        about_grants = {
            "grant_store": store_name,
            "constraint_grants": len(held),
            "unbound_grant_arguments": unbound_grants,
            "grant_warnings": grant_warnings,
        }
    # Present only where a policy declares a budget, for the same reason.
    about_budgets: dict[str, object] = {}
    if budgets:
        about_budgets = {
            "budgets": [
                {
                    "policy": policy_id,
                    "limit": decimal_text(budget.limit),
                    "per": budget.per,
                    "of": budget.of,
                    "scope": budget.scope,
                }
                for policy_id, budget in budgets
            ],
            "unbound_budget_arguments": unbound_budgets,
            "budget_warnings": budget_warnings,
        }
    _emit(
        {
            "directory": str(directory),
            "pattern": pattern,
            "files": [path.name for path in files],
            "schema": schema_path.name if schema_path is not None else None,
            "validated": validated,
            "passed": passed if validated else None,
            "file_errors": file_errors,
            "ceiling_error": ceiling_error,
            "unparseable": list(unparseable),
            "policy_errors": policy_errors,
            "unformatted": list(unformatted) if format_check else [],
            "applications": applications,
            "protected_callables": len(protected),
            "unbound_ceiling_arguments": unbound,
            "application_warnings": unbound_warnings,
            "exit_code": exit_code,
            **about_grants,
            **about_budgets,
        },
        as_json=as_json,
        lines=lines,
    )
    return exit_code


ACCEPTED_SHOWN: Final = 12
"""How many parameter names a finding lists before it says how many more there are."""


def _protected_by(
    applications: Sequence[str], *, against: str = "a ceiling"
) -> tuple[ProtectedMeta, ...]:
    """Import each named application and return what its callables are protected as.

    Importing is what protects a callable, so this needs to know nothing about the framework
    an application is written for. The working directory is put on the import path first, the
    way an application server started from it would see it.

    Args:
        applications: ``module`` or ``module:factory``. A factory -- a plain function -- is
            called with no arguments, for an application whose routes are only registered
            when it is built. Any other attribute only has to exist.
        against: What the signatures are wanted for, as the refusal names it when there are
            none.

    Returns:
        One entry per callable the applications protect, in the order they were protected.
        The two callables this command line protects for itself are not among them.

    Raises:
        ConfigurationError: If a module does not import, an attribute does not exist, a
            factory raises, or nothing that was imported protects a callable -- which is
            what a mistyped module name looks like, and a check that compared against
            nothing would pass.
    """
    here = str(Path.cwd())
    if here not in sys.path:
        sys.path.insert(0, here)
    before = protected_callables()
    modules: list[str] = []
    for application in applications:
        module_name, _, attribute = application.partition(":")
        try:
            module = importlib.import_module(module_name)
            target = getattr(module, attribute) if attribute else None
            if inspect.isfunction(target) and not inspect.iscoroutinefunction(target):
                target()
        except Exception as exc:
            # Whatever the application raises while it is imported is the operator's to
            # read, in one line, exactly as a mistyped DSN is.
            raise ConfigurationError(
                f"--app {application!r} could not be loaded: {type(exc).__name__}: {exc}"
            ) from exc
        modules.append(module_name)

    def from_application(fn: Callable[..., object]) -> bool:
        owner = getattr(fn, "__module__", None) or ""
        return any(owner == name or owner.startswith(f"{name}.") for name in modules)

    # Newly protected, or defined in a named module: the second half is what makes a module
    # that was already imported in this process count.
    found = [fn for fn in protected_callables() if fn not in before or from_application(fn)]
    metas = tuple(meta for meta in map(protected_meta, found) if meta is not None)
    if not metas:
        raise ConfigurationError(
            f"--app {', '.join(applications)}: nothing imported protects a callable, so "
            f"there is no signature to check {against} against"
        )
    return metas


def _accepts(meta: ProtectedMeta, argument: str) -> bool:
    """Whether a ceiling on ``argument`` could bound something this callable receives."""
    return meta.spec.accepts_var_keyword or argument in meta.spec.parameters


def _lacking(metas: Sequence[ProtectedMeta]) -> str:
    """Say which callables have no such parameter, naming them unless there are many."""
    if len(metas) > 3:
        return f"none of the {len(metas)} protected callables has a parameter of that name"
    named = " and ".join(f"{meta.spec.name} ({meta.action})" for meta in metas)
    return f"{named} {'has' if len(metas) == 1 else 'have'} no parameter of that name"


def _unbound_ceilings(policies: str, metas: Sequence[ProtectedMeta]) -> tuple[list[str], list[str]]:
    """Find every ceiling argument that no protected callable has a parameter for.

    A ceiling names arguments, and nothing in a policy file says what the arguments of a
    callable are. ``{"limt": {"maximum": 100}}`` therefore loads, type-checks, and bounds
    nothing -- while a reviewer reads it as a bound. This compares the names with the
    signatures.

    Which callables a ceiling is compared with follows the head of the policy that declares
    it. ``action == A`` is compared with the callables protected as ``A`` and no others. A
    head naming no action is compared with every callable. ``action in A`` and
    ``action in [A, B]`` also reach whatever the entity graph makes a member of a named
    action, which no policy file states -- so there an error is kept for what is certain, a
    name that the callables protected as a named action do not have and no other callable
    has either, and the rest is a warning or nothing.

    Args:
        policies: The concatenated policy text, which must load.
        metas: What the application's callables are protected as.

    Returns:
        The errors, each a ceiling argument that bounds nothing, and the warnings.
    """
    scopes = {entry.cedar_id: entry.action_scope for entry in policy_annotations(policies)}
    errors: list[str] = []
    warnings: list[str] = []
    for entry in PolicyBundle.from_text(policies).provenance:
        if entry.ceiling is None:
            continue
        found, noted = _unbound(
            entry.policy_id,
            scopes.get(entry.cedar_id, ActionScope()),
            tuple(entry.ceiling.arguments),
            metas,
            _CEILING_WORDS,
        )
        errors += found
        warnings += noted
    return errors, warnings


def _unbound_budgets(policies: str, metas: Sequence[ProtectedMeta]) -> tuple[list[str], list[str]]:
    """Find every budget that sums an argument no protected callable has a parameter for.

    The mistake a ceiling can make, with a worse consequence. A ceiling on ``amuont`` bounds
    nothing and lets every call through; a budget ``of`` ``amuont`` cannot be counted, so
    every call its policy permits is refused. Either way a reviewer read the file and saw a
    rule that is not the one in force, and the names are compared with the signatures by the
    one rule: see :func:`_unbound_ceilings` for which callables a policy's head reaches.

    A budget that counts calls names no argument and has nothing to compare.

    Args:
        policies: The concatenated policy text, which must load.
        metas: What the application's callables are protected as.

    Returns:
        The errors, each a budget whose argument no callable accepts, and the warnings.
    """
    scopes = {entry.cedar_id: entry.action_scope for entry in policy_annotations(policies)}
    errors: list[str] = []
    warnings: list[str] = []
    for entry in PolicyBundle.from_text(policies).provenance:
        if entry.budget is None:
            continue
        found, noted = _unbound(
            entry.policy_id,
            scopes.get(entry.cedar_id, ActionScope()),
            () if entry.budget.of is None else (entry.budget.of,),
            metas,
            _BUDGET_WORDS,
        )
        errors += found
        warnings += noted
    return errors, warnings


@dataclass(frozen=True, slots=True)
class _Words:
    """How a finding names the declaration it is about.

    Attributes:
        declares: The declaration, as a policy declares it: ``a ceiling``.
        names: What the declaration does to an argument: ``the ceiling names``.
        effect: What follows when no callable accepts the argument: ``it bounds nothing``.
    """

    declares: str
    names: str
    effect: str


_CEILING_WORDS: Final = _Words("a ceiling", "the ceiling names", "it bounds nothing")
_BUDGET_WORDS: Final = _Words("a budget", "the budget meters", "every call it permits is refused")


def _unbound(
    policy_id: str,
    scope: ActionScope,
    arguments: Sequence[str],
    metas: Sequence[ProtectedMeta],
    words: _Words,
) -> tuple[list[str], list[str]]:
    """Compare the arguments one policy's declaration names with the callables it reaches.

    The one rule a ceiling and a budget are both held to, so that the two cannot drift into
    answering the same question differently.

    Args:
        policy_id: The declaring policy, as a finding names it.
        scope: The actions the policy's head names.
        arguments: The argument names the declaration carries.
        metas: What the application's callables are protected as.
        words: How to name the declaration in a finding.

    Returns:
        The errors and the warnings for this one policy.
    """
    errors: list[str] = []
    warnings: list[str] = []
    named = ", ".join(str(action) for action in scope.actions)
    candidates = list(metas)
    if scope.kind != "open":
        candidates = [meta for meta in metas if meta.action in scope.actions]
    if scope.kind == "exact" and not candidates:
        warnings.append(
            f"policy {policy_id!r} declares {words.declares} for {named}, which no "
            "callable in the application is protected as"
        )
        return errors, warnings
    for argument in arguments:
        if any(_accepts(meta, argument) for meta in candidates):
            continue
        if scope.kind == "listed":
            elsewhere = any(_accepts(meta, argument) for meta in metas)
            if candidates and elsewhere:
                warnings.append(
                    f"policy {policy_id!r}: {words.names} {argument!r}, which "
                    f"only a callable protected as an action other than {named} accepts"
                )
                continue
            if not candidates:
                # Nothing here is protected as a named action. It may be a group, whose
                # members the entity graph knows and this does not: a name some callable
                # has is plausible, and one nobody has is worth a line and no more.
                if not elsewhere:
                    warnings.append(
                        f"policy {policy_id!r}: {words.names} {argument!r}, "
                        "which no protected callable has a parameter for; no callable "
                        f"is protected as {named} itself"
                    )
                continue
        supplied = [meta for meta in candidates if argument in meta.spec.injected]
        if supplied:
            # The parameter exists, and the caller never proposes it: the framework
            # hands it over, and sentrykit leaves it out of what a rule can see.
            errors.append(
                f"policy {policy_id!r}: {words.names} {argument!r}, which the "
                f"framework supplies to {supplied[0].spec.name} and no caller proposes, "
                f"so {words.effect}"
            )
            continue
        errors.append(
            f"policy {policy_id!r}: {words.names} {argument!r}, but "
            f"{_lacking(candidates)}, so {words.effect} "
            f"(parameters: {_parameters_of(candidates)})"
        )
    return errors, warnings


def _declared_budgets(policies: str) -> tuple[tuple[str, Budget], ...]:
    """Every budget ``policies`` declares, with the id of the policy that declares it.

    Args:
        policies: The concatenated policy text.

    Returns:
        The budgets in file order, or none when the text does not load: that is reported
        elsewhere, in the words of whatever refused it.
    """
    try:
        return PolicyBundle.from_text(policies).budgets
    except ConfigurationError:
        return ()


def _parameters_of(metas: Sequence[ProtectedMeta]) -> str:
    """List the parameter names these callables do have, so a finding shows the real ones."""
    accepted = sorted({name for meta in metas for name in meta.spec.parameters})
    shown = ", ".join(accepted[:ACCEPTED_SHOWN]) or "none"
    if len(accepted) > ACCEPTED_SHOWN:
        shown += f" and {len(accepted) - ACCEPTED_SHOWN} more"
    return shown


def _constraint_grants(dsn: str) -> tuple[str, tuple[GrantRecord, ...]]:
    """Read every active constraint grant out of the store a DSN names.

    Args:
        dsn: The ``--grants`` value, resolved exactly as ``--store`` is on the other commands.

    Returns:
        The store's name and its constraint grants that are neither revoked nor expired at
        this moment, oldest first.

    Raises:
        ConfigurationError: If the DSN names an unknown backend, the store cannot be read, or
            the store cannot list its grants. The last is refused rather than skipped: a
            store that cannot be enumerated has not been checked, and reporting a pass over
            it would be reporting a pass over nothing.
    """
    store = build_grant_store(dsn)
    if store is None:  # pragma: no cover - build_grant_store raises before this can happen
        raise ConfigurationError(f"--grants {dsn!r} built no grant store")
    try:
        if not isinstance(store, SupportsGrantListing):
            raise ConfigurationError(
                f"--grants: grant store {store.name!r} cannot list its grants (it has no "
                "all_grants method), so its constraint grants were not compared with the "
                "application"
            )
        held = store.all_grants()
    finally:
        _close(store)
    return store.name, tuple(record for record in held if record.spec.kind == "constraint")


_PROBE_ARGUMENT: Final = "argument"
"""Stand-in argument name for asking which callables a constraint's action reaches."""


def _reached_by(action: str, metas: Sequence[ProtectedMeta]) -> tuple[bool, list[ProtectedMeta]]:
    """Find the callables a constraint granted for ``action`` applies to a call of.

    Not decided here. The grant's action is reduced to the spelling a store keeps it under,
    and the question is then put to :meth:`~sentrykit.context.Principal.constraints_for` --
    the lookup the engine makes on every governed call -- for a principal holding nothing but
    a constraint under that key. Whatever the engine would apply, this finds, and a spelling
    the engine would not match is not matched here either.

    Args:
        action: The action as the grant carries it: ``*``, a bare id or a full uid.
        metas: What the application's callables are protected as.

    Returns:
        Whether the grant is for every action, and the callables it reaches.
    """
    try:
        key = action_key(action)
    except ConfigurationError:
        # A grant written through a store always carries an action that reads. One that does
        # not was edited by hand, and the shipped stores materialize it as a rule on every
        # action, so that is what it is compared as.
        key = WILDCARD_ACTION
    holder = Principal(
        id=_PROBE_ARGUMENT,
        constraints={key: ConstraintSet(arguments={_PROBE_ARGUMENT: ArgumentConstraint()})},
    )
    reached = [meta for meta in metas if holder.constraints_for(meta.action)]
    return key == WILDCARD_ACTION, reached


class _Binding(NamedTuple):
    """What comparing one constraint's argument with an application found.

    Attributes:
        scope: How the constraint's action reads in a finding: the action as the grant
            carries it, or ``every action``.
        reached: Whether the application protects any callable the constraint applies to. A
            name compared with nothing is neither right nor wrong.
        fault: Why the constraint bounds nothing, as a clause a finding completes, or
            ``None`` when a callable it reaches accepts the argument.
    """

    scope: str
    reached: bool
    fault: str | None


def _binding(argument: str, action: str, metas: Sequence[ProtectedMeta]) -> _Binding:
    """Compare the argument one constraint names with the callables its action reaches.

    The one rule a constraint grant is held to, whether it is read back out of a store by
    ``policy validate --app --grants`` or is about to be written by ``grant --app``, so the
    two cannot answer the same question differently.

    A constraint for one action is compared with the callables protected as that action and
    no others. A constraint for every action is compared with every protected callable, and
    is at fault only when none of them accepts the name.

    Args:
        argument: The argument the constraint names.
        action: The action as the grant carries it: ``*``, a bare id or a full uid.
        metas: What the application's callables are protected as.

    Returns:
        What the comparison found. The fault never carries the constraint's rules: an
        allow-set can enumerate the very values it fences off.
    """
    everywhere, candidates = _reached_by(action, metas)
    scope = "every action" if everywhere else action
    if not candidates:
        return _Binding(scope, reached=False, fault=None)
    if any(_accepts(meta, argument) for meta in candidates):
        return _Binding(scope, reached=True, fault=None)
    supplied = [meta for meta in candidates if argument in meta.spec.injected]
    if supplied:
        return _Binding(
            scope,
            reached=True,
            fault=(
                f"the constraint names {argument!r}, which the framework supplies to "
                f"{supplied[0].spec.name} and no caller proposes, so it bounds nothing"
            ),
        )
    return _Binding(
        scope,
        reached=True,
        fault=(
            f"the constraint names {argument!r}, but {_lacking(candidates)}, so it bounds "
            f"nothing (parameters: {_parameters_of(candidates)})"
        ),
    )


def _unbound_grants(
    grants: Sequence[GrantRecord], metas: Sequence[ProtectedMeta]
) -> tuple[list[str], list[str]]:
    """Find every constraint grant whose argument no protected callable has a parameter for.

    The same mistake a ceiling can make, in the other place a constraint lives. A grant
    constraining ``limt`` is stored, passes the check a store runs at the write -- which asks
    whether the constraint can be satisfied, not whether the name is real -- and bounds
    nothing, while whoever reads the grant list sees a restriction.

    An error is only what is certain. A grant for one action is compared with the callables
    protected as that action and no others, and when the application protects none as that
    action it is a warning: one store can serve two applications. A grant for every action is
    an error only when no protected callable at all accepts the name.

    A finding names the principal, the grant's id, the action and the argument, which is what
    an operator needs to revoke it. It never carries the constraint's rules: an allow-set can
    enumerate the very values it fences off, and this report is printed into build logs.

    Args:
        grants: The constraint grants to compare, as a store listed them.
        metas: What the application's callables are protected as.

    Returns:
        The errors, each a grant whose constraint bounds nothing, and the warnings.
    """
    errors: list[str] = []
    warnings: list[str] = []
    for record in grants:
        spec = record.spec
        binding = _binding(spec.subject, spec.action, metas)
        grant = f"grant {record.id} to {spec.principal!s} for {binding.scope}"
        if not binding.reached:
            warnings.append(
                f"{grant} constrains {spec.subject!r}, and no callable in the application is "
                "protected as that action"
            )
        elif binding.fault is not None:
            errors.append(f"{grant}: {binding.fault}")
    return errors, warnings


def _held_to_application(
    argument: str,
    action: str,
    metas: Sequence[ProtectedMeta],
    applications: Sequence[str],
    *,
    changed: bool = False,
) -> list[str]:
    """Refuse a constraint grant whose argument the application's callables do not accept.

    The check ``policy validate --app --grants`` makes over a stored grant, made at the write
    instead, by the same rule: see :func:`_binding`. What is an error there is a refusal
    here, and what is a warning there is a warning here, so a grant this command writes is
    one that command passes.

    Args:
        argument: The argument the constraint names.
        action: The action the grant is for, in its stored spelling.
        metas: What the application's callables are protected as.
        applications: The ``--app`` values, as a message names them.
        changed: Whether the name or the action is one policy put in place of the operator's
            own, which the refusal then says.

    Returns:
        The warnings: one when no callable in the application is protected as the grant's
        action, so that the name was compared with nothing, and none otherwise.

    Raises:
        ConfigurationError: If a callable the grant reaches exists and none accepts the
            argument.
    """
    binding = _binding(argument, action, metas)
    named = ", ".join(applications)
    if not binding.reached:
        return [
            f"--app {named}: no callable in the application is protected as "
            f"{binding.scope}, so the argument name {argument!r} was compared with nothing"
        ]
    if binding.fault is not None:
        opening = "Policy changed the proposal, and for" if changed else "For"
        raise ConfigurationError(
            f"--app {named}: the grant was not made. {opening} {binding.scope}, "
            f"{binding.fault}. The grant store was not touched."
        )
    return []


def _ceiling_error(policies: str) -> str | None:
    """Report the first ``@constraints`` ceiling or ``@budget`` in ``policies`` that will not load.

    Building a bundle is what parses ceilings, and it is the same call a governor makes at
    wiring — so this asks the question in exactly the form a deployment will.

    Args:
        policies: The concatenated policy text.

    Returns:
        The message, or ``None`` when every declared ceiling and budget loads. A text that
        does not parse at all returns ``None``: that is the schema validator's finding to
        report, and saying it twice in different words helps nobody.
    """
    try:
        bundle = PolicyBundle.from_text(policies)
    except ConfigurationError as exc:
        message = str(exc)
        # Everything a bundle refuses at load is reported — a malformed ceiling or budget,
        # an annotation one slip from one sentrykit reads — except a text that does not parse.
        return None if "failed to parse" in message else message
    shared = bundle.shared_budget_ids()
    if shared:
        # Loads, and no governor will be built over it: two budgets under one id would be
        # charged to one counter.
        return (
            f"more than one policy declares a budget under @id({shared[0]!r}); a budget is "
            "counted under its policy's id, so each needs its own"
        )
    return None


def _shared_ids(policies: str) -> tuple[str, ...]:
    """Name every ``@id`` more than one policy in ``policies`` declares.

    Enforcement does not depend on ids being unique, but everything a person reads does: a
    refusal that names ``orders``, a report that counts by policy. A shared id is also what
    a stale copy of a policy file left in the directory looks like.
    """
    try:
        provenance = PolicyBundle.from_text(policies).provenance
    except ConfigurationError:
        return ()
    declared = Counter(entry.policy_id for entry in provenance if entry.policy_id != entry.cedar_id)
    return tuple(sorted(name for name, count in declared.items() if count > 1))


def _schema_for(directory: Path, requested: str | None) -> Path | None:
    """Find the schema a directory is validated against.

    Args:
        directory: The policy directory.
        requested: An explicit ``--schema`` path, or ``None``.

    Returns:
        The schema file, or ``None`` when the directory ships none — which is a finding the
        caller reports, not a pass.

    Raises:
        ConfigurationError: If an explicitly named schema is missing.
    """
    if requested:
        path = Path(requested)
        if not path.is_file():
            raise ConfigurationError(f"--schema {requested!r} is not a file")
        return path
    found = sorted(path for path in directory.glob(SCHEMA_GLOB) if path.is_file())
    return found[0] if found else None


def _lint(files: Sequence[Path]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Compare each file against Cedar's own formatting.

    Args:
        files: The policy files, in the order they were concatenated.

    Returns:
        The names of the files that do not parse, and of the ones that parse but are not
        formatted the way Cedar would write them. Never rewrites anything: a validation
        command that edited reviewed policy text would be editing the thing under review.
    """
    unparseable: list[str] = []
    unformatted: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        try:
            formatted = format_policies(text)
        except ConfigurationError:
            unparseable.append(path.name)
            continue
        if formatted.strip() != text.strip():
            unformatted.append(path.name)
    return tuple(unparseable), tuple(unformatted)


# --- policy starter ----------------------------------------------------------------------


def _policy_starter(args: argparse.Namespace) -> int:
    """List the shipped starters, or print or write one.

    A starter is a policy file to copy and edit, so this command only ever reads the pack and
    writes where it was told to: it wires no governor, opens no store and decides nothing.

    Args:
        args: The parsed ``policy starter`` arguments.

    Returns:
        :data:`EXIT_OK`.

    Raises:
        ConfigurationError: If no starter has the name given, if ``--out`` or ``--force`` was
            passed without a name, or if the destination exists and ``--force`` was not
            passed. An existing file is never overwritten on the strength of a default: the
            likeliest thing at that path is the copy somebody has already edited.
    """
    name: str | None = args.name
    out: str | None = args.out
    force: bool = args.force

    if name is None:
        if out is not None or force:
            raise ConfigurationError(
                "--out and --force need the name of a starter; run `sentrykit policy "
                "starter` with no arguments to list them"
            )
        width = max(len(starter) for starter in STARTERS)
        for starter in STARTERS.values():
            print(f"{starter.name.ljust(width)}  {starter.summary}")
        return EXIT_OK

    text = pack_starter(name)
    if out is None:
        print(text, end="")
        return EXIT_OK

    destination = Path(out)
    if destination.is_dir():
        # A directory means "put it in here": the copy takes the starter's name and the
        # suffix a policy directory loads, since being loaded is what it was copied for.
        destination = destination / f"{Path(name).stem}{DEFAULT_POLICY_GLOB.lstrip('*')}"
    if destination.exists() and not force:
        raise ConfigurationError(
            f"{str(destination)!r} already exists; pass --force to overwrite it"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Written with LF endings on every platform, so the copy is the same bytes wherever it
    # was made and the first diff a reviewer sees is the host's edit, not its line endings.
    destination.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote the {Path(name).stem} starter to {destination}.")
    print("Replace every name beginning REPLACE_ME before a policy source loads it.")
    return EXIT_OK


# --- grant / revoke ----------------------------------------------------------------------


def _install_from(args: argparse.Namespace) -> tuple[Governor, GrantStore]:
    """Wire the governor the admin commands are decided by, and hand back its store.

    Wired with :func:`~sentrykit.engine.install` rather than by hand, so the admin surface
    runs against exactly the substrate the application does — same policy union, same store,
    same sink — and a policy that works in the service works here.

    Args:
        args: The parsed ``grant``/``revoke`` arguments.

    Returns:
        The installed governor and the grant store the mutation will be applied to.

    Raises:
        ConfigurationError: If a DSN names an unknown backend or the store cannot be built.
    """
    store_dsn: str = args.store
    policy_dsn: str = args.policy
    sink_dsn = _resolve_sink_dsn(args.sink)
    # ``None`` leaves the counter store to the ``counter_store`` setting, as ``install`` does
    # for a service. A policy set that declares a budget does not load without one, and the
    # admin command loads the same set the service does.
    counters_dsn: str | None = args.counters
    governor = install(
        policy_source=policy_dsn,
        grant_store=store_dsn,
        audit_sink=sink_dsn,
        counters=counters_dsn,
    )
    store = governor.grants
    if store is None:  # pragma: no cover - build_grant_store raises before this can happen
        raise ConfigurationError(f"--store {store_dsn!r} built no grant store")
    if sink_dsn is None:
        # Not fatal -- a developer against ``memory://`` has no sink and needs the command to
        # work -- but never silent: an unrecorded mutation is the one an auditor cannot find.
        print(
            f"sentrykit: warning: no audit sink is configured (--sink or "
            f"{ENV_PREFIX}AUDIT_SINK); this mutation will not be recorded.",
            file=sys.stderr,
        )
    return governor, store


def _run_grant(args: argparse.Namespace) -> int:
    """Confer a grant, governed by the same engine the application is.

    Returns:
        :data:`EXIT_OK` when the grant was made, :data:`EXIT_FAILED` when policy refused it.

    Raises:
        ConfigurationError: If the grant is misspelled, could never be satisfied, or -- with
            ``--app`` -- constrains an argument no protected callable it reaches accepts. For
            the grant as the operator wrote it, all three are raised before policy is asked
            and before the store is opened; a name policy put in the operator's place is
            compared once policy has answered, and still before the store is written.
    """
    principal: str = args.principal
    action: str = args.action or WILDCARD_ACTION
    expires: str | None = args.expires
    reason: str | None = args.reason
    actor_uid: str | None = args.actor
    as_json: bool = args.json
    applications: list[str] = list(args.app or ())

    kind, subject, value, constraint = _grant_target(args)
    expires_at = _parse_instant(expires, "--expires")[0] if expires else None
    # One spelling of everything, *before* policy is asked. A rule about who may be granted
    # what is a rule about values, and it must not be answerable by respelling one:
    # ``root`` and ``User::"root"`` are one principal, and ``--parent 'Role::"admin"'`` is
    # the same grant as ``--role admin``.
    principal = str(EntityRef.parse(principal, default_type="User"))
    action = action_key(action)
    # Checked before the gate too, so a grant the store would refuse is refused before the
    # decision to allow it has been written down.
    check_grant(
        GrantSpec(
            principal=EntityRef.parse(principal),
            kind=cast("GrantKind", kind),
            subject=subject,
            value=value,
            constraint=constraint,
            action=action,
            expires_at=expires_at,
            reason=reason,
        )
    )
    # A constraint names an argument, and only an application says which arguments exist.
    # Compared here, ahead of the gate, for the reason the check above sits here: a grant
    # that is going to be refused should be refused before a decision to allow it is on
    # record. Any other kind of grant names no argument, so the application is not imported.
    metas: tuple[ProtectedMeta, ...] = ()
    warnings: list[str] = []
    if applications and constraint is not None:
        metas = _protected_by(applications, against="a constraint")
        warnings = _held_to_application(subject, action, metas, applications)
    governor, store = _install_from(args)
    actor = _resolve_actor(store, actor_uid)

    with establish(actor, channel=CHANNEL, os_user=_os_user()):
        try:
            proposal = _propose_grant(
                principal=principal,
                kind=kind,
                subject=subject,
                value=value,
                # As plain JSON, the way any caller proposes an argument. Only the fields
                # that were written: a default that was never set must not come back as one
                # that was set to nothing.
                constraint=(
                    None
                    if constraint is None
                    else constraint.model_dump(mode="json", exclude_unset=True)
                ),
                action=action,
                expires_at=expires_at,
                reason=reason,
            )
        except SentrykitError as exc:
            return _report_refusal(exc)

    # Built from what came *back*, never from argv: an argument the policy narrowed or filled
    # in has to be the one that lands in the store, or the filtering was theatre.
    processed = _processed(proposal)
    spec = GrantSpec(
        principal=EntityRef.parse(str(processed["principal"]), default_type="User"),
        kind=cast("GrantKind", processed["kind"]),
        subject=str(processed["subject"]),
        value=processed["value"],
        constraint=_granted_constraint(processed["constraint"], str(processed["subject"])),
        action=str(processed["action"]),
        granted_by=str(actor.uid),
        expires_at=cast("datetime | None", processed["expires_at"]),
        reason=cast("str | None", processed["reason"]),
    )
    if metas and spec.kind == "constraint" and (spec.subject, spec.action) != (subject, action):
        # Policy refilled the argument's name or the action, so the constraint that would be
        # stored is not the one that was compared. It is held to the same rule before it is.
        warnings = _held_to_application(
            spec.subject, action_key(spec.action), metas, applications, changed=True
        )
    for warning in warnings:
        print(f"sentrykit: warning: {warning}", file=sys.stderr)
    record = store.grant(spec)
    try:
        _record_mutation(governor, record, actor=actor, outcome="granted", reason=spec.reason)
    except AuditUnavailable as exc:
        # The grant is in the store and nothing says so. Take it back rather than leave an
        # entitlement no record accounts for; if even that fails, say plainly that it stands.
        try:
            store.revoke(
                record.id,
                revoked_by=str(actor.uid),
                reason="withdrawn: the grant could not be recorded in the audit trail",
            )
        except SentrykitError as undo:
            print(
                f"sentrykit: error: {exc}\nsentrykit: error: grant {record.id} WAS made and "
                f"could not be withdrawn ({undo}); it stands, unrecorded.",
                file=sys.stderr,
            )
        else:
            print(
                f"sentrykit: error: {exc}\nsentrykit: error: the grant could not be recorded, "
                "so it was withdrawn; nothing was conferred.",
                file=sys.stderr,
            )
        return EXIT_FAILED

    rendered = record.as_record()
    lines = [
        f"Granted {spec.kind} {spec.subject!r} to {spec.principal}.",
        f"  grant id: {record.id}",
    ]
    if "constraint" in rendered:
        # The rules as the grant record describes them, which says that a default exists
        # and not what it is.
        scope = "every action" if spec.action == WILDCARD_ACTION else spec.action
        lines += [f"  action:   {scope}", f"  rules:    {_rules(rendered['constraint'])}"]
    lines += [
        f"  expires:  {rendered['expires_at'] or 'never'}",
        f"  reason:   {rendered['reason'] or 'none given'}",
    ]
    payload: dict[str, object] = {"outcome": "granted", "grant": rendered}
    if applications:
        # Present only with --app, so the document a run without it prints is unchanged.
        payload["warnings"] = warnings
    _emit(payload, as_json=as_json, lines=lines)
    return EXIT_OK


def _rules(described: object) -> str:
    """Render a described constraint on one line, in a stable order."""
    return json.dumps(described, sort_keys=True, default=str)


def _grant_target(
    args: argparse.Namespace,
) -> tuple[str, str, str | None, ArgumentConstraint | None]:
    """Read the mutually exclusive ``--role``/``--parent``/``--attribute``/``--constraint``.

    Args:
        args: The parsed ``grant`` arguments.

    Returns:
        The grant kind, its subject, the attribute value where there is one, and the
        argument constraint where there is one.

    Raises:
        ConfigurationError: If ``--attribute`` is not spelled ``key=value``, or
            ``--constraint`` is not an argument name and a JSON object of constraint fields.
    """
    role: str | None = args.role
    parent: str | None = args.parent
    attribute: str | None = args.attribute
    declared: str | None = args.constraint
    if role:
        # ``--role 'Role::"admin"'`` names the role ``admin``; a uid of any other type is
        # not a role name and is left for the store to refuse.
        named = _as_uid(role)
        return (
            "role",
            named.id if named is not None and named.type == "Role" else role,
            None,
            None,
        )
    if parent:
        edge = EntityRef.parse(parent)
        # A parent edge to a role *is* a role grant, and has to reach policy as one.
        if edge.type == "Role":
            return "role", edge.id, None, None
        return "parent", str(edge), None, None
    if declared is not None:
        argument, constraint = _constraint_target(declared)
        return "constraint", argument, None, constraint
    name, separator, value = (attribute or "").partition("=")
    if not separator or not name.strip():
        raise ConfigurationError(f"--attribute {attribute!r} is not spelled key=value")
    return "attribute", name.strip(), value, None


CONSTRAINT_FILE_PREFIX: Final = "@"
"""What marks the JSON half of ``--constraint`` as a path to read rather than as JSON.

No JSON document begins with it, so the two cannot be confused.
"""


def _constraint_target(declared: str) -> tuple[str, ArgumentConstraint]:
    """Read ``--constraint ARGUMENT=JSON`` into an argument name and its constraint.

    ``JSON`` is one object in :class:`~sentrykit.constraints.ArgumentConstraint`'s own field
    names -- the vocabulary a ``@constraints`` ceiling uses for one argument, and ``default``
    and ``policy`` besides, which are grant data. Written ``@PATH`` it is read from that file
    instead: a shell's quoting rules and JSON's are a poor match, and a file has neither.

    Args:
        declared: The option's value, as typed.

    Returns:
        The argument name and the constraint.

    Raises:
        ConfigurationError: If the value has no ``=`` or no name before it, the file cannot
            be read, the JSON does not parse, is not an object or names a field twice, or a
            field is unknown or carries a value of the wrong type.
    """
    name, separator, text = declared.partition("=")
    argument = name.strip()
    if not separator or not argument:
        # What was typed is not repeated: with no ``=`` to split on, all of it may be the
        # constraint, and a constraint can list the very values it fences off.
        missing = "has no '='" if not separator else "names no argument before the '='"
        raise ConfigurationError(
            f"--constraint {missing}; it is spelled ARGUMENT=JSON, for example "
            'limit={"maximum": 50}'
        )
    flag = f"--constraint for argument {argument!r}"
    text = text.strip()
    from_file = text.startswith(CONSTRAINT_FILE_PREFIX)
    if from_file:
        path = text[len(CONSTRAINT_FILE_PREFIX) :]
        if not path:
            raise ConfigurationError(f"{flag} names no file after {CONSTRAINT_FILE_PREFIX}")
        try:
            # ``utf-8-sig`` reads plain UTF-8 and also drops the byte-order mark some editors
            # and shells write in front of it, which is not part of the document.
            text = Path(path).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigurationError(f"{flag} cannot read {path!r}: {exc}") from exc

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        # JSON allows a key twice and a parser keeps the last, which would store
        # ``{"maximum": 50, "maximum": 999999999}`` as the larger number.
        keys = [key for key, _ in pairs]
        repeated = sorted({key for key in keys if keys.count(key) > 1})
        if repeated:
            raise ConfigurationError(
                f"{flag} names {', '.join(map(repr, repeated))} more than once"
            )
        return dict(pairs)

    def constant(spelling: str) -> object:
        # Python's parser reads these three; JSON has no such values, and a bound that is
        # not a number is not a bound.
        raise ConfigurationError(f"{flag} is not valid JSON: {spelling} is not a JSON value")

    try:
        parsed = json.loads(text, object_pairs_hook=unique, parse_constant=constant)
    except json.JSONDecodeError as exc:
        # Typed inline, the likeliest cause is a shell that took the double quotes for its
        # own. A file has no shell in the way, so the advice would be noise there.
        advice = (
            ""
            if from_file
            else (
                ". If the shell removed the quotes, write the object to a file and pass "
                f"{argument}={CONSTRAINT_FILE_PREFIX}PATH"
            )
        )
        raise ConfigurationError(f"{flag} is not valid JSON: {exc}{advice}") from exc
    if not isinstance(parsed, dict):
        raise ConfigurationError(
            f'{flag} is not a JSON object of constraint fields, for example {{"maximum": 50}}'
        )
    return argument, _as_constraint(parsed, flag)


def _as_constraint(fields: Mapping[str, object], origin: str) -> ArgumentConstraint:
    """Build a constraint from its fields, saying which one is wrong when one is.

    The model is the parser: it refuses a field it does not have and a value of the wrong
    type, so the names and types accepted here are the ones a constraint has and cannot drift
    from them. Whether the constraint could ever be *satisfied* is not asked here; that is
    :func:`~sentrykit.stores.memory.check_grant`, which every grant goes through.

    Args:
        fields: The constraint's fields by name.
        origin: Where the fields came from, as the refusal names it.

    Returns:
        The constraint.

    Raises:
        ConfigurationError: If a field is unknown or carries a value of the wrong type. The
            message names the field and never repeats the value.
    """
    try:
        return ArgumentConstraint.model_validate(dict(fields))
    except ValidationError as exc:
        first = exc.errors(include_input=False, include_url=False)[0]
        where = ".".join(str(part) for part in first["loc"])
        if first["type"] == "extra_forbidden":
            raise ConfigurationError(
                f"{origin} sets {where!r}, which is not a constraint field; the fields are "
                f"{', '.join(ArgumentConstraint.model_fields)}"
            ) from exc
        # The model keeps a list of values as a tuple; whoever wrote the JSON wrote an array.
        expected = str(first["msg"]).replace("a valid tuple", "an array")
        raise ConfigurationError(
            f"{origin} sets {where!r} to a value of the wrong type: {expected}"
        ) from exc


def _granted_constraint(processed: object, argument: str) -> ArgumentConstraint | None:
    """Read the constraint that came back from the admin decision.

    Rebuilt from the fields that were set, so the stored constraint is a plain
    :class:`~sentrykit.constraints.ArgumentConstraint` whether policy left the proposal as it
    was or an operator's own grant put a default in its place, and so a default that was
    never set does not come back as one that was set to nothing.

    Args:
        processed: The ``constraint`` argument as the decision returned it.
        argument: The argument it constrains, for the refusal.

    Returns:
        The constraint, or ``None`` when the grant carries none.

    Raises:
        ConfigurationError: If what came back is not a constraint.
    """
    if processed is None:
        return None
    origin = f"the constraint policy returned for argument {argument!r}"
    if isinstance(processed, Mapping):
        return _as_constraint({str(name): value for name, value in processed.items()}, origin)
    # The parameter's annotation admits the model beside the mapping, so both are read; the
    # command itself proposes a mapping, and a mapping is what comes back.
    if isinstance(processed, BaseModel):  # pragma: no cover - see the comment above
        return _as_constraint(processed.model_dump(exclude_unset=True), origin)
    raise ConfigurationError(  # pragma: no cover - the argument model admits nothing else
        f"{origin} is not a mapping of constraint fields"
    )


def _as_uid(text: str) -> EntityRef | None:
    """Read ``text`` as a Cedar uid, or return ``None`` when it is a bare name."""
    try:
        return EntityRef.parse(text)
    except ConfigurationError:
        return None


def _os_user() -> str:
    """The operating-system account running this command.

    ``--as`` names who the command acts *as*, and nothing checks that claim: whoever can run
    the command and write the grant store can name anyone. The account that actually ran it
    is the one fact here that was not typed in, so it goes into the request context — where
    a policy can require it and the audit record keeps it.
    """
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return "unknown"


def _run_revoke(args: argparse.Namespace) -> int:
    """Withdraw a grant, governed and logged exactly as conferring one is.

    Returns:
        :data:`EXIT_OK` when the grant was withdrawn, :data:`EXIT_FAILED` when policy refused.
    """
    requested_id: str = args.grant_id
    requested_reason: str | None = args.reason
    actor_uid: str | None = args.actor
    as_json: bool = args.json

    governor, store = _install_from(args)
    actor = _resolve_actor(store, actor_uid)

    with establish(actor, channel=CHANNEL, os_user=_os_user()):
        try:
            proposal = _propose_revoke(grant_id=requested_id, reason=requested_reason)
        except SentrykitError as exc:
            return _report_refusal(exc)

    processed = _processed(proposal)
    grant_id = str(processed["grant_id"])
    reason = cast("str | None", processed["reason"])
    record = store.revoke(grant_id, revoked_by=str(actor.uid), reason=reason)
    try:
        _record_mutation(governor, record, actor=actor, outcome="revoked", reason=reason)
    except AuditUnavailable as exc:
        # Not undone: a revocation is the safe direction, and re-granting to tidy the books
        # would restore an entitlement somebody just asked to remove. But it is said plainly.
        print(
            f"sentrykit: error: {exc}\nsentrykit: error: grant {record.id} WAS revoked, and "
            "the revocation could not be recorded.",
            file=sys.stderr,
        )
        return EXIT_FAILED

    rendered = record.as_record()
    _emit(
        {"outcome": "revoked", "grant": rendered},
        as_json=as_json,
        lines=[
            f"Revoked {record.spec.kind} {record.spec.subject!r} from {record.spec.principal}.",
            f"  grant id: {record.id}",
            f"  revoked:  {rendered['revoked_at']}",
            f"  reason:   {rendered['revoked_reason'] or 'none given'}",
        ],
    )
    return EXIT_OK


def _record_mutation(
    governor: Governor,
    record: GrantRecord,
    *,
    actor: Principal,
    outcome: Literal["granted", "revoked"],
    reason: str | None,
) -> None:
    """Write the mutation half of the trail — the second of the two records.

    The decision that permitted the mutation was recorded by the governor when
    :func:`_propose_grant` ran; this records that the change actually happened. Both, or the
    log answers "was it allowed" without answering "did it occur".

    Args:
        governor: The governor whose trail the record goes to.
        record: The stored grant.
        actor: Who made the change.
        outcome: ``granted`` or ``revoked``.
        reason: The justification.
    """
    trail = governor.audit
    if trail is None:  # pragma: no cover - install always wires a trail
        return
    trail.record_mutation(record.as_record(), actor=actor, outcome=outcome, reason=reason)


# --- grants ------------------------------------------------------------------------------


def _run_grants(args: argparse.Namespace) -> int:
    """List a principal's grants.

    Read-only, and therefore *not* governed: there is nothing to authorize when nothing
    changes. It exists because :func:`_run_revoke` takes an id, and an operator who has lost
    one would otherwise have to grep the audit log for it.

    Returns:
        :data:`EXIT_OK`.

    Raises:
        ConfigurationError: If the store DSN names an unknown backend.
    """
    store_dsn: str = args.store
    principal: str = args.principal
    include_inactive: bool = args.include_inactive
    as_json: bool = args.json
    store = build_grant_store(store_dsn)
    if store is None:  # pragma: no cover - build_grant_store raises before this can happen
        raise ConfigurationError(f"--store {store_dsn!r} built no grant store")
    try:
        held = store.grants_for(principal, include_inactive=include_inactive)
        # Everything printed comes off ``as_record``, the same rendering the audit trail
        # writes, so this listing cannot expose anything a grant record does not already.
        rendered = [record.as_record() for record in held]
    finally:
        _close(store)

    lines = [f"{principal} holds {len(rendered)} grant(s)."]
    for entry in rendered:
        line = "  " + "  ".join(f"{column}={entry.get(column) or '-'}" for column in _GRANT_COLUMNS)
        if "constraint" in entry:
            # A constraint grant has no value: what it confers is its rules, and a listing
            # that left them out would show a restriction without saying what it restricts.
            line += f"  constraint={_rules(entry['constraint'])}"
        lines.append(line)
    _emit({"principal": principal, "grants": rendered}, as_json=as_json, lines=lines)
    return EXIT_OK


# --- audit-report ------------------------------------------------------------------------


def _run_audit_report(args: argparse.Namespace) -> int:
    """Aggregate a window of the audit log into a markdown document.

    Returns:
        :data:`EXIT_OK`.

    Raises:
        ConfigurationError: If no sink is configured, or a bound will not parse.
    """
    principal: str | None = args.principal
    action: str | None = args.action
    top: int = args.top
    title: str | None = args.title
    out: str | None = args.out

    start, _ = _parse_instant(args.start, "--from")
    end, bare = _parse_instant(args.end, "--to")
    if bare:
        # ``AuditWindow`` bounds are half-open, and an operator writing ``--to 2026-12-31``
        # means "including that day". A timestamp is used exactly, because someone who wrote
        # one meant it.
        end += timedelta(days=1)

    window = AuditWindow(start=start, end=end, principal=principal, action=action)
    sink_dsn = _resolve_sink_dsn(args.sink)
    if sink_dsn is None:
        raise ConfigurationError(
            f"no audit sink is configured; pass --sink or set {ENV_PREFIX}AUDIT_SINK"
        )
    sink = build_audit_sink(sink_dsn)
    if sink is None:  # pragma: no cover - build_audit_sink raises before this can happen
        raise ConfigurationError(f"--sink {sink_dsn!r} built no audit sink")
    try:
        report = build_report(
            sink.query(window),
            window=window,
            sink=sink.name,
            generated_at=datetime.now(UTC),
            top=top,
        )
    finally:
        _close(sink)

    # The heading echoes what the operator typed, not the half-open bound the window
    # carries: someone who asked for "--to 2026-12-31" should not read a title saying
    # 2027-01-01 and wonder whether they got a day too many. The header line below the
    # title still states the exact bounds, marked exclusive.
    document = _document(report, title or f"Audit report: {args.start} to {args.end}")
    if out is None:
        print(document, end="")
        return EXIT_OK
    destination = Path(out)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(document, encoding="utf-8")
    print(f"Wrote {report.total} record(s) to {destination}.")
    return EXIT_OK


# --- parser ------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for every command.

    Separated from :func:`main` so a test can assert the surface — flags, defaults, help —
    without running anything.

    Returns:
        The parser. Sub-commands are dispatched through the ``command`` destination.
    """
    parser = argparse.ArgumentParser(
        prog="sentrykit",
        description="Validate policies, administer grants, and report on the audit log.",
    )
    parser.add_argument("--version", action="version", version=f"sentrykit {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    policy = commands.add_parser("policy", help="Inspect a policy directory.")
    policy_commands = policy.add_subparsers(
        dest="policy_command", metavar="<subcommand>", required=True
    )
    validate = policy_commands.add_parser(
        "validate",
        help="Type-check and lint a policy directory.",
        description=(
            "Type-checks the directory's policies against its Cedar schema and reports "
            "files that differ from cedar's own formatting. Formatting is a warning, never a "
            "failure, and no file is ever rewritten. With no directory, validates the "
            "shipped policy pack."
        ),
    )
    validate.add_argument(
        "directory", nargs="?", default=None, help="Policy directory (default: the shipped pack)."
    )
    validate.add_argument(
        "--schema", default=None, help=f"Schema file (default: the {SCHEMA_GLOB})."
    )
    validate.add_argument(
        "--pattern",
        default=DEFAULT_POLICY_GLOB,
        help="Glob for policy files (default: %(default)s).",
    )
    validate.add_argument(
        "--no-format-check",
        dest="format_check",
        action="store_false",
        help="Skip the formatting comparison.",
    )
    validate.add_argument("--json", action="store_true", help="Emit the findings as JSON.")
    validate.add_argument(
        "--app",
        action="append",
        default=None,
        metavar="MODULE[:FACTORY]",
        help=(
            "Import this application and check that every argument a ceiling names, and "
            "every argument a budget sums, is one a protected callable accepts. Repeat for "
            "several modules. FACTORY, a function, is called with no arguments."
        ),
    )
    validate.add_argument(
        "--grants",
        default=None,
        metavar="DSN",
        help=(
            "With --app: read this grant store and check that every argument an active "
            "constraint grant names is one a protected callable accepts. The constraints' "
            "own values are never printed."
        ),
    )

    starter = policy_commands.add_parser(
        "starter",
        help="List, print or write a starter policy file to copy and edit.",
        description=(
            "A starter is a complete, commented Cedar file for something the shipped pack "
            "cannot decide on your behalf: who may administer grants, the ceilings on your "
            "own callables' arguments, and the budgets on your own actions. It is never "
            "loaded as policy. With no name, "
            "lists the starters; with a name, prints that starter; with --out, writes it. "
            "Copy it into your own reviewed policy directory and replace every name "
            "beginning REPLACE_ME."
        ),
    )
    starter.add_argument(
        "name", nargs="?", default=None, help="Which starter (default: list them)."
    )
    starter.add_argument(
        "--out",
        default=None,
        metavar="PATH",
        help="Write the starter here instead of printing it. A directory receives <name>.cedar.",
    )
    starter.add_argument(
        "--force", action="store_true", help="Overwrite PATH if it already exists."
    )

    grant = commands.add_parser(
        "grant",
        help="Confer a grant. Governed by the policy set and written to the audit log.",
        description=(
            "Confers a grant. The mutation is itself authorized against "
            f"{GRANT_ACTION} on {ADMIN_RESOURCE}, so a policy decides both who may "
            "administer grants and which grants they may make; the proposed role, subject, "
            "argument constraint and expiry are ordinary arguments and are filtered like any "
            "others."
        ),
    )
    grant.add_argument("principal", help="Who receives the grant, e.g. 'User::\"ana\"'.")
    target = grant.add_mutually_exclusive_group(required=True)
    target.add_argument("--role", default=None, help="Grant a role.")
    target.add_argument("--parent", default=None, help="Grant a parent edge, e.g. 'Team::\"eu\"'.")
    target.add_argument("--attribute", default=None, metavar="K=V", help="Grant an attribute.")
    target.add_argument(
        "--constraint",
        default=None,
        metavar="ARGUMENT=JSON",
        help=(
            "Grant a constraint on one argument of the action --action names. JSON is one "
            'object of constraint fields, e.g. limit={"maximum": 50, "default": 20}; '
            "ARGUMENT=@PATH reads the object from a UTF-8 file instead."
        ),
    )
    grant.add_argument(
        "--action",
        default=WILDCARD_ACTION,
        help="Action the grant applies to (default: %(default)s, meaning every action).",
    )
    grant.add_argument(
        "--app",
        action="append",
        default=None,
        metavar="MODULE[:FACTORY]",
        help=(
            "With --constraint: import this application and refuse the grant, before policy "
            "is asked and before anything is written, when no protected callable the action "
            "reaches accepts ARGUMENT. Repeat for several modules. FACTORY, a function, is "
            "called with no arguments. A grant of any other kind names no argument, so there "
            "is nothing to check and the application is not imported."
        ),
    )
    grant.add_argument(
        "--expires",
        default=None,
        help="When the grant stops applying: a date (2026-09-01, read as 00:00 UTC) or an "
        "ISO-8601 timestamp. A naive value is read as UTC.",
    )
    grant.add_argument("--reason", default=None, help="Why the grant is being made.")
    _add_admin_arguments(grant)

    revoke = commands.add_parser(
        "revoke",
        help="Withdraw a grant. Governed and logged exactly as conferring one is.",
        description=(
            f"Withdraws a grant. Authorized against {REVOKE_ACTION} on {ADMIN_RESOURCE} and "
            "recorded as a mutation in the audit log. Revocation marks the grant rather than "
            "deleting it, so 'who had what, when' survives."
        ),
    )
    revoke.add_argument("grant_id", metavar="GRANT_ID", help="The id `sentrykit grants` lists.")
    revoke.add_argument("--reason", default=None, help="Why the grant is being withdrawn.")
    _add_admin_arguments(revoke)

    grants = commands.add_parser(
        "grants",
        help="List a principal's grants.",
        description=(
            "Lists the grants a principal holds. Read-only, so it is not governed - it "
            "exists because `revoke` takes an id, and every column comes off the grant "
            "record's own audit rendering."
        ),
    )
    grants.add_argument("principal", help="Whose grants to list, e.g. 'User::\"ana\"'.")
    grants.add_argument("--store", required=True, metavar="DSN", help="Grant store DSN.")
    grants.add_argument(
        "--include-inactive", action="store_true", help="Include revoked and expired grants."
    )
    grants.add_argument("--json", action="store_true", help="Emit the listing as JSON.")

    report = commands.add_parser(
        "audit-report",
        help="Aggregate a window of the audit log into markdown.",
        description=(
            "Queries the audit sink for a period and aggregates it by outcome, action, "
            "principal, determining policy and obligation. --to is INCLUSIVE of the day it "
            "names: the window's upper bound is exclusive, so a bare date has one day added "
            "to it. A value carrying a time is used exactly."
        ),
    )
    report.add_argument(
        "--from",
        dest="start",
        required=True,
        metavar="DATE",
        help="Start of the window, inclusive: a date or an ISO-8601 timestamp.",
    )
    report.add_argument(
        "--to",
        dest="end",
        required=True,
        metavar="DATE",
        help="End of the window. A bare date INCLUDES that whole day; a timestamp is exact.",
    )
    report.add_argument("--out", default=None, metavar="PATH", help="Write here (default: stdout).")
    report.add_argument(
        "--sink",
        default=None,
        metavar="DSN",
        help="Audit sink DSN (default: SENTRYKIT_AUDIT_SINK).",
    )
    report.add_argument("--principal", default=None, help="Only this principal's records.")
    report.add_argument("--action", default=None, help="Only this action's records.")
    report.add_argument(
        "--top", type=int, default=20, help="How many refusals to list (default: %(default)s)."
    )
    report.add_argument("--title", default=None, help="Document title.")
    return parser


def _add_admin_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the wiring flags both admin commands share.

    Shared rather than repeated because the two commands are the same operation over
    different verbs, and a ``--store`` that meant something subtly different on one of them
    would be a trap.
    """
    parser.add_argument(
        "--as",
        dest="actor",
        default=None,
        metavar="ACTOR",
        help=f"Who is acting (default: ${ACTOR_ENV}). Refused when neither is set.",
    )
    parser.add_argument("--store", required=True, metavar="DSN", help="Grant store DSN.")
    # Required, with no default. The obvious default is the shipped pack, and the shipped
    # pack deliberately contains no permit for the admin actions -- so defaulting to it makes
    # every mutation refuse, and the operator reads a refusal about their entitlement when
    # the truth is that they never named a policy source. A usage error says what is actually
    # missing, at the only moment it is cheap to fix.
    parser.add_argument(
        "--policy",
        required=True,
        metavar="DSN",
        help=(
            "Policy source deciding the mutation, e.g. file://./policies. The shipped "
            f"pack:// contains no permit for {GRANT_ACTION} / {REVOKE_ACTION}; write one "
            "and name it here."
        ),
    )
    parser.add_argument(
        "--sink",
        default=None,
        metavar="DSN",
        help="Audit sink DSN (default: SENTRYKIT_AUDIT_SINK).",
    )
    parser.add_argument(
        "--counters",
        default=None,
        metavar="DSN",
        help=(
            "Counter store DSN, needed when the policies declare a budget "
            "(default: SENTRYKIT_COUNTER_STORE)."
        ),
    )
    parser.add_argument("--json", action="store_true", help="Emit the result as JSON.")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI.

    Args:
        argv: The arguments, defaulting to :data:`sys.argv` ``[1:]``.

    Returns:
        :data:`EXIT_OK` when everything asked for succeeded, :data:`EXIT_FAILED` when the
        command ran and reported a failure. A usage error exits ``2`` through argparse, and a
        :class:`~sentrykit.errors.ConfigurationError` is reported as a message on stderr
        rather than as a traceback — an operator mistyping a DSN has made a mistake, not
        found a bug.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    command: str = args.command
    try:
        if command == "policy":
            subcommand: str = args.policy_command
            if subcommand == "validate":
                if args.grants is not None and not args.app:
                    # A usage error, like any other missing flag, and said before anything is
                    # opened: the store's grants name arguments, and only an application says
                    # which arguments exist.
                    parser.error(
                        "--grants needs --app: a constraint grant is compared with the "
                        "parameters of the callables an application protects, and without "
                        "an application there is nothing to compare it with"
                    )
                return _validate_policies(args)
            if subcommand == "starter":
                return _policy_starter(args)
        if command == "grant":
            return _run_grant(args)
        if command == "revoke":
            return _run_revoke(args)
        if command == "grants":
            return _run_grants(args)
        if command == "audit-report":
            return _run_audit_report(args)
    except SentrykitError as exc:
        # Every failure an operator can cause -- a mistyped DSN, an unknown grant id, a sink
        # that will not open -- arrives here as a typed error and leaves as one line on
        # stderr. A traceback would suggest they had found a bug.
        print(f"sentrykit: {exc}", file=sys.stderr)
        return EXIT_FAILED
    # Unreachable: argparse rejects an unknown command before dispatch.
    raise ConfigurationError(f"unknown command {command!r}")  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover - exercised as a subprocess
    raise SystemExit(main())
