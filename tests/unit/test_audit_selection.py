"""Choosing what the audit trail carries, per action, without the log lying about it.

Three settings are under test: ``audit_scope`` (which decisions are written), ``audit_detail``
(how much a written record holds) and the count that admits what was left out. The matrix is
arranged so the claims in the audit docs can be read off the test names, and it opens with the
one that matters most to anybody already running a log: with the defaults, nothing about a
record or its hash has changed.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated

import pytest

from sentrykit.audit import (
    GENESIS_HASH,
    AuditTrail,
    AuthzAuditRecord,
    build_facts,
    verify_chain,
)
from sentrykit.cedar import CedarDecision, EntityRef
from sentrykit.config import Settings, configure, get_settings, override_action
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Invocation, Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import (
    ArgumentRejected,
    AuditUnavailable,
    AuthzDenied,
    ConfigurationError,
    DefaultUnavailable,
    NoValidArguments,
    SentrykitError,
    SignatureDefaultRejected,
    ValidationFailed,
)
from sentrykit.masking import Masker, Sensitive
from sentrykit.stores.base import AuditWindow, PolicyBundle
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.memory import InMemoryAuditSink

ACT = EntityRef("Action", "desk.act")
WATCHED = EntityRef("Action", "desk.watched")
LOOKUP = EntityRef("Action", "desk.lookup")
CLOSED = EntityRef("Action", "desk.closed")

POLICIES = """
@id("anyone-may-act")
permit (principal, action == Action::"desk.act", resource);

@id("watched")
@obligations("notify:secops")
permit (principal, action == Action::"desk.watched", resource);

@id("lookup-masked")
@obligations("redact:note")
permit (principal, action == Action::"desk.lookup", resource);
"""
"""One plain permit, one that somebody attached an obligation to, one whose obligation masks
an argument, and nothing at all for ``desk.closed`` — a default deny."""

BROKEN_BESIDE_A_PERMIT = """
@id("anyone-may-act")
permit (principal, action, resource);

@id("reads-a-missing-attribute")
forbid (principal, action, resource) when { principal.clearance > 3 };
"""
"""The forbid fails to evaluate for every principal here: none of them has ``clearance``."""

SECRET_ACCOUNT = "ACCT-4417-9930"
SECRET_NOTE = "call-back-on-555-0199"

ALICE = Principal(id="alice")
NARROWED = Principal(
    id="nia",
    constraints={
        "desk.act": ConstraintSet(arguments={"n": ArgumentConstraint(allow=(1, 2), default=1)})
    },
)
"""Proposing ``n=9`` beside another argument is narrowed to the default, and the call runs."""


def act(n: int = 0, q: str = "") -> dict[str, object]:
    return {"n": n}


def need(region: str) -> dict[str, object]:
    return {"region": region}


def big(n: int = 10, q: str = "") -> dict[str, object]:
    return {"n": n}


def lookup(account: Annotated[str, Sensitive("redact")], note: str = "") -> dict[str, object]:
    return {}


SPEC = ArgumentSpec.from_callable(act)


class DownSink:
    """A sink that refuses every record, and remembers how often it was asked."""

    name = "down"

    def __init__(self) -> None:
        self.attempts = 0

    def write(self, record: AuthzAuditRecord) -> None:
        self.attempts += 1
        raise AuditUnavailable(self.name, "disk full")

    def query(self, window: AuditWindow) -> Iterator[AuthzAuditRecord]:
        return iter(())


def _governor(
    sink: object,
    *,
    policies: str = POLICIES,
    **settings: object,
) -> Governor:
    bundle = PolicyBundle.from_text(policies)
    base = Settings(**settings)  # type: ignore[arg-type]
    return Governor(
        bundle.engine(),
        base,
        bundle=bundle,
        audit=AuditTrail(
            sink,  # type: ignore[arg-type]
            masker=Masker.from_settings(base),
            bundle=bundle,
        ),
    )


def _allow(governor: Governor, n: int = 1, *, action: EntityRef = ACT, who: Principal = ALICE):
    return governor.plan(SPEC, principal=who, action=action, proposed={"n": n})


def _deny(governor: Governor) -> None:
    with pytest.raises(AuthzDenied):
        governor.plan(SPEC, principal=ALICE, action=CLOSED, proposed={"n": 1})


def _json(record: AuthzAuditRecord) -> str:
    return json.dumps(record.model_dump(mode="json"))


# --- the defaults change nothing ---------------------------------------------------------

RELEASED_PAYLOAD_KEYS = frozenset(
    {
        "record_id",
        "sequence",
        "timestamp",
        "invocation_id",
        "kind",
        "principal",
        "action",
        "resource",
        "callable_name",
        "channel",
        "environment",
        "decision",
        "outcome",
        "reason",
        "proposed",
        "processed",
        "rejected",
        "defaults_applied",
        "obligations",
        "determining_policies",
        "provenance",
        "policy_set_hash",
        "engine_errors",
        "masked",
        "grant",
        "prev_hash",
    }
)
"""What a record with nothing to admit hashed before these settings existed."""

RELEASED_LINE_KEYS = RELEASED_PAYLOAD_KEYS | {
    "record_hash",
    "signature_defaults",
    "dropped_since_last_write",
}
"""What the JSONL sink wrote for the same record: every field of the model, set or not."""

RELEASED_SNAPSHOT_KEYS = frozenset(
    {"uid", "type", "id", "roles", "parents", "attributes", "constraints"}
)


def test_the_defaults_are_every_decision_in_full_and_no_record_for_a_missing_principal() -> None:
    settings = Settings()

    assert settings.audit_scope == "all"
    assert settings.audit_detail == "full"
    assert settings.audit_unauthenticated is False


def test_a_default_record_hashes_exactly_the_keys_it_hashed_before() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink)

    _allow(governor)
    _deny(governor)

    for record in sink.records:
        assert set(record.payload()) == RELEASED_PAYLOAD_KEYS
        assert set(record.payload()["principal"]) == RELEASED_SNAPSHOT_KEYS  # type: ignore[arg-type]
        assert record.detail == "full"
        assert record.skipped_since_last_write == 0


def test_a_default_record_is_written_to_a_jsonl_log_with_exactly_the_keys_it_had(
    tmp_path: Path,
) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        governor = _governor(sink)
        _allow(governor)
        _deny(governor)

    lines = path.read_text(encoding="utf-8").splitlines()

    assert len(lines) == 2
    for line in lines:
        keys = list(json.loads(line))
        assert set(keys) == RELEASED_LINE_KEYS
        # In the order they were always written, with nothing new between them.
        assert keys[:5] == ["record_id", "sequence", "timestamp", "invocation_id", "kind"]
        assert keys[5] == "principal"
        assert keys[-3:] == ["dropped_since_last_write", "prev_hash", "record_hash"]


def test_a_record_written_before_these_settings_existed_still_verifies() -> None:
    # Built and hashed by hand, the way the released version did it: a payload with none of
    # the new keys, sorted, compact, UTF-8, through SHA-256.
    payload: dict[str, object] = {
        "record_id": "rec-0001",
        "sequence": 0,
        "timestamp": "2026-08-18T12:00:00Z",
        "invocation_id": "inv-0001",
        "kind": "decision",
        "principal": {
            "uid": 'User::"alice"',
            "type": "User",
            "id": "alice",
            "roles": ["support"],
            "parents": [],
            "attributes": {"team": "emea"},
            "constraints": {},
        },
        "action": 'Action::"tool.search_orders"',
        "resource": 'Tool::"orders"',
        "callable_name": "desk.search_orders",
        "channel": "http",
        "environment": {"request_id": "r-1"},
        "decision": "allow",
        "outcome": "allowed",
        "reason": None,
        "proposed": {"region": "eu"},
        "processed": {"region": "eu"},
        "rejected": [],
        "defaults_applied": {},
        "obligations": [],
        "determining_policies": ["support-may-search"],
        "provenance": [],
        "policy_set_hash": "ab" * 32,
        "engine_errors": [],
        "masked": {},
        "grant": None,
        "prev_hash": GENESIS_HASH,
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    line = json.dumps({**payload, "record_hash": digest})

    record = AuthzAuditRecord.model_validate_json(line)

    assert record.verify() is True
    assert verify_chain([record], whole=True).ok is True


# --- audit_scope="exceptions" ------------------------------------------------------------


def test_a_clean_allow_is_not_written_under_exceptions() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_scope="exceptions")

    plan = _allow(governor)

    assert plan.allowed is True
    assert sink.records == ()


def test_a_narrowed_allow_is_written_under_exceptions() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_scope="exceptions")

    plan = governor.plan(SPEC, principal=NARROWED, action=ACT, proposed={"n": 9, "q": "x"})

    assert plan.processed["n"] == 1
    (record,) = sink.records
    assert record.outcome == "allowed"
    assert [item.name for item in record.rejected] == ["n"]


def test_an_allow_whose_policy_attached_an_obligation_is_written_under_exceptions() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_scope="exceptions")

    _allow(governor, action=WATCHED)

    (record,) = sink.records
    assert record.outcome == "allowed"
    assert record.obligations == ("notify:secops",)
    assert record.rejected == ()


def test_an_allow_beside_an_engine_error_is_written_under_exceptions() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(
        sink, policies=BROKEN_BESIDE_A_PERMIT, audit_scope="exceptions", fail_mode="open"
    )

    plan = _allow(governor)

    assert plan.allowed is True
    (record,) = sink.records
    assert record.outcome == "allowed"
    assert record.engine_errors


REFUSALS = {
    "denied": (act, ALICE, CLOSED, {"n": 1}, {}, AuthzDenied),
    "no-valid-arguments": (
        act,
        Principal(
            id="ned",
            constraints={
                "desk.act": ConstraintSet(arguments={"n": ArgumentConstraint(allow=(1,))})
            },
        ),
        ACT,
        {"n": 5},
        {},
        NoValidArguments,
    ),
    "arguments-rejected": (
        act,
        NARROWED,
        ACT,
        {"n": 9, "q": "x"},
        {"arg_handling": "strict"},
        ArgumentRejected,
    ),
    "default-unavailable": (need, ALICE, ACT, {}, {}, DefaultUnavailable),
    "signature-default-rejected": (
        big,
        Principal(
            id="sid",
            constraints={"desk.act": ConstraintSet(arguments={"n": ArgumentConstraint(maximum=5)})},
        ),
        ACT,
        {"q": "x"},
        {},
        SignatureDefaultRejected,
    ),
    "validation-failed": (act, ALICE, ACT, {"n": "not-a-number"}, {}, ValidationFailed),
}


@pytest.mark.parametrize("outcome", sorted(REFUSALS))
def test_every_kind_of_refusal_is_written_under_exceptions(outcome: str) -> None:
    fn, principal, action, proposed, extra, error = REFUSALS[outcome]
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_scope="exceptions", **extra)

    with pytest.raises(error):
        governor.plan(
            ArgumentSpec.from_callable(fn), principal=principal, action=action, proposed=proposed
        )

    (record,) = sink.records
    assert record.decision == "deny"
    assert record.outcome == outcome


def test_a_refusal_because_the_engine_failed_is_written_under_exceptions() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, policies=BROKEN_BESIDE_A_PERMIT, audit_scope="exceptions")

    with pytest.raises(AuthzDenied):
        _allow(governor)

    (record,) = sink.records
    assert record.outcome == "engine-error"


def test_the_next_record_written_says_how_many_decisions_were_skipped() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_scope="exceptions")

    for n in range(3):
        _allow(governor, n)
    _deny(governor)
    _deny(governor)

    first, second = sink.records
    assert first.skipped_since_last_write == 3
    assert first.payload()["skipped_since_last_write"] == 3
    assert second.skipped_since_last_write == 0
    assert "skipped_since_last_write" not in second.payload()


def test_a_log_with_skips_in_between_verifies_end_to_end(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        governor = _governor(sink, audit_scope="exceptions")
        _deny(governor)
        for n in range(4):
            _allow(governor, n)
        _deny(governor)
        _allow(governor)
        _allow(governor, action=WATCHED)

    with JsonlAuditSink(path) as sink:
        records = list(sink.query(AuditWindow()))
        verdict = sink.verify()

    assert verdict.ok is True
    assert verify_chain(records, whole=True).ok is True
    assert [record.sequence for record in records] == [0, 1, 2]
    assert [record.skipped_since_last_write for record in records] == [0, 4, 1]


@pytest.mark.parametrize("forged", [0, 1, 400, None])
def test_tampering_with_the_skipped_count_is_detected(tmp_path: Path, forged: int | None) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        governor = _governor(sink, audit_scope="exceptions")
        _deny(governor)
        for n in range(4):
            _allow(governor, n)
        _deny(governor)

    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    record = json.loads(lines[1])
    assert record["skipped_since_last_write"] == 4
    if forged is None:
        del record["skipped_since_last_write"]
    else:
        record["skipped_since_last_write"] = forged
    lines[1] = json.dumps(record, separators=(",", ":")) + "\n"
    path.write_text("".join(lines), encoding="utf-8", newline="")

    with JsonlAuditSink(path) as sink:
        verdict = sink.verify()

    assert verdict.ok is False
    assert verdict.broken_at == 1


def test_a_count_forged_onto_a_record_that_admitted_nothing_is_detected() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink)
    _allow(governor)
    (record,) = sink.records

    forged = record.model_copy(update={"skipped_since_last_write": 7})

    assert record.verify() is True
    assert forged.verify() is False


# --- audit_scope="none" ------------------------------------------------------------------


def test_nothing_is_written_under_none_refusals_included_and_all_of_it_is_counted() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink)
    override_action("desk.act", audit_scope="none")
    override_action("desk.closed", audit_scope="none")

    _allow(governor)
    governor.plan(SPEC, principal=NARROWED, action=ACT, proposed={"n": 9, "q": "x"})
    _deny(governor)
    assert sink.records == ()

    _allow(governor, action=WATCHED)

    (record,) = sink.records
    assert record.action == str(WATCHED)
    assert record.skipped_since_last_write == 3


# --- settings plumbing -------------------------------------------------------------------


def test_a_per_action_override_applies_to_that_action_and_no_other() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink)
    override_action("desk.act", audit_scope="exceptions", audit_detail="compact")

    _allow(governor)
    _allow(governor, action=WATCHED)
    governor.plan(SPEC, principal=NARROWED, action=ACT, proposed={"n": 9, "q": "x"})

    watched, narrowed = sink.records
    assert watched.action == str(WATCHED)
    assert watched.detail == "full"
    assert watched.skipped_since_last_write == 1
    assert narrowed.action == str(ACT)
    assert narrowed.detail == "compact"


def test_the_audit_settings_are_read_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_SCOPE", "exceptions")
    monkeypatch.setenv("SENTRYKIT_AUDIT_DETAIL", "compact")
    monkeypatch.setenv("SENTRYKIT_AUDIT_UNAUTHENTICATED", "true")

    settings = get_settings()

    assert settings.audit_scope == "exceptions"
    assert settings.audit_detail == "compact"
    assert settings.audit_unauthenticated is True


def test_a_scope_set_in_the_environment_decides_what_a_governor_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_SCOPE", "exceptions")
    sink = InMemoryAuditSink()
    governor = _governor(sink)

    _allow(governor)
    _deny(governor)

    (record,) = sink.records
    assert record.outcome == "denied"
    assert record.skipped_since_last_write == 1


def test_a_misspelled_scope_in_the_environment_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTRYKIT_AUDIT_SCOPE", "Exceptions")

    with pytest.raises(ConfigurationError, match="audit_scope"):
        get_settings()


@pytest.mark.parametrize(
    "override",
    [
        {"audit_scope": "exception"},
        {"audit_scope": "off"},
        {"audit_scop": "exceptions"},
        {"audit_detail": "compat"},
        {"audit_details": "compact"},
        {"audit_unauthenticated": "sometimes"},
    ],
)
def test_a_misspelled_audit_setting_is_refused_when_it_is_registered(
    override: dict[str, object],
) -> None:
    with pytest.raises(ConfigurationError):
        override_action("desk.act", **override)  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        configure(**override)  # type: ignore[arg-type]


def test_a_refused_override_leaves_the_action_fully_audited() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink)
    with pytest.raises(ConfigurationError):
        override_action("desk.act", audit_scope="nun")  # type: ignore[arg-type]

    _allow(governor)

    assert len(sink.records) == 1


def test_the_override_the_audit_docs_show_is_accepted_and_applies() -> None:
    import sentrykit

    sentrykit.override_action("orders.search", audit_scope="exceptions", audit_detail="compact")
    sentrykit.configure(audit_unauthenticated=True)

    effective = sentrykit.settings_for('Action::"orders.search"')
    assert (effective.audit_scope, effective.audit_detail) == ("exceptions", "compact")
    assert effective.audit_unauthenticated is True
    assert sentrykit.settings_for("orders.read").audit_scope == "all"


# --- mutations ---------------------------------------------------------------------------


@pytest.mark.parametrize("scope", ["exceptions", "none"])
def test_an_admin_mutation_is_written_whatever_the_scope(scope: str) -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_scope=scope, audit_detail="compact")
    trail = governor.audit
    assert trail is not None

    _allow(governor)
    _allow(governor)
    trail.record_mutation({"id": "g-1"}, actor=Principal(id="ada"), outcome="granted")
    trail.record_mutation({"id": "g-2"}, actor=Principal(id="ada"), outcome="revoked")

    granted, revoked = sink.records
    assert (granted.kind, granted.outcome) == ("mutation", "granted")
    assert granted.skipped_since_last_write == 2
    assert granted.detail == "full"
    assert (revoked.kind, revoked.outcome) == ("mutation", "revoked")
    assert revoked.skipped_since_last_write == 0
    assert verify_chain(sink.records, whole=True).ok is True


# --- audit_detail="compact" --------------------------------------------------------------

RICH = Principal(
    id="rita",
    roles=("support",),
    parents=(EntityRef("Team", "emea"),),
    attributes={"clearance": "high"},
    constraints={
        "desk.act": ConstraintSet(arguments={"n": ArgumentConstraint(allow=(1, 2), default=1)})
    },
)


def test_a_compact_record_drops_the_snapshot_the_proposal_and_the_provenance() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_detail="compact")

    governor.plan(
        SPEC,
        principal=RICH,
        action=ACT,
        proposed={"n": 9, "q": "x"},
        environment={"shift": "night"},
    )

    (record,) = sink.records
    assert record.principal.model_dump() == {
        "uid": 'User::"rita"',
        "type": "User",
        "id": "rita",
        "roles": (),
        "parents": (),
        "attributes": {},
        "constraints": {},
    }
    assert record.proposed == {}
    assert record.provenance == ()


def test_a_compact_record_keeps_what_was_decided_and_which_policy_decided_it() -> None:
    sink = InMemoryAuditSink()
    full_sink = InMemoryAuditSink()
    proposed = {"n": 9, "q": "x"}
    environment = {"shift": "night"}

    _governor(sink, audit_detail="compact").plan(
        SPEC, principal=RICH, action=ACT, proposed=proposed, environment=environment
    )
    _governor(full_sink).plan(
        SPEC, principal=RICH, action=ACT, proposed=proposed, environment=environment
    )

    (record,) = sink.records
    (full,) = full_sink.records
    assert full.provenance != ()
    assert full.proposed == proposed
    for kept in (
        "kind",
        "action",
        "resource",
        "callable_name",
        "channel",
        "decision",
        "outcome",
        "reason",
        "processed",
        "rejected",
        "defaults_applied",
        "signature_defaults",
        "obligations",
        "determining_policies",
        "policy_set_hash",
        "engine_errors",
        "masked",
    ):
        assert getattr(record, kept) == getattr(full, kept), kept
    assert record.environment["shift"] == "night"
    assert record.processed == {"n": 1, "q": "x"}
    assert record.determining_policies == ("anyone-may-act",)
    assert record.policy_set_hash


def test_a_compact_record_says_it_is_compact_and_the_hash_covers_it() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_detail="compact")

    _allow(governor)

    (record,) = sink.records
    assert record.detail == "compact"
    assert record.payload()["detail"] == "compact"
    assert record.verify() is True
    assert record.model_copy(update={"detail": "full"}).verify() is False


def test_a_compact_refusal_keeps_the_reason_and_the_rejections() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_detail="compact")

    with pytest.raises(NoValidArguments):
        governor.plan(SPEC, principal=RICH, action=ACT, proposed={"n": 9})

    (record,) = sink.records
    assert record.detail == "compact"
    assert record.outcome == "no-valid-arguments"
    assert record.reason
    assert [item.name for item in record.rejected] == ["n"]
    assert record.proposed == {}


@pytest.mark.parametrize("detail", ["full", "compact"])
def test_masking_holds_in_a_record_of_either_detail(detail: str) -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_detail=detail)

    governor.plan(
        ArgumentSpec.from_callable(lookup),
        principal=ALICE,
        action=LOOKUP,
        proposed={"account": SECRET_ACCOUNT, "note": SECRET_NOTE},
    )

    (record,) = sink.records
    written = _json(record)
    assert SECRET_ACCOUNT not in written
    assert SECRET_NOTE not in written
    assert record.detail == detail
    assert record.processed == {"account": "[redacted]", "note": "[redacted]"}
    assert record.masked == {"account": "redact", "note": "redact"}


def test_a_compact_refusal_masks_the_value_it_rejected() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_detail="compact")
    principal = Principal(
        id="alice",
        attributes={"account": SECRET_ACCOUNT},
        constraints={
            "desk.lookup": ConstraintSet(
                arguments={"account": ArgumentConstraint(allow=("ACCT-PERMITTED",))}
            )
        },
    )

    with pytest.raises(NoValidArguments):
        governor.plan(
            ArgumentSpec.from_callable(lookup),
            principal=principal,
            action=LOOKUP,
            proposed={"account": SECRET_ACCOUNT},
        )

    (record,) = sink.records
    written = _json(record)
    assert [item.name for item in record.rejected] == ["account"]
    assert record.rejected[0].value == "[redacted]"
    assert SECRET_ACCOUNT not in written
    assert "ACCT-PERMITTED" not in written


def test_compact_and_full_records_interleave_in_one_verifying_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    override_action("desk.act", audit_detail="compact")
    with JsonlAuditSink(path) as sink:
        governor = _governor(sink)
        for n in range(3):
            _allow(governor, n)
            _allow(governor, n, action=WATCHED)
        _deny(governor)

    with JsonlAuditSink(path) as sink:
        records = list(sink.query(AuditWindow()))
        verdict = sink.verify()

    assert verdict.ok is True
    assert [record.detail for record in records] == ["compact", "full"] * 3 + ["full"]
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [line.get("detail") for line in lines] == ["compact", None] * 3 + [None]


# --- a skipped decision never touches the sink -------------------------------------------


def test_a_clean_allow_proceeds_under_exceptions_while_the_sink_is_down() -> None:
    sink = DownSink()
    governor = _governor(sink, audit_scope="exceptions")

    plan = _allow(governor)

    assert plan.allowed is True
    assert sink.attempts == 0


def test_the_same_call_is_refused_under_all_while_the_sink_is_down() -> None:
    sink = DownSink()
    governor = _governor(sink)

    with pytest.raises(AuditUnavailable):
        _allow(governor)

    assert sink.attempts == 1


def test_a_call_that_is_not_a_clean_allow_is_still_refused_while_the_sink_is_down() -> None:
    sink = DownSink()
    governor = _governor(sink, audit_scope="exceptions")

    with pytest.raises(AuditUnavailable):
        _allow(governor, action=WATCHED)

    assert sink.attempts == 1


def test_a_count_whose_carrying_write_failed_is_carried_by_the_next_one_that_lands() -> None:
    class Flaky(InMemoryAuditSink):
        down = False

        def write(self, record: AuthzAuditRecord) -> None:
            if self.down:
                raise AuditUnavailable(self.name, "disk full")
            super().write(record)

    sink = Flaky()
    governor = _governor(sink, audit_scope="exceptions")

    _allow(governor)
    _allow(governor)
    sink.down = True
    _deny(governor)  # would have carried the two; the sink refuses it
    _allow(governor)
    sink.down = False
    _deny(governor)

    (record,) = sink.records
    assert record.skipped_since_last_write == 3
    assert record.dropped_since_last_write == 1
    assert verify_chain(sink.records, whole=True).ok is True


def keyed(account: Annotated[str, Sensitive()] = "") -> dict[str, object]:
    return {}


@pytest.mark.parametrize("scope", ["exceptions", "none"])
def test_a_record_that_is_left_out_is_never_built_so_a_missing_masking_key_cannot_refuse_it(
    scope: str,
) -> None:
    # ``Sensitive()`` resolves to ``hmac``, and no key is configured.
    spec = ArgumentSpec.from_callable(keyed)
    proposed = {"account": SECRET_ACCOUNT}
    written, left_out = InMemoryAuditSink(), InMemoryAuditSink()

    with pytest.raises(ConfigurationError):
        _governor(written).plan(spec, principal=ALICE, action=ACT, proposed=proposed)
    plan = _governor(left_out, audit_scope=scope).plan(
        spec, principal=ALICE, action=ACT, proposed=proposed
    )

    assert plan.allowed is True
    assert written.records == ()
    assert left_out.records == ()


# --- what is not a decision about a call is not a skipped one ----------------------------


def test_an_explanation_and_an_unrecorded_probe_are_not_counted_as_skipped() -> None:
    sink = InMemoryAuditSink()
    governor = _governor(sink, audit_scope="exceptions")

    for _ in range(3):
        governor.explain(SPEC, principal=ALICE, action=ACT, proposed={"n": 1})
        governor.plan(SPEC, principal=ALICE, action=ACT, proposed={"n": 1}, record=False)
    _deny(governor)

    (record,) = sink.records
    assert record.skipped_since_last_write == 0


def test_a_governor_with_no_sink_counts_nothing_and_writes_nothing() -> None:
    bundle = PolicyBundle.from_text(POLICIES)
    trail = AuditTrail(None)
    governor = Governor(
        bundle.engine(), Settings(audit_scope="exceptions"), bundle=bundle, audit=trail
    )

    assert _allow(governor).allowed is True
    assert trail.enabled is False


# --- the trail decides, from the facts alone ---------------------------------------------


def _facts(**overrides: object):
    invocation = Invocation(
        id="inv-1",
        principal=ALICE,
        action=ACT,
        resource=EntityRef("Resource", "desk.act"),
        proposed={"n": 1},
    )
    decision = CedarDecision(allowed=True, decision="allow", correlation_id="inv-1")
    fields: dict[str, object] = {
        "invocation": invocation,
        "decision": decision,
        "outcome": "allowed",
        "allowed": True,
        "processed": {"n": 1},
    }
    fields.update(overrides)
    return build_facts(**fields)  # type: ignore[arg-type]


def test_facts_built_without_a_scope_are_written_in_full() -> None:
    sink = InMemoryAuditSink()
    trail = AuditTrail(sink, masker=Masker(default="redact"))

    written = trail.record(_facts())

    assert written is not None
    assert sink.records == (written,)
    assert written.detail == "full"


def test_the_trail_returns_nothing_for_a_decision_it_skipped() -> None:
    sink = InMemoryAuditSink()
    trail = AuditTrail(sink, masker=Masker(default="redact"))

    assert trail.record(_facts(scope="exceptions")) is None
    assert trail.record(_facts(scope="none")) is None
    written = trail.record(_facts(scope="exceptions", obligations=("notify:secops",)))

    assert written is not None
    assert written.skipped_since_last_write == 2


# --- threads -----------------------------------------------------------------------------


def test_threads_skipping_and_writing_leave_a_chain_whose_counts_add_up(tmp_path: Path) -> None:
    threads, rounds, every = 8, 60, 5
    path = tmp_path / "audit.jsonl"
    failures: list[BaseException] = []

    with JsonlAuditSink(path) as sink:
        governor = _governor(sink, audit_scope="exceptions")
        start = threading.Barrier(threads)

        def work() -> None:
            try:
                start.wait()
                for n in range(rounds):
                    _allow(governor, n)
                    if n % every == 0:
                        _deny(governor)
            except BaseException as exc:  # reported by the assertion below
                failures.append(exc)

        pool = [threading.Thread(target=work) for _ in range(threads)]
        for thread in pool:
            thread.start()
        for thread in pool:
            thread.join()
        # Ends on a written record, so no count is left waiting for one to carry it.
        _deny(governor)

    with JsonlAuditSink(path) as sink:
        records = list(sink.query(AuditWindow()))
        verdict = sink.verify()

    assert failures == []
    assert verdict.ok is True
    assert len(records) == threads * (rounds // every) + 1
    assert sum(record.skipped_since_last_write for record in records) == threads * rounds
    assert all(isinstance(record, AuthzAuditRecord) for record in records)


def test_a_refusal_is_a_sentrykit_error_under_every_scope() -> None:
    # The scope decides what is written, never what is decided.
    for scope in ("all", "exceptions", "none"):
        governor = _governor(InMemoryAuditSink(), audit_scope=scope)
        with pytest.raises(SentrykitError):
            governor.plan(SPEC, principal=ALICE, action=CLOSED, proposed={"n": 1})
        assert _allow(governor).processed == {"n": 1}
