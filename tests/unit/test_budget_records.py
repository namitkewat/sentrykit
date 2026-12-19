"""What the audit record says about a budget, and what it says when there is none.

Two properties pull against each other here and both have to hold.

A deployment whose policies declare no budget writes exactly the record it always wrote: no
new key in the line a sink keeps, none in the payload the hash covers, and a log written
before the field existed still verifies. The line pinned below was written by a sentrykit
that had never heard of budgets, and its hash is checked as it stands.

A deployment that does declare one gets the spending on the record: what was charged, what
the window held afterwards, the limit and the window. And because the field is inside the
hash whenever it is set, adding it to a record, changing it or stripping it is as visible as
any other edit.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import pytest

from sentrykit.audit import AuthzAuditRecord, verify_chain
from sentrykit.cedar import Entity, EntityRef
from sentrykit.config import configure
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.engine import install
from sentrykit.errors import ArgumentRejected, AuthzDenied, BudgetExceeded
from sentrykit.masking import REDACTED, Sensitive
from sentrykit.stores.base import AuditWindow
from sentrykit.stores.jsonl import JsonlAuditSink
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryCounterStore

NOON = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
WINDOW_START = str(int(datetime(2026, 12, 19, tzinfo=UTC).timestamp()))

WRITTEN_BEFORE_BUDGETS = (
    '{"record_id":"rec-0001","sequence":0,"timestamp":"2026-08-18T12:00:00Z",'
    '"invocation_id":"inv-0001","kind":"decision","principal":{"uid":"User::\\"alice\\"",'
    '"type":"User","id":"alice","roles":["support"],"parents":[],"attributes":{},'
    '"constraints":{}},"action":"Action::\\"refunds.issue\\"",'
    '"resource":"Resource::\\"refunds.issue\\"","callable_name":"app.issue_refund",'
    '"channel":"internal","environment":{},"decision":"allow","outcome":"allowed",'
    '"reason":null,"proposed":{"amount":120},"processed":{"amount":120},"rejected":[],'
    '"defaults_applied":{},"signature_defaults":[],"obligations":[],'
    '"determining_policies":["refunds-daily"],"provenance":[],'
    '"policy_set_hash":"abababababababababababababababababababababababababababababababab",'
    '"engine_errors":[],"masked":{},"grant":null,"dropped_since_last_write":0,'
    '"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000",'
    '"record_hash":"4ef3369c08af20819c4b3a0f0d36464c3c66c7ee85a17a745975741362c69da6"}'
)
"""One audit line exactly as a sentrykit with no ``budgets`` field wrote it, hash included."""

PLAIN = """
@id("support-may-refund")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);
"""

METERED = """
@id("refunds-daily")
@budget("{\\"limit\\": 500, \\"per\\": \\"day\\", \\"of\\": \\"amount\\"}")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);

@id("search-rate")
@budget("{\\"limit\\": 2, \\"per\\": \\"minute\\", \\"scope\\": \\"everyone\\"}")
permit (principal, action == Action::"orders.search", resource);
"""

ENTITIES = [Entity(EntityRef("Role", "support"))]
ALICE = Principal(id="alice", roles=("support",))


@protect(action="refunds.issue")
def issue_refund(amount: int, order_id: str = "o-1") -> dict[str, object]:
    return {"amount": amount}


@protect(action="refunds.issue")
def discreet_refund(amount: Annotated[int, Sensitive()]) -> dict[str, object]:
    return {"ok": True}


@protect(action="orders.search")
def search_orders(query: str = "") -> dict[str, object]:
    return {"query": query}


@pytest.fixture
def sink() -> InMemoryAuditSink:
    return InMemoryAuditSink()


def said(record: AuthzAuditRecord) -> str:
    """Everything a record says about the call, as text to search.

    Not the whole record: its ids and hashes are random hexadecimal, and a three-digit amount
    turns up in one of those by chance often enough to fail a test that is about something
    else.
    """
    return json.dumps(
        record.model_dump(
            mode="json",
            include={
                "budgets",
                "proposed",
                "processed",
                "rejected",
                "defaults_applied",
                "reason",
                "environment",
                "engine_errors",
            },
        )
    )


# --- nothing declared, nothing new --------------------------------------------------------


@pytest.mark.unit
def test_a_line_written_before_budgets_existed_still_verifies() -> None:
    record = AuthzAuditRecord.model_validate_json(WRITTEN_BEFORE_BUDGETS)

    assert record.verify()
    assert record.budgets == ()
    assert verify_chain([record], whole=True).ok
    # And it is written back out as the bytes it was read from.
    assert record.model_dump_json() == WRITTEN_BEFORE_BUDGETS


@pytest.mark.unit
def test_a_log_with_no_budget_has_no_new_key(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as log:
        install(PLAIN, entities=ENTITIES, audit_sink=log)
        with establish(ALICE, now=NOON):
            issue_refund(amount=5)
        with establish(Principal(id="mallory"), now=NOON), pytest.raises(AuthzDenied):
            issue_refund(amount=5)
        records = list(log.query(AuditWindow()))
        assert log.verify().ok

    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    assert len(lines) == 2
    for line, record in zip(lines, records, strict=True):
        assert "budgets" not in line
        assert "budgets" not in record.payload()
        assert "budgets" not in record.model_dump(mode="json")
        # The keys either side of where the field sits are still neighbours.
        assert list(line)[list(line).index("engine_errors") + 1] == "masked"


@pytest.mark.unit
def test_a_budget_declared_for_another_action_adds_nothing_to_this_ones_record(
    sink: InMemoryAuditSink,
) -> None:
    unmetered = (
        METERED + '@id("reads")\npermit (principal, action == Action::"orders.read", resource);'
    )
    install(unmetered, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    @protect(action="orders.read")
    def read_order() -> dict[str, object]:
        return {}

    with establish(ALICE, now=NOON):
        read_order()

    assert "budgets" not in sink.records[0].payload()


# --- the record of a charge ---------------------------------------------------------------


@pytest.mark.unit
def test_an_allowed_call_records_what_was_charged_and_what_the_window_then_held(
    sink: InMemoryAuditSink,
) -> None:
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        issue_refund(amount=120)
        issue_refund(amount=260)

    first, second = sink.records
    assert first.outcome == second.outcome == "allowed"
    assert first.budgets == (
        {
            "policy": "refunds-daily",
            "status": "charged",
            "limit": "500",
            "window": "86400",
            "window_start": WINDOW_START,
            "scope": "principal",
            "of": "amount",
            "charged": "120",
            "used": "120",
        },
    )
    assert second.budgets[0]["charged"] == "260"
    assert second.budgets[0]["used"] == "380"
    assert all(isinstance(value, str) for value in second.budgets[0].values())


@pytest.mark.unit
def test_a_budget_that_counts_calls_records_a_charge_of_one_and_no_argument(
    sink: InMemoryAuditSink,
) -> None:
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        search_orders(query="secret project")

    (budget,) = sink.records[0].budgets
    assert budget["charged"] == "1"
    assert budget["scope"] == "everyone"
    assert "of" not in budget
    assert "secret project" not in json.dumps(sink.records[0].budgets)


@pytest.mark.unit
def test_a_refusal_records_the_budget_with_no_room_and_nothing_charged(
    sink: InMemoryAuditSink,
) -> None:
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        issue_refund(amount=500)
        with pytest.raises(BudgetExceeded):
            issue_refund(amount=7)

    refusal = sink.records[-1]
    assert (refusal.decision, refusal.outcome) == ("deny", "budget-exceeded")
    assert refusal.determining_policies == ("refunds-daily",)
    assert refusal.budgets == (
        {
            "policy": "refunds-daily",
            "status": "exhausted",
            "limit": "500",
            "window": "86400",
            "window_start": WINDOW_START,
            "scope": "principal",
            "of": "amount",
            "used": "500",
        },
    )
    assert refusal.reason is not None and "resets in 43200 second(s)" in refusal.reason
    # The amount that was refused is the proposal, and it is recorded there.
    assert refusal.proposed == {"amount": 7}


@pytest.mark.unit
def test_a_refusal_for_some_other_reason_records_no_budget(sink: InMemoryAuditSink) -> None:
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON), pytest.raises(ArgumentRejected):
        issue_refund(amount=-5)

    assert sink.records[-1].outcome == "arguments-rejected"
    assert sink.records[-1].budgets == ()


@pytest.mark.unit
def test_a_compact_record_still_holds_its_budgets(sink: InMemoryAuditSink) -> None:
    configure(audit_detail="compact")
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        issue_refund(amount=120)

    assert sink.records[0].detail == "compact"
    assert sink.records[0].budgets[0]["charged"] == "120"


@pytest.mark.unit
def test_a_clean_charged_call_is_left_out_where_only_exceptions_are_written(
    sink: InMemoryAuditSink,
) -> None:
    configure(audit_scope="exceptions")
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        issue_refund(amount=500)
        with pytest.raises(BudgetExceeded):
            issue_refund(amount=1)

    assert [record.outcome for record in sink.records] == ["budget-exceeded"]
    assert sink.records[0].skipped_since_last_write == 1


# --- the field is inside the hash ---------------------------------------------------------


@pytest.fixture
def charged(sink: InMemoryAuditSink) -> AuthzAuditRecord:
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)
    with establish(ALICE, now=NOON):
        issue_refund(amount=120)
    return sink.records[0]


@pytest.mark.unit
def test_a_record_with_budgets_verifies_and_carries_them_in_its_payload(
    charged: AuthzAuditRecord,
) -> None:
    assert charged.verify()
    assert charged.payload()["budgets"] == [dict(charged.budgets[0])]
    assert AuthzAuditRecord.model_validate_json(charged.model_dump_json()).verify()


@pytest.mark.unit
def test_changing_what_was_charged_breaks_the_record(charged: AuthzAuditRecord) -> None:
    forged = charged.model_copy(update={"budgets": ({**charged.budgets[0], "charged": "1"},)})

    assert not forged.verify()


@pytest.mark.unit
def test_stripping_the_budgets_from_a_record_breaks_it(charged: AuthzAuditRecord) -> None:
    assert not charged.model_copy(update={"budgets": ()}).verify()


@pytest.mark.unit
def test_forging_budgets_onto_a_record_that_had_none_breaks_it() -> None:
    clean = AuthzAuditRecord.model_validate_json(WRITTEN_BEFORE_BUDGETS)
    forged = clean.model_copy(
        update={"budgets": ({"policy": "refunds-daily", "status": "charged", "charged": "1"},)}
    )

    assert clean.verify()
    assert not forged.verify()
    assert not verify_chain([forged], whole=True).ok


# --- masking, before the write ------------------------------------------------------------


@pytest.mark.unit
def test_the_charged_amount_of_a_sensitive_argument_is_masked_as_the_argument_is(
    sink: InMemoryAuditSink,
) -> None:
    configure(hmac_key="dev-key-not-for-production")
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        discreet_refund(amount=137)
        discreet_refund(amount=139)

    first, second = sink.records
    (budget,) = first.budgets
    # The same digest the argument itself was written as, so the two still correlate.
    assert budget["charged"] == first.processed["amount"]
    assert str(budget["charged"]).startswith("hmac:")
    assert str(budget["used"]).startswith("hmac:")
    assert first.masked["amount"] == "hmac"
    # A usage is a sum of amounts: 137, then 276. Neither figure is in either record.
    written = said(first) + said(second)
    for figure in ("137", "139", "276"):
        assert figure not in written
    # What is not an argument's value is left readable.
    assert budget["limit"] == "500"
    assert budget["policy"] == "refunds-daily"


@pytest.mark.unit
def test_a_masking_obligation_on_the_permit_masks_the_charged_amount_too(
    sink: InMemoryAuditSink,
) -> None:
    obliged = METERED.replace(
        '@id("refunds-daily")', '@id("refunds-daily")\n@obligations("redact:amount")'
    )
    install(obliged, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        issue_refund(amount=137)

    (budget,) = sink.records[0].budgets
    assert budget["charged"] == REDACTED
    assert budget["used"] == REDACTED
    assert "137" not in said(sink.records[0])


@pytest.mark.unit
def test_the_usage_on_a_refusal_is_masked_for_a_sensitive_argument(
    sink: InMemoryAuditSink,
) -> None:
    configure(mask_default="redact")
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        discreet_refund(amount=499)
        with pytest.raises(BudgetExceeded):
            discreet_refund(amount=2)

    refusal = sink.records[-1]
    assert refusal.outcome == "budget-exceeded"
    assert refusal.budgets[0]["used"] == REDACTED
    assert "499" not in said(refusal)


@pytest.mark.unit
def test_an_amount_that_is_not_sensitive_is_recorded_as_it_is(sink: InMemoryAuditSink) -> None:
    install(METERED, entities=ENTITIES, counters=InMemoryCounterStore(), audit_sink=sink)

    with establish(ALICE, now=NOON):
        issue_refund(amount=137)

    assert sink.records[0].budgets[0]["charged"] == "137"
    assert sink.records[0].masked == {}
