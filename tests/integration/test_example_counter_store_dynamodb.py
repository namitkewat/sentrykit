"""The DynamoDB counter-store sample under ``examples/``, held to what a counter store owes.

The sample is what a host's own backend looks like: it is not in the package, nothing
registers it, and it is run through ``sentrykit.testing.conformance`` exactly as a host would
run theirs. Each obligation of the kit is a test of its own here, with a second store on the
same table, and a client of its own, as the peer.

The kit cannot check what is particular to one backend, so the rest of this file does: lines
for one counter are charged once, a charge too wide for one transaction is refused whole,
every way the service can fail comes out as ``CounterUnavailable`` and never as a refusal or a
zero, each request carries a token of its own, the time-to-live attribute is written and never
read, and a read is strongly consistent. Then two governors that share nothing but the table
spend one budget, and the page beside the sample is compared with what running it produces.

Everything runs against ``moto``, in process. The fixture below gives every test fake
credentials, no profile and no configuration file before any client is built, so no request
can reach a real account.

``moto`` is not safe under concurrent requests: a transaction it cancels puts back a copy of
the table made when the transaction began, which discards what another thread wrote in the
meantime. The kit's checks race from threads, so the clients they are given hand the emulator
one request at a time. What those checks then show is that the store decides a charge inside
one request. DynamoDB's own isolation of concurrent transactions is not something an emulator
can show.
"""

from __future__ import annotations

import contextlib
import copy
import inspect
import io
import re
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

pytest.importorskip("boto3")
pytest.importorskip("moto")

import boto3
from botocore.exceptions import EndpointConnectionError
from botocore.stub import Stubber
from examples.counter_store_dynamodb import DynamoDBCounterStore, create_counter_table
from examples.counter_store_dynamodb import store as sample
from examples.counter_store_dynamodb.store import (
    COUNTER_ATTRIBUTE,
    EXPIRES_ATTRIBUTE,
    LARGEST_LIMIT,
    MOST_COUNTERS_IN_A_CHARGE,
    USED_ATTRIBUTE,
    counter_key,
)
from moto import mock_aws

from sentrykit.budgets import BudgetCharge, ChargeResult
from sentrykit.cedar import Entity, EntityRef
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.engine import install
from sentrykit.errors import BudgetExceeded, ConfigurationError, CounterUnavailable
from sentrykit.registry import available, parse_dsn, register_counter_store
from sentrykit.stores.base import CounterStore
from sentrykit.stores.memory import InMemoryAuditSink, InMemoryCounterStore
from sentrykit.testing.conformance import (
    Check,
    NotApplicable,
    check_counter_store,
    counter_store_checks,
)

pytestmark = pytest.mark.integration

README = Path(sample.__file__).with_name("README.md")

TABLE = "sentrykit-counters"

NOON = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
"""Twelve hours into a UTC day."""

DAY = 86400
TODAY = int(NOON.timestamp()) // DAY * DAY
"""The first second of the day ``NOON`` falls in."""

PEER_CHECKS = {"peer-handles-share-one-budget", "concurrent-peers-respect-the-limit"}
"""The kit's checks about two handles on the same state."""

NOT_APPLICABLE: frozenset[str] = frozenset()
"""The checks that do not apply to the sample. None: it is given a peer, and it has a
``close()``."""

Requests = list[dict[str, Any]]


def line(
    key: str = "refunds-daily",
    amount: int | str | Decimal = 1,
    *,
    limit: int | str | Decimal = 10,
    subject: str = 'User::"ana"',
    start: int = TODAY,
    seconds: int = DAY,
) -> BudgetCharge:
    """One charge line, as the engine hands one to a counter store."""
    return BudgetCharge(
        key=key,
        subject=subject,
        window_start=start,
        window_seconds=seconds,
        limit=Decimal(str(limit)),
        amount=Decimal(str(amount)),
    )


def answer(result: ChargeResult) -> tuple[bool, tuple[Decimal, ...]]:
    return result.charged, tuple(result.usage)


def decimals(*values: int | str) -> tuple[Decimal, ...]:
    return tuple(Decimal(str(value)) for value in values)


def requests_of(client: Any, operation: str) -> Requests:
    """Record the parameters of every ``operation`` request ``client`` is asked to make."""
    seen: Requests = []

    def record(params: Mapping[str, Any], **_: object) -> None:
        seen.append(copy.deepcopy(dict(params)))

    client.meta.events.register(f"provide-client-params.dynamodb.{operation}", record)
    return seen


def updates(request: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The ``Update`` actions of one recorded transaction."""
    return [action["Update"] for action in request["TransactItems"]]


class OneAtATime:
    """A client whose requests reach the emulator one at a time.

    Stands for the service handling each request as a unit, which the emulator does not do
    when requests arrive from several threads at once.
    """

    def __init__(self, client: Any, lock: threading.Lock) -> None:
        self._client = client
        self._lock = lock

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._client, name)
        if not callable(attribute):
            return attribute

        def request(*args: Any, **kwargs: Any) -> Any:
            with self._lock:
                return attribute(*args, **kwargs)

        return request


class Unreachable:
    """A client none of whose requests arrive, as when there is no route to the service."""

    def _fail(self, **_: object) -> Any:
        raise EndpointConnectionError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com")

    transact_write_items = _fail
    batch_get_item = _fail


class LosesReads:
    """A client whose writes arrive and whose reads do not."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def transact_write_items(self, **parameters: Any) -> Any:
        return self._client.transact_write_items(**parameters)

    def batch_get_item(self, **_: object) -> Any:
        raise EndpointConnectionError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com")


# --- fixtures -----------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def emulator(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """Fake credentials, nothing of the machine's own, and the emulator in front of it all."""
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    for name in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_REGION",
        "AWS_ENDPOINT_URL",
        "AWS_ENDPOINT_URL_DYNAMODB",
    ):
        monkeypatch.delenv(name, raising=False)
    # A profile or an endpoint in the machine's own files would be read without these.
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-aws-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-aws-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    with mock_aws():
        yield


@pytest.fixture
def new_client(emulator: None) -> Iterator[Callable[[], Any]]:
    """Build DynamoDB clients, and close every one of them when the test ends."""
    opened: list[Any] = []

    def build() -> Any:
        client = boto3.client("dynamodb")
        opened.append(client)
        return client

    yield build
    for client in opened:
        client.close()


@pytest.fixture
def table(new_client: Callable[[], Any]) -> str:
    """An empty counter table, made the way the sample's helper makes one."""
    create_counter_table(TABLE, client=new_client())
    return TABLE


@pytest.fixture
def client(table: str, new_client: Callable[[], Any]) -> Any:
    return new_client()


@pytest.fixture
def store(table: str, client: Any) -> DynamoDBCounterStore:
    return DynamoDBCounterStore(table, client=client)


@pytest.fixture
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record the waits between attempts instead of sleeping through them."""
    waited: list[float] = []
    monkeypatch.setattr(sample.time, "sleep", waited.append)
    return waited


Factory = Callable[[], DynamoDBCounterStore]
Peer = Callable[[DynamoDBCounterStore], DynamoDBCounterStore]


def factories(
    new_client: Callable[[], Any], build: type[DynamoDBCounterStore]
) -> tuple[Factory, Peer]:
    """What the conformance kit is given: a fresh store on a fresh table, and a second handle.

    Every store has a client of its own, as every worker process would.
    """
    lock = threading.Lock()

    def make() -> DynamoDBCounterStore:
        own = OneAtATime(new_client(), lock)
        name = f"counters-{uuid4().hex}"
        create_counter_table(name, client=own)
        return build(name, client=own)

    def peer(first: DynamoDBCounterStore) -> DynamoDBCounterStore:
        return build(first.table, client=OneAtATime(new_client(), lock))

    return make, peer


@pytest.fixture
def kit(new_client: Callable[[], Any]) -> tuple[Factory, Peer]:
    return factories(new_client, DynamoDBCounterStore)


# --- the conformance kit ------------------------------------------------------------------


@pytest.mark.parametrize("check", counter_store_checks(), ids=str)
def test_the_sample_meets_the_obligation(check: Check, kit: tuple[Factory, Peer]) -> None:
    make, peer = kit

    if check.name in NOT_APPLICABLE:
        with pytest.raises(NotApplicable):
            check.run(make, peer=peer)
        return

    check.run(make, peer=peer)


def test_every_check_applies_and_the_report_is_the_one_the_page_prints(
    kit: tuple[Factory, Peer],
) -> None:
    make, peer = kit

    report = check_counter_store(make, peer=peer)

    assert report.capabilities == ("close",)
    assert report.not_applicable == ()
    assert list(report.passed) == [check.name for check in counter_store_checks()]
    assert report.render() in fenced(README, "text")


def test_without_a_peer_only_the_checks_about_two_handles_stop_applying(
    kit: tuple[Factory, Peer],
) -> None:
    make, _ = kit

    report = check_counter_store(make)

    assert {name for name, _ in report.not_applicable} == PEER_CHECKS


class ChargesEachCounterAlone(DynamoDBCounterStore):
    """The sample with its one transaction cut into one for each counter."""

    def _transact(self, client: Any, counters: Iterable[Any]) -> list[Mapping[str, Any]] | None:
        reasons: list[Mapping[str, Any]] = []
        for counter in counters:
            cancelled = super()._transact(client, [counter])
            reasons.extend(cancelled if cancelled is not None else [{"Code": "None"}])
        return reasons if any(reason["Code"] != "None" for reason in reasons) else None


def test_the_kit_names_the_obligation_when_a_charge_is_not_one_transaction(
    new_client: Callable[[], Any],
) -> None:
    # A kit the sample passes proves nothing until something fails it. Sending each update
    # on its own keeps every method and every answer's shape the same, and lets a call whose
    # second budget is full spend the first.
    make, peer = factories(new_client, ChargesEachCounterAlone)
    unmet: set[str] = set()

    for check in counter_store_checks():
        try:
            check.run(make, peer=peer)
        except AssertionError as failure:
            assert f"{check.name!r} is not met" in str(failure)
            unmet.add(check.name)

    assert unmet == {"charge-is-all-or-nothing", "result-reports-each-window"}


# --- one transaction for each charge ------------------------------------------------------


def test_a_charge_is_one_transaction_with_one_conditional_update_for_each_counter(
    store: DynamoDBCounterStore, client: Any
) -> None:
    transactions = requests_of(client, "TransactWriteItems")

    result = store.charge([line("refunds-daily", 4), line("searches", 1, limit=20)], now=NOON)

    assert answer(result) == (True, decimals(4, 1))
    assert len(transactions) == 1
    first, second = updates(transactions[0])
    assert first["TableName"] == TABLE
    assert first["Key"] == {COUNTER_ATTRIBUTE: {"S": counter_key(line("refunds-daily"))}}
    assert first["ExpressionAttributeValues"][":amount"] == {"N": "4"}
    assert first["ExpressionAttributeValues"][":room"] == {"N": "6"}
    assert second["ExpressionAttributeValues"][":room"] == {"N": "19"}
    assert first["ReturnValuesOnConditionCheckFailure"] == "ALL_OLD"
    # The two expressions the page beside the sample prints are the two that are sent.
    printed = fenced(README, "text")[0]
    assert f"UpdateExpression     {first['UpdateExpression']}" in printed
    assert f"ConditionExpression  {first['ConditionExpression']}" in printed


def test_a_refusal_answers_every_line_from_the_cancellation_and_one_read(
    store: DynamoDBCounterStore, client: Any
) -> None:
    roomy = line("roomy", 5, limit=100)
    tight = line("tight", 5, limit=8)
    untouched = line("untouched", 1)
    store.charge([roomy, tight], now=NOON)
    transactions = requests_of(client, "TransactWriteItems")
    reads = requests_of(client, "BatchGetItem")

    result = store.charge([untouched, roomy, tight], now=NOON)

    assert answer(result) == (False, decimals(0, 5, 5))
    assert store.usage([untouched, roomy, tight]) == decimals(0, 5, 5)
    assert len(transactions) == 1
    # The full counter's usage came back with its failed condition. The other two are read.
    read_back, _ = reads
    assert read_back["RequestItems"][TABLE]["Keys"] == [
        {COUNTER_ATTRIBUTE: {"S": counter_key(untouched)}},
        {COUNTER_ATTRIBUTE: {"S": counter_key(roomy)}},
    ]


def test_a_single_refused_charge_needs_no_read_at_all(
    store: DynamoDBCounterStore, client: Any
) -> None:
    store.charge([line(amount=7)], now=NOON)
    reads = requests_of(client, "BatchGetItem")

    assert answer(store.charge([line(amount=4)], now=NOON)) == (False, decimals(7))
    assert reads == []


def test_a_charge_larger_than_its_whole_limit_is_refused_without_a_write(
    store: DynamoDBCounterStore, client: Any
) -> None:
    transactions = requests_of(client, "TransactWriteItems")

    assert answer(store.charge([line(amount=11)], now=NOON)) == (False, decimals(0))
    assert transactions == []
    assert client.scan(TableName=TABLE)["Items"] == []


# --- lines that address one counter -------------------------------------------------------


def test_lines_for_one_counter_are_merged_into_one_update_and_charged_once(
    store: DynamoDBCounterStore, client: Any
) -> None:
    transactions = requests_of(client, "TransactWriteItems")

    result = store.charge([line(amount=3), line(amount=4)], now=NOON)

    assert answer(result) == (True, decimals(7, 7))
    (update,) = updates(transactions[0])
    assert update["ExpressionAttributeValues"][":amount"] == {"N": "7"}
    assert store.usage([line()]) == decimals(7)

    # Two more of 2 would make 11, so neither is applied.
    assert answer(store.charge([line(amount=2), line(amount=2)], now=NOON)) == (
        False,
        decimals(7, 7),
    )
    assert store.usage([line()]) == decimals(7)


def test_merged_lines_fit_exactly_when_each_would_have_fitted_in_turn(
    store: DynamoDBCounterStore,
) -> None:
    # The same calls put to the store that holds a lock and applies the lines one by one.
    reference = InMemoryCounterStore()
    calls = [
        [line("a", 3), line("a", 4)],
        [line("a", 2), line("a", 2)],
        [line("a", 1), line("b", 2), line("a", 2)],
        [line("b", 1), line("a", 0)],
        [line("b", 1), line("a", 1)],
        # One counter under two limits: the tighter one binds wherever it stands.
        [line("c", 3, limit=10), line("c", 3, limit=5)],
        [line("c", 3, limit=5), line("c", 3, limit=10)],
        [line("c", 4, limit=10), line("c", 1, limit=10)],
        [line("d", 11)],
    ]

    answers = [answer(store.charge(call, now=NOON)) for call in calls]

    assert answers == [answer(reference.charge(call, now=NOON)) for call in calls]
    assert [charged for charged, _ in answers] == [
        True,
        False,
        True,
        True,
        False,
        False,
        True,
        False,
        False,
    ]
    everything = [line(key) for key in "abcd"]
    assert store.usage(everything) == reference.usage(everything) == decimals(10, 3, 6, 0)


# --- the most one transaction carries -----------------------------------------------------


def test_a_charge_against_more_counters_than_a_transaction_carries_is_refused_whole(
    store: DynamoDBCounterStore, client: Any
) -> None:
    too_many = [line(f"budget-{index}") for index in range(MOST_COUNTERS_IN_A_CHARGE + 1)]
    transactions = requests_of(client, "TransactWriteItems")

    with pytest.raises(CounterUnavailable) as failure:
        store.charge(too_many, now=NOON)

    assert "101 budgets" in failure.value.reason and "not split" in failure.value.reason
    assert transactions == []
    assert store.usage(too_many) == decimals(*[0] * 101)


def test_a_charge_against_exactly_as_many_counters_as_a_transaction_carries_is_applied(
    store: DynamoDBCounterStore, client: Any
) -> None:
    most = [line(f"budget-{index}") for index in range(MOST_COUNTERS_IN_A_CHARGE)]
    transactions = requests_of(client, "TransactWriteItems")

    result = store.charge(most, now=NOON)

    assert answer(result) == (True, decimals(*[1] * 100))
    assert [len(request["TransactItems"]) for request in transactions] == [100]


# --- numbers ------------------------------------------------------------------------------


def test_amounts_travel_as_plain_decimal_text(store: DynamoDBCounterStore, client: Any) -> None:
    transactions = requests_of(client, "TransactWriteItems")

    store.charge([line(amount=Decimal("1E+2"), limit=500)], now=NOON)
    store.charge([line(amount="0.10", limit=500)], now=NOON)

    sent = [updates(request)[0]["ExpressionAttributeValues"] for request in transactions]
    assert [values[":amount"] for values in sent] == [{"N": "100"}, {"N": "0.10"}]
    assert [values[":room"] for values in sent] == [{"N": "400"}, {"N": "499.90"}]
    assert store.usage([line()]) == decimals("100.1")


def test_a_limit_with_every_digit_the_service_holds_is_sent_exactly(
    store: DynamoDBCounterStore, client: Any
) -> None:
    widest = Decimal("99999999999999999999.999999999999999999")
    assert widest < LARGEST_LIMIT and len(widest.as_tuple().digits) == 38
    transactions = requests_of(client, "TransactWriteItems")

    result = store.charge([line(amount="0.000000000000000001", limit=widest)], now=NOON)

    assert result.charged
    room = updates(transactions[0])[0]["ExpressionAttributeValues"][":room"]["N"]
    assert room == "99999999999999999999.999999999999999998"
    assert len(room.replace(".", "")) == 38


def test_a_limit_too_large_to_count_exactly_is_a_failure_and_not_a_rounded_sum(
    store: DynamoDBCounterStore, client: Any
) -> None:
    transactions = requests_of(client, "TransactWriteItems")

    with pytest.raises(CounterUnavailable) as failure:
        store.charge([line(amount=1, limit=LARGEST_LIMIT)], now=NOON)

    assert "cannot count exactly" in failure.value.reason
    assert transactions == []


# --- failure is never a refusal and never a zero ------------------------------------------

SERVICE_FAILURES = [
    "ProvisionedThroughputExceededException",
    "ThrottlingException",
    "RequestLimitExceeded",
    "InternalServerError",
    "ResourceNotFoundException",
    "AccessDeniedException",
    "TransactionInProgressException",
    "IdempotentParameterMismatchException",
]


@pytest.mark.parametrize("code", SERVICE_FAILURES)
def test_a_charge_the_service_fails_is_unavailable(
    code: str, store: DynamoDBCounterStore, client: Any
) -> None:
    with Stubber(client) as stubber:
        stubber.add_client_error("transact_write_items", service_error_code=code)

        with pytest.raises(CounterUnavailable) as failure:
            store.charge([line(amount=4)], now=NOON)

        stubber.assert_no_pending_responses()

    assert failure.value.store == "dynamodb"
    assert code in failure.value.reason
    assert store.usage([line()]) == decimals(0)


@pytest.mark.parametrize("code", SERVICE_FAILURES[:6])
def test_a_read_the_service_fails_is_unavailable_and_not_zero(
    code: str, store: DynamoDBCounterStore, client: Any
) -> None:
    store.charge([line(amount=4)], now=NOON)

    with Stubber(client) as stubber:
        stubber.add_client_error("batch_get_item", service_error_code=code)

        with pytest.raises(CounterUnavailable) as failure:
            store.usage([line()])

    assert code in failure.value.reason


def test_a_table_that_does_not_exist_is_unavailable(new_client: Callable[[], Any]) -> None:
    absent = DynamoDBCounterStore("no-such-table", client=new_client())

    with pytest.raises(CounterUnavailable) as charging:
        absent.charge([line(amount=4)], now=NOON)
    with pytest.raises(CounterUnavailable) as reading:
        absent.usage([line()])

    assert "ResourceNotFoundException" in charging.value.reason
    assert "ResourceNotFoundException" in reading.value.reason


def test_a_service_that_cannot_be_reached_is_unavailable() -> None:
    unreachable = DynamoDBCounterStore(TABLE, client=Unreachable())

    with pytest.raises(CounterUnavailable) as charging:
        unreachable.charge([line(amount=4)], now=NOON)
    with pytest.raises(CounterUnavailable) as reading:
        unreachable.usage([line()])

    assert "EndpointConnectionError" in charging.value.reason
    assert "EndpointConnectionError" in reading.value.reason


@pytest.mark.parametrize(
    "reasons",
    [
        None,
        [{"Code": "None"}, {"Code": "ConditionalCheckFailed"}],
        [{"Code": "None"}],
        [{"Code": "ThrottlingError", "Message": "slow down"}],
        [{"Code": "ProvisionedThroughputExceeded"}],
        [{"Code": "ItemCollectionSizeLimitExceeded"}],
        [{"Code": "ValidationError", "Message": "more than 38 significant digits"}],
    ],
    ids=[
        "no-reasons",
        "more-reasons-than-actions",
        "cancelled-with-nothing-wrong",
        "throttled",
        "over-capacity",
        "collection-full",
        "invalid",
    ],
)
def test_a_cancellation_that_is_not_a_full_budget_is_unavailable(
    reasons: list[dict[str, str]] | None, store: DynamoDBCounterStore, client: Any
) -> None:
    with Stubber(client) as stubber:
        stubber.add_client_error(
            "transact_write_items",
            service_error_code="TransactionCanceledException",
            modeled_fields=None if reasons is None else {"CancellationReasons": reasons},
        )

        with pytest.raises(CounterUnavailable):
            store.charge([line(amount=4)], now=NOON)

        stubber.assert_no_pending_responses()

    assert store.usage([line()]) == decimals(0)


def test_a_charge_that_was_applied_and_cannot_be_read_back_says_so(
    table: str, client: Any, store: DynamoDBCounterStore
) -> None:
    half_deaf = DynamoDBCounterStore(table, client=LosesReads(client))

    with pytest.raises(CounterUnavailable) as failure:
        half_deaf.charge([line(amount=4)], now=NOON)

    assert "the charge was applied" in failure.value.reason
    # The count errs towards spent: the charge stands, and nothing is sent to undo it.
    assert store.usage([line()]) == decimals(4)


@pytest.mark.parametrize("held", [{"S": "many"}, {"N": "-1"}, None])
def test_an_item_whose_usage_is_not_a_number_is_unavailable_and_not_zero(
    held: dict[str, str] | None, store: DynamoDBCounterStore, client: Any
) -> None:
    item = {COUNTER_ATTRIBUTE: {"S": counter_key(line())}, "note": {"S": "written by hand"}}
    if held is not None:
        item[USED_ATTRIBUTE] = held
    client.put_item(TableName=TABLE, Item=item)

    with pytest.raises(CounterUnavailable) as failure:
        store.usage([line()])

    assert "is not a number" in failure.value.reason


def test_keys_the_service_leaves_unread_are_asked_for_again(
    store: DynamoDBCounterStore, client: Any, waits: list[float]
) -> None:
    first, second = line("a"), line("b")
    key = {COUNTER_ATTRIBUTE: {"S": counter_key(second)}}
    left_over = {TABLE: {"Keys": [key], "ConsistentRead": True}}

    with Stubber(client) as stubber:
        stubber.add_response(
            "batch_get_item",
            {
                "Responses": {
                    TABLE: [
                        {COUNTER_ATTRIBUTE: {"S": counter_key(first)}, USED_ATTRIBUTE: {"N": "3"}}
                    ]
                },
                "UnprocessedKeys": left_over,
            },
        )
        stubber.add_response(
            "batch_get_item",
            {"Responses": {TABLE: [{**key, USED_ATTRIBUTE: {"N": "4"}}]}, "UnprocessedKeys": {}},
            expected_params={"RequestItems": left_over},
        )

        assert store.usage([first, second]) == decimals(3, 4)

        stubber.assert_no_pending_responses()
    assert len(waits) == 1


def test_keys_the_service_never_reads_are_unavailable_and_not_zero(
    store: DynamoDBCounterStore, client: Any, waits: list[float]
) -> None:
    key = {COUNTER_ATTRIBUTE: {"S": counter_key(line())}}
    left_over = {TABLE: {"Keys": [key], "ConsistentRead": True}}

    with Stubber(client) as stubber:
        for _ in range(5):
            stubber.add_response(
                "batch_get_item", {"Responses": {TABLE: []}, "UnprocessedKeys": left_over}
            )

        with pytest.raises(CounterUnavailable) as failure:
            store.usage([line()])

        stubber.assert_no_pending_responses()
    assert "left keys unread" in failure.value.reason
    assert len(waits) == 4


def test_a_closed_store_is_unavailable(store: DynamoDBCounterStore) -> None:
    store.close()

    with pytest.raises(CounterUnavailable):
        store.charge([line()], now=NOON)
    with pytest.raises(CounterUnavailable):
        store.usage([line()])


# --- a transaction another one collided with ----------------------------------------------


def conflict(stubber: Stubber) -> None:
    stubber.add_client_error(
        "transact_write_items",
        service_error_code="TransactionCanceledException",
        modeled_fields={"CancellationReasons": [{"Code": "TransactionConflict"}]},
    )


def test_a_charge_in_conflict_is_sent_again_as_a_new_request(
    store: DynamoDBCounterStore, client: Any, waits: list[float]
) -> None:
    transactions = requests_of(client, "TransactWriteItems")
    held = {COUNTER_ATTRIBUTE: {"S": counter_key(line())}, USED_ATTRIBUTE: {"N": "4"}}

    with Stubber(client) as stubber:
        conflict(stubber)
        conflict(stubber)
        stubber.add_response("transact_write_items", {})
        stubber.add_response(
            "batch_get_item", {"Responses": {TABLE: [held]}, "UnprocessedKeys": {}}
        )

        result = store.charge([line(amount=4)], now=NOON)

        stubber.assert_no_pending_responses()

    assert answer(result) == (True, decimals(4))
    assert len({request["ClientRequestToken"] for request in transactions}) == 3
    assert len(waits) == 2 and all(0 <= wait <= 0.04 for wait in waits)


def test_a_charge_still_in_conflict_after_its_last_attempt_is_unavailable(
    table: str, client: Any, waits: list[float]
) -> None:
    impatient = DynamoDBCounterStore(table, client=client, conflict_retries=1)

    with Stubber(client) as stubber:
        conflict(stubber)
        conflict(stubber)

        with pytest.raises(CounterUnavailable) as failure:
            impatient.charge([line(amount=4)], now=NOON)

        stubber.assert_no_pending_responses()

    assert "still in conflict" in failure.value.reason and "2 attempts" in failure.value.reason
    assert impatient.usage([line()]) == decimals(0)


def test_a_full_budget_beside_a_conflict_is_a_refusal(
    store: DynamoDBCounterStore, client: Any
) -> None:
    full, busy = line("full", 4), line("busy", 1)
    held = {COUNTER_ATTRIBUTE: {"S": counter_key(full)}, USED_ATTRIBUTE: {"N": "10"}}
    busy_item = {COUNTER_ATTRIBUTE: {"S": counter_key(busy)}, USED_ATTRIBUTE: {"N": "3"}}

    with Stubber(client) as stubber:
        stubber.add_client_error(
            "transact_write_items",
            service_error_code="TransactionCanceledException",
            modeled_fields={
                "CancellationReasons": [
                    {"Code": "ConditionalCheckFailed", "Item": held},
                    {"Code": "TransactionConflict"},
                ]
            },
        )
        stubber.add_response(
            "batch_get_item", {"Responses": {TABLE: [busy_item]}, "UnprocessedKeys": {}}
        )

        result = store.charge([full, busy], now=NOON)

        stubber.assert_no_pending_responses()

    assert answer(result) == (False, decimals(10, 3))


# --- the token on each request ------------------------------------------------------------


def test_every_charge_carries_a_token_and_no_two_charges_share_one(
    store: DynamoDBCounterStore, client: Any
) -> None:
    transactions = requests_of(client, "TransactWriteItems")

    for _ in range(3):
        store.charge([line()], now=NOON)
    store.charge([line(amount=10)], now=NOON)

    tokens = [request["ClientRequestToken"] for request in transactions]
    assert len(tokens) == 4
    assert all(isinstance(token, str) and 1 <= len(token) <= 36 for token in tokens)
    assert len(set(tokens)) == 4


# --- ended windows ------------------------------------------------------------------------


def test_the_time_to_live_attribute_is_written_past_the_end_of_the_window(
    table: str, client: Any, store: DynamoDBCounterStore
) -> None:
    daily = line("daily", 2)
    hourly = line("hourly", 1, start=TODAY + 12 * 3600, seconds=3600)
    prompt = DynamoDBCounterStore(table, client=client, keep_seconds=0)

    store.charge([daily, hourly], now=NOON)
    prompt.charge([line("prompt", 1)], now=NOON)

    def expires(charge: BudgetCharge) -> int:
        item = client.get_item(
            TableName=TABLE, Key={COUNTER_ATTRIBUTE: {"S": counter_key(charge)}}
        )["Item"]
        assert set(item) == {COUNTER_ATTRIBUTE, USED_ATTRIBUTE, EXPIRES_ATTRIBUTE}
        return int(item[EXPIRES_ATTRIBUTE]["N"])

    assert expires(daily) == daily.window_end + 3600 > daily.window_end
    assert expires(hourly) == hourly.window_end + 3600 == TODAY + 14 * 3600
    assert expires(line("prompt")) == daily.window_end


def test_an_item_past_its_time_to_live_is_still_counted(store: DynamoDBCounterStore) -> None:
    # Time-to-live deletes an item some time after it expires. Until it has, the item is
    # there, and the store counts it as it stands instead of deciding for itself.
    long_ago = line("long-ago", 6, start=0, seconds=60)

    assert answer(store.charge([long_ago], now=NOON)) == (True, decimals(6))
    assert store.usage([long_ago]) == decimals(6)
    assert answer(store.charge([long_ago], now=NOON)) == (False, decimals(6))


# --- reads --------------------------------------------------------------------------------


def test_every_read_is_strongly_consistent(store: DynamoDBCounterStore, client: Any) -> None:
    reads = requests_of(client, "BatchGetItem")

    store.usage([line("a"), line("b")])
    store.charge([line("a", 4)], now=NOON)
    store.charge([line("b", 1), line("a", 7)], now=NOON)

    assert len(reads) == 3
    assert all(request["RequestItems"][TABLE]["ConsistentRead"] is True for request in reads)


def test_usage_asks_for_each_counter_once_and_answers_every_line(
    store: DynamoDBCounterStore, client: Any
) -> None:
    store.charge([line("a", 4)], now=NOON)
    reads = requests_of(client, "BatchGetItem")

    assert store.usage([line("a"), line("b"), line("a")]) == decimals(4, 0, 4)
    assert len(reads[0]["RequestItems"][TABLE]["Keys"]) == 2


# --- the table and the client -------------------------------------------------------------


def test_the_helper_creates_the_table_the_page_describes(table: str, client: Any) -> None:
    described = client.describe_table(TableName=table)["Table"]
    time_to_live = client.describe_time_to_live(TableName=table)["TimeToLiveDescription"]

    assert described["KeySchema"] == [{"AttributeName": COUNTER_ATTRIBUTE, "KeyType": "HASH"}]
    assert described["AttributeDefinitions"] == [
        {"AttributeName": COUNTER_ATTRIBUTE, "AttributeType": "S"}
    ]
    assert described["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST"
    assert time_to_live == {"TimeToLiveStatus": "ENABLED", "AttributeName": EXPIRES_ATTRIBUTE}
    page = README.read_text(encoding="utf-8")
    assert f"| `{COUNTER_ATTRIBUTE}` | string, partition key |" in page
    assert f"AttributeName={EXPIRES_ATTRIBUTE}" in page


def test_the_store_creates_no_table(new_client: Callable[[], Any]) -> None:
    client = new_client()

    DynamoDBCounterStore("never-created", client=client)

    assert client.list_tables()["TableNames"] == []


class Closes:
    """A client that says how many times it was closed."""

    def __init__(self, client: Any) -> None:
        self._client = client
        self.closed = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    def close(self) -> None:
        self.closed += 1
        self._client.close()


def test_a_store_closes_the_client_it_built_and_leaves_one_it_was_given(
    table: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    given = Closes(boto3.client("dynamodb"))
    built = Closes(boto3.client("dynamodb"))
    borrowing = DynamoDBCounterStore(table, client=given)
    monkeypatch.setattr(sample.boto3, "client", lambda service: built)

    with DynamoDBCounterStore(table) as owning:
        assert answer(owning.charge([line(amount=4)], now=NOON)) == (True, decimals(4))
    owning.close()
    borrowing.close()

    assert built.closed == 1
    assert given.closed == 0
    given.close()


def test_a_store_needs_the_name_of_its_table_and_counts_that_are_counts(table: str) -> None:
    for refused in (
        lambda: DynamoDBCounterStore(" "),
        lambda: DynamoDBCounterStore(table, keep_seconds=-1),
        lambda: DynamoDBCounterStore(table, conflict_retries=-1),
        lambda: DynamoDBCounterStore.from_dsn(parse_dsn("dynamodb://")),
    ):
        with pytest.raises(ConfigurationError):
            refused()


# --- a budget, end to end -----------------------------------------------------------------

POLICIES = """
@id("refunds-daily")
@budget("{\\"limit\\": 500, \\"per\\": \\"day\\", \\"of\\": \\"amount\\"}")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);
"""

WORLD = (Entity(EntityRef("Role", "support")),)
ANA = Principal(id="ana", roles=("support",))
BEN = Principal(id="ben", roles=("support",))

issued: list[tuple[str, int]] = []
"""Every refund that actually ran, as ``(order, amount)``."""


@protect(action="refunds.issue")
def issue_refund(order_id: str, amount: int) -> dict[str, object]:
    """Issue a refund. The side effect a budget exists to bound."""
    issued.append((order_id, amount))
    return {"order_id": order_id, "amount": amount}


@pytest.fixture(autouse=True)
def nothing_issued() -> None:
    issued.clear()


@pytest.mark.scenario
def test_two_workers_share_a_budget_through_one_table_and_not_through_memory(
    table: str, new_client: Callable[[], Any]
) -> None:
    # Two governors stand in for two instances: each builds its own counter store, and the
    # DynamoDB ones each have a client of their own.
    def spend_as_two_workers(build: Callable[[], CounterStore]) -> list[tuple[str, int]]:
        issued.clear()
        for worker in range(2):
            install(POLICIES, entities=WORLD, counters=build())
            with establish(ANA, now=NOON), contextlib.suppress(BudgetExceeded):
                issue_refund(order_id=f"w{worker}", amount=400)
        return list(issued)

    # One table: the second worker sees what the first spent, and 800 does not fit in 500.
    assert spend_as_two_workers(lambda: DynamoDBCounterStore(table, client=new_client())) == [
        ("w0", 400)
    ]
    # A counter in each worker: each allows the budget in full, which is twice the budget.
    assert spend_as_two_workers(InMemoryCounterStore) == [("w0", 400), ("w1", 400)]


@pytest.mark.scenario
def test_a_budget_spent_through_one_worker_is_refused_and_recorded_by_the_other(
    table: str, new_client: Callable[[], Any]
) -> None:
    first = DynamoDBCounterStore(table, client=new_client(), name="first")
    second = DynamoDBCounterStore(table, client=new_client(), name="second")
    sink = InMemoryAuditSink()

    install(POLICIES, entities=WORLD, counters=first)
    with establish(ANA, now=NOON):
        issue_refund(order_id="o-1", amount=400)

    install(POLICIES, entities=WORLD, counters=second, audit_sink=sink)
    with establish(ANA, now=NOON):
        with pytest.raises(BudgetExceeded) as refused:
            issue_refund(order_id="o-2", amount=400)
        issue_refund(order_id="o-3", amount=100)
    # Ben's budget is his own, in the same table.
    with establish(BEN, now=NOON):
        issue_refund(order_id="o-4", amount=500)

    assert issued == [("o-1", 400), ("o-3", 100), ("o-4", 500)]
    assert refused.value.retry_after_seconds == 12 * 3600
    assert [(record.outcome, record.budgets[0]["used"]) for record in sink.records] == [
        ("budget-exceeded", "400"),
        ("allowed", "500"),
        ("allowed", "500"),
    ]


# --- wiring it into a host ----------------------------------------------------------------


def test_importing_the_sample_registers_nothing() -> None:
    assert available("counter_store") == ("memory", "sqlite")


def test_registered_by_a_host_the_table_is_named_by_a_dsn(table: str, clean_registry: None) -> None:
    page = README.read_text(encoding="utf-8")
    assert 'register_counter_store("dynamodb")(DynamoDBCounterStore)' in page
    assert f'counters="dynamodb://{table}"' in page

    register_counter_store("dynamodb")(DynamoDBCounterStore)
    governor = install(POLICIES, entities=WORLD, counters=f"dynamodb://{table}")
    try:
        with establish(ANA, now=NOON):
            issue_refund(order_id="o-1", amount=500)
            with pytest.raises(BudgetExceeded):
                issue_refund(order_id="o-2", amount=1)
        built = governor.counters
        assert isinstance(built, DynamoDBCounterStore)
        assert (built.name, built.table) == ("dynamodb", table)
    finally:
        closer = getattr(governor.counters, "close", None)
        if callable(closer):
            closer()

    named = DynamoDBCounterStore.from_dsn(parse_dsn(f"dynamodb://{table}?name=budgets"))
    try:
        assert (named.name, named.table) == ("budgets", table)
        assert named.usage([line(subject=str(ANA.uid), limit=500)]) == decimals(500)
    finally:
        named.close()


# --- the page beside the sample -----------------------------------------------------------


def fenced(page: Path, language: str) -> list[str]:
    """The body of every fenced block in ``page`` written in ``language``, in order."""
    return [body for found, body in blocks(page) if found == language]


def blocks(page: Path) -> list[tuple[str, str]]:
    """Every fenced block in ``page`` as ``(language, body)``, in order."""
    found = re.findall(r"^```([a-z]*)\n(.*?)^```", page.read_text(encoding="utf-8"), re.S | re.M)
    return [(language, body.rstrip("\n")) for language, body in found]


def test_the_walkthrough_on_the_page_prints_what_the_page_says_it_prints() -> None:
    every = blocks(README)
    shown = [
        (body, every[index + 1][1])
        for index, (language, body) in enumerate(every[:-1])
        if language == "python" and every[index + 1][0] == "text"
    ]
    assert len(shown) == 1, "the page carries one example with printed output"
    source, expected = shown[0]

    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        exec(compile(source, str(README), "exec"), {"__name__": "documented_sample"})

    assert printed.getvalue().rstrip("\n") == expected


def test_the_page_says_what_the_sample_is_and_is_not() -> None:
    page = " ".join(README.read_text(encoding="utf-8").replace("*", " ").split())

    for claim in (
        "It is sample code.",
        "registers nothing through an entry point",
        "no compatibility promise",
        "It is verified against an emulator",
        "this project has not run it against a real AWS account",
    ):
        assert claim in page, claim
    assert f"at most {MOST_COUNTERS_IN_A_CHARGE} counters" in page
    # The two defaults the page states in words are the two the constructor has.
    defaults = inspect.signature(DynamoDBCounterStore).parameters
    assert defaults["keep_seconds"].default == 3600
    assert "the end of the window plus an hour" in page
    assert defaults["conflict_retries"].default == 4
    assert "up to four more times" in page
