"""A counter store on DynamoDB: one transaction for each charge.

A budget declared in a policy file is counted in a
:class:`~sentrykit.stores.base.CounterStore`, and the stores that ship with sentrykit count in
one process or in a file on local disk. Instances that share no disk need the count kept
somewhere all of them reach. This module is a worked example of that on DynamoDB. It is sample
code: copy it into a package of your own, read it, and run it against your own account before
relying on it.

What a counter store owes is one atomic, all-or-nothing charge, and here that is one
``TransactWriteItems`` request. Each counter is one item. The request carries one ``Update``
per counter, which adds the amount with ``ADD`` under a ``ConditionExpression`` saying the
counter has room for it, and the service applies every update or none. The comparison and the
addition are made by DynamoDB inside the transaction, never by a read here followed by a write,
so two instances charging at once cannot both be given the last unit of a budget.

The table has one key attribute and the store writes two more:

* ``counter`` (string, the partition key) names one budget, one subject and one window.
* ``used`` (number) is what that window holds.
* ``expires_at`` (number, seconds since the epoch) is when the item may be deleted, for the
  table's time-to-live setting.
"""

from __future__ import annotations

import json
import random
import threading
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Context, Decimal, InvalidOperation
from typing import TYPE_CHECKING, Any, Final

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from sentrykit.budgets import BudgetCharge, ChargeResult, decimal_text, spend
from sentrykit.errors import ConfigurationError, CounterUnavailable

if TYPE_CHECKING:  # pragma: no cover - imported for an annotation only
    from sentrykit.registry import DSN

__all__ = [
    "COUNTER_ATTRIBUTE",
    "EXPIRES_ATTRIBUTE",
    "LARGEST_LIMIT",
    "MOST_COUNTERS_IN_A_CHARGE",
    "USED_ATTRIBUTE",
    "DynamoDBCounterStore",
    "counter_key",
    "create_counter_table",
]

COUNTER_ATTRIBUTE: Final = "counter"
"""The table's partition key: one budget, one subject, one window, as :func:`counter_key`
spells them."""

USED_ATTRIBUTE: Final = "used"
"""The number attribute holding a window's usage."""

EXPIRES_ATTRIBUTE: Final = "expires_at"
"""The number attribute the table's time-to-live setting is pointed at."""

MOST_COUNTERS_IN_A_CHARGE: Final = 100
"""How many counters one charge may touch: the most actions one transaction carries."""

LARGEST_LIMIT: Final = Decimal(10) ** 20
"""A budget's limit has to be below this for the store to count it.

A DynamoDB number holds 38 significant digits. sentrykit lets an amount carry eighteen decimal
places, so a usage below ten to the twentieth always fits and one above it might not.
"""

_NAMES: Final = {"#counter": COUNTER_ATTRIBUTE, "#used": USED_ATTRIBUTE}
"""Every attribute name is passed as a placeholder: ``counter`` is a word DynamoDB reserves."""

_MOST_KEYS_IN_A_READ: Final = 100
"""How many items one ``BatchGetItem`` request may ask for."""

_READ_ATTEMPTS: Final = 5
"""How many requests a read makes before keys the service keeps leaving unread are a failure."""

_EXACT: Final = Context(prec=64)
"""The context the room left in a budget is worked out in, wide enough never to round."""

_REFUSED: Final = "ConditionalCheckFailed"
_CONFLICT: Final = "TransactionConflict"
"""The two cancellation reasons the store acts on: a condition that failed, which is a budget
with no room, and a collision with another transaction, which is tried again."""


def counter_key(charge: BudgetCharge) -> str:
    """Spell the partition key of the item one charge is counted in.

    A JSON array of the budget's key, the subject and the window's first second. JSON quotes
    each part, so no choice of policy id or principal uid can make two counters share an item.

    Args:
        charge: One budget's share of one call.

    Returns:
        The key, for example ``["refunds-daily","User::\\"ana\\"",1797206400]``.
    """
    return json.dumps(
        [charge.key, charge.subject, charge.window_start],
        ensure_ascii=False,
        separators=(",", ":"),
    )


def create_counter_table(table: str, *, client: Any | None = None) -> None:
    """Create the table a :class:`DynamoDBCounterStore` counts in, with time-to-live turned on.

    For trying the sample and for its tests. A deployment creates the table with whatever it
    creates its other infrastructure with; the schema is one string partition key named
    :data:`COUNTER_ATTRIBUTE`, on-demand billing, and time-to-live on
    :data:`EXPIRES_ATTRIBUTE`. The call returns once the table exists.

    Args:
        table: The table's name.
        client: A ``boto3`` DynamoDB client to make the requests with. Left out, one is built
            from the environment's credentials and region, and closed before returning.

    Raises:
        botocore.exceptions.ClientError: If the service refuses a request, for example because
            the table already exists.
    """
    owned = client is None
    dynamodb = boto3.client("dynamodb") if client is None else client
    try:
        dynamodb.create_table(
            TableName=table,
            AttributeDefinitions=[{"AttributeName": COUNTER_ATTRIBUTE, "AttributeType": "S"}],
            KeySchema=[{"AttributeName": COUNTER_ATTRIBUTE, "KeyType": "HASH"}],
            BillingMode="PAY_PER_REQUEST",
        )
        dynamodb.get_waiter("table_exists").wait(TableName=table)
        dynamodb.update_time_to_live(
            TableName=table,
            TimeToLiveSpecification={"Enabled": True, "AttributeName": EXPIRES_ATTRIBUTE},
        )
    finally:
        if owned:
            dynamodb.close()


@dataclass(frozen=True, slots=True)
class _Counter:
    """Everything one call does to one item, with the lines that address it added together.

    Attributes:
        key: The item's partition key.
        amount: What the call adds to the item in all.
        room: The most the item may already hold for every line that addresses it to fit.
        expires_at: When the item may be deleted, in seconds since the epoch.
    """

    key: str
    amount: Decimal
    room: Decimal
    expires_at: int


class DynamoDBCounterStore:
    """Budget usage in a DynamoDB table, shared by every instance that reaches the table.

    Satisfies :class:`~sentrykit.stores.base.CounterStore`. A charge is one
    ``TransactWriteItems`` request with one conditional ``Update`` per counter, so the service
    applies all of a call's charges or none of them, and a budget of ``M`` admits ``M`` however
    many instances charge it at once.

    Five things about it are worth knowing before it counts anything that matters:

    * **The figures are read back.** A transaction answers that it was applied or that it was
      cancelled, and returns no totals. The usage in a
      :class:`~sentrykit.budgets.ChargeResult` therefore comes from a strongly consistent read
      made after the transaction, or from the item a failed condition hands back. It is
      current, and it is not part of the transaction: another instance's charge that landed in
      between is in it, and a read of several counters is not one snapshot of them. Whether
      the charge was applied is the transaction's own answer.
    * **Lines for one counter are added together.** The service refuses two actions on one item
      in a transaction, so lines that address the same counter become one update of their sum,
      under a condition that holds exactly when each line would have fitted in turn.
    * **A charge touches at most a hundred counters.** That is the most one transaction
      carries. A larger charge is refused with :class:`~sentrykit.errors.CounterUnavailable`
      and is never split, because two transactions are not all-or-nothing.
    * **Numbers are exact to 38 digits.** Amounts travel as decimal text and never through
      ``float``, and the sum is made by DynamoDB. A budget whose limit is
      :data:`LARGEST_LIMIT` or more could need more digits than the service holds, so it is
      refused, not rounded.
    * **Ended windows are left to time-to-live.** Every item carries
      :data:`EXPIRES_ATTRIBUTE`, set past the end of its window, and the table's time-to-live
      setting deletes it some time after that. The store never reads that attribute and never
      treats an item as expired: an item still in the table is counted as it stands.

    Every failure of the service is raised as :class:`~sentrykit.errors.CounterUnavailable`:
    throttling, a missing table, a network fault, an answer the store cannot read. None is
    reported as a refusal and none as a usage of zero. A request whose answer was lost may have
    been applied; it is reported as a failure and not sent again, so the count can only err
    towards spent.

    The store reads no clock. The window a charge belongs to arrives on the charge, worked out
    by the instance that decided the call.

    Args:
        table: The name of the table. The store creates nothing; see
            :func:`create_counter_table` for the schema.
        client: A ``boto3`` DynamoDB client. Left out, one is built from the environment's
            credentials and region and closed by :meth:`close`. A client passed in is the
            caller's: it carries their session, timeouts and retry settings, and
            :meth:`close` leaves it open.
        name: Short name for this store, used in error reporting.
        keep_seconds: How long past the end of its window an item is kept before time-to-live
            may delete it. The margin covers an instance whose clock runs behind the
            service's.
        conflict_retries: How many more times a charge is sent when the service cancels it
            because another transaction held one of its items. Each attempt waits a little
            longer, and a charge still in conflict after the last is a failure.

    Raises:
        ConfigurationError: If the table has no name, or an option is negative.

    Example:
        ```python
        install(policy_source="file://./policies", counters=DynamoDBCounterStore("counters"))
        ```
    """

    __slots__ = (
        "_client",
        "_closed",
        "_conflict_retries",
        "_keep_seconds",
        "_lock",
        "_name",
        "_owns_client",
        "_table",
    )

    def __init__(
        self,
        table: str,
        *,
        # ``boto3`` builds its clients at run time and ships no types for them.
        client: Any | None = None,
        name: str = "dynamodb",
        keep_seconds: int = 3600,
        conflict_retries: int = 4,
    ) -> None:
        if not table.strip():
            raise ConfigurationError("a DynamoDB counter store needs the name of its table")
        if keep_seconds < 0 or conflict_retries < 0:
            raise ConfigurationError(
                "keep_seconds and conflict_retries are counts, and neither can be negative"
            )
        self._table = table
        self._name = name
        self._keep_seconds = keep_seconds
        self._conflict_retries = conflict_retries
        self._owns_client = client is None
        self._client = boto3.client("dynamodb") if client is None else client
        self._closed = False
        self._lock = threading.Lock()

    @classmethod
    def from_dsn(cls, dsn: DSN) -> DynamoDBCounterStore:
        """Build from ``dynamodb://<table>?name=<name>``.

        What a registered backend is built through. The client comes from the environment's
        credentials and region, as it does for a store built with no client.

        Args:
            dsn: The parsed address.

        Returns:
            The store.

        Raises:
            ConfigurationError: If the DSN names no table.
        """
        if not dsn.target.strip():
            raise ConfigurationError(f"{dsn.raw!r} names no table")
        return cls(dsn.target.strip(), name=dsn.option("name") or dsn.scheme)

    @property
    def name(self) -> str:
        """Short name for this store, used in error reporting."""
        return self._name

    @property
    def table(self) -> str:
        """The name of the table this store counts in."""
        return self._table

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        """Spend every charge, or none of them, in one transaction.

        Args:
            charges: The budgets one call is counted against.
            now: The moment the call was decided at. Not read: nothing is deleted here, and
                the window each charge belongs to is on the charge.

        Returns:
            Whether the charges were applied, and each window's usage as read back: after a
            charge that was applied, by a strongly consistent read that follows the
            transaction; after one that was refused, from the item each failed condition
            returned and a strongly consistent read of the rest.

        Raises:
            CounterUnavailable: If the store is closed, if the charge touches more counters
                than one transaction carries or names a limit too large to count exactly, if
                the service fails or answers something the store cannot read, or if the
                charge was applied and its usage could not then be read. In every case but
                the last, and a request whose answer was lost, nothing was spent.
        """
        client = self._usable()
        counters = self._merged(charges)
        if any(counter.room < 0 for counter in counters.values()):
            # More than a whole limit in one call. No usage leaves room for it, so there is
            # nothing to ask the service but what the counters hold.
            return ChargeResult(False, self._figures(charges, self._read(client, counters)))
        for attempt in range(self._conflict_retries + 1):
            if attempt:
                # Full jitter, so two instances that collided do not collide again in step.
                time.sleep(random.uniform(0, 0.01 * 2**attempt))
            reasons = self._transact(client, counters.values())
            if reasons is None:
                try:
                    held = self._read(client, counters)
                except CounterUnavailable as failure:
                    raise CounterUnavailable(
                        self._name,
                        f"the charge was applied and its usage could not be read: {failure.reason}",
                    ) from failure
                return ChargeResult(True, self._figures(charges, held))
            codes = [reason.get("Code") for reason in reasons]
            if _REFUSED in codes:
                known = self._returned(counters.values(), reasons)
                rest = [key for key in counters if key not in known]
                return ChargeResult(
                    False, self._figures(charges, {**known, **self._read(client, rest)})
                )
            if _CONFLICT not in codes:
                raise CounterUnavailable(
                    self._name, f"the transaction was cancelled for a reason not read here: {codes}"
                )
        raise CounterUnavailable(
            self._name,
            f"the transaction was still in conflict with another after "
            f"{self._conflict_retries + 1} attempts",
        )

    def usage(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        """Read each window's current usage with a strongly consistent read, changing nothing.

        Args:
            charges: The budgets to read.

        Returns:
            One number per charge, in order; zero for a window nothing has been spent in.

        Raises:
            CounterUnavailable: If the store is closed, or the service fails or answers
                something the store cannot read.
        """
        client = self._usable()
        keys = dict.fromkeys(counter_key(charge) for charge in charges)
        return self._figures(charges, self._read(client, keys))

    def close(self) -> None:
        """Release the client, if this store built it. Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> DynamoDBCounterStore:
        """Return the store, so it can be used as a context manager."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the store on the way out of the block."""
        self.close()

    def _usable(self) -> Any:
        """Return the client, refusing a store that has been closed.

        Raises:
            CounterUnavailable: If :meth:`close` has been called.
        """
        if self._closed:
            raise CounterUnavailable(self._name, f"the store over table {self._table!r} is closed")
        return self._client

    def _merged(self, charges: Sequence[BudgetCharge]) -> dict[str, _Counter]:
        """Turn a call's lines into one entry per item, adding together lines that share one.

        Lines for one counter are applied in turn by the stores that hold a lock: the second
        fits only on top of the first. One update of the sum is the same thing when its
        condition is the tightest of theirs, which is what ``room`` holds: for each line, its
        limit less everything the call has added to the counter up to and including it.

        Raises:
            CounterUnavailable: If a limit is too large to count exactly, or the call touches
                more items than one transaction carries.
        """
        merged: dict[str, _Counter] = {}
        for charge in charges:
            if charge.limit >= LARGEST_LIMIT:
                raise CounterUnavailable(
                    self._name,
                    f"budget {charge.key!r} has a limit of {decimal_text(LARGEST_LIMIT)} or "
                    "more, which a DynamoDB number cannot count exactly",
                )
            key = counter_key(charge)
            held = merged.get(key)
            amount = spend(held.amount if held is not None else Decimal(0), charge.amount)
            room = _EXACT.subtract(charge.limit, amount)
            merged[key] = _Counter(
                key=key,
                amount=amount,
                room=room if held is None else min(held.room, room),
                expires_at=charge.window_end + self._keep_seconds,
            )
        if len(merged) > MOST_COUNTERS_IN_A_CHARGE:
            raise CounterUnavailable(
                self._name,
                f"one call is counted against {len(merged)} budgets and a transaction carries "
                f"{MOST_COUNTERS_IN_A_CHARGE}; it is not split, because two transactions are "
                "not all-or-nothing",
            )
        return merged

    def _transact(
        self, client: Any, counters: Iterable[_Counter]
    ) -> list[Mapping[str, Any]] | None:
        """Send one transaction that adds every amount, each only if its counter has room.

        Returns:
            ``None`` when the transaction was applied. When the service cancelled it, and so
            applied nothing, the reason it gives for each action, in the order sent.

        Raises:
            CounterUnavailable: If the request failed in any other way, or the cancellation
                does not carry one reason per action.
        """
        actions = [
            {
                "Update": {
                    "TableName": self._table,
                    "Key": {COUNTER_ATTRIBUTE: {"S": counter.key}},
                    "UpdateExpression": "ADD #used :amount SET #expires = :expires",
                    # An item that does not exist yet has room: the call's own amount was
                    # checked against the limit before the request was built.
                    "ConditionExpression": "attribute_not_exists(#used) OR #used <= :room",
                    "ExpressionAttributeNames": {
                        "#used": USED_ATTRIBUTE,
                        "#expires": EXPIRES_ATTRIBUTE,
                    },
                    "ExpressionAttributeValues": {
                        ":amount": {"N": decimal_text(counter.amount)},
                        ":room": {"N": decimal_text(counter.room)},
                        ":expires": {"N": str(counter.expires_at)},
                    },
                    "ReturnValuesOnConditionCheckFailure": "ALL_OLD",
                }
            }
            for counter in counters
        ]
        try:
            # The token makes the request idempotent for ten minutes, so when the SDK sends it
            # again after a timeout the service counts it once. A new attempt after a
            # cancellation is a new request, and takes a new token.
            client.transact_write_items(TransactItems=actions, ClientRequestToken=uuid.uuid4().hex)
        except ClientError as failure:
            if _code(failure) != "TransactionCanceledException":
                raise self._unavailable(failure) from failure
            reasons = failure.response.get("CancellationReasons")
            if (
                not isinstance(reasons, list)
                or len(reasons) != len(actions)
                or not all(isinstance(reason, Mapping) for reason in reasons)
            ):
                raise CounterUnavailable(
                    self._name,
                    "the transaction was cancelled without one reason for each of its actions",
                ) from failure
            return reasons
        except BotoCoreError as failure:
            raise self._unavailable(failure) from failure
        return None

    def _returned(
        self, counters: Iterable[_Counter], reasons: Sequence[Mapping[str, Any]]
    ) -> dict[str, Decimal]:
        """Read the usage the service handed back with each condition that failed.

        Returns:
            The usage of every counter whose reason carries its item, by key.
        """
        known: dict[str, Decimal] = {}
        for counter, reason in zip(counters, reasons, strict=True):
            item = reason.get("Item")
            if isinstance(item, Mapping) and item:
                known[counter.key] = self._number(item, counter.key)
        return known

    def _read(self, client: Any, keys: Iterable[str]) -> dict[str, Decimal]:
        """Read the usage of each item with strongly consistent reads.

        Returns:
            The usage by key, zero for an item the table does not hold.

        Raises:
            CounterUnavailable: If a request fails, an item holds something that is not a
                usage, or the service leaves keys unanswered after several requests. A key
                the service did not answer for is not a key the table does not hold.
        """
        wanted = list(dict.fromkeys(keys))
        found: dict[str, Decimal] = {}
        for first in range(0, len(wanted), _MOST_KEYS_IN_A_READ):
            pending: Any = {
                self._table: {
                    "Keys": [
                        {COUNTER_ATTRIBUTE: {"S": key}}
                        for key in wanted[first : first + _MOST_KEYS_IN_A_READ]
                    ],
                    "ConsistentRead": True,
                    "ProjectionExpression": "#counter, #used",
                    "ExpressionAttributeNames": _NAMES,
                }
            }
            for attempt in range(_READ_ATTEMPTS):
                if attempt:
                    time.sleep(random.uniform(0, 0.01 * 2**attempt))
                try:
                    answer = client.batch_get_item(RequestItems=pending)
                except (ClientError, BotoCoreError) as failure:
                    raise self._unavailable(failure) from failure
                try:
                    for item in answer["Responses"].get(self._table, ()):
                        key = item[COUNTER_ATTRIBUTE]["S"]
                        found[key] = self._number(item, key)
                    pending = answer.get("UnprocessedKeys")
                except (KeyError, TypeError, AttributeError) as failure:
                    raise CounterUnavailable(
                        self._name, "the service answered a read in a shape not read here"
                    ) from failure
                if not pending:
                    break
            else:
                raise CounterUnavailable(
                    self._name,
                    f"the service left keys unread after {_READ_ATTEMPTS} requests",
                )
        return {key: found.get(key, Decimal(0)) for key in wanted}

    def _number(self, item: Mapping[str, Any], key: str) -> Decimal:
        """Read the usage out of one item as the service returns it.

        Raises:
            CounterUnavailable: If the item holds no usage or one that is not a number of
                zero or more. A count that cannot be read is not treated as zero: that would
                hand the budget back.
        """
        try:
            used = Decimal(item[USED_ATTRIBUTE]["N"])
        except (KeyError, TypeError, InvalidOperation):
            used = Decimal("NaN")
        if not used.is_finite() or used < 0:
            raise CounterUnavailable(
                self._name, f"table {self._table!r} holds a usage for {key} that is not a number"
            )
        return used

    def _figures(
        self, charges: Sequence[BudgetCharge], held: Mapping[str, Decimal]
    ) -> tuple[Decimal, ...]:
        """Answer one figure per line, in the order the lines were given."""
        return tuple(held[counter_key(charge)] for charge in charges)

    def _unavailable(self, failure: ClientError | BotoCoreError) -> CounterUnavailable:
        """Word a failed request as the failure the engine is told about."""
        code = _code(failure) if isinstance(failure, ClientError) else type(failure).__name__
        return CounterUnavailable(self._name, f"{code}: {failure}")


def _code(failure: ClientError) -> str:
    """The service's error code, or an empty string where the response carries none."""
    error = failure.response.get("Error")
    return str(error.get("Code", "")) if isinstance(error, Mapping) else ""
