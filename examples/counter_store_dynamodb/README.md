# Example: counter_store_dynamodb

A [budget](../../docs/policies.md#budgets) is declared in a policy file and counted in a counter
store. The counter stores that ship with sentrykit count in one process (`memory://`) or in a
file on local disk (`sqlite://`). Instances that share no disk — containers behind a load
balancer, serverless functions — need the count kept somewhere all of them reach, and that store is the
host's to supply. This directory is a worked example of one, on DynamoDB.

**It is sample code.** It is not part of the installed package, it registers nothing through an
entry point, and it carries no compatibility promise. Copy `store.py` into a package of your
own and make it yours. **It is verified against an emulator** (`moto`, in process) **and this
project has not run it against a real AWS account.** [Before relying on it](#before-relying-on-it)
lists what that leaves for you to check.

## Layout

| File | What is in it |
| --- | --- |
| `store.py` | `DynamoDBCounterStore`, and `create_counter_table` for trying it out |
| `../../tests/integration/test_example_counter_store_dynamodb.py` | The conformance kit run over the store, the failures it must turn into `CounterUnavailable`, and two governors spending one budget through one table |

`boto3` is the only dependency beyond sentrykit, and `moto` is needed to run the tests. In this
repository both are in the `all` environment:

```bash
pixi run -e all pytest tests/integration/test_example_counter_store_dynamodb.py --no-cov
```

## What a charge is

A counter store owes one thing: a charge that is atomic and all-or-nothing, across every
process that shares the store. Here a charge is one `TransactWriteItems` request. Each counter
is one item, and the request carries one `Update` for each counter the call is counted against:

```text
UpdateExpression     ADD #used :amount SET #expires = :expires
ConditionExpression  attribute_not_exists(#used) OR #used <= :room
```

`:room` is the limit less the amount, so the condition says the counter has room for this call
and the limit itself may be reached. DynamoDB applies every update or none, and it makes the
comparison and the addition itself, inside the transaction. Nothing is read here and then
written, so two instances cannot both be given the last unit of a budget. A charge of zero is
applied even to a counter at its limit, and a charge larger than its whole limit is refused
without a write.

Two instances, each with a store and a client of its own, sharing one table and one budget of
500 a day:

```python
from datetime import UTC, datetime
from decimal import Decimal

import boto3
from moto import mock_aws

from examples.counter_store_dynamodb import DynamoDBCounterStore, create_counter_table
from sentrykit.budgets import BudgetCharge

NOON = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def refund(amount: int) -> BudgetCharge:
    """What the engine hands a counter store for one refund by ana."""
    return BudgetCharge(
        key="refunds-daily",
        subject='User::"ana"',
        window_start=int(NOON.timestamp()) // 86400 * 86400,
        window_seconds=86400,
        limit=Decimal(500),
        amount=Decimal(amount),
    )


with mock_aws():
    first = boto3.client("dynamodb", region_name="us-east-1")
    second = boto3.client("dynamodb", region_name="us-east-1")
    create_counter_table("sentrykit-counters", client=first)
    one = DynamoDBCounterStore("sentrykit-counters", client=first, name="one")
    two = DynamoDBCounterStore("sentrykit-counters", client=second, name="two")

    for store, amount in ((one, 400), (two, 400), (two, 100), (one, 1)):
        result = store.charge([refund(amount)], now=NOON)
        print(f"{amount:>3} through {store.name}: charged={result.charged} used={result.usage[0]}")

    item = first.scan(TableName="sentrykit-counters")["Items"][0]
    print("counter   ", item["counter"]["S"])
    print("used      ", item["used"]["N"])
    print("expires_at", item["expires_at"]["N"])
    first.close()
    second.close()
```

```text
400 through one: charged=True used=400
400 through two: charged=False used=400
100 through two: charged=True used=500
  1 through one: charged=False used=500
counter    ["refunds-daily","User::\"ana\"",1797206400]
used       500
expires_at 1797296400
```

The same store, held to every obligation of the
[conformance kit](../../docs/plugins.md#the-conformance-kit) with a second store on the same
table as its peer, reports:

```text
counter store: 16 obligations met; optional capabilities: close
```

## The table

One string partition key, and nothing else in the schema:

| Attribute | Type | What it holds |
| --- | --- | --- |
| `counter` | string, partition key | A JSON array of the budget's key (the declaring policy's id), the subject (a principal's uid, or `*` for a shared budget) and the first second of the window |
| `used` | number | What the window holds |
| `expires_at` | number | Seconds since the epoch: the end of the window plus an hour |

The store creates no table. `create_counter_table` creates one with on-demand billing and
time-to-live turned on, for trying the sample; a deployment declares the table with whatever
declares the rest of its infrastructure.

**Time-to-live.** Turn it on for `expires_at`, and DynamoDB deletes the items of windows that
have ended:

```bash
aws dynamodb update-time-to-live --table-name sentrykit-counters \
  --time-to-live-specification "Enabled=true, AttributeName=expires_at"
```

Deletion happens some time after `expires_at`, not at it, and nothing depends on when. The
store never reads `expires_at` and never treats an item as expired: an item still in the table
is counted as it stands. Leave time-to-live off and the store counts exactly the same, and the
table grows by one item for each budget, subject and window.

**IAM.** The store makes two kinds of request. A transaction of `Update` actions is authorized
as `dynamodb:UpdateItem`, and its reads are `dynamodb:BatchGetItem`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["dynamodb:UpdateItem", "dynamodb:BatchGetItem"],
      "Resource": "arn:aws:dynamodb:REGION:ACCOUNT:table/sentrykit-counters"
    }
  ]
}
```

`create_counter_table` also needs `dynamodb:CreateTable`, `dynamodb:DescribeTable` and
`dynamodb:UpdateTimeToLive`, which a running service should not hold.

## Wiring it into a host

Copy `store.py` into your own package — `ourpackage/counters.py` below — and register the class
under a DSN scheme, as any backend is registered. Either with an entry point in your
`pyproject.toml`:

```toml
[project.entry-points."sentrykit.counter_stores"]
dynamodb = "ourpackage.counters:DynamoDBCounterStore"
```

or with the decorator, before `install` runs:

```python
from sentrykit.registry import register_counter_store

from ourpackage.counters import DynamoDBCounterStore

register_counter_store("dynamodb")(DynamoDBCounterStore)
```

Then name the table where the governor is installed:

```python
install(policy_source="file://./policies", counters="dynamodb://sentrykit-counters")
```

A store built from a DSN takes its credentials and region from the environment. To give it a
session, timeouts and a retry policy of your own, build the client and pass the store itself:

```python
import boto3
from botocore.config import Config

client = boto3.client(
    "dynamodb",
    config=Config(connect_timeout=1, read_timeout=2, retries={"mode": "standard"}),
)
install(
    policy_source="file://./policies",
    counters=DynamoDBCounterStore("sentrykit-counters", client=client),
)
```

A charge is made on the decision path, before the governed callable runs, and the request
blocks. The timeouts on that client are how long a call can wait to learn whether it may
proceed.

## What the store does at the edges

- **The figures are read back.** A transaction answers that it was applied or that it was
  cancelled, and returns no totals. The usage a charge reports comes from a strongly consistent
  read made after the transaction, or from the item a failed condition hands back. It is
  current and it is not part of the transaction: another instance's charge that landed in
  between is included, and a read of several counters is not one snapshot of them. Whether the
  charge was applied is the transaction's own answer. `usage` is the same strongly consistent
  read.
- **Lines for one counter are added together.** DynamoDB refuses two actions on one item in a
  transaction. Lines that address the same counter become one update of their sum, under a
  condition that holds exactly when each line would have fitted in turn, so the counter is
  charged once.
- **A charge touches at most 100 counters.** That is the most one transaction carries. A call
  counted against more is refused with `CounterUnavailable` and nothing is charged. It is not
  split, because two transactions are not all-or-nothing.
- **Numbers are exact to 38 digits.** Amounts travel as decimal text and never through `float`.
  A DynamoDB number holds 38 significant digits and sentrykit allows an amount eighteen decimal
  places, so a budget whose limit is below 10^20 is always counted exactly. A limit of 10^20 or
  more is refused with `CounterUnavailable`, never rounded.
- **Every failure is `CounterUnavailable`.** Throttling, a missing table, a network fault, a
  cancellation the store cannot read, a read the service leaves unanswered, an item whose
  `used` is not a number: each is raised, and [`fail_mode`](../../docs/policies.md#when-the-counter-store-fails)
  decides what the call does. None is reported as a refusal, and none as a usage of zero.
- **A collision is tried again.** DynamoDB cancels a transaction when another one holds one of
  its items. The store sends the charge again, up to four more times with a growing random
  wait, and a charge still in conflict after that is a failure.
- **Each request carries its own `ClientRequestToken`.** The token makes a request idempotent,
  so when the SDK resends one after a timeout the service counts it once.

## Before relying on it

What the emulator does not show, and what to check on your own account:

- **Run it against a real table.** `moto` implements the transaction, the condition and the
  cancellation reasons the store reads, and it is not DynamoDB. Four things the store relies on
  are not exercised by the emulator at all: IAM, which it does not enforce; `ClientRequestToken`,
  which it ignores, applying the same token twice; conflicts between concurrent transactions,
  which it never reports; and the 38-digit bound, where it rounds earlier and silently. The
  emulator is also not safe under concurrent requests, so the tests hand it one request at a
  time. What they show is that the store decides a charge inside one request; DynamoDB's
  isolation of concurrent transactions is taken from its documentation.
- **Capacity.** Each item in a transactional write costs two write units, and they are consumed
  when the transaction is cancelled too, which is what a refused charge is. The read after a
  charge costs a strongly consistent read unit for each counter. A call that is counted against
  two budgets and goes ahead is four write units and two read units.
- **Contention on one counter.** A budget shared by everyone is one item that every instance
  writes. Transactions on the same item at the same moment collide, the store retries, and a
  charge that runs out of retries fails, which under `fail_mode="closed"` refuses the call.
  Measure it at your own rate before a hot shared budget depends on it.
- **One Region.** A transaction is atomic in the Region it is made in. On a global table the
  other Regions receive its items as they replicate, so instances in two Regions charging one
  counter are not making one atomic charge between them.
- **The 100-counter bound.** One call is counted against one counter for each budget that
  applies to it, which is rarely more than a handful. A policy set where more than a hundred
  apply to one call cannot be charged by this store.
- **The idempotency window.** A token is honoured for ten minutes. A request whose answer never
  arrives at all is reported as a failure and is not sent again by the store, so a charge can
  be counted that no call used; the count errs towards spent.
- **The clock.** The store reads none. The window a call falls in is worked out by the instance
  that decides it, from its own clock, and windows are aligned to the epoch in UTC. Two
  instances whose clocks disagree by a few seconds disagree about which window a call near the
  boundary belongs to, and nothing else. Time-to-live runs on DynamoDB's clock, and the hour
  added to `expires_at` keeps it from deleting a window that a slow clock is still charging.
