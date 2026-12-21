# Testing your policies

**In one minute.**

- `sentrykit.testing` lets your own test suite say what a policy set is supposed to mean, in
  a line per claim: who may make a call, and what becomes of the arguments they pass.
- The assertion helpers decide a call exactly as `@protect` would and stop there. The callable
  is not invoked, and no audit record is written.
- A failed assertion prints the whole explanation: which policy decided, which rule rejected
  what, and what the principal may pass.
- `recorded()` collects the audit records a real call writes, and `charge` spends a budget
  without making the call.

**Read this when** you have a policy set and want your own test suite to pin what it means.
**Before it:** the [Quickstart](quickstart.md) and [Policies & patterns](policies.md).
**After it:** [Audit & compliance](audit.md), or
[the conformance kit](plugins.md#the-conformance-kit) to test a backend of your own.

A policy set is code, and it changes: a [ceiling](glossary.md#argument-ceiling) is tightened,
a [grant](glossary.md#grant) gains a default, a `forbid` lands above a permit. The helpers
here let a test say what each of those is supposed to mean.

Nothing on this page runs a protected callable or writes an audit record unless it says so.
A test about a refund policy must not issue a refund to find out.

## What is under test

The examples use the [quickstart](quickstart.md)'s wiring: one permit, one protected callable,
and a principal whose grant narrows two arguments.

```python
from sentrykit import (
    ArgumentConstraint,
    ConstraintSet,
    Entity,
    EntityRef,
    Principal,
    install,
    protect,
)

install(
    """
    @id("support-may-search-orders")
    permit (
      principal in Role::"support",
      action == Action::"tool.search_orders",
      resource == Tool::"orders"
    );
    """,
    entities=[Entity(EntityRef("Role", "support")), Entity(EntityRef("Tool", "orders"))],
    audit_sink="memory://",
)


@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
def search_orders(customer_id: str, region: str = "eu", limit: int = 100) -> dict[str, object]:
    return {"customer_id": customer_id, "region": region, "limit": limit}


alice = Principal(
    id="alice",
    roles=("support",),
    constraints={
        'Action::"tool.search_orders"': ConstraintSet(
            arguments={
                "region": ArgumentConstraint(allow=("eu",), default="eu", policy="grant-eu-only"),
                "limit": ArgumentConstraint(minimum=1, maximum=50, default=10, policy="grant-page-size"),
            }
        )
    },
)
mallory = Principal(id="mallory", roles=("guest",))
```

In your suite the `install(...)` call is the one your application makes at startup, pointed at
the same policy directory, and the principals come out of a grant store seeded for the test.
What is asserted below is then the policy you ship, not a copy of it.

## Three lines

```python
from sentrykit.testing import as_principal, assert_narrowed, assert_refused

with as_principal(alice):
    assert_narrowed(search_orders, customer_id="c-1", limit=500, to={"limit": 10})
assert_refused(search_orders, customer_id="c-1", _as=mallory)
```

The first assertion says that alice's `limit=500` is *narrowed*: the value is rejected and
her own default, 10, takes its place. The second says that mallory is refused.

Each helper is written the way the call is written: the callable, then the arguments it would
be passed. It decides the call exactly as `@protect` would — same
[governor](glossary.md#governor), same principal, same binding of arguments to parameters —
and stops there. `search_orders` is never invoked.

There are two ways to say who is asking:

- `as_principal` establishes the ambient principal for a block, as a framework boundary would.
  The *ambient* principal is the one in effect for every call inside the block.
- `_as=` names one for a single question.

Either takes a `Principal` or a bare id, which is a principal with that id and nothing
granted.

| Helper | Passes when |
| --- | --- |
| `assert_allowed(fn, ...)` | the call would run, narrowed or not |
| `assert_refused(fn, ..., error=...)` | the call would be refused — in that way, if `error=` is given |
| `assert_narrowed(fn, ..., to=..., rejected=...)` | it would run, and at least one proposed argument would not survive as proposed |
| `assert_not_narrowed(fn, ...)` | it would run with every proposed argument exactly as proposed |

All four return the [explanation](#why-was-this-refused) they decided on, for anything further
a test wants to assert.

### Refused, and how

`error=` takes an exception class, which also matches its subclasses, or the outcome the
[audit record](audit.md#what-a-record-contains) would carry:

```python
from sentrykit import AuthzDenied, NoContext

assert_refused(search_orders, customer_id="c-1", _as=mallory, error=AuthzDenied)
assert_refused(search_orders, region="us", _as=alice, error="no-valid-arguments")
assert_refused(search_orders, customer_id="c-1", error=NoContext)
```

The first is refused at the [gate](glossary.md#gate): no policy permits mallory.

The second is refused *after* the gate let it through: the one argument alice proposed was
rejected, and sentrykit does not complete a call from defaults when nothing of the caller's is
left.

The third has no principal at all. Forgetting to establish context fails closed, and that
is worth a test of its own.

### Narrowed, and to what

```python
from sentrykit.testing import assert_not_narrowed

assert_narrowed(
    search_orders,
    customer_id="c-1",
    region="us",
    limit=500,
    _as=alice,
    to={"region": "eu", "limit": 10},
    rejected=("region", "limit"),
)
assert_not_narrowed(search_orders, customer_id="c-1", limit=25, _as=alice)
```

- `to=` checks the values the callable would receive, for the names given.
- `rejected=` is exact: those arguments and no others.

Narrowing is defined against the proposal — the arguments the caller passed. So the last line
passes even though `region` is filled in from alice's grant: she left it out, and nothing was
taken away.

## When an assertion fails

The failure is the explanation, so it says which policy decided, which rule rejected what, and
what the principal may pass:

```python
assert_not_narrowed(search_orders, customer_id="c-1", limit=500, _as=alice)
```

```text
AssertionError: expected every proposed argument to be passed as proposed, and limit would be narrowed

allowed, narrowed: Action::"tool.search_orders" on Tool::"orders"
  principal:            User::"alice"
  outcome:              allowed
  determining policies: support-may-search-orders
  proposed:             customer_id='c-1', limit=500
  arguments:            customer_id='c-1', region='eu', limit=10
  narrowed:             limit
  rejected:
    limit: Value is above the maximum of 50 [maximum, grant-page-size], proposed 500
  defaults applied:     region='eu', limit=10
  may pass:
    region: allow=['eu'], policy='grant-eu-only', required=False, has_default=True
    limit: minimum=1, maximum=50, policy='grant-page-size', required=False, has_default=True
```

## Why was this refused?

The same account is available without an assertion around it:

```python
from sentrykit.testing import explain

explanation = explain(search_orders, region="us", _as=alice)
print(explanation.render())
```

```text
refused: Action::"tool.search_orders" on Tool::"orders"
  principal:            User::"alice"
  outcome:              no-valid-arguments
  refused by:           NoValidArguments: no valid arguments remain after policy filtering
  determining policies: support-may-search-orders
  proposed:             region='us'
  rejected:
    region: Value is not one of the permitted values [allow-set, grant-eu-only], proposed 'us'
  may pass:
    region: allow=['eu'], policy='grant-eu-only', required=False, has_default=True
    limit: minimum=1, maximum=50, policy='grant-page-size', required=False, has_default=True
```

`explain` returns an `Explanation` whether the call would run or not — a refusal is part of the
answer, not an exception — and every line above is a field on it:

```python
assert not explanation.allowed
assert explanation.outcome == "no-valid-arguments"
assert explanation.error == "NoValidArguments"
assert [item.name for item in explanation.rejected] == ["region"]
assert explanation.constraints["limit"]["maximum"] == 50
```

`constraints` is the answer to "what may this principal pass": the grant intersected with every
[argument ceiling](policies.md#argument-ceilings) the permitting policies declare, which is the
set the decision actually used. It is `None` when the call was refused at the gate, before any
constraint was read.

Underneath is `Governor.explain`, which takes what `Governor.plan` takes and is there for a
call that is not written as a decorated function:

```python
from sentrykit import get_governor, protected_meta

meta = protected_meta(search_orders)
at_the_gate = get_governor().explain(
    meta.spec,
    principal=mallory,
    action=meta.action,
    resource=meta.resource,
    proposed={"customer_id": "c-1"},
)
print(at_the_gate.render())
```

```text
refused: Action::"tool.search_orders" on Tool::"orders"
  principal:            User::"mallory"
  outcome:              denied
  refused by:           AuthzDenied: denied: action='Action::"tool.search_orders"' resource='Tool::"orders"'
  determining policies: (none)
  proposed:             customer_id='c-1'
  may pass:             (not resolved: refused before the constraints were read)
```

### An explanation is for you, not for the caller

It names the determining policies (the ones that decided the call), the rule behind each
rejection and the whole constraint set, whatever [`verbosity`](concepts.md#verbosity) is
configured. That is what makes it useful in a terminal and in a failing test. It is also
exactly what `verbosity` exists to keep from the other side of the boundary, so do not return
one from a route or a tool. What a caller is told is the
[envelope](glossary.md#envelope).

Because it ends up in terminals and CI logs, the value of a sensitive argument is never in it.
Three kinds of value are replaced with `[redacted]` wherever one would have been shown,
whatever the `redaction` setting says:

- an argument marked `Sensitive`;
- a marked field inside a structured argument;
- an argument named by a masking [obligation](policies.md#obligations).

`redacted` lists what was hidden. The narrowing of such an argument is still reported and
still assertable; its value is not, so `to=` refuses to compare one.

## Asserting on the audit trail

`recorded()` collects the records written while a block runs. They are read back from the
audit sink the governor already writes to — here the `memory://` one the wiring above
configured — masked and chained exactly as they were written:

```python
from sentrykit.testing import recorded

with recorded() as records:
    explain(search_orders, customer_id="c-1", _as=alice)
    search_orders(customer_id="c-1", limit=500, _as=alice)

assert [record.outcome for record in records] == ["allowed"]
assert [item.name for item in records[0].rejected] == ["limit"]
```

One record, from the one real call. The helpers ask and record nothing, which is why a suite
full of them leaves the trail empty.

## Budgets

A [budget](policies.md#budgets) — a limit on how much of an action may be spent in a window —
is tested with the same helpers and an in-memory counter store, which is where the spending
is counted. It is wired for the test the way the sink above is. This example installs a
policy of its own, with one budget on it: up to 500 of `amount` a day for each principal in
`support`.

```python
from datetime import UTC, datetime, timedelta

from sentrykit.errors import BudgetExceeded
from sentrykit.stores import InMemoryCounterStore
from sentrykit.testing import as_principal, assert_allowed, assert_refused, charge

install(
    r"""
    @id("refunds-daily")
    @budget("{\"limit\": 500, \"per\": \"day\", \"of\": \"amount\"}")
    permit (principal in Role::"support", action == Action::"refunds.issue", resource);
    """,
    entities=[Entity(EntityRef("Role", "support"))],
    counters=InMemoryCounterStore(),
)


@protect(action="refunds.issue")
def issue_refund(order_id: str, amount: int) -> dict[str, object]:
    return {"order_id": order_id, "amount": amount}


noon = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)

with as_principal(alice, now=noon):
    assert_allowed(issue_refund, order_id="o-1", amount=500)
    charge(issue_refund, order_id="o-1", amount=500)
    assert_refused(issue_refund, order_id="o-2", amount=1, error=BudgetExceeded)

with as_principal(alice, now=noon + timedelta(days=1)):
    assert_allowed(issue_refund, order_id="o-2", amount=1)
```

The assertions ask and spend nothing: they read the budget and say whether the call would
fit. Reaching a limit takes spending, and doing that through the callable would mean issuing
every refund on the way there. `charge` spends what a call would spend — the same amounts,
against the same budgets, all of them or none — and does nothing else: the callable is not
invoked and no audit record is written. It raises `AssertionError` when the call would be
refused, and `ConfigurationError` when no budget applies to it at all.

The clock is the request's own `now`, which `as_principal` takes like any other part of the
environment. A window is read from it, so moving `now` is how a test crosses into the next
one; nothing has to be patched. An explanation shows the budget as it stands:

```python
with as_principal(alice, now=noon + timedelta(days=1)):
    charge(issue_refund, order_id="o-2", amount=300)
    print(explain(issue_refund, order_id="o-3", amount=120).render())
```

```text
allowed: Action::"refunds.issue" on Resource::"refunds.issue"
  principal:            User::"alice"
  outcome:              allowed
  determining policies: refunds-daily
  proposed:             order_id='o-3', amount=120
  arguments:            order_id='o-3', amount=120
  budgets:
    refunds-daily: 500 of amount per day, for each principal; 300 used, 200 left; this call charges 120
  may pass:             (anything: no argument is constrained)
```

Build a fresh `InMemoryCounterStore` for each test, or call its `reset()` between two cases,
so one test's spending is not another's starting point.

## Testing a backend of your own

Everything above tests a policy. A grant store, an audit sink or a counter store you wrote
yourself is tested against the contract of its kind instead. `sentrykit.testing.conformance`
holds each obligation as a named check, the same checks the shipped backends are held to.
[The conformance kit](plugins.md#the-conformance-kit) shows how to run them and lists what
each kind owes.

## What the helpers ask of your test runner

Nothing. They raise `AssertionError` and import no test framework, so pytest and unittest both
report a failed one as a failure, with the explanation as its message.

One keyword rule: `_as` is always the helper's, and so are `error`, `to` and `rejected` on the
helpers that take them. If your callable has a parameter with one of those names, the helper
refuses to guess which was meant — use `explain` for that callable and assert on what it
returns.
