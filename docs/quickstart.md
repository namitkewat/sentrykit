# Quickstart

**In one minute.**

- A policy set, one `@protect` decorator and one `establish(...)` call are a working setup,
  with no web framework involved.
- A call that asks for more than its principal may have is narrowed, not refused. Alice asks
  for `region="us"` and `limit=500`; both values are rejected, her own defaults `"eu"` and `10`
  fill the gaps, and the call runs.
- The result carries a report under `_authz` that names what was rejected and says the result
  is still valid.
- A principal no policy permits is refused with `AuthzDenied`, and a call with no principal at
  all is refused with `NoContext`.

**Read this when** you want to see sentrykit working end to end before reading how it works.
**Before it:** [Cedar in five minutes](cedar-primer.md). **After it:** [Concepts](concepts.md),
then [Web frameworks](web-frameworks.md) or [Agent tooling](agents.md).

Everything below runs against the core: a policy set held in memory, one decorator, and no
framework. Guarding an HTTP route adds one line and changes none of it — see
[web frameworks](web-frameworks.md).

Which of the proposed arguments survive, and what is filled in for the rest, is decided per
*principal* (who is acting) and per *action* (what they want to do). The allow or deny at the
gate, which is Cedar's answer to the request, is the first step of that same decision.

## Install

```bash
pip install sentrykit
```

### Which cedarpy

sentrykit requires **`cedarpy >= 4.8, < 5`**. cedarpy is the Python binding to Cedar, and the
lower bound is load-bearing rather than cosmetic. One module talks to the binding, and it
does so by name:

- `PolicySet`, `Entities` and `Schema` parse the policy set, the entity graph and the schema
  **once**, at wiring time. Those handles are reused on every decision.
- `validate_policies` type-checks policy.

cedarpy 4.1 has none of those four names: its `is_authorized` takes policy text and entity
JSON on every call instead. A resolver free to choose it installs cleanly and then raises
`AttributeError` the first time a [governor](glossary.md#governor) is built.

4.8 is the lowest release confirmed to carry the whole surface. Which release between the two
introduced it is not pinned down, so the floor sits at the confirmed end of that gap rather
than at the earliest version that might work.

The upper bound is deliberate too. A Cedar major release is where that surface could change,
and sentrykit should be re-verified against it rather than silently resolved into it.

The test suite asserts every name and result shape the engine depends on against whatever
cedarpy is actually installed. A dependency drifting below the floor therefore fails a test
rather than a caller's first protected call.

## 1. Write the policy

Cedar policy logic lives in files under version control. For a first run a string
literal is fine.

These are the two policies [Cedar in five minutes](cedar-primer.md) reads line by line. The
`permit` allows anyone in the role `support` to search orders. The `forbid` refuses every
request from a principal whose `suspended` attribute is true.

```python
POLICIES = """
@id("support-may-search-orders")
permit (
  principal in Role::"support",
  action == Action::"tool.search_orders",
  resource == Tool::"orders"
);

@id("suspended-principals-are-forbidden")
forbid (principal, action, resource)
when { principal has suspended && principal.suspended };
"""
```

Always give a policy an `@id("...")` annotation. Without one, Cedar reports the *determining
policies* — the ones that decided a request — by parser-generated ids (`policy0`, `policy1`,
…). Those shift the moment someone inserts a policy above, which would quietly make your
audit trail wrong.

## 2. Wire the engine

```python
from sentrykit import Entity, EntityRef, install

install(
    POLICIES,
    entities=[
        Entity(EntityRef("Role", "support")),
        Entity(EntityRef("Tool", "orders")),
    ],
)
```

`entities` declares the role and the tool the policies name. An
[entity](glossary.md#entity) is anything Cedar knows by name.

`install` parses eagerly, so a malformed policy raises
[`ConfigurationError`](concepts.md#errors) here at startup rather than silently denying every
request for the rest of the process's life.

## 3. Protect a callable

```python
from sentrykit import protect


@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
def search_orders(customer_id: str, region: str = "eu", limit: int = 100) -> dict[str, object]:
    return {"customer_id": customer_id, "region": region, "limit": limit}
```

`@protect` works on any callable — an HTTP handler, a background job, an agent tool. It
preserves the wrapped signature, so type checkers and framework introspection still see the
original function.

The decorator supplies the *action*, the *resource* (what the action is done to) and the
*proposed arguments*. Who is acting comes from somewhere else.

## 4. Say who is acting

```python
from sentrykit import ArgumentConstraint, ConstraintSet, Principal, establish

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

with establish(alice, channel="agent", request_id="req-1"):
    result = search_orders(customer_id="c-1", region="us", limit=500)
```

`establish` makes alice the principal for every protected call inside the `with` block. The
keyword arguments are the request's environment, and policies read them as the Cedar
[context](glossary.md#context).

Read her two [argument constraints](glossary.md#argument-constraint) as sentences:

- `region` may only be `"eu"`, and her default for it is `"eu"`.
- `limit` must lie between 1 and 50, and her default for it is 10.

`policy=` is the name a rejection is reported under.

Those constraints are resolved per `(principal, action)`: which values alice may pass, and what
to fill in when she passes none. Outside a walkthrough they are rows in a *grant store* — the
mutable store that holds each principal's roles and constraints — rather than a literal. The
store refuses a constraint that no value could satisfy at the write, rather than letting the
next call discover it.

A reviewed `.cedar` file can bound the same argument for *everybody* with an
[argument ceiling](policies.md#argument-ceilings). The two intersect, so the reviewed file
states the maximum and the store says what each principal actually has.

In a real application a *context provider* — the small object a framework integration
contributes — calls `establish` once at the framework boundary. Every protected callable
below it, however deeply nested, is then governed. Nothing has to thread a principal through
its signature.

## 5. Read what happened

Alice asked for `region="us"` and `limit=500`. Policy permits neither, so both were dropped
and replaced with her defaults — the values she may not have are refused, not trimmed to the
nearest one she may. So `limit` is 10, her default, and not 50, her maximum. This is
*narrowing*: reject the value, refill from the principal's own default, and continue. The
call still ran, and says so:

```json
{
  "customer_id": "c-1",
  "region": "eu",
  "limit": 10,
  "_authz": {
    "decision": "allow",
    "action": "Action::\"tool.search_orders\"",
    "resource": "Tool::\"orders\"",
    "rejected": [
      {
        "name": "region",
        "rule": "allow-set",
        "reason": "Value is not one of the permitted values",
        "policy": "grant-eu-only"
      },
      {
        "name": "limit",
        "rule": "maximum",
        "reason": "Value is above the maximum of 50",
        "policy": "grant-page-size"
      }
    ],
    "defaults_applied": { "region": null, "limit": null },
    "narrowed": true,
    "narrowed_arguments": ["region", "limit"],
    "guidance": "This result is valid and was served. The authorization policy adjusted region, limit before the call ran, because the proposed value is not one this principal may use. Report the result as delivered and say which parameters were adjusted; do not retry with the original values."
  }
}
```

The object under `_authz` is the *envelope*: the report of one decision, addressed to the
caller.

That is `summary` verbosity, the default: it names what happened without disclosing values.
At `verbose` the envelope also carries the principal, the processed arguments, the offending
values (`"us"`, `500`) and the real defaults. See [verbosity](concepts.md#verbosity).

### The outcome fields, and why they are separate from `rejected`

The envelope's fields fall into two groups:

- `rejected` and `defaults_applied` are the *exceptions*.
- `narrowed`, `narrowed_arguments` and `guidance` are the *outcome*.

The outcome fields exist because reporting only the exceptions turned out to be actively
misleading. A narrowed call succeeded — the callable ran, on values this principal may use,
and returned real data. An envelope that names only what was refused reads as a failure
report, and a reader acting on it withholds the answer it already has.

`narrowed` is true when the call ran with a value the caller did **not** propose. That is
narrower than "`rejected` is non-empty". Two cases are not narrowing, because nothing was
taken away:

- a rejection that left the argument with a surviving value of the caller's own;
- a default injected for an argument the caller never mentioned.

`narrowed` is omitted entirely when false, so an ordinary allow stays terse.

`guidance` is one sentence, and its opening is conditional:

- When every narrowed argument was refilled from this principal's own entitlement, it says
  the result is **valid**.
- When one was not — the argument was dropped and your callable's own signature default
  filled the slot — it says the result was **served** and names that argument.

In the second case the default was held to the same constraint and satisfies it; a call whose
signature default the rule refuses does not run at all. So the result is within policy either
way, and what the sentence tells you is whose value ran: the policy's, or your own code's.

None of the three carries an argument value or a policy id, so all three are present at every
verbosity above `off`.

The envelope is attached under `_authz` when the result is a mapping. For any other return
type the result is handed back untouched — rewrapping it would change your function's type —
and the envelope is available from `last_envelope()`. That function is the real channel: the
framework providers read it rather than the key, and a route returning a JSON array is
reported through response headers instead. See
[how the envelope reaches you](concepts.md#how-the-envelope-reaches-you-and-why-_authz-is-the-second-best-way).

## 6. Denials

A principal no policy permits is refused at the gate, and the function never runs. Mallory
is in the role `guest`, and the only `permit` is for `support`:

```python
from sentrykit import AuthzDenied

mallory = Principal(id="mallory", roles=("guest",))

with establish(mallory):
    try:
        search_orders(customer_id="c-1")
    except AuthzDenied as exc:
        print(exc.determining_policies)  # [] -- nothing permitted it
```

A `forbid` names itself:

```python
sam = Principal(id="sam", roles=("support",), attributes={"suspended": True})

with establish(sam):
    try:
        search_orders(customer_id="c-1")
    except AuthzDenied as exc:
        print(exc.determining_policies)  # ['suspended-principals-are-forbidden']
```

And with no principal at all, the call is refused rather than run unguarded:

```python
search_orders(customer_id="c-1")  # NoContext
```

That last one is the rule worth internalizing: **forgetting to establish context fails
closed.** A missing provider surfaces immediately instead of leaving a silent hole.

### One call, three outcomes

Steps 5 and 6 are two of the three ways one call can end. Take
`search_orders(customer_id="c-1", region="us", limit=500)` and change only who proposes it:

| Who proposes it | What happens |
| --- | --- |
| A principal in `support` with no argument constraints | **Runs as asked.** The gate allows it, no constraint governs these arguments, and nothing is rejected. |
| Alice: in `support`, with the grant from step 4 | **Narrowed, and continues.** The gate allows it, `region="us"` and `limit=500` are rejected, her own defaults fill the gaps, and the call runs with `region="eu"` and `limit=10`. |
| Mallory: in `guest` | **Refused.** No policy permits it, `AuthzDenied` is raised, and the function never runs. |

```{figure} _static/figures/one-call-three-outcomes.*
:alt: One call, search_orders(customer_id="c-1", region="us", limit=500), proposed by three principals. A support principal with no argument constraints passes the gate and the call runs as asked. A support principal granted only region "eu" and a limit of 1 to 50, with defaults "eu" and 10, passes the gate; both values are rejected, her own defaults fill the gaps, and the call runs with region "eu" and limit 10, not 50. A guest is denied at the gate and the function never runs.
:width: 100%

The same call ends three ways: it runs as asked, it is narrowed and continues, or it is refused.
```

## 7. Async, and threads

Async callables work identically:

```python
@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
async def search_orders_async(customer_id: str) -> dict[str, object]: ...
```

The ambient principal — the one `establish` set for the current call — follows `await` and
`asyncio.to_thread` on its own. It does **not** follow a bare `ThreadPoolExecutor.submit`:
the worker thread starts from an empty context, so every protected call inside it denies. Use
`bind_context` there:

```python
from sentrykit import bind_context

executor.submit(bind_context(reconcile_orders, batch_id))
```

## Configuration

Settings come from `SENTRYKIT_`-prefixed environment variables or from `configure(...)`:

```bash
export SENTRYKIT_VERBOSITY=verbose
export SENTRYKIT_ARG_HANDLING=strict
```

```python
from sentrykit import configure, override_action

configure(verbosity="verbose")
override_action("tool.search_orders", arg_handling="strict")
```

| Setting | Values | Meaning |
| --- | --- | --- |
| `verbosity` | `off` / `summary` / `verbose` / `debug` | How much the `_authz` envelope discloses |
| `arg_handling` | `lenient` / `strict` | Drop a rejected argument, or refuse the call |
| `fail_mode` | `closed` / `open` | What an *engine failure* beside a permit does — see [fail modes](concepts.md#fail-modes) |
| `redaction` | bool | Redact `Sensitive` arguments out of the `_authz` envelope |
| `envelope_on_success` | bool | Attach an envelope to successful calls |
| `audit_scope` | `all` / `exceptions` / `none` | Which decisions are written to the audit sink — see [choosing what is recorded](audit.md#choosing-what-is-recorded) |
| `audit_detail` | `full` / `compact` | How much of a decision a written record keeps |
| `audit_unauthenticated` | bool | Record a call refused for having no principal at all |
| `audit_unauthenticated_limit` | a whole number of at least 1, or unset | The most such records written per action in any sixty seconds, per process; the rest are counted on the next record — see [limiting those records](audit.md#limiting-records-of-calls-with-no-principal) |
| `audit_completion` | `off` / `failures` / `all` | Write a second record saying whether an allowed call returned or raised — see [whether the call ran to the end](audit.md#whether-the-call-ran-to-the-end) |
| `counter_store` | a DSN such as `sqlite://./var/sentrykit.db`, or unset | Where [declared budgets](policies.md#budgets) are counted. Unset by default, and required once a policy declares a budget — see [the counter store](plugins.md#the-counter-store) |

## Skip step 1 entirely

The policy above is the kind every project writes for itself. The common *shapes* ship with
the library as a [policy pack](glossary.md#policy-pack): a role the resource requires,
ownership, a group hierarchy, a delegation, a break-the-glass. They are expressed only in
authorization vocabulary, so they carry no domain of their own:

```python
install(policy_source="pack://", entities=[
    Entity(EntityRef("Role", "support")),
    Entity(EntityRef("Resource", "orders"),
           attributes={"required_role": EntityRef("Role", "support")}),
])
```

`Role::"support"` is now what the resource requires, and anyone the grant store puts in that
role may act on it — with no policy written at all. Union the pack with your own directory
when you need both:

```python
install(policy_source=["pack://", "file://./policies"])
```

See [the shipped policy pack](policies.md#the-shipped-policy-pack) for all thirteen patterns and
the data each one reads.

## Check it before you ship it

```bash
sentrykit policy validate ./policies
```

The command does three things:

- type-checks every `*.cedar` file against your `*.cedarschema`;
- groups the errors by the policy's `@id`;
- warns about formatting drift without rewriting anything.

It exits non-zero on a failure, so it belongs in CI. Otherwise a policy set that cannot
possibly permit anything deploys cleanly and denies every request for the life of the
process.

Add `--app` and it also reads every argument ceiling against the callables your application
protects, so a ceiling on `limt` fails the build instead of bounding nothing:

```bash
sentrykit policy validate ./policies --app myservice.api
```

The same mistake can sit in a grant store, where a per-principal constraint names its
argument. Add `--grants` and the command reads the store's active constraint grants against
the same callables:

```bash
sentrykit policy validate ./policies --app myservice.api --grants jsonfile://./var/grants.json
```

See [what is checked, and when](policies.md#what-is-checked-and-when).

With no directory it validates the shipped pack, which is a quick way to confirm an install.

## Next

- [Concepts](concepts.md) — the pipeline, the two failure kinds, and why the caller proposes
  but the policy decides.
- [Policies & patterns](policies.md) — the shipped pack, grants as data, and administering
  them.
- [Audit & compliance](audit.md) — what a record contains, and the report that queries them.
