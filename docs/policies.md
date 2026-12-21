# Policies & patterns

**In one minute.**

- Policy logic is Cedar text in `.cedar` files, loaded from a directory. Several sources
  combine by union.
- sentrykit reads three annotations on a policy: `@obligations` says what must also happen,
  `@constraints` declares an argument ceiling that holds for everybody, and `@budget` says how
  much may be spent in a window.
- A ceiling and a principal's grant intersect, so the tighter of the two applies. A value
  above the ceiling is rejected and, by default, the principal's own default fills the gap.
- Thirteen ready-made patterns ship as a policy pack. Adopting one means putting an attribute
  on an entity.
- Grants — roles, parent edges, attributes and per-argument constraints — are data in a grant
  store. `sentrykit grant` and `sentrykit revoke` change them, and both commands are governed
  by policy and audited.

**Read this when** you are about to write your own policies, adopt a shipped pattern, or hand
out grants. **Before it:** [Cedar in five minutes](cedar-primer.md) and
[Concepts](concepts.md). **After it:** [Testing your policies](testing.md) and
[Audit & compliance](audit.md).

Cedar separates *policy logic* from *entity data*, and sentrykit leans on that split hard:

- **Policy logic lives in files** under version control. It changes by review, and git
  history is the change-control evidence an auditor asks for.
- **Grants are data** in a mutable store. A role is a parent edge (the link Cedar's `in`
  follows from a principal up to the role), a per-argument limit is an attribute, a time-boxed
  grant is a timestamp. "Add role" is CRUD — reviewed policy logic never changes at runtime.

A [policy pack](#the-shipped-policy-pack) ships with the library — RBAC, groups,
ownership, delegation, expiry, break-the-glass, separation-of-duties, JIT elevation, tenant
isolation, suspension, step-up authentication, approval and channels — as *data*, reachable
through the same union as your own directory.

## Loading policy from a directory

```
policies/
  00-base.cedar
  10-support.cedar
  app.cedarschema
  entities.json
```

```python
from sentrykit import install

install(policy_source="file://./policies")
```

Files matching `*.cedar` are read in **sorted order** and concatenated. The order matters:
Cedar numbers policies positionally in the text it parses, and the annotation index that
carries obligations and provenance is keyed by those numbers. Prefixing filenames
(`00-`, `10-`) keeps that order explicit rather than incidental. The sort is by the path's
text, the same on every operating system, so a directory hashes identically on a Windows
laptop and a Linux server.

An *annotation* is a label on a policy, written `@name("value")`. Cedar stores it and never
acts on it.

An `@id` is for people. A decision is joined to its policies by Cedar's own positional id, so
two policies that declare the same `@id` are each still enforced exactly as written — a
ceiling on one is not lost to the other. What a shared id costs is clarity: a refusal that
names `orders` cannot say which one. `sentrykit policy validate` warns about it, and it is
usually a stale copy of a file left in the directory.

sentrykit reads three annotations: `@constraints`, `@obligations` and `@budget`. Cedar accepts
any annotation name and gives none a meaning, so `@constraint`, `@Obligations` or `@budgets`
would parse, validate and enforce nothing; a name one slip from any of the three is refused
at load.

`entities.json` holds the **stable** graph — roles, teams, tools — in Cedar entity JSON. An
[entity](cedar-primer.md#entities-and-in) is anything Cedar knows by name:

```json
[
  {"uid": {"type": "Role", "id": "support"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Tool", "id": "accounts"},
   "attrs": {"required_role": {"__entity": {"type": "Role", "id": "support"}}},
   "parents": []}
]
```

An attribute that refers to another entity is written with Cedar's `__entity` form, as
`required_role` is above — that is what lets a policy test `principal in
resource.required_role`.

An entity object may carry `uid`, `attrs` (or its long spelling `attributes`) and `parents`,
and nothing else. A misspelled key is refused at load rather than read as an entity with no
parents.

Principals never belong here. They arrive per request, materialized from a *grant store* —
the mutable store that holds grants — so one principal's snapshot can never leak into
another's decision.

### Validation at load, not at runtime

A `*.cedarschema` file is a Cedar schema: it declares the entity types, the actions, and
what the context of each action holds. When one is present, the source type-checks the
policies against it and raises `ConfigurationError` naming the offending policy.

Cedar's validator never raises on its own: a policy parse error, a schema parse error and a
genuine type error all come back as data. A source that did not branch on the result would
wire up a policy set that cannot possibly permit anything, and deny every request for the
life of the process.

Turn it off per source with `file://./policies?validate=false`.

Note that `.cedarschema` is Cedar's schema *surface syntax*; the JSON schema form is not
accepted.

## Always give a policy an `@id`

```
@id("support-may-look-up-accounts")
permit (
  principal in Role::"support",
  action == Action::"tool.lookup",
  resource == Tool::"accounts"
);
```

Without it Cedar reports determining policies as `policy0`, `policy1`, … — positional ids
that shift the moment someone inserts a policy above, which would quietly make your audit
trail wrong.

Cedar does **not** enforce `@id` uniqueness. When several sources are unioned, sentrykit
namespaces declared ids as `<source>/<id>` so two sources declaring the same name stay
distinguishable.

## Obligations

An obligation says what must *also* happen when a call is permitted. The policy below lets
support look up accounts and attaches two: `hmac:account` has the `account` argument masked
before the audit write, and `notify:secops` is handed to your application to carry out. An
obligation is declared on the policy, because "you may do this, provided X" is reviewed logic
rather than mutable grant data.

```
@id("support-may-look-up-accounts")
@obligations("hmac:account, notify:secops")
permit (
  principal in Role::"support",
  action == Action::"tool.lookup",
  resource == Tool::"accounts"
);
```

One comma-separated `@obligations` annotation, not several — Cedar rejects a repeated
annotation key outright. Each entry is `verb:target`:

- **Masking verbs** — `mask`, `redact`, `partial`, `hmac`, `tokenize` — are consumed by
  sentrykit before the audit write. See [Audit & compliance](audit.md).
- **Everything else** — `notify:secops`, `justify` — is carried on the `_authz`
  [envelope](glossary.md#envelope), the report the caller receives, and on the audit record,
  for your application to discharge.

Obligations come from the determining **permit** policies of a call that proceeds — the
permits that decided it. A determining `forbid`'s obligations belong to the denial record
instead: they describe what must happen about a refusal, not about a call.

```python
result["_authz"]["obligations"]   # ['hmac:account', 'notify:secops']
```

## Argument ceilings

An argument ceiling is a bound on an argument that holds for everybody, written in the
reviewed policy file: "nobody's `limit` exceeds 100 for this action".

Cedar's gate can only **deny**. An argument ceiling is the one thing a policy can declare that
reaches sentrykit's [narrow-and-continue](glossary.md#narrowing) path instead. "You asked for
500, you may not have that — here is the call at what you may have" is not expressible as a
`forbid`, because a `forbid` refuses the call.

A ceiling is declared in a `@constraints` annotation whose value is a compact JSON object
mapping an argument name to the rules that bound it:

```
@id("support-may-search")
@constraints("{\"limit\": {\"maximum\": 100}, \"region\": {\"allow\": [\"eu\", \"us\"]}}")
permit (
  principal in Role::"support",
  action == Action::"tool.search",
  resource == Tool::"orders"
);
```

The JSON is a Cedar string literal, so its quotes are escaped — that is Cedar's annotation
grammar, not a sentrykit convention.

This one says that a search this permit allows never runs with a `limit` above 100, or with a
`region` other than `eu` or `us`.

A ceiling may set `allow`, `deny`, `pattern`, `minimum`, `maximum`, `max_length`, `min_items`,
`max_items`, `each` and `required`. The value of `each` is another object of rules, for the
elements of a list argument — `{"regions": {"max_items": 5, "each": {"allow": ["eu", "us"]}}}`
— and it may set any of those but `required`; see
[Rules for a list](concepts.md#rules-for-a-list).

A ceiling may **not** set a `default`. A default is a value, often a per-principal one —
someone's tenant id — and values belong in grant data. That is why the caller-facing error
tells you a default exists without telling you what it is.

Narrowing is what happens next, and it is reject-and-refill rather than a clamp. A proposal
above the ceiling is rejected like any other constraint violation, and under the default
`arg_handling="lenient"` the principal's **own default** fills the gap. The value the call
runs with is that default, not the ceiling it breached — they coincide below only because this
principal's grant happens to default to 100:

```python
plan = governor.plan(spec, principal=support, action=SEARCH, resource=ORDERS,
                     proposed={"limit": 500, "region": "eu"})
plan.processed["limit"]      # 100 -- the grant's default, within the policy's ceiling
plan.rejected[0].policy      # 'support-may-search' -- the reviewed file that bounded it
```

One interaction to know about: narrowing **refines** a proposal, it does not replace one. If
every argument the caller supplied is rejected, the call is refused with `NoValidArguments`
rather than completed from defaults — see [Errors](concepts.md#errors) for why. A ceiling does
not change that rule; it narrows the part of a proposal that stands.

### A ceiling bounds the callable's own default too

If the principal's grant holds no default, there is nothing for sentrykit to put in the gap, so
it passes nothing for that parameter — and Python fills the slot from the signature. A ceiling
governs that value as well:

```python
@protect(action='Action::"orders.search"', resource='Tool::"orders"')
def search(q: str = "", limit: int = 1000) -> dict[str, object]: ...
```

Under a ceiling of `limit: {maximum: 10}` this is refused, with `SignatureDefaultRejected`
naming `limit` and reporting that the rule came from reviewed policy text rather than from
grant data. It is refused whether the caller proposed `limit=500` or omitted `limit` entirely,
because in both cases the only value available for a bounded parameter is one the bound
refuses.

That is what makes a ceiling the maximum it claims to be. Without the check the first case
would have run at **1000** — more than the 500 the caller was refused. The second would have
reported a clean allow, with nothing in the envelope or the record to say a declared bound
had been passed over. A reviewed file is the artifact a change-control process signs off on,
and it has to mean what it says against the code it governs.

When the signature default *does* satisfy the ceiling, the call runs on it and the envelope
names the parameter:

```python
plan.signature_defaults      # ('limit',) -- the value came from the code, and policy agreed
```

`processed` deliberately does not carry it: that field is the set sentrykit decided and passed,
and this is a slot it declined to fill. Keeping them apart is what lets you tell a
policy-supplied value from an application-supplied one.

### A ceiling narrows; it never widens

Policy-declared ceilings and grant-held constraints **intersect**. Allow-sets intersect,
deny-sets union, bounds move inward, `required` is sticky, and two patterns must both match in
full. A grant that permits `limit` up to 10 stays capped at 10 under a ceiling of 100 — the
tighter of the two always applies, in either direction. A grant that sets no maximum of its
own is bounded by the ceiling alone: up to 100, and a value above that is rejected.

```{figure} _static/figures/ceiling-and-grant.*
:alt: Values of the argument limit on one axis. A ceiling in a reviewed .cedar file says nobody may pass more than 100. A grant in the grant store capped at 10 stays capped at 10, because the grant is the tighter of the two. A grant with no maximum of its own is bounded at 100 by the ceiling, and a value above it is rejected. The two intersect, so the reviewed file states the maximum and a grant can only tighten it.
:width: 100%

A ceiling in reviewed policy text and a grant in the store intersect: the tighter bound applies.
```

That is deliberately inverted relative to Cedar's own semantics, where two permits *widen*
what is allowed. If you want one policy's bound to override another's, the answer is to write
the grant row rather than to mark a precedence inside the annotation. A combination order
expressed in data is the first step toward a combination language, and the reviewed file
should state the maximum anyone may have.

| | lives in | mutable? | reviewed? |
| --- | --- | --- | --- |
| **Ceiling** — nobody's `limit` exceeds 100 for this action | `.cedar` annotation | no, needs a deploy | yes, in git |
| **Grant** — *this* principal's `limit` is 20, tenant `acme` | grant store | yes, via the admin API | no |

### What is checked, and when

Cedar does not type-check annotation values at all — a policy carrying a nonsense one
validates clean. So every check is sentrykit's, and every one of them happens **at load**,
where a bad declaration fails at wiring rather than silently enforcing nothing:

- The value parses as a JSON object of objects.
- Every rule named is one a ceiling may set. A `default` is refused by name.
- Every value type-checks, and the resulting constraint is self-consistent — the same check a
  grant store runs at the write.
- A declared `pattern` compiles and carries no backreference. A ceiling's pattern is composed
  with the principal's own, which renumbers its groups.
- The annotation is on a `permit`. A determining `forbid` has already refused the call, so a
  ceiling there could never apply, and a silent no-op is exactly what leaves a reviewer
  believing a bound is enforced.

`sentrykit policy validate` runs the same load, so a broken ceiling fails the command.

One thing a policy directory cannot say on its own is whether an argument name is right.
`{"limt": {"maximum": 100}}` loads, type-checks and bounds nothing, because a policy file
names arguments and knows nothing about signatures. Give the command your application and it
compares the two:

```bash
sentrykit policy validate ./policies --app myservice.api
```

```text
policy validate: policies
  policies: 1 file(s) matching '*.cedar'
  schema:   desk.cedarschema
  app:      myservice.api (2 protected callable(s))
  error: policy 'search-ceiling': the ceiling names 'limt', but myservice.api.search_orders (Action::"desk.search") has no parameter of that name, so it bounds nothing (parameters: limit, query, status)
  validation: passed
  arguments:  failed - 1 ceiling argument(s) no protected callable accepts
```

`--app` names a module to import, the way a server would be pointed at it, from the working
directory. Importing is what protects a callable, so nothing here depends on the framework
the application is written for. Repeat the option for an application spread over several
modules. Write `module:factory` when routes are only registered once the application is
built: a factory that is a plain function is called with no arguments.

The command exits non-zero in three cases:

- a ceiling names an argument nothing accepts;
- the module does not import;
- what was imported protects no callable at all — a check against nothing would pass.

Which callables a ceiling is compared with follows the head of the policy that declares it:

| The policy's head | Compared with | A name nothing there accepts |
| --- | --- | --- |
| `action == Action::"a"` | the callables protected as `a` | an error |
| `action in Action::"a"`, `action in [Action::"a", Action::"b"]` | the callables protected as an action named | an error when no callable at all accepts it; a warning when only a callable protected as some other action does |
| no action named | every protected callable | an error |

`in` reaches whatever the entity graph makes a member of a named action, and no policy file
says what that is. So an `in` head is given the benefit of the doubt wherever an action group
could explain what the command sees, and an error is kept for what is certain. Two cases are a
warning rather than a failure for the same reason:

- a ceiling for an action the application does not protect, since one policy directory can
  serve two applications;
- a name nobody has under an action nothing is protected as.

A callable that takes `**kwargs` accepts any name. A parameter the framework supplies — one
marked `Injected` — is reported as an error of its own kind: the parameter exists, no caller
proposes it, and a rule never sees it.

`sentrykit policy starter argument-ceilings` prints two annotated ceilings to start from. See
[Starters](#starters).

The same mistake can be made in the other place a constraint lives. A principal's own
constraints are [grant data](#per-argument-grants) in a store. A `constraint` grant on `limt`
is stored and bounds nothing. It passes the check the store runs at the write, because that
check asks whether any value could satisfy the constraint, not whether the name is real. With
the ceiling above corrected, name the store as well and the command reads it:

```bash
sentrykit policy validate ./policies --app myservice.api --grants jsonfile://./var/grants.json
```

```text
policy validate: policies
  policies: 1 file(s) matching '*.cedar'
  schema:   desk.cedarschema
  app:      myservice.api (2 protected callable(s))
  store:    jsonfile (2 active constraint grant(s))
  error: grant 8d3f6c1e2a4b4f0e9c7a5b1d2e3f4a5b to User::"ana" for desk.search: the constraint names 'limt', but myservice.api.search_orders (Action::"desk.search") has no parameter of that name, so it bounds nothing (parameters: limit, query, status)
  validation: passed
  arguments:  passed - every ceiling argument is one a callable accepts
  grants:     failed - 1 constraint grant argument(s) no protected callable accepts
```

`--grants` takes a grant store DSN — the `scheme://target` string that names a backend — and
it is the same one `sentrykit grants` takes as `--store`. It needs `--app`: a grant names an
argument, and only an application says which arguments exist, so `--grants` alone is a usage
error.

The command reads every `constraint` grant in the store, for every principal, that is neither
revoked nor expired at that moment. It compares the argument each one names with the callables
a governed call would apply that grant to:

| The grant's action | Compared with | A name nothing there accepts |
| --- | --- | --- |
| one action, as a uid or a bare id | the callables protected as that action | an error; a warning when the application protects no callable as that action, since one store can serve two applications |
| `*`, every action | every protected callable | an error |

`**kwargs` and `Injected` are read exactly as they are for a ceiling. The command exits
non-zero when any grant names an argument nothing accepts.

A finding names the principal, the grant's id — the one `sentrykit revoke` takes — the action
and the argument. It never prints the constraint's rules: an allow-set can list the very
values it fences off, and this report is written into build logs. With `--json` the findings
are `unbound_grant_arguments` and `grant_warnings`, beside `grant_store` and
`constraint_grants`; the four keys are present when `--grants` was given.

What the check does not do:

- **It reads the store as it is at that moment.** A grant made a minute later is not covered
  until the command runs again. A constraint grant made with
  [`sentrykit grant --constraint ... --app`](#granting-a-constraint) is compared at the write,
  by this same rule, so it is not one this check will report. One made without `--app`, or
  by your own code through `store.grant(...)`, is compared by nobody until this command
  runs, so run the check after the step that writes them as well as in the build.
- **It needs a store that can list its grants.** The shipped stores can. One that cannot
  fails the command by name rather than passing as though it held nothing; see
  [What a backend can rely on](plugins.md#what-a-backend-can-rely-on).
- **It compares names, not rules.** Whether a constraint could be satisfied at all is the
  store's check, at the write.

### Ceilings and the fail-open path

The *fail mode* is the setting that says what happens when a policy cannot be evaluated:
`closed`, the default, refuses the call, and `open` lets it proceed where another permit
matched cleanly.

A ceiling binds through the permit that declares it, so a ceiling whose permit failed to
evaluate does not apply. A governor whose bundle declares any ceiling therefore refuses an
engine failure under **either** fail mode, rather than proceeding on some other permit
without the bound at the moment the engine is least trustworthy. See
[Fail modes](concepts.md#fail-modes).

## Budgets

Cedar answers a boolean question about one request, and it keeps nothing between requests. So
no policy can say *five hundred a day* or *twenty calls a minute*: the evaluator cannot count.
A budget is that statement, written on the permit it bounds, and sentrykit does the counting.

```
@id("refunds-daily")
@budget("{\"limit\": 500, \"per\": \"day\", \"of\": \"amount\"}")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);

@id("search-rate")
@budget("{\"limit\": 20, \"per\": \"minute\"}")
permit (principal, action == Action::"orders.search", resource);
```

The first says anyone in support may issue refunds, up to 500 of `amount` a day each. The
second says anyone may search orders, twenty calls a minute each. The value of `@budget` is one
JSON object:

| Key | Value | Meaning |
| --- | --- | --- |
| `limit` | a positive number | The most that may be spent in one window. Required. |
| `per` | `"minute"`, `"hour"`, `"day"`, or a positive whole number of seconds | The window. Required. |
| `of` | an argument name | The budget is the sum of that argument. Left out, it counts calls. |
| `scope` | `"principal"` or `"everyone"` | `principal`, the default, gives each principal a budget of their own. `everyone` is one budget shared by every caller the permit matches. |

A budget needs two things beside it:

- **The policy must declare an `@id`**, because the count is kept under it. Editing the file,
  or adding a policy above this one, then leaves the count where it is, and renaming the
  policy starts it again.
- **The deployment must name a counter store**, which is where the count lives:

```python
install(policy_source="file://./policies", counters="sqlite://./var/sentrykit.db")
```

or `SENTRYKIT_COUNTER_STORE=sqlite://./var/sentrykit.db`. A policy set that declares a budget
does not load without one, and no in-memory counter is assumed in its place: a counter kept in
each of four worker processes is four times the budget. See
[the counter store](plugins.md#the-counter-store) for the two that ship and
[Deployment](deployment.md#which-backend-fits-which-shape) for which fits where.

Nothing changes in the application:

```python
@protect(action="refunds.issue")
def issue_refund(order_id: str, amount: int) -> dict[str, object]: ...

with establish(alice):
    issue_refund(order_id="o-1", amount=300)   # runs: 300 of 500 spent
    issue_refund(order_id="o-2", amount=200)   # runs: 500 of 500 spent
    issue_refund(order_id="o-3", amount=50)    # BudgetExceeded: nothing is spent, nothing runs
```

### What is counted, and when

A call is counted **last**: after the gate has allowed it and after its arguments have been
filtered, defaulted and validated. Two things follow. A call that some other rule refuses
spends nothing. And what is summed is the value the callable is about to receive — the decided
value, after any narrowing, or the callable's own signature default where sentrykit passes
nothing for that parameter. A proposal of 400 that is rejected and refilled with the
principal's default of 25 spends 25.

A budget that sums an argument needs a number to sum. The call is refused with
`ArgumentRejected` when:

- the value is not a number, is a `bool`, is NaN or infinite, or is negative;
- the call has no value for that argument at all;
- the number is too fine or too large to be summed exactly — one with more than eighteen
  decimal places, or with more than thirty-one digits before them.

A call that cannot be counted is not let through uncounted, and a negative amount must never
add room.

When several permits decide a call, **each one's budget is charged, and all of them must have
room**. The charge is all-or-nothing: if any budget has no room, none is spent. A second
permit never buys room the first did not leave — the rule ceilings follow, and inverted
relative to Cedar for the same reason.

A probe and an explanation spend nothing. `Governor.plan(..., record=False)` and
`Governor.explain(...)` read each budget and answer from what is there, so
[the testing helpers](testing.md#budgets) can ask whether a call would fit without making it.
An explanation says how much is left:

```text
allowed: Action::"refunds.issue" on Resource::"refunds.issue"
  principal:            User::"alice"
  outcome:              allowed
  determining policies: refunds-daily
  proposed:             order_id='o-2', amount=120
  arguments:            order_id='o-2', amount=120
  budgets:
    refunds-daily: 500 of amount per day, for each principal; 300 used, 200 left; this call charges 120
  may pass:             (anything: no argument is constrained)
```

### When a budget has no room

The call is refused with `BudgetExceeded`, whose `retry_after_seconds` says how long until the
window resets. A web boundary renders it as a
[429 with `Retry-After`](web-frameworks.md#refusals); an agent boundary renders it as it
renders any refusal, with the same number in the envelope.

The caller is told when to come back and nothing about what has been spent. For a shared
budget that is other callers' activity, so the error does not carry it at all. The
[audit record](audit.md#budgets) does, for the operator.

A call that asks for more than a budget's whole limit is refused in every window. The error is
the same one, and `retry_after_seconds` is still when the current window ends.

### What a budget does and does not promise

- **Windows are fixed, and aligned to the clock in UTC.** `day` is a calendar day in UTC and
  `minute` starts on the minute, so every worker computes the same window with nothing to
  coordinate. The price is the boundary: a caller who spends a whole budget in the last
  seconds of one window and another in the first seconds of the next has spent **twice the
  limit** in a short span. If the limit is a hard ceiling on any twenty-four hours, declare
  half of it.
- **Amounts are summed exactly.** A limit and an amount are read as decimal numbers, so `0.1`
  three times fits a limit of `0.3`. Count money in **whole minor units** all the same —
  cents, not dollars: a float that already carries a rounding error arrives carrying it.
- **A call is counted when it is allowed, before it runs.** This is pre-action authorization,
  so a callable that then raises has still spent its share. Likewise, if the audit record of
  an allowed call cannot be written and the call is refused for that, the budget stays spent.
  There is no refund path, and counting a call that did not happen is the safe way to be
  wrong.
- **A budget belongs to its policy.** A permit that names several actions has one budget
  across all of them, and two permits for one action each have their own.
- **A budget counts principals.** A call with no principal is refused before any policy is
  consulted, so a budget is not a defence against anonymous traffic. That belongs in front of
  the application.
- **A per-principal budget keeps one counter for each principal that calls, per window.**
  Counters for windows that have ended are dropped by the store.

### When the counter store fails

A counter store that cannot be reached is an engine failure, and
[`fail_mode`](concepts.md#fail-modes) arbitrates it:

- Under `closed`, the default, the call is refused, with an `engine-error` outcome.
- Under `open` the call goes ahead, the failure is logged, and the record of the call says
  so: its `engine_errors` names the store and each budget is listed with a `status` of
  `not-charged`.

One case is refused under either mode, as it is for ceilings. A budget binds through the
permit that declares it, so where a policy fails to *evaluate* the engine cannot say which
budgets apply. A governor whose policies declare any budget therefore refuses that engine
failure rather than let the call through on another permit with nothing counted.

### What is checked at load

Cedar does not read an annotation's value, so every check is sentrykit's and each one fails
the load:

- The value is one JSON object, with no key repeated and no key a budget does not have.
- `limit` is a positive, finite number and `per` is a named window or a positive whole number
  of seconds.
- The annotation is on a `permit`. A `forbid` that is determining has already refused the
  call, so there is nothing left to count.
- The policy declares an `@id`, and no other budget is declared under the same one.
- The annotation is spelled `@budget`. `@budgets` and `@Budget` parse, mean nothing to Cedar,
  and are refused by name.
- A counter store is wired.

`sentrykit policy validate` runs the same load and says each budget back in words. Given your
application it also compares the argument a budget sums with the callables its policy reaches,
by [the rule a ceiling's arguments are compared by](#what-is-checked-and-when). The mistake
costs more here than it does for a ceiling: a ceiling on a misspelled argument bounds nothing,
while a budget that sums one cannot be counted, so every call its policy permits is refused.

```bash
sentrykit policy validate ./policies --app myservice.api
```

```text
policy validate: policies
  policies: 1 file(s) matching '*.cedar'
  schema:   desk.cedarschema
  app:      myservice.api (2 protected callable(s))
  budget:   refunds-daily: 500 of amuont per day, for each principal
  budget:   search-rate: 20 calls per minute, shared by everyone
  error: policy 'refunds-daily': the budget meters 'amuont', but myservice.api.refund (Action::"desk.refund") has no parameter of that name, so every call it permits is refused (parameters: amount, order_id)
  validation: passed
  arguments:  passed - every ceiling argument is one a callable accepts
  budgets:    failed - 1 budget argument(s) no protected callable accepts
```

With `--json` the budgets are listed under `budgets`, and the findings are
`unbound_budget_arguments` and `budget_warnings`; the three keys are present when a policy
declares a budget.

Where [several sources are composed](#composing-several-sources), a policy's id carries its
source's name — `policies/refunds-daily` — and that is the id the count is kept under, so two
sources may each declare a `refunds-daily` and keep separate counts.

`sentrykit policy starter budgets` prints both shapes, annotated, to start from. See
[Starters](#starters).

## Composing several sources

```python
install(policy_source=["file://./policies/base", "file://./policies/tenant-a"])
```

Sources compose by **union**. There is deliberately no source precedence, and adding one
would be a mistake: Cedar's `forbid` always beats any `permit`, so an override is expressed
as a `forbid` and the result is the same whichever order the sources are read in. That
order-independence is what makes merging policy from several places safe at all.

```cedar
// policies/tenant-a/20-restrictions.cedar
@id("no-lookups-outside-business-hours")
forbid (principal, action == Action::"tool.lookup", resource)
unless { context.now_hour >= 9 && context.now_hour < 18 };
```

`now_hour` is a context key the host establishes for this example, as in
`establish(principal, now_hour=11)`. The engine itself supplies `now`, `channel` and `args`.

Two sources declaring the *same* entity identically is fine — several policy directories may
each need `Role::"admin"` to exist. Declaring it **differently** is a `ConfigurationError`: an
ambiguous graph is a wiring fault, and which of the two definitions won would decide requests.

Source names namespace policy ids, so members of a union must have distinct names. A
`file://` source is named after its directory, which usually makes that automatic; set
`?name=` when two directories share a basename.

## The shipped policy pack

Thirteen patterns ship with sentrykit. They reach a governor as an ordinary policy source, so
there is nothing special about them:

```python
install(policy_source=["pack://", "file://./policies"])
```

The union namespaces their ids as `pack/<id>`, so an audit record says which artifact decided
a call. Note *where* that spelling appears: Cedar reports the raw `@id` it parsed, so a
decision's `determining_policies` reads `rbac-required-role`, while the record's `provenance`
carries `{"policy_id": "pack/rbac-required-role", "source": "pack", ...}`. The namespace is
sentrykit's hygiene applied to the index, not a rewrite of the policy text.

Drop the DSN and the pack is not there.

Take a subset when you want one:

```python
install(policy_source=["pack://rbac,ownership", "file://./policies"])
```

### Every pattern is attribute-driven

A shipped pack cannot know your role names, your resource types or your actions, so **none of
its policies name any**. Each one reads the shape of the request instead: the *resource*
declares what it requires, the *grant store* supplies the principal's edges and attributes,
and the *context* supplies `now`, `channel`, `break_glass`, `on_behalf_of`, `justification`,
`auth_time`, `acr` and `approved_by`.

Adopting a pattern is therefore a matter of putting an attribute — a named value — on an
entity, which is data. To adopt `rbac`, for example, give a resource a `required_role`. The
pack's own logic stays reviewed in version control, exactly like your own.

| Pattern | What it decides | Data it reads |
| --- | --- | --- |
| `rbac` | A principal holding the role the resource requires may act on it. | `resource.required_role` |
| `groups` | A member of the group the resource belongs to may act on it, at any depth. | `resource.group` |
| `ownership` | The owner of a resource may act on it; ownership is not inherited. | `resource.owner` |
| `delegation` | A principal may act on behalf of its delegator, but only within the delegated scope, only while naming that delegator, and only until the delegation lapses. | `principal.delegated_by`, `principal.delegated_actions`, `principal.delegation_expires`, `resource.required_role`, `context.on_behalf_of`, `context.now` |
| `expiry` | An entitlement window that refuses the call outside its bounds. | `principal.entitlement_starts`, `principal.entitlement_expires`, `context.now` |
| `break-glass` | An emergency-only resource is refused outright — to every other permit as well — unless the principal is entitled to the emergency, raises the flag and carries a justification. | `resource.emergency_only`, `resource.emergency_role`, `context.break_glass`, `context.justification` |
| `separation-of-duties` | A conflicting role is refused the resource outright, and nobody approves what they prepared themselves — nor does an agent acting for whoever prepared it. | `resource.conflicting_role`, `resource.prepared_by` |
| `jit-elevation` | A principal holds an elevated role for a window, and is refused once the window closes. | `principal.elevation_role`, `principal.elevation_until`, `resource.required_role`, `context.now` |
| `tenant-isolation` | A resource that belongs to a tenant is refused to every principal outside that tenant, including one that belongs to no tenant at all. | `resource.tenant`, `principal.tenant` |
| `suspension` | A suspended principal is refused everything, and so is a call made on behalf of a suspended delegator. | `principal.suspended`, `principal.delegated_by`, `context.on_behalf_of` |
| `step-up` | A resource is refused unless the caller authenticated recently enough, and at the authentication context class the resource names. | `resource.max_auth_age`, `resource.required_acr`, `context.auth_time`, `context.acr`, `context.now` |
| `approval` | A resource that requires approval is refused until the request names who approved it, and that approver holds the role the resource names. | `resource.requires_approval`, `resource.approver_role`, `context.approved_by` |
| `channel` | A resource is refused on every channel other than the ones it lists. | `resource.channels`, `context.channel` |

Every timestamp is **epoch seconds**. `coerce_value` renders each `datetime` that way and the
engine injects `now` into the environment on every decision, so a TTL condition is a Cedar
integer comparison. Cedar has no ordering on strings, so an ISO timestamp could not be
compared at all.

Every expiry in the pack is written as "refused unless the clock shows the window is open".
The engine always supplies `now`, so in practice that reads the same as "refused once the
window has closed". The difference is a request that somehow carries no clock: it cannot show
a window is open, and a principal with an expiry is then refused rather than waved through.

```python
from sentrykit.policy import PATTERNS

PATTERNS["break-glass"].policy_ids
# ('emergency-resource-forbidden-outside-break-glass', 'break-the-glass')
PATTERNS["break-glass"].requires
# ('resource.emergency_only', 'resource.emergency_role', 'context.break_glass',
#  'context.justification')
```

### Most of the pack forbids

Ten of the thirteen patterns contribute a `forbid`, and those are the part that does the
containing.
Among the first eight:

- `delegation-outside-scope-forbidden` — without it, a delegated principal could reach the
  plain RBAC permit and ignore the scope it was delegated. The forbid is what makes a
  delegation *bound* an agent rather than merely add to it.
- `delegation-undeclared-forbidden` — a principal that *is* a delegate must name its
  delegator in `on_behalf_of` on every call. Without it the agent could leave the
  declaration out and be let through by any other permit it qualifies for, with nothing on
  the record to say it was acting for someone.
- `emergency-resource-forbidden-outside-break-glass` — this is what makes an emergency-only
  resource emergency-only. It fires unless the principal holds the emergency role, raised the
  flag *and* gave a justification, and forbid beats every permit — so raising the flag does
  not hand the resource to an ordinary role, an owner or a group member.
- `entitlement-expired-forbidden`, `sod-conflicting-role` — the same shape.
- `jit-elevation-expired-forbidden` — refuses the resources that require the role the
  elevation was *to*, once it lapses. A resource that requires some other role the principal
  genuinely holds is unaffected.
- `sod-delegate-of-preparer-approval` — four eyes means two people, so an agent acting for
  whoever prepared a thing cannot approve it either.

The five after those — `tenant-isolation`, `suspension`, `step-up`, `approval` and `channel` —
are forbids and nothing else. Each is layered over whatever permits exist, permits nothing
itself, and is inert for a principal or a resource that carries none of its attributes. They
have a section each below.

### Break-the-glass takes three things, not one

```python
with establish(ana, channel="web", break_glass=True, justification="incident 4471"):
    open_vault(item="master-key")
```

The principal must be in the resource's `emergency_role`, the caller must raise
`break_glass`, and the justification must be non-empty. A permit conditioned on the flag
alone would authorize **anyone**: the flag is caller-supplied and a Cedar `permit` needs no
base entitlement to fire. The permit carries `notify:secops` and `record:justification` as
mandatory obligations, so a call that proceeds this way cannot proceed quietly.

The same three things are what stand the `forbid` down, and nothing less. If raising the flag
alone were enough to lift it, a resource marked both `emergency_only` and, say,
`required_role` would be open to anyone holding that ordinary role who set the flag — no
emergency entitlement, no justification, no obligation. "Non-empty" is the whole of what the
policy can check about a justification; whether it is a good one is for whoever reads the
alert.

### Tenant isolation

A resource that declares a `tenant` is refused to every principal whose `tenant` is not that
same tenant — including a principal that carries none. It is adopted with one attribute on
each side: the resource's in your entity graph, the principal's as a grant.

```python
ACME = EntityRef("Tenant", "acme")

store.grant(GrantSpec(principal=EntityRef("User", "ana"), kind="attribute",
                      subject="tenant", value=ACME))

install(
    policy_source="pack://",
    grant_store=store,
    entities=[
        Entity(EntityRef("Role", "support")),
        Entity(EntityRef("Resource", "acme-orders"),
               {"required_role": EntityRef("Role", "support"), "tenant": ACME}),
    ],
)
```

It reads no context, so there is nothing for a boundary to establish. The comparison is
equality rather than `in`: a tenant is a boundary, not a hierarchy. A resource that declares
no tenant is shared, and the pattern says nothing about it.

`tenant-mismatch-forbidden` is a `forbid`, so it is layered over whatever permits exist and
out-votes all of them — the break-the-glass permit included, so an emergency entitlement held
in one tenant opens nothing in another. Being in the right tenant is not an entitlement: the
pattern permits nothing on its own.

### Suspension

A principal whose `suspended` attribute is anything other than the boolean `false` is refused
everything, by `suspended-principal-forbidden`. Suspending is one grant and lifting it is one
revocation, so no role has to be taken away and put back:

```python
suspension = store.grant(GrantSpec(principal=EntityRef("User", "ana"), kind="attribute",
                                   subject="suspended", value=True,
                                   granted_by="secops", reason="credential leak"))

store.revoke(suspension.id, revoked_by="secops", reason="credentials rotated")
```

"Anything other than `false`" is deliberate. `sentrykit grant 'User::"ana"' --attribute
suspended=true` stores the *string* `"true"`, and a rule that tested for the boolean would
wave through the account an operator had just suspended from a terminal. The same reading
means `--attribute suspended=false` does not lift a suspension: it stores a string, which is
not `false`. Revoke the grant.

`suspended-delegator-forbidden` extends the stop to whatever acts for the account. A call
whose `on_behalf_of` names a suspended principal is refused, and so is one made by a principal
whose `delegated_by` does. For that, the delegator has to be in the entity graph the decision
is made over, because only the *acting* principal is materialized per request:

```python
install(
    policy_source="pack://",
    grant_store=store,
    entities=[Entity(EntityRef("User", "ana"), {"suspended": True})],
)
```

A delegator the graph does not hold is **not** refused by this policy, and the decision does
not fail either. Cedar cannot tell an entity it was never given from one that has no
`suspended` attribute, and refusing both would refuse every delegated call in a deployment
that never adopted the pattern.

One constraint follows from putting an account in the graph. If that account also arrives as
the acting principal, what the grant store materializes for it has to match the graph's entry
exactly. Otherwise the call is refused with a `ConfigurationError` rather than decided on one
of two descriptions of the same entity.

Both policies are forbids and out-vote every permit, the break-the-glass permit included.

### Step-up authentication

A resource can say how recently, and how strongly, the caller must have authenticated:

```python
Entity(EntityRef("Resource", "payouts"),
       {"required_role": EntityRef("Role", "finance"),
        "max_auth_age": 300, "required_acr": "mfa"})
```

`max_auth_age` is in seconds: `stale-authentication-forbidden` refuses the call unless the
context carries `auth_time` and it is no more than that many seconds before `now`.
`insufficient-authentication-forbidden` refuses unless `context.acr` equals `required_acr`.
Either attribute may be declared without the other.

Both context keys are established by the host, at the boundary:

```python
with establish(principal, channel="http", auth_time=claims["auth_time"], acr=claims["acr"]):
    send_payout()
```

With a shipped provider, return them from its `environment=` callback. Either way they have to
come from a token the host has **verified** — the `auth_time` and `acr` claims of an ID token,
or a session record the host wrote itself. They must never come from a header or a body the
caller controls: a caller who can write `auth_time` can write "just now". `auth_time` is epoch
seconds, or a `datetime`, which is rendered as epoch seconds like every other time.

A request with no `auth_time` or no `acr` is refused, and so is an `auth_time` later than
`now`. The age is subtracted only after both timestamps are known to lie in range, so no value
of `auth_time` can make the policy fail to evaluate.

A value of the wrong *type* can — Cedar has no test for "is a number". A policy that fails to
evaluate is an engine failure, which refuses under the default
[fail mode](concepts.md#fail-modes). Under `fail_mode="open"` a forbid that fails to evaluate
beside a permit that matched cleanly does not forbid. That holds for every forbid in the pack:
with that mode, a wrongly typed attribute switches the pattern off instead of refusing.

`acr` is compared for equality, because which class is stronger than which is the identity
provider's vocabulary; map several acceptable classes onto the one name before establishing
it. Both policies are forbids, so a just-in-time elevation or a break-the-glass call to such a
resource still needs the fresh login.

### Approval before a high-risk action

A resource — typically a destructive agent tool — that declares `requires_approval` is
refused, by `unapproved-action-forbidden`, until the request names who approved it:

```python
Entity(EntityRef("Resource", "purge"),
       {"required_role": EntityRef("Role", "ops"), "requires_approval": True})
```

```python
with establish(principal, channel="agent", approved_by=EntityRef("User", "sam")):
    purge_records(batch="2019")
```

This is human-in-the-loop confirmation, not separation of duties: the approver may be the
principal themself, a person saying yes to what their own agent proposed. Requiring a *second*
person is the `separation-of-duties` pattern, and the two compose.

`approved_by` is established by the host after a real confirmation step — for an MCP server,
an elicitation the user answered — and never taken from the arguments of the call being
approved. The audit record carries the request context, so who approved is on the record:

```python
record.environment["approved_by"]     # ['User', 'sam']
```

A resource may also say *who* can approve, with `approver_role`:
`approver-lacks-role-forbidden` refuses unless `context.approved_by in resource.approver_role`,
and declaring `approver_role` is itself a requirement for approval. The role test needs the
approver's role edge in the entity graph the decision is made over. When the approver is the
principal it is already there; any other approver has to be an entity in the graph, and one
the graph does not hold is in no role and is refused.

As with `suspended`, any value of `requires_approval` other than the boolean `false` leaves
the requirement standing. Both policies are forbids, so break-the-glass does not waive an
approval.

### Channels

A resource that lists `channels` is refused on every other channel. This is how an action is
offered to a person at the web interface and closed to an agent:

```python
Entity(EntityRef("Resource", "export"),
       {"required_role": EntityRef("Role", "support"), "channels": ["http"]})
```

The channel is established by the boundary, not proposed by the caller:

| Established by | `context.channel` |
| --- | --- |
| `FastAPIProvider`, `FlaskProvider` | `http` |
| `MCPProvider`, `PydanticAIProvider` | `agent` |
| `sentrykit grant`, `sentrykit revoke` | `cli` |
| nothing — a plain in-process call | `internal` |

The last row is why leaving the channel out is not a way around the pattern: the engine fills
in `internal`, and a resource that does not list `internal` refuses it. An empty list closes
the resource to every channel.

`channel-not-permitted-forbidden` is a forbid, so it holds against every permit: a delegation
whose scope covers the action still does not let an agent take it on a channel the resource
does not list.

### The schema is opt-in

`pack.cedarschema` ships with the pack, but the loaded bundle does not carry it unless you
ask:

```python
install(policy_source=["pack://?schema=true", "file://./policies"])
```

A composite concatenates its members' schemas, and an engine built *with* a schema validates
every request against it. A pack that contributed one by default would therefore make every
request naming an action it had never heard of fail to parse, in an application that was
working a moment earlier. The pack's decisions are identical either way.

When you do opt in, your schema must declare only what the pack does not. Redeclaring `User`,
`Role`, `Group`, `Tenant` or `Resource` is a Cedar schema parse error
(`` `User` is declared twice ``).

It must also declare, for every action you protect, the context a decision is actually made
with. Cedar checks the whole request against the schema, and the engine always sends `now`,
`channel` and the proposed arguments under `args` — so an action declared with a context of
`{}` is refused on every call, as an engine failure:

```
action "orders.search" appliesTo {
  principal: [User],
  resource: [Resource],
  context: { now: Long, channel: String, args: { limit?: Long, region?: String } }
};
```

Each parameter is optional, because a caller may omit it, and anything else your context
provider puts in the environment has to be declared beside them. What this buys is a type on
every argument a policy reads: a call whose `limit` is not a number never reaches the
policies at all. What it costs is that the schema and your signatures have to be kept in
step by hand.

### Time-boxed grants from a template

Cedar has policy templates, but `cedarpy` exposes no API for linking one, and an unlinked
template in a policy set is inert. `link_template` links on sentrykit's side and hands back
*both* halves of the fact: reviewable logic, and revocable data.

```python
from datetime import UTC, datetime
from sentrykit.policy import LinkedPolicySource, link_template, pack_template

link = link_template(
    pack_template("time-boxed-grant"),
    link_id="oncall-ana",
    principal='User::"ana"',
    resource='Resource::"paging"',
    expires_at=datetime(2026, 9, 1, tzinfo=UTC),
    granted_by="ops",
    reason="on-call rotation",
)

install(policy_source=["pack://", LinkedPolicySource([link])])
```

The generated policy carries the expiry as a condition, guarded so it validates cleanly:

```
@id("oncall-ana")
permit (
  principal == User::"ana",
  action,
  resource == Resource::"paging"
)
when { context has now && context.now <= 1788220800 };
```

`link.grant` is the matching `GrantSpec`, carrying the same expiry, so the grant is listed,
audited and revoked like any other.

### Starters

Three things do not ship as policy, because each has to name something only you know:

- a permit for the admin actions names your admin role;
- an [argument ceiling](#argument-ceilings) names the arguments of your callables;
- a [budget](#budgets) names your own actions and the argument it sums.

They ship as **starters** instead — complete, valid, commented Cedar files to copy into your
own reviewed policy directory and edit.

```bash
sentrykit policy starter                       # list them
sentrykit policy starter admin-actions         # print one
sentrykit policy starter admin-actions --out ./policies/00-admin.cedar
```

| Starter | What it gives you |
| --- | --- |
| `admin-actions` | Who may `sentrykit grant` and who may `sentrykit revoke`, and four forbids worth having: the admin actions only from the command line, no grant without a reason, the admin role handed out only from a break-glass role, and a named operator who does not grant to themself. |
| `argument-ceilings` | A ceiling for a search-like action and one for a write-like action — a numeric range, an allow-set, a deny-set and a pattern — each annotated with what the reviewed file states and what a principal's grant may still narrow. |
| `budgets` | How much of an argument each principal may spend in a day on a write-like action, and how many calls a minute everyone together may make of a search-like one, annotated with what a budget needs beside it and what to expect at a window's edge. |

A starter is never loaded as policy. It sits outside the `*.cedar` glob, `pack://` cannot
select it, and every name you must replace begins `REPLACE_ME_` — a role nobody holds, an
action nobody calls — so a copy that was never edited permits nothing. `--out` refuses to
overwrite a file that already exists unless you pass `--force`, and given a directory it
writes `<name>.cedar` inside it.

```python
from sentrykit.policy import STARTERS, pack_starter

STARTERS["admin-actions"].placeholders
# ('REPLACE_ME_admin_role', 'REPLACE_ME_break_glass_role', 'REPLACE_ME_operator')
text = pack_starter("argument-ceilings")
```

The ceilings starter leaves the default where it has to live. A ceiling cannot carry one, so
the value that fills the gap when a proposal is rejected is the principal's own, from a
`constraint` grant — and the call continues on that default, never on the ceiling's bound.

## Grants are data

A grant is one piece of data that confers something on a principal. This one puts `bob` in
the role `support` for two hours, and records who granted it and why:

```python
from datetime import UTC, datetime, timedelta

from sentrykit import Entity, EntityRef, install
from sentrykit.stores import InMemoryGrantStore
from sentrykit.stores.base import GrantSpec

store = InMemoryGrantStore()
store.add_entity(Entity(EntityRef("Role", "support")))

record = store.grant(
    GrantSpec(
        principal=EntityRef("User", "bob"),
        kind="role",
        subject="support",
        granted_by="ops",
        reason="ticket-4412",
        expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
)

store.get_principal("bob").roles      # ('support',)
```

Four kinds of grant:

| `kind` | `subject` | Confers |
| --- | --- | --- |
| `role` | role name | Parent edge `Role::"<subject>"` |
| `parent` | a uid | Any other parent edge — team, project, delegation target |
| `attribute` | attribute name | A Cedar attribute (`value`) on the principal |
| `constraint` | argument name | An `ArgumentConstraint` for one argument of one action |

`role` and `parent` are the interesting ones. Cedar computes the transitive closure —
everything reachable by following parent edges upward — so *user → team → project → resource*
is resolved by policy rather than by a chain of `if` statements. That is the offload this
library exists for.

### Expiry and revocation

```python
store.revoke(record.id, revoked_by="ops", reason="rotation")
store.get_principal("bob").roles      # ()
```

`get_principal` returns a principal with expired and revoked grants already excluded, so the
decision path never reasons about grant lifecycles. Revocation *marks* the record rather than
deleting it: "who had what, when" has to survive the withdrawal, or the audit trail has a
hole in it. Pass `include_inactive=True` to `grants_for` to see the history.

Pass an explicit `now=` to make a test deterministic:

```python
store.get_principal("bob", now=datetime(2026, 6, 1, tzinfo=UTC))
```

### Per-argument grants

Constraints decide *which arguments* a principal may pass and *which defaults* to inject when
they pass none:

```python
from sentrykit.constraints import ArgumentConstraint

store.grant(
    GrantSpec(
        principal=EntityRef("User", "bob"),
        kind="constraint",
        subject="region",
        action='Action::"tool.lookup"',
        constraint=ArgumentConstraint(allow=("eu-west",), default="eu-west",
                                      policy="grant-region"),
    )
)
```

For the action `tool.lookup`, this grant lets bob pass only `eu-west` as `region`, and fills
in `eu-west` when he passes none.

Use `action="*"` for a constraint that applies to every action; an action-specific entry
refines it. See [Concepts](concepts.md#argument-constraints) for how the filter and default
injection behave.

The store checks the constraint before it stores it. Each of these is a `ConfigurationError`
at the `grant()` call rather than a refusal of every call later:

- inverted bounds;
- an uncompilable pattern;
- a `pattern` or a `max_length` beside a numeric bound — the first two govern a string and a
  bound a number, so nothing satisfies both;
- a permitted value the constraint's own other rules reject;
- a default the constraint would refuse.

The last of those looks like this:

```python
store.grant(
    GrantSpec(
        principal=EntityRef("User", "bob"),
        kind="constraint",
        subject="region",
        constraint=ArgumentConstraint(allow=("eu-west",), default="us-east"),
    )
)
# ConfigurationError: the constraint on argument 'region' cannot be satisfied:
# the configured default does not satisfy the constraint's own rules: ...
```

What the store cannot check is the argument's *name*. It holds grants and knows nothing about
signatures, so a grant on `regoin` is stored and bounds nothing. Two commands compare the name
with your callables, by one rule. `sentrykit grant --constraint ... --app` writes the same
grant from the command line and refuses a name no callable accepts before anything is
written; see [Granting a constraint](#granting-a-constraint).
`sentrykit policy validate --app ... --grants` reads the grants a store already holds,
however they were written; see [What is checked, and when](#what-is-checked-and-when).

## Administering grants

The admin surface is governed CRUD over the grant store — and because `Action::"admin.grant"`
is an ordinary Cedar action, it is **governed by the same engine it administers** and logged
into the same sink. The *sink* is the audit sink: where audit records are written.

The three commands below grant a role, list a principal's grants, and revoke a grant by id:

```bash
sentrykit grant 'User::"ana"' --role oncall --expires 2099-01-01 \
    --reason "on-call rotation" \
    --store jsonfile://./var/grants.json --policy file://./policies \
    --as 'User::"root"'

sentrykit grants 'User::"ana"' --store jsonfile://./var/grants.json

sentrykit revoke <grant-id> --reason "shift ended" \
    --store jsonfile://./var/grants.json --policy file://./policies \
    --as 'User::"root"'
```

`--as` names the operator (or set `SENTRYKIT_ACTOR`). They are resolved through the grant
store like anyone else, so **an operator the store has never heard of is refused**, and
forgetting to configure the store surfaces immediately rather than as a silent hole.

The command loads the policy set the service loads, so where that set declares a
[budget](#budgets) it needs the counter store too: `--counters sqlite://./var/sentrykit.db`,
or `SENTRYKIT_COUNTER_STORE`.

Be clear about what that does and does not establish. `--as`, `--policy`, `--store` and
`--sink` are all chosen by whoever runs the command, and nothing verifies that the person
typing is the operator they name. The CLI makes an administrative change *governed and
recorded*; what stops someone making one is **write access to the grant store** — file
permissions, or the credentials of whatever backend holds it. Treat the store as the
boundary.

The one fact not typed in is the operating-system account that ran the command. It is put in
the request context as `os_user`: a policy can require it, and the audit record keeps it.

Everything is put in one spelling before policy is asked, so a rule cannot be passed by
spelling its subject differently: `root` and `User::"root"` are the same principal, and
`--parent 'Role::"admin"'` is the same grant as `--role admin`.

If a grant is made and the audit record of it cannot be written, the grant is withdrawn and
the command fails. A revocation in the same position is not undone — restoring an
entitlement to tidy the books would be the wrong direction — but the command says so and
fails.

`--policy` is **required** on `grant` and `revoke`, and deliberately has no default. The
obvious default would be the shipped `pack://`, which contains no permit for the admin
actions. Every mutation would then be refused, and you would read a message about your own
entitlement when the truth is that no policy source was ever named. A missing `--policy` is a
usage error instead, before a store or a sink is opened. `sentrykit grants` is read-only and
ungoverned, so it takes no `--policy`.

### The three names your permit has to spell

The shipped pack contains **no permit for the admin actions**, deliberately: a permit for the
action that hands out authority is not something a library gets to write on your behalf. So
you write it, and it has to name exactly the action and resource the CLI decides against:

| constant | value |
| --- | --- |
| `GRANT_ACTION` | `Action::"admin.grant"` |
| `REVOKE_ACTION` | `Action::"admin.revoke"` |
| `ADMIN_RESOURCE` | `Resource::"admin.grants"` |

All three are importable from `sentrykit.cli`, so a test of your own policy can assert against
the constants rather than against a string you retyped:

```python
from sentrykit.cli import ADMIN_RESOURCE, GRANT_ACTION, REVOKE_ACTION
```

Write the policy that permits it, the same way you would for any other action:

```cedar
@id("root-may-administer-grants")
permit (
  principal in Role::"admin",
  action in [Action::"admin.grant", Action::"admin.revoke"],
  resource == Resource::"admin.grants"
);
```

`principal in Role::"admin"` is the only part that is a choice: the action and resource are
fixed by the CLI, and a permit naming anything else authorizes nothing. Narrow it however you
narrow any other permit — a different role, a group edge, an expiry, a `when` clause on
`context.channel == "cli"`.

`sentrykit policy starter admin-actions` prints a fuller starting point: separate permits for
granting and revoking, and the forbids worth having beside them. See [Starters](#starters).

### The proposed grant is argument-filtered, not just gated

The command builds its `GrantSpec` from the **policy-processed** arguments, not from what you
typed. So a constraint on the operator decides *which* grants they may make:

```python
store.grant(GrantSpec(
    principal=EntityRef("User", "root"),
    kind="constraint",
    subject="subject",
    action='Action::"admin.grant"',
    constraint=ArgumentConstraint(allow=("oncall",), default="oncall",
                                  policy="grant-admin-scope"),
))
```

An operator who asks for `--role admin` now stores a grant of `oncall`, and the audit record
says so. That is the same proposes/decides split as everywhere else in the library, applied
to the surface that hands out authority.

### Granting a constraint

`--constraint ARGUMENT=JSON` writes a [per-argument grant](#per-argument-grants): a
constraint on one argument of the action `--action` names, or of every action when
`--action` is left out.

```bash
sentrykit grant 'User::"ana"' --constraint 'limit={"maximum": 50, "default": 20}' \
    --action desk.search --app myservice.api --reason "trial account" \
    --store jsonfile://./var/grants.json --policy file://./policies \
    --as 'User::"root"'
```

```text
Granted constraint 'limit' to User::"ana".
  grant id: 1c9e4b7a52d84f06a3b1e8d2c6f0a947
  action:   desk.search
  rules:    {"has_default": true, "maximum": 50, "required": false}
  expires:  never
  reason:   trial account
```

`JSON` is one object in `ArgumentConstraint`'s own field names. Those are the rules a
[ceiling](#argument-ceilings) may set for one argument — `allow`, `deny`, `pattern`,
`minimum`, `maximum`, `max_length`, `min_items`, `max_items`, `each`, `required` — and the two
a ceiling may not, `default` and `policy`, which are grant data. `rules` is the constraint as
the grant record describes it: it says that a default exists and never what it is.

Quoting JSON for a shell is error-prone, and some shells — older PowerShell among them —
strip the double quotes before the command sees them. So the object can be read from a UTF-8
file instead, written `ARGUMENT=@PATH`:

```bash
sentrykit grant 'User::"ana"' --constraint status=@status.json --action desk.search \
    --store jsonfile://./var/grants.json --policy file://./policies \
    --as 'User::"root"'
```

Three things are checked before policy is asked, and a grant that fails one of them opens no
store, writes no audit record and exits non-zero with one line saying what was wrong:

- **The spelling.** No `=`, no argument name, JSON that does not parse or is not an object, a
  field named twice, a field a constraint does not have, a value of the wrong type. The
  message names the field and never repeats the value.
- **Whether any value could satisfy it** — the check a store runs at the write, made early so
  that no decision to allow an impossible grant is left on record.
- **With `--app`, the argument's name.**

`--app` is the option [`policy validate`](#what-is-checked-and-when) takes, spelled the same
way and repeatable, and it compares the name by the rule `policy validate --app --grants`
applies to a grant already in a store:

| The grant's action | Compared with | A name nothing there accepts |
| --- | --- | --- |
| one action, as a uid or a bare id | the callables protected as that action | refused; when the application protects no callable as that action the grant is made, with a warning that the name was compared with nothing, since one store can serve two applications |
| `*`, every action | every protected callable | refused |

`**kwargs` and `Injected` are read exactly as they are for a ceiling. A refusal names the
argument, the action and the parameters the callable does accept:

```text
sentrykit: --app myservice.api: the grant was not made. For desk.search, the constraint names 'limt', but myservice.api.search_orders (Action::"desk.search") has no parameter of that name, so it bounds nothing (parameters: limit, query, status). The grant store was not touched.
```

So a grant made with `--app` is one `policy validate --app --grants` passes, for the
application as it was imported at that moment. What `--app` does not do:

- **It covers the grant being made, and no other.** A grant written without it, or by your
  own code, is still compared by nobody until `policy validate --app --grants` runs.
- **It does not follow the application.** A parameter renamed next month leaves the grant
  naming the old one. That is what the check in the build is for.
- **It has nothing to compare for a role, a parent or an attribute.** None of them names an
  argument, so `--app` beside one is accepted and the application is not imported.

The proposal is governed like every other grant. It reaches policy with `context.args.kind`
equal to `"constraint"`, the argument's name as `context.args.subject`, the action as
`context.args.action` and the fields that were written as `context.args.constraint`, so a
policy can say who may grant a constraint at all:

```cedar
@id("only-stewards-grant-constraints")
forbid (
  principal,
  action == Action::"admin.grant",
  resource == Resource::"admin.grants"
) when {
  context.args.kind == "constraint"
} unless {
  principal in Role::"data-steward"
};
```

An operator's own constraint on `subject` governs every kind of grant they make, because
`subject` is a role's name in one and an argument's name in another. The operator above, held
to `oncall`, who asks for a constraint on `limit` has the name refilled with `oncall`. What is
stored is what came back, so with `--app` the name is compared a second time once policy has
answered, and that grant is refused before the store is written. The decision that allowed
the proposal is on record by then, and it is the only record that refusal leaves.

`sentrykit grants` ends a constraint grant's line with the same description, and
`sentrykit revoke` withdraws it by id like any other:

```text
User::"ana" holds 1 grant(s).
  id=1c9e4b7a52d84f06a3b1e8d2c6f0a947  kind=constraint  subject=limit  value=-  action=desk.search  expires_at=-  revoked_at=-  constraint={"has_default": true, "maximum": 50, "required": false}
```

With `--json` the command prints `outcome` and the `grant` record, and with `--app` a
`warnings` list beside them, empty when the name was compared and accepted.

In the audit trail the mutation record carries the constraint as the grant record describes
it. The decision record carries the proposal as an argument, with the default's value
redacted and `constraint.default` listed under `masked`.

### Two records, or one

How many audit records a command writes depends on how far it got:

| What happened | Audit records written |
| --- | --- |
| Policy allowed the mutation | **Two**: the decision that permitted it, then the mutation itself. |
| Policy refused the mutation | **One**: the refusal. The store is left untouched. |
| The command ran with no operator, or as one the grant store has never heard of | None. It is stopped before policy is asked: there is no principal to make a decision about. |
| A constraint grant was refused for its spelling, for being unsatisfiable, or for the name the operator gave it under `--app` | None. It is stopped at the same point. |
| `sentrykit grants` | None. It mutates nothing and is ungoverned. |

### Bootstrapping the first operator

There is a chicken and egg here, and it is deliberate: you cannot `sentrykit grant` yourself
into `Role::"admin"`, because the grant that would let you is itself governed. Seed the first
operator in provisioning code, where the store is an ordinary object:

```python
from sentrykit.stores import JsonFileGrantStore
from sentrykit.stores.base import GrantSpec

store = JsonFileGrantStore("./var/grants.json")
store.grant(GrantSpec(principal=EntityRef("User", "root"), kind="role", subject="admin",
                      granted_by="bootstrap", reason="initial operator"))
```

A CLI flag that skipped the gate for the first grant would be a back door that never closes.

## Composing several grant stores

```python
install(policy_source="file://./policies", grant_store=["memory://tenant-a", "memory://tenant-b"])
```

When **every** store declares a namespace the composite routes by it. Otherwise it merges by
precedence: earlier stores win per field, and roles and parents are unioned.
