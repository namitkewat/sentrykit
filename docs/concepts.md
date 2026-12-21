# Concepts

**In one minute.**

- Every protected call goes through the same six steps, in the same order: gate, filter
  arguments, inject defaults, validate, invoke, envelope.
- The gate is Cedar's allow or deny. The argument layer comes after an allow: each proposed
  argument is checked against what this principal may pass, a rejected value is replaced by
  the principal's own default, and the call proceeds.
- The principal is established once, at the boundary. A call with no principal is denied.
- Policy logic is reviewed text in files. Grants — roles, memberships, argument constraints —
  are data in a store.
- A refusal is a named error, and `fail_mode` decides only what an engine failure does.

**Read this when** you have run the quickstart and want to know what each step did, and why.
**Before it:** [Cedar in five minutes](cedar-primer.md) and the [Quickstart](quickstart.md).
**After it:** [Policies & patterns](policies.md), then [Web frameworks](web-frameworks.md) or
[Agent tooling](agents.md).

## The one idea

> The caller *proposes*; the **policy decides**.

A web client or a language model says what it would like to do. sentrykit decides whether it
may, **which of the proposed arguments survive**, and **what to fill in** for the rest — then
runs the call, or refuses it, before the side effect happens.

That last clause is the positioning. sentrykit is a **pre-action** authorization layer, not
an output validator. An output validator inspects what a model produced; by then the refund
has been issued. sentrykit refuses the refund.

Five things follow from the one idea, and the rest of this page is mostly about them:

1. **Argument constraints resolved per `(principal, action)`** — that is, for each pairing
   of who is acting with what they want to do. The rules are allow-sets (the values an
   argument may take), deny-sets (the values it may not), patterns and numeric bounds,
   decided per argument.
2. **Narrowing instead of refusal.** A value above what the principal may have is rejected
   and their own default fills the gap, so the call proceeds. Narrowing *refines* a proposal
   rather than rescuing one: with no default configured the argument is simply dropped, and if
   every argument the caller supplied is rejected the call is refused.
3. **Defaults supplied by the principal's [grant](glossary.md#grant)** for the arguments the
   caller omitted — and for the ones that were just dropped.
4. **Constraints validated when they are written.** A constraint no value could satisfy is
   refused at the grant rather than discovered by whoever calls next.
5. **A record of every decision and every admin mutation**,
   [masked](glossary.md#masking) before the append-only write,
   [hash-chained](glossary.md#hash-chain), and pinned to a digest of the policy logic that
   produced it.

Sitting across the first four: an **argument ceiling** declared in reviewed policy text says
what *anybody* may pass for an action, and intersects with what the store grants this
principal — so the reviewed file states the maximum and can only narrow.

## The pipeline

Every protected call runs through the same six steps, in this order:

```
gate  ->  filter args  ->  inject defaults  ->  validate  ->  invoke  ->  envelope
```

Seen from outside: the caller proposes a call, `@protect` runs it through the six steps, and
the result returns to the caller with a report of what was decided. Step 1 is Cedar's. Steps
2 to 4 are the argument layer. A call refused at any of them never reaches the function.

Where an audit sink — the place audit records are written — is configured, each decision by
default also leaves one audit record, for an allow and for a refusal alike. The record of a
decision is written before the callable runs.

```{figure} _static/figures/where-it-sits.*
:alt: A caller proposes a call. Inside @protect it passes six steps in order: the Cedar gate, which allows or denies; then filter, defaults and validate, which together are the argument layer; then invoke and envelope. A denial at the gate is refused before the side effect. When an audit sink is configured, the decision, allow or refusal, is written to the audit trail before the callable runs, masked and hash-chained. The result returns to the caller with its _authz envelope.
:width: 100%

One call through @protect: the gate, the argument layer, the callable, and the record of the decision.
```

The order carries meaning:

1. **Gate.** Cedar answers one boolean question: may this principal perform this action on
   this resource, in this context? There is no point reasoning about arguments for a call
   that is not permitted at all.
   [The four words of a request](cedar-primer.md#the-four-words-of-a-request) explains the
   four parts of that question.
2. **Filter.** Each proposed argument is checked against the constraints granted to this
   principal for this action — allow-set, deny-set, pattern, range. Violations become
   *data*, not exceptions.
3. **Defaults.** Arguments the caller omitted — *and arguments that were just dropped* — are
   filled in from the principal's defaults. Filtering has to come first for this to work: a
   dropped argument gets replaced rather than leaving a hole.
4. **Validate.** The final argument set is checked against a pydantic model derived from the
   callable's own signature. Running last means the callable never sees a value policy did
   not sanction, and a validation failure is genuinely about types rather than about
   authorization.
5. **Invoke.**
6. **Envelope.** The caller is told what was processed, rejected and defaulted. That report
   is the [envelope](glossary.md#envelope).

Three more things happen around those steps.

**Before step 1, the proposal is brought to the callable's declared types.**
`"5"` for an `int` parameter becomes `5`, and `"prod"` for an `Enum` parameter becomes the
member — the same coercion validation applies at step 4. The gate and the filter both decide
about that value, because it is the one the callable would receive. A rule that judged the
spelling the caller chose would be deciding about a different value, and a deny-set of `(5,)`
would keep `"5"`. A value that will not coerce is judged exactly as it was sent.

**After step 4, the validated arguments are held to the same constraints once more**,
immediately before they are passed. For an ordinary signature nothing changes
between the two checks. If something did — a validator that alters a value each time it runs,
or a policy default that validates into something its own rule refuses — the call is refused
with `ArgumentRejected` rather than run, under either `arg_handling`.

**Where a budget applies, the call is counted, after step 4 and before the callable runs.**
A [budget](policies.md#budgets) is a limit on how much of an action may be spent in a time
window, and it applies where a policy that permitted the call declares one. Counting comes
last so that what is counted is what will happen: a call some other step refuses spends
nothing, and an argument that was narrowed is summed at the value it was narrowed to. A call
the budget has no room for is refused with `BudgetExceeded`. A policy set that declares no
budget skips this entirely.

`Governor.plan()` performs steps 1–4 and `Governor.invoke()` performs 5–6. The
[governor](glossary.md#governor) is the object `install()` builds. The two methods are
separate so a decision can be reached *without* performing the side effect — which is what
tool-manifest filtering needs in order to decide whether a model should even be shown a tool.

## Who is acting: ambient context

A protected callable rarely receives the principal as an argument. A Flask view takes a
request; an agent tool takes whatever the model proposed; a background job takes nothing.
Threading a principal through every signature between the boundary and the call is the tax
that stops teams from protecting inner functions at all.

So a **context provider** — the small object a framework integration contributes — calls
`establish(principal, **environment)` once at the boundary, and `@protect` reads it wherever
the callable lives. What `establish` sets is the *ambient* context: it is in effect for the
current call without being passed as an argument. Three rules follow:

- An explicit `_as=` on the call beats the ambient principal.
- **No principal means deny.** Not "run unauthenticated", not "skip the check".
- `ContextVar` values follow `await` and `asyncio.to_thread`, but not a bare
  `ThreadPoolExecutor.submit`. Use `bind_context` for that — and note that forgetting to is
  *safe*: the worker starts with no principal, and by the previous rule that denies.

This split — the decorator supplies the action and arguments, the provider supplies the
principal and environment — is the whole reason one decorator can guard a Flask view, a
background function and an MCP tool unchanged.

## Policies-as-code, grants-as-data

Cedar separates policy *logic* from *entity data*, and sentrykit leans on that split:

- **Policy logic** lives in files and changes through review. Git history is the
  change-control evidence.
- **Grants** are data — a role is a parent edge, an argument constraint is an attribute, a
  time-boxed grant is an attribute plus a `context.now` condition.

A *parent edge* is the link from an entity up to its parent, the one Cedar's `in` follows;
[Entities and `in`](cedar-primer.md#entities-and-in) shows it.

"Add a role" is therefore CRUD on entity data; reviewed policy logic never changes at
runtime. Because `Action::"admin.grant"` is an ordinary Cedar action, the admin surface ends
up governed by the same engine it administers.

Side by side:

| | Policy logic | Grants |
| --- | --- | --- |
| What it is | `permit` and `forbid` rules, and argument ceilings | roles, memberships, expiries and per-principal argument constraints |
| Where it lives | `.cedar` files, under version control | a grant store |
| Who changes it | its authors, through review | an operator, with `sentrykit grant` and `sentrykit revoke`, or the application's own code |
| At runtime | never changes: a change needs a deploy | mutable: a change through the admin commands is decided by policy and audited |

```{figure} _static/figures/code-and-data.*
:alt: Two columns. Policies are code: policy logic, permit and forbid rules and argument ceilings, kept in .cedar files under version control, changed by their authors through review, and never changed at runtime because a change needs a deploy. Grants are data: roles, memberships, expiries and per-principal argument constraints, kept in a grant store, changed by an operator with sentrykit grant and sentrykit revoke, each change decided by policy and audited. Policy decides who may grant and which grants; the admin surface changes data only and never rewrites policy text.
:width: 100%

Policy logic is reviewed code; grants are data in a store, changed through an admin surface that policy governs.
```

[Policies & patterns](policies.md#grants-are-data) covers the kinds of grant and the admin
commands.

## Argument constraints

An argument constraint says which values one argument may take. The quickstart's alice holds
two for the action `tool.search_orders`: `region` may only be `"eu"`, and `limit` must lie
between 1 and 50, with defaults of `"eu"` and `10`.

Constraints are resolved per `(principal, action)`. Lookup runs least- to most-specific, each
layered over the last:

1. the `"*"` wildcard set, which applies to every action;
2. the bare action id, such as `tool.search_orders`;
3. the full uid, such as `Action::"tool.search_orders"`.

The layering is per argument and whole: a more specific entry for an argument *replaces* the
wildcard's constraint on that argument, bounds and default included, rather than adding to it.

A constraint is built from these rules:

| Rule | Effect |
| --- | --- |
| `allow` | The value must be one of these |
| `deny` | Neither the value nor anything inside it may be one of these |
| `pattern` | A regex the value must match in full |
| `minimum` / `maximum` | Inclusive numeric bounds |
| `max_length` | The longest a string may be |
| `min_items` / `max_items` | How many items a collection may hold |
| `each` | The value must be a collection, and every element must satisfy these nested rules |
| `default` | Injected when the caller supplies none, or theirs was dropped |
| `required` | The call cannot proceed without it |

An argument with **no entry** is unconstrained — the coarse gate already permitted the call.
An argument with an *empty* constraint is also unconstrained. Neither is a deny.

A few deliberate sharp edges:

- A default **never overrides** a value that survived filtering. The caller's own valid input
  wins.
- A default is **checked against its own constraint** before it is injected, and one that
  fails is withheld rather than applied. Otherwise the way to defeat a constraint would be to
  stop proposing a value: a supplied value is filtered, an omitted one is filled in, and only
  the first path would have run a check.
- **The callable's own default is a default too, and answers to the same rule.** When a
  governed argument ends up with no value — the caller proposed none that survived, and the
  grant holds none — sentrykit passes nothing for it, and Python fills the slot from the
  signature. That value is checked against the constraint like any other default:
  - if it satisfies the rule, the call proceeds on it and the envelope names the parameter in
    `signature_defaults`;
  - if it does not, the call is refused with `SignatureDefaultRejected`.

  Without that check a bound could be exceeded *upward* — a caller refused a value above a
  ceiling would run on the signature's value instead, which may be larger than the one they
  asked for.
- `True` does not match an allow-set of `(1,)`, and a `bool` is not a number for range
  purposes — Python would say otherwise, and authorization is the wrong place for that
  surprise.
- An unparseable `pattern` **rejects the value** and logs once, rather than raising. Filtering
  promises not to raise, so a malformed grant fails closed.
- **A rule reads a typed value as a grant could have spelled it.** So `allow=("eu",)` admits
  `Region.EU` and `deny=("prod",)` refuses `Env.PROD`. A grant is data, so its members are
  strings, numbers and booleans; a validated argument is as likely to be an `Enum` member, a
  `UUID`, a `Path` or a date. Every rule compares such a value in the form it serializes to:
  an enum member as its value, a `UUID` and a `Path` as their text, `bytes` as the text they
  encode, a date as its ISO form. The reading runs one way: a value JSON can already spell is
  only ever itself, so `1` is not `"1"`.
- **`deny` reads inside containers; every other rule judges the whole value.** So
  `deny=("prod",)` refuses `"prod"` and `["dev", "prod"]` alike, and wrapping a forbidden value
  in a list is not a way past the rule. A deny-set is matched against the value and then
  against what the value *contains* — list and tuple elements, set members, both the keys and
  the values of a mapping, and the fields of a pydantic model or a dataclass, recursively.
  That last part matters at a web boundary, where a JSON body reaches your route as a model
  rather than as a `dict`.

  `allow`, `pattern`, `max_length` and the bounds do the opposite: they compare the value as a
  whole, so a container is refused outright rather than checked element-wise.

  The asymmetry is deliberate. Reading a *denial* element-wise can only refuse more. Reading a
  *permission* element-wise would have to decide what `allow=("eu","uk")` means for `["eu"]`
  or for `[]`, and a wrong answer there grants something nobody granted. Saying "every element
  must be in this set" is therefore something a constraint does explicitly, with `each` — see
  [Rules for a list](#rules-for-a-list).
- A structure nested beyond a fixed depth, or one that refers to itself, is **refused** by a
  deny-set rather than searched. So is an object nothing can be read out of — one with no JSON
  form, no members and no equality of its own, such as an open file or an iterator. A value
  that cannot be read cannot be shown to satisfy a rule.
- **A numeric bound compares anything real.** `int`, `float`, `Decimal` and `Fraction` all work,
  each at its own precision — which is what makes `maximum=1000` usable on
  `def issue_refund(amount: Decimal)`. The bound itself is written as an `int` or a `float`;
  `Decimal` compares against both exactly, so nothing is lost. A NaN satisfies no bound and is
  reported as not comparable, in either direction.

### Rules for a list

A list argument is governed by saying so. `each` holds a nested constraint that every element
must satisfy, and `min_items` / `max_items` bound how many there are:

```python
regions = ArgumentConstraint(
    max_items=3,
    each=ArgumentConstraint(allow=("eu", "us")),
    default=["eu"],
)

regions.check("regions", ["eu", "us"])        # None -- every element is permitted
regions.check("regions", ["eu", "apac"]).reason
# 'Element at index 1 is not acceptable: Value is not one of the permitted values'
```

- **One bad element rejects the whole argument**, under the rule `each`, and the default then
  fills the gap exactly as it does for any other rejection. Elements are never filtered out
  and the rest kept: that would hand the callable a list neither the caller nor the grant
  wrote, and for an exclusion list — `exclude_regions` — dropping an entry *widens* what the
  call does.
- **The value has to be a collection** — a list, a tuple, a set or a frozenset. A string is one
  value and is not read character by character; a mapping, an iterator and `None` are refused
  under `each` too. A parameter declared `regions: list[str] | None = None` therefore needs a
  default in the grant, because the signature's `None` answers to the same rule.
- **An element is judged exactly as a lone value would be**, typed values included: `allow`,
  `deny`, `pattern`, `max_length` and the bounds all work inside `each`, and so does another
  `each`, for a list of lists, to three levels. `default` and `required` belong to the
  argument and are refused on an element.
- **The two vocabularies do not mix.** `allow`, `pattern`, `max_length` and the bounds are
  about one value; `each` and the item limits are about a collection. A constraint carrying
  both can be satisfied by nothing, and is refused when it is written.
- `max_items` and `min_items` also count the keys of a mapping. `max_length` counts the
  characters of a string, and the bytes of `bytes`. An empty collection satisfies `each`, so
  pair it with `min_items=1` where an empty one must not pass.

Under a ceiling, `each` and the limits intersect like every other rule: the smaller
`max_items` and `max_length` and the larger `min_items` apply, and two `each` constraints
intersect rule by rule.

### Two layers: the grant and the ceiling

Constraints reach a decision from two places, and they **intersect**:

- a **grant** in the store says what *this principal* may pass — mutable, per-principal, and
  the only layer that can carry a `default`;
- a **ceiling** declared in a reviewed `.cedar` file says what *anybody* may pass for that
  action — version-controlled, covered by the policy-set hash, and unable to widen anything.

Because intersection can only narrow, the reviewed file states the maximum and the store
states what each principal actually has.

A ceiling is also the one thing a policy can declare that reaches narrow-and-continue — the
narrowing described under [The one idea](#the-one-idea) — rather than the gate. Cedar can
only deny, so "you asked for 500, you may not have that — here is the call with your own
default instead" has nowhere else to live. See
[Argument ceilings](policies.md#argument-ceilings).

### A constraint has to be satisfiable

Because constraints are data, one can be written that nothing satisfies:

- `minimum=100, maximum=10` is the obvious case;
- a permitted value the pattern rejects, and a default outside the allow-set, are the quieter
  ones.

Discovered at call time, each is a refusal of everything, found by whoever calls next.

`ArgumentConstraint.inconsistencies()` names them, and a grant store runs it **at the write**:

```python
store.grant(GrantSpec(principal=..., kind="constraint", subject="limit",
                      constraint=ArgumentConstraint(minimum=100, maximum=10)))
# ConfigurationError: the constraint on argument 'limit' cannot be satisfied: ...
```

The checks:

- the pattern compiles;
- neither bound is NaN;
- `minimum` is not above `maximum`;
- an allow-set is not empty;
- no length or item limit is negative;
- `min_items` is not above `max_items`;
- a rule about one value is not combined with a rule about a collection;
- the constraint under `each` is itself coherent and carries no `default` or `required`;
- every `allow` member satisfies the constraint's other rules;
- a configured `default` satisfies the constraint.

The last two delegate to the same `check()` the filter runs, so what a grant promises and
what the filter enforces cannot drift apart.

The check is deliberately **not** a validator on the model itself. A store also *reads*
constraints, and refusing at construction would make one bad row already on disk fail the load
of every principal in the file — a wider refusal than the fault deserves. The write is where
the fault is introduced and where someone is present to fix it. The call path stays
fail-closed per argument either way.

## Relationships compose underneath

The argument layer stands on Cedar's gate, and composes with what the engine underneath is
already good at. Nested, multi-hop relationships — user → team → project → resource,
delegation, on-behalf-of, expiry, break-the-glass — are resolved **deterministically by
Cedar's entity hierarchy**, never inferred by a model and never reimplemented as a ladder of
`if` statements.

Roles, teams, projects and delegation edges are all the same thing: a parent edge. Cedar
computes the transitive closure — everything reachable by following parent edges upward, at
any distance — so a policy can name only the far end of a chain:

```cedar
@id("project-members-may-read-project-orders")
permit (
  principal in Project::"orders-eu",
  action == Action::"order.read",
  resource in Project::"orders-eu"
);
```

Given `alice -> Team::"eu-support" -> Division::"emea" -> Project::"orders-eu"` and
`Order::"ord-0003" -> Project::"orders-eu"`, alice may read the order. The policy mentions neither
the team nor the division. Sever any one edge and the access disappears — because the
relationship *is* the authorization. An agent acting for a human is the same pattern:
delegation, expressed as an edge, resolved by the same machinery.

The constraints then apply to whatever that chain permitted: the hierarchy decides *whether*
the call may happen, and the argument layer decides what it may carry.

## Errors

| Error | Raised when |
| --- | --- |
| `NoContext` | No ambient principal and no `_as=`. Fail-closed, always. |
| `AuthzDenied` | The gate refused. Carries `determining_policies` and, for engine failures, `engine_errors`. |
| `ArgumentRejected` | An argument violated its constraint under `arg_handling="strict"` — or, under either setting, a value satisfied its constraint as proposed and no longer did once validated. |
| `NoValidArguments` | The caller supplied arguments and **every one** was rejected. |
| `DefaultUnavailable` | A required argument has neither a supplied value nor a default. |
| `SignatureDefaultRejected` | Nothing the caller supplied for a governed argument survived, no policy default applies, and the callable's own default is refused by the rule too. |
| `ValidationFailed` | The final argument set failed the callable's model. Carries pydantic's structured errors. |
| `BudgetExceeded` | A policy permitted the call, its arguments were decided, and a [budget](policies.md#budgets) the permit declares has no room left for it. Carries `retry_after_seconds`, and nothing about what was spent. |
| `ReservedKey` | Supplied data spelled one of Cedar's reserved `__` keys. Refused under either fail mode. |
| `UnrepresentableValue` | Supplied data has no form Cedar can read: nested too deeply, containing itself, or not well-formed Unicode. Refused under either fail mode. |
| `AuditUnavailable` | The audit sink refused a record for a call that was being allowed. Under `fail_mode="closed"` the call is refused. |
| `AuditConflict` | A sink shared by several writers found another writer's record at the position this one was chained on. An `AuditUnavailable`; the audit trail chains the record again, so a caller sees it only when that did not succeed. |
| `ConfigurationError` | Bad settings, an unparseable policy, no installed governor — or arguments that do not fit the callable's signature at all, such as an unexpected keyword. |

`NoValidArguments` fires *even when defaults could complete the call*. That is deliberate:
filling in defaults after discarding the entire request would answer a question the caller
did not ask — they wanted one customer's orders and would silently get their own. Partial
rejection is different, and narrows.

## Fail modes

`fail_mode` is the most commonly misread setting, so it is worth stating plainly. It
arbitrates **engine failure only**, and only when a policy permitted the call anyway. An
*engine failure* means something went wrong while deciding — most often a policy that could
not be evaluated — as opposed to a policy that evaluated and said no. The setting is
`closed`, the default, or `open`:

| Situation | `closed` | `open` |
| --- | --- | --- |
| A policy denies | deny | **deny** |
| No policy matches | deny | **deny** |
| No principal | deny | **deny** |
| A policy fails to evaluate, and **no** permit matched cleanly | deny | **deny** |
| Cedar cannot decide the request at all | deny | **deny** |
| A policy fails to evaluate **beside** a permit that matched cleanly | deny | allow, and record the failure |

Cedar skips a policy that fails to evaluate and still answers. The two modes differ in what
they do with that answer:

- `closed` is stricter than Cedar: any evaluation error refuses.
- `open` is exactly Cedar's behaviour and no looser. The errors are recorded on the envelope's
  trace and on the audit record, and the answer Cedar gave stands.

So `open` tolerates an error *beside* a permit, never one *in place of* a permit. A `permit`
whose condition could not be evaluated has not been satisfied, and a broken `forbid` does not
hand a call to someone no policy permits.

That is what keeps the mode an operator's tool. Take a policy that reads an argument, with a
condition such as `context.args.limit > 100`. It fails to evaluate when `limit` arrives as a
string or a float, and the caller chooses what arrives. Were a failed evaluation enough to
allow a call, the caller could choose that too.

What `open` does still give up is the failed policy itself. A `forbid` that fails to evaluate
does not forbid, so under `open` a call another policy permits goes ahead without it. If that
`forbid` reads an argument, the caller can make it fail. An argument-aware `forbid` is a
backstop for exactly that reason: the constraint on the argument is the enforcement. Guard
such a condition with `has` and `is`, or leave `fail_mode` at `closed`.

`AuthzDenied.engine_errors` is populated whenever an evaluation error was part of a refusal,
so an operator can tell a correctly enforced boundary from a broken policy set.

The last row has one exception. An [argument ceiling](policies.md#argument-ceilings) binds
through the permit that declares it, so a ceiling whose permit failed to evaluate does not
apply — the call would proceed on some other permit without the bound. A governor whose
policy set declares any ceiling therefore refuses an engine failure under either fail mode.

A [budget](policies.md#budgets) binds the same way and gets the same answer: a governor
whose policy set declares any budget refuses a failed evaluation under either fail mode.

A *counter store* — where budget usage is counted — that cannot be reached is a different
failure: the policies evaluated, and the count could not be consulted. `fail_mode` does
arbitrate that one. `closed` refuses the call, and `open` lets it through with the budget
recorded as not charged.

`fail_mode="open"` exists to tolerate *operator* error — a policy that will not evaluate
should not take an application down with it. It is not a tolerance for caller input, which is
also why the boundaries below are enforced ahead of the gate rather than through it.

## Arguments as policy input

The proposed arguments are exposed to policy as `context.args`, so a Cedar `forbid` can
inspect them directly: `context.args.limit > 100` reads the `limit` the caller proposed. That
backstop is defense in depth: the Python-side filter is the enforcement, and the `forbid`
catches a filter that was never configured.

Everything in `context.args` is **caller data**. Two consequences follow, and the second one
is the sharp edge.

### Supplied data cannot spell Cedar's escape forms

Cedar's request JSON reserves record keys beginning with `__` for its own escape forms:
`__entity` promotes a record into a typed entity reference, `__extn` into an extension value.
sentrykit refuses any supplied mapping that spells one, anywhere in the request, with
`ReservedKey` — so a `dict`-valued argument cannot promote itself into a typed entity.

The refusal is deliberately not routed through `fail_mode`: it happens before Cedar is
consulted, so there is no engine failure for `open` to tolerate.

### Supplied data always has a form Cedar can read

Cedar's request is JSON with a 64-bit integer, a bounded nesting depth and well-formed
Unicode, and a request outside any of those is one the evaluator cannot parse. So every
supplied value is rendered into something it can:

| Value | Reaches policy as |
| --- | --- |
| `bool`, `str`, an `int` that fits 64 bits | itself |
| `float`, `Decimal`, a larger `int` | its exact text — truncating would change what a policy decides |
| `datetime`, `date` | epoch seconds |
| `Enum` member | its value |
| `bytes` | the text they spell |
| `dict`, a pydantic model, a dataclass | a record, so `context.args.body.region` works whichever one arrived |
| `list`, `tuple`, `set` | a set |
| `None` | absent, which is what `has` tests for |

What has no such form is refused with `UnrepresentableValue` before Cedar is asked: a value
nested more than 32 containers deep or containing itself, text holding a lone surrogate, an
entity reference whose type is not a Cedar name. Like `ReservedKey`, that refusal is not
`fail_mode`'s to arbitrate: an engine failure tells the operator their policy set is broken,
and input a caller chose must never be able to say that on their behalf.

### An entity-valued argument lets the caller choose the entity — *type included*

If your callable annotates a parameter as `EntityRef`, you have said that the caller names an
entity, and every web and agent integration validates the caller's JSON against that
annotation **before** the decorator runs. `{"type": "Region", "id": "eu"}` therefore reaches
policy as a genuine `Region::"eu"` — and `{"type": "Group", "id": "approved"}` reaches it as a
genuine `Group::"approved"`, because the caller picked the type too.

That matters because Cedar's `in` is reflexive, so this looks like a guard and is not one:

```
@id("region-must-be-approved")
forbid (principal, action, resource)
when { context.args has region && !(context.args.region in Group::"approved") };
```

A caller who passes the *approved group itself* as the region is trivially "in" it, and the
`forbid` does not fire. **Pin the type.** Cedar's `is` operator is the whole fix:

```
@id("region-must-be-approved")
forbid (principal, action, resource)
when {
  context.args has region &&
  !(context.args.region is Region && context.args.region in Group::"approved")
};
```

Two further defenses, either of which also closes it, and which compose:

- **Bound the argument.** An allow-set of `EntityRef` values in a grant, or an
  [argument ceiling](policies.md#argument-ceilings) in the policy, decides which entities the
  caller may name before Cedar ever sees the value.
- **Declare a Cedar schema.** A schema saying `args.region` is a `Region` makes the mismatched
  request fail to parse at all, which is `no-decision` — refused under the default
  `fail_mode="closed"`.

If a parameter is not meant to be caller-chosen, do not annotate it as an `EntityRef`: build
the reference in your own code from something you trust.

## Verbosity

`verbosity` sets how much the envelope tells the caller. The envelope trades transparency
against disclosing policy structure and argument values. Trimming happens when the envelope
is *built*, so a field excluded by verbosity is never carried on the object at all.

| | `off` | `summary` | `verbose` | `debug` |
| --- | --- | --- | --- | --- |
| Envelope at all | — | yes | yes | yes |
| Decision, action, resource, reason | — | yes | yes | yes |
| `narrowed`, `narrowed_arguments`, `guidance` | — | yes | yes | yes |
| Rejected argument names and reasons | — | yes | yes | yes |
| Rejected argument **values** | — | — | yes | yes |
| Principal, processed arguments | — | — | yes | yes |
| `defaults_applied` values | — | names only | yes | yes |
| Determining policies, trace | — | — | — | yes |

At `summary`, `defaults_applied` keeps the argument names as keys with `null` values, so the
field has one shape at every verbosity and `defaults_applied.keys()` always works.

Where the envelope does carry values, an argument marked `Sensitive` — or named by a masking
[obligation](policies.md#obligations) — appears as `[redacted]`, in `processed`, in
`defaults_applied` and on a rejection. That is the `redaction` setting, on by default; turning
it off puts the values back. It is separate from the audit trail, whose masking cannot be
turned off.

The three outcome fields have nothing for verbosity to trim:

- `narrowed` is a boolean;
- `narrowed_arguments` repeats names that `rejected` already carries at `summary`;
- `guidance` is a sentence built from those names alone — no values, no policy ids.

That is deliberate. A caller who may not be told *which* value was refused can still be told
*that* the result is good, and withholding the outcome from them is how a successful narrowed
call gets reported as a failure.

### Narrowing is defined against the proposal

`narrowed` is true when the call ran with a value the caller did **not** propose. That is not the
same as `rejected` being non-empty, and the difference runs both ways:

| situation | `rejected` | `narrowed` |
| --- | --- | --- |
| a proposed value was refused and refilled from the principal's default | non-empty | **true** |
| a proposed value was refused and nothing refilled it | non-empty | **true**, and `guidance` says the callable's own default ran |
| a default was injected for an argument the caller never mentioned | empty | **false** — nothing was taken away |
| a configured default was withheld for failing its own constraint | non-empty | false, unless the caller proposed that argument |

`narrowed` is omitted from the rendered envelope when false, so an ordinary allow stays terse.

### How the envelope reaches you, and why `_authz` is the second-best way

There are two channels, and the one most people meet first is the narrower of the two.

**`last_envelope()` is the mechanism.** Every call that runs leaves its envelope on the
context, whatever the protected callable returned, and so does a refusal at the gate. That is
the channel the framework providers read, and the only one that always works. It is cleared
when the next decision begins, so it is never left over from an earlier call. A refusal after
the gate — a rejected argument, a missing default — carries its detail on the raised error
instead.

**The `_authz` key is a convenience layered on top.** When a protected callable returns a
*mapping*, sentrykit hands back a shallow copy of it carrying the envelope under `_authz`.
The report then travels with the answer, and an agent's model reads it without anyone wiring
anything.

It is a copy because the mapping is yours: a function that returns a cached or module-level
`dict` gives every caller the same object, and one caller's report must not be written where
the next will read it. The key is sentrykit's at the top level — a result that carries its
own `_authz` has it replaced, or removed when no envelope is attached.

That is genuinely useful and it is why the README leads with it. But it is conditional on
your return type, and the condition is not a small one:

```python
@protect(action="orders.search")
def as_dict(region: str = "eu") -> dict:       # -> {"region": "eu", "_authz": {...}}
    ...

@protect(action="orders.search")
def as_list(region: str = "eu") -> list[dict]:  # -> [{"region": "eu"}]   no _authz, ever
    ...
```

A `list`, a `str`, a pydantic model and `None` cannot carry a key, and rewrapping them would
change your function's declared return type. A web route returning a JSON array is the most
common shape there is, so **do not read `_authz` as the mechanism**. If you do, narrowing is
invisible for most of your surface, and you will not find out from a test that only exercises
a dict-returning handler.

What you get instead, without doing anything:

| boundary | channel | carries |
| --- | --- | --- |
| any protected call | `last_envelope()` | the whole envelope |
| FastAPI / Flask route | `x-sentrykit-narrowed`, `x-sentrykit-narrowed-arguments` response headers | that it happened, and to which arguments |
| MCP tool | `_meta` keys `sentrykit/narrowed`, `sentrykit/narrowedArguments`, plus one appended text block carrying `guidance` | the facts, and the sentence the model reads |
| Pydantic-AI tool | `ToolReturn` — `metadata` for your application, `content` as an extra prompt part | the facts, and the sentence the model reads |

The headers appear **only when something was narrowed**, which is the same rule the `narrowed`
field follows. `guidance` is deliberately not a header: it is prose, it runs past 300
characters, and an HTTP field value cannot spell it. The agent adapters *append* rather than
substitute, so the tool's own result reaches the model untouched and the note rides beside it.

Behind the headers is an `EnvelopeRecorder`, installed per request by the provider. It
accumulates every decision in the response rather than keeping only the last: a route may make
several protected calls, and "was anything narrowed while serving this" is the question a
response-level report has to answer.

It also solves a problem `last_envelope()` cannot. A **sync** framework route runs in a worker
thread holding a context *copy*, so nothing it sets survives its return. The recorder is a
mutable object reached *through* the context variable, so the copy points at the same instance
and the mutation reaches the boundary.

A hand-written `ContextProvider` that does not inherit `BaseContextProvider` needs to call
`record_decisions()` and close it to get any of this.

## Two output channels, never conflated

- **Operational logs** — ordinary `logging`, for developers. Ephemeral. Argument *names*,
  rules and policy ids; never values. A deny is normal operation and logs at `INFO`.
- **The audit log** — not `logging`. A hash-chained record stream, masked before the write,
  written append-only. It is a data product, not a side effect. The chain is *detection, not
  prevention* — [Audit & compliance](audit.md) states what it does and does not cover.

## What sentrykit is not

- Not a content filter or an output validator. It refuses the side effect, not the text.
- Not an authentication system. It decides what an already-identified principal may do.
- Not a place for business rules that are not authorization decisions.

Nor is it a policy engine in its own right. General-purpose engines — Cedar (including Amazon
Verified Permissions), OPA, Casbin — and relationship-based systems such as OpenFGA answer a
boolean question at the gate: may this principal perform this action on this resource.
sentrykit is built on Cedar, and adds the layer above that decision: which arguments
the call may carry, which defaults to supply when the caller omits them, and a record of
both. If you already run a policy engine, that argument layer is the part you would otherwise
assemble yourself.
