# Glossary

**In one minute.** The terms the Guide pages use, in alphabetical order. Each entry is one or
two plain sentences and a link to the section that treats the term in full.

**Read this when** a page uses a word you have not met. **Before it:**
[Cedar in five minutes](cedar-primer.md). **After it:** the page you came from.

## A

### Action

What the caller wants to do, written as a Cedar entity such as
`Action::"tool.search_orders"`. `@protect(action=...)` names it, and a bare name such as
`orders.search` is read as `Action::"orders.search"`.

See [The four words of a request](cedar-primer.md#the-four-words-of-a-request).

### Allow-set

The list of values an argument may take, set by the `allow` rule of an argument constraint. A
value that is not in the list is rejected.

See [Argument constraints](concepts.md#argument-constraints).

### Ambient context

The principal and the environment in effect for the current call. A context provider sets
them once at the boundary with `establish(...)`, and `@protect` reads them, so no function has
to pass the principal along.

See [Who is acting: ambient context](concepts.md#who-is-acting-ambient-context).

### Annotation

A label on a Cedar policy, written `@name("value")`, that Cedar stores and never acts on.
`@id` names the policy, and sentrykit reads three more: `@constraints`, `@obligations` and
`@budget`.

See [Loading policy from a directory](policies.md#loading-policy-from-a-directory).

### Argument ceiling

A bound on an argument that holds for everybody, declared in a `@constraints` annotation on a
`permit` in a reviewed `.cedar` file. It intersects with each principal's grant, so it can
only narrow what the grant allows, and it cannot carry a default.

See [Argument ceilings](policies.md#argument-ceilings).

### Argument constraint

The rules that say which values one argument may take, for one principal and one action: an
allow-set, a deny-set, a pattern, numeric bounds, length and item limits, a default, and
whether the argument is required. A principal's constraints are grant data.

See [Argument constraints](concepts.md#argument-constraints).

### Attribute

A named value stored on an entity, like a field on an object: `suspended` on a user, or
`required_role` on a resource. Policies read attributes in their conditions.

See [A policy is a sentence](cedar-primer.md#a-policy-is-a-sentence).

### Audit sink

Where audit records are written, and read back from. The sinks that ship write to memory, to
a JSONL file, to SQLite and, with the `s3` extra, to an S3 bucket. Nothing is written unless a
sink is configured.

See [Turning it on](audit.md#turning-it-on).

### Audit trail

The stream of audit records. Once a sink is configured, sentrykit by default writes one
record per authorization decision, for an allow and for a refusal, and one per admin grant
change. Each record is masked before it is written, and hash-chained.

See [What a record contains](audit.md#what-a-record-contains).

## B

### Budget

A limit on how much of an action may be spent in a time window, declared in a `@budget`
annotation on a `permit`. It counts either calls or the sum of one argument, and a call the
budget has no room for is refused with `BudgetExceeded`.

See [Budgets](policies.md#budgets).

## C

### Cedar

The policy language and engine sentrykit is built on. Cedar answers allow or deny for one
request; sentrykit adds the argument layer and the audit record above that answer.

See [Cedar in five minutes](cedar-primer.md#what-cedar-does-not-do-and-where-sentrykit-starts).

### Channel

Where a call came from, which policies read as `context.channel`. The shipped web providers
establish `http`, the agent providers `agent`, the admin commands `cli`, and a plain
in-process call is `internal`.

See [Channels](policies.md#channels).

### Context

The fourth part of a Cedar request: what else is true right now. sentrykit fills it from the
environment a provider establishes, and always adds `now`, `channel` and the proposed
arguments under `args`.

See [The four words of a request](cedar-primer.md#the-four-words-of-a-request).

### Counter store

Where the usage of each declared budget is counted. It is needed only where a policy declares
a budget, and it is required there.

See [The counter store](plugins.md#the-counter-store).

## D

### Default injection

Filling an argument from the principal's own default, which is part of their grant. It
happens when the caller left the argument out and when the value they proposed was rejected.
The default is itself checked against its constraint before it is used.

See [Argument constraints](concepts.md#argument-constraints).

### Deny-set

The list of values an argument may not take, set by the `deny` rule of an argument
constraint. Unlike the other rules it also reads inside containers, so a denied value wrapped
in a list is still refused.

See [Argument constraints](concepts.md#argument-constraints).

### Determining policy

A policy that decided a request: a `permit` that matched when the answer is allow, or a
`forbid` that matched when the answer is deny. A request denied because no policy matched has
no determining policy.

See [Denials](quickstart.md#6-denials).

### DSN

The string that names a backend, written `scheme://target?option=value`. The scheme selects
the backend, as in `file://./policies` or `sqlite://./var/sentrykit.db`.

See [Addressing a backend: the DSN](plugins.md#addressing-a-backend-the-dsn).

## E

### Entity

Anything Cedar knows by name: a user, a role, a team, an order. It is written with a type and
an id, as `User::"alice"`, and it can have attributes and parents. The parents form the
hierarchy that `in` walks.

See [Entities and `in`](cedar-primer.md#entities-and-in).

### Envelope

The report of one decision that the caller receives: the decision, which arguments were
rejected and why, which defaults were applied, and whether the call was narrowed. It is
attached to the result under the `_authz` key when the result is a mapping, and
`last_envelope()` returns it whatever the callable returned.

See [How the envelope reaches you](concepts.md#how-the-envelope-reaches-you-and-why-_authz-is-the-second-best-way).

## F

### Fail mode

The `fail_mode` setting: `closed`, the default, or `open`. It decides what happens when
something fails beside a permit that matched: a policy that cannot be evaluated, or an audit
sink or a counter store that cannot be reached. `closed` refuses the call and `open` lets it
proceed. A policy that denies, no matching policy and no principal are refusals under both,
and so are some failures the section lists.

See [Fail modes](concepts.md#fail-modes).

### Forbid

One of the two effects a Cedar policy can have. A `forbid` that matches a request denies it,
whatever any `permit` says, and a `forbid` never allows anything.

See [Three rules of the engine](cedar-primer.md#three-rules-of-the-engine).

## G

### Gate

The first step of every protected call: Cedar's answer to whether this principal may perform
this action on this resource in this context. The answer is allow or deny, and the argument
constraints are applied only after an allow.

See [The pipeline](concepts.md#the-pipeline).

### Governor

The object that decides protected calls. It holds the parsed policies and runs the pipeline,
and `install(...)` builds one and makes it the default for the process.

See [The pipeline](concepts.md#the-pipeline).

### Grant

One piece of mutable data that confers something on a principal: a role, another parent edge,
an attribute, or an argument constraint. A grant can expire and can be revoked, and it never
changes policy text.

See [Grants are data](policies.md#grants-are-data).

### Grant store

Where grants live. In a wired application a principal's roles, parents, attributes and
constraints are read from it for each request, and it is the store that `sentrykit grant` and
`sentrykit revoke` change.

See [Administering grants](policies.md#administering-grants).

## H

### Hash chain

The link between audit records: each record's hash covers its content and its predecessor's
hash, so editing any record invalidates every record after it. The chain detects an edited or
deleted record and does not prevent one, and it cannot show that records were removed from
the end of the log.

See [The hash chain](audit.md#the-hash-chain).

## M

### Masking

Replacing a sensitive value before an audit record is written, so that the raw value never
reaches the log. The four strategies are `redact`, `partial`, `hmac` and `tokenize`.

See [Masking runs before the write](audit.md#masking-runs-before-the-write).

## N

### Narrowing

Also called narrow-and-continue. It is reject-and-refill: a proposed value the principal may
not have is rejected, their own default fills the gap, and the call runs. The rejected value
is replaced by that default and is not trimmed to the nearest value the principal may have.
With no default the argument is dropped, and if nothing the caller supplied survives, the
call is refused with `NoValidArguments`.

See [The one idea](concepts.md#the-one-idea) and
[Read what happened](quickstart.md#5-read-what-happened).

## O

### Obligation

Something that must also happen when a call is permitted, declared on the policy in an
`@obligations` annotation as `verb:target` entries. sentrykit carries out the masking verbs
before the audit write, and hands the rest to the application on the envelope and the audit
record.

See [Obligations](policies.md#obligations).

## P

### Permit

One of the two effects a Cedar policy can have. A `permit` that matches a request allows it,
unless a `forbid` also matches. A request no `permit` matches is denied.

See [Three rules of the engine](cedar-primer.md#three-rules-of-the-engine).

### Pipeline

The six steps every protected call goes through, in this order: gate, filter arguments,
inject defaults, validate, invoke, envelope.

See [The pipeline](concepts.md#the-pipeline).

### Policy

One authorization rule written in Cedar: an effect (`permit` or `forbid`), a scope that says
which principal, action and resource it fits, and optional `when` and `unless` conditions.
Policies live in `.cedar` files and change through review.

See [A policy is a sentence](cedar-primer.md#a-policy-is-a-sentence).

### Policy pack

The thirteen ready-made policy patterns that ship with sentrykit, among them role-based
access, ownership, delegation and break-the-glass. The pack loads as an ordinary policy
source, `pack://`, and its policies read attributes you put on your own entities.

See [The shipped policy pack](policies.md#the-shipped-policy-pack).

### Policy source

Where Cedar policy text is loaded from, addressed by DSN: `file://` for a directory of
`.cedar` files, and `pack://` for the shipped pack. Several sources combine by union.

See [Composing several sources](policies.md#composing-several-sources).

### Principal

Who is acting: a Cedar entity such as `User::"alice"`, together with the roles, other
parents, attributes and argument constraints granted to them. A protected call with no
principal is refused.

See [Who is acting: ambient context](concepts.md#who-is-acting-ambient-context).

### Proposal

The arguments a caller passes to a protected call, before policy has decided them. Each
proposed argument either survives as proposed or is rejected.

See [The one idea](concepts.md#the-one-idea).

### Provider

Short for context provider: the object a framework integration contributes. It establishes
the principal and the environment at the boundary, releases them when the request or tool
call ends, and renders a refusal in the framework's own form. Providers ship for FastAPI,
Flask, MCP and Pydantic-AI.

See [The five extension points](plugins.md#the-five-extension-points).

## R

### Request

The question Cedar is asked for each protected call. It has four parts: the principal, the
action, the resource and the context.

See [The four words of a request](cedar-primer.md#the-four-words-of-a-request).

### Resource

What the action is done to, written as a Cedar entity such as `Tool::"orders"`.
`@protect(resource=...)` names it, and when it is left out one is derived from the action.

See [The four words of a request](cedar-primer.md#the-four-words-of-a-request).

### Role

A named group of principals, written `Role::"support"`. Holding a role is a parent edge from
the principal to the role, so `principal in Role::"support"` is true for everyone who holds
it. A role is granted and revoked as data.

See [Grants are data](policies.md#grants-are-data).

## S

### Signature default

The default a callable declares for a parameter in its own signature, as in
`limit: int = 100`. When no value the caller proposed for a constrained argument survives and
the grant holds no default, Python fills it from the signature, and that value is held to the
same constraint: the call runs on it, or is refused with `SignatureDefaultRejected`.

See [Argument constraints](concepts.md#argument-constraints).

### Starter

A complete, commented Cedar file to copy into your own policy directory and edit, for rules
that have to name something only you know. A starter is never loaded as policy.

See [Starters](policies.md#starters).

## V

### Verbosity

The `verbosity` setting, which decides how much the envelope discloses: `off`, `summary` (the
default), `verbose` or `debug`.

See [Verbosity](concepts.md#verbosity).
