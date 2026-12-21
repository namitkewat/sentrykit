# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows SemVer.

## [Unreleased]

<!-- Add an entry in the *fix & document* step of each loop iteration. -->

## [0.4.0] - 2026-12-21

sentrykit for instances that share no disk, and a way to prove a backend you wrote. Grants
and the audit log can be kept in an S3 bucket behind the new `s3` extra, the checks the
shipped backends pass are importable as a conformance kit, and `sentrykit grant` writes
constraint grants. Code written against 0.3 needs no change; `sentrykit[all]` now installs
`boto3`. The one fix is to the audit trail, and no shipped sink was affected by it. Two
things to read before relying on the bucket: the
S3 backend is verified against an emulator and has not been run by the project against a
real bucket, and one shared audit log admits a limited number of records a second, which
the deployment page states.

### Added

- **`sentrykit grant --constraint ARGUMENT=JSON` writes a per-argument constraint grant from
  the command line.** The JSON is one object in `ArgumentConstraint`'s field names, or
  `ARGUMENT=@PATH` to read it from a file. The proposal is governed like any other grant: a
  policy reads it as `context.args.constraint`, and what is stored is what came back.
- **`sentrykit grant --app MODULE` refuses a constraint on an argument no protected callable
  accepts**, before policy is asked and before anything is written, by the rule
  `policy validate --app --grants` applies to a stored grant. `sentrykit grants` shows a
  constraint grant's rules, and the decision record redacts a proposed default's value.
- **`sentrykit.testing.conformance`, a conformance kit for backends you write yourself.** What
  a counter store, a grant store and an audit sink owe beyond the shape of their Protocol is
  stated as named checks: 16 for a counter store, 22 for a grant store, 15 for an audit sink.
  `check_counter_store(make)`, `check_grant_store(make)` and `check_audit_sink(make)` run
  every check against a fresh backend each and raise one `AssertionError` naming each
  obligation that is not met, with what was owed and what was observed; the `*_checks()`
  functions return the checks, so a test can be parametrized over them. Pass `peer=` to open
  a second handle on the same state and the checks about two workers sharing it run too.
  Optional capabilities are checked where a backend offers them. No test framework is
  imported, and the shipped backends are held to the same checks. See
  [The conformance kit](docs/plugins.md#the-conformance-kit).
- **`s3://`, a grant store and an audit sink for instances that share no disk**
  (`sentrykit.remote.s3`, extra `sentrykit[s3]`, which brings `boto3`). Grants are one object
  per principal and a revocation is in force on the next request of every instance; audit is
  one object per record, and any number of writers keep one hash chain without a lock,
  ordered by a write that succeeds only if the record's position is still free. Each request
  reads the bucket once and each recorded decision writes to it: read
  [what it costs](docs/deployment.md#what-it-costs) first. **Verified against an S3 emulator
  and an in-memory reference; the project has not run it against a real bucket**, and the
  deployment page gives the few lines that hold a bucket of yours to the same checks.
- **`sentrykit.remote.objectstore`**: the provider-neutral `ObjectGrantStore` and
  `ObjectAuditSink`, the five-operation `ObjectStore` Protocol they are written against, and
  `InMemoryObjectStore` to test with. Another object store is an adapter of those five
  operations; none but S3 is shipped.
- **`AuditConflict`**, an `AuditUnavailable`. A sink shared by several writers raises it
  when another writer already holds a record's position, and the audit trail chains the
  record again on the new tail, up to sixteen times. A fan-out passes its first sink's
  conflict on before any other member is written. The deployment page says how many records
  a shared log admits and when a record is refused.
- **A worked example of a remote counter store, `examples/counter_store_dynamodb/`**: budget
  usage in a DynamoDB table, one `TransactWriteItems` per charge, held to all sixteen
  counter-store checks of the conformance kit. It is sample code in the source distribution
  and not a backend in the wheel: nothing registers it and it carries no compatibility
  promise. It is tested against an emulator and has not been run against a real account.
- **A recipe for recording less in production** — `audit_scope="exceptions"` process-wide
  with `override_action(..., audit_scope="all")` for the actions that must always be
  recorded — and a deployment section on what a bucket costs and must refuse.

### Changed

- `sentrykit.testing` is a package. Its import path and what it exports are unchanged.
- **`sentrykit[all]` now installs `boto3`**, because it includes the new `s3` extra.
- `available("grant_store")` and `available("audit_sink")` list `s3` whether or not `boto3`
  is installed; naming `s3://` without it is a `ConfigurationError` that says which extra to
  install.

### Fixed

- **Two writers on an audit sink that reports `next_sequence` no longer fork the chain.** A
  trail resumed from either spelling of a sink's position, `tail_sequence` or
  `next_sequence`, and followed another writer only from the first. No shipped sink is
  affected: all of them report `tail_sequence`.

## [0.3.1] - 2026-12-20

A release for the examples. The library decides, records and hashes exactly as 0.3.0 does:
nothing under `src/` changes but the version number, so there is nothing to upgrade for
unless you run the FastAPI or Flask example, which the source distribution carries.

### Fixed

- **The FastAPI and Flask examples let a principal read every order in their project.** Only
  one order existed as an entity, so every other read was refused — the other orders in the
  same project included — and no permit covered the second project, so the second principal
  could read nothing. Every seeded order is now an entity under its region's project and
  each example's policy has the permit the MCP and Pydantic-AI examples have, so all four
  examples tell one story: two principals, two projects, opposite reach, and an id the desk
  does not hold refused in the same words as an order in somebody else's project. Each web
  example prints those five reads after its flow table, which is unchanged.

## [0.3.0] - 2026-12-19

New capabilities on top of 0.1.2, and two security fixes that apply to 0.1.2 as well — read
**Security** first if you mask audit values with an `@obligations` annotation. There is no
0.2.0: that number was used by a rehearsal upload and an index never accepts a version twice.

### Upgrading from 0.1.2

Nothing that worked under 0.1.2 raises under 0.3.0, and every new setting defaults to the old
behaviour. What an upgrade can still be felt in:

- **`pydantic-settings` is no longer installed with sentrykit.** If your own code imports it
  and relied on sentrykit to bring it in, depend on it yourself.
- **`policy_set_hash` changes if you load `pack://`**, because the pack has five more
  patterns. No existing decision changes. If you combine your own schema with the pack's,
  yours must not declare an entity type named `Tenant`.
- **Audit records of a call refused after the gate are now masked** where a permit's
  obligation says so, and a narrowed call's envelope no longer quotes a sensitive argument's
  pattern. Anything that read those values in clear was reading a leak.
- **Existing audit logs verify unchanged.** Every new record field, and the new `completion`
  record kind, is written and hashed only when a host turns on the setting that produces it.
  A log that does hold one cannot be read by 0.1.2, so upgrade whatever reads a log before
  whatever writes it.
- **`sentrykit` exports five more names**: `BudgetExceeded`, `CounterUnavailable`,
  `CounterStore`, `build_counter_store` and `register_counter_store`. Code that catches
  refusals by listing the error types should add `BudgetExceeded`; it is raised only where a
  policy declares a budget.
- **A ceiling or a grant with a `pattern` beside `minimum` or `maximum` is now refused.** No
  value satisfies both — a pattern accepts text and a bound a number — so such a constraint
  used to load and then reject every value at the call. A `@constraints` ceiling written that
  way now fails when the policy is loaded, and a grant when it is written. Grants already in
  a store still load.
- **The MCP and Pydantic-AI examples list `read_order` for every principal** and refuse it at
  dispatch, per order. If you copied their manifest assertions, see **Changed**.
- **The API reference no longer prints the value of a constant longer than a thousand
  characters** — `sentrykit.policy.loader.PATTERNS` is the one this changes.

### Security

- **A masking obligation on a permit now holds when the call is refused after the gate.** A
  permit carrying `@obligations("redact:account")` let the call through the gate; if the
  argument layer then refused it — nothing the caller sent survived, or a required argument
  had no default — the refusal's audit record read its obligations from the forbid policies,
  found none, and wrote the proposed and rejected values in clear. Affects 0.1.2 and earlier
  for any deployment that masks by obligation rather than with `Sensitive`.
- **A narrowed call's envelope no longer shows a sensitive argument's pattern.** The audit
  record and a refusal body withheld it; the envelope of a call that was narrowed and went
  ahead quoted it in the rejection's reason, at every verbosity including `summary`.

### Added

- **Rules for a list argument.** `each` holds every element of a list, tuple or set to a
  nested constraint, `min_items` and `max_items` bound how many items a collection holds, and
  `max_length` bounds a string. One element that fails rejects the whole argument and the
  principal's default refills it; elements are never filtered out, because dropping an entry
  from an exclusion list would widen what the callable does. The rules work in grants and in
  `@constraints` ceilings, intersect in the tightening direction, and a combination nothing
  can satisfy is refused when it is written. A constraint that uses none of them behaves
  exactly as before: an allow-set, a pattern or a bound still rejects a list outright.
- **`Governor.explain` answers "why was this refused, and what may this principal pass?"** It
  runs the whole decision for a call and returns an `Explanation` — outcome, determining
  policies, what was rejected and why, the defaults that would apply, and the effective
  constraints — without invoking the callable, without writing an audit record, and without
  raising on a refusal. Sensitive values are always redacted in it. It names policies and
  rules whatever `verbosity` is set to, so it is for a terminal and a test, never a response.
- **`sentrykit.testing`, for testing your own policies in a line per claim**: `as_principal`,
  `explain`, `assert_allowed`, `assert_refused`, `assert_narrowed`, `assert_not_narrowed` and
  `recorded`. A failing assertion prints the explanation. The module imports no test
  framework. See the new "Testing your policies" page.
- **Five more patterns in the policy pack**, each a `forbid` adopted by putting an attribute on
  an entity and inert without it: `tenant-isolation` (a resource's `tenant` must be the
  principal's), `suspension` (a suspended principal, or one acting for a suspended delegator,
  is refused everything), `step-up` (a resource's `max_auth_age` or `required_acr` against
  the `auth_time` and `acr` the host established), `approval` (a resource that
  `requires_approval` needs `approved_by` in the context, optionally holding an
  `approver_role`) and `channel` (a resource's `channels` lists where it may be called from,
  which is how an action is offered to the web and not to an agent). They out-vote every
  permit, break-the-glass included.
- **Three starters to copy and edit**: `admin-actions` (who may grant and revoke through the
  admin CLI), `argument-ceilings` (reviewed ceilings for a search-like and a write-like
  action) and `budgets` (a daily sum and a shared per-minute count). They name things only
  you know, so they are files for your own policy directory
  and are never loaded by `pack://`. `sentrykit policy starter` lists, prints or writes them.
- **You can choose what the audit trail carries, per action.** Three settings, set globally,
  by environment variable or with `override_action`; the defaults record everything, exactly
  as before, and existing logs verify unchanged.
  - `audit_scope`: `all`, `exceptions` or `none`. `exceptions` leaves out only a clean allow —
    the call was allowed, nothing was rejected, the engine reported no error and no policy
    attached an obligation. Every refusal and every narrowed call is still written. `none`
    writes no decision for that action at all. Admin mutations are always written.
  - `audit_detail`: `full` or `compact`. A compact record keeps the principal's uid and drops
    their snapshot, the proposal and the provenance, and says so in a `detail` field. It
    cannot be replayed from its own snapshot.
  - A decision left out is counted, and the count is carried — inside the hash — on the next
    record written, as `skipped_since_last_write`. A reader can tell a quiet log from a
    thinned one, and `sentrykit audit report` prints the total.
  - **What you are choosing with it:** a decision that is left out never reaches the sink, so
    under `exceptions` or `none` those calls proceed while the sink is down, where `all`
    would refuse them. A count not yet carried when a process exits is lost.
- **`audit_unauthenticated` records a call refused for having no principal.** Off by default.
  When on, such a refusal writes one record with the outcome `unauthenticated`, a sentinel
  principal, and the action the application declared — and nothing the caller sent, so its
  size cannot be chosen by an anonymous caller. It is opt-in because it still lets anyone who
  can reach a protected callable make an append-only log grow.
- **`sqlite://` backends for several worker processes on one host**, on the standard library
  alone: `SqliteAuditSink` and `SqliteGrantStore`, by DSN (`audit_sink="sqlite://./var/app.db"`,
  `grant_store="sqlite://./var/app.db"`) or by class. The database orders the chain — the tail
  is read and the next record appended in one transaction — so any number of processes share
  one verifiable log, and an acknowledged record has been committed to disk. The audit table
  refuses `UPDATE` and `DELETE`, which guards against accidents; the hash chain is what
  detects someone who can write the file. Every grant is its own transaction, so two
  processes granting at once both land. It is a local file, not a network database.
- **Python 3.14 is supported** and is in the test matrix.
- **`sentrykit policy validate --app MODULE[:FACTORY]` reads argument ceilings against the
  callables they are for.** A ceiling names arguments and a policy file knows nothing about
  signatures, so `{"limt": {"maximum": 100}}` used to load, type-check and bound nothing. With
  `--app` the command imports the application, finds every protected callable whatever
  framework it is written for, and fails when a ceiling names an argument none of them
  accepts. Which callables a ceiling is compared with follows the head of its policy; an
  `action in ...` head may name a group, so only what is certain is an error and the rest is
  a warning. `sentrykit.decorator.protected_callables()` and `PolicyAnnotation.action_scope`
  are the two additions it is built on.
- **`--grants DSN` does the same for the constraints in a grant store.** A per-principal
  constraint grant names its argument too, and one on `limt` is stored, satisfiable and
  bounds nothing. `sentrykit policy validate ./policies --app myservice.api --grants
  jsonfile://./var/grants.json` reads every active constraint grant against the protected
  callables by the same rule as a ceiling, and fails on a name none of them accepts. A
  finding names the principal, the grant id, the action and the argument, and never prints
  the constraint itself. It reads the store as it is when it runs, so run it again after
  provisioning. Listing is a new optional store capability, `SupportsGrantListing`
  (`all_grants()`), which the four shipped grant stores implement; a store without it is an
  error from `--grants`, never a pass.
- **Budgets: a permit can state how much of an action may be spent in a window.** Cedar
  answers one request and keeps nothing between requests, so no policy could say "five
  hundred a day". `@budget("{\"limit\": 500, \"per\": \"day\", \"of\": \"amount\"}")` on a
  permit does, and sentrykit keeps the count.
  - `limit` and `per` (`minute`, `hour`, `day` or a number of seconds) are required. `of`
    names an argument to sum; without it the budget counts calls. `scope` is `principal`
    (each principal has their own) or `everyone` (one shared budget).
  - A call is counted last — after the gate, and after its arguments are filtered, defaulted
    and validated — so what is summed is the value the callable receives, and a call another
    rule refuses spends nothing. Several determining permits each charge theirs, all or
    nothing.
  - A call with no room is refused with the new `BudgetExceeded` (audit outcome
    `budget-exceeded`; HTTP 429 with `Retry-After` on FastAPI and Flask). It says when the
    window resets and nothing about usage.
  - The count lives in a **counter store**, a fifth kind of plugin (`CounterStore`,
    entry-point group `sentrykit.counter_stores`), wired with `install(counters=...)` or
    `SENTRYKIT_COUNTER_STORE`. `memory://` counts in one process; `sqlite://` is shared by
    the worker processes of one host. A policy set that declares a budget does not load
    without one, because a counter in each worker would allow the budget once per worker.
  - Windows are fixed and aligned to the clock in UTC, so up to twice the limit can be spent
    across a boundary. A call is counted before it runs and there is no refund. Both are
    documented under "Budgets" on the policies page.
  - The audit record gains a `budgets` field (absent when no budget applied), `explain`
    reports what is left without charging, `sentrykit.testing.charge` spends a budget in a
    test without running the callable, `policy validate` lists budgets and, with `--app`,
    checks the `of` argument against the callables, and `sentrykit policy starter budgets`
    prints a commented file to copy.
- **The JSONL audit log can rotate.** `jsonl://./var/audit.jsonl?rotate=64MB` (or a bare
  byte count, or `rotate=daily` for one segment per UTC day) closes the file as a segment
  named for the records it holds — `audit.0000000000-0000001523.jsonl` — and keeps writing at
  the same path. One hash chain runs across the segments: reports and `verify()` read them
  as one log, and a removed, renamed or edited segment fails verification. Deleting the
  oldest segments is supported retention; `sink.anchor()` gives what to keep to show later
  that it was retention. `sink.segments()` lists them. Without `rotate` the log is one file,
  as before.
- **A "Deployment" page**: which shipped backend fits one process, several workers on one
  host, and many instances that share no disk; why `install()` belongs at module level; what
  a cold start pays for and how to measure it; and what a grant store or audit sink written
  for a function runtime has to get right.
- **`audit_completion` says how an allowed call ended.** Off by default; `failures` or `all`,
  globally or per action. A decision record says a call was allowed, and this adds a second
  record once the callable has run: the same `invocation_id`, `completed` or `raised`, the
  exception's type and how long the callable ran — never the exception's message, the
  arguments or the result. It is written after the side effect, so a sink that is down then
  is counted on the next record and never changes what the caller receives. It is
  independent of `audit_scope`: `exceptions` with `failures` is a log of refusals and failed
  calls. `sentrykit audit-report` counts completions apart from decisions and tallies the
  exception types.
- **`audit_unauthenticated_limit` bounds what an anonymous caller can write.** With
  `audit_unauthenticated` on, at most this many such records are written per minute for an
  action; the rest are counted, and the count is carried — inside the hash — on the next
  record written, as `limited_since_last_write`. No limit by default. The limit is per
  process, so several workers allow that many each.

### Changed

- **`pydantic-settings` is no longer a dependency.** Settings are read from `SENTRYKIT_*`
  exactly as before — same names in any case, same spellings of a flag, same refusal of a
  value that is not one of the choices — by a small reader of our own. Importing sentrykit
  is about a sixth faster for it. If a full environment still imports slowly, the usual
  cause is `logfire` loading itself as a pydantic plugin; `PYDANTIC_DISABLE_PLUGINS` is
  pydantic's switch for that.
- **The pack's text, and so `policy_set_hash`, changes for anyone loading `pack://`.** The five
  new patterns are part of the default set. They read only attributes and context keys that
  did not exist before, so no existing decision changes. The pack schema now declares a
  `Tenant` entity type; a host schema combined with it must not declare its own.

- **`JsonlAuditSink.verify()` names the file in what it reports**, and reports the first
  problem in file order: `line 7 of audit.jsonl is not a readable audit record` where it
  said `line 7 is ...`. It reads the log as a stream and no longer holds every record in
  memory.
- **`governed_tool`, for MCP and for Pydantic-AI, accepts a per-call resource.** Its
  `resource` took text only; it now takes what `@protect` takes, so a tool that reads the
  thing an argument names can be decided against that thing:
  `resource=lambda arguments: EntityRef("Order", arguments["order_id"])`.
- **The MCP and Pydantic-AI examples decide `orders.read` against the order the call names.**
  They authorized one fixed order and served whichever was asked for. Every seeded order is
  now an entity under its region's project, and each example's policy has one more permit so
  that two principals have opposite reach. A tool whose resource depends on an argument is
  always listed — a manifest probe names no resource — so `read_order` is listed for
  everyone and refused at dispatch; the tools with a fixed resource still show manifest
  filtering.

### Fixed

- **A manifest probe no longer leaves a refusal behind.** A probe that the gate denied
  published a deny envelope as the last decision and was counted by a boundary's decision
  recorder, for a call nobody made.
- **A numeric bound refuses a value it cannot order instead of raising.** A type registered
  as a real number without an ordering made the bound check raise; it is now rejected as not
  comparable, like any other value a bound cannot be tested against.
- **The PDF build no longer runs without end.** With thirteen patterns, the value of
  `sentrykit.policy.loader.PATTERNS` printed in its API-reference heading was taller than a
  page, and the PDF builder retries such a block on a new page for ever rather than failing.
  A constant's value is now left out of its heading once it is longer than a thousand
  characters — in the HTML, the PDF and `llms-full.txt` alike — and the build has a time
  limit: fifteen minutes for `pixi run docs-pdf`, and `timeout-minutes` on the two workflow
  jobs that build the PDF.

## [0.1.2] - 2026-12-19

A security and correctness release. It is the result of reading the whole library against
what it claims — the enforcement core, the audit record and stores, the four framework
boundaries, the shipped policy pack and the documentation — and fixing what did not hold,
each fix with a test that fails on 0.1.1. No new capability is the point of it. Upgrade.

Several fixes change behaviour, because the behaviour was the defect. They are listed first.

### Upgrading from 0.1.1

**Wiring that used to work and now raises at startup**

- `protect_app`, `protect_server`, the Flask hooks and the Pydantic-AI adapters no longer
  build a provider when none is passed and none is installed. Pass `provider=`, or call
  `install(context_provider=...)` first.
- `configure` and `override_action` refuse a setting name that does not exist and a value
  that is not valid for it.
- A policy carrying a look-alike annotation (`@constraint`, `@Constraints`, `@obligation`), a
  ceiling naming a key twice, a template holding more than one policy, or an `entities.json`
  entry with a key other than `uid`, `attrs` or `parents` is refused at load.
- An `async def identify` is refused when the provider is built.

**Calls that used to be allowed and are now refused**

- A value a deny-set names is refused however it is spelled: `"5"` for a denied `5`, a value
  inside a pydantic model or dataclass argument, an `Enum` member, a `UUID`.
- Under `fail_mode="open"`, a call is allowed only when a permit matched cleanly. A permit
  whose condition could not be evaluated refuses, and so does a request Cedar could not decide.
- With the shipped pack: an emergency-only resource stays forbidden unless the principal holds
  the emergency role, raised the flag and gave a justification; a delegated principal must
  name its delegator on every call; and an entitlement, delegation or elevation with an
  expiry is refused when the request carries no clock.
- A value Cedar cannot read — an integer outside 64 bits, nesting past its limit — is
  rendered exactly or refused with the new `UnrepresentableValue`. Under `fail_mode="open"`
  such a request used to be allowed.

**Who the caller is**

- A string returned by `identify=` is the id of a `User`, whole, and is never parsed as a
  Cedar uid. Return an `EntityRef` or a `Principal` to name another entity type.
- The MCP provider reads the transport's headers and consults `_meta` only where there are
  none.

**What policy, the record and the caller see**

- Parameters a web framework supplies — `Request`, `Depends(...)`, `Header()`, `Cookie()` —
  and a method's `self` are no longer proposed arguments: not in `context.args`, not
  constrainable, not in the audit record.
- `context.args` and the record's `proposed` carry values coerced to the callable's declared
  types, and a model or dataclass argument reaches policy as a record.
- A mapping result comes back as a copy carrying `_authz`; the callable's own object is not
  modified.
- `str(AuthzDenied)` no longer contains policy ids or engine errors; read
  `determining_policies` and `engine_errors`.
- `SignatureDefaultRejected` and `UnrepresentableValue` are answered 400, where they were 500.
  Refusal bodies honour per-action `verbosity` and `redaction`.
- `redaction` now does what it was documented to do: sensitive arguments appear as
  `[redacted]` in `verbose` and `debug` envelopes.

**The audit log**

- `JsonlAuditSink` takes an OS lock on a sidecar `<log>.lock`, so several processes can share
  one log. `verify()` requires the log to begin at its first record; a file with its head
  removed no longer verifies.
- Tool-manifest filtering writes no records. A refusal caused by an engine failure is
  recorded with the outcome `engine-error`.
- The break-glass forbid in the pack is renamed
  `emergency-resource-forbidden-outside-break-glass`. On Windows, `policy_set_hash` changes
  for a policy directory with mixed-case file names.

**Dependencies**

- `sentrykit[mcp]` installs `mcp>=2.2,<3` and `sentrykit[pydantic-ai]` installs
  `pydantic-ai>=2.44,<3`, which raises the minimum `pydantic-ai` to the 2.x line.

### Security

- **A rule now decides about the value the callable receives.** The argument filter ran on the
  proposal as it was sent, and validation coerced it afterwards, so a deny-set could be passed
  by spelling: `deny=(5,)` on an `int` parameter kept `"5"` and the callable received `5`;
  `True` arrived as `1`, `b"prod"` as `"prod"`. The proposal is now brought to the callable's
  declared types before the gate and the filter see it, and the validated arguments are held
  to the same rules once more before they are passed. An argument-aware `forbid` reads the
  coerced value too.
- **A deny-set reads inside a pydantic model and a dataclass.** It already read inside a `dict`
  and a `list`; a JSON body reaches a web route as a model, and was not searched.
- **Every rule reads a typed value as a grant could have spelled it.** An `Enum` member is
  compared as its value, a `UUID` and a `Path` as their text, `bytes` as the text they encode.
  Before, a deny-set over such a parameter refused nothing and an allow-set refused everything.
- **An object a deny-set cannot read is refused.** One with no JSON form, no members and no
  equality of its own — an iterator, an open handle — used to pass a deny-set unexamined.
- **No supplied value is an engine failure.** Under `fail_mode="open"`, an integer outside 64
  bits, a value nested past Cedar's reader, a lone surrogate or a reserved word as an entity
  type made the request unparseable, which was classified as an engine failure and allowed — for
  a principal holding no permit at all. Rendering for Cedar is now total: such a value is
  rendered exactly or refused with the new `UnrepresentableValue`, under either fail mode.
- **`fail_mode="open"` no longer treats a failed evaluation as a permit.** It allowed a call
  on any engine failure, including when Cedar had answered deny because no permit matched. A
  policy that reads an argument fails to evaluate on a value of another type, and the caller
  chooses the type, so a caller holding no permit could be allowed. The mode now tolerates a
  policy that fails *beside* a permit that matched cleanly, and nothing else: a `permit` whose
  condition could not be evaluated refuses, and so does a request Cedar could not decide.
  **This changes behaviour for a fail-open deployment whose only permit for an action fails
  to evaluate** — that action is now refused, with `engine_errors` saying why.
- **A shared `@id` no longer drops an argument ceiling.** Two policies declaring the same `@id`
  — a copied file, a stale backup in the directory — were joined to a decision by name, and
  the first one answered for both: a ceiling on the second was not applied, or the first's was
  applied to a call it had nothing to do with. Decisions are now joined to policies by Cedar's
  positional id. A shared id is a warning at load and in `sentrykit policy validate`.
- **Break-the-glass: raising the flag no longer hands the resource to another permit.** The
  pack's `forbid` on an emergency-only resource stood down as soon as `break_glass` was set, so
  a resource that was also reachable by a role, an owner or a group was open to anyone holding
  that ordinary entitlement — no emergency role, no justification, no `notify:secops`. It now
  stands unless the principal holds the emergency role, raised the flag and gave a
  justification. **The policy id is renamed** to
  `emergency-resource-forbidden-outside-break-glass`.
- **A delegated principal must name its delegator on every call.** New pack policy
  `delegation-undeclared-forbidden`. A delegate that left `on_behalf_of` out used to be let
  through by any other permit it qualified for, with nothing on the record to say it acted for
  someone. **This refuses calls that used to be allowed** when a provider establishes a
  delegated principal without `on_behalf_of`.
- **Pack expiries fail closed without a clock**, and `now=None` in the environment is replaced
  rather than dropped. Entitlement, delegation and elevation windows were skipped when a
  request carried no `now`.
- **An agent acting for whoever prepared a thing cannot approve it** (new pack policy
  `sod-delegate-of-preparer-approval`).
- **Linking a template no longer injects policy.** An id containing Cedar syntax ended its own
  string literal and the rest was read as policy text. Ids are escaped, and a template holding
  more than one policy is refused.
- **The admin CLI decides about canonical values.** A rule on `--role admin` was passed by
  `--parent 'Role::"admin"'`, and one on `User::"root"` by `grant root`.
- **A `Sensitive` field inside a model or dataclass argument is masked.** Only top-level
  parameters were read, so a marked field of a request body was written to the audit log in
  clear. A sensitive argument's `pattern` is also withheld from rejection reasons.
- **Records deleted from the start of an audit log are detected.** `JsonlAuditSink.verify()`
  now requires the log to begin at its first record.
- **A constraint keyed by a malformed action is refused**, and one that cannot be read
  restricts rather than frees. A stray space or missing quote used to store a restriction
  nothing ever looked up.
- **A misspelled per-action override no longer fails open.** `override_action(...,
  fail_mode="Closed")` was stored unchecked and compared unequal to `"closed"`, so the action
  ran fail-open. Overrides are validated when registered, and `configure` and `override_action`
  both refuse a setting name that does not exist.
- **One caller's `_authz` report is no longer written into an object another caller receives.**
  The envelope was attached to the callable's own return value; it is attached to a shallow
  copy.
- **A closed context scope stays closed.** Resetting an inner scope after its outer one
  restored the outer principal with both scopes closed.
- **A string identity is an id, never a Cedar uid.** A provider's `identify=` returning
  `'Role::"admin"'` — which is what a header-reading `identify` returns when the caller sends
  that — made the principal the role itself, and a role is a member of itself. The string is
  now the id of a `User`, whole. **An `identify=` that returned a full uid as text to name
  another entity type must return an `EntityRef` or a `Principal` instead.**
- **No context provider is built by default.** `protect_app`, `protect_server`, the Flask hooks
  and the Pydantic-AI adapters fell back to a provider that reads the caller's identity from
  the `x-user` header or from the message's `_meta` whenever none was passed and none was
  installed — so wiring the application one line before `install(context_provider=...)` served
  it with header identity, silently. They now raise `ConfigurationError`. **An application
  that relied on the fallback must pass `provider=` or install one first.**
- **An MCP transport header outranks `_meta`.** `_meta` is written by the client and was read
  first, so a client could name a different caller than the gateway in front of it had
  authenticated. `_meta` is now read only where the transport has no headers.
- **What a framework injects is no longer a proposed argument.** With `@protect` directly on a
  route, `request: Request`, a `Depends(...)` session and a `Header()` value were sent to
  policy as `context.args`, written to the audit record and shown in `verbose` refusals — the
  `Authorization` header included. Parameters annotated with a Starlette, FastAPI, Flask or
  Werkzeug type, or defaulting to FastAPI's `Depends`, `Security`, `Header` or `Cookie`, are
  passed through to the callable and appear nowhere else. The new `Injected` marker does the
  same for your own. **A policy or constraint that read such a parameter no longer sees it.**
- **A method's `self` is not an argument.** It reached policy as `context.args.self`, was
  written to every audit record, and counted as a surviving argument, so a method whose only
  governed argument was refused ran on its default instead of raising `NoValidArguments`.
- **`resource=` can be the resource the call names.** A fixed resource on a callable that takes
  an id authorizes the fixed one and serves whichever was asked for. `resource=` now also takes
  a function of the arguments returning an `EntityRef`. The FastAPI and Flask examples decide
  a read against the order in the path.
- **Refusal bodies honour `verbosity` and `redaction`.** A per-action `verbosity="off"` was
  lost for argument refusals, and a governor's own settings were ignored in favour of the
  process default. With `redaction` on, a sensitive argument's pattern, its allow-set and
  deny-set, and its rejected input — including a marked field inside a request body — are no
  longer shown in a refusal.
- **`str(AuthzDenied)` no longer carries policy ids or engine errors.** The message is what a
  framework prints when nothing renders the error. Both remain on `determining_policies` and
  `engine_errors`. **Code that parsed the message must read the attributes.**
- **The agent extras are bounded past published advisories**: `sentrykit[mcp]` installs
  `mcp>=2.2,<3` and `sentrykit[pydantic-ai]` installs `pydantic-ai>=2.44,<3` (it was
  unbounded). **This raises the minimum `pydantic-ai` to the 2.x line.**

### Changed

- **Several processes can append to one JSONL audit log.** Each remembered its own tail, so a
  multi-worker server forked the chain and verification reported tampering on an untouched
  file. The sink now takes an OS lock on a sidecar `<log>.lock` and re-reads the tail before
  each record. A fan-out sink resumes its primary's chain instead of restarting at zero in
  every process.
- **An audit record is built from one rendering of the arguments.** Objects with no JSON form
  are recorded as their type's name, iterators are named rather than read, `NaN` and infinity
  are recorded as text, and anything nested more than 32 deep is cut. See Fixed for what this
  repairs.
- **Tool-manifest filtering writes no audit records.** Each `tools/list` used to record one
  `allowed` decision per visible tool for a call nobody made.
- **A lapsed JIT elevation refuses only the role it elevated to**, not every resource.
- **Policy files are concatenated in the same order on every operating system.** On Windows
  the order was case-insensitive, so `policy_set_hash` and positional ids differed from Linux
  for the same directory. The hash of a directory with mixed-case file names changes on
  Windows.
- **`entities.json` accepts entity-valued attributes** in Cedar's `__entity` form, and refuses
  an entity object carrying a key other than `uid`, `attrs` or `parents`.
- **Look-alike annotations are refused at load**: `@constraint`, `@Constraints`, `@obligation`
  and the like used to parse and enforce nothing. A ceiling naming a key twice is refused too.
- **`sentrykit grant` records the OS account that ran it** as `os_user` in the request context,
  withdraws a grant whose audit record could not be written, and refuses a grant the store
  would reject before the decision to allow it is recorded.
- **`sentrykit policy validate` fails on a file that does not parse**, with or without a schema.
- **`redaction` is implemented.** It was documented as governing the caller-facing envelope and
  did nothing. Arguments marked `Sensitive`, or named by a masking obligation, now appear as
  `[redacted]` in a `verbose` or `debug` envelope unless `redaction` is turned off.
- **A model or a dataclass argument reaches policy as a record**, so `context.args.body.region`
  works whether the body arrived as a `dict` or as the model a framework validated it into. It
  used to arrive as the object's `repr`.
- **The proposal on record is the typed one.** `Invocation.proposed`, the audit record's
  `proposed` and `context.args` carry the coerced values, so `"5"` for an `int` parameter is
  recorded as `5`, and a coerced-but-unchanged argument is no longer reported as narrowed.
- **A mapping result comes back as a copy carrying `_authz`**, not as the same object mutated.
  With no envelope to attach, a top-level `_authz` key in the result is removed.
- **`last_envelope()` is cleared when a decision begins**, so it never returns an earlier call's
  envelope. A boundary's `EnvelopeRecorder` counts one call as one decision; it counted two.
- **A narrowing inside a composite tool is reported.** A tool that calls another protected
  callable carried only its own envelope, and the out-of-band notice was skipped because an
  envelope was present. The notice is now sent unless the envelope in the result names every
  argument that was narrowed.
- **An MCP tool with a spelled-out return type keeps working.** `-> dict[str, int]` failed
  mcp's output validation once `_authz` was added — after the tool had run. For a return type
  with no room for the key, the envelope is left out of the result and the narrowing is
  reported out of band.
- **A tool whose `resource=` is a function is always listed** in a manifest and decided at
  dispatch, since a listing names no resource.
- **`SignatureDefaultRejected` and `UnrepresentableValue` are answered 400.** Both rendered as
  a 500.
- **A refusal caused by an engine failure is recorded with the outcome `engine-error`.** The
  outcome was documented and never written; such refusals were recorded as `denied`.
- **`sentrykit policy validate` reads the schema the way a deployment does**, and fails on one
  `install` would refuse.
- **The weekly upstream job audits what it resolved** with `pip-audit`, and the pinned GitHub
  Actions are kept current by Dependabot.
- **The development lock is re-solved**: `cedarpy` 4.12.2, `mcp` 2.3.0, `pydantic-ai` 2.82.0,
  with no known vulnerability reported by `pip-audit` across it. The environments use the
  same ranges as the published extras.
- **The documentation link on the package index points at the published site.**

### Fixed

- With an audit sink configured, an argument with no JSON form — an ordinary object, a
  session, `self` — made the protected call raise a serializer error.
- A generator argument was consumed by the audit record, so the function received it empty and
  the record failed verification afterwards.
- A self-referential or very deep argument replaced the refusal it should have produced with a
  `ValueError` from the audit path.
- A crash part-way through an audit write left a torn last line that stopped the next start;
  it is now set aside in `<log>.torn`.
- On Windows, reading the JSON grant store while it was being rewritten failed with
  `PermissionError`.
- A `NaN` minimum on a constraint bounded nothing.
- The documentation said an action with an empty context works alongside the pack's schema; it
  is refused on every call. The requirement is now stated.
- A value nested thousands of levels deep raised `RecursionError` out of the decision instead
  of being refused and recorded.
- `ArgumentConstraint.check` could raise on an object whose `__eq__` or iteration raises.
- `ValidationFailed.errors` could not be serialized to JSON when a validator had raised.
- The audit hash raised on a record whose proposal held text that is not well-formed Unicode.
- An `HTTPException` raised by a FastAPI `identify=` — the application's own 401 — was
  answered as a 500, and so was any sentrykit refusal raised while establishing the caller.
- An `async def identify` was never awaited and failed every request; it is refused when the
  provider is built.
- A sensitive argument whose masking strategy was not configured replaced the refusal being
  recorded with a `ConfigurationError`. The refusal now stands and carries `audit_failure`.
- A `NaN` argument was reported as narrowed although it reached the callable unchanged, and a
  `NaN` in a rejected input made the refusal body fail to serialize.
- The guidance for an argument left on its signature default said the default was unverified;
  it is checked against the same rule.
- The Pydantic-AI tool filter decided visibility without `tool` in the context, so a policy
  reading `context.tool` hid a tool the dispatch would have allowed.
- Documentation corrected where it claimed more than the code does: not every refusal is
  recorded (one raised before a principal is established is not), verification detects records
  removed from the start of a log and not from its end, and the audit outcomes, the entity-file
  attribute spelling and the Flask hooks are now listed as they are.

### Added

- **`Injected`**, exported from `sentrykit`: `Annotated[Session, Injected]` marks a parameter
  the framework supplies, so it is passed to the callable and kept out of policy, constraints
  and the audit record.
- **`resource=` accepts a function** on `@protect` and `Governor.plan` — see Security.
- **A social-preview card, and one place the palette is written down.** `brand/` holds the
  cards as hand-authored SVG — a dark tile carrying the mark, a two-tone wordmark, the
  tagline, and a rule along the bottom edge — in a light version, a dark one, and a third
  with a simpler mark in the tile. `pixi run -e art brand` rasterises each to 1280×640 and
  lays them out on a contact sheet. The six brand colours live in `brand/palette.toml`, and
  the renderer refuses to draw a file carrying a colour that file does not list, for the same
  reason the version is asserted rather than trusted: the copy that drifts is always the one
  nobody is looking at.
- **The cards' text is baked into outlines, not set as text.** A text element renders in
  whatever font the rasteriser happens to find, which would make the published image a
  property of the machine that built it. Each card declares its copy as `data-text`, and the
  task fills it with one path per glyph from a typeface pinned in `pixi.lock`, writing the
  result back into the file — so the committed SVG carries real paths, opens on its own, and
  still records what it came from. The renderer refuses a file containing a text element at
  all, so the decision cannot be quietly undone by someone who just needs a tagline.
- **The documentation site carries Open Graph tags.** A link to any page now unfurls into a
  card with that page's own title and address, and the mark beside it.

## [0.1.1] - 2026-11-09

The first stable release, and the whole library.

sentrykit is a self-hosted, framework-agnostic authorization layer for Python, built on
[AWS Cedar](https://www.cedarpolicy.com/). Clip one `@protect` decorator onto any callable — a
web route, a plain function, an agent tool — and it decides, per call, whether the principal may
invoke it, **which arguments they may pass**, and **which defaults to inject when they pass
none**, then writes a masked, hash-chained record of what it decided. The caller proposes; the
policy decides, and what it decides includes the arguments, not only the call.

`0.1.0rc1` published this same library, to prove the release chain end to end; nothing under
`src/` changed between it and this release. `0.1.0` is skipped rather than released — a wheel
under that filename was built on a developer machine and uploaded to the test index while the
chain was being proved, and since the chain verifies that an index serves the exact artifact the
run just built, a number whose test-index copy came from somewhere else can never pass it.
Version numbers below `0.1.0rc1` belong to the development history and were never published.

### Added

- **`@protect`, and one pipeline behind it.** The decorator guards any sync or async callable and
  runs gate, filter the proposed arguments, inject the defaults policy supplies, validate,
  invoke, report. One module imports `cedarpy`, parsing the policy set, the entity graph and an
  optional schema at wiring time and reusing those handles per decision. The core imports no web
  framework and no agent SDK, so the decision path is identical wherever it runs.
- **Ambient context, fail-closed.** `establish()` binds the principal, the channel and the facts
  a policy may read — `now`, `break_glass`, `on_behalf_of`, `justification`; `bind_context()`
  carries the scope across a thread-pool offload. With no principal established the call is
  refused rather than run unguarded, so forgetting to wire a boundary denies instead of opening.
- **Per-(principal, action) argument constraints.** Allow-sets, deny-sets, patterns, numeric
  bounds, `required` and a per-principal `default`, resolved for the principal and the action and
  decided one argument at a time. A deny-set is matched against what a value *contains* as well
  as against the value itself, so wrapping a forbidden value in a list does not get it past.
- **Narrow-and-continue instead of refuse.** A proposed value the principal may not have is
  rejected and their own default fills the gap, so the call proceeds. It is reject-and-refill
  rather than a clamp: the bound a value breached is never substituted for it. With no default
  the argument is dropped, and if nothing the caller supplied survives the call is refused with
  `NoValidArguments` — narrowing refines a proposal, it does not invent one.
- **Policy-supplied defaults, checked like everything else.** A default fills an argument the
  caller omitted *and* one that was just dropped, and is itself checked against the constraint
  governing it and withheld if it fails, so omitting an argument is not a way around its rule. A
  constraint nothing could satisfy — an uncompilable pattern, a minimum above a maximum, an
  allow-set member the other rules reject, a default the constraint would refuse — is refused at
  the grant write rather than found by whoever calls next.
- **A governed parameter cannot quietly take its value from the function definition.** Where a
  parameter has no surviving value, Python would fill the slot from the callable's own signature,
  which no constraint ever saw. One that satisfies its constraint is named in
  `signature_defaults`; one that does not refuses the call with `SignatureDefaultRejected`, whose
  `declared` flag says whether the rule was reviewed policy or the principal's own grant.
- **Argument ceilings, declared in reviewed policy text.** A `@constraints` annotation on a Cedar
  `permit` carries `{argument: {rule: value}}` and says what *anybody* may pass for that action.
  Ceilings and grants intersect and can only narrow — allow-sets intersect, deny-sets union,
  bounds move inward, `required` is sticky, two patterns must both match — and a ceiling may not
  set a `default`, because per-principal values stay in the store. Declarations are checked at
  load, since Cedar does not type-check annotation values, and a policy set declaring any ceiling
  refuses an engine failure rather than proceeding unbounded. A ceiling is the one declaration a
  policy can make that reaches narrow-and-continue rather than the gate.
- **An envelope that reports the outcome, not only the exceptions.** Every decision reports what
  was processed, rejected, defaulted and withheld, trimmed by `verbosity`, plus `narrowed`,
  `narrowed_arguments` and `guidance` — a narrowed call *succeeds*, on values the principal is
  entitled to, and reporting only its exceptions describes that success in the vocabulary of a
  failure. Those three name no value and no policy id, so a caller who may not be told *what* was
  narrowed is still told *that* the result is good. It arrives as the `_authz` key on a mapping
  return, via `last_envelope()` for any other return type, and out of band per boundary:
  `x-sentrykit-narrowed` response headers, MCP `_meta` keys with an appended text block, and a
  Pydantic-AI `ToolReturn` that displaces no data.
- **A refusal says which kind it is**: `AuthzDenied` for a policy denial, `NoContext` for no
  principal, and `NoValidArguments`, `DefaultUnavailable`, `ArgumentRejected`,
  `SignatureDefaultRejected`, `ReservedKey` and `ValidationFailed` for the argument layer.
  `fail_mode` arbitrates engine failure alone: a denial and a missing principal deny either way.
- **Relationships resolved by Cedar's entity hierarchy.** Nested relationships spanning entities
  — user → team → division → project → resource, delegation, on-behalf-of, expiry,
  break-the-glass — resolve deterministically rather than through a ladder of application `if`
  statements, so a policy names only the far end of a chain and severing one edge ends the access.
- **A masked, hash-chained audit trail.** One record per decision and per admin mutation: the
  principal's effective attributes at decision time, the arguments proposed, processed, rejected
  and defaulted, the policies that decided, and a `policy_set_hash` pinning the record to the
  exact policy text. Sensitive values are masked *before* the append-only write, never at report
  time — `redact`, `partial`, `hmac` or `tokenize`, chosen by a Cedar obligation, an
  `Annotated[..., Sensitive(...)]` marker or the configured default, with keyed HMAC the default
  because it alone lets an auditor correlate records without the store holding the value; a
  principal's own allow-set, deny-set and pattern are masked the same way. Each record's hash
  covers its predecessor's, so `verify_chain` catches an edited record and a deleted one, and a
  record a sink refused is admitted by the next that lands, so an outage cannot read as an intact
  window. Tampering is detected, not prevented.
- **Four context providers, each one extra line of wiring.** `FastAPIProvider` (pure-ASGI
  middleware, an `async` context dependency, error handlers, `protect_app`), `FlaskProvider`
  (`before_request` / `teardown_request`, `protect_app`, `protect_blueprint`), `MCPProvider`
  (middleware around `tools/call`, `governed_tool`, `protect_server`) and `PydanticAIProvider`
  (`RunContext.deps` bridged to ambient context, `governed_tool`, `tool_adapter`, `tool_prepare`,
  `tool_filter`). Each establishes the principal at the boundary and renders a refusal in that
  boundary's vocabulary; one built with no `identify=` warns once, because its own fallback ends
  at something the request supplies.
- **Per-caller tool manifests, filtered by the decision that enforces the call.** A tool is
  hidden from a principal if and only if invoking it would be refused. Hiding is a courtesy to
  the model and never the control: a client that skips the manifest and calls a hidden tool by
  name is refused the same. Arguments policy supplies are re-advertised as optional, so a model
  can omit them and receive its own defaults.
- **A Cedar policy pack, shipped as data.** Eight domain-neutral patterns — `rbac`, `groups`,
  `ownership`, `delegation`, `expiry`, `break-glass`, `separation-of-duties`, `jit-elevation` —
  under a `pack://` DSN, composed through the same union as your own directory. None names a
  role, a resource type or an action: the resource declares what it requires and the grant store
  supplies the principal's edges. Half the pack **forbids**, and that half is what contains
  rather than permits — reopening an emergency-only resource demands an entitlement, the flag
  *and* a justification, because a permit conditioned on a caller-supplied boolean alone
  authorizes anyone. The schema is opt-in, `link_template` makes a time-boxed grant from a Cedar
  template, and the pack ships no permit for the admin actions: a library does not get to ship
  the rule that hands out authority.
- **Four extension points, one mechanism.** Policy sources, grant stores, audit sinks and context
  providers are each a `Protocol`, a DSN, a `register_*` decorator and an entry point, so a
  third-party backend is indistinguishable from a built-in. Shipped: `file://` and `pack://`
  policy sources, `memory://` and `jsonfile://` grant stores, `memory://` and `jsonl://` audit
  sinks. Pass a list instead of one DSN and the composite satisfies the same `Protocol` — sources
  union, grant stores merge or route by namespace, sinks fan out.
- **The `sentrykit` command line**, over `argparse` and no added dependency. `policy validate`
  type-checks a directory against its schema, groups errors by `@id` and exits non-zero, so it
  belongs in CI. `grant`, `revoke` and `grants` are the admin surface, each a protected callable
  decided by the same governor the application uses — built from the policy-processed arguments
  and not from `argv`, so a policy governs who may administer grants *and which grants they may
  make*. `audit-report` windows a sink into markdown, aggregating by outcome, with a tamper
  verdict and its own mutations section.
- **Five runnable examples over one shared domain.** An orders-and-refunds desk modelled
  identically as a FastAPI app, a Flask app, an MCP tool server and a Pydantic-AI agent — the
  same protected callables, the same reviewed `.cedar` directory and the same grant data, so only
  the boundary wiring differs — each driving its flows against a seeded database and printing
  what policy did to every call. The fifth proposes nine named attacks, from exfiltration by
  `limit` and an instruction planted in a ticket thread to a destructive call whose damage sits
  in its Python default, and runs each twice over the same function bodies: once past the policy
  and once around it. Three of the nine the gate does not win, and they are in the suite on
  purpose — a layer that ships only the cases it wins describes a feature, not a boundary.
- **Python 3.11, 3.12 and 3.13**, on a typed, documented public API: `mypy --strict` over the
  package, `py.typed` in the wheel, and the docstrings the API reference is generated from. The
  extras install only what a boundary needs — `fastapi`, `flask`, `mcp`, `pydantic-ai`, `web`,
  `agents`, `all` — and the one core pin worth knowing about is `cedarpy >= 4.8, < 5`, the floor
  exposing the parse-once API the engine is built on. The documentation is published twice: as a
  browsable site tracking the current code, and attached to each release as HTML, a PDF,
  `llms.txt` and `llms-full.txt` — the last meant to be sufficient on its own — frozen at the
  version you installed.
