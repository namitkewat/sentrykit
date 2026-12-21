# Design decisions (ADRs)

Lightweight architecture decision records. Status: Accepted unless noted. Add new ADRs
rather than rewriting old ones; supersede explicitly.

## ADR-001 — Cedar as the single policy engine
**Decision.** Use AWS Cedar (via `cedarpy`) as the *only* policy engine. Do not add Casbin,
and do not run "both."
**Why.** The workload is attribute-rich and argument-level; even the coarse gate needs
context (args, channel, time, break-glass) that Cedar handles natively and Casbin does not.
One engine means one auditable surface, one policy language, and Cedar's determining-policy
diagnostics + human-readable, analyzable policies. Running two engines splits the model and
forces an auditor to prove they compose.
**Alternatives.** PyCasbin (boolean, no argument filtering/defaults); Oso (open-source line
deprecated); Vakt/py-abac (ABAC, boolean). "Both" only makes sense as a migration bridge off
a large existing Casbin base — not our case.

## ADR-002 — Boolean gate + Python-side argument filtering now; TPE later
**Decision.** Cedar returns allow/deny; sentrykit performs argument filtering and default
injection in Python from entity attributes. Keep a Cedar `forbid` backstop as defense in
depth.
**Why.** Attribute-driven filtering works today, is maintainable, and — the part that
matters for ADR-006 — is explicable to an auditor: a rejection names the rule it violated.
**Amended 2026-08-18 (phase 1 research).** The original rationale said `cedarpy` "does not
expose partial evaluation". That is no longer true: 4.8.7 ships `is_authorized_partial` and
`PartialAuthzResult` with `residuals`, `must_be_determining` and `nontrivial_residuals`. The
decision stands anyway, for different reasons: cedarpy's own docstring warns that a partial
result **must not** be used as a final authorization decision, so a residual-driven filter
would still need a full `is_authorized` re-run per candidate argument set; and turning a
residual AST into an allow-set / range / pattern is a compiler, not a module. The blocker is
residual *interpretation*, not availability.
**Also confirmed.** `validate_policies(policies, schema)` is available and returns a
structured `ValidationResult`, so the phase 5 `sentrykit policy validate` command does not
need to shell out to the Cedar CLI.
**Amended 2026-08-18 (phase 2 research).** The `validate_policies` contract is now pinned by
experiment rather than inferred: the signature is `(policies: str, schema: str | dict |
Schema) -> ValidationResult`, the result carries `validation_passed`, `errors` (each with
`.policy_id` and `.error`) and `id_annotations_by_policy_id`, and it **never raises** — a
policy parse error and a schema parse error both come back as ordinary entries in `errors`
with an empty `policy_id`. `FilesystemPolicySource` (phase 2) and `sentrykit policy validate`
(phase 5) therefore branch on `validation_passed` and translate failure into
`ConfigurationError` themselves. `Schema.from_str` accepts Cedar schema syntax only, not the
JSON schema form.

## ADR-003 — Ambient context via `contextvars`, fail-closed
**Decision.** Providers set an ambient `ContextVar` at the boundary; `@protect` reads it;
explicit `_as=` overrides; no principal ⇒ deny.
**Why.** It is the Pythonic way to make an arbitrary nested callable authz-aware without
threading the principal through every signature. Propagates across `await`/`to_thread`;
`ThreadPoolExecutor` needs `copy_context()` (shipped helper).

## ADR-004 — Everything pluggable via Protocols + entry points; multiplicity via composites
**Decision.** Stores, sinks, policy sources, and framework providers are `Protocol`s,
addressed by name/DSN, discovered via `importlib.metadata` entry points. Multiple-of-a-type
is a composite that satisfies the same Protocol.
**Why.** Built-in and third-party backends become indistinguishable to the core; "add a
framework" and "add a sink" are the same task; the core stays thin and framework-free.

## ADR-005 — Policies-as-code (git) + versioned S3 distribution; grants-as-data
**Decision.** Author/review Cedar *policy logic* in files under version control; distribute
the compiled bundle at runtime from a **versioned S3 prefix** (filesystem locally). Keep
*grants/assignments* as mutable entity data in a store; represent time-boxed grants as
attributes + `context.now` (or template-linked policies). The admin surface mutates data
only.
**Why.** Reconciles a mutable admin API with finance-grade change control: git history is the
policy-change record; S3 object versioning is a second artifact-level record; DynamoDB is the
option for dynamic/per-tenant policy but requires modeling versioning yourself. Local is the
zero-config default; S3 is the default *remote*.

## ADR-006 — Audit-first
**Decision.** Emit one tamper-evident `AuthzAuditRecord` per decision and per admin mutation;
snapshot effective principal attributes at decision time; pin `policy_set_hash` for
reproducibility; tag per-policy provenance; hash-chain records. Durable backends: Iceberg-on-
S3 (period query = the report) or S3 Object Lock (WORM).
**Why.** The yearly audit report is a query, not manual log-reading; reproducibility and
provenance are what survive scrutiny.

## ADR-007 — Mask upstream of the immutable write
**Decision.** Apply masking (`redact | partial | hmac | tokenize`) *before* handing data to
an append-only sink. Reversible token maps live in a separate mutable vault, never in the
audit store. HMAC (keyed) is the default so records can be correlated without exposing raw
values.
**Why.** Anything written to WORM is permanent — raw sensitive data there collides with
erasure obligations. Masking at read/report time is too late.

## ADR-008 — Action-layer positioning; relationship resolution offloaded to policy
**Decision.** Position sentrykit as pre-action authorization that refuses side effects, not a
content/output validator. Treat nested, multi-hop authorization relationships as Cedar's job,
never the model's.
**Why.** Output validators run after the model and can't refuse an action. The differentiator
vs other action-layer tools (APort, MS Agent Governance Toolkit, Rego-based guards) is the
combination: self-hosted, framework-agnostic across web *and* agents, Cedar-based, audit-
first, one decorator. An agent acting for a user is the delegation/on-behalf-of pattern, so
agent authz reuses the same machinery.
**Amended 2026-08-20 — the argument layer leads; relationship resolution is a capability, not
the differentiator.** The original "Why" made *relationship resolution offloaded to policy* the
defining value. It is not one. An entity hierarchy resolving `user → team → project → resource`
is Cedar's own strength, available to anyone calling `is_authorized` directly, so a reader who
knows Cedar reads that claim as sentrykit taking credit for the engine it is built on — and the
question it invites, "then why not call Cedar directly?", has a better answer than the one the
ADR was giving. The order is re-weighted to: per-(principal, action) argument constraints;
**narrow-and-continue**, where a proposal above what the principal may have is reduced to what
they may have and the call proceeds; policy-supplied default injection, with each default
checked against its own constraint before it is applied (ADR-027); constraint self-consistency
refused at the grant write rather than discovered at the call; and the masked, hash-chained
record of all of it. Argument ceilings (ADR-028) sit across the first four and are the sharpest
statement of the line: a ceiling is the only thing a reviewed policy file can declare that
reaches narrow-and-continue rather than the gate, because Cedar's effect vocabulary is
permit/forbid and "you asked for 500, you may not have that — here is the call at what you may
have" is not expressible in it.
**What does not change.** Pre-action rather than output validation stands, and so does the
niche being the *combination* — self-hosted, web *and* agents, Cedar-based, audit-first, one
decorator. Relationship resolution stays a first-class, documented capability: shorter and later
on each page, framed as composing with the argument layer, and never deleted — an agent acting
for a user is still the delegation pattern, still on the same machinery. Cedar is described as
the foundation sentrykit stands on and never as something being out-done. One honesty
requirement falls out of the re-weighting and is now in `SECURITY.md`: the verified engine is
Cedar's, covering the gate; sentrykit claims no verification for the layer above it, which is
ordinary tested Python.

## ADR-009 — One decorator, N context providers
**Decision.** A single `protect()` decorator works on any callable; frameworks contribute
only a context provider (establish + error mapping).
**Why.** Uniform mental model and uniform enforcement across routes, plain functions, and
agent tools.

## ADR-010 — pixi for dev environments; hatchling + PEP 621 for packaging
**Decision.** `pixi.toml` owns dev environments, feature composition, and governance tasks;
`pyproject.toml` (hatchling, src layout) owns packaging, extras, entry-point groups, and tool
config. Apache-2.0 license.
**Why.** Reproducible multi-extra dev environments and a clean, standard package.
**Confirmed (phase 1).** pixi 0.70.2 accepts the `[workspace]` manifest form; no change
needed. Governance tasks must stay cross-platform — the manifest lists `win-64`, so a task
that shells out to a POSIX utility is a broken task, not a shortcut.

## ADR-011 — Commit messages carry no tooling attribution
**Decision.** Conventional Commits, enforced by `scripts/check_commit_msg.py` as a
`commit-msg` hook; no references to AI assistants/models or "generated with/by" trailers.
**Why.** Project requirement; enforced mechanically so it cannot be forgotten.

## ADR-012 — Obligations are Cedar annotations on the determining policies
**Decision.** An obligation is declared in the policy itself, as a single comma-separated
`@obligations("...")` annotation, and is surfaced at decision time by joining
`CedarDecision.determining_policies` against an annotation index built from the policy text.
Only the determining **permit** policies contribute obligations to a call that proceeds; a
determining `forbid`'s annotations are recorded on the denial instead. Each obligation is a
`verb:target` pair (`mask:customer_id`, `redact:ssn`, `hmac:email`, `tokenize:iban`,
`notify:secops`); masking verbs are consumed by `masking.py`, the rest are carried on the
envelope and the audit record for the host to discharge.
**Why.** Phase 2 research established that `cedarpy` exposes *every* annotation — but only
through `policies_to_json_str(text)`, never through the opaque `PolicySet` handle, and keyed
by Cedar's generated `policyN` ids, which are positional in the policy text. So the index has
to be derived from exactly the text the engine was built from, and `PolicySource.load()` is
the only place that owns both. Putting obligations in the policy keeps ADR-005 intact:
"what must also happen when this is permitted" is reviewed logic, not mutable grant data.
**Constraints this inherits from Cedar.** An annotation key cannot repeat on one policy
(`ValueError: duplicate annotation`) — hence one comma-separated value rather than repeated
annotations. Keys cannot contain dots. A valueless annotation parses to `None`, and a policy
with no annotations parses to `None` rather than `{}`; both are read as "absent".
**Alternatives.** Obligations as grant-store data (loses review; an obligation is a rule, not
an assignment). A side-car obligations file keyed by `@id` (a second thing to keep in sync,
and `@id` is not unique across sources). Inferring obligations from the resource type
(implicit, unauditable).

## ADR-013 — The JSONL audit sink is single-writer, byte-pinned, and flush-by-default
**Decision.** `JsonlAuditSink` holds one file handle open for its lifetime, opened in append
mode with `encoding="utf-8", newline="\n"`, serializes `write()` behind a `threading.Lock`,
recovers `prev_hash` from the last line when it opens an existing file, flushes every record,
and calls `os.fsync` only when the DSN asks (`jsonl://path?fsync=true`). One file has exactly
one writing process; concurrent writers get separate files (or a `CompositeAuditSink`).
**Why.** All four parts are forced by measurement on the win-64 platform this repo targets:
- Default text-mode append writes `\r\n` on Windows. A hash chain is over bytes, so the same
  record would hash differently per platform and an external verifier would disagree with the
  writer. `newline="\n"` is a correctness requirement.
- `open(path, "a")` per write is **not** atomic on Windows — the CRT emulates append as
  seek-to-end plus write. Measured: 8 threads × 200 records produced 1346 of 1600 lines, 3 of
  them malformed. One shared handle behind a lock produced 1600/1600 in 0.01 s.
- `record_hash` depends on `prev_hash`, so the writer must know the file's tail. That state
  cannot be shared across processes without a distributed lock, which makes single-writer an
  invariant of the chain rather than a shortcut. `fcntl` does not exist on Windows anyway.
- `fsync` costs 3.71 ms per record versus 0.007 ms for `flush` alone. Paying 3.7 ms on every
  authorization decision to defend against machine crash (process crash is already covered by
  `flush`) is the wrong default for a pre-action gate; it stays available as a DSN option, and
  WORM-grade durability is what the phase 5 S3 / Iceberg backends are for.
**Consequence for `fail_mode`.** A sink that cannot be written to raises, and under
`fail_mode="closed"` the call is refused — "can't prove it, don't do it", per the logging
standards.

**Amended 2026-11-08 — the invariant is one writer per *chain*, not per *process*, and this
ADR fixed the lock at the wrong layer.** The third bullet above reasons that `prev_hash` state
"cannot be shared across processes without a distributed lock, which makes single-writer an
invariant of the chain". The premise is true and the conclusion does not follow from it: the
state the chain depends on lives on `AuditTrail`, and one process with eight threads shares one
`AuditTrail` while satisfying every word of the single-writing-*process* rule. So this ADR
anticipated threads — its own measurement is 8 threads × 200 records — put a lock in
`JsonlAuditSink.write` to defend the *file*, and left the read-modify-write of `_prev_hash` and
`_sequence` one layer above it unprotected.

Measured through the public decorator path at 8 × 200: the in-memory sink wrote 1600 of 1600
records with 1597 distinct sequence numbers and `verify_chain` returned
`ok=False broken_at=189`; the JSONL sink wrote 1600 of 1600 lines with **1452** distinct
sequences and `broken_at=2`. The durable, recommended sink is the worse of the two, and
instructively so: the lock this ADR added serialises slow file IO *inside* the trail's
unprotected window, so the fix below it widened the defect above it.

Nothing crossed a security boundary — the gate decided correctly, every record was written,
each record's own hash still verified, and masking still ran upstream of the write. What broke
is the integrity *evidence*, in both directions: `verify_chain` reported "a record was removed
or altered" over a healthy log, which `docs/audit.md` tells an operator to treat as fatal, and
once breaks are ambient noise a genuine deletion is indistinguishable from them. See ADR-032
for the decision that closes it, and for the cost of closing it that way.

## ADR-014 — Masking is unconditional on the audit path
**Decision.** Every value crossing into an `AuditSink` is masked first, and the `redaction`
setting cannot switch that off. `redaction` governs the caller-facing `_authz` envelope and
the operational logs. Selection precedence is: a policy obligation (`mask:field`) beats a
`Sensitive(...)` annotation on the callable's signature, which beats the configured default
strategy. Reversible token maps live in a separate vault the audit store never sees.
**Why.** ADR-007 turns on the write being immutable: a raw value in a WORM store cannot be
withdrawn, so the one place masking must not be configurable is the one place it is
permanent. Making it a setting would mean a single environment variable silently converts the
compliance artifact into a liability. Policy beats code because an obligation is reviewed
logic and an annotation is a developer's default.

## ADR-015 — A context provider releases at teardown what it established at the boundary
**Decision.** Every provider pairs `establish()` at the request boundary with `release()` at
teardown — in a `finally` for ASGI, in `teardown_request` for Flask. `release()` is total: it
resets the scope when there is one, clears the ambient context outright when there is not, and
drops the last envelope either way.
**Why.** Not tidiness — measured. Flask serves a request on a pooled worker thread and its test
client serves one in the caller's own context, so an un-reset `ContextVar` leaves request *N*'s
principal ambient after it ends, and anything on that thread outside a request acts as them.
Removing the Flask teardown and calling a protected function from the test process returned a
`200` as `alice`; with teardown in place the same call raises `NoContext`.
**Consequence for tests.** Because `establish()` also *clears* the context for an
unauthenticated caller, a behavioural "principal A, then anonymous ⇒ denied" test passes even
with the release deleted. The assertions with teeth are `current_principal() is None` between
two requests in one context, and driving the ASGI app twice inside a single `contextvars`
context. Both are in `tests/integration/test_web_context_isolation.py`.

## ADR-016 — Refusals are rendered from the exception, not from ambient state
**Decision.** The verbosity-aware refusal renderer in `integrations/base.py` builds the
`_authz` body from the raised error alone. `last_envelope()` is not consulted.
**Why.** It is not reliably there. A sync FastAPI route runs in an AnyIO worker thread that
receives a *copy* of the context, so anything written inside it — including the envelope the
engine records — is discarded on return, and an exception handler sees nothing. A
yield-dependency has the mirror problem: its teardown unwinds below `ExceptionMiddleware`, so
the context is already released when the handler runs. Every sentrykit error carries structured
detail (the refused action and its determining policies, the offending argument and reason, the
allowed set, pydantic's field errors), so reading the exception is both sufficient and
deterministic — the same refusal renders identically on every framework and every code path.

## ADR-017 — Manifest filtering is the enforcement decision, made twice
**Decision.** A tool is hidden from a principal **if and only if** invoking it would be
refused by the authorization gate. MCP's `tools/list` and Pydantic-AI's `prepare` both call
the same `Governor.plan(...)` the dispatch path calls, through one framework-free module
(`integrations/tools.py`), and the dispatch path re-runs it in full regardless of what the
manifest said. An entitlement refusal (`AuthzDenied`, `NoContext`) hides; an argument-level
refusal does not.
**Why.** Hiding is a *usability* affordance, never a control. A model that is not shown a tool
it may not use stops burning turns proposing calls that cannot succeed — but a client is free
to skip `tools/list` and call any name it likes, so "the model did not know it existed" is not
an access-control argument. Making the two answers come from one implementation is what stops
them drifting into a hole; asserting *both halves in the same test* is what proves they have
not. The *if* half matters too: a filter that hid more than it had to would silently narrow
what an agent can do for its user, and nothing would report it.
The split between entitlement and argument refusals follows from the probe having no
arguments. A tool with a required parameter and no policy default raises `DefaultUnavailable`
for *everybody*; treating that as a denial would hide every such tool from every principal.
Argument-level refusal is therefore deferred to dispatch, where the model has actually
proposed something to decide about.
**Alternatives.** A separate, cheaper visibility predicate (two implementations, one of which
is not the one that enforces — rejected outright). Filtering only, with no dispatch check
(security by obscurity). No filtering (correct but wasteful, and it leaks the shape of other
principals' entitlements to every caller).

## ADR-018 — The agent providers target mcp 2.0; `fastmcp` is a name we keep, not a package we import
**Decision.** `sentrykit.integrations.mcp`, the `sentrykit[mcp]` extra and the
`mcp://` DSN keep their names. What they are built against is `mcp>=2,<3` —
`mcp.server.mcpserver.MCPServer` and `mcp.server.context.ServerMiddleware`. Nothing in
sentrykit imports the standalone `fastmcp` distribution.
**Why.** mcp 2.0 renamed `mcp.server.fastmcp.FastMCP` to `MCPServer`, and the separately
published `fastmcp` package no longer imports against mcp 2.0 at all (it still expects
`McpError`, which mcp 2.0 removed). The user-facing names were already committed to by the
plan, the entry point and the docs, and renaming them would churn every host's configuration
to describe an implementation detail. Keeping the name while stating plainly, in the module
docstring and in `docs/agents.md`, that no `pip install fastmcp` is needed costs one paragraph
and avoids a broken environment for anyone who reads the module name as an instruction.
**Alternatives.** Rename everything to `mcpserver` (churns the DSN and the extra for no
behavioural gain, and the ecosystem still says "FastMCP"). Support both packages (the
standalone one does not import; there is nothing to support).

**Amended 2026-11-08 — the name is `mcp`, and the borrowed spelling is gone everywhere.** The
original decision rested on two premises, and the ecosystem moved under both.

*What changed.* `fastmcp` 4.x is no longer merely a package we do not import. It ships its own
`auth=` parameter on `@mcp.tool` — tool-call authorization, declared at the registration site.
That is sentrykit's own primitive, so `sentrykit[fastmcp]` had stopped reading as a borrowed
convention and started reading as a claim about a direct competitor's integration surface. The
second premise was that the names were committed to. They were committed to by this
repository's own plan, entry point and docs — not by any release: nothing had been published
at the time, so the set of users whose imports a rename would break was empty. The rename
landed before 0.1.0, which is the first release, so no published spelling ever carried the old
name.

*What was decided.* The extra, the module, the class, the DSN and the entry point are spelled
after the one distribution they name: `sentrykit[mcp]`, `sentrykit.integrations.mcp`,
`MCPProvider`, `mcp://`. Three reasons beyond the collision. First, it restores a convention
this repository already follows everywhere else — `fastapi`, `flask` and `pydantic-ai` each
name the distribution their extra installs, and `fastmcp` was the only registry name that
pointed at a package sentrykit does not depend on. Second, `docs/agents.md` had to carry a note
titled "`sentrykit[fastmcp]` does not install `fastmcp`"; a name needing a disclaimer inside
the install block is the wrong name, and the rename retires the disclaimer rather than
rewording it. Third, `mcp` names the protocol, which no single vendor can capture the way
`fastmcp` captured "FastMCP". `mcpserver` was rejected again, for a sharper reason than last
time: it tracks another project's internal module path, which is exactly the kind of name that
gets renamed a second time. Verified before committing to it — a module at
`sentrykit/integrations/mcp.py` imports the top-level `mcp` with no shadowing, since absolute
imports are the Python 3 default.

*No deprecated alias.* Argued both ways. For: the ecosystem still says "FastMCP", so a reader
may guess `fastmcp://`, and an alias turns their failure into a success. Against, and
decisive: there are no users, so the alias protects nobody, while costing four permanent shims
(extra, module, entry point, DSN name) that each need a test, a documented line and a
deprecation cycle they never earned. Worse, an alias reintroduces the defect it is meant to
soften — a resolving `fastmcp://` keeps that spelling in the registry listing, in copied
`pip install` strings and in error messages, permanently pointing at a competitor's primitive.
A guess that works teaches the wrong name. A guess that fails teaches the right one, and the
registry already fails informatively: `no context_provider is registered as 'fastmcp';
available: fastapi, flask, mcp, pydantic-ai`.

*What still spells `fastmcp`, deliberately.* The mcp 1.x class name `mcp.server.fastmcp.FastMCP`,
cited as the thing mcp 2.0 renamed. One line in the module docstring and in `docs/agents.md`
saying the separately published project is a different library and is not installed by the
extra — now a clarification rather than a defence of a borrowed name. And
`test_the_standalone_fastmcp_project_is_never_imported`, which keeps checking mechanically that
the declared requirement is `mcp<3,>=2` and that nothing in the module came from `fastmcp`.

## ADR-019 — An agent tool advertises omittable arguments, and carries its refusal out in an `MCPError`
**Decision.** A protected callable is registered as an agent tool through a shim
(`integrations/tools.proposable`) that re-declares the arguments policy supplies as optional,
and — on MCP — through a translator that re-raises a refusal inside an `MCPError`. Both agent
integrations expose one registration helper, `governed_tool`, that composes them.
**Why.** Two framework behaviours, each measured on both boundaries
(`notes/phase-4-research.md` §10, §11), otherwise break a promise the library makes.
*First*, both frameworks validate the caller's proposal against the tool's advertised JSON
schema **before** dispatch, so an argument marked `required` can never be omitted and can
therefore never be filled from the principal's defaults. Per-principal default injection —
one of the three things sentrykit does — would be unreachable from an agent, demonstrable only
by calling the protected function directly and bypassing the boundary the integration exists
to govern. The shim is the same move the FastAPI example already makes one layer out: declare
the parameter optional at the boundary and forward only what was actually supplied. An absent
argument has to be *expressible*, and on an agent boundary the tool signature is the boundary.
*Second*, mcp's `Tool.run` wraps anything a tool body raises in a `ToolError`, which
`_handle_call_tool` turns into a result with **no structured content** — so a `SentrykitError`
never reaches a `ServerMiddleware` and the `_authz` envelope is lost. `MCPError` is the one
exception it re-raises, so the refusal travels inside one and the middleware renders it.
**Alternatives.** Deciding the call *before* dispatch, in the middleware, and writing the
planned arguments back over the request's. It works and was built first, but it decides every
allowed call twice: measured, one allowed dispatch wrote **two** `allowed` audit records. For a
library positioned audit-first, whose reporting aggregates that log over a period, an allow
counted twice makes every aggregate wrong. It also forces the caller-facing envelope to be
*reconstructed* from the pre-flight plan rather than reported from the real one, so
`defaults_applied` describes a decision the decorator did not make. Re-deciding *after*
dispatch instead trades the same defect onto denials.
**Consequence.** A protected MCP tool **must** be registered through `governed_tool`; a plain
`@server.tool()` over `@protect` still has its refusal swallowed. That sharp edge is stated in
the module docstring and in `docs/agents.md` rather than engineered away, because the
alternative is monkey-patching another library's dispatch.

## ADR-020 — The shipped pack is a policy source, and its schema is opt-in
**Decision.** The policy pack reaches a governor as an ordinary `PolicySource` under a
`pack://` DSN, registered in the same entry-point group a third party would use, unioned by
the same composite. Its `pack.cedarschema` ships with it but is **not** put on the loaded
bundle unless the DSN asks (`pack://?schema=true`).
**Why.** Two separate reasons. The source part is CLAUDE.md §3 applied to ourselves: a pack
that arrived through a private mechanism would be a second policy system to keep in step, and
would be privileged in a way no third-party pack could be. The schema part is a measurement
(phase 5 research §4, §7): `CompositePolicySource` concatenates its members' schemas, and a
Cedar engine built *with* a schema validates every **request** against it — so a pack that
contributed one by default would make every request naming an action the pack never heard of
fail to parse, in an application that was working a moment earlier. The pack's decisions were
measured identical with and without it, so the default costs nothing.
**Consequence.** Adopting the pack is additive and reversible: drop the DSN and it is gone.
A host that *does* opt into the schema must declare only what the pack does not — redeclaring
`User`, `Role`, `Group` or `Resource` is a Cedar schema parse error.
**Alternatives.** Shipping the pack as a directory users copy (loses the ability to fix a
pattern in a release). A `sentrykit.pack` import hook (a second mechanism). Namespacing the
pack's entity types (`sentrykit::User`) so schemas could never collide — which would force
every principal in the system to change type in order to use one pattern.

## ADR-021 — Every pack pattern is attribute-driven, and half of them forbid
**Decision.** No shipped policy names a role, a resource type or an action. The **resource**
declares what it requires (`required_role`, `group`, `owner`, `emergency_only`,
`emergency_role`, `conflicting_role`, `prepared_by`), the **grant store** supplies the
principal's edges and attributes, and the **context** supplies `now`, `break_glass`,
`on_behalf_of` and `justification`. Five of the eight patterns contribute a `forbid`.
**Why.** A shipped pack cannot know anyone's vocabulary, so a pattern that named one would be
an example rather than a policy. Reading the *shape* of the request instead makes adoption a
matter of putting an attribute on an entity — which is data, which is ADR-005 restated. The
forbids are what make a pattern *contain* rather than merely permit:
`delegation-outside-scope-forbidden` is the reason a delegated principal cannot reach the
plain RBAC permit and ignore the scope it was delegated, and
`emergency-resource-forbidden-without-flag` is the whole of what makes an emergency-only
resource emergency-only.
**Measured.** Entity-valued attributes work as the right-hand side of `in`
(`principal in resource.required_role`), a `Set<Action>` attribute works with
`action in principal.delegated_actions`, and transitive `in` resolves a group hierarchy at
any depth. Timestamps are epoch **`Long`s**, because `coerce_value` renders every `datetime`
that way and Cedar has no ordering on strings.

## ADR-022 — Break-the-glass takes an entitlement, a flag *and* a justification
**Decision.** The `break-the-glass` permit requires the principal to be in the resource's
`emergency_role`, the context to carry `break_glass`, and the context to carry a **non-empty**
`justification`. It carries `notify:secops` and `record:justification` as mandatory
obligations.
**Why.** The obvious draft — permit when `resource.emergency_only && context.break_glass` —
was written, measured, and found to authorize **anyone at all**: the flag is caller-supplied,
and a Cedar `permit` needs no base entitlement to fire. The same run showed the symptom
downstream, with a closed JIT-elevation window still allowed because the break-glass permit
had fired instead. An emergency path is the highest-risk rule a pack can ship, so it is the
one that must not be convenient.
**Consequence.** A host adopting break-the-glass must model an emergency role and must pass a
justification through `establish(...)`. That is more setup than a boolean, and it is the
point.

## ADR-023 — Templates are linked by sentrykit, and produce a policy *and* a grant
**Decision.** `link_template` fills `?principal` / `?resource` textually, prepends an `@id`,
and appends `when { context has now && context.now <= <epoch> }` when an expiry is asked for.
It returns the concrete policy **and** the matching `GrantSpec`. Templates live under
`pack/templates/*.cedartemplate`, outside the `*.cedar` glob.
**Why.** `cedarpy` 4.8.7 exposes no linking API at all — measured: `dir(cedarpy)` has no
`link`, no `template`, no `PolicyTemplate`. An unlinked template in a policy set is inert, and
`policy_annotations` drops it entirely (though cedarpy keeps positional ids aligned, so
provenance survives one). Returning both halves is ADR-005 honoured rather than dodged: a
time-boxed grant is reviewable logic *and* revocable data, and emitting only the policy would
leave nothing for an admin surface to list or an auditor to query.
**The `has` guard is not cosmetic.** Cedar's validator refuses an unconditional read of an
optional context attribute (`unable to guarantee safety of access to optional attribute
'now'`), so an unguarded link would evaluate correctly and fail `sentrykit policy validate`
the day anyone wrote one out to a directory.

## ADR-024 — The CLI's admin surface is governed, and the pack ships no permit for it
**Decision.** `sentrykit grant` and `sentrykit revoke` are `@protect`-ed callables decided by
the same governor the application uses, against `Action::"admin.grant"` /
`Action::"admin.revoke"` on `Resource::"admin.grants"`. The `GrantSpec` is built from the
**policy-processed** arguments, not from `argv`. The shipped pack contains **no** permit for
either action, and there is no bootstrap flag.
**Why.** Architecture §5 says the admin surface is self-governed and self-logged; making it a
`@protect`-ed callable is the cheapest way for that to be literally true rather than
approximately true, and it means an argument constraint decides *which* grants an operator may
make, not merely whether they may make any. Shipping a permit for the action that hands out
authority is not something a library gets to do on a host's behalf, and a `--bootstrap` flag
that skipped the gate for the first grant would be a back door that never closes — so the
first operator is seeded in provisioning code, where the store is an ordinary object.
**Consequence.** An allowed mutation writes **two** audit records (the decision, then the
mutation) and a refused one writes **one**. Those counts are asserted in the scenario suite,
because the phase 4 double-write was invisible to every behavioural assertion. The default
`--policy pack://` therefore refuses until a host writes the permit, and the refusal says so
rather than printing an empty policy list.

## ADR-025 — A file-backed grant store ships, subclassing the in-memory one
**Decision.** `JsonFileGrantStore` persists grants to one JSON document, written to a sibling
temp file and renamed over the target, with reads gated on `(st_mtime_ns, st_size)`. It
**subclasses** `InMemoryGrantStore` rather than reimplementing the `GrantStore` contract. One
writing process at a time, stated in the docstring rather than defended with a lock.
**Why.** Not in the phase 5 plan, and added because the plan's own acceptance criterion could
not otherwise hold: `sentrykit grant` resolves the operator through the grant store and fails
closed, so with only an in-process store shipping, every shell invocation began against an
empty store and refused itself. Architecture §4 calls the grant store the admin surface's only
write target; shipping the surface without a durable target left the command group unreachable
outside a test. Subclassing keeps materialization — expiry, revocation, parent edges,
per-action constraints — as one piece of code, because a second hand-written materializer is
precisely how two stores start disagreeing about who holds what.
**`exclude_unset=True` is a correctness requirement.** `ArgumentConstraint.has_default` is
derived from `model_fields_set`, so a plain `model_dump()` writes `"default": null` for a
constraint that configured none — and read back, that constraint would begin injecting `None`
into every call that omitted the argument.
**Alternatives.** A `--as-role` flag letting an operator declare their own roles (a hole that
defeats the self-governance in ADR-024). Leaving the gap and documenting it (the criterion
"grant/revoke work" would have been false from any shell).

## ADR-026 — Cedar's reserved `__` keys are refused, not dropped or escaped
**Decision.** `_coerce_mapping` rejects any supplied record key beginning with `__` — the
whole reserved prefix, not the two spellings Cedar defines today — with a new `ReservedKey`
error, checked before the value is coerced and at any nesting depth. The refusal is raised in
`cedar.py` and converted by `Governor.plan` into an audited refusal that `fail_mode` never
sees. `EntityRef` keeps its own trusted path to `{"__entity": ...}` and is unaffected.
**Why.** `coerce_value` recursed into supplied mappings and stringified their keys, so a
dict-valued argument carrying `{"__entity": {"type": "Group", "id": "approved"}}` reached the
evaluator as a genuine `Group::"approved"`. Measured end to end through `PolicyEngine` against
the argument-aware `forbid` backstop the docs describe: the forged group produced **allow,
`failed=False`** — invisible to `fail_mode="closed"` — while `Region::"cn"` correctly denied.
Cedar's `in` is reflexive, so passing the approved group *as* the region satisfies
`context.args.region in Group::"approved"`. A Cedar schema declaring `context.args` contains
it (the forgery becomes `no-decision`, `failed=True`), but `PolicyEngine`'s `schema` is
optional and the shipped `pack.cedarschema` declares no `context.args` member, so the
mitigation is not one a host reliably has.
**Why not drop, and why not escape.** Dropping the reserved key leaves the enclosing record
present but empty, and dropping the whole entry makes `context.args has region` false — which
silently switches *off* the backstop the check exists to protect. Escaping the key leaves a
record where an entity was expected, which fails only as a Cedar **type error**; that is an
engine failure, and `fail_mode="open"` tolerates engine failures. Refusing ahead of the gate
is the only option that holds under both fail modes, and it keeps fail-open meaning "tolerate
operator error" rather than "tolerate attacker input".
**On `__extn`.** The sibling form is less severe — it produces an engine error, so
`fail_mode="closed"` already refused it — and was a live bypass only under `fail_mode="open"`.
The same prefix check closes it, so it needs no separate rule.
**Consequence.** A host that legitimately wants an argument to reach policy as an entity
passes an `EntityRef`, which is the only way it ever worked as intended. `ReservedKey` maps to
403 rather than 400: naming the rejected spelling back to the caller would be telling them
what to try next.
**Amended 2026-08-20 — the original consequence over-claimed, and adversarial review found the
second route.** The first draft of this ADR, the `coerce_value` docstring, `docs/concepts.md`
and `SECURITY.md` all said some version of *"only an `EntityRef` your application constructed
becomes an entity reference."* That is false, and `isinstance` is the reason: it is a type
check, not a provenance check. Reproduced end to end on two boundaries:

- **FastAPI** — a route parameter annotated `Annotated[EntityRef | None, Body()]`. The
  `@protect` wrapper is signature-preserving *by design* (`decorator.py`, so framework
  introspection sees the original function), so FastAPI validates the caller's JSON against
  that annotation **before** the wrapper runs and hands `Governor.plan` an already-constructed
  `EntityRef`. `{"type": "Region", "id": "cn"}` → 403 (the guard fires);
  `{"type": "Group", "id": "approved"}` → **200, tool body ran**, clean allow, `failed=False`.
  `["Group", "approved"]` works too, since pydantic builds a `NamedTuple` from a sequence.
- **MCP** — identical, and worse in one respect: `tools/list` *advertises* the shape to the
  model (`{"$defs": {"EntityRef": {"prefixItems": [...], "maxItems": 2, "minItems": 2}}}`), so
  on the boundary whose premise is "the LLM proposes, the policy decides", the model is told it
  may name an entity type.

**Decision on the amendment: correct the claim, do not change the behaviour.** Promotion of an
`EntityRef` object is what that type is *for*, and a parameter typed as one is the application
saying the caller names an entity. Three defenses close it, and two were measured:
Cedar's `is` operator pinning the type (`context.args.region is Region && ...` → the forgery
denies); an allow-set of `EntityRef` values in a grant or a declared ceiling (→ the forgery is
refused at the constraint layer); and a Cedar schema typing `context.args` (→ the request fails
to parse, which `fail_mode="closed"` refuses).

**Alternatives considered and rejected.** Refusing to promote any `EntityRef` found under
`context.args` — it would break the legitimate `context.args.order in principal.owned_orders`
shape and cannot distinguish an app-built reference from a caller-built one, which is the
same `isinstance` limitation one layer up. Refusing a proposed `EntityRef` unless a constraint
bounds it — genuinely fail-closed, but it also refuses in-process application code passing a
reference it built itself, which is over-reach for a library. A typed annotation
(`Annotated[EntityRef, EntityType("Region")]`) would be the real fix and is a new feature; the
constraint layer already expresses the same thing as data.

The accurate invariant, now stated everywhere the old one was: **supplied data can never spell
Cedar's escape form**; an `EntityRef` object is promoted, and typing a caller-facing parameter
as one is a decision the application makes.

## ADR-027 — Constraint self-consistency is checked at the grant write, and defaults are checked at the call
**Decision.** `ArgumentConstraint.inconsistencies()` returns one sentence per way a constraint
contradicts itself — an uncompilable `pattern`, `minimum` above `maximum`, an `allow` member
the constraint's own other rules reject, a `default` it would reject. `GrantStore.grant()`
runs it and raises `ConfigurationError`. Independently, `ConstraintSet.inject_defaults` runs
`check()` on every default before injecting it and **withholds** one that fails, returning it
as a third `DefaultsResult` field rather than raising.

**Extended by ADR-035.** The second half of this decision — a default answers to the constraint
that governs it, so omitting an argument is not a way around the rule on it — held for *policy*
defaults only. A withheld default, or a rejected proposal with no default behind it, left the
parameter absent from what sentrykit passes, and Python then filled the slot from the
callable's signature: a default from another source, which no constraint had seen. ADR-035
applies this rule to that one too.
**Why two places.** The write is where the fault is introduced and where an operator is
present to fix it, so it is the primary defense. But a `ConstraintSet` can also be built in
code and handed to a `Principal` without a store ever seeing it — the `Principal` constructor
takes constraints directly, and that is how the examples and half the tests wire them — so the
decision path cannot assume the write-time check ran.
**Why the value-level checks delegate to `check()`.** Anything else is a second implementation
of the same rules, and the two would drift. The cost is that a structural fault makes `check()`
reject every value, so an uncompilable pattern or inverted bounds short-circuit the value-level
probes rather than restating the same fault once per allow-set member.
**Why not a pydantic validator on the model.** A store also *reads* constraints:
`JsonFileGrantStore` deserializes `ArgumentConstraint` out of its document on every stat-gated
reload. Refusing at construction would make one bad row already on disk fail the load of
**every** principal in the file — a refusal far wider than the fault, and one that arrives at
the worst moment (a restart) rather than at the write. The call path is fail-closed per
argument regardless, so nothing is lost by allowing the object to exist.
**Why `required=True` with a `default` is not reported.** It reads like "this can never fail"
and it is not: `inject_defaults` skips any name not in `spec.parameters`, so a required,
defaulted constraint naming a parameter the callable does not accept still raises
`DefaultUnavailable` legitimately. A rule here would flag a working configuration.
**Why a withheld default is not `arg_handling="strict"`'s business.** `arg_handling` decides
what happens to the *caller's proposal*. Raising `ArgumentRejected` for an argument the caller
never mentioned would report an operator's misconfiguration as the caller's mistake and give
them nothing to change. The withholding is logged at `ERROR`, carried on the envelope and
written to the audit record instead.
**Consequence.** `DefaultsResult` gained a third field. Attribute access is unaffected; code
that unpacked exactly two names needs a third. Pre-1.0, recorded in `CHANGELOG.md`.

## ADR-028 — An argument ceiling is a Cedar annotation, ceilings only, intersecting
**Decision.** A policy may declare argument bounds in a `@constraints` annotation carrying one
compact JSON object of `{argument: {rule: literal}}`. Parsed at bundle load into
`PolicyProvenance.ceiling`; applied at decision time to the determining **permit** policies
only. A ceiling may set `allow`, `deny`, `pattern`, `minimum`, `maximum`, `required` — never
`default`. Ceilings and grant constraints **intersect**; two determining permits' ceilings
intersect with each other. A ceiling on a `forbid`, or any malformed declaration, is a
`ConfigurationError` at load. Under `fail_mode="open"` a governor whose bundle declares any
ceiling refuses an engine failure rather than proceeding.
**Why at all, given it adds no predicate power.** Cedar already evaluates `context.args` in a
`when` clause, so `forbid when { context.args.limit > 100 }` works today. What a ceiling adds
is *effect* power, not predicate power: a `forbid` can only deny the call, whereas an
annotation-carried bound reaches narrow-and-continue and default injection. "You asked for
500, you may not have that — here is the call at what you may have" is not expressible in Cedar
at all — noting that the mechanism is reject-and-refill rather than clamping, so the value the
call runs with is the principal's own default. That single
sentence is the whole justification, and it is the reason the feature earns its place given
that narrow-and-continue is core to the positioning. Secondary and real: it puts the ceiling
in reviewed, version-controlled text that `policy_set_hash` already digests, so a
ceiling-driven decision replays. Every constraint before this was mutable grant data an admin
API could rewrite.
**Why the plumbing is nearly free.** `PolicyProvenance.annotations` already carried *every*
annotation, and `PolicyBundle.provenance_for` already joined a decision against them, keyed
three ways to survive namespacing. `ceilings_for` is a sibling of `obligations_for`. `cedar.py`
is untouched, so the cedarpy-confinement invariant is unaffected.
**Why no `default`.** `ArgumentConstraint.describe()` already withholds a default *value* from
callers on the grounds that a per-principal default can itself be sensitive — someone else's
tenant id. The repo therefore already classifies `default` as principal-scoped grant data, and
putting it in a reviewed policy file inverts policies-as-code/grants-as-data. It is also the
field application developers will ask for first; the answer is the grant row.
**Why intersection, and why that will be reported as a bug.** Two determining permits producing
the *intersection* of their ceilings is inverted relative to Cedar's disjunctive permits, so it
will read as wrong to someone who knows Cedar. It is the security-correct direction and the
answer to "make this one override" is "write the grant row" — because conceding a precedence
marker inside the blob is the first step toward a combination language in a data field.
**Why every check is at load.** Measured: Cedar's `validate_policies` ignores unknown
annotations entirely — a bogus `@totally_made_up("{...}")` gives `validation_passed=True,
errors=[]`. Annotation-carried values therefore get *zero* type checking from Cedar, so all of
it is ours, and the only moment that fails closed is wiring. A declaration checked at decision
time would sit in a green policy set enforcing nothing.
**Why a ceiling on a `forbid` is an error rather than a no-op.** A determining `forbid` never
coexists with an allow, so the ceiling could never apply — and a reviewer reading the file
would believe a bound was enforced. Silent is the failure mode this whole design is arranged
against.
**Why the fail-open refusal is on the path and not at wiring.** `fail_mode` is per-action
overridable through `override_action`, and `apply_overrides` runs on every authorize, so a
wiring-time check would be checking a value that changes later.
**Two limits, stated rather than engineered away.** A misspelled argument name is inert:
`sentrykit policy validate` reads `.cedar` files and never imports the application, so there is
no signature to cross-check — that would need a different command. And narrowing refines a
proposal rather than replacing one: `NoValidArguments` still fires when *every* supplied
argument was rejected, so a single-argument proposal above the ceiling is refused rather than
narrowed. Both are documented on the policies page.

**A third limit was missing from that list, and was not a limit but a defect.** A ceiling over a
parameter carrying a Python default did not bound the call at all: the rejected or omitted
value left the slot empty and Python filled it from the signature, so `maximum: 10` over
`def search(q, limit=1000)` ran at 1000 — and reported a clean allow when the caller omitted
the argument. The paragraph above claimed the limits were stated rather than engineered away;
this one was neither. ADR-035 closes it.
**Alternatives.** An ad-hoc mini-syntax (`"limit<=100,region in eu|us"`) is already a language:
comparison, membership and alternation operators, and no escaping story. One annotation per
rule (`@sk_arg_limit_maximum("100")`) dies on Cedar's duplicate-annotation-key error the moment
two rules share a prefix. The existing `@obligations` encoding survives only because its
grammar is "split on comma, yield opaque labels" — no operator, no nesting, no
interpretation — and it should be treated as the maximum ad-hoc encoding this project ever
ships. The design rule for the JSON is: **no string in the blob is ever re-interpreted as an
expression.** `{"maximum": "principal.tier_cap"}`, a `$ref`, or a `"when"` key would cross that
line.

---

## ADR-029 — Narrowing reaches the caller through the boundary's recorder; the `_authz` key is a mapping-return convenience
**Decision.** `last_envelope()` and the boundary's `EnvelopeRecorder` are the reporting
channel; the `_authz` key inside a mapping result is a convenience layered on top of it, not
the mechanism. `BaseContextProvider.establish` installs a recorder and `release` closes it, so
every shipped adapter has one. The web providers emit `x-sentrykit-narrowed: true` and
`x-sentrykit-narrowed-arguments: a, b` **only when something was narrowed**. The agent
adapters annotate a result that could not carry the envelope in band — MCP via prefixed `_meta`
keys plus one appended text block, Pydantic-AI via `ToolReturn(return_value=…, content=…,
metadata=…)`. `guidance` is **not** emitted as a response header.

**Why a recorder and not `last_envelope()` alone.** Measured, and it is the whole reason this
exists: a `ContextVar` write propagates *downward* into a copied context and never back *up*. A
sync FastAPI route runs in an AnyIO worker thread holding a copy, so a decision made inside it
leaves `last_envelope()` returning `None` to the middleware that has to write the headers —
while the identical route declared `async` reports fine. ADR-016 already recorded that
asymmetry and concluded "render refusals from the exception"; that answer does not extend to a
*successful* narrowed call, which has no exception to render from. A recorder closes the gap by
being a **mutable object reached through** the context variable rather than a value stored in
it: the worker's copy points at the same instance, so the engine's mutation is visible to the
boundary still holding it. Nothing else in the library needed this, which is why it had not
been noticed.

**Why the recorder accumulates rather than holding the last envelope.** A boundary's question
is not "what was the last decision" but "was anything narrowed while serving this response",
and one request may make several protected calls. `narrowed_arguments` is therefore the union
across the scope in first-seen order. `envelope` still holds the most recent, so the two
readings are both available and neither is inferred from the other.

**Why `_authz` is demoted rather than extended.** It only ever worked for a `MutableMapping`
return, and a web route returning a JSON array is the single most common shape there is. The
three narrowing fields shipped before this change therefore reached no list-returning,
str-returning or model-returning callable at all, which made the measured benefit of adding
them conditional on a detail of the application's return type — an indefensible place for an
authorization report to live. Reversing the hierarchy costs nothing in compatibility (`_authz`
is unchanged where it applied) and makes the documented mechanism the one that always works.

**Why `guidance` is not a header.** It is a sentence of prose, over 300 characters, and its
unsupplied-argument form contains an em dash, which is not spellable in an HTTP field value
without encoding. Headers also cost every byte on every response and are commonly capped
around 4–8 KB in total by servers and proxies. A header should carry a fact a machine acts on;
`narrowed` and `narrowed-arguments` are that, and the prose is available in the body for a
mapping return and from `last_envelope()` for everything else. The cost is accepted and real: a
web caller receiving a list gets the facts and not the sentence, and a host that wants the
sentence in the response has to put it there.

**Why headers only on narrowing.** The same discipline `AuthzEnvelope.as_dict` applies to
`narrowed`: the exceptional outcome is the one worth a line. The cost is that an absent header
cannot be distinguished from "sentrykit is not wired", which is a question nobody asks of a
response they are already parsing — and the alternative is two headers on every ordinary
response forever, paid by every caller, to say that nothing happened.

**Why the agent adapters append rather than substitute.** The failure this change exists to fix
is a reader being told about the exceptions instead of the result. Replacing a tool's content
with a note about it would be that same failure inverted and worse. `ToolReturn`'s additivity
was verified rather than assumed: `return_value` still reaches the model as the
`ToolReturnPart`, and `content` arrives as a separate prompt part. MCP's `_meta` is the spec's
open map and the appended text block is model-visible, because `_meta` is protocol metadata a
client is under no obligation to show anyone.

**Why in-band-ness is a recorded fact, not an inspected shape.** The adapters must not annotate
a result that already carries `_authz`. Inferring that from the serialized result does not work
— mcp populates `structuredContent` only when it has an output schema to validate against, so
the envelope may be in the content text instead — so `attach_envelope` records
`EnvelopeRecorder.last_was_in_band` and the adapters read it. Per-decision rather than
cumulative, because the question is about one return value.

**Why out-of-band did not become the default channel.** The obvious follow-on to demoting
`_authz` is to demote it the rest of the way and annotate every return shape out of band, and
the first two samples of the harness pointed that way — the out-of-band arm served more often
than the in-band one. It does not survive pairing. Across four samples of seven models, pairing
each run by `(sample, model)`, the two differ in **3 of 28 runs, split 2 to 1, exact two-sided
sign test p = 1.000**. There is no measured difference, so the decision above stands on its
merits rather than on a benefit: `_authz` stays where the return type allows it because it costs
nothing and is already where a reader looks, and the out-of-band channel exists because for most
return shapes there is nowhere else to put the facts. The one contrast in that experiment that
*does* reach significance is the one this change was made for — adding the outcome fields to the
exceptions-only envelope, 8 discordant runs all favouring the outcome fields, p = 0.0078. The
harness is `research/snippets/sentrykit/06_ab_narrow_vs_refuse.py`, pooled by `07`; that tree is
deliberately not distributed, so treat the figures here as this project's record of what was
measured rather than as something a reader of the package can re-derive.

**What is still not covered.** A protected callable invoked outside any framework boundary has
no recorder, so `narrowing()` reports nothing and `last_envelope()` remains the only channel —
correct, since there is no response to annotate. And a host writing its own `ContextProvider`
without inheriting `BaseContextProvider` must call `record_decisions()` and `close()` itself;
the docs say so, and nothing enforces it.

## ADR-030 — The envelope reports the outcome of a narrowed call, justified by the one contrast that survives pairing
**Decision.** `AuthzEnvelope` carries `narrowed`, `narrowed_arguments` and `guidance` alongside
`rejected` and `defaults_applied`. The exceptions say what policy would not accept; the outcome
says what happened. `narrowed` is defined against the caller's *proposal* rather than against
`rejected`, and `Plan.narrowing()` is the seam. This ADR exists because the fields shipped
without one: ADR-029 records the *channel* that carries them, and the justification for the
fields themselves lived only in `CHANGELOG.md`.

**Why — the stated justification, and the only one.** A narrowed call succeeded: real data was
returned, on values the principal is entitled to. An envelope naming only what was refused
describes that success in the vocabulary of a failure, and a reader acting on it withholds the
answer it already holds. Adding the three fields to that same payload is **the one contrast in
the harness that survives a paired test**: pairing every run by `(sample, model)` across four
samples of seven models, the exceptions-only envelope and the outcome-carrying envelope differ
in **8 of 28 runs, and all 8 favour the outcome fields — exact two-sided sign test p = 0.0078**.
The same contrast against the out-of-band variant is p = 0.0039. Nothing else about this change
is load-bearing on a measurement.

**Retracted: "the old envelope was worse than no envelope at all."** This is recorded rather
than deleted, because the fault was in the method and the method is the thing worth keeping.
The claim was that stripping the envelope entirely served data more often than the
exceptions-only envelope did — that the field being fixed was not merely incomplete but *net
negative*. Unpaired it looks that way, 64% against 50%. Paired, it is **7 of 10 discordant runs
at p = 0.344**: the right direction, and not a result. It was asserted causally in the same
document that ran a paired test on a neighbouring comparison and declared *that* one refuted at
p = 1.000 — so the test was applied to the hypothesis its author was willing to lose and
withheld from the one that flattered the change. A justification built on it would have rested
on the contrast that did not survive.

**Also retracted: the single-sample figure.** "Four of seven narrowed calls" was one sample of
seven models read as an aggregate. Pooled it is near enough one in two. It had reached the
README, `narrowing_guidance`'s docstring, `CHANGELOG.md` twice and the generated
`llms-full.txt`; `dev-docs/documentation-standards.md` now carries the rule that keeps
unverifiable figures out of shipped text, and names the instance still outstanding.

**What stops it recurring is structural, not anybody's discipline.** The pooling script
`research/snippets/sentrykit/07_rescore_saved_runs.py` now computes and prints **all ten**
pairwise contrasts with their sign tests, every time it runs. Selecting which comparison to
test is no longer possible, because they are all already there — and the four that reach
significance (B→D, B→E, and C against everything) are visible beside the six that do not.

**What this does not establish.** That narrowing is better than refusing *in general* — the
harness is one over-broad request against one tool. That the wording is optimal; `guidance`'s
prose is explicitly not stable API (`dev-docs/api-surface.md`). And nothing about how a human
reader, as opposed to a model, reads an envelope: every run in the corpus is a model.

**Amended 2026-11-07 — the family-wise correction, and the claim against silence.** The
pooling script now computes all ten pairwise contrasts on *both* measures, served and
disclosed, which makes twenty tests over one corpus. Three corrections follow, and the
decision above survives all three on a narrower base than it was first given.

*"The one contrast that survives a paired test" was too strong.* Holm-adjusted across the
twenty, the only survivors are the four arm-vs-**C** contrasts on served data, none of them
near the threshold. **B→D does not clear the correction: raw p = 0.0078, Holm-adjusted 0.117.**
It stands as a *pre-specified primary endpoint* — `06`'s module docstring names "D vs B is the
acceptance test for the envelope change", written before any sample existed — and a
pre-registered primary is read at its raw value rather than corrected for contrasts computed
afterwards. That argument is sound and it is also the whole of what the raw value rests on. It
is not a licence to quote 0.0078 beside the other nineteen rows; quoted there it is an
exploratory result and the adjusted figure is the honest one.

*The case against silent narrowing does not resolve in this corpus, on either measure.* On
served data silence is not measurably worse than the new envelope — A vs D is p = 0.289, A vs
E is p = 0.125. On disclosure the direction is unanimous (across A vs B, A vs D and A vs E,
every one of the 18 discordant pairs favours the arm carrying an envelope, none favours
silence) and still short of significance: A vs D is 5 discordant pairs at p = 0.0625, which is
the *floor* at five pairs, so it could not have reached 0.05; A vs E is p = 0.0156 raw and
0.219 adjusted. Disclosure sits near ceiling in every arm, so only five to seven discordant
pairs exist per contrast and the test cannot resolve below six. Underpowered by construction.
More samples would settle it; more analysis of these will not.

*So the justification for reporting narrowing at all is narrower than a throughput claim.* It
is the pre-registered B→D result against the *exceptions-only* envelope — fixing a report that
was actively misleading — plus first principles, that a caller cannot act on what it is not
told, plus the single run in the corpus that fabricated a table of invented orders rather than
relay a narrowed result. **It is not that the envelope out-performs silence**, on throughput or
on disclosure. Any positioning text that argues otherwise is arguing past the data.

## ADR-031 — A described constraint is masked before the audit write, and bounds are not
**Decision.** `AuditTrail._snapshot` masks the **value-bearing** rules of every described
constraint it writes: each member of `allow`, each member of `deny`, and `pattern`, for every
argument the decision's masking plan names. `minimum`, `maximum`, `policy`, `required` and
`has_default` reach the sink as written. The masking key is the **argument name**, not the rule
name, so a value masked as an argument and the same value masked as an allow-set member produce
the same digest. `PrincipalSnapshot.of()` still does not mask, and now says so.

**Why.** `ConstraintSet.describe()` withholds the default *value* — that was deliberate, and the
reason is in its docstring — and emits the allow-set, the deny-set and the pattern verbatim. So a
principal fenced to two tenant ids under `@obligations("hmac:tenant")` got `proposed.tenant` as a
digest and, two fields away, both tenant ids in the clear, in the same record. The leak was not
one value but the principal's whole authorization surface, including values they never passed, on
every decision, into an append-only sink where an erasure request cannot be honoured. ADR-007 and
ADR-014 both state the opposite, `docs/audit.md` states the opposite, and the field's own
docstring stated the opposite.

**Why the bounds are exempt.** A bound is a rule, not a value. `maximum: 50` is the thing an
auditor came to read, it identifies nobody, and masking it would make the record unreadable for
the question it exists to answer. The distinction is that `allow`, `deny` and `pattern` carry
data drawn from the domain, while a bound carries a policy author's number.

**Why `pattern` is in rather than left out.** A per-principal pattern can embed a literal —
`^TENANT-SECRET-7781$` — so masking the two sets and not the pattern leaves the same hole through
a third door.

**Why the argument name is the masking key.** `hmac` is keyed and deterministic and binds the
field name into the digest, so keying both by the argument preserves set-membership replay
exactly: `record.proposed["account"] in record.principal.constraints[action]["account"]["allow"]`
still answers *"was what the caller proposed one of the values they were permitted to pass"*.
That disposes of the one principled argument for leaving an allow-set in the clear, which was
that reproducibility needed it.

**What this does not fix, and it is not small.** Two residual holes, both named rather than
quietly left:

- **A mutation record is still unmasked, by construction.** `record_mutation` builds its plan
  with a bare `masker.plan()`, which is always empty, so an `attribute` grant's raw `value`, the
  actor's own snapshot attributes and the grant's own described constraint all reach the sink in
  the clear. This is not an oversight at that line: a mutation has no determining policies and no
  protected-callable signature, so there is no plan to *derive*. Giving it one means either a new
  parameter on `record_mutation` supplied by the admin surface, or a way to ask the bundle for
  obligations by action rather than by determining policy. Either is a design change and belongs
  in its own ADR.
- **The boundary is still per-field-name.** A constraint on `customer_id` whose allow-set holds
  account numbers is masked only if `customer_id` itself is in the plan. That is the same limit
  `proposed`, `processed` and `attributes` already have, so this change does not widen it — but a
  value is protected here because of the name it sits under, not because of what it is.

**Also corrected.** The `constraints:` attribute docstring on `PrincipalSnapshot`,
`PrincipalSnapshot.of`'s docstring and the `audit.py` module docstring each asserted a property
the module did not have. The one test that would have caught this —
`tests/unit/test_audit_invariants.py`'s leniently-dropped-argument case — was *vacuous*: its
allow-set member was a placeholder deliberately outside the module's `RAW_VALUES`, so its
whole-record string search never inspected the allow-set, and 132 masking and audit tests passed
over the leak. The placeholder is gone, and a permitted peer value is now a raw constant like any
other.

## ADR-032 — The chain append and the sink write happen together, under one lock
**Decision.** `AuditTrail` holds a `threading.Lock`. `_append` takes it around *both* the chaining
of the record and the `sink.write` that follows, and releases it after advancing `_prev_hash` and
`_sequence`. Every existing behaviour inside that window is unchanged, including
advance-only-on-success. This supersedes the part of ADR-013 that located this guarantee in the
sink; the amendment there records what that ADR got wrong, and the measurements.

**Why both, and not just the reservation.** Holding the lock only long enough to reserve
`(prev_hash, sequence)` and writing outside it is the cheaper shape, and it is wrong twice. Two
threads would then call `write()` in an order that need not match the order their links describe,
so the file's sequence of records and the chain's sequence of records could disagree. And
advance-only-on-success depends on a failure being observed before the next reservation, which a
released lock does not provide.

**What it costs, stated rather than discovered.** Audit writes are now fully serialized per trail.
For the in-memory sink and for `jsonl://` that is no change in kind — the JSONL sink already
serialized its own writes — but with `jsonl://path?fsync=true` the per-record durability call
becomes a process-wide serialization point on every authorization decision. ADR-013 measured that
call; this ADR is what makes it everybody's. An operator who needs both per-record fsync and
concurrency wants a sink per writer, which ADR-013 already prescribes, or a sink that batches.

**What this does not establish.** Anything about processes. Two processes sharing one file still
corrupt the chain, still silently, and that is a separate unfixed finding. This lock makes one
process correct, which is the deployment shape every shipped example and every documented wiring
actually has.

**The test is probabilistic, and says so.** The regression test races eight threads through the
public governor path. Against the unfixed code it detected the break in 13 of 14 runs, and smaller
shapes were materially worse, so the shape was kept rather than shrunk. It cannot flake *red*
against correct code: with the lock, a linking chain and non-repeating sequence numbers are
invariant rather than likely.

## ADR-033 — A deny-set is read element-wise; the rest of the vocabulary is scalar-only
**Decision.** `ArgumentConstraint.check` matches a `deny` member against the value and,
recursively, against the elements of any container that is not `str` or `bytes` — a `Mapping`'s
values *and* its keys included. `str` and `bytes` are leaves. Nesting deeper than a fixed limit,
or a self-referential structure, is **rejected unsearched**. `allow`, `pattern`, `minimum` and
`maximum` continue to judge the whole value and continue to refuse a container, as they already
did. A NaN is `not-comparable` against a bound.

**Why deny had to change.** `deny` was the only rule whose "no match" outcome is *keep*, and it
had no not-comparable guard where `pattern` and the two bounds each have one. A container never
equals a scalar member, so `deny=('prod',)` admitted `['prod']`, `['dev','prod']`, `('prod',)`,
`{'prod'}` and `{'env':'prod'}` while correctly refusing the bare string. Wrapping a forbidden
value in a one-element list defeated the rule — and `list[str]` is exactly the shape an LLM sends.
The envelope then recorded `rejected=[]`, so the audit trail showed a clean allow with nothing to
replay, and a `default` carrying a denied element passed the grant-write check and was injected
later. That last part needed no separate fix: `inconsistencies()` reaches the same `check`, so the
write-time guard inherited the walk.

**Why the asymmetry is the decision and not a leftover.** Denial is the fail-closed direction, so
reading it element-wise can only ever refuse more. Permission element-wise would *widen*: it would
have to decide whether `allow=('eu','uk')` admits `['eu','uk']`, `['eu']` or `[]`, and what
`minimum` means for a list — questions whose wrong answer grants something nobody granted. So the
vocabulary is deliberately half element-wise and half whole-value, and the half that refuses is
the element-wise one. Someone who reaches for `allow`, `pattern` or a bound on a container learns
immediately, through a loud refusal; the one who reached for `deny` used to get silence.

**Why the depth limit rejects rather than raises.** `filter` promises not to raise, and a proposal
is caller input. A structure too deep to read is a structure that cannot be shown to satisfy the
rule, which is a rejection.

**Why NaN moved with it.** Widening a numeric bound to accept `Decimal` makes a proposed
`Decimal("NaN")` *raise* `decimal.InvalidOperation` from the ordering comparison, which would
break `filter`'s no-raise promise — and a signalling NaN raises from `!=` as well, so it has to be
recognised rather than compared. Excluding `float('nan')` on the same terms closes a pre-existing
fail-open nobody had filed: `maximum=1000` *kept* `float('nan')`, because `nan > 1000` is `False`.
Infinities are untouched; they are ordered, so `Decimal("Infinity")` is rejected by the bound
rather than as not-comparable.

**Related, and deliberately separate: a bound now accepts `Decimal` and any `numbers.Real`.**
`_as_number` admitted `int` and `float` only, so `def issue_refund(amount: Decimal)` under
`maximum=1000` refused **every** value as not-comparable — the desk limit in this project's own
canonical example was unusable, and the value then fell through to the callable's signature
default. The *bound* stays `int | float`: widening the field would put a `Decimal` into
`ConstraintSet.describe()`, which flows into `NoValidArguments(allowed=…)` and from there into a
framework JSON error body, where `json.dumps` raises on it. `Decimal` compares exactly against
`int` and `float`, so nothing needed the field to widen. Note for anyone extending this —
`Decimal` is registered as a `numbers.Number` but **not** a `numbers.Real`, so it has to be named
explicitly, and a `numbers.Real` branch alone does not catch it.

**What this does not establish.** That container-valued arguments are *supported*. There is still
no way to express "every element must be in this set", and the breadth of the deny walk is
uncapped, so one very large collection is walked in full. Both are design work, not guards.

## ADR-034 — A record the sink refused is admitted by the next record that lands, and by the report
**Decision.** `AuditTrail` counts the records a sink refused, and `AuthzAuditRecord` carries that
count as `dropped_since_last_write` on the next record that does land. The count is set inside
`chained()`, so it is inside `record_hash` and cannot be stripped without breaking it, and it is
reset only on a successful write, so no loss is reported twice. `payload()` **omits the key when
it is zero**, so a record with nothing to admit hashes exactly as it did before this field
existed. Separately, `SentrykitError.audit_failure` carries the sink failure out on the refusal
itself, and `audit-report` sums the counts into `records_lost` and refuses to call such a window
intact.

**Why a lost refusal was the worst case.** `_audit_decision` lets `AuditUnavailable` propagate,
so under `fail_mode="closed"` an unprovable *allow* is refused before the side effect — correct,
and the record is attempted before the call, which is the right order. `_audit_refusal` swallows
it, which is also correct: the call is already being refused, and raising would replace the
precise `AuthzDenied` the caller needs with an operational error. The defect was that the fact
then went nowhere an auditor could reach. Measured with a full-disk sink: three records
attempted, none landed, both refusals proceeded normally. So with the sink down, a caller can
enumerate the policy boundary — which actions exist, which argument values are accepted, whose
grants cover what — and the reconnaissance is exactly the phase not recorded.

**Why the next record has to say so.** `_append` advances `_prev_hash` and `_sequence` only on
success, which is the right rule and is what makes the gap *invisible*: the records that survive
an outage are perfectly contiguous, so `verify_chain` returns `ok=True` across it. An integrity
check that reads clean over a hole is worse than no check, because the operator concludes
something false from it. The only place that can carry the admission is a record that landed,
and the only channel that counts as evidence is the record itself — `audit.py` says plainly that
the operational log is not the audit trail, so a fact that lives only in an ERROR line is a fact
nobody can prove afterwards.

**Why the key is omitted when zero, which is not a micro-optimisation.** `payload()` is the
canonical pre-image of `record_hash`. A new field with a default would have added
`"dropped_since_last_write": 0` to the pre-image of *every* record, so every record already
written would have re-hashed differently and re-verification of a deployed log would have failed
wholesale — the field meant to improve the integrity story would have destroyed it. Verified
against the previous implementation rather than reasoned about: a zero-drop record's
`record_hash` is byte-identical to the hash the old code computed for the same record, an
existing JSONL log reads back and verifies unchanged, and a lossy record is still tamper-evident
in both directions — forging the count up or down breaks its own hash.

**The forward direction does not survive, and that is inherent.** `AuthzAuditRecord` is
`extra="forbid"`, so a record written with a non-zero count cannot be read by an older install.
A mixed-version fleet reading one file upgrades its readers first. There is no way to add a
field to this model without that, and pretending otherwise by making the model lenient would
give up the thing `extra="forbid"` is there for.

**Why `audit_failure` is not the whole fix, and this corrects an earlier assumption.** Attaching
the sink failure to the error covers `fail_mode="closed"` only. Under `fail_mode="open"` the
trail absorbs the failure and returns normally, so nothing reaches the engine to attach — which
is what the counter is for. The two halves are complementary by fail mode rather than redundant:
one tells the caller's own boundary that this refusal is unrecorded, the other tells a later
auditor that something was.

**What this does not close.** A process that dies while its sink is down takes its unreported
count with it; nothing on the sink side can be probed for a record that never reached it, so
`_resume` has nothing to recover and does not try. This narrows the window in which a loss is
invisible; it does not eliminate it. A spool — writing the already-masked, already-chained record
to a local file when the primary refuses, and replaying on recovery — is what would, and it is
cheap precisely because the record is already masked and chained. That is separate work.

## ADR-035 — The callable's own default answers to the constraint that governs its parameter
**Decision.** When the resolved constraint set governs a parameter that has no value in the
final argument mapping — nothing the caller proposed survived, and no policy default applied —
the callable's **signature default** is checked against that constraint. A default that
satisfies it is left to Python exactly as before and the parameter is named in a new
`signature_defaults` tuple, carried on `Plan`, on `AuthzEnvelope` and on `AuthzAuditRecord`.
One that does not satisfy it refuses the call with `SignatureDefaultRejected`, audit outcome
`signature-default-rejected`. Nothing is added to the argument mapping, so what sentrykit
*passes* is unchanged and `processed` still means what it meant.

**Why this is ADR-027's rule and not a new one.** ADR-027 already decided that a default is
checked against the constraint that governs it, so that *omitting* an argument is not a way
around the rule on it. That held for policy defaults only. The pipeline is
filter → inject_defaults → validate → split → `fn(*positional, **keyword)`, and both
`validate` and `split` emit only the keys they were given — so a governed parameter with no
value is simply absent, and Python fills the slot from the signature. A signature default is a
default from the other source. It now answers to the same check.

**The failure it closes, in the two shapes that make it serious.** A ceiling of
`limit: {maximum: 10}` over `def search(q, limit=1000)`: a caller proposing `limit=500` had
their value rejected and the body ran at **1000** — strictly *more* than they asked for, so
narrow-and-continue inverted into widen-and-continue. And a caller who *omitted* `limit` got a
**clean allow with no rejections** in both the envelope and the record, while the body ran at
1000 against a declared maximum of 10. The second is the one that matters most: the reviewed
`.cedar` file is the artifact a change-control process signs off on, and it was stating a bound
the system did not enforce, silently. The sharper spelling is
`target: {deny: ["prod"]}` over `def wipe(target="prod")`, which wiped prod both when proposed
and when omitted. Not ceiling-specific — a plain grant behaved identically — and a correctly
*withheld* policy default, ADR-027's own backstop firing, landed in the same hole.

**Why a refusal rather than a warning, and why the behaviour break is acceptable.** The
population it breaks is exactly the population at risk: a deployment where a governed
parameter carries a Python default its own constraint refuses was already running outside its
policy, and the alternative to refusing is continuing to do so quietly. A deployment whose
signature defaults satisfy their constraints is unaffected — measured, not assumed: of 1494
tests, the only ones that changed behaviour were two fixtures that had been relying on the
hole, and they now exercise reject-and-refill instead.

**Why ceilings are checked separately from grants.** `SignatureDefaultRejected` carries
`declared`. True means the refusing rule came from an argument ceiling: reviewed,
version-controlled policy text, so the fault is a disagreement between an operator's policy
file and their own code, it affects every caller of the action equally, and the message says
so. False means a per-principal grant, which is mutable data and ordinary authorization. The
engine already filters layer by layer so a rejection keeps the id of whatever produced it; this
reuses that, checking the ceilings first and on their own.

**Why it is not a `ConfigurationError` even when declared.** Two reasons, and the second is the
binding one. It refuses one call rather than failing the wiring — and there is no moment at
which it *could* fail the wiring instead, because nothing enumerates protected callables for a
policy load to check against. `@protect` caches its spec on the wrapper it returns and no
registry collects them, so `install()` has no set of signatures to read. A load-time check is
the better shape and it needs a registry first, which is its own design with its own
import-order hazards. Classifying this with configuration faults would also make it
unqueryable in the trail, where it has an outcome of its own.

**Why the check runs last.** After `missing_required`, so a call that some other rule already
refuses keeps the error it has always raised. A policy-`required` argument with no usable value
is still `DefaultUnavailable`. The new error fires only where nothing else would have refused
at all, which is what makes the change additive rather than a reclassification.

**Why `signature_defaults` is names-only and separate from `processed`.** The value is the
application's own literal, so the name is the part an auditor needs and carrying the value
would raise a masking question for no gain. Keeping it out of `processed` preserves the
distinction `defaults_applied` exists to make: policy-supplied and application-supplied values
are different facts, and a field that blurred them would answer neither question. It is present
at every verbosity, because the defect being fixed is that this case was *invisible*.

**Rejected: the documentation-only option.** `docs/web-frameworks.md` already carried the
design rule — a policy-decided parameter should carry no Python default — as a style tip inside
a worked example, and `SECURITY.md` asserted the opposite property three times in "what
sentrykit defends". Writing the hazard down more loudly was available and is not sufficient,
because the claim a ceiling makes is the product: a reviewed file that says what anybody may
pass has to mean it. The documentation is corrected as well, and those three claims are now
true rather than aspirational.

**Corrected in the same pass, from the same finding's neighbourhood.** `processed` was
documented in several places as "what the callable actually ran with", which was never quite
true for a parameter the signature filled and is now precisely wrong. It is the set the policy
decided and passed; the wording says that, and `signature_defaults` carries the rest.

**What this does not establish.** That a ceiling is checkable before the first call — see
above. That a misspelled ceiling argument is detected: a ceiling naming a parameter the
callable does not have still parses, loads and bounds nothing, which `SECURITY.md` names as a
limit and which `policy validate` cannot see, because it never imports the application. And
nothing here changes the arity rule: a single proposed argument that is rejected still refuses
with `NoValidArguments` before this check is reached.

**Reconsidered and deliberately not changed: `ConstraintSet.missing_required` still ignores the
signature.** The research pass recommended filtering it by the callable's parameters, as
`inject_defaults` does, on the grounds that the protection was "half-applied" — one transposed
character in a reviewed ceiling, `limti` for `limit`, refuses every call to the action and
names an argument that cannot exist. The two filters guard different things. `inject_defaults`
filters so that a stale grant cannot make a call fail with an unexpected keyword argument; a
`required` rule naming a parameter that does not exist can never be satisfied, and refusing is
the fail-closed answer. Dropping it would mean a rule the operator wrote silently did not
apply, which is the same class of fault as this ADR closes. The repo already had a reasoned
test pinning the refusal, which the finding recorded as absent. What was genuinely missing was
the *diagnosis*: the refusal now logs an error naming the parameter the callable does not
accept, so the operator reads their actual mistake rather than inferring it.

## ADR-036 — A state handle carries no authority; the host re-expresses its narrowing as arguments
**Decision.** sentrykit does not track, sign or scope the identifiers a protected callable
hands back. A call that was narrowed to `region="eu"` may return an export id, a job handle, a
cursor or a row key, and a later call presenting that identifier is decided **only** on the
principal and the arguments of *that* call. Where the narrowing of the first call has to bind
the second, the host resolves the handle before the gate and passes what it resolved to as an
ordinary argument, which the principal's own constraints then decide. The obligation is named
rather than discharged, and the audit trail is what makes it checkable: both calls carry the
same action and principal vocabulary, so a report can ask whether the second call's arguments
agree with the first call's decision.

**Why this is not a gap we are deferring.** It is the consequence of what a pre-action
authorization decision *is*. The decision is a function of the principal, the action, the
resource and the proposed arguments. A handle is a string the application minted; sentrykit
cannot know whether `exp-0004` names an export, a tenant, a file or nothing, cannot know which
of a host's identifier spaces is capability-bearing, and has no session in which to remember
what the call that minted it was narrowed to. Making it know any of that means owning a store
of issued handles keyed by decision, which is a different product: a capability service.

**What the alternative would cost, concretely.** Three things we are not taking on. A durable
map from handle to decision, which has to outlive the process and be replicated wherever the
next call might land — so the "no infrastructure, one decorator" claim stops being true. A
vocabulary for the host to declare *which* return values are handles and which of their fields
are scoping, which is a schema for every application's identifier space. And a failure mode
worse than the one it closes: a handle the map has forgotten is either refused, breaking calls
that were legitimate, or allowed, which is the behaviour we started with plus a store.

**Why the host's half is one line and not a workaround.** `fetch(job_id)` becomes
`fetch(job_id, region=lookup(job_id).region)`. The narrowing moves from a row the policy cannot
read into an argument it decides, and from there everything already built applies unchanged:
the allow-set refuses it, a ceiling can bound it, a default can refill it, the envelope reports
it and the record pins it. Nothing new is needed because the problem was never that the
mechanism was missing — it was that the fact had not been put where the mechanism could see
it. A narrowing that is not in the request cannot be enforced by anything that only sees the
request, and that is a property of gates rather than of this one.

**What we still owe the reader, and where it is paid.** An unanswered hazard that the
documentation does not name is worse than one it does, because the shape of the API invites the
mistake: a function that returns a handle looks like it is handing out something safe.
`examples/scenarios/` runs the sequence as three scenarios — the handle presented bare, the
handle re-expressed, and the handle re-expressed *wrongly* — and the first of those is a
scenario the governed arm does not win. `docs/scenarios.md` and `SECURITY.md` say it in prose.

**The third scenario is the one that generalises.** A caller who presents a valid handle
together with a region they *are* entitled to is allowed by policy and must still be served
nothing, because the handle and the argument disagree. sentrykit answered the question it was
asked, and whether this job is that caller's job was never put to it. So the host's obligation
is two-part: put the narrowing in the request, and check in the body that the request and the
row agree. Only the first part is authorization.

**Rejected: a `handle=` constraint rule.** A rule shape that said "this argument is a handle,
resolve it with this callable" was considered and is the worst of the options: it puts I/O
inside the argument filter, which is a pure function today and is on the path of every call; it
makes a decision depend on a database the audit record cannot pin a hash of; and it hands the
grant store a callable reference, which is data an admin surface would then be mutating into
executable behaviour. Policies-as-code, grants-as-data draws the line the other way round.

## ADR-037 — The publish path: metadata pinned to 2.4, published by a tag through Trusted Publishing
**Decision.** Four things, and they are separable. The core metadata version both build
targets emit is pinned to **2.4** rather than left at hatchling's default. The `License ::`
trove classifier is **removed**, leaving the PEP 639 SPDX expression as the sole licence
declaration. Publishing to PyPI is a **separate job** in the release workflow, reachable only
from a `v*` tag, authenticated by **Trusted Publishing** rather than a stored API token, and
named into a deployment environment so a human approval can be attached without editing the
workflow. And `twine check` runs **inside `scripts/release_check.py`**, on the exact artifacts
it just built, rather than as a workflow step.

**Why the metadata version had to be pinned.** hatchling 1.32 defaults to `Metadata-Version:
2.5`. `packaging` 25.0 — which `twine` validates with, and which every consumer that reads
metadata uses — knows versions up to 2.4 and rejects 2.5 as invalid outright. So the wheel this
repository built was not merely unconventional, it was **unreadable to the tooling that
publishes and installs it**: `twine check` failed with `'2.5' is not a valid metadata version`
before any upload was attempted. Nothing in the repository caught it, because nothing in the
repository ran `twine` — it was not a dependency of any environment. 2.4 is the version PEP 639
landed in, so `License-Expression` and `License-File` are carried either way and the pin costs
nothing but a line in each build target. It is written to be removed once `packaging` ships 2.5
support, and the comment says so.

**Why the classifier went rather than the expression.** PEP 639 forbids a `License ::`
classifier beside an SPDX `license` expression, and PyPI rejects an upload carrying both. One
of them had to go, and the expression is the machine-readable one the ecosystem is moving to.
A reader loses nothing: the licence is in the metadata, in `LICENSE`, and on the project page
either way.

**Why publishing is its own job.** It is the only irreversible action in this repository. A
GitHub release can be deleted and re-created; an index will not accept a version twice, and
deleting a file does not free its version number. So it is isolated behind `needs:`, runs only
after the gate, the build and the asset verification have all passed, and is unreachable from a
manual dispatch. The `release` job had to grow an `outputs:` block for that `needs:` condition
to mean anything — a step output is scoped to its own job, so the condition would otherwise
compare an empty string to `'true'`, skip every publish, and say nothing about why.

**Why Trusted Publishing rather than the token that already exists.** A local `~/.pypirc`
token is the right tool for a human publishing from their own machine and the wrong one for
CI: it is long-lived, it sits in repository secrets where every workflow can read it, and
rotating it is a task somebody has to remember. OIDC mints a credential scoped to one workflow
run. It needs a one-time publisher configured on PyPI naming the repository, the workflow
filename and the environment; until that exists the job fails closed with PyPI's own error
rather than uploading anything, which is the correct failure.

**Why the unlocked check is a separate weekly workflow.** Every job in `ci.yml` runs
`locked: true`, deliberately — CI should test the dependency set contributors have, not a
silently re-solved one. The cost is that the combination users actually get is the one
combination nothing tests: the lock pins `cedarpy` 4.8.7 while `pip install` resolves the
newest in `>=4.8,<5`. Unlocking CI would trade a real guarantee for this one; adding a
thirteenth matrix job would not help, because an upstream release is not an event in this
repository and has to be looked for on a schedule. A `schedule:` on `ci.yml` would run the
whole matrix with it, so it is its own file, which also runs on any pull request touching a
dependency declaration. It is **not** `continue-on-error`: a job allowed to fail renders as a
pass, which is how a warning becomes a rumour.

**Why `twine check` lives in the script and not in the workflow.** Three reasons, and the
third is the one that decided it. It runs locally and in CI from one definition. It runs
*before* the extras, because an extra that installs cleanly out of a wheel no index will
accept is a wheel nobody will install. And the script knows the exact paths it just built,
where a workflow step would reach for `dist/*` — a gitignored directory that accumulates
whatever anybody drops in it, and twine treats an unrecognised file as a fatal unknown
distribution format.

**Resolved after the fact: the project URLs.** `Homepage`, `Source` and `Changelog` point
into this repository, which was private when this was written, so every link on the project
page would have failed for the reader who installed the package. The question — publish the
repository or drop the links — was the maintainer's rather than a packaging one, and they
answered it by making the repository public. Two of the three resolve from that moment; the
third is `blob/main/CHANGELOG.md` and additionally needs a branch on the remote, which an
unpushed repository does not have.

Worth recording how nearly that went unnoticed. Checking the three with HTTP HEAD reported
**200 for all of them**, including the changelog, against a remote with no branches at all:
GitHub answers a missing blob path with its own "not found" page served under status 200. The
raw host does not — `raw.githubusercontent.com` returned a plain 404 — so a link check over
`blob/` URLs is a check that cannot fail, and the only honest way to verify one is to fetch it
from the raw host or read the body.

## ADR-038 — A rule decides about the value the callable receives, read as a grant could spell it
**Decision.** Three changes, one invariant. (1) `Governor.plan` brings the proposal to the
callable's declared types *before* the gate and the filter — `ArgumentSpec.coerce`, over a
second generated model whose every field is optional — and that coerced proposal is what
`context.args`, the filter and `Invocation.proposed` all carry. (2) `ArgumentConstraint.check`
reads a typed value in the form it serializes to, and a deny-set walks the fields of a pydantic
model and a dataclass as it already walked a mapping. (3) After validation,
`Governor._hold_validated` re-checks every governed value in `processed` and refuses with
`ArgumentRejected` if one fails, under either `arg_handling`.

The invariant is the one the product is sold on: **a governed value that reaches the callable
satisfies every rule that governs it.** It is now a Hypothesis property
(`tests/unit/test_decision_properties.py`), and it was false in four ways.

**What was wrong, measured at `Governor.plan` on 0.1.1.**

| Rule | Proposed | Callable received |
| --- | --- | --- |
| `deny=(5,)` on `limit: int` | `"5"` | `5` |
| `deny=(1,)` on `limit: int` | `True` | `1` |
| `deny=("prod",)` on `env: str` | `b"prod"` | `"prod"` |
| `deny=("prod",)` on `body: Body` | `Body(targets=["prod"])` | the same object |
| `deny=("prod",)` on `env: Env` | `Env.PROD` (what FastAPI hands a route) | `Env.PROD` |
| `allow=("dev",)` on `env: Env` | `Env.DEV` | refused — the rule was unusable |

The first three are one fault: the filter ran on the raw proposal and pydantic coerced
afterwards. `allow`, `pattern` and the bounds were safe by accident — each refuses a value of
the wrong type as a non-member or `not-comparable` — so `deny`, the one rule whose "no match"
outcome is *keep*, was the one that failed open. ADR-033 found exactly this shape for
containers and closed it there; this is the same finding one layer out. The same spelling
defeated an argument-aware `forbid`: Cedar's `==` across types is `false` without an error, so
`forbid ... when { context.args.limit == 5 }` did not fire on `"5"`.

The last three are the second fault, and it is reachable over HTTP, where the first is not: a
web framework validates before the decorator runs, so the value *arrives* typed, and a grant —
JSON in every shipped store — cannot spell an `Enum` member, a `UUID`, a `Path` or a model.

**Why coerce first rather than only re-check after.** Re-checking after validation closes the
hole in twenty lines, and it is kept as the backstop. On its own it would make the two
boundaries disagree: `5` narrowed and refilled from the principal's default, `"5"` refused
outright. Coercing first means the filter narrows `"5"` exactly as it narrows `5`, and a direct
call behaves as the same call does through FastAPI. It also fixes a quirk nobody had filed:
`Plan.narrowing()` compared `processed` against the raw proposal, so a coerced-but-unchanged
argument was reported as narrowed.

**Why a second model rather than a `TypeAdapter` per parameter.** The partial model shares the
real one's annotations and config, so "coerced exactly as the final validation will coerce it"
is true by construction rather than by keeping two code paths in step. A field that fails is
set aside and judged as sent — a governing rule rejects it as before, an ungoverned one is left
for the final validation to refuse as before — and the rest are retried without it.

**The costs, stated.** Validation now runs twice on the happy path, which pydantic users
already live with behind every web framework; a validator that is not idempotent is caught by
the backstop rather than tolerated. Validators now run on input from a caller who may turn out
to hold no permit, which is also what a web framework does. And the audit record's `proposed`
is the typed proposal, not the bytes on the wire: `"5"` is recorded as `5`.

**The spelling rule.** `_spelled` returns a JSON-native value untouched and renders anything
else through `pydantic_core.to_jsonable_python` — an enum member as its value, `UUID`/`Path`/URL
as text, `bytes` as the text they encode, dates as ISO strings — with `os.PathLike` handled
first because the serializer knows `Path` but not `PurePath`, and secrets unwrapped because the
callable will use the wrapped value. It runs **one way**: `1` is never read as `"1"` and a
`Decimal` stays a number, so widening the reading for typed values does not blur the types JSON
already distinguishes. For `allow` this is a widening from "never matches" to "matches its
spelling", and that is the intent: a grant has no other way to name `Region.EU`.

**Field names are schema; undeclared keys are data.** A mapping's keys are read by a deny-set
because the caller chose them. A model's field names were written by the host, so `deny=("env",)`
must not refuse every `Target` for having an `env` field — but a model with `extra="allow"`
keeps keys the caller chose, and those are read.

**An unreadable value is refused, and "unreadable" is narrow.** An object with no JSON form, no
members and identity equality cannot equal a grant member by construction, so a deny-set over it
was silently vacuous; it is now rejected with "Value cannot be read against the denied values".
A value object with its own `__eq__` is *not* unreadable — comparing it is reading it — which
keeps `deny=("prod",)` working against a hand-written `Region("dev")`. An iterator is refused
unread and unconsumed. This amends ADR-033, which listed a generator as a leaf that was kept.
Only an argument explicitly under a deny rule is affected.

**`check` no longer raises on hostile objects.** `_same_value` treats an `__eq__` that raises as
a non-match, and a container whose iteration raises is refused as unreadable. Both were found by
the property test, not by review.

## ADR-039 — Rendering for Cedar is total, so no supplied value is an engine failure
**Decision.** `coerce_value` either renders a supplied value into something Cedar's request
reader accepts or raises `UnrepresentableValue` before the evaluator is asked. The governor
handles that error exactly as it handles `ReservedKey`: refused under either fail mode, audited
as a denial with no determining policy. An `int` outside 64 bits is rendered as its exact text;
`bytes` as the text they spell; a pydantic model and a dataclass as a record; a value nested
more than `RENDER_DEPTH_LIMIT` (32) containers deep, a self-referential structure, text holding
a lone surrogate, and an `EntityRef` whose type is not a Cedar name are refused.

**What was wrong.** Measured on 0.1.1 with `fail_mode="open"` and a principal holding **no
permit at all**:

| Proposed | Cedar | Outcome |
| --- | --- | --- |
| an ordinary call | `Deny` | refused |
| `limit=2**70` | `NoDecision`, "failed to parse schema from request" | **allowed** |
| a value nested 200 deep | `NoDecision` | **allowed** |
| `q="\ud800"` | `NoDecision` | **allowed** |
| `EntityRef("if", ...)` | `NoDecision` | **allowed** |

An unreadable *request* is indistinguishable, in Cedar's answer, from an unreadable policy set,
and the governor classified both as the engine failure `fail_mode="open"` tolerates. So under
fail-open the gate was the caller's to switch off, with no cooperation from any policy. The
docstring on `ReservedKey` already said fail-open "exists to tolerate operator error, never
caller input"; this makes it true for the request as a whole rather than for one spelling.
Under fail-closed the same inputs were always refused, but as `AuthzDenied` with engine errors
and an `ERROR` log line blaming the policy set.

The same depth produced `RecursionError` at 5000 levels — an unhandled crash with no refusal
record, where the constraint layer had a depth limit and a typed rejection (ADR-033).

**Why refuse some and render others.** A value is rendered where an exact representation
exists and refused where none does. A large integer has one — its text, which is the choice
already made for `float` and `Decimal` and for the same reason. Depth and malformed text have
none: replacing a lone surrogate would change what a policy compares, and truncating a
structure would hide part of what a deny-set or a `forbid` was asked about.

**Why 32.** `serde_json`, which reads the request, stops at 128. An `EntityRef` costs two
levels, so 32 containers stays inside that with room to spare, and no policy reads thirty
records down.

**The reserved names were found, not looked up.** The entity-type check began as the
identifier grammar; the property test then produced `EntityRef("if", "")`. The ten reserved
words in `_RESERVED_NAMES` are the ones the evaluator rejected when each was tried as a type and
as a segment of a namespaced type.

**Models are records.** `_coerce` used to fall through to `str(value)` for a `BaseModel`, so a
FastAPI body reached policy as its `repr` and `context.args.body.region` did not exist. It is
rendered field by field — not through `model_dump`, which copies the tree before anything has
bounded its depth — and the reserved-key check therefore applies to a model's extra fields.

**What this does not close, and it is the larger half.** `fail_mode="open"` still allows a call
whenever *any* policy errors during evaluation, including when Cedar's own answer was `Deny`
because no permit matched. A policy that reads an argument with a typed operator —
`context.args.limit > 100` — errors on a string or a float, and the caller chooses the type.
Measured: no permit, a `forbid` comparing `context.args.payload > 3`, `payload=1.5` →
`decision=deny`, one evaluation error, **allowed**. A Cedar schema that types `context.args`
has the same property, since a mismatched request is `NoDecision`. Totality removes the lever
that needed no policy to cooperate; this one needs a policy that reads caller data unguarded.
Whether fail-open should be narrowed so that it never *invents* a permit — tolerating errors
beside a clean `Allow`, and nothing else — was a change to a documented mode and so the
maintainer's decision. They took it the same day: ADR-041.

**Also fixed here.** `canonical_json` raised `UnicodeEncodeError` on a record whose proposal
held a lone surrogate, so the refusal above could not be recorded. It encodes with
`backslashreplace`: well-formed text never reaches that path, so every existing record hashes
to the bytes it always did. The JSONL sink still cannot *write* such a record and reports it as
dropped; that is the sink's to fix.

## ADR-040 — Six edges of the core, closed together
Found by an independent read of `context`, `decorator`, `config`, `errors` and `envelope`, each
reproduced before it was fixed. None is a wrong decision by the engine; each is something
around a right one.

**A per-action override is validated at registration.** `override_action` stored its keyword
arguments as given and `apply_overrides` applied them with `model_copy(update=...)`, which does
not validate. The engine compares `fail_mode` by equality, so `override_action(a,
fail_mode="Closed")` made the action fail **open** on a capital letter, `verbosity="OFF"` turned
the envelope on, and an `hmac_key` passed as a plain string rendered raw in a debug trace.
`configure(fail_mod="closed")` reported success and changed nothing, because the settings model
ignores unknown names. Both now raise `ConfigurationError`, and an override is stored as its
validated value.

**`redaction` does what the docs said it did.** The setting was documented as governing the
caller-facing envelope and was read by nothing. Under it — the default — an argument marked
`Sensitive` or named by a masking obligation is `[redacted]` wherever a `verbose` or `debug`
envelope would carry its value. Redacted rather than digested: the audit trail keeps an HMAC so
records correlate, but an envelope goes to the caller and into a model's context, where nothing
needs to correlate and a digest of a low-entropy value is something to enumerate. Refusal
bodies built from the exception by an integration are not covered yet.

**The envelope is attached to a copy.** `attach_envelope` wrote `_authz` into the callable's own
return object. A function returning a cached or module-level `dict` hands every caller the same
one, so one caller's principal and processed arguments were readable by the next — and by any
unprotected path returning that object. A mutable mapping now comes back as a shallow copy; one
that cannot be copied or will not take the key is returned as it was, rather than failing a
call whose side effect has already happened.

**`_authz` is sentrykit's key at the top level.** With no envelope to attach, a result's own
`_authz` passed straight through, so data a tool merely relayed could speak with the envelope's
authority to a model reading the result. It is removed. Nested occurrences are the callable's
data and are left alone.

**The last envelope is this decision's or nothing.** Only a gate refusal recorded a deny
envelope; every other refusal left the previous call's *allow* readable from `last_envelope()`,
as did a call refused for having no principal. It is cleared when a decision begins. Separately,
`_success_envelope` and `attach_envelope` both recorded the envelope, so a boundary's
`EnvelopeRecorder` counted one call as two decisions.

**A closed scope stays closed.** `ContextScope.reset` restored by token, and a token restores
what was ambient when it was taken. Resetting an inner scope after its outer one therefore put
the outer principal back with both scopes closed. A scope now restores only while what is
ambient is still what it established, and clears otherwise. A reset that found something else
ambient is not counted as done: if it ran in the wrong context, the right one still holds the
principal and must be able to remove it.

**Smaller.** `ValidationFailed.errors` held the live exception object for a failure raised by a
validator, so the refusal could not be serialized to JSON.

**Left open, on purpose.** A bound method's `self` is bound as a proposed argument, so it counts
as a surviving one and appears in the record; refusals raised before `plan()` — no principal, a
bad `_as`, arguments that will not bind — write no audit record; `str(AuthzDenied)` carries
policy ids regardless of verbosity, and a `summary` envelope keeps `rejected[].policy`. Each
needs a design answer rather than a guard.

## ADR-041 — Fail-open tolerates an error beside a permit, never in place of one
**Decision.** Under `fail_mode="open"` the gate proceeds on an engine failure only when Cedar
answered `Allow`. `Deny` with evaluation errors and `NoDecision` refuse under either mode, with
`AuthzDenied.engine_errors` populated. `Plan.allowed` is `decision.allowed` and nothing else.
The ceiling exception (ADR-028) stays: a bundle that declares any ceiling refuses every engine
failure.

**What the mode was.** "Cedar cannot evaluate → allow, and record the failure", for any
failure. `_gate` returned on `decision.failed` without looking at the verdict, so three
different situations proceeded:

| Cedar answered | Meaning | Before | Now |
| --- | --- | --- | --- |
| `Allow` + errors | a permit matched cleanly; something beside it failed | allowed | allowed |
| `Deny` + errors | no permit matched cleanly | **allowed** | refused |
| `NoDecision` | the request could not be decided | **allowed** | refused |

**Why the second row was the hole.** A policy that reads an argument with a typed operator
fails to evaluate on a value of another type, and the caller chooses the type. Measured before
the change, with a principal holding no permit: a `forbid` comparing `context.args.payload > 3`
and `payload=1.5` — `decision=deny`, one evaluation error, **allowed**. The property test added
with this change found the permit-side twin on its first run against the old gate: a permit
conditional on `context.args.payload < 0` was satisfied by `payload="dev"`. ADR-039 had removed
the lever that needed no policy to cooperate (an unparseable request); this one needed only a
policy that reads caller data unguarded, which is the shape this project's own docs recommend
as a backstop.

**Why this line and not another.** Cedar already has an answer to an erroring policy: skip it
and decide on the rest. So there is a natural definition for each mode — fail-closed is
*stricter* than Cedar (any error refuses) and fail-open is *exactly* Cedar (the answer stands,
the errors are recorded). The old mode was a third thing, looser than the engine it wraps: it
overrode Cedar's own `Deny`. Nothing about tolerating operator error requires that. The
alternative considered was to inspect which policies errored and proceed only when every one
was a `forbid`; it needs policy ids parsed out of error strings, and it ends at the same place,
because "only forbids errored and the verdict is still `Deny`" means no permit matched.

**What it costs.** An operator whose only permit for an action fails to evaluate — a missing
attribute on an entity, say — used to keep serving that action under fail-open and now refuses
it. That is the case the mode was arguably *for*, and it is given up on purpose: a permit whose
condition could not be evaluated has not been satisfied, and there is no way to tell that
operator's missing attribute from a caller's chosen type by looking at the error. The shape
fail-open still tolerates is the common one for a deployed policy set that worked yesterday: a
newly added `forbid` that turns out to read something absent.

**What it does not change.** Under fail-open a `forbid` that fails to evaluate still does not
forbid, so a caller who holds a clean permit can make an argument-reading `forbid` fail and
proceed without it. That is Cedar's own semantics, it is why the docs call such a `forbid` a
backstop rather than the enforcement, and it is the reason to stay fail-closed. The audit-sink
half of the mode — proceed when the sink is down — is untouched.

**Two tests changed because they pinned the old row.** The engine suite's "an engine failure
lets the call through under fail mode open" used a permit that reads a missing attribute and
asserted the call ran; it now asserts the refusal. The two ceiling tests used an erroring permit to produce
"an engine failure"; they now use a clean permit beside an erroring `forbid`, which is the only
failure the ceiling exception still has anything to decide about.

## ADR-042 — An audit record is made from one rendering of every value, taken once
**Decision.** `AuditTrail` no longer puts raw argument values into a record. Every value in
`proposed`, `processed`, `defaults_applied`, a rejection, the environment, the principal
snapshot and a mutation's grant goes through `Masker.render` first, which returns plain JSON:
total, depth-bounded at 32, and read-only. The record, its hash and the line a sink writes are
all made from that one rendering.

**What was wrong.** "An audit record must not be able to fail the decision it describes" is
written in this module's own docstrings, and it was false whenever an argument was not
something pydantic's JSON mode could serialize. Measured through `Governor.plan` with a JSONL
sink:

| Argument | Before |
| --- | --- |
| an ordinary object (`self`, a session, anything with no serializer) | the audited call raised `PydanticSerializationError` — not `AuditUnavailable`, so not even classified |
| a self-referential or very deep value | `ValueError: Circular reference detected` replaced the `UnrepresentableValue` refusal the engine had raised |
| invalid-UTF-8 `bytes` | `UnicodeDecodeError` |
| a generator | **consumed by the record**: the callable received it empty, and because the hash was computed on the first reading and the sink serialized a second, `verify()` reported a broken chain on a log nobody had touched |
| `NaN` | recorded as `null` |

The generator case is the instructive one. The record was serialized twice, by two calls that
each walked the live values, and nothing guaranteed they saw the same thing.

**Why render rather than catch.** Wrapping the serialization in a `try` would have turned three
crashes into three dropped records. The values have to be made safe *before* the record
exists, and made once, or the hash and the stored bytes can still disagree.

**What an unrenderable value becomes.** Its type's qualified name — `<module.Class>` — and
never its `repr`. A `repr` is the object's own account of itself and routinely includes a
connection string or a token; `canonical_json` had a `default=repr` fallback that would have
written exactly that into an immutable log. The fallback is still there and can no longer be
reached from a record the trail builds.

**Nested `Sensitive` markers are honoured, which is the same walk.** `sensitive_fields` read
the generated argument model's top-level fields only, so `Annotated[str, Sensitive()]` on a
field *of* a model parameter — the shape every FastAPI body has — was ignored and the value
was written in clear. The walk reads markers off each instance's own class, so it finds them
at any depth and in any container; a body that failed validation never became an instance, so
the parameter's declared type supplies them there. Dataclasses are read through
`get_type_hints(include_extras=True)`. The path of each masked field is added to the record's
`masked` map (`order.card.number`, `cards[].number`).

**A sensitive argument's pattern no longer reaches the record through a reason.** ADR-031
masks a described constraint's `pattern` because it can embed the value it fences off. The
sentence that explains a rejection quotes the same pattern, and reached the record twice: in
`rejected[].reason` and in the top-level `reason`. For an argument in the masking plan both
are now cut at "the required pattern". The caller still receives the pattern — it is how they
correct the call — and an argument nobody marked sensitive is recorded as before.

**Text.** A lone surrogate is written as the visible text of its escape. ADR-039 had the hash
tolerate it with `backslashreplace`; that was not enough, because a strict JSON reader refuses
the escape itself and a record that cannot be read back cannot be verified.

**The envelope uses the same walk** with `force="redact"` and `only_masked=True`: a value with
nothing sensitive inside is passed on untouched, since an envelope is not bound for a sink.

**Cost, measured on the win-64 development machine, 3000 decisions:** with the in-memory sink a
decision went from 0.17 ms to 0.20 ms.

## ADR-043 — A log is verified from its first record, and one JSONL file takes several writers
**Decision.** `verify_chain(records, whole=True)` requires the first record to be sequence zero
linked to `GENESIS_HASH`; `JsonlAuditSink.verify()` passes it by default. The JSONL sink takes
an operating-system lock on a sidecar `<log>.lock` around each write and re-reads the tail if
the file is not the size it last left it; it exposes that as `exclusive()`, and
`AuditTrail._append` chains and writes inside it. A final line with no newline that will not
parse is moved to `<log>.torn` on the next write instead of refusing to open. This amends
ADR-013 and ADR-032.

**Front and back.** Link checking catches a deletion *between* two records and nothing at
either end. The front is closable from inside the log and was simply not closed: deleting the
first two of five records verified clean. The back is not closable from inside — a record
removed from the tail leaves nothing that says it was there — and both that and a full rewrite
by whoever can write the file are now asserted as **undetected** in
`tests/unit/test_audit_tamper.py`, beside the six tamperings that are detected, so the limit
cannot drift from the docs.

**Why the single-writer rule had to go rather than be enforced.** ADR-013 says one file has one
writing process and gives the reason: the tail "cannot be shared across processes without a
distributed lock", and "`fcntl` does not exist on Windows anyway". Nothing enforced the rule,
and the ordinary way to run a web application is several worker processes. Measured: two sinks
on one file, three records each, `verify()` → "a record was removed or altered" on a log
nobody had touched. Enforcing the rule would have made the shipped sink unusable in the
deployment it is documented for. And the premise was only half right: the lock need not be
distributed, only shared by the processes on one machine, and Windows has `msvcrt.locking`.

**The shape.** The lock is on a sidecar file, not the log: a byte-range lock on Windows is
mandatory and would stop a reader reading. `flock` rather than `lockf` on POSIX, because it is
held by the open file description and so two sinks in one process exclude each other exactly as
two processes do. The trail takes its own lock, then the sink's, in that order everywhere.
Inside, `AuditTrail._follow` moves the trail's position **forward** to the file's tail when
another writer advanced it — and only forward. A tail behind this process, or level with it
under another hash, means records it wrote are gone; the trail keeps its own position, so its
next record links to a predecessor the file no longer has and verification breaks there. That
is a small piece of tail-truncation evidence the chain did not have before, and it exists only
while the process that wrote the records is still running.

**`exclusive()` is optional, like the tail probes.** Not part of the `AuditSink` Protocol: a
sink with one writer by construction has nothing to exclude. `CompositeAuditSink` now
delegates all three to its members — tail from the primary, `exclusive()` over every member in
order — because without them a trail over a fan-out restarted at sequence zero in every
process, which for the admin CLI meant every invocation.

**The torn tail.** A crash mid-write left a partial last line and the sink then refused to
start, so the only way forward was hand-editing the audit log. A line with no terminating
newline that does not parse can only be an append that did not finish; it is copied to
`<log>.torn` byte for byte and cut from the log. That happens on the next *write*. Opening a
sink to verify or report on a log changes nothing in it — a verifier that repaired what it was
asked to examine would be editing the evidence. A complete line that does not parse still
refuses: nothing this library writes looks like that.

**Cost, same machine and method as ADR-042:** a decision with the JSONL sink went from 0.22 ms
to 0.40 ms. That is the lock, one `stat`, and the rendering of ADR-042; `fsync` remains the
3.7 ms option it was.

**What it does not do.** The lock is advisory and local. It is not a guarantee on a network
filesystem, and it does not make truncation detectable after the writing process has exited.

## ADR-044 — A decision is joined to its policies by position; a probe is not a decision about a call
**Decision.** `CedarDecision` carries `determining_ids`, Cedar's own generated ids for the
determining policies. `PolicyBundle.ceilings_for`, `obligations_for` and `provenance_for` take
them as `cedar_ids=` and join on them exactly. Looked up by name alone, a name shared by
several policies resolves to all of them. And `Governor.plan` takes `record=False`, which
manifest filtering passes.

**The join.** Cedar does not require `@id` to be unique. A decision reported the declared
name, the bundle indexed names with `setdefault`, and the first policy to declare a name
answered for every policy that shared it. Found independently by both Phase 2 reviewers.
Measured: `@id("orders")` on an unbounded permit followed by `@id("orders")` on a permit with
`maximum: 100` → `limit=1_000_000` processed, nothing rejected. Reversed, another action's
ceiling was applied to a call it had nothing to do with. An un-annotated first policy plus a
later `@id("policy0")` did the same, as did a `forbid` sharing a `permit`'s id, which took its
obligations. A stale `*.bak.cedar` left in the directory is all it takes.

Refusing duplicate ids at load was the alternative. It would have broken working deployments
at wiring for something that, once the join is exact, no longer affects enforcement — and the
generated id was already there, positional and unique by construction. So duplicates are a
warning at load and in `sentrykit policy validate`: what they still cost is that a refusal
naming `orders` cannot say which one.

The name-only path answers for every namesake on purpose. A caller that knows only a name gets
every ceiling any of them declares, and ceilings intersect.

**The probe.** ADR-017 has `tools/list` call `Governor.plan` so that hiding and enforcing
cannot disagree. `plan` ended in `_audit_decision` unconditionally, so every manifest listing
wrote one `outcome="allowed"` record per visible tool, for a call nobody made, with nothing in
the record to tell it from one somebody did. The trail's claim is one record per decision
about a call. A probe is now unrecorded; the dispatch that follows makes the same decision
again and that one is recorded. Marking probe records instead was considered: it keeps the
volume and adds a kind every report then has to exclude.

## ADR-045 — The pack's forbids say "unless", and a delegate names its delegator
**Decision.** Five changes to the shipped Cedar pack.

1. `emergency-resource-forbidden-outside-break-glass` (renamed from `…-without-flag`) fires
   unless the principal is in the emergency role, raised the flag **and** gave a
   justification.
2. Every expiry forbid — entitlement, delegation, JIT — is written
   `!(context has now && now within the window)` rather than `context has now && now outside`.
3. `delegation-undeclared-forbidden`: a principal carrying `delegated_by` is refused unless
   `context.on_behalf_of` names that delegator.
4. `sod-delegate-of-preparer-approval`: an approval is refused when the resource was prepared
   by the principal's delegator.
5. `jit-elevation-expired-forbidden` applies only to resources that require the role the
   elevation was to.

**Break-glass.** The file's own header says "an entitlement, a flag *and* a justification —
never a flag alone", and the permit required all three. The forbid stood down on the flag
alone. The flag is the one part the caller supplies, so once it was raised any other permit in
the policy set reached the resource. Measured on a resource carrying both `emergency_only` and
`required_role`: a `support` user outside the emergency role, flag set, no justification →
allowed by `rbac-required-role`, no `notify:secops`. The existing tests could not see it
because their vault carried no other pattern's attribute, so the same caller fell to a default
deny. `== true` rather than a bare boolean so a flag of the wrong type leaves the forbid
standing instead of failing it.

**"Unless".** A forbid guarded by `context has now` does not fire when there is no `now`. The
engine supplies one — except that `environment={"now": None}` was dropped on the way to Cedar,
which has no null, and every expiry then quietly did not apply. Both halves are fixed:
`merge_environment` replaces a `None`, and the policies refuse a principal with a window when
the request cannot show the window is open.

**The delegate.** This one is a judgment, and it reverses a tested behaviour. The pattern's
header says the caller "must also *declare* the delegation in the context, so a delegated
identity is never used silently". The permit asked for `on_behalf_of`; nothing stopped a
delegate from leaving it out and being let through by plain RBAC on its own role edge. A
scenario test named *a delegated identity is never used silently* asserted exactly that
outcome — an allow, determined by `rbac-required-role`, with no obligation — and described it
as "an ordinary allow made on the agent's own entitlement". That is the opposite of its name.
The forbid makes the header true; the test now asserts the refusal. A host whose provider
establishes delegated principals without `on_behalf_of` will see them refused, which the
changelog says.

Put to the maintainer as a reversible choice, since it changes what an existing test accepted;
they kept it (2026-12-19).

**What was left alone.** The delegation permit checks the delegate's own role, never the
delegator's. Checking the delegator would need their edges in the entity graph at evaluation,
and a principal other than the caller is not materialized per request. Whether a delegate can
hold what its delegator does not is therefore a property of what the store grants it.

**JIT.** The lapsed-elevation forbid had no resource condition, so a principal whose elevation
had run out — and whose attributes a host had not cleared — was refused everything, including
resources requiring a role they genuinely hold. The file's own comment says that is wrong.

## ADR-046 — Loading, stores and the admin CLI: a restriction must not be loseable by spelling
Twelve findings from the two Phase 2 reviews with one shape: something loaded or was stored
cleanly and then did not mean what it said.

**Linking a template is textual, so what is substituted is escaped.** `link_template` wrote
`str(EntityRef)` and the `link_id` into Cedar text as they were. A resource id of
`x"); permit(principal, action, resource == Resource::"secrets` produced two policies. Ids are
now written as escaped Cedar string literals, a type must be a Cedar name, and the finished
text must parse to exactly one policy carrying the link's id. A template holding two
statements is refused: the `@id` went onto the first and the expiry onto the last, so one never
expired.

**File order.** `sorted()` over `Path` objects compares case-insensitively on Windows. The same
directory concatenated as `_x, a-permit, B-forbid, Z` there and `B-forbid, Z, _x, a-permit` on
Linux — different positional ids and a different `policy_set_hash` for identical reviewed
files. Sorted by the POSIX spelling of the relative path, as text. This changes the hash on
Windows for a directory with mixed-case names.

**Annotations.** Cedar gives no annotation a meaning, so `@constraint` and `@Obligations`
parsed, validated and enforced nothing. A name that lower-cases to one sentrykit reads, or to
its singular, and is not exactly it, is refused. A JSON key written twice in a ceiling took the
last value; it is refused.

**`entities.json`.** Attribute values were passed through raw, so the only way to write
"this resource requires that role" — Cedar's `__entity` form — was refused later as a reserved
key, and the string and record spellings loaded and then failed every relationship policy with
a type error. The escape is read into an `EntityRef` here, from a reviewed file. Unknown keys
on an entity are refused: `parent` for `parents` used to load as a role nobody was in.

**The action a constraint is keyed by.** Stored verbatim. `' tool.search'` and
`Action::tool.search` stored without complaint and were looked up by nothing, which for a
restriction means it does not apply. And in a composite, an earlier store's `tool.search` and
a later store's `Action::"tool.search"` were two entries the lookup then layered the wrong way
round. `context.action_key` is the one spelling: whitespace dropped, `Action::"x"` folded to
`x`, anything else that is not a bare id or a uid refused at the write.

**A constraint grant that cannot be read restricts.** `constraint: null` on a hand-edited
record materialized as no constraint. It materializes as one nothing satisfies.

**A `NaN` minimum bounded nothing**, because every comparison with it is false. A NaN bound of
either kind now refuses everything and is reported by `inconsistencies()`.

**Windows.** A file being replaced cannot be opened and an open file cannot be replaced.
Measured with three readers against one writer on the JSON grant store: 54 reads failed with
`PermissionError`. Both are retried for a bounded 200 ms.

**The CLI decided about what was typed.** The gate saw raw `argv` and the canonical forms were
computed afterwards. With a `forbid` on `kind == "role" && subject == "admin"`,
`--parent 'Role::"admin"'` granted the admin role; with one on `User::"root"`, `grant root`
went through. Everything is put in one spelling before the gate. The grant is also checked
against the store's own rules first, so one the store would refuse is not first recorded as
allowed; a grant whose audit record cannot be written is withdrawn; and
`sentrykit policy validate` no longer exits 0 on a file that does not parse merely because
there was no schema to check the rest against.

**What the CLI does not establish, now said in the docs.** `--as`, `--policy`, `--store` and
`--sink` are all chosen by whoever runs the command. The boundary is write access to the grant
store. The operating-system account is recorded in the context as `os_user` because it is the
one fact that was not typed.

**Left open.** `pack://?schema=true` cannot work unless every protected action declares the
full context the engine sends, which the docs now say; `admin.revoke` is decided without
knowing what is being revoked, because the store Protocol has no lookup by id; a constraint
grant with an expiry widens when it lapses; the bundle hash does not cover the entity graph; a
third-party entry point can shadow a built-in that is imported lazily.


## ADR-047 — Who the caller is has to be chosen: an id is never parsed, and no provider is the default
Three findings from the Phase 3 boundary reviews, one shape: the request was able to say who
was making it, by a route nobody had chosen.

**A string identity is an id.** `ContextProvider.resolve_principal` read a `str` returned by
`identify=` with `EntityRef.parse`, so `x-user: Role::"admin"` became the entity
`Role::"admin"`. Cedar's `in` is reflexive, and the pack's role permit is written
`principal in resource.required_role` — the caller was in the role by being called it. A string is now
wrapped as `User::"<the whole string>"` and never parsed. An application whose principals are
another type returns an `EntityRef` or a `Principal`, where the type is written by the
application. The same rule is applied to the resource (ADR-048): a resolver returns an
`EntityRef`, and text is refused.

**No provider is arrived at by default.** Every wiring function — `protect_app` and the
dependency for FastAPI, the Flask hooks, `protect_server` and the middleware for MCP, and the
Pydantic-AI adapter, `tool_prepare` and `tool_filter` — fell back to a freshly built provider
when none was passed and the installed governor had none of the right kind. That provider
identifies the caller from `x-user` (web) or from the message's `_meta` (agents). So an
application that called `protect_app` one line before `install(context_provider=…)` — or
installed a Flask provider and wired a FastAPI app — ran with header identity, silently, and
everything still worked for whoever named themselves. All four now raise `ConfigurationError`.
The header-identifying provider still exists and is still what the examples use; it has to be
written down by whoever wants it.

**A transport header outranks `_meta`.** `MCPProvider.read_header` consulted the request's
`_meta` first and the transport's headers second. `_meta` is part of the message body, which
the client writes; a header is what an authenticating gateway sets. Where there is a
transport, it now answers and `_meta` is not consulted; `_meta` is read only on a transport
with no headers at all (stdio), where there is nothing else.

**Two failures of `identify=` that were 500s.** An `HTTPException` raised by a FastAPI
`identify` — the application's own "401" — escaped the middleware, which sits outside the
framework's exception handling; it is now rendered as the status it names, and a
`SentrykitError` raised there is rendered as a refusal. An `async def identify` was never
awaited, so the "identity" was a coroutine object and every request failed; it is refused when
the provider is built.

**Not done, and recorded as a decision for the maintainer.** A refusal raised before any
decision exists — no principal, an unknown `_as` — writes no audit record, so probing without
credentials is invisible in the log. Three reviewers flagged it across two phases. The docs
now state the exception instead of claiming every refusal is recorded. Recording them needs a
decision about what an unauthenticated caller may cause to be written to an append-only file.

## ADR-048 — What was proposed, and what the call is about: receivers, injected parameters, per-call resources
`ArgumentSpec.from_callable` treated every parameter as the caller's proposal. Three kinds of
parameter are not.

**A method's receiver.** `self` reached Cedar as `context.args.self`, was written to every
audit record as its `str()`, and counted as an argument that survived filtering — so a method
whose only governed argument was refused ran on its default, where the same function would
have raised `NoValidArguments`. A leading positional parameter named `self` or `cls` is now
the spec's `receiver`: left out of the model, the gate, the filter and the record, and bound
by the decorator before the call is planned. The name is a convention and the only signal
there is, since a function is decorated before it is bound to anything.

**What a framework injects.** With `@protect` directly on a route, `request: Request`,
`db: Session = Depends(get_db)` and `authorization: str = Header()` were proposed arguments.
The whole request, bearer token included, went to policy as `context.args`, into the audit
record, and into a `verbose` refusal body. A parameter is now *injected* — passed through to
the callable and appearing nowhere else — when it is annotated with a Starlette, FastAPI,
Flask or Werkzeug type, when its default is FastAPI's `Depends`, `Security`, `Header` or
`Cookie`, or when it is marked `Annotated[T, Injected]`. Recognition is by package and class
*name*; the core still imports no framework, and `tests/unit/test_core_boundaries.py` holds
that. A callable that declares `*args` beside an injected parameter is refused at decoration,
because an injected parameter is passed by name.

The cost: a `Header()` parameter can no longer be constrained or read by policy. That is the
intended reading — a header is where credentials travel — and an application that wants a
header value governed takes it as an ordinary parameter through its own dependency.

**The resource a call names.** `@protect(resource='Order::"ord-0003"')` on a callable that
takes `order_id` authorizes the fixed order and serves whichever was asked for. That was the
shape of all four shipped examples. `resource=` now also takes a function of the proposed
arguments — as the callable would receive them, after coercion — returning the `EntityRef` to
decide against. A resolver that needs an argument the call did not carry refuses the call as
`DefaultUnavailable`; any other failure is a `ConfigurationError`. It returns a reference and
never text: a uid assembled from the caller's arguments and then parsed would let
`Vault::"main"`, sent as an order id, be decided as a vault.

A tool whose resource is a resolver is always listed in a manifest. A probe names no resource,
so there is nothing to decide until the dispatch, which is the same deferral an argument-level
rule already gets.

**The examples.** The FastAPI and Flask examples now decide `orders.read` against the order
that was asked for, with a test that reading someone else's order is refused. The MCP and
Pydantic-AI examples keep the fixed resource, with a comment saying it is a simplification:
their manifest tests assert a tool is hidden from a principal with no grant, and with a
resolver the tool is listed and refused at dispatch instead. Changing what those examples
demonstrate is a 0.2.0 decision, not a fix.

**Amended for 0.3.0: the agent examples decide per order too.** Both now protect
`orders.read` with a resolver, and every seeded order is an entity under the project of its
region, so the hierarchy decides each read. `read_order` is therefore listed for everyone and
refused at dispatch; manifest filtering is still shown, by the tools with a fixed resource.
Each example's reviewed policy gained one permit (`orders-us` members read `orders-us`
orders) so that the second principal's reach is the *opposite* of the first's and not
"nothing" — with one permit, a tool listed for somebody who can read no order at all would
have undercut the explanation of why it is listed. `governed_tool` in both adapters now
accepts what `@protect` accepts for `resource` (a uid, an `EntityRef` or a resolver); it took
text only, so the per-order shape could not be written through it.

**Amended after 0.3.0: the web examples carry the same data.** They already resolved the
resource per call, but seeded one order entity and one permit, so every other order was in
no project and was refused — including the rest of the caller's own project — and the second
principal could read nothing. They now seed every order under its region's project and carry
the `orders-us` permit, as the agent examples do. Their numbered flow table is unchanged,
because other pages cite its rows by number; the per-order reads print as a second table.

## ADR-049 — A refusal is rendered under the settings that decided it, and says no more than they allow
The success path honoured `verbosity` and `redaction`. The refusal path — the one an attacker
is looking at — honoured neither reliably.

**Verbosity is stamped, not resolved again.** `error_payload` resolved settings from the
action the error named. An argument error names no action, so a per-action
`verbosity="off"` was lost for exactly the refusals that quote rules; and a governor built
with its own `Settings` was ignored entirely in favour of the process default. The governor
now stamps `verbosity` on every refusal it raises, and a boundary renders at that level. Only
a refusal raised before any decision still resolves from the action it names.

**Redaction reaches the refusal.** With `redaction` on, the governor stamps the refused
call's sensitive paths — top-level parameters and marked fields inside a model or dataclass —
on the error as `sensitive`. A boundary knows nothing about the callable, so the error has to
say which of the values it carries must not be shown. For a sensitive argument: the pattern
is withheld from a rejection's reason, an allow-set, deny-set or pattern in
`NoValidArguments.allowed` is `[redacted]` while bounds stay (a bound identifies nobody), and
a validation error located at or below a sensitive path has its `input` redacted. Other
inputs are rendered to plain JSON first, so a `NaN` or an object in what the caller sent can
no longer make the refusal itself fail to serialize.

**The message of `AuthzDenied`.** `str(AuthzDenied)` carried the determining policy ids and
engine errors. A message is what a framework prints when nothing renders the error, which is
at every verbosity to every caller. It now says what was refused; the ids and errors stay on
the attributes, where a boundary shows them at the level that allows it. The scenario harness
printed the message and now prints the attribute.

**Statuses.** `SignatureDefaultRejected` and `UnrepresentableValue` had no entry and rendered
as 500. Both are the caller's to fix and are 400.

**Three things the record said that the code did not do.** The audit outcome `engine-error`
was documented and never emitted; a refusal that carries `engine_errors` is now recorded
under it, which separates a broken policy set from a policy that said no. A sensitive
argument whose masking strategy is not configured raised `ConfigurationError` out of the
audit path and *replaced the refusal* being recorded; on a refusal it is now attached as
`audit_failure` and the refusal stands (on a call being allowed it still refuses the call).
And the guidance sentence for an argument left on its signature default said the default was
unverified, which stopped being true in 0.1.1.

**A NaN argument was reported as narrowed.** `NaN != NaN`, so an argument that reached the
callable as the very object proposed was listed in `narrowed_arguments`. Identity is checked
first, and an `__eq__` that raises is "not the same" rather than an exception.

**Left as it is.** At `summary` verbosity a success envelope's `rejected[]` entries still name
the policy that set the rule. That is the documented meaning of `summary`; whether it should
be is a 0.2.0 question.

## ADR-050 — The narrowing report reaches the model whole, and never breaks the tool that produced it
The guarantee the agent integrations make is that a model is told when what it asked for is
not what ran. Three ways it was not.

**A tool that calls a protected callable.** The envelope in a tool's result describes that
tool's own decision. An argument narrowed in a call it made is on the boundary's recorder and
nowhere in the result — and both integrations skipped the out-of-band notice whenever the
result carried an envelope at all. The notice is now skipped only when the in-band envelope
names every narrowed argument the recorder holds.

**A declared return type with no room for `_authz`.** mcp validates a tool's result against
its return annotation after the tool has run. A tool declared `-> dict[str, int]` failed that
validation on every call once an envelope was added — after its side effect, which reads to a
model as "try again". A `TypedDict` passed and silently lost the key. The envelope is now
taken back out of a result whose declared type spells out its shape (anything but an
unannotated return or an open mapping), and the recorder is told the result no longer speaks
for itself, so the narrowing is carried out of band as it is for a list or a string.

**The probe and the dispatch asked different questions.** The Pydantic-AI `tool_filter`
decided visibility without `tool` in the context, and the dispatch decides with it. A policy
reading `context.tool` hid a tool the dispatch would allow.

**Left open.** A Pydantic-AI `ToolReturn` is re-wrapped rather than extended, and the
"registered without `@protect`" warning is logged once per message rather than once per tool.
Neither loses a report.

## ADR-051 — The claims are pinned, the extras are bounded, and the lock is behind on purpose
**Claims.** A third reviewer read every statement in `README.md`, `SECURITY.md` and `docs/`
against the code. Where the code was wrong it is fixed above. Where the text was wrong it is
corrected — "every refusal is recorded" (not one raised before a decision), `verify` on a log
(its start is detected, its end is not), the layering of grants and ceilings, the outcomes an
audit record can carry, how an entity file spells attributes. Seven statements that had no
test now have one, in `tests/unit/test_documented_claims.py`, named for the sentence each
holds. One printed refusal body in the web guide was stale and is now read from the page by
its test. Six places in shipped text cited a decision record by number, which a reader of the
installed package cannot open; they are removed and a test refuses the next one.
`sentrykit policy validate` also parses the schema the way a deployment does: it accepted a
schema in Cedar's JSON form that `install` then refused.

**Extras.** `sentrykit[pydantic-ai]` was unbounded and `sentrykit[mcp]` admitted `mcp 2.0.0`.
`pip-audit` over the locked set reported advisories against `mcp 2.0.0` (fixed in 2.2.0),
`pydantic-ai 1.47` (fixed in 2.44.0 on the 2.x line) and `werkzeug 3.1.8`, and none against
sentrykit's own runtime dependencies. The published floors are now `mcp>=2.2,<3` and
`pydantic-ai>=2.44,<3`: an unbounded extra installs a major nothing here has met, and a floor
that admits a release with a known vulnerability is a floor somebody's resolver lands on.
**This raises the minimum `pydantic-ai` across a major version** for anyone installing the
extra; the integration itself is unchanged and was green on 2.81 in the weekly job.

**The lock follows the floors.** `pixi.toml` carries the same two ranges and the whole lock
was re-solved: `mcp 2.3.0`, `pydantic-ai 2.82.0`, `werkzeug 3.1.9`, and `cedarpy 4.12.2` (from
4.8.7), with the toolchain moved forward alongside. `pip-audit` over the result reports no
known vulnerability, where the previous lock had 156 advisories across 20 packages. All four
gates pass on it unchanged — no source or test edit was needed for the major-version move of
`pydantic-ai` or the `cedarpy` minor.

The first attempts to re-solve failed on Windows with "no compatible Python interpreter for
'win-64'" in one of the `py3xx-*` environments, and that was first read as "the lock can only
be solved on Linux". That was wrong: the fourth attempt succeeded, and so did every one after.
The likely cause, inferred from the order of the solver's log and not confirmed in pixi's
source: solving needs this package's metadata, which has to be built because the version is
dynamic; a `linux-64`-only environment has no interpreter for the host and cannot build it,
a multi-platform one can, and the result is then cached. Retrying is the remedy, and
`pixi.toml` says so beside the ranges.

**Watching.** `upstream.yml` gains a `pip-audit` step over what it resolved, so an advisory
against a dependency in range is a red weekly job and not something found by a user.
`.github/dependabot.yml` keeps the SHA-pinned actions current (weekly, no major bumps). PyPI
attestations were already produced by the publish action and needed nothing.

**Not done.** Python 3.14 is not in the matrix: `cedarpy` ships a wheel per CPython version
and a 3.14 wheel was not verified.

## ADR-052 — A list argument is governed by saying `each`, and is rejected whole
**Decision.** `ArgumentConstraint` gains `each` (a nested constraint every element must
satisfy), `min_items`, `max_items` and `max_length`. Nothing is read element-wise unless a
constraint says `each`.

**Why it was missing, and why the existing behaviour stays.** `allow`, `pattern` and the
bounds compare a value as a whole and reject a container outright. That is deliberate:
admitting a list because each element is permitted would silently widen a rule written about
one value. But it left `regions: list[str]` ungovernable, and an argument nobody can govern is
an argument left ungoverned. The new rules are a second vocabulary, written about a
collection, and a constraint that mixes the two is reported as unsatisfiable when it is
written. A constraint that uses none of the new fields behaves byte for byte as before, which
a regression block in `tests/unit/test_collection_rules.py` holds.

**One failing element rejects the argument.** The alternative — drop the offending elements
and pass the rest — is a repair, and CLAUDE.md §1 forbids the nearest thing to it, the clamp.
It is also unsafe in a way a clamp is not: a list is as often an exclusion list as an
inclusion list, and removing an entry from `exclude_regions` *widens* what the callable does.
Reject-and-refill hands the callable either the caller's own list, every element permitted,
or the default the grant wrote down, never a third list neither proposed.

**Details that are choices.** `each` accepts list, tuple, set and frozenset and nothing else:
a mapping has no single reading of "each element", and an iterator would be consumed before
the callable received it. An empty collection passes `each`; pair it with `min_items`.
`None` is not a collection, so `regions: list[str] | None = None` under `each` with no grant
default is refused as `SignatureDefaultRejected` — the default answers to the rule like any
other. Nesting stops at three levels, reported at the write and failed closed at the check.
The counts are strict integers, so `true` and `"3"` in a reviewed ceiling are errors.

**Found at integration.** The two places that hide a sensitive argument's rules — the audit
trail's masking of described constraints and the refusal body's redaction of what is allowed —
read one level deep. With `each`, a sensitive list argument's permitted members would have
been written to the log and shown in a refusal. Both now descend into `each`. The workstream's
own tests pinned the gap as expected failures before it was fixed, which is how it was seen.

**Left alone.** `inconsistencies()` does not report a `pattern` beside a numeric bound, which
nothing satisfies. It predates this change; reporting it would refuse grants that are
accepted today, so it is a candidate with its own changelog line and not a ride-along.

## ADR-053 — A decision can be explained without being made, and policies tested in a line per claim
**Decision.** `Governor.explain` returns an `Explanation` of what `plan` would do, and
`sentrykit.testing` wraps it for a host's own test suite.

**The problem it answers.** "Why was this refused, and what may this principal pass?" had two
answers, both bad: turn `verbosity` to `debug` in production and read a response, or write a
test harness around `plan`, catching seven exception types. The first leaks policy to callers
and the second is why hosts did not test their policies.

**One pipeline, with a notebook.** `plan` now delegates to a private `_decide`, the same body
with one extra parameter: somewhere to write down what it resolved as it went. `plan` passes
none. `explain` passes one, catches the refusal, and builds the explanation from the notes —
so an explanation cannot disagree with a decision about what happened, because it is the
decision. It runs in a copied context with a throwaway recorder, writes no audit record and
never calls the callable. A `ConfigurationError` still raises: a misconfiguration is not a
decision, and reporting it as "refused" would hide it.

**What it shows, and to whom.** Policies, rules and the effective constraint set, at any
`verbosity`. That is the point of it and the reason it must never be returned to a caller;
the docstring says so. Sensitive values are redacted always, not under `redaction`: this
object ends up in terminals and CI logs. For a sensitive argument every described rule
outside a short list of shape-only rules is hidden, so a rule added later is hidden by
default rather than shown by default.

**`sentrykit.testing`.** `as_principal`, `explain`, `assert_allowed`, `assert_refused`,
`assert_narrowed`, `assert_not_narrowed`, `recorded`. Plain functions and context managers:
the core depends on no test framework, and a subprocess test holds that importing the module
imports none. A failing assertion prints the explanation. `assert_narrowed(to=...)` on a
sensitive argument is refused, because answering it would mean holding the raw value.

**Found by this work, in released code.** Two defects, fixed on their own branch
(`fix/masking-on-refusal`) so they can ship without the features: a permit's masking
obligation was ignored when the call was refused after the gate, and a narrowed call's
envelope quoted a sensitive argument's pattern. Both are in CHANGELOG under Security.

**Reported and left.** A gate-denied `plan(record=False)` probe is still counted by an
ambient envelope recorder. It affects a count nobody reads on that path; noted, not fixed.

## ADR-054 — Five more pack patterns, chosen by evidence, and starters for what a pack cannot know
**What was asked.** Expand the pack, after finding out which patterns are wanted now. The
candidates on the table were tenant isolation, channel restriction, suspended principal,
maintenance mode, an admin starter and argument-ceiling examples.

**What the research said** (sources read 2026-12-19; summary in the validation plan). Tenant
isolation is the first authorization requirement after role and ownership in ASVS 5.0 and in
every vendor's multi-tenant guidance. Step-up and authentication recency have a standard of
their own (RFC 9470) and two ASVS requirements. For agents, the OWASP agentic list asks for
human approval of destructive actions and per-tool least privilege, and the MCP
specification lets a tool call come back asking for input and be retried — which is an
approval flow. Disabled accounts appear in ASVS and as "block lists" in relationship
systems. **Nothing reliable was found for maintenance or read-only mode**, so it is not
shipped; a pattern nobody asked for is a pattern somebody has to maintain.

**Shipped.** `tenant-isolation`, `suspension`, `step-up`, `approval`, `channel`. Each is a
`forbid`, adopted by an attribute, written as "unless the whole condition that makes it safe
holds" so that a missing attribute or context key refuses. They are numbered after the
existing files, so existing policies keep their positional ids.

**Choices inside them.**
- A flag is tested as `!(x == false)`, not `x == true`. The admin CLI stores
  `--attribute suspended=true` as the *string* `"true"`, and a suspension that only works when
  the attribute has exactly the right type is one that silently does not apply.
- `step-up` guards its subtraction with `auth_time >= 0 && auth_time <= now`, so it cannot
  overflow; an erroring forbid is skipped by Cedar, and one that can be made to error by a
  context value is one a caller can switch off.
- `approval` allows the approver to be the principal — a user confirming their own agent's
  action. Four-eyes is the separation-of-duties pattern, which already exists.
- `suspended-delegator-forbidden` reads the delegator's entity. Only the acting principal is
  materialized per request, so it takes effect where the delegator is a stable entity in the
  graph. An unknown delegator is not refused: refusing would break the pattern's inertness
  for every deployment that does not use it.

**What a pattern cannot guard.** A mistyped attribute (`max_auth_age: "300"`) makes the forbid
error. Under the default fail mode that is a refusal; under `fail_mode="open"` an erroring
forbid beside a clean permit lets the call through (ADR-041). The pattern sections say so.

**Starters, and why ceilings are not a pattern.** The side session called the absence of any
`@constraints` ceiling in the pack its most important gap, and it is right about the gap. But
a ceiling names an application's own argument names and is static text; it cannot be driven
by an attribute, and a shipped ceiling on `limit` would narrow existing deployments that
load `pack://`. So ceilings ship as a *starter*: a complete, commented Cedar file to copy
into a reviewed policy directory. The admin permits ship the same way, which keeps ADR-024's
decision that the pack itself permits no admin action. Starters carry a suffix outside the
`*.cedar` glob and placeholder names that permit nobody if left unedited.

**For existing users.** The pack's text and `policy_set_hash` change. No decision changes,
since every new policy reads something that did not exist. The schema gains `Tenant`.

**Seen and left.** `cli._report_refusal` says "no policy permitted this action" when a forbid
refused. The break-glass example in the docs establishes `channel="web"`, a label no shipped
boundary sends (they send `http`, `agent`, `internal`, `cli`); harmless there, and worth
aligning when that page is next touched.

## ADR-055 — Settings are read without a settings library; the import is what a cold start pays
**Measured first** (this machine, 2026-12-19, median of three). `import sentrykit` took about
450 ms in a core-only environment and about 1.4 s in the full one. The figure of 825 ms that
prompted this was taken in the full environment and is mostly not this package: about 840 ms
there is `logfire`, a dependency of `pydantic-ai`, loading itself as a pydantic plugin at the
first model definition. `PYDANTIC_DISABLE_PLUGINS` is pydantic's documented switch for that.

**What was this package's.** `pydantic-settings` was imported for one class and brought in
every provider module it ships. Replacing it with a reader of about twenty lines took the
core import to about 375 ms. The rest is pydantic and the building of this package's own
models, which a first request needs anyway.

**Lazy imports were not done.** Deferring this package's submodules — by a module-level
`__getattr__`, or by `__lazy_modules__` on Python 3.15 — moves the cost from the import to
the first decision. A cold start pays for both, so the number a serverless user feels does
not change, and the public namespace would gain a mechanism that type checkers, the built-in
policy-source registration and entry-point shadowing all have to be re-proved against. The
measurement is the argument; if a use appears that imports the package and never decides,
this can be revisited.

**The reader keeps the contract.** The behaviour a deployment configured by environment
variables relies on was written as tests against the old implementation, and they pass on
both: case-insensitive names, the usual spellings of a flag and nothing else, exact matching
of a choice, explicit values (including `None`) over the environment, unknown prefixed
variables ignored, the key absent from every rendering. One test starts a fresh interpreter
and asserts the library is not imported, so a later change that brings it back fails.

**The dependency** is removed from the manifests in a separate commit, so that this change can
be evaluated, or dropped, on its own.

## ADR-056 — A host chooses what the trail carries, and the trail admits what it left out
**What was asked.** The maintainer's framing: like a logger, say whose records are written
and whose are skipped, and how much each carries — minimal, off, detailed — because a
developer who has tested an action knows what it does and does not need a record of every
success, and volume and record size are what a remote sink pays for.

**The tension.** CLAUDE.md §1 lists "one record per decision" among what the product is. A
setting that drops records is the kind of thing an audit product should be suspicious of. The
resolution is that the default does not move, the choice is written down by the host per
action, and the log never looks more complete than it is.

**Decided.**
- `audit_scope`: `all` (default), `exceptions`, `none`. `exceptions` leaves out exactly one
  kind of decision: allowed, nothing rejected, no engine error, no obligation. An obligation
  is a reviewed policy saying somebody cares about this decision, so it is written. `none`
  leaves out every decision for the action, refusals included. The side session argued
  refusals should not be skippable at all; the maintainer asked for "off" by name. `none`
  exists, is per action in practice, and is admitted in the count like everything else.
- `audit_detail`: `full` (default), `compact`. Compact keeps the principal's uid and drops the
  snapshot, the proposal and the provenance; the record carries `detail="compact"`.
- Admin mutations are never subject to either.
- **The skip happens in the trail, before chaining.** A sink that dropped a record it had
  been handed would leave a hole in the sequence and verification would rightly call it
  tampering. A decision left out took no place in the chain.
- **The trail admits it.** Skipped decisions are counted and the count rides on the next
  record written, as `skipped_since_last_write`, inside the hash — the mechanism ADR-034 uses
  for records a sink refused. The audit report sums it and calls it configuration, not loss.
- **Compatibility.** Both new record fields are absent from every rendering at their default,
  not only from the hashed payload, so a default-settings log is byte for byte what it was:
  measured as the same 6844 bytes and digest written by the released code and by this tree.
  An older install can still read such a log.

**What the host is choosing with it, stated in the docs.** A decision left out never reaches
the sink. Under `exceptions` or `none` those calls proceed while the sink is down, or while a
masking key is missing, where `all` would refuse them. A count no record has carried when the
process exits is lost; each process counts its own.

**Refusals before a decision (carried since Phase 1 as F18).** `audit_unauthenticated`, off by
default. When on, a call refused for having no principal writes one record: outcome
`unauthenticated`, principal `Unauthenticated::"anonymous"`, the action and resource the
application declared, and nothing the caller sent — no arguments, no environment — so an
anonymous caller cannot choose a record's size. A resolver-derived resource is recorded as
empty; running the application's resolver on unvouched input is not something an audit path
should do. It is opt-in because it still lets anyone who can reach a protected callable grow
an append-only log, and rate-limiting that is a separate piece of work. A boundary now marks
its channel when it finds no principal, so such a record says `http` or `agent` and not
`internal`.

**Not done.** Completion records (did an allowed call then run or raise). Rate limiting of
unauthenticated records. A refusal for an unknown `_as` id.

## ADR-057 — SQLite backends: the database orders the chain
**Decision.** `sqlite://` is a registered audit sink and grant store, built on the standard
library and nothing else.

**Why, when JSONL already takes several writers.** ADR-043 made one JSONL file shareable with
an operating-system lock beside it. That works, and it is coordination bolted onto a file
format that has none. The model every durable backend after this one will use is different:
*the backend orders the chain*. The tail is read and the next record appended inside one
transaction, so there is one chain however many processes write, and a second writer that
ignores the protocol is refused by the primary key on the sequence. SQLite is that model with
no new dependency, a practical backend for a multi-worker service on one host, and the
reference a networked backend would be written against (ADR-058).

**The sink.** `exclusive()` is `BEGIN IMMEDIATE` and a read of the last row; `write()` is the
insert and the commit. The commit is in `write`, not at the end of the exclusive block,
because the sink contract says a record is durable when `write` returns and a fan-out's error
policy is wrapped around that call. `synchronous=FULL` by default: an acknowledged audit
record survives a power cut, at the cost of a disk sync per record; `normal` is available and
says what it gives up. Write-ahead logging where the filesystem allows it. One connection per
object behind a lock, which is a fair queue for the threads of one process; SQLite's file
lock with a busy timeout orders processes. The stored row holds the exact bytes the hash was
computed over, plus indexed copies of what a window filters on.

**Append-only, stated for what it is worth.** Two triggers abort `UPDATE` and `DELETE` on the
audit table. That stops this library and a stray statement from rewriting history. Anyone who
can write the file can drop a trigger; the hash chain is what detects that, and — as with
every log that carries its own chain — records removed from the end leave nothing to notice.
The tests assert the detected cases and the undetected one side by side, as the JSONL tests
do.

**The grant store.** It builds on the in-memory store, as the JSON-file store does, so
materialization, expiry and the check a grant passes at the write are one piece of code and
the three stores cannot disagree. What changes is the write: every mutation is one
transaction, so two processes granting at once both land. Reads stay in memory, and a counter
advanced by a trigger says whether they are current — one single-row read per decision when
nothing changed. That counter is the "cheap freshness check" ADR-058 asks a remote grant
store for, in miniature.

**Limits, in the module's own docstring.** A local file: the locking is the operating
system's and is not reliable on a network filesystem. A connection does not cross a `fork`.
In write-ahead mode the database is three files and is copied with SQLite's backup command.

**How it was finished.** The workstream was interrupted by a machine restart before it
reported. Its tests were complete and passing; the main session reviewed the module, ran the
concurrency tests five times in succession (184 passed each time), registered the entry
points and updated the two tests that pin the list of shipped backends.

## ADR-058 — Stores for stateless, concurrent instances: a design, not yet a decision
**Status: proposed.** Nothing here is built. It records what a backend for serverless
deployment has to answer, what was verified on 2026-12-19 against the providers' own
documentation, and the choices that are the maintainer's.

**Why this is now a real shape.** Serverless is mainstream beside containers, and the
2026-07-28 revision of the MCP specification removed sessions, which makes a stateless tool
server on a function runtime a supported deployment rather than a workaround. The decision
path already fits it: reviewed `.cedar` text ships in the deployment package (`file://`) or
comes from `pack://`, and a decision takes about a tenth of a millisecond. The stores do not.
`json://` and `jsonl://` write to local disk, which on a function runtime is per-instance and
ephemeral, and `sqlite://` (ADR-057) is one host's file.

**The chain is the hard part.** A hash chain needs one tail and a function runtime has many
writers that share nothing. The operating-system lock of ADR-043 is local to one machine.
Three answers exist, and they are different products:

1. *The backend orders the chain.* Read the tail and append inside one conditional write.
   This is what `sqlite://` does with a transaction, and it maps onto a DynamoDB conditional
   put on the sequence number (idempotent; the documentation says atomic counters are not
   and should not be used where miscounting matters) or an S3 `PutObject` with
   `If-None-Match` on a key derived from the sequence (available since August 2024). One
   chain, verifiable as a whole log, at the cost of a retry loop under contention and a
   round trip on the request path.
2. *One chain per instance.* No coordination, no contention. Verification is per stream, and
   nothing in any one stream says another stream existed — so an entire instance's records
   can be removed undetectably unless streams are registered somewhere with ordering.
3. *Lean on the storage.* S3 Object Lock in compliance mode refuses overwrite and delete,
   root included. The chain then guards order and content while the storage guards
   existence, which is the one thing a chain cannot guard at its tail.

The recommendation is (1) for the chain with (3) available beneath it, and to say plainly
that (2) is weaker and why.

**Facts that constrain the design** (each read from the provider's documentation):
S3 has no append outside Express One Zone directory buckets, so one object per record is one
request per decision and millions of small objects; batching needs something durable in
front of it, because buffering in the process loses records when the runtime freezes the
instance after the response. Lambda has no post-response phase; an extension can hold the
environment for a flush. CloudWatch `PutLogEvents` has not required a sequence token since
January 2023 and accepts parallel writers, so it cannot arbitrate a chain head, and a log
group is not immutable. QLDB no longer exists.

**What has to be decided, and by whom.**
- *Which backend first.* DynamoDB (grants and the chain head) with S3 for the records is the
  AWS-native reading; Postgres covers every platform with one backend and gives real
  transactions. The maintainer's stated picture is FastAPI on Lambda with S3.
- *Where it lives.* A backend that imports a cloud SDK cannot be a core dependency. Either an
  extra (`sentrykit[aws]`) with the module under `stores/`, or a separate distribution that
  registers the same entry points. Hard rule 3 makes the second indistinguishable to the
  core; the first is easier to keep in step with the Protocols.
- *Whether a sink may declare its write best-effort.* Writing a JSON line to standard output
  is nearly free on a function runtime and "succeeds" whether or not the line ever arrives.
  Today every sink looks equally strict. A sink attribute stating its delivery guarantee
  would let the trail, the documentation and a setting refuse to pair a best-effort sink
  with a deployment that says it fails closed on audit.
- *Grant staleness.* `get_principal` runs on every request. A remote store needs a cache, and
  any cache delays a revocation by its lifetime on every warm instance. The default should
  be no cache, with an explicit, documented lifetime as the opt-in, and a cheap freshness
  check where the backend offers one.
- *A remote policy source.* Possible through the `PolicySource` Protocol, and it means
  whoever can write the bucket can change reviewed logic without review. The documentation
  for it would have to require a single writer (the release pipeline) and versioning.

**What is cheap to do before any of that**, and independent of the backend: document that
`install()` belongs at module level so it runs once per cold start; document that a `/tmp`
cache buys nothing over memory; state the cold-start cost and that it is the import
(ADR-055); and give the JSONL sink a rotation story, since segment-by-segment verification
is what an object-store sink needs as well.

**Amended 2026-12-20 (ADR-064).** The backend lives outside the core; that much of
*where it lives* is settled, and the choice between an extra and a separate distribution
is not. The maintainer's picture has widened from FastAPI on Lambda with S3 to long-lived
servers and function runtimes on AWS, Azure and GCP, with object storage acceptable for
audit and grants. Production is expected to record fewer decisions than development
(`audit_scope` `"exceptions"`, with per-action overrides for what must always be
recorded), which lowers the contention answer (1) pays for one chain. A counter store for
this shape is sample code under `examples/`, not a shipped backend. The remaining choices
are settled in the research step of Phase 6 (`implementation.md`).

## ADR-059 — `policy validate --app`: ceilings are read against the callables they name
**Decision.** `sentrykit policy validate DIR --app MODULE[:FACTORY]` imports the application
and fails when an argument ceiling names an argument no protected callable accepts.

**The gap it closes.** A ceiling is `@constraints("{...}")` on a permit: argument names in a
policy file, which knows nothing about signatures. `{"limt": {"maximum": 100}}` loaded,
type-checked and bounded nothing, and the user guide said so in as many words — "read them
against the callable". A bound a reviewer believes in and nothing enforces is the failure this
library exists to prevent, so it should not depend on somebody reading carefully.

**How the application is found: by importing it.** `@protect` now records each callable it
wraps in a process-wide weak registry (`sentrykit.decorator.protected_callables()`).
Importing an application is what runs its decorators, so "import it, then ask" finds every
protected callable in a FastAPI app, a Flask app, an MCP server or a plain module, and the
command line needs to know none of them — it stays core, with no framework import. The
alternative, walking `app.routes` or a tool manifest, is one adapter per framework and misses
whatever is protected outside a route. The registry is weak so that decorating in a loop, or
inside a function, does not grow it. A `:factory` suffix calls a plain function with no
arguments, because the application-factory pattern registers views only when the application
is built; anything that is not a plain function (an ASGI app is callable too) is left alone.

**Which callables a ceiling is compared with.** The head of the declaring policy, read from
Cedar's JSON rendering (`ActionScope` on `PolicyAnnotation`): `action == A` is exact; no
action named is every callable. `action in A` is the hard one. Cedar renders `in [A]` and
`in A` identically, and either reaches whatever the entity graph makes a member of `A` —
which a policy directory does not state and a validator run in CI cannot know. So the rule
is that **an error is only what is certain**: under `in`, a name is an error when the
callables protected as a named action lack it *and no other callable has it either*; a name
only some other callable has, or a name nobody has under an action nothing is protected as,
is a warning. A gate that fails on a correct policy set gets turned off, and then it catches
nothing.

**What fails the command and what does not.** Fails: an unbound ceiling argument; a module
that does not import; nothing protected in what was imported (a mistyped module name must
not pass). Warns: a ceiling for an action the application does not protect — one policy
directory serves two applications in this repository's own examples. A parameter marked
`Injected` is an error with its own wording: it exists, no caller proposes it, and no rule
sees it.

**Not done.** Per-principal constraints are grant data in a store and are not read; the
grant-time check validates that a constraint is satisfiable, not that its name is real. The
engine already logs a *required* constraint naming a parameter that does not exist, at the
call. Comparing a rule's type with the parameter's annotation is not attempted.

## ADR-060 — The trail can say how an allowed call ended, and an anonymous caller cannot fill it
**Decision.** Two opt-in settings, both per action. `audit_completion` (`off` | `failures` |
`all`) writes a second record once an allowed call has run. `audit_unauthenticated_limit`
caps, per action and per minute, the records `audit_unauthenticated` writes.

**Completion records.** A decision record says a call was allowed; whether it then ran to the
end or raised was nowhere, and "allowed" read as "happened" is the mistake an incident review
makes. The record is `kind="completion"`, shares the decision's `invocation_id`, and holds
the principal's uid, the action, the resource, the callable, `completed` or `raised`, the
exception's qualified type and how long the callable ran. It never holds the exception's
message, the arguments or the result: a message can quote an argument, and hard rule 6 says
nothing unmasked reaches the append-only write. The trail is handed the exception *object*
and reads its type, so no caller of the method can pass a message in.

**A completion write can never change what the caller gets.** It is the one write that
happens after the side effect. Raising `AuditUnavailable` there would turn a call that ran
into an error, and a caller who sees an error retries. So a refused completion write is
counted in `dropped_since_last_write` and logged, and the result or the callable's own
exception — `BaseException` included, re-raised as the same object — goes back untouched.
This is the opposite of the decision record, which fails closed *because* it is written
before anything has happened.

**Independent of `audit_scope`.** Scope thins decision records; completion is a separate
question. `exceptions` + `failures` is a log of refusals and failed calls, which is the
cheapest trail that still answers "what went wrong". The audit report counts a completion
once, apart from decisions, so a completed call is not shown as two.

**"Completed" means the callable returned.** A generator, an awaitable or a stream handed
back by a synchronous callable has been returned, not consumed. Saying more would mean
wrapping what the callable returns, and the wrapper would then be the thing the framework
streams.

**The limit.** `audit_unauthenticated` (ADR-056) was shipped opt-in *because* an anonymous
caller could make the log grow. The limit is a sliding sixty-second window per action; what
it keeps out is counted and carried, inside the hash, on the next record of any kind as
`limited_since_last_write` — the contract `skipped_since_last_write` already has, with its
own field because "a host chose to record less" and "a flood was kept out" are different
things to an auditor. The default is no limit, so turning the setting on behaves as it did.
The limiter is per process: N workers allow N times the limit, and the documentation says so
instead of pretending to a global bound that would need shared state.

**Found while building it.** A gate-denied `plan(record=False)` probe published a deny
envelope and was counted by an ambient `EnvelopeRecorder` as a decision about a call nobody
made (the same class of defect as ADR-044). A probe now publishes nothing. `Plan.probe` is
how `invoke` knows not to write a completion for one.

**Compatibility.** All three new record fields and the new kind follow the `payload()` rule:
absent when unset, so a log written with nothing chosen is key for key what it was, and
existing logs verify. A log that *does* hold them cannot be read by an older install
(`extra="forbid"`), so readers upgrade before writers.

## ADR-061 — Constraint grants are read against the application too, and a store may list what it holds
**Decision.** `sentrykit policy validate DIR --app MODULE --grants DSN` compares every active
`constraint` grant in a store with the callables the application protects, by the rule
ADR-059 set for ceilings. Listing is an optional store capability, `SupportsGrantListing`.

**Why.** ADR-059 closed the misspelled-argument gap for ceilings and said in its last
paragraph that grants were not read. A constraint grant on `limt` is the same failure in the
other place a constraint lives: stored, satisfiable, and bounding nothing.

**The rule is ADR-059's, not a second one.** A specific action is compared with the callables
protected as that action: some exist and none accepts the name is an error; none is protected
as it is a warning, because one store serves more than one application. `*` is an error only
when no protected callable anywhere accepts the name. An `Injected` parameter is an error
with the ceilings' wording. Which callables a grant's action reaches is asked of
`Principal.constraints_for` on a probe principal, so the command cannot disagree with the
engine about what a spelling of an action matches.

**A finding never prints the constraint.** It names the principal, the grant id (so it can be
revoked), the action and the argument. An allow-set enumerates the values it fences off, and
this report goes to build logs. For the same reason the header prints the store's name and
not its DSN.

**Listing is optional.** `GrantStore` is a Protocol third parties implement; adding a
required method would break every one of them for a validator's benefit. The four shipped
stores implement `all_grants`. A store that cannot list is an error from `--grants`, never a
pass, and a composite with one member that cannot list raises instead of returning part of
the answer.

**Not done: refusing the name at the write.** A store knows nothing about signatures, and the
admin command creates roles, parents and attributes — never constraints, which are written
by a host's own code through the store. So there is no write the command line could check.
The validator reads the store as it is at that moment; it has to run again after
provisioning.

**Also closed.** `inconsistencies()` did not flag a `pattern` beside a numeric bound, though
a pattern accepts only text and a bound only numbers. It does now, at the grant and — because
a ceiling is parsed by the same code — when a policy file is loaded. That is visible on
upgrade: such a ceiling used to load and reject every value at call time, and now fails at
wiring, which is where capability 4 says it should fail. And a value whose type is
registered as `numbers.Real` without an ordering made `check` raise; it is now refused as
not comparable, as the method's contract says.

## ADR-062 — The JSONL log rotates into segments, and the chain does not notice
**Decision.** `jsonl://path?rotate=64MB` (or a bare byte count, or `rotate=daily`) closes the
active file as a segment named for the sequence range it holds and keeps writing at the same
path. One chain runs across the segments. Off unless asked for.

**Why now.** ADR-058 listed it as the one piece of the stateless-backend question that is
independent of any backend: a log written for years should not be one file, and
segment-by-segment verification is what an object-store sink will need as well.

**A rotation is one rename under the lock that already orders the writers** (ADR-043), made
immediately before the write that would cross the threshold. There is no second step to crash
between: the write that follows creates the new active file, and a sink that finds the
active file missing, empty or holding only a torn fragment takes the tail from the newest
segment. Starting again from genesis there would be a second chain, which is the failure
rotation must not introduce.

**The name carries the order** — `audit.0000000000-0000001523.jsonl` — and `verify()` holds
each segment to its name, because the name is what a reader orders files by. A removed middle
segment, a renamed one and an edit inside an old one all fail verification.

**Daily rotation reads the records' own timestamps, not a clock.** Every writer and every
restart then agrees on where the day turned without sharing anything, and a segment holds
the records stamped on one day. The brief asked for an injected clock; the records' own
stamps are the better source because they are already the shared state.

**Windows decides the handle policy.** A file any handle has open cannot be renamed, so a
rotating sink opens the active file under the lock for each write and closes it before the
lock is released. A sink *without* `rotate` keeps the one handle it always kept — the
measured reason for that handle (ADR-043) is unchanged — and so, on Windows, can postpone
another sink's rotation. A rotation that cannot be made is postponed with a warning and the
record is written anyway: a record is never refused over housekeeping.

**Following another writer.** The tail re-read compared sizes. After a rotation the new
active file can reach exactly the size the stale sink remembered, so it now compares file
identity as well.

**Retention.** Deleting the oldest segments is legitimate and makes whole-log verification
fail, by design: whole means from the first record ever written. What remains verifies as a
window. `sink.anchor()` returns the sequence and `prev_hash` of the oldest surviving record,
which is what an operator keeps to show later that the cut was retention: it must equal the
last hash of what was deleted.

**Segments are found by name whether or not the reader's DSN says `rotate`**, so a report
run with a plain DSN sees the whole log and a worker restarted without the option does not
fork the chain. None is ever *created* without it.

**Not verified on POSIX**: the directory `fsync` after a rename, and a rename succeeding
under another sink's open handle. CI runs the tests there.

**With it, a deployment page.** `docs/deployment.md` says which shipped backend fits which
shape, that the decision path fits a function runtime as it is and the shipped stores do
not, and what a host-supplied store and sink have to get right. It announces no backend.

## ADR-063 — A permit can state a budget, and a counter store keeps the count
**Decision.** `@budget("{...}")` on a permit states how much of an action may be spent in a
window — `limit`, `per`, an optional `of` (sum this argument; absent, count calls) and
`scope` (`principal`, or `everyone` for one shared budget). The engine meters it against a
`CounterStore`, a fifth plugin kind. A call a budget has no room for is refused with
`BudgetExceeded`.

**Why it belongs here.** Cedar answers one request and keeps nothing between requests, so no
policy can say "five hundred a day". AWS's gateway needed a Cedar superset for exactly this.
The MCP specification says a server MUST rate-limit tool calls, and OWASP's agentic list
names budgets beside argument validation. And it is the product's own clause carried one
step further: what the policy decides includes the arguments, and `of` sums the *decided*
argument — after narrowing and default injection — which nothing in front of the
application can see. A rate limiter at the edge counts requests; this counts what the call
was allowed to carry.

**Declared where a ceiling is declared, for the same reason** (ADR-028): reviewed text states
it, version control reviews it, and it can only narrow. Every determining permit's budget is
charged and all must have room, in one all-or-nothing charge, so a second permit never buys
room the first did not leave. Per-principal budgets as grant *data* are not built; the
annotation covers "anybody this permit matches" and `scope` covers whether they share.

**Counted last, charged before the record.** After the gate and after the arguments are
decided and validated, so a call another rule refuses spends nothing and what is summed is
what will run. Before the audit record is built, because the other order writes "allowed"
for a call a budget then refuses. If the audit write then fails closed the budget stays
spent; a callable that raises has spent its share. There is no refund path: a refund is a
second write that can fail, it reopens a race the atomic charge closed, and over-counting is
the safe way to be wrong. This is pre-action authorization throughout.

**The key is the declared `@id`**, required on a policy that declares a budget. A positional
id moves when a file is edited, and the count would move or reset with it. In a union the id
is namespaced by its source, so renaming a source moves its counts — the price of letting
two sources each have a `refunds-daily`. Two budgets under one id are refused when the
governor is built, not at parse, because a composite namespaces ids after parsing.

**No counter store, no load.** A bundle that declares a budget and a governor with no
counter store is a `ConfigurationError`. An in-memory default would be the `limt` failure
again in a new place: four workers, four budgets, and a reviewer who believes there is one.

**An amount that cannot be counted refuses the call** (`ArgumentRejected`): not a number, a
bool, NaN, infinite, negative, absent, or too fine or too large to sum exactly. A negative
amount must never add room. Arithmetic is decimal end to end, bounded to eighteen places and
thirty-one digits so a sum is exact in every backend.

**Fixed windows aligned to the epoch.** Every worker computes the same window with nothing
to coordinate, which is what lets the store be a dumb counter. The price is twice the limit
across a boundary, and the documentation says so and says to declare half where the limit
is a hard ceiling.

**A probe reads and does not charge**, and is refused with `BudgetExceeded` if the call would
not fit — which is what lets `assert_refused` and `explain` answer truthfully. A tool whose
budget is spent stays in the manifest: a spent budget is not a missing entitlement, and
hiding the tool would make the model stop knowing it exists a minute before it works again.

**Failure.** A counter store that raises is an engine failure beside a permit, so `fail_mode`
arbitrates it (ADR-041): closed refuses; open proceeds, logged, with each budget on the
record as `not-charged`. The exception's type is recorded and its message is not — the
message is the store's to word and may quote what it was asked to count. Separately, a
*policy evaluation* failure is refused under either mode when the bundle declares any
budget, by the precedent ceilings set: the engine cannot say which budgets apply, and the
call would go through on another permit with nothing counted.

**What the caller learns.** When to come back (`retry_after_seconds`; 429 with `Retry-After`
on the web) and nothing about usage, which for a shared budget is other callers' activity.
The limit appears from `verbose`, the policy id at `debug`, as other refusals disclose. The
audit record holds the usage, in a `budgets` field that follows the `payload()` rule
(absent when empty). Where `of` is a sensitive argument the charged amount *and* the running
usage are masked: a running sum of amounts is the amounts.

**The store.** `charge(charges, now)` and `usage(charges)`. The engine does the policy and
the arithmetic and hands the store finished lines, so a backend is a counter with one
obligation, atomicity. `memory://` (one process, and it says so) and `sqlite://` (one
`BEGIN IMMEDIATE` per charge; several workers on one host). Exactly one store, never a
composite: all-or-nothing cannot be promised across two.

**Not done.** A per-principal budget as grant data. A sliding window. A refund. A counter
store for instances that share no disk — the same open question as ADR-058, and the
Protocol is what a host implements meanwhile. The admin commands load the service's policy
set, so they take `--counters` where it declares a budget.

**Amended by ADR-064.** The four items under *Not done* are not planned in this
repository. Budgets stay as shipped; a host that needs a counter store every instance
reaches implements `CounterStore`.

## ADR-064 — The core ships Protocols and in-process backends; state is an optional layer
**Decision.** Three rules about where a thing goes.

1. *The core ships the Protocol, the machinery that uses it, and in-process reference
   backends* — memory, local files, SQLite. Nothing in the core opens a network connection
   to a service.
2. *A backend that needs a network service or a cloud SDK lives outside the core*: behind an
   extra or in a separate distribution, registered through the same entry points (hard rule
   3), so the core cannot tell it from a built-in.
3. *A capability that needs state kept between requests is an optional layer.* It is off
   unless a deployment declares it, it costs nothing when off, and it does not grow in the
   core beyond what is already shipped. A host that needs more supplies the backend.

**Why.** The product is one decision about one call: the gate, and the arguments. Everything
in that sentence is answered from what is in front of the engine — the request, the entity
graph, the principal's grants. Budgets (ADR-063) are the one capability that is not: they
need a count that survives the request, and that single need brought a fifth plugin kind, a
new failure mode (`CounterUnavailable`), a wiring check when the governor is built and five
of the top-level names. The follow-ups it invites — per-principal budgets, sliding windows, a
refund path, a counter store per platform — each make sense alone and together would be a
second product inside the first.

The maintainer's judgement, recorded 2026-12-20: such features are edge use cases; trying to
address each of them loses the core; let the host handle them with a store of its own, and
let sentrykit provide the machinery and the backbone. This ADR is that judgement written as
a rule, with the two places it needs qualifying.

Backends are also where the cost multiplies. The stated target is both long-lived servers
(containers) and function runtimes, on AWS, Azure and GCP. Four plugin kinds across three
platforms is twelve backends, each importing a provider's SDK; none of that can be a core
dependency (hard rule 2 is about frameworks, and the same reasoning holds for cloud SDKs).

**What it means for budgets.** They stay exactly as shipped. `@budget`, the metering in the
engine, `BudgetExceeded` and the `CounterStore` Protocol are public API in 0.3.0 and 0.3.1,
and a deployment that declares no budget runs none of it. What changes is the reading of
ADR-063's *Not done* list: a per-principal budget as grant data, a sliding window, a refund
and a counter store for instances that share no disk are **not planned in this repository**.
A host that needs one of the last implements `CounterStore`; the first three would need a
new decision that says why this rule should bend.

**A worked example is not a shipped backend.** Decided 2026-12-20: a remote counter store
may be provided as sample code under `examples/` — DynamoDB first — and not under `src/`.
It travels in the source distribution and not in the wheel, registers nothing through an
entry point, carries no compatibility promise, and its SDK is a dependency of the examples'
environment only. Its job is to show a host what one atomic all-or-nothing charge looks like
on a real service, and to be the first third-party-shaped backend run through the
conformance kit described below. The built-in counter stores remain `memory://` and
`sqlite://`.

**Where the rule does not reach: grants and audit.** Rule 3 is about optional capabilities,
and these two are not optional. Every decision reads a principal and writes a record. On a
runtime whose instances share no disk the built-in stores do not serve either (ADR-058), so
"the host supplies it" would mean that the maintainer's own main deployment shape needs
custom code before sentrykit runs at all. One reference remote backend for grants and audit
is therefore still owed. Rule 2 says where it goes — outside the core — and ADR-058's open
choices (which backend first, an extra or a separate distribution, how the chain is
ordered) remain open. A counter store is different in kind: nothing needs it until a policy
declares a budget.

**What "the backbone" has to include.** A Protocol alone is not enough to make "bring your
own" an honest answer, because the hard part of a backend is not its shape but what it must
get right: one atomic all-or-nothing charge for a counter store, the tail of the chain for a
sink, the freshness of a revocation for a grant store. The tests that hold the built-in
backends to those obligations exist — the counter-store tests run the same assertions over
`memory://` and `sqlite://` — but they live under `tests/` and a host cannot import them.
Shipping them as a conformance kit under `sentrykit.testing`, so a third-party backend runs
what the built-ins run, is the piece this rule owes. It is not built.

**The test for a new proposal.** Three questions, in order. Is it decided from one request
and what is in front of the engine? Then it may be core. Does it need a network service or
a provider's SDK? Then it is an extra or a separate distribution. Does it need memory
between requests? Then it is an optional layer, and it needs a stated reason to be in the
core at all.

**Alternatives.**
- *Move budgets out into a separate distribution now.* Rejected: it is published API, the
  point where a budget is charged is inside the decision — after the arguments are decided,
  before the record is built — which no plugin reaches without a new hook in the engine, and
  the cost to a deployment that declares no budget is nil.
- *Ship remote counter stores for each platform.* Rejected: three SDKs maintained for a
  capability most deployments do not declare.
- *Leave the rule unwritten.* Rejected: the list of open items after 0.3.0 put a counter
  store, a budget model and the remote grant and audit backend side by side as if they were
  the same kind of work. They are not, and the next session would have had to rediscover
  that.

**Amends.** ADR-063 (*Not done* becomes *not planned here*) and ADR-058 (the remote backend
is confirmed as outside the core; its other choices are unchanged).

## ADR-065 — Grants and audit on object storage: one chain ordered by a conditional write
**Status: decided 2026-12-20; built in Phase 6.** This settles the choices ADR-058 left open,
for the first remote backend. The maintainer accepted the defaults below before work began;
what was verified against a provider's documentation that day is marked as such.

**Where it lives.** In this repository, behind an extra: `sentrykit[s3]`, which brings
`boto3`. The code is under `sentrykit.remote` — `objectstore` holds everything that is not
about one provider, written against five operations on a store of named objects (read one;
write one only if it is absent; write one only if it is unchanged; list names under a
prefix, optionally after a given name; list the prefixes one level below a prefix); `s3` is
the adapter that performs those five with `boto3`, and the only module that imports it. The
backends register under `s3` in the grant-store and audit-sink entry-point groups, so
`s3://bucket/prefix` is a DSN like any other and the core cannot tell it from a built-in
(hard rule 3). `sentrykit[all]` includes it.

`boto3` is imported when a store is built, not when the module is. So the module registers
in an environment without the extra, `available()` lists `s3` everywhere, and naming
`s3://` there is a `ConfigurationError` that says which extra to install. The framework
providers do it the other way — import at module level, and a sweep of the entry points
logs the failure — which would have put a traceback in front of every user who has no
`boto3` and never asked for it.

A separate distribution was the alternative. Rejected for now: the conformance kit and the
Protocols move with the backend in one commit and one release, and there is one maintainer.
ADR-064's rule is met by the extra: nothing imports `boto3` unless a store is built.

Splitting the provider out is what makes the widened target (ADR-058, amended) affordable.
Azure Blob Storage and Google Cloud Storage both offer the same two conditional writes
(verified: `If-None-Match: *` and `If-Match` on Put Blob; `ifGenerationMatch=0` and
`ifGenerationMatch=<n>`), so the hard part carries over. Listing after a given name was not
verified for either and is the operation an adapter author has to check first. Neither
adapter is built.

**The chain.** ADR-058's answer (1): the backend orders it. One object per record, named by
the record's sequence number, written with "only if absent" (`PutObject` with
`If-None-Match: *`; verified, and a refused write answers 412). Two instances that chained on
the same tail both try to write the same name, and the store lets exactly one of them. The
other is told so and has to chain again on the new tail.

That last step cannot be done by the sink, because a record arrives at `write` already
chained and its hash covers its predecessor. So the core gains one piece of machinery and
no dependency: a sink may raise `AuditConflict` from `write`, meaning *the position this
record was chained on is taken*; the trail then reads the sink's tail, chains the record
again and writes again — up to sixteen times, with a random pause of at most five
milliseconds before each, taken with the trail's lock held. Sixteen because the kit's
concurrent check lets one trail lose ten times running to another's ten records.
`AuditConflict` is an `AuditUnavailable`, so anything that does not know it — a third-party
caller, an older trail — reads it as a write that failed, which is the safe reading. A
conflict that a retry resolved is not a dropped record, and the counts a record carries
(dropped, skipped, limited) are those of the record that lands. This is the optimistic
counterpart of `exclusive()` (ADR-043): a file has a lock to hold, an object store has only
a write that can refuse.

*In a fan-out* the chain lives in the first sink, which is written first. Its
`AuditConflict` is passed on before any other member is touched, so the record is chained
again and every member receives the one that landed. Wrapped as a failure — which is what
the composite did with every exception until this phase — it refused a call the trail could
still record, and under `all-or-nothing` left the replicas holding a record the bucket never
took. A fan-out still offers `exclusive()`, so the trail looks for the tail before every
record: one more listing per record when the bucket is behind one.

Names are grouped a thousand to a prefix, both derived from the sequence number alone.
Finding the tail from nothing is three requests — list the prefixes, list the last one,
read the last record — for a log of up to a million records, and one more listing per
further million. A hint object holding the tail was considered and rejected: it doubles the
writes, and since it can be stale every reader has to look past it anyway. Listing is
strongly consistent on S3 (verified), which is what makes "look past it" safe without one.

*A write whose answer was lost.* A request can time out after the store accepted it, and
the retry is then refused as "already there". The sink reads what is there: the same bytes
are its own record, and the write succeeded. Without this a timeout would look like another
writer and the record would be chained a second time behind itself.

*What the chain still cannot guard* is the existence of its tail, and here that is the
storage's job (ADR-058's answer 3): S3 Object Lock in compliance mode refuses overwrite and
delete to every user, root included (verified; it needs versioning, also verified). It is
documented as the layer beneath, and not configured by the backend, with one caveat the
documentation has to carry: on a versioned bucket a delete leaves a marker, and "only if
absent" succeeds over a marker (verified), so the audit prefix also needs `s3:DeleteObject`
denied.

**Grants.** One object per principal, holding that principal's grants. A decision reads it
once per request, where the framework boundary resolves the caller. A grant or a revocation
is a read, a change and a write "only if unchanged" (`If-Match` on the object's ETag;
verified), repeated up to eight times if another writer got there first. Reads after a
successful write see it (verified), so a revocation is in force for the next request on
every instance.

*No cache by default.* ADR-058 named the trade and this takes the side it recommended: any
cache delays a revocation by its lifetime on every warm instance. `?cache=<seconds>` on the
DSN is the opt-in, and the documentation states what it costs in those words.

*A grant's id says where it is.* `revoke` receives an id and nothing else. An opaque id
would need a second object mapping ids to principals, written beside the first with no way
to make the two writes one. The id is therefore thirty-two hexadecimal digits, a dot and
the principal in base64url, and `revoke` reads one object. Anyone who decodes an id learns
whose grant it is; `SECURITY.md` says so.

The entity graph is one optional object, read when the governor is installed, as it is from
every store, so it is as fresh as the instance. It holds the nodes that were seeded and is
not derived from the grants, which would mean reading every principal's object at each
start.

**What it costs, to be stated in the documentation and not discovered.** A decision is
about a tenth of a millisecond; a round trip to an object store is a network request. An
instance that starts pays four: the entity graph and the tail. Every request pays one read
for the principal. A recorded decision pays one write *when this instance wrote the
previous record*, and four when another instance has written since — the refused write, a
read of what is there, a listing past it, the write — which with several instances
recording in turn is the usual case and not the unlucky one. Recording only exceptions in
production (`audit_scope="exceptions"`, with per-action overrides for what must always be
recorded — checked by running it) is what keeps that number small. The calls are blocking:
on a function runtime that is one request per instance and costs nothing extra, and on an
event loop it holds the loop for the length of the round trip. Reading a log back is one
request per record.

**One chain is one serialization point, and that is a limit.** Measured on 2026-12-21 with
`scripts/measure_audit_contention.py`: the provider-neutral code over the in-memory store, a
fixed delay on every operation and up to sixty-four trails in one process; the results were the same in round trips at delays of
15 ms and 50 ms where both were run. The log as a whole lands about one record per three
round trips however many instances write, because a writer that lost a position needs three
requests to try the next. A record is refused once it has lost seventeen positions to other
writers, which is the retry count showing through: a burst of sixteen at one moment all landed,
of twenty-four about seventeen did, of sixty-four fewer than half. At a steady, jittered
rate of one record per four round trips nothing was refused at any size tried; at one per
two, about 2%; at one per round trip from sixty-four instances, about 26%. Sixteen instances
offering three times what the log admits lost 1% with jittered arrivals and 5-6% when they
all started at the same moment: fewer records wait at once, but a writer that landed comes
back and lands ahead of one still waiting. A writer with no pause between records keeps winning, because it needs
one request where a loser needs three: eight such writers lost 3%. In every run the log held
exactly the records that were reported as landed and verified as one chain, so the failure
is the admitted one. The documentation states the magnitudes in words, names the script and
says it measures the algorithm, not S3; the figures stay here. (0.4.0 shipped the figures
themselves on the deployment page, against the rule on measured figures in shipped text;
corrected in the release after.) This is accepted for the release: the target is production recording
exceptions and named actions, which is far under the limit, and development recording
everything from few instances. Three things would move the limit and none is done: after a
conflict at N the sink has already read record N, so the next attempt could go to N+1
without the listing, two requests a round in place of three; a pause that grows with the
attempt in place of a flat five milliseconds; and the retry count as a setting, which is a
public-surface question. A deployment that must record every decision above this rate needs
a sink that is not one chain ordered by conditional writes — a queue in front of one writer,
or a database — and that is a different backend.

**A sink's delivery guarantee is not declared.** ADR-058 raised it for a sink that writes
to standard output and "succeeds" whether or not the line arrives. No such sink is shipped,
and an attribute nothing sets differently is not a contract. It waits for the first
best-effort sink.

**How it is tested, and what that proves.** The provider-neutral code runs through the
conformance kit over an in-memory store of objects in every environment, and one contract
test of the five operations runs against that store everywhere and against the adapter
where `boto3` is present, so the reference is held to the adapter operation for operation.
A stand-in client runs the adapter's own code where `boto3` is absent. The adapter runs
through the kit, and through a scenario of two governors that share nothing but a bucket,
against `moto`, in process. `moto` implements both conditional writes on `PutObject`
(checked by running 5.2.7: 412 on a taken name and on a stale version, 404 on a missing
one). **It does not make them atomic across threads** — it checks the condition and stores
the object in two unlocked steps — so the tests give it one request at a time. They show
what the backend does with a refusal; that S3 refuses exactly one of several concurrent
writers is S3's documented behaviour and is trusted, not tested. A 409 under concurrent
conditional writes is only ever injected. A run of the kit against a real bucket is the
maintainer's to make, the deployment page gives the ten lines that do it, and the
documentation says the project has not.

**Not done.** Adapters for Azure and GCP. A remote policy source (ADR-058: whoever can write
the bucket could change reviewed logic). Batching records, which needs something durable in
front of the store. Narrowing a read by time without reading every record. Moving the
round trips off an event loop. Following the tail before a write instead of after a refused
one, which would make the usual several-instance case three requests instead of four.

**Amends.** ADR-058: *proposed* becomes decided for object storage, by this record.

## ADR-066 — The admin command writes constraint grants, and a backend's obligations ship as tests
**Status: decided and built in Phase 6.** Three smaller decisions that ADR-064 called for.

**Constraint grants from the command line.** `sentrykit grant --constraint ARGUMENT=JSON`,
where the JSON is one object in `ArgumentConstraint`'s own field names — the vocabulary a
`@constraints` ceiling already uses for one argument — or `ARGUMENT=@PATH`, because JSON
quoted for a shell is a mistake waiting to be made. The ceiling parser is not reused: it
refuses `default` by design and words every error about a policy. The model's own
validation is, which is the call the ceiling parser ends in.

The constraint travels through the governed proposal as an ordinary argument, so an
operator's policy can refuse or refill it, and the stored grant is built from what came
back (ADR-024's rule for every other field). Two consequences were not obvious. *A
proposed default is a value*, somebody's tenant id, and the decision record of the admin
action would have written it in the clear where the grant record deliberately withholds it;
the parameter is annotated with a type whose `default` is marked sensitive, so the record
says a default exists and not what it is. *Policy can change the name.* With `--app`, the
argument name is compared before the gate — and again after it, if policy put another
subject or action in the operator's place, because the grant that would be stored is then
not the one that was checked. That second refusal leaves one record, an allowed decision
with no mutation behind it, which is the truth: policy allowed it and the application has
no such argument.

`--app` applies the rule `policy validate --app --grants` applies to a stored grant
(ADR-061), through one shared function, so an error there is a refusal here and a warning
there — an action no protected callable reaches — is a warning here.

**The conformance kit.** `sentrykit.testing.conformance`: sixteen obligations of a counter
store, twenty-two of a grant store, fifteen of an audit sink, each a named check, with one
function per kind that runs them all. Plain callables that raise `AssertionError`; pytest is
not a runtime dependency and is not imported. A host passes `make`, which returns a fresh
backend, and optionally `peer`, which returns a second handle on the same state; the checks
about two workers need the second.

The kit never calls `sink.write`. Records reach a sink through a real `AuditTrail`, which is
what the audit invariant scan requires of everything in `src/`, and it is also the honest
test: what a sink owes is defined by what the trail does with it. Two peers must end with
one chain by either mechanism, a lock or a refused position; the kit checks the outcome and
not the means.

Every check is proven able to fail: broken backends, one fault each, are asserted to fail
exactly the named obligations, and the union of what they catch is asserted to be every
check. The built-in backends run through the kit and the per-backend tests that restated an
obligation were removed, so each is asserted once.

Writing it found a defect: a trail resumed from either spelling of a sink's position and
followed a second writer from only one, so a sink that reported `next_sequence` forked its
chain. No shipped sink did.

What the kit does not assert is what the Protocols leave open, and each is listed in the
module: whether an ended window is dropped, which of two attribute grants wins, whether a
principal with only inactive grants is absent or bare. `peer` runs in one process, so it
proves shared state and not isolation between processes.

**The counter-store sample.** `examples/counter_store_dynamodb/`, per ADR-064: one
`TransactWriteItems` per charge, a conditional update per counter. It passes all sixteen
checks against `moto` — whose `transact_write_items` is not thread-safe, so the tests
serialize the client, and whose `ClientRequestToken` is not idempotent, so that property is
sent and not shown. Throttling, time-to-live deletion, capacity and IAM are likewise
untested. The README says each of these.
