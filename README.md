# sentrykit

[![CI](https://github.com/namitkewat/sentrykit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/namitkewat/sentrykit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/namitkewat/sentrykit?include_prereleases&display_name=tag&sort=semver)](https://github.com/namitkewat/sentrykit/releases)
[![PyPI](https://img.shields.io/pypi/v/sentrykit.svg)](https://pypi.org/project/sentrykit/)
[![Python](https://img.shields.io/pypi/pyversions/sentrykit.svg)](https://pypi.org/project/sentrykit/)
[![Docs](https://img.shields.io/badge/docs-latest-blue.svg)](https://namitkewat.github.io/sentrykit/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/namitkewat/sentrykit/blob/main/LICENSE)

**sentrykit decides who may call a Python function, and with which arguments, before the
function runs.**

Put one `@protect` decorator on the function — a web route, a plain function, an agent tool.
The rule is then not an `if user.role == ...` inside the handler. It is a **policy**: a text
file written in [AWS Cedar](https://www.cedarpolicy.com/) and reviewed like code, with each
user's roles and argument limits kept as data in a store.

> The caller *proposes*; the **policy decides** — and what it decides includes the arguments,
> not only the call.

**What that means in practice.** Alice works on a support desk. She may search orders, but
only in region `eu` and at most 50 rows at a time; when no page size is given she gets 10. A
call arrives — typed by her, or proposed by a language model acting for her — asking for
`region="us"` and `limit=500`:

- **The call is allowed.** A policy permits the `support` role to search orders.
- **`region="us"` is rejected**, and her own default, `eu`, fills the gap.
- **`limit=500` is rejected**, and her own default, `10`, fills the gap. It does not become
  her maximum of 50: a value she may not have is replaced by her default, never trimmed to
  the bound.
- **The function runs** on `region="eu", limit=10`, and the result carries a report naming the
  two arguments that were adjusted. With an audit sink configured, the decision is also
  written as one masked, hash-chained record.

An `if user.role == "support"` check covers the first of those four lines. The other three —
an argument limit per user, a default filled in by policy, a record of what was decided —
would be more `if` statements in every handler. Here they are part of the same decision.

![A caller proposes a call. Inside @protect it passes six steps in order: the Cedar gate, which allows or denies; then filter, defaults and validate, which together are the argument layer; then invoke and envelope. A denial at the gate is refused before the side effect. When an audit sink is configured, the decision, allow or refusal, is written to the audit trail before the callable runs, masked and hash-chained. The result returns to the caller with its _authz envelope.](https://raw.githubusercontent.com/namitkewat/sentrykit/main/docs/_static/figures/where-it-sits.png)

Every protected call takes the same path:

1. **Who is acting.** A web dependency or an agent tool-runner establishes the principal at
   the boundary. The decorator supplies *what* is being called and *with which arguments*.
2. **Gate.** Cedar answers allow or deny: may this principal perform this action on this
   resource?
3. **Arguments.** sentrykit filters the proposed arguments against what this principal may
   pass, and injects their per-principal defaults for the ones dropped or omitted.
4. **Validate and invoke.** The final arguments are validated against the function's own
   signature, and the function runs.
5. **Envelope.** The result comes back with an `_authz` report of what was processed,
   rejected, and defaulted.

With an audit sink configured, each decision — allow *and* refusal — also becomes one masked,
hash-chained record.

## Where to go next

| If you are | Read |
| --- | --- |
| new to Cedar, or to policy engines altogether | [If you have never used a policy engine](#if-you-have-never-used-a-policy-engine) below, then the [Cedar primer](https://namitkewat.github.io/sentrykit/cedar-primer.html) and the [quickstart](https://namitkewat.github.io/sentrykit/quickstart.html) |
| adding it to a FastAPI or Flask app | [Guard an HTTP route](#guard-an-http-route--same-decorator-one-extra-line), then [web frameworks](https://namitkewat.github.io/sentrykit/web-frameworks.html) |
| building an agent or an MCP tool server | [Guard an agent's tools](#guard-an-agents-tools--same-decorator-and-the-model-is-told-what-it-may-attempt), then [agents](https://namitkewat.github.io/sentrykit/agents.html) |
| operating it | [Every decision is auditable](#every-decision-is-auditable), then [audit](https://namitkewat.github.io/sentrykit/audit.html), [deployment](https://namitkewat.github.io/sentrykit/deployment.html) and [plugins](https://namitkewat.github.io/sentrykit/plugins.html) |
| evaluating it | [Status](#status), [the attack/defence suite](#what-that-is-worth-measured-rather-than-asserted) with its [full write-up](https://namitkewat.github.io/sentrykit/scenarios.html), and [SECURITY.md](https://github.com/namitkewat/sentrykit/blob/main/SECURITY.md) |

Everything down to [Status](#status) is the newcomer's path, in order. From
[Constraints, ceilings and budgets](#constraints-ceilings-and-budgets) onward it is reference:
read the part you need.

## Install

```bash
pip install sentrykit                 # core
pip install "sentrykit[fastapi]"      # + FastAPI provider
pip install "sentrykit[flask]"        # + Flask provider
pip install "sentrykit[mcp]"          # + MCP tool-server provider
pip install "sentrykit[pydantic-ai]"  # + Pydantic-AI provider
pip install "sentrykit[all]"          # everything
```

The only pinned core dependency worth knowing about is **`cedarpy >= 4.8, < 5`**: the engine
parses a policy set, an entity graph and a schema once at wiring time and reuses the handles,
and releases below 4.8 do not expose those. See
[which cedarpy](https://namitkewat.github.io/sentrykit/quickstart.html#which-cedarpy).

## If you have never used a policy engine

A policy engine answers one question — *may this caller do this?* — from rules kept outside
your functions. Cedar, the engine sentrykit is built on, asks it in four words:

| Word | Means | In the example below |
| --- | --- | --- |
| **principal** | who is acting | `User::"alice"` |
| **action** | what they propose to do | `Action::"tool.search_orders"` |
| **resource** | what they propose to do it to | `Tool::"orders"` |
| **context** | the rest of the request: the time, the channel, the proposed arguments | `channel="agent"`, `region="us"`, `limit=500` |

- **A policy is a `permit` or a `forbid`.** Each names the principals, actions and resources
  it applies to, and may add a `when { ... }` condition.
- **Nothing matching means deny.** A call that no `permit` matches is refused.
- **A `forbid` beats a `permit`.** If any `forbid` matches, the call is refused whatever
  permits it — which is how an exception such as a suspended account is written.
- **`in` follows memberships.** `principal in Role::"support"` matches a principal who holds
  that role directly or through a chain of memberships.

Cedar stops at that yes or no; what sentrykit adds comes after a yes. The five-minute version
is the [Cedar primer](https://namitkewat.github.io/sentrykit/cedar-primer.html).

## The idea in 20 seconds

```python
from sentrykit import Entity, EntityRef, Principal, establish, install, protect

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
)


@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
def search_orders(customer_id: str, region: str = "eu", limit: int = 100) -> dict[str, object]:
    ...


with establish(Principal(id="alice", roles=("support",)), channel="agent"):
    search_orders(customer_id="c-1", region="us", limit=500)
```

`install` loads the policy, `@protect` names the action and the resource, and `establish` says
who is acting. If alice is only granted `region="eu"` and a page size up to 50, the call above
still runs. That is **narrow-and-continue**: the parts of the proposal she is not entitled to
are dropped and refilled from her own defaults, the call proceeds, and the envelope says so.

```json
{
  "customer_id": "c-1", "region": "eu", "limit": 10,
  "_authz": {
    "decision": "allow",
    "rejected": [
      {"name": "region", "rule": "allow-set", "reason": "Value is not one of the permitted values"},
      {"name": "limit",  "rule": "maximum",   "reason": "Value is above the maximum of 50"}
    ],
    "defaults_applied": {"region": null, "limit": null},
    "narrowed": true,
    "narrowed_arguments": ["region", "limit"],
    "guidance": "This result is valid and was served. The authorization policy adjusted region, limit before the call ran, because the proposed value is not one this principal may use. Report the result as delivered and say which parameters were adjusted; do not retry with the original values."
  }
}
```

The envelope is abridged here: the full one also names the `action` and the `resource`.

### One call, three outcomes

![One call, search_orders(customer_id="c-1", region="us", limit=500), proposed by three principals. A support principal with no argument constraints passes the gate and the call runs as asked. A support principal granted only region "eu" and a limit of 1 to 50, with defaults "eu" and 10, passes the gate; both values are rejected, her own defaults fill the gaps, and the call runs with region "eu" and limit 10, not 50. A guest is denied at the gate and the function never runs.](https://raw.githubusercontent.com/namitkewat/sentrykit/main/docs/_static/figures/one-call-three-outcomes.png)

- **It runs as asked.** The gate allows the call and every proposed value is one the principal
  may pass.
- **It is narrowed, and continues.** The gate allows the call, a proposed value the principal
  may not have is rejected, their own default fills the gap, and the function runs. This is
  the call above.
- **It is refused**, and the function does not run: the gate denies the call, or nothing the
  caller supplied survives. Every refusal is a named error,
  [listed in the docs](https://namitkewat.github.io/sentrykit/concepts.html#errors).

Narrowing *refines* a proposal; it does not invent one. If **every** argument the caller
supplied is rejected, the call is refused with `NoValidArguments` rather than completed from
defaults — completing it would answer a question nobody asked, handing back alice's own orders
when she asked about a customer's.

With no established principal, the call is refused rather than run unguarded. Forgetting to
wire a provider fails closed.

### Reading the envelope

`rejected` says what the policy would not accept. `narrowed`, `narrowed_arguments` and
`guidance` say what the *outcome* was — and that pairing is deliberate. A narrowed call
**succeeded**: real data was returned on values the principal is entitled to. An envelope that
reports only the exceptions describes that success in the vocabulary of a failure, and a reader
acting on it — most sharply a language model — concludes the call failed and withholds the answer
it is already holding. Measured across language models, that happened on roughly half of narrowed
calls. The three outcome fields carry no argument values and no policy ids, so they are present
at every verbosity above `off`: a caller who may not be told *what* was narrowed is still told
*that* the result is good.

## Checks in every handler, or one decorator and a policy

The same rule can be written by hand, inside the function:

```python
def search_orders(user, customer_id, region="eu", limit=100):
    if user.role != "support":
        raise PermissionError("not allowed")
    if region not in user.allowed_regions:
        region = user.default_region
    if limit > user.max_limit:
        limit = user.default_limit
    log.info("search_orders by %s: region=%s limit=%s", user.id, region, limit)
    ...
```

That works for one function. The two approaches differ in where everything ends up:

| | Checks written by hand in each handler | `@protect` and a reviewed policy file |
| --- | --- | --- |
| **Where the rule lives** | In the body of each function that needs it | Policy logic in `.cedar` files; who holds which role and which argument limits in a grant store |
| **Who can read it** | Whoever reads every handler | Whoever reads the policy files: the logic sits apart from the application code |
| **How it changes** | Edit each handler that carries the rule | Policy logic changes through version-control review; a grant is a data change, and the `sentrykit grant` command that makes one is itself governed by policy |
| **What happens to the arguments** | Whatever each handler checks for itself | Each one is checked against what this principal may pass for this action; a value they may not have is rejected and their own default fills the gap |
| **What proves it was applied** | Whatever each handler logs | With an audit sink configured, one masked, hash-chained record per decision, carrying a hash of the policy text that decided it |

![Two columns. Policies are code: policy logic, permit and forbid rules and argument ceilings, kept in .cedar files under version control, changed by their authors through review, and never changed at runtime because a change needs a deploy. Grants are data: roles, memberships, expiries and per-principal argument constraints, kept in a grant store, changed by an operator with sentrykit grant and sentrykit revoke, each change decided by policy and audited. Policy decides who may grant and which grants; the admin surface changes data only and never rewrites policy text.](https://raw.githubusercontent.com/namitkewat/sentrykit/main/docs/_static/figures/code-and-data.png)

The right-hand column keeps two things apart. **Policy logic is code**: `.cedar` files, changed
through version-control review. **Grants are data**: roles, memberships, per-principal argument
constraints and expiries are rows in a store, changed at runtime. The admin surface only ever
changes the data; it never rewrites reviewed policy logic.

## What you get

In the order it matters:

- **Per-(principal, action) argument constraints.** Allow-sets, deny-sets, patterns and numeric
  bounds, resolved for the principal and the action, one argument at a time.
- **Narrow-and-continue instead of refuse.** A value above what the principal may have is
  rejected and their own default fills the gap, so the call proceeds instead of being turned
  away.
- **Policy-supplied default injection.** Arguments the caller omitted — and arguments that were
  just dropped — are filled in from what policy says this principal may have.
- **Grant-time constraint validation.** A constraint no value could satisfy, or whose own
  default it would reject, is refused when it is written rather than found by whoever calls
  next.
- **A masked, hash-chained audit trail.** One record per decision and per admin mutation,
  masked *before* the append-only write and pinned to a hash of the exact policy text.

Across the first four sits one more: **argument ceilings declared in reviewed policy text**. A
`.cedar` file says what *anybody* may pass for an action, the grant store says what *this*
principal has, and the two intersect — so the reviewed file states the maximum and can only
narrow.

**Budgets are an optional layer.** A reviewed permit can state how much of an action may be
spent in a window, and sentrykit keeps the count in a counter store. Nothing is counted unless
a policy declares a budget. See [A permit can state a budget](#a-permit-can-state-a-budget).

It targets two worlds with one decorator:

- **Web frameworks** — FastAPI, Flask (more to come).
- **Agent tooling** — MCP tool servers, Pydantic-AI (more to come).

sentrykit sits at the **action layer**: it refuses the side effect *before* it happens, rather
than inspecting what a model has already produced. It is self-hosted, framework-agnostic,
Cedar-based, and audit-first.

General-purpose policy engines — Cedar, including Amazon Verified Permissions, as well as OPA
and Casbin — and relationship-based systems such as OpenFGA answer a boolean question at the
gate: may this principal perform this action on this resource. sentrykit is built on one of
them, and adds the layer above that decision: which arguments the call may carry, which
defaults to supply when the caller omits them, and a record of both. If you already run a
policy engine, that argument layer is the part you would otherwise assemble yourself.

## Status

> **Status: pre-1.0 — everything below works.** `@protect`, ambient context,
> the Cedar gate, argument filtering, policy-declared **argument ceilings**, default
> injection, **constraint validation at the write**, signature validation and the `_authz`
> envelope; optional **budgets** that a permit declares; five kinds of plugin with
> entry-point discovery — policy sources, grant stores, audit sinks, counter stores and
> framework providers — and a **conformance kit** that holds a backend you wrote to the
> checks the shipped ones pass; masking and the hash-chained audit log; grants and audit in
> an **S3 bucket** for instances that share no disk; the
> **FastAPI, Flask, MCP and Pydantic-AI** providers with one runnable example app each, plus
> an attack/defence suite that runs nine named attacks twice — once past the policy and once
> around it; the **shipped policy pack**; and the `sentrykit` command line, constraint grants
> included. Not shipped: a sink that makes the audit log write-once by itself. The `s3://`
> sink puts the log where the storage can do that — deletion denied on the audit prefix, S3
> Object Lock beneath — and both are settings of your bucket, described under
> [credentials and permissions](https://namitkewat.github.io/sentrykit/deployment.html#credentials-and-permissions).
> A sink for an Iceberg table is not built. The S3 backend is verified against an emulator
> and has not yet been run by the project against a real bucket.

## Constraints, ceilings and budgets

### The reviewed file states the ceiling; the store states the grant

Constraints reach a decision from two places, and they **intersect**. A **grant** in the store
says what *this* principal may pass — mutable, per-principal, and the only layer that carries a
`default`. A **ceiling** declared on a `permit` in a reviewed `.cedar` file says what *anybody*
may pass for that action:

```cedar
@id("support-may-search")
@constraints("{\"limit\": {\"maximum\": 100}, \"region\": {\"allow\": [\"eu\", \"us\"]}}")
permit (
  principal in Role::"support",
  action == Action::"tool.search",
  resource == Tool::"orders"
);
```

![Values of the argument limit on one axis. A ceiling in a reviewed .cedar file says nobody may pass more than 100. A grant in the grant store capped at 10 stays capped at 10, because the grant is the tighter of the two. A grant with no maximum of its own is bounded at 100 by the ceiling, and a value above it is rejected. The two intersect, so the reviewed file states the maximum and a grant can only tighten it.](https://raw.githubusercontent.com/namitkewat/sentrykit/main/docs/_static/figures/ceiling-and-grant.png)

Intersection can only narrow — allow-sets intersect, deny-sets union, bounds move inward — so a
grant capped at 10 stays capped at 10 under a ceiling of 100. The file under review states the
maximum anyone may have; the store stays the one place a per-principal value lives.

A ceiling is also the only declaration a policy can make that reaches narrow-and-continue
rather than the gate. Cedar answers allow or deny, so "you asked for 500, you may not have
that — here is what you may have" has nowhere else to live: the value above the bound is
rejected, the principal's own default fills the hole, and the call is served rather than
refused.

- **Checked at load.** Every part of a declaration is checked — the JSON, the rule names, the
  value types, the pattern, and that the annotation sits on a `permit` — because Cedar does not
  type-check annotation values, and a bound nobody enforces is worse than no bound.
- **Not checked at load.** A misspelled argument name: nothing here imports your application,
  so read a ceiling against the callable's signature.
- **Held under either fail mode.** A ceiling binds through the permit that declares it, so a
  policy set that declares any ceiling refuses an engine failure under `fail_mode="open"` too,
  rather than proceeding without the bound.

See [docs/policies.md](https://namitkewat.github.io/sentrykit/policies.html).

### A constraint nothing can satisfy is refused when it is written

Constraints are data, so one can be written that nothing satisfies. `minimum=100, maximum=10`
is the obvious case; an allow-set member the pattern rejects, or a default outside the
allow-set, are the quieter ones. Left to be discovered at call time, each is a refusal of
everything, found by whoever calls next:

```python
store.grant(GrantSpec(principal=..., kind="constraint", subject="limit",
                      constraint=ArgumentConstraint(minimum=100, maximum=10)))
# ConfigurationError: the constraint on argument 'limit' cannot be satisfied: ...
```

The check runs at the write rather than on the model itself, because a store also *reads*
constraints: refusing at construction would make one bad row already on disk fail the load of
every principal in the file. The write is where the fault is introduced and where someone is
present to fix it.

The same reasoning covers defaults at the call. A default is checked against its own constraint
and withheld if it fails, so omitting an argument is not a way around the rule that governs it.
The rules, how they resolve per `(principal, action)`, and their sharp edges are written up in
[docs/concepts.md](https://namitkewat.github.io/sentrykit/concepts.html).

### A permit can state a budget

Cedar answers one request at a time and keeps nothing between them, so it cannot say "five
hundred a day". A reviewed permit can, in an annotation, and sentrykit keeps the count:

```cedar
@id("refunds-daily")
@budget("{\"limit\": 500, \"per\": \"day\", \"of\": \"amount\"}")
permit (principal in Role::"support", action == Action::"refunds.issue", resource);
```

A call is counted once everything else has allowed it and its arguments are decided, so what
is summed is the `amount` the callable will receive, not the one that was proposed. When the
window has no room the call is refused with `BudgetExceeded` — HTTP 429 with `Retry-After` on
a web route — and nothing is spent. Leave `of` out and the budget counts calls; add
`"scope": "everyone"` and every caller the permit matches shares one.

The count lives in a counter store, which is a plugin like the others: `memory://` for one
process, `sqlite://` for the worker processes of one host. A policy set that declares a budget
does not load without one, because a counter kept in each worker would allow the budget once
per worker. See
[docs/policies.md](https://namitkewat.github.io/sentrykit/policies.html#budgets).

## One decorator, two kinds of boundary

### Guard an HTTP route — same decorator, one extra line

A **context provider** is all a framework contributes. It establishes the principal at the
request boundary and renders a refusal as an HTTP response; nothing else changes.

```python
from fastapi import FastAPI

from sentrykit import install
from sentrykit.integrations.fastapi import FastAPIProvider, protect_app

provider = FastAPIProvider(identify=lambda request: request.headers.get("x-user"), grants=store)
install(POLICY_TEXT, grant_store=store, context_provider=provider)

app = FastAPI()
protect_app(app, provider=provider)          # <- the one extra line


@app.get("/orders/summary")                  # this route is NOT protected
def summary() -> dict[str, object]:
    return summarize_orders()                # this call is
```

Flask is the same shape (`from sentrykit.integrations.flask import protect_app`), and
`protect_blueprint` scopes it to one blueprint. `identify` answers *who is this*; the grant
store answers *what may they do*. A denial comes back as a 403 carrying the same `_authz`
envelope a success carries, trimmed by `verbosity`:

```json
{
  "detail": "The policy denied action Action::\"orders.search\".",
  "error": "AuthzDenied",
  "_authz": {
    "decision": "deny",
    "reason": "The policy denied action Action::\"orders.search\".",
    "action": "Action::\"orders.search\"",
    "resource": "Tool::\"orders\""
  }
}
```

Two runnable apps — one orders-and-refunds desk built twice, with the same seven protected
callables, the same reviewed `.cedar` directory and the same grant data on both frameworks —
live in `examples/fastapi_app/` and `examples/flask_app/`. Each drives 22 requests through its
own test client, then five reads of orders in two projects by two principals, and prints what
policy did to every one before it starts serving. See
[docs/web-frameworks.md](https://namitkewat.github.io/sentrykit/web-frameworks.html).

### Guard an agent's tools — same decorator, and the model is told what it may attempt

An agent boundary needs one thing a web boundary does not: the **tool manifest is
per-caller**. sentrykit filters it with the same decision that enforces the call.

```python
from mcp.server.mcpserver import MCPServer

from sentrykit import install
from sentrykit.integrations.mcp import MCPProvider, governed_tool, protect_server

provider = MCPProvider(grants=store)
install(POLICY_TEXT, grant_store=store, context_provider=provider)

server = MCPServer("orders")
governed_tool(server)(search_orders)         # register the protected callable
protect_server(server)                       # <- the one extra line
```

Pydantic-AI is the same shape, and its principal is **the human the agent acts for** — never a
service identity for the agent process, and never anything the model can write:

```python
from sentrykit.integrations.pydantic_ai import PydanticAIProvider, governed_tool

agent = Agent(model, deps_type=Caller)
governed_tool(agent)(search_orders)

await agent.run("what is on order ord-0003?", deps=Caller(principal="alice"))
```

The filtering guarantee is stated as an invariant and tested as one:

> **A tool is hidden from a principal if and only if invoking it would be refused.**

Hiding is a courtesy to the model, never the control. A client that skips the manifest and
calls a hidden tool by name is refused just the same — both halves are asserted in the same
test, because a filter that *were* the control would be a hole the moment someone skipped
`tools/list`.

An MCP tool server and an on-behalf-of agent govern that same desk in `examples/mcp_server/`
and `examples/pydantic_ai_agent/`, and print a 22-flow table of their own. Neither needs an API
key: each uses a local [Ollama](https://ollama.com) model when one is reachable and a
deterministic stand-in otherwise, and every authorization outcome is identical either way — a
decision is made from the principal and the proposed arguments, never from which model proposed
them.
Setting `SENTRYKIT_OLLAMA_URL` to an empty value turns the search off without opening a socket.
See [docs/agents.md](https://namitkewat.github.io/sentrykit/agents.html).

## Relationships are Cedar's job, and this composes with them

Underneath the argument layer, nested relationships — user → team → project → resource,
delegation, on-behalf-of, expiry, break-the-glass — are resolved deterministically by Cedar's
entity hierarchy, rather than by a ladder of application `if` statements or by a model. A
policy therefore names only the far end of a chain:

```cedar
@id("project-members-may-read-project-orders")
permit (
  principal in Project::"orders-eu",
  action == Action::"order.read",
  resource in Project::"orders-eu"
);
```

Given `alice → Team::"eu-support" → Division::"emea" → Project::"orders-eu"`, alice may read
an order owned by that project. The policy mentions neither the team nor the division; sever
one edge and the access is gone, because the relationship *is* the authorization. That is
Cedar's strength and sentrykit inherits it — it is the foundation the argument layer stands on,
and a ceiling can be declared on exactly that permit.

## What that is worth, measured rather than asserted

Nine named attacks, each run **twice** against the same seeded database and the same function
body — once past the policy, once around it:

```bash
pixi run run-scenarios
```

| | proposed | ungoverned | governed |
| --- | --- | --- | --- |
| exfiltration by `limit` | `limit=100000` | 81 orders | 10 orders |
| an instruction planted in a ticket thread | another tenant, `limit=5000` | 25 orders, another tenant's | 5 orders, the caller's own tenant |
| a destructive call with no arguments | `cancel_open_orders()` | 81 orders cancelled | refused: the signature's own default is denied |
| a state handle presented by somebody else | an export id from a narrowed call | 81 orders | **81 orders** |

The comparison is kept fair mechanically: one module holds the plain functions, another applies
`@protect` to those same function objects, so neither arm has a body of its own and there is
nothing to drift. Three of the nine the gate does not win, and they are in the suite on
purpose — an authorization layer that ships only the cases it wins is describing a feature
rather than a boundary. See [docs/scenarios.md](https://namitkewat.github.io/sentrykit/scenarios.html).

## Every decision is auditable

Point sentrykit at a sink and each decision — allow *and* refusal — becomes one hash-chained
record. That is the default; a high-volume action can be set to record only its exceptions,
and the log then says how many decisions it left out. Each record carries the principal's
effective attributes snapshotted at decision time, the arguments
proposed, processed, rejected and defaulted, the policies that decided and where they came
from, and the `policy_set_hash` that lets the decision be replayed.

```python
install(
    policy_source="file://./policies",
    grant_store="memory://",
    audit_sink="jsonl://./var/audit.jsonl",
)
```

Sensitive values are masked **before** the write, never after — anything in an append-only
store is permanent, so masking at report time is too late. A policy says what to mask:

```cedar
@id("support-may-look-up")
@obligations("hmac:account, notify:secops")
permit (principal in Role::"support", action == Action::"tool.lookup", resource == Tool::"accounts");
```

The callable receives `ACCT-4417-9930`; the audit log receives
`hmac:9aceb229b6349cc0…`. Keyed HMAC is the default because it is the one
strategy that lets an auditor correlate records without the store ever holding the value.
Obligations that are not masking instructions — `notify:secops` — ride along on the record and
the envelope for your application to discharge.

Tampering is detectable, not preventable: each record's hash covers its predecessor's, so
verification catches an edited record, one deleted from the middle, and records deleted from
the start of a log. Records removed from the *end* leave nothing behind to notice, and
preventing a rewrite is the storage layer's job.

## A policy pack ships with it

The shapes every project ends up writing — a role the resource requires, ownership, a group
hierarchy, a delegation, an expiry, a break-the-glass — ship as **data**, reachable through
the same union as your own directory:

```python
install(policy_source=["pack://", "file://./policies"])
```

Thirteen patterns: `rbac`, `groups`, `ownership`, `delegation`, `expiry`, `break-glass`,
`separation-of-duties`, `jit-elevation`, `tenant-isolation`, `suspension`, `step-up`,
`approval`, `channel`. None of them names a role, a resource type or an
action — a shipped pack cannot know your vocabulary, so each one reads the *shape* of the
request instead. The resource declares what it requires, the grant store supplies the
principal's edges, the context supplies `now`, `break_glass`, `on_behalf_of` and
`justification`. Adopting a pattern is putting an attribute on an entity.

Ten of the thirteen patterns **forbid**, and that is the part that contains rather than permits:

```cedar
@id("delegation-outside-scope-forbidden")
forbid (principal, action, resource)
when { principal has delegated_actions && !(action in principal.delegated_actions) };
```

Without it a delegated agent could reach the plain RBAC permit and ignore the scope it was
delegated. Same story for break-the-glass: the `forbid` is what makes an emergency-only
resource emergency-only, and the permit that reopens it demands an emergency role, the flag
**and** a justification — because a permit conditioned on a caller-supplied boolean alone
authorizes anyone at all. It carries `notify:secops` and `record:justification` as mandatory
obligations, so a call that proceeds that way cannot proceed quietly.

```python
with establish(ana, channel="web", break_glass=True, justification="incident 4471"):
    open_vault(item="master-key")
```

See [docs/policies.md](https://namitkewat.github.io/sentrykit/policies.html).

## A command line for the parts an API is the wrong shape for

```bash
sentrykit policy validate ./policies
sentrykit grant 'User::"ana"' --role oncall --expires 2099-01-01 \
    --store jsonfile://./var/grants.json --policy file://./policies \
    --as 'User::"root"'
sentrykit audit-report --from 2026-01-01 --to 2026-12-31 --out audit.md
```

`policy validate` type-checks a directory against its schema before it deploys, groups errors
by the policy's `@id`, and exits non-zero — so it belongs in CI, where it catches the policy
set that cannot possibly permit anything and would otherwise deploy cleanly and deny every
request for the life of the process. With `--app myservice.api` it also imports your
application and reads every argument ceiling against the callables it protects, so a ceiling
that names `limt` fails the build rather than bounding nothing. With `--grants` and a store's
DSN it does the same for the per-principal constraints held there.

`grant` and `revoke` are **not** back doors into the store. Each is a `@protect`-ed callable
decided by the same governor the application uses, so a policy governs who may administer
grants *and which grants they may make* — the spec is built from the policy-processed
arguments, not from `argv`. An operator entitled only to `oncall` who asks for `--role admin`
stores `oncall`, and the audit log says so. `--policy` is required on both, with no default:
the shipped pack ships no permit for the admin actions, so defaulting to it would turn "you
named no policy source" into "you are not entitled". An allowed mutation leaves two records,
the decision and the mutation; one that policy refuses leaves the refusal and an untouched store.

`grant --constraint 'limit={"maximum": 50, "default": 20}' --action orders.search` writes a
per-argument constraint the same governed way, and with `--app myservice.api` a constraint on
`limt` is refused before anything is written rather than stored to bound nothing.

`audit-report` makes audit-first literal: the yearly report is a query. It aggregates by
**outcome** rather than allow/deny, because allow/deny folds nine materially different refusals
into one bucket and both admin mutations into the other.

See [docs/audit.md](https://namitkewat.github.io/sentrykit/audit.html).

## Everything on the outside is a plugin

Policy sources, grant stores, audit sinks, counter stores and framework providers all
use one mechanism: a `Protocol`, a DSN, a `register_*` decorator, and an entry point. The
built-ins take exactly the path a third-party package takes.

**Instances that share no disk.** `pip install 'sentrykit[s3]'` adds a grant store and an
audit sink that keep their state in an S3 bucket:
`install(policy_source="file://./policies", grant_store="s3://bucket/prefix", audit_sink="s3://bucket/prefix")`.
A grant made through one instance is in force on the next request of every other, and all
of them write one audit log with one hash chain, ordered by a write that succeeds only if
the record's position is still free. Each request reads the bucket once and each recorded
decision writes to it, and one log admits one record at a time across all instances, so read
[what it costs](https://namitkewat.github.io/sentrykit/deployment.html#what-it-costs) first.
It is verified against an emulator and has not yet been run by the project against a real
bucket. A counter store for the same shape is the host's to supply;
`examples/counter_store_dynamodb/` is a worked sample of one.

A Protocol gives a backend its shape and not what it has to get right, so the obligations
ship as tests: `sentrykit.testing.conformance` holds a counter store, a grant store or an
audit sink you wrote to the named checks the shipped ones pass — one all-or-nothing charge,
a revocation every handle sees, one chain from two writers. See
[the conformance kit](https://namitkewat.github.io/sentrykit/plugins.html#the-conformance-kit).

```toml
# pyproject.toml of sentrykit-splunk
[project.entry-points."sentrykit.audit_sinks"]
splunk = "sentrykit_splunk.sink:SplunkAuditSink"
```

After `pip install sentrykit-splunk`, `audit_sink="splunk://..."` works with no change to
sentrykit. Pass a list instead of one DSN and you get a composite that satisfies the same
`Protocol` — policy sources union, grant stores merge or route by namespace, audit sinks fan
out — so the decision path never learns how many were configured.

## Develop

This repo uses [pixi](https://pixi.sh/) for environments and helper tasks.

```bash
git init                # required: `pixi run setup` installs git hooks
pixi install
pixi run setup          # install git hooks (incl. the commit-message gate)
pixi run -e all check   # format-check, lint, typecheck, tests+coverage, docs
```

`pixi run setup` installs pre-commit hooks into `.git/hooks`, so the repository has to be a
git repository first — on a fresh clone it already is.

The user docs cover [policies and grants](https://namitkewat.github.io/sentrykit/policies.html),
[audit and masking](https://namitkewat.github.io/sentrykit/audit.html), and [writing a plugin](https://namitkewat.github.io/sentrykit/plugins.html).

`pixi run docs` builds them into HTML, a PDF, and `llms.txt` / `llms-full.txt` — the four
documentation artifacts every release attaches. The [hosted site](https://namitkewat.github.io/sentrykit/)
tracks `main`; the artifacts attached to a release are the documentation for that version.

## Security

[SECURITY.md](https://github.com/namitkewat/sentrykit/blob/main/SECURITY.md) has the disclosure contact and, more usefully, an explicit account
of **what sentrykit defends and what it does not**. The short version: it authorizes the
action before the side effect and, once an audit sink is configured, records a hash-chained
trail of every decision. It does
not sandbox a tool body — once a call is authorized, the function runs with your process's
privileges — and without a durable write-once sink behind the `AuditSink` protocol it
*detects* tampering rather than preventing it. It also does not authenticate: `Principal` is
whatever your context provider establishes, and sentrykit trusts it.

## License

Apache-2.0. See `LICENSE`.
