# sentrykit

Lightweight, framework-agnostic authorization for Python, built on AWS Cedar. The caller
proposes; the policy decides — not only whether a principal may invoke a protected callable,
but **which arguments they may pass** and **which defaults to inject when they pass none**. A
proposal above what the principal is entitled to is narrowed rather than refused: the value
they may not have is rejected, their own default fills the gap, and the call proceeds. Once an
audit sink is configured, what was decided is written to a masked, hash-chained audit trail.
One `@protect` decorator does all of it, on a web route, a plain function or an agent tool
alike.

The same call can therefore end three ways: it runs as asked, it is narrowed and continues,
or it is refused before the function runs.

```{figure} _static/figures/one-call-three-outcomes.*
:alt: One call, search_orders(customer_id="c-1", region="us", limit=500), proposed by three principals. A support principal with no argument constraints passes the gate and the call runs as asked. A support principal granted only region "eu" and a limit of 1 to 50, with defaults "eu" and 10, passes the gate; both values are rejected, her own defaults fill the gaps, and the call runs with region "eu" and limit 10, not 50. A guest is denied at the gate and the function never runs.
:width: 100%

The same call ends three ways: it runs as asked, it is narrowed and continues, or it is refused.
```

If you have never used a policy engine, start with [Cedar in five minutes](cedar-primer.md):
what a policy is, how a request is decided, and where sentrykit takes over from Cedar. Then
the [quickstart](quickstart.md) is a working example in six steps, and
[concepts](concepts.md) covers the pipeline, the constraint model, the two kinds of failure,
and how nested relationships — team, project, delegation — are resolved underneath by Cedar's
entity hierarchy.

## What is here

| | |
| --- | --- |
| **An argument layer** | Constraints resolved per `(principal, action)` — allow-set, deny-set, pattern, numeric bounds — decide which proposed arguments survive and which defaults fill the rest. A value above what the principal may have is rejected and their own default fills the gap, so the call proceeds; a proposal in which nothing the caller supplied survives is refused. A reviewed `.cedar` file can declare the [ceiling](policies.md#argument-ceilings) everybody is held to, and a constraint no value could satisfy is refused when it is written rather than found at the call. See [concepts](concepts.md#argument-constraints). |
| **One decorator, two worlds** | `@protect` gates the call, filters the arguments the caller proposed, injects the defaults policy supplies, and validates the result — for sync and async callables alike — on [FastAPI and Flask](web-frameworks.md) routes and on [MCP tool servers and Pydantic-AI](agents.md) tools, where a tool is also *hidden* from a principal who could not invoke it. Four runnable example apps, one per boundary. |
| **A measured difference** | Nine named attacks — prompt injection planted in data, a cross-tenant probe, a laundered state handle, a destructive call whose damage is in its Python default — each run [twice](scenarios.md), once past the policy and once around it, over one function body and one seeded database. Three of the nine the gate does not win, and they are in the suite on purpose. |
| **A policy pack** | Thirteen domain-neutral [patterns](policies.md#the-shipped-policy-pack) — RBAC, groups, ownership, delegation, expiry, break-the-glass, separation-of-duties, JIT elevation, tenant isolation, suspension, step-up authentication, approval and channel restriction — shipped as data and composed through the same union as your own policy directory, plus three starter files to copy for the rules only you can write. |
| **Budgets** | A reviewed permit can say how much of an action may be spent in a window — five hundred of `amount` a day, twenty calls a minute — and the engine [meters it](policies.md#budgets). Cedar answers one request at a time and cannot count; this is the stateful layer above its answer, with the count kept in a counter store you name. |
| **An audit trail** | One masked, hash-chained [record per decision](audit.md) and per admin mutation, pinned to the exact policy logic that produced it. The yearly report is a query, not an afternoon of reading logs. |
| **A command line** | `sentrykit policy validate`, `grant` / `revoke`, and `audit-report` — with the admin surface governed by the very policy it administers. |
| **Plugins everywhere** | Policy sources, grant stores, audit sinks, counter stores and framework providers are all [Protocol + DSN + entry point](plugins.md), so a third-party backend is indistinguishable from a built-in. |

**Status.** Everything above is implemented and tested, and this is a pre-1.0 library: the
public API is typed, documented and covered, and it has not yet had to survive anybody else's
upgrade. The audit sinks that ship write to memory, to an append-only JSONL file, to SQLite
and, with the `s3` extra, to an S3 bucket. None of them makes the log write-once by itself,
which matters because the hash chain *detects* tampering rather than preventing it.
Prevention is the storage's: for the bucket that is deletion denied on the audit prefix and
S3 Object Lock beneath, both settings of the bucket that
[Deployment](deployment.md#credentials-and-permissions) describes. A sink for an Iceberg
table is a `Protocol` away rather than shipped. [Audit & compliance](audit.md) covers the
chain, and [Plugins & extensions](plugins.md) covers writing a sink.

```{toctree}
:maxdepth: 2
:caption: Guide

cedar-primer
quickstart
concepts
web-frameworks
agents
scenarios
policies
testing
audit
plugins
deployment
glossary
```

```{toctree}
:maxdepth: 2
:caption: Reference

api/index
```
