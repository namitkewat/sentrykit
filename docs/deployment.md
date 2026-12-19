# Deployment

sentrykit runs inside your process. There is no service to stand up: a decision is evaluated
in the process that asked for it, against policies it parsed at startup. So *where does it
run* comes down to three questions — where the policy text comes from, where grants live, and
where audit records go — and each is a [backend you name by DSN](plugins.md). A deployment
whose policies declare a [budget](policies.md#budgets) has a fourth: where the budget is
counted.

This page says which shipped backend fits which shape of deployment, and what changes when
the shape is a function runtime: many short-lived instances that share no disk.

## Which backend fits which shape

| Shape | Policies | Grants | Audit | Budget counters |
| --- | --- | --- | --- | --- |
| One process | `file://` or `pack://` | `memory://`, or `jsonfile://` to outlive it | `jsonl://` | `memory://`, or `sqlite://` to outlive it |
| Several worker processes on one host | `file://` or `pack://` | `sqlite://` | `sqlite://` or `jsonl://` | `sqlite://` |
| Many instances that share no disk | `file://` or `pack://` | a store you supply | a sink you supply | a store you supply |

The last column applies only where a policy declares a budget. Where none does, no counter
store is wired and none is needed.

**One process.** `memory://` grants live and die with the process, which suits tests and a
service whose grants are seeded at startup. `jsonfile://` keeps them in one JSON document,
replaced atomically and re-read when it changes, so a `sentrykit grant` run from another shell
reaches the running service without a restart. Its limit is one *writing* process at a time:
two processes granting at the same moment can lose one of the grants. A `memory://` counter
store counts what this process spent and forgets it when the process exits, so a restart
starts every window again; `sqlite://` keeps the count across one.

**Several worker processes on one host.** `sqlite://` is built for this, as a grant store and
as an audit sink: every grant mutation is one transaction, and the database orders the audit
chain. `jsonl://` also serves several workers, because its writers take a lock beside the log
and share one chain. Both coordinate through the local operating system, so neither is for a
network filesystem. Build them in each worker rather than before the server forks: a SQLite
connection cannot follow a fork, and a JSONL sink takes its lock through a file handle that a
forked child would share with its parent. See
[the SQLite backends](plugins.md#the-sqlite-backends) and
[the JSONL sink](audit.md#the-jsonl-sink-several-writers-one-chain).

Budget counters have to be `sqlite://` here, and this is the row where the wrong choice is
silent. A `memory://` counter store works in every worker, each one counting its own calls,
so a budget of 500 a day behind four workers is 2,000 a day and nothing reports it. The
SQLite counter store makes each charge one transaction against one database, so the workers
share one count.

**Many instances that share no disk** — function runtimes, containers that scale to zero.
Three things are true here, and they pull in different directions:

- **The decision path fits as it is.** Policies are reviewed `.cedar` text. They ship inside
  the deployment package and load through `file://`, or they come from
  [`pack://`](policies.md#the-shipped-policy-pack), which ships inside the library. They are
  parsed once, at `install()`, and a decision after that is evaluated in memory.
- **The built-in grant stores and audit sinks do not.** They keep their data in memory or on
  local disk, and on these runtimes local disk belongs to one instance and goes when the
  instance does. A grant written through `jsonfile://` or `sqlite://` is seen by the instance
  that wrote it and by no other. An audit log written through `jsonl://` or `sqlite://` is
  lost when its instance is reclaimed.
- **Neither do the built-in counter stores,** for the same reason and with a sharper
  consequence. A count kept in an instance's memory or on its disk is that instance's alone,
  so every instance allows every budget in full and the limit in force is the declared one
  times however many instances are running. A budget on this shape needs a
  [counter store the host supplies](plugins.md#the-counter-store), over something every
  instance reaches and that can add and compare in one atomic step.
- **A backend for this shape is one the host supplies.** A grant store over the database the
  service already uses, and an audit sink over a log that outlives an instance, plug in
  through the `GrantStore` and `AuditSink` Protocols and their entry points; the core cannot
  tell them from the built-ins. See
  [writing a third-party backend](plugins.md#writing-a-third-party-backend). The two sections
  further down say what each has to get right.

One built-in arrangement does work unchanged: a `jsonfile://` document that ships *in* the
package. The store writes only when a grant is made, so every instance reads the same grants
from its own read-only copy. Changing a grant is then a deployment, and so is revoking one.

## Wire it at module level

`install()` reads and parses the policies, builds the entity graph and opens the backends.
Call it where the module is imported, so it runs once per cold start and every invocation
the instance serves afterwards reuses the result:

```python
# handler.py
from pathlib import Path

from sentrykit import EntityRef, establish, install, protect

POLICIES = Path(__file__).parent / "policies"
GRANTS = OurGrantStore(...)                       # yours

install(                                          # once per cold start
    policy_source=f"file://{POLICIES.as_posix()}",
    grant_store=GRANTS,
    audit_sink=OurAuditSink(...),                 # yours
)


@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
def search_orders(customer_id: str, region: str = "eu", limit: int = 100) -> dict[str, object]:
    ...


def handler(event, context):
    principal = GRANTS.get_principal(EntityRef("User", event["subject"]))
    if principal is None:
        return {"error": "unknown caller"}
    with establish(principal, channel="http"):
        return search_orders(**event["arguments"])
```

Inside the handler, the same call would parse every policy on every request. The path is
built from `__file__` because a relative `file://` path is read against the working
directory, which a runtime chooses and a package layout does not.

A malformed policy raises `ConfigurationError` from `install()`, which at module level means
the instance fails to start rather than starting and denying everything.

## What a cold start pays for

The import, mostly. The core imports no web framework and no agent SDK, and the JSONL, JSON
file, SQLite and in-memory backends are each imported only when first asked for, so what an
instance pays is sentrykit's own modules, `cedarpy` and `pydantic`. Measure it in the
environment you deploy, because the answer depends on what else is installed there:

```bash
python -X importtime -c "import sentrykit" 2> import.log
sort -t'|' -k2 -n import.log | tail -20
```

The second column is cumulative microseconds, so the last lines are the most expensive
imports and what they pulled in.

If that list names a package you never import, look for a pydantic plugin. pydantic loads
every installed plugin the first time it builds a model's schema, and sentrykit defines its
models at import. `logfire` registers one and is a dependency of `pydantic-ai`, so an
environment with the agent extra installed pays for importing it even where no agent code
runs. pydantic's switch for that is an environment variable:

```bash
PYDANTIC_DISABLE_PLUGINS=1
```

Set that way it turns off every pydantic plugin, including any you rely on; pydantic's own
documentation covers naming individual plugins instead. Run the measurement again with it
set and compare.

`install()` itself is worth timing the same way, with a clock around the call, once your own
backends are in it: opening a connection is usually the larger part.

## A copy on temporary disk buys nothing

It is tempting to save the parsed policies, or the last grants read, to the function's
temporary directory. That directory has the lifetime of the instance, which is the lifetime
of the memory the policies are already held in. No process will ever read the copy that does
not already have the original. For grants it is worse than useless: it is a second place for
a revoked grant to survive.

If your policies come from somewhere remote, through a policy source of your own, fetch them
at cold start and keep them in memory.

## Writing a grant store for it

`get_principal` runs on every request. A framework provider calls it at the boundary to turn
an identity into a principal — roles, parents, attributes and argument constraints, with
expired and revoked grants already left out — so its latency is part of every request, and
it should be one read by key.

**Default to no cache.** A cache in front of that read delays a revocation by the cache's
lifetime, separately on every warm instance, and nothing reaches into a warm instance to
clear it. If the read is too slow to do every time, prefer checking a cheap version marker
over trusting a timer: the `sqlite://` store holds its grants in memory and re-reads them
when a change counter in the database moves, which costs a decision one single-row read when
nothing has changed. If you do use a timer, its length is your revocation delay; write that
number down where the people who revoke access will see it.

The store's `entities()` are read once, by `install()`, so they are a cold-start cost and not
a per-request one. And a store should refuse an unsatisfiable argument constraint when the
grant is written, as the built-in stores do; see
[what a backend can rely on](plugins.md#what-a-backend-can-rely-on).

## Writing an audit sink for it

**The write is on the request path.** A decision's record is written before the callable
runs, and under the default [`fail_mode`](concepts.md#fail-modes) a sink that cannot take it
refuses the call. The sink's latency is therefore request latency, and its availability is
the availability of every governed call; [when the sink is down](audit.md#when-the-sink-is-down)
covers the choice.

**Write within the request.** A sink that queues records and flushes them from a background
thread assumes the process keeps running after the response. A runtime that freezes the
instance once the response is returned breaks that assumption: the queue sits in frozen
memory, and is gone if the instance is reclaimed before it thaws. Such a sink has also
answered `write()` before anything durable happened, which is the one thing fail-closed
depends on it not doing. Make the durable write inside `write()`, and raise
`AuditUnavailable` when it fails.

**Decide what the chain is.** A trail continues an existing chain only when the sink can
report its tail, and it shares one chain between writers only when the sink offers
`exclusive()`. A sink with neither starts a new chain at sequence zero on every cold start.
`SqliteAuditSink` is the shipped example of one chain across many writers — its `exclusive()`
is a database transaction around the read of the tail and the insert — and the same shape
over a networked database gives many instances one chain, at the price of serializing their
audit writes. The three optional members are described under
[what a backend can rely on](plugins.md#what-a-backend-can-rely-on).

## On a host that keeps its disk

Where the disk does persist, `jsonl://` is a complete answer for audit, and a log that is
written for years should not be one file. `jsonl://./var/audit.jsonl?rotate=64MB`, or
`?rotate=daily`, closes the file as a numbered segment and carries the hash chain across the
cut; reports and verification read the segments as one log. See
[rotating the log](plugins.md#rotating-the-log), and
[retention](plugins.md#retention-deleting-old-segments) for deleting old segments without
losing the ability to tell that from tampering.
