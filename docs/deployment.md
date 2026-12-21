# Deployment

**In one minute.**

- sentrykit runs inside your process, and there is no service to stand up. Deploying it
  means deciding where the policy text comes from, where grants live and where audit records
  go, and where a budget is counted if a policy declares one.
- The page names the shipped backends that fit each shape: one process, several worker
  processes on one host, and many instances that share no disk.
- For instances that share no disk, `s3://` keeps grants and audit records in one bucket.
  The project has not run it against a real bucket, it makes network requests on the request
  path, and the bucket has to deny deletion under the audit prefix.
- A budget on that shape needs a counter store you supply.

**Read this when** you are deciding which backends a deployment needs, above all for
containers or functions that share no disk. **Before it:** [Plugins & extensions](plugins.md)
and [Audit & compliance](audit.md). **After it:** the [API reference](api/index.md).

A decision is evaluated in the process that asked for it, against policies it parsed at
startup. So *where does it run* comes down to three questions — where the policy text comes
from, where grants live, and where audit records go — and each is a
[backend you name by DSN](plugins.md), a `scheme://target` string such as
`sqlite://./var/sentrykit.db`. A deployment whose policies declare a
[budget](policies.md#budgets), a limit on how much of an action may be spent in a window, has
a fourth: where the budget is counted.

Most of this page is about one shape: many instances that share no disk, such as containers
behind a load balancer or a function runtime.

## Which backend fits which shape

A *shape* is how many processes serve your application and whether they share a disk. The
columns are the four things to place: the policy text, the [grants](glossary.md#grant) that
say what each caller may do, the audit records, and the counters behind any budget.

| Shape | Policies | Grants | Audit | Budget counters |
| --- | --- | --- | --- | --- |
| One process | `file://` or `pack://` | `memory://`, or `jsonfile://` to outlive it | `jsonl://` | `memory://`, or `sqlite://` to outlive it |
| Several worker processes on one host | `file://` or `pack://` | `sqlite://` | `sqlite://` or `jsonl://` | `sqlite://` |
| Many instances that share no disk | `file://` or `pack://` | `s3://` | `s3://` | a store you supply |

The last column applies only where a policy declares a budget. Where none does, no counter
store is wired and none is needed. `s3://` is behind an extra, `sentrykit[s3]`; everything
else in the table ships with the core.

**One process.** `memory://` grants live and die with the process, which suits tests and a
service whose grants are seeded at startup. `jsonfile://` keeps them in one JSON document,
replaced atomically and re-read when it changes, so a `sentrykit grant` run from another shell
reaches the running service without a restart. Its limit is one *writing* process at a time:
two processes granting at the same moment can lose one of the grants. A `memory://` counter
store counts what this process spent and forgets it when the process exits, so a restart
starts every window again; `sqlite://` keeps the count across one.

**Several worker processes on one host.** `sqlite://` is built for this, as a grant store and
as an audit sink: every grant mutation is one transaction, and the database orders the audit
chain, the [hash chain](audit.md#the-hash-chain) that links each record to the one before.
`jsonl://` also serves several workers, because its writers take a lock beside the log and
share one chain. Both coordinate through the local operating system, so neither is for a
network filesystem. Build them in each worker rather than before the server forks, which is
when it copies itself into worker processes. A SQLite connection cannot follow a fork, and a
JSONL sink takes its lock through a file handle that a forked child would share with its
parent. See [the SQLite backends](plugins.md#the-sqlite-backends) and
[the JSONL sink](audit.md#the-jsonl-sink-several-writers-one-chain).

Budget counters have to be `sqlite://` here, and this is the row where the wrong choice is
silent. A `memory://` counter store works in every worker, each one counting its own calls,
so a budget of 500 a day behind four workers is 2,000 a day and nothing reports it. The
SQLite counter store makes each charge one transaction against one database, so the workers
share one count.

**Many instances that share no disk** — function runtimes, containers that scale out and to
zero. Four things are true here:

- **The decision path fits as it is.** Policies are reviewed `.cedar` text. They ship inside
  the deployment package and load through `file://`, or they come from
  [`pack://`](policies.md#the-shipped-policy-pack), which ships inside the library. They are
  parsed once, at `install()`, and a decision after that is evaluated in memory.
- **The grant stores and audit sinks of the rows above do not.** They keep their data in
  memory or on local disk, and on these runtimes local disk belongs to one instance and goes
  when the instance does. A grant written through `jsonfile://` or `sqlite://` is seen by the
  instance that wrote it and by no other. An audit log written through `jsonl://` or
  `sqlite://` is lost when its instance is reclaimed.
- **`s3://` is the grant store and the audit sink for this shape.** Both keep their state in
  one bucket that every instance reaches: a grant made through one instance is in force on
  the next request of every other, and all of them write one audit log with one hash chain.
  [Grants and audit in a bucket](#grants-and-audit-in-a-bucket) says what that costs and what
  the bucket has to be configured to refuse. Read it before choosing this backend.
- **Neither do the built-in counter stores,** for the same reason and with a sharper
  consequence. A count kept in an instance's memory or on its disk is that instance's alone,
  so every instance allows every budget in full and the limit in force is the declared one
  times however many instances are running. A budget on this shape needs a
  [counter store the host supplies](plugins.md#the-counter-store), over something every
  instance reaches and that can add and compare in one atomic step. The repository carries a
  sample of one over DynamoDB, under `examples/counter_store_dynamodb/`: code to copy and
  adapt, not a backend that ships.

A host that would rather keep grants in the database the service already uses, or send audit
records to a log it already runs, supplies its own backend through the `GrantStore` and
`AuditSink` Protocols and their entry points. The core cannot tell it from a shipped one. See
[writing a third-party backend](plugins.md#writing-a-third-party-backend). The two sections
near the end of this page say what each has to get right.

One built-in arrangement does work unchanged: a `jsonfile://` document that ships *in* the
package. The store writes only when a grant is made, so every instance reads the same grants
from its own read-only copy. Changing a grant is then a deployment, and so is revoking one.

## Grants and audit in a bucket

```bash
pip install 'sentrykit[s3]'
```

```python
install(
    policy_source="file://./policies",
    grant_store="s3://my-bucket/sentrykit",
    audit_sink="s3://my-bucket/sentrykit",
)
```

The address is `s3://BUCKET/PREFIX`, and both backends take the same one. Every instance
wired this way reads and writes the same objects, and nothing else is shared between them:
no lock service, no database, no queue.

**How it has been verified.** Against an S3 emulator running in the test process, and against
an in-memory reference that the emulated adapter is compared with operation for operation.
**The project has not run it against a real bucket.** The two things it relies on S3 for are
documented S3 behaviour: a `PutObject` with `If-None-Match: *` or `If-Match` is accepted for
exactly one of several concurrent writers, and a listing made after a write includes it. The
emulator does not have the first property under concurrency, so the tests give it one request
at a time; they show what the backend does with a refusal, and S3 is trusted to refuse.

Run the [conformance kit](plugins.md#the-conformance-kit) against a bucket of yours before
relying on this backend. It holds a real bucket to exactly what the emulator is held to:

```python
from uuid import uuid4

from sentrykit.remote.objectstore import ObjectAuditSink, ObjectGrantStore
from sentrykit.remote.s3 import S3ObjectStore
from sentrykit.testing.conformance import check_audit_sink, check_grant_store

BUCKET = "a-bucket-you-can-write-to"

sinks = check_audit_sink(
    lambda: ObjectAuditSink(S3ObjectStore(BUCKET), prefix=f"conformance/{uuid4().hex}/audit"),
    peer=lambda first: ObjectAuditSink(S3ObjectStore(BUCKET), prefix=first.prefix),
)
stores = check_grant_store(
    lambda: ObjectGrantStore(S3ObjectStore(BUCKET), prefix=f"conformance/{uuid4().hex}/grants"),
    peer=lambda first: ObjectGrantStore(S3ObjectStore(BUCKET), prefix=first.prefix),
)
print(sinks.render())
print(stores.render())
```

Each check works under a prefix of its own, and `peer` opens a second backend with its own
client on the same prefix, as a second instance would. The run leaves a few hundred small
objects under `conformance/` for you to delete. A failure there is a bug worth reporting.

### What it costs

A decision is evaluated in memory, in well under a millisecond. A round trip to a bucket
is a network request, and this backend makes them on the request path:

| When | Requests to the bucket |
| --- | --- |
| An instance starts | Four: one read for the entity graph, and three to find the end of the audit log, whatever its length up to a million records. Two for a deployment that has written nothing yet. |
| A request | One read: the caller's grants. |
| A recorded decision | One write, when this instance wrote the previous record. |
| A recorded decision, after another instance has written | Four: the write that is refused, a read of what is there, a listing past it, and the write. Five if more than one record was written meanwhile. |
| A grant or a revocation | Two: a read and a conditional write. Two more each time another administrator changed the same principal in between. |
| Reading the log back | One read per record, and one listing per thousand records. |

The fourth row is the usual one when several instances record decisions in turn. An instance
knows where the log ends only as of its own last write, so the first attempt after somebody
else's record is refused, and the record is chained again on the new end of the log. That is
how many writers keep one chain without a lock. It happens up to sixteen times for one
record; a record that still has not landed is a failed write, and under the default
[`fail_mode`](concepts.md#fail-modes) the call it describes is refused.
[How many records one log admits](#how-many-records-one-log-admits) says when that happens.

So the number of decisions you record decides what this backend costs you, and the default
records every one. [Recording the exceptions](audit.md#recording-less-in-production) is the
setting to reach for: a clean allow then writes nothing, and the actions that must always be
on the record are named one by one.

Reading the log back, for a report or to verify the chain, is one request per record. A time
window narrows what a report shows and not what is read: every record is still fetched. A
year of decisions is a long read, so plan for a copy of the log somewhere cheaper to scan if
you report often.

### How many records one log admits

The audit log is one chain, so it admits one record at a time across every instance of the
deployment, however many there are. What counts is how many decisions the whole deployment
*records* in a second, not how many requests it serves, and the unit is a round trip to the
bucket, so measure yours.

- **The pace.** A writer that lost a position needs three requests to try the next one: a
  read of what is there, a listing past it, and the write. So with several instances
  recording, the log as a whole lands about one record per three round trips, shared by
  every instance. With a round trip of 50 ms that is a handful of records a second for the
  whole deployment. More instances do not raise it. They wait, and a write that is one round
  trip on a quiet log is several on a busy one and tens at worst.
- **When a record is refused.** A record is chained again sixteen times, so it is refused
  once it has lost its position seventeen times, each time to another writer's record. A
  burst shows it most plainly: sixteen records made at the same moment all land, one after
  another, and of a larger burst about the first seventeen land and most of the rest are
  refused.
- **At a steady rate.** Refusals begin as the deployment's rate nears that pace. Well under
  it, at one record per four round trips, none was refused at any number of instances
  tried. Near it a small share of records was refused, and well past it roughly a quarter.
- **An instance that records without a pause** keeps the position. It knows where the log
  ends and needs one request where the others need three, so it tends to win again, and a
  few instances writing back to back are enough for the others to lose a record now and
  then.

A refused record is not a silent one. The write fails the way any audit write fails, the
call is refused under the default `fail_mode`, and the log that results verifies as one
chain, which held in every run of the measurement.

This describes the algorithm and not S3. The source repository carries the script behind
it, `scripts/measure_audit_contention.py`: it runs the provider-neutral code over an
in-memory store with a fixed delay on every operation, many instances in one process, and
prints its results in round trips. A real bucket's round trips vary, and the slow ones count
for more.

So keep the deployment's recorded decisions under one per four round trips.
[Recording the exceptions](audit.md#recording-less-in-production) is what does that for a
large deployment: its clean allows then write nothing, and only refusals, narrowed calls and
the actions you name reach the log. A deployment that has to record every decision at a
higher rate than this needs a different sink.

### The calls block

Every one of those requests is a blocking call made by `boto3`, inside `get_principal` and
inside the audit write.

- **One request per instance** — a function runtime, a worker that serves requests one at a
  time, a thread per request. Nothing is waiting behind the call but the request that made
  it. This is the shape the backend is built for.
- **An event loop** — an ASGI server, an MCP server. The read of the caller's grants at the
  boundary and the audit write inside the protected call each hold the loop for the length
  of a round trip, and every other request on that loop waits. sentrykit does not move these
  calls off the loop. Measure the pause before choosing this backend for such a server; more
  worker processes, each serving fewer requests at once, shorten the queue behind it.

The timeouts and the retries of a transient failure are `boto3`'s. For others, build a client
with the `botocore` configuration you want and pass the backends in built:
`S3GrantStore("my-bucket", "sentrykit", client=client)` and
`S3AuditSink("my-bucket", "sentrykit", client=client)`.

### What is in the bucket

```text
sentrykit/grants/principals/<principal>.json    one document per principal: their grants
sentrykit/grants/entities.json                  the seeded entity graph, if any
sentrykit/audit/000000000001/000000001523.json  one object per audit record
```

An audit record's name is its sequence number, and a thousand records share a prefix, so the
names list in the order the records were written. A [principal](glossary.md#principal)'s
document is named by an
encoding of the principal's type and id, and a grant's id ends with the same encoding: that
is how `sentrykit revoke <id>` finds the document with one read. It also means a grant id
tells anyone who decodes it whose grant it is.

Nothing else may be kept under the prefix, and the bucket must be a general purpose bucket: a
directory bucket does not list names in order.

The entity graph is the nodes you seed with `add_entity`, read once when an instance starts.
Unlike the file-backed stores, this one does not add the roles and parents that grants point
at, because finding them would mean reading every principal's document at each start. Cedar
resolves `principal in Role::"support"` without being given the role as a node; seed a node
when it has parents or attributes of its own.

### Credentials and permissions

Credentials come from `boto3`'s own chain — the environment, the shared configuration files,
the role of the instance or the function — and from nowhere else. An address that carries
any, as in `s3://key:secret@bucket/prefix`, is refused, and the error does not repeat it.
`?region=` names the bucket's region where the environment does not, and `?endpoint_url=`
sends requests somewhere other than AWS: an emulator, or a store that speaks the S3 protocol
and honours both conditional writes.

An instance needs three actions and should be given no others:

| Action | On | For |
| --- | --- | --- |
| `s3:GetObject` | the objects under the prefix | reading grants and audit records |
| `s3:PutObject` | the objects under the prefix | writing an audit record; making and revoking grants |
| `s3:ListBucket` | the bucket, limited to the prefix | finding the end of the log; reading it back; listing grants |

An instance that only decides and records — one that never runs `sentrykit grant` — needs
`s3:PutObject` on the audit prefix alone, and is better without it on the grants.

**Deny `s3:DeleteObject` on the audit prefix, to everyone.** The hash chain shows a record
that was altered and a record removed from the middle. It cannot show a record removed from
the end, because nothing is left that says it was there; and a writer that finds the last
record gone writes the next one in its place. Whoever can delete under the audit prefix can
therefore shorten the log, and whoever can write to the grants prefix can grant themselves
anything. Treat write access to the bucket as administrative access to the application.

**S3 Object Lock in compliance mode is the layer beneath that.** It keeps every version of
every record for the retention period you set, and nobody can remove one before then, the
account's root user included. It guards what the chain cannot: that the records exist. It
does not replace the denial above. Object Lock needs versioning, and on a versioned bucket a
delete does not remove the record, it leaves a marker over it. The record then reads as
absent, a write that asks for the name to be absent succeeds over the marker, and the log a
reader lists has a different record at that position and verifies. The original is still in
the bucket's version history, which is where an investigation would find it. With deletion
denied, no marker can be placed.

### `?cache=` and what it delays

With no cache, which is the default, every request reads the caller's grants from the bucket,
so a revocation made anywhere is in force on the next request everywhere.

`s3://my-bucket/sentrykit?cache=30` lets each instance answer from its own copy of a
principal's grants for up to thirty seconds. That saves the read on a busy instance. It also
means that **a revocation made through another instance, or from the command line, keeps
being honoured for up to thirty seconds on every instance that holds a copy**, and so does
the absence of a grant that was just made. Nothing reaches into a running instance to clear
its copy. The number you put there is how long a revoked caller keeps their access; choose it
with whoever revokes access. A change made through an instance is seen by that same instance
at once.

The cache is the grant store's option. The audit sink has none.

### In a fan-out

`audit_sink=["s3://…", "jsonl://…"]` writes each record to both, and changes one thing
about the first. The trail looks for the end of the log before every record, which is one
more listing per record, and a read as well when another instance has written. When two
instances still reach for the same position at the same moment, the bucket refuses the one
that lost before any other sink has been written, so the record is chained again and lands
in both. Put `s3://` first: a fan-out keeps its chain in its first sink, and only the first
sink's refusal is read that way.

## Wire it at module level

`install()` reads and parses the policies, builds the entity graph and opens the backends.
Call it where the module is imported, so it runs once per cold start — the moment a new
instance loads your code — and every invocation the instance serves afterwards reuses the
result:

```python
# handler.py
from pathlib import Path

from sentrykit import EntityRef, establish, install, protect

POLICIES = Path(__file__).parent / "policies"

governor = install(                               # once per cold start
    policy_source=f"file://{POLICIES.as_posix()}",
    grant_store="s3://my-bucket/sentrykit",
    audit_sink="s3://my-bucket/sentrykit",
)


@protect(action='Action::"tool.search_orders"', resource='Tool::"orders"')
def search_orders(customer_id: str, region: str = "eu", limit: int = 100) -> dict[str, object]:
    ...


def handler(event, context):
    principal = governor.grants.get_principal(EntityRef("User", event["subject"]))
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

`install()` itself is worth timing the same way, with a clock around the call, once your
backends are in it: opening a connection is usually the larger part. With `s3://` it also
imports `boto3`, a sizeable import of its own that the measurement above does not include,
and makes the first requests to the bucket.

## A copy on temporary disk buys nothing

It is tempting to save the parsed policies, or the last grants read, to the function's
temporary directory. That directory has the lifetime of the instance, which is the lifetime
of the memory the policies are already held in. No process will ever read the copy that does
not already have the original. For grants it is worse than useless: it is a second place for
a revoked grant to survive.

If your policies come from somewhere remote, through a policy source of your own, fetch them
at cold start and keep them in memory.

## Writing a grant store for it

Where `s3://` does not fit — the grants belong in a database the service already has — the
store is yours to write, and this is what it has to get right.

`get_principal` runs on every request. A framework provider calls it at the boundary to turn
an identity into a principal — roles, parents, attributes and argument constraints, with
expired and revoked grants already left out. So its latency is part of every request, and
it should be one read by key.

**Default to no cache.** A cache in front of that read delays a revocation by the cache's
lifetime, separately on every warm instance, and nothing reaches into a warm instance to clear
it. If the read is too slow to do every time, prefer checking a cheap version marker over
trusting a timer. The `sqlite://` store does that: it holds its grants in memory and re-reads
them when a change counter in the database moves, which costs a decision one single-row read
when nothing has changed. If you do use a timer, its length is your revocation delay; write
that number down where the people who revoke access will see it.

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
report its tail. A sink that reports none starts a new chain at sequence zero on every cold
start. And a sink that several instances write to keeps one chain between them in one of two
ways. It can be held: `SqliteAuditSink` offers `exclusive()`, a database transaction around
the read of the tail and the insert, and the same shape over a networked database gives many
instances one chain at the price of serializing their audit writes. Or it can refuse a
position that another writer took, by raising `AuditConflict` from `write`, and leave the
trail to chain the record again: that is how the `s3://` sink works, with a write that
succeeds only if the object is absent. Both are described under
[what a backend can rely on](plugins.md#what-a-backend-can-rely-on), and the
[conformance kit](plugins.md#the-conformance-kit) checks either by its outcome.

## On a host that keeps its disk

Where the disk does persist, `jsonl://` is a complete answer for audit, and a log that is
written for years should not be one file. `jsonl://./var/audit.jsonl?rotate=64MB`, or
`?rotate=daily`, closes the file as a numbered segment and carries the hash chain across the
cut; reports and verification read the segments as one log. See
[rotating the log](plugins.md#rotating-the-log), and
[retention](plugins.md#retention-deleting-old-segments) for deleting old segments without
losing the ability to tell that from tampering.
