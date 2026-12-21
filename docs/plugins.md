# Plugins & extensions

**In one minute.**

- Everything sentrykit talks to on the outside is a plugin: where policies come from, where
  grants live, where audit records go, where budgets are counted, and how a framework
  establishes context.
- A backend is addressed by a DSN, a `scheme://target` string, and the built-in backends are
  registered by exactly the path a third-party one uses.
- This page describes the backends that ship: the JSONL audit sink, the SQLite backends, the
  counter stores and object storage. It also shows how to write and register your own.
- A conformance kit holds a backend to what it owes beyond its method signatures, and the
  page says what the kit does not check.

**Read this when** you are choosing a backend, or writing one for storage sentrykit does not
ship. **Before it:** [Concepts](concepts.md) and [Audit & compliance](audit.md). **After it:**
[Deployment](deployment.md).

All five kinds of plugin use the same four pieces, so *add a sink* and *add a framework* are
the same shape of task.

1. A `Protocol` contract in `sentrykit.stores.base`: a class that lists the methods a backend
   must have. A backend satisfies it by having those methods, with no base class to inherit.
2. A name, which doubles as a DSN scheme: the part before `://` in an address such as
   `jsonl://./var/audit.jsonl`.
3. An in-process `register_*` decorator.
4. An `importlib.metadata` entry point, so an installed package self-registers.

The built-in backends use exactly this path. There is no privileged import for them — if
there were, "built-in and third-party are indistinguishable to the core" would be a slogan
rather than a property.

## The five extension points

What each kind is for:

- A [policy source](glossary.md#policy-source) supplies the Cedar policy text.
- A [grant store](glossary.md#grant-store) holds the grants: roles, memberships and
  per-principal argument constraints.
- An [audit sink](glossary.md#audit-sink) stores the audit records.
- A [counter store](glossary.md#counter-store) keeps the count for each budget.
- A [context provider](glossary.md#provider) connects a framework to sentrykit, and
  establishes who is calling.

| Kind | Protocol | Entry-point group | Ships with |
| --- | --- | --- | --- |
| Policy source | `PolicySource` | `sentrykit.policy_sources` | `file`, `pack` |
| Grant store | `GrantStore` | `sentrykit.grant_stores` | `jsonfile`, `memory`, `sqlite`, and `s3` with the `s3` extra |
| Audit sink | `AuditSink` | `sentrykit.audit_sinks` | `jsonl`, `memory`, `sqlite`, and `s3` with the `s3` extra |
| Counter store | `CounterStore` | `sentrykit.counter_stores` | `memory`, `sqlite` |
| Context provider | `ContextProvider` | `sentrykit.context_providers` | `fastapi`, `flask`, `mcp`, `pydantic-ai` |

A counter store is needed only where a policy declares a [budget](policies.md#budgets), a
limit on how much of an action may be spent in a window, and it is required there. See
[The counter store](#the-counter-store).

`s3` keeps grants and audit records in a bucket, for instances that share no disk. It is
registered whether or not its SDK is installed, and building one without it raises a
`ConfigurationError` that names the extra: `pip install 'sentrykit[s3]'`. What it costs and
how the bucket has to be configured is on the
[deployment page](deployment.md#grants-and-audit-in-a-bucket).

## Addressing a backend: the DSN

```
scheme://target?option=value&other=value
```

The scheme selects the backend; everything after it is that backend's business.

```python
"file://./policies"                      # a directory of .cedar files
"pack://"                                # the shipped policy pack
"pack://rbac,ownership"                  # ... just those two patterns
"file://./policies?validate=false"       # skip schema type-checking at load
"jsonl://./var/audit.jsonl?fsync=true"   # durable append-only log
"jsonl://./var/audit.jsonl?rotate=64MB"  # ... cut into segments, one chain across them
"jsonfile://./var/grants.json"           # durable grant store, shared across processes
"sqlite://./var/sentrykit.db"            # audit sink, grant store or counter store, for several workers
"s3://my-bucket/sentrykit"               # grant store or audit sink, for instances that share no disk
"s3://my-bucket/sentrykit?cache=30"      # ... answering a principal's grants from a copy for 30 s
"memory://"                              # in-process grant store, audit sink or counter store
"memory://tenant-a"                      # ... with a namespace, for routed composites
```

DSNs are parsed by hand rather than with `urllib.parse`, because targets are usually
filesystem paths and a URL parser reads the `D:` of `file://D:/policies` as a host and
mangles it. Splitting on the first `://` and the first `?` keeps a Windows path intact.

## Wiring them up

`install()` takes a DSN, a list of DSNs, or an already-built instance for each kind:

```python
from sentrykit import install

install(
    policy_source="file://./policies",
    grant_store="memory://",
    audit_sink="jsonl://./var/audit.jsonl",
)
```

Pass a list and you get a composite, one object that stands for all of them. It satisfies the
same `Protocol`, so the decision path never learns how many were configured:

```python
install(
    policy_source=["file://./policies/base", "file://./policies/tenant-a"],
    audit_sink=["jsonl://./var/audit.jsonl", "memory://"],
)
```

Or build the object yourself when a DSN cannot carry what you need — credentials, a client
you already own, a handle a test wants to keep:

```python
from sentrykit.stores import InMemoryAuditSink

sink = InMemoryAuditSink()
install(POLICIES, audit_sink=sink)
assert sink.records          # the test still holds the reference
```

### Composite semantics

| Kind | How several combine |
| --- | --- |
| `PolicySource` | **Union.** Policies are concatenated in a fixed order and declared ids are namespaced `<source>/<id>`. There is deliberately **no source precedence** — an override is a Cedar `forbid`, and forbid always wins, so ordering cannot change a decision. |
| `GrantStore` | **Merge by precedence** (earlier stores win per field; roles and parents union) *or* **route by namespace** when every member declares one. |
| `AuditSink` | **Fan out.** `?on_error=primary-durable` (default) requires the first sink to succeed and logs the rest's failures; `?on_error=all-or-nothing` reports any failure. |
| `CounterStore` | **They do not.** Exactly one is wired, as for a context provider: a call is charged against every budget that applies or against none, and that cannot be promised across two stores. A list is a `ConfigurationError`. |

## The JSONL audit sink

`jsonl://` appends one JSON object per line to a file it never rewrites.
[Audit & compliance](audit.md#the-jsonl-sink-several-writers-one-chain) covers how several
writers share one chain — the [hash chain](audit.md#the-hash-chain) that links each record to
the one before — and what a crash mid-write leaves behind. This section is the address and
the files on disk.

| Option | Meaning |
| --- | --- |
| `fsync=true` | Force each record to disk before the write is acknowledged. Off by default: a flushed record already survives the process dying, and only a machine crash can lose it. |
| `rotate=64MB` | Close the file as a segment before the record that would take it past this size. `KB`, `MB` and `GB` are multiples of 1024, and a bare number is a count of bytes. |
| `rotate=daily` | Close the file as a segment before the first record stamped on a later UTC day than the records already in it. |

Any other value of `rotate` is a `ConfigurationError` when the sink is built, never a log
that quietly does not rotate. Leave the option out and the log is one file for as long as it
is written to, and no segment is ever made.

### Rotating the log

```python
install(
    policy_source="file://./policies",
    audit_sink="jsonl://./var/audit.jsonl?rotate=64MB",
)
```

```text
var/audit.0000000000-0000001523.jsonl    a segment: records 0 to 1523
var/audit.0000001524-0000003101.jsonl    the next one
var/audit.jsonl                          the active file
var/audit.jsonl.lock
```

A rotation is one rename, made under the lock that already orders the writers and
immediately before the write that would cross the threshold. The active file takes a name
carrying the sequence range it holds, zero-padded so a directory listing sorts in chain
order, and the record is written to a new file at the original path. Nothing is copied and
nothing is rewritten.

**The chain does not notice.** The first record of the new file carries the next sequence
number and links to the last record of the segment, exactly as it would have in one file. A
sink that starts and finds the active file empty or missing takes the chain's tail, its last
record, from the newest segment. So a process that stops between the rename and the next write
leaves a log the next start resumes, rather than a second chain beginning at zero.

**What goes in a segment.** By size, as many whole records as fit: a record larger than the
threshold gets a file to itself, and a file is never cut inside a record. By day, the day is
the UTC day of each record's own `timestamp`, so a segment holds the records stamped on one
day. When two workers straddle midnight, a record stamped just before it can land just after
the first record of the new day; it stays in the new file and does not start another.

**Reading is unchanged.** `query()` yields the segments in chain order and then the active
file, `verify()` walks all of it, and `sentrykit audit-report` reads through `query()`, so a
window that spans a rotation sees every record. A reader finds the segments by name whether
or not its own DSN says `rotate`. `sink.segments()` returns their paths, oldest first.

`verify()` also holds each segment to its name, because the name is what orders the files:

| What was done to a rotated log | `verify()` |
| --- | --- |
| A segment removed from the middle, or the newest one removed | fails at the first record after the gap |
| A record edited inside an old segment | fails at that record |
| Two segments given each other's names, or one renamed to another range | fails, naming the file |
| A segment renamed to something that is not a segment name | fails: its records are missing |
| The oldest segments removed | fails, unless you pass `whole=False` — see below |

**Give every sink on the path the same DSN.** A sink told to rotate opens the active file for
each record, inside the lock, because Windows will not rename a file that any handle has
open. A sink on the same path with no `rotate` keeps its handle for as long as it is open —
a report run with such a DSN included — and a reader part-way through the active file holds
one too. Where that stops the rename the rotation is postponed, not
failed: the record is appended where it is, a warning goes to the `sentrykit.stores.jsonl`
logger, and the rename is tried again on a later write. Elsewhere the rename goes ahead and
the other sink follows it to the new file. Either way no record is refused over a rotation.

The lock is the one described under [Audit & compliance](audit.md#the-jsonl-sink-several-writers-one-chain):
advisory, and good for the writers on one machine.

### Retention: deleting old segments

Deleting the **oldest** segments is how a rotated log is kept to a size, and it is a
legitimate operation. Two things follow from it, by design:

- `verify()` fails afterwards. Its default, `whole=True`, means *from the first record ever
  written*, and that record is gone.
- `verify(whole=False)` passes on what remains, which still has to be one unbroken run.

What remains looks the same whether a retention job removed the front of the log or somebody
else did. What tells the two apart is the point the surviving records link back to, kept
somewhere the log's writer cannot reach:

```python
from sentrykit.stores import JsonlAuditSink

with JsonlAuditSink("./var/audit.jsonl", rotate="64MB") as sink:
    for segment in sink.segments()[:-30]:      # keep the newest thirty
        segment.unlink()
    kept = sink.anchor()    # ChainAnchor(sequence=1524, prev_hash='5d0c...')
```

`anchor()` returns the sequence number of the oldest record the log still holds and that
record's `prev_hash`, which is the `record_hash` of the newest record deleted. It reads one
line, however long the log is. File it, outside the log, with the date and the reason for
the deletion. From then on the log is intact when both of these hold:

```python
assert sink.verify(whole=False).ok
assert sink.anchor() == kept          # the anchor on file: nothing more has gone from the front
```

Three rules keep a retention job from damaging the chain:

- Delete whole segments, oldest first. A gap anywhere else is a broken chain.
- Never delete the newest segment. Until the first record after a rotation is written, that
  segment is the only place the chain's tail exists.
- Never edit, truncate or rename one. A segment's name and contents are both checked.

Deleting a segment does not disturb a writer. A report or a verification that is part-way
through the log when one of its segments disappears stops with `AuditUnavailable` rather than
skipping it; run it again. And the anchor covers the front of the log only: records removed
from the **end** leave nothing behind, with or without rotation, which is why
[the last record's hash](audit.md#what-the-chain-detects-and-the-one-thing-it-cannot) belongs
outside the log too.

## The counter store

A [budget](policies.md#budgets) is declared in a policy file and counted in a counter store.
It is the one store a decision *writes*: one small update for each call a budget applies to.

```python
install(policy_source="file://./policies", counters="sqlite://./var/sentrykit.db")
```

`counters=` takes a DSN or a built instance, and defaults to the `counter_store` setting,
`SENTRYKIT_COUNTER_STORE`. Nothing else is assumed. A policy set that declares a budget with
no counter store wired is a `ConfigurationError` when the governor is built. The only store
that could be made from nothing lives in one process, and a deployment with four workers
would then allow every budget four times.

| DSN | Counts | For |
| --- | --- | --- |
| `memory://` | in this process, until it exits | A test, an example, a service that is one process. **Each worker process holds its own**, so behind a server that runs several it multiplies every budget by the number of workers. |
| `sqlite://path` | in a SQLite database on local disk | Several worker processes on one host. Options are `synchronous=full` or `normal` and `timeout=`, as for the [other SQLite backends](#the-sqlite-backends), and the file may be the one the audit sink and the grant store use. |

Instances that share no disk — containers behind a load balancer, serverless functions —
need a counter store the host supplies, over whatever they do share. A worked example of
one is in the repository under `examples/counter_store_dynamodb/`: a counter store on
DynamoDB in which a charge is one `TransactWriteItems` request, with one conditional update
for each budget the call is counted against. It is sample code and not a shipped backend:
it is not in the installed package, nothing registers it, and it is verified against an
emulator and not against a real account. Copy it into a package of your own, register it
as below, and run the conformance kit over it against your own table; its README lists
what to check first.

The contract is two methods:

```python
from collections.abc import Sequence
from datetime import datetime
from decimal import Decimal

from sentrykit.budgets import BudgetCharge, ChargeResult, spend


class OurCounterStore:
    name = "ours"

    @classmethod
    def from_dsn(cls, dsn) -> "OurCounterStore": ...

    def charge(self, charges: Sequence[BudgetCharge], *, now: datetime) -> ChargeResult:
        """Spend every charge, or none of them."""

    def usage(self, charges: Sequence[BudgetCharge]) -> tuple[Decimal, ...]:
        """Read each window's usage, changing nothing."""
```

A `BudgetCharge` is everything a store needs and nothing it has to work out: `key` (the id of
the declaring policy), `subject` (a [principal](glossary.md#principal)'s uid, or `*` for a
shared budget),
`window_start` and `window_seconds`, `limit` and `amount`. A store keeps one number for each
`(key, subject, window_start)`. The engine has already decided which budgets apply, which
window the call falls in and how much it spends.

What a store owes is **atomicity**: a charge happens as a whole or not at all, and no other
charge comes in between. `charge`:

- applies a line only if that window's usage plus the amount does not exceed the limit;
- applies all the lines only if every one can be applied;
- does the reading, the comparing and the writing as one step no other charge can interleave
  with — across every process sharing the store.

Two calls racing for the last unit of a budget must not both be told it was theirs. `charge`
returns `ChargeResult(charged, usage)`: whether the lines were applied, and each window's
usage, including this call when they were and as it stood when they were not.

Three smaller rules:

- **Add with `spend`.** Usage is a decimal number, and `sentrykit.budgets.spend` is the exact
  sum every backend makes. Keep the number as text or as a decimal type, never as a binary
  float.
- **Drop a window once it is over.** A window has ended when `window_start + window_seconds`
  is at or before `now`. Nothing reads it again.
- **Raise when the store cannot be read or written, whatever the exception.** The engine
  treats anything raised as an engine failure, which
  [`fail_mode`](policies.md#when-the-counter-store-fails) arbitrates. A failure must never be
  reported as "no room", and a usage that cannot be read must never be reported as zero. The
  shipped stores raise `CounterUnavailable`.

Register it like any other backend, under the `sentrykit.counter_stores` entry-point group or
with `register_counter_store` from `sentrykit.registry`:

```toml
[project.entry-points."sentrykit.counter_stores"]
ours = "ourpackage.counters:OurCounterStore"
```

## The SQLite backends

`sqlite://` names three backends, an audit sink, a grant store and a
[counter store](#the-counter-store), built on the standard library's `sqlite3` and nothing
else. What follows is about the first two. They are for **several worker processes on one host**,
which is where the file backends stop. `jsonl://` coordinates its writers with an advisory
lock beside the log, and `jsonfile://` replaces a whole document, so two processes granting at
the same moment can lose one of the grants.

```python
install(
    policy_source="file://./policies",
    grant_store="sqlite://./var/sentrykit.db",
    audit_sink="sqlite://./var/sentrykit.db",   # one database may hold both
)
```

The path follows the rule every file DSN here follows: what comes after `sqlite://` is the
path as the operating system reads it. `sqlite://./var/sentrykit.db` is relative,
`sqlite:///var/lib/sentrykit.db` is absolute, and `sqlite://D:/var/sentrykit.db` is a Windows
drive path. That is not SQLAlchemy's convention, in which three slashes mean a relative path.

| Option | On | Meaning |
| --- | --- | --- |
| `synchronous=full` or `normal` | sink, counter store | Whether a commit is forced to disk before the write is acknowledged. `full` is the default. |
| `timeout=10` | all three | Seconds a write waits for another writer before it fails. |
| `name=`, `namespace=` | store | As for `jsonfile://`: a name for provenance, a namespace for a routed composite. |

**The database orders the chain.** The sink's `exclusive()` is `BEGIN IMMEDIATE` followed by
a read of the last row, and the write made inside it is the insert and the commit. SQLite
admits one writer at a time, so however many processes append, each chains on the tail the
one before it committed. The primary key on the sequence refuses a second record at the same
position, even from a writer that skips the protocol. A backend over a networked database
has the same shape with its own transaction in place of SQLite's, which is what makes this
sink the one to read before writing that backend.

**Every grant mutation is one transaction** that inserts or marks one row, so grants made at
the same moment all land. The store extends the in-memory store exactly as `jsonfile://`
does, so expiry, revocation and the checks a grant must pass at the write are the same code
in all three. Grants are held in memory in each process and re-read when a change counter in
the database moves, which costs a decision one single-row read when nothing has changed. A
row changed by hand moves the counter too, so a running process sees it.

**A budget charge is one transaction.** The counter store takes the write lock, reads the
usage of every budget the call is counted against, and writes all of them or none before it
commits. However many workers charge at once, a budget of `M` admits `M` and refuses the
rest. Windows that have ended are deleted in the same transaction.

**Durability.** A record is committed before `write()` returns, and under the default
`synchronous=full` the commit is forced to disk first, so an acknowledged record survives a
power cut; the price is a disk sync per record. `synchronous=normal` leaves the sync to the
operating system, which is much cheaper, still safe against a crash of the process, and can
lose the last few commits — without corrupting the file — if the machine loses power. Grants
are always written with the full sync.

**Files on disk.** The database runs in write-ahead mode where the filesystem supports it and
in SQLite's rollback journal where it does not, which is slower under contention and exactly
as correct. While it is open in write-ahead mode it is three files, `-wal` and `-shm` beside
the one named, so back it up with SQLite's backup command or after every writer has closed
it, never by copying the named file alone.

What these backends are not:

- **Not a network database.** The file is local and the locking that orders writers is the
  operating system's, which is not reliable on a network filesystem. Several hosts need a
  database server behind the same two Protocols.
- **Not tamper-proof.** Two triggers abort any `UPDATE` or `DELETE` against the audit table,
  which stops this library and a stray statement from rewriting history. Anyone who can write
  the file can drop a trigger or edit the file itself. The hash chain is what detects that:
  `SqliteAuditSink.verify()` re-hashes the bytes each row holds, checks the indexed columns
  against the record, and walks the links. As with any log that carries its own chain,
  records removed from the *end* leave nothing behind to notice.
- **Not shareable across a fork.** A connection cannot follow a `fork`, so a backend built in
  a parent process will not use its connection in a child: a write is refused, and so is a
  grant store's read. Build the backends in each worker, which is what happens unless the
  server loads the application before it forks.

## Object storage

`s3://` is two layers, and the split is where another object store plugs in.

`sentrykit.remote.objectstore` holds everything that is not about one provider: a grant store
and an audit sink written against five operations on a store of named objects, and nothing
else. It imports no SDK. `sentrykit.remote.s3` performs those five operations against S3 and
is the only module in sentrykit that imports `boto3`.

The five operations are the `ObjectStore` Protocol:

| Operation | What it does | On S3 |
| --- | --- | --- |
| `read(name)` | Returns the object's bytes and a version token, or `None` when there is no such object. | `GetObject`; the token is the `ETag` |
| `write_if_absent(name, body)` | Creates the object unless the name is taken, and says whether it did. | `PutObject` with `If-None-Match: *` |
| `write_if_unchanged(name, body, version)` | Replaces the object unless it changed since it was read, and says whether it did. An object that has gone counts as changed. | `PutObject` with `If-Match` |
| `list_names(prefix, after=None)` | Lists the names under a prefix in order, optionally only those after a given name. | `ListObjectsV2` with `StartAfter` |
| `list_prefixes(prefix)` | Lists the prefixes one level below a prefix, in order. | `ListObjectsV2` with a delimiter |

An implementation owes four things beyond the shape:

1. A conditional write is decided by the store in one step, so that of two writers exactly
   one is told it wrote.
2. A write that returned true is visible to every read and listing that starts afterwards.
3. Listings are complete and in the order of the names' bytes.
4. A failure of the store is raised, as `ObjectStoreError`, never returned as an answer. A
   read that failed is not an absent object, because an absent grant document is a principal
   with no grants.

The two backends then run over it unchanged:

```python
from sentrykit.remote.objectstore import InMemoryObjectStore, ObjectAuditSink, ObjectGrantStore

objects = InMemoryObjectStore()            # or your adapter
grants = ObjectGrantStore(objects, prefix="grants/")
audit = ObjectAuditSink(objects, prefix="audit/")
```

`InMemoryObjectStore` is the reference for the five operations. The shipped tests compare
the S3 adapter with it operation for operation, and it is what to run your own code against
in a unit test: two backends over one `InMemoryObjectStore` are two instances that share a
bucket.

**Azure Blob Storage and Google Cloud Storage offer the same two conditional writes** —
`If-None-Match: *` and `If-Match` on Put Blob, and a generation precondition of zero or of
the generation that was read — so each is an adapter of this Protocol and not a second
design. **Neither adapter is shipped.** If you write one, the operation to check against your
store is `list_names` with `after`: the audit sink uses it to look only past the last record
it knows, and a store whose listings can only continue from the store's own marker needs
that supplied some other way. Then hold the result to
[the conformance kit](#the-conformance-kit) against a real container, with `peer` a second
backend that has its own client.

To give an adapter a DSN scheme, subclass the two backends and register them:

```python
from sentrykit import register_audit_sink, register_grant_store
from sentrykit.remote.objectstore import ObjectAuditSink, ObjectGrantStore


@register_grant_store("ourblob")
class OurBlobGrantStore(ObjectGrantStore):
    @classmethod
    def from_dsn(cls, dsn):
        return cls(OurBlobStore(dsn.target), prefix="grants/")


@register_audit_sink("ourblob")
class OurBlobAuditSink(ObjectAuditSink):
    @classmethod
    def from_dsn(cls, dsn):
        return cls(OurBlobStore(dsn.target), prefix="audit/")
```

## Writing a third-party backend

A backend needs a `from_dsn` classmethod and the Protocol's methods. It imports nothing from
sentrykit at runtime if you would rather it did not — the Protocols are structural.

The Protocol is the shape. What a backend owes beyond its shape is checked by
[the conformance kit](#the-conformance-kit), which you run against it in your own tests.

```python
# sentrykit_splunk/sink.py
from __future__ import annotations

from collections.abc import Iterator


class SplunkAuditSink:
    """Ship audit records to a Splunk HTTP Event Collector."""

    def __init__(self, url: str, *, token: str, name: str = "splunk") -> None:
        self._url, self._token, self._name = url, token, name

    @classmethod
    def from_dsn(cls, dsn) -> SplunkAuditSink:          # dsn: sentrykit.registry.DSN
        return cls(dsn.target, token=dsn.option("token", "") or "")

    @property
    def name(self) -> str:
        return self._name

    def write(self, record) -> None:
        ...        # record is already masked and already chained — just persist it

    def query(self, window) -> Iterator:
        ...
```

Publish it:

```toml
# pyproject.toml of sentrykit-splunk
[project.entry-points."sentrykit.audit_sinks"]
splunk = "sentrykit_splunk.sink:SplunkAuditSink"
```

After `pip install sentrykit-splunk`, `audit_sink="splunk://hec.example.com?token=..."`
works with **no change to sentrykit**. Discovery is lazy: entry points are swept the first
time a name misses the in-process registry, so an installed backend costs nothing until it is
asked for.

To register without publishing a package — a backend that lives in your own application:

```python
from sentrykit import register_audit_sink


@register_audit_sink("ourdb")
class OurDatabaseSink:
    ...
```

In-process registrations win over entry points, so this also overrides a shipped backend
without uninstalling the package that provides it.

Every kind registers the same way. A policy source is the one hosts add most often — a bundle
in object storage, a config service — and it needs three members: a `name` to namespace policy
ids with, a `load()` returning a `PolicyBundle`, and a `current_hash()` cheap enough to poll:

```python
from sentrykit import register_policy_source
from sentrykit.stores.base import PolicyBundle


@register_policy_source("ourbundle")
class OurBundleSource:
    def __init__(self, dsn):
        self.dsn = dsn

    @property
    def name(self) -> str:
        return "ourbundle"

    @classmethod
    def from_dsn(cls, dsn):
        return cls(dsn)

    def load(self) -> PolicyBundle:
        text = fetch(self.dsn.target)  # your storage
        return PolicyBundle.from_text(text, source=self.name)

    def current_hash(self) -> str:
        return self.load().bundle_hash
```

`install(policy_source="ourbundle://prod")` now resolves it, and
`install(policy_source=["pack://", "ourbundle://prod"])` unions it with the shipped pack.
Source order cannot change a decision — an override is a Cedar `forbid`, and forbid always
wins — so the names exist to namespace policy ids, not to establish precedence.

## Inspecting what is installed

```python
from sentrykit import available

available("audit_sink")     # ('jsonl', 'memory', 's3', 'sqlite')
available("grant_store")    # ('jsonfile', 'memory', 's3', 'sqlite')
available("policy_source")  # ('file', 'pack')
available("counter_store")  # ('memory', 'sqlite')
```

An unknown scheme raises `ConfigurationError` naming what *is* available, and every built
object is checked against its Protocol at wiring time — a plugin missing `query` fails when
you start the process, not when an auditor runs a report.

## What a backend can rely on

- **Audit sinks receive masked, chained records.** Masking happens upstream of the write, in
  `AuditTrail`, and a sink must never mask, mutate, or reorder. See
  [Audit & compliance](audit.md).
- **A sink may raise.** Signal a failed append with `AuditUnavailable`; under
  `fail_mode="closed"` sentrykit refuses the governed call rather than let an unprovable
  action through.
- **A sink may report its tail.** Two optional members, neither part of the Protocol:
  `tail_hash()` and `tail_sequence()` let a trail continue a chain across a restart. A sink
  with one writer by construction that never restarts into an existing log offers neither.
- **A sink that several writers share keeps one chain, in one of two ways.** A record reaches
  `write` already chained: it names its sequence number and carries the hash of the record
  before it. Two writers that each remember their own tail therefore fork the chain, every
  record genuine and verification reporting tampering. A shared sink prevents that by one of
  these, and must also report a tail that reflects what the other writers wrote:
  - **It can be held.** The sink offers `exclusive()`, a context manager. The trail enters it,
    reads the tail, chains the record and writes it before leaving, so no other writer comes
    between the read and the write. This is what a file with a lock beside it and a database
    transaction give: `jsonl://` and `sqlite://` work this way.
  - **It refuses a taken position.** The sink has nothing to hold, and instead makes the
    write conditional: a record for a sequence number the log already has is not written,
    and `write` raises `AuditConflict`. The trail then reads the tail again, chains the same
    record on it and writes again, up to sixteen times with a few milliseconds between
    attempts. This is what a store with a write-if-absent gives: `s3://` works this way.
    `AuditConflict` is an `AuditUnavailable`, so a caller that does not know it reads a
    failed write; raise it only when nothing was written.

  The conformance kit checks the outcome and not the mechanism: given two handles on one
  log, two trails must end up with one chain that verifies, by either means. A sink that
  shares its log and does neither fails those checks.
- **Policy sources own their provenance.** `PolicyBundle.from_text` builds the annotation
  index; set each entry's `origin` to something an auditor can resolve — a file path, an S3
  version id, a git commit. It also parses any
  [argument ceiling](policies.md#argument-ceilings) a policy declares and raises
  `ConfigurationError` on a malformed one, so a source that builds its bundle that way fails at
  load rather than serving a bound that silently enforces nothing.
- **A counter store is handed finished charges.** Which budgets apply, which window a call
  falls in and how much it spends are settled before `charge` is called, so a store holds no
  policy. What it must supply is the atomic step, described under
  [The counter store](#the-counter-store).
- **A grant store returns materialized principals.** Expired and revoked grants are excluded
  by the store, so the decision path never reasons about grant lifecycles.
- **A grant store refuses what it could not honour.** `grant()` raises `ConfigurationError` on
  an argument constraint no value could satisfy — inverted bounds, an uncompilable pattern, a
  default the constraint's own rules reject. `ArgumentConstraint.inconsistencies()` is the check
  the built-in stores run, and a third-party store should run it at the write too: left to the
  call path, an unsatisfiable constraint is a refusal of everything, found by whoever calls
  next.
- **A grant store may list its grants.** One optional method, not part of the Protocol:
  `all_grants(*, include_inactive=False)` returns every grant the store holds, for every
  principal, oldest first, leaving out revoked and expired ones unless asked.
  `SupportsGrantListing` in `sentrykit.stores.base` describes it, and the shipped stores and
  their composite have it. A store without it is still a complete grant store, since a
  decision only ever asks about one principal. What it cannot serve is a check across
  principals: `sentrykit policy validate --app ... --grants`, which
  [reads every constraint grant](policies.md#what-is-checked-and-when), fails on such a store
  by name rather than passing as though it held nothing, and a composite with such a member
  refuses to list rather than return part of the answer.

## The conformance kit

A Protocol says which methods a backend has. It cannot say that a charge which does not fit
leaves every counter where it was, or that a sink hands records back in the order it was
given them. Those obligations are written down once, as checks, in
`sentrykit.testing.conformance`. The backends that ship are held to exactly these checks, and
a backend of your own is held to them by running the same ones in your own test suite.

Here is a counter store with a fault that the Protocol cannot see. It counts in a dict, which
stands in for the table or the key space yours counts in:

```python
import threading
from decimal import Decimal

from sentrykit.budgets import ChargeResult, spend


def counter(line):
    return (line.key, line.subject, line.window_start)


class OurCounterStore:
    name = "ours"

    def __init__(self):
        self.used = {}
        self.lock = threading.Lock()

    def usage(self, charges):
        return tuple(self.used.get(counter(line), Decimal(0)) for line in charges)

    def charge(self, charges, *, now):
        with self.lock:
            before = self.usage(charges)
            for line in charges:
                total = spend(self.used.get(counter(line), Decimal(0)), line.amount)
                if total > line.limit:
                    return ChargeResult(False, before)
                self.used[counter(line)] = total
            return ChargeResult(True, self.usage(charges))
```

One call runs every check a counter store owes, each against a store of its own:

```python
from sentrykit.testing.conformance import check_counter_store

check_counter_store(OurCounterStore)
```

```text
AssertionError: 1 of 16 counter store obligations are not met

counter store obligation 'charge-is-all-or-nothing' is not met
  owed:     When one charge in a call does not fit, no charge in that call is applied, whichever order they are given in.
  observed: given kit.roomy then kit.tight, the refused call left (kit.roomy, kit.tight) at (10, 5); both stood at 5
```

The store wrote the first charge before it knew the second would fit. A call that meets two
budgets and is refused by the second has then spent the first, on a call that never ran.
Working every total out before writing any of them is the fix:

```python
def charge(self, charges, *, now):
    with self.lock:
        pending = {}
        for line in charges:
            held = pending.get(counter(line), self.used.get(counter(line), Decimal(0)))
            total = spend(held, line.amount)
            if total > line.limit:
                return ChargeResult(False, self.usage(charges))
            pending[counter(line)] = total
        self.used.update(pending)
        return ChargeResult(True, self.usage(charges))


OurCounterStore.charge = charge

print(check_counter_store(OurCounterStore).render())
```

```text
counter store: 13 obligations met; optional capabilities: none
  not applicable: peer-handles-share-one-budget: it is about two handles on the same state, and no peer= was given
  not applicable: concurrent-peers-respect-the-limit: it is about two handles on the same state, and no peer= was given
  not applicable: close-is-idempotent: the backend does not offer close()
```

`check_grant_store` and `check_audit_sink` do the same for the other two kinds. Each returns a
`Report` of what was met, what did not apply and why, and which optional capabilities the
backend was found to offer, and each raises one `AssertionError` naming every obligation that
is not met.

### One test per obligation

`counter_store_checks()`, `grant_store_checks()` and `audit_sink_checks()` return the checks
themselves, so a test can be parametrized over them and a failure is reported under the name
of the obligation it broke:

```python
import pytest

from sentrykit.testing.conformance import NotApplicable, counter_store_checks


@pytest.mark.parametrize("check", counter_store_checks(), ids=str)
def test_our_counter_store(check):
    try:
        check.run(OurCounterStore)
    except NotApplicable as why:
        pytest.skip(str(why))
```

A check has a `name`, the `obligation` in one sentence, `needs_peer` and the `capability` it
is about, and `check.run(make, peer=...)` holds one backend to it. The kit imports no test
framework: a check that fails raises `AssertionError`, and one that does not apply raises
`NotApplicable`, which the test above turns into a skip.

### What you hand the kit

**`make` returns a fresh, empty backend every time it is called.** Every check builds its own,
so none starts from what another left behind, and `check.run` calls `make` once. A store over
a file or a database needs a new path or a new schema per call; under pytest, `tmp_path` in a
parametrized test is already a new directory for each check. The kit closes every backend it
was handed, when the backend has a `close()`.

**`peer` returns a second handle on the same state.** It is given a backend `make` returned
and opens what another worker process would hold: a second connection to the same database, a
second sink on the same file. For a store built over a path that is
`peer=lambda first: OurCounterStore(first.path)`. Give it a handle that shares nothing with
the first but the state underneath. Two references to one in-process object, or two objects
behind one in-process lock, pass the checks and prove nothing about two processes. Leave
`peer` out for a backend that lives in one process by design, and the checks that need it are
reported as not applicable.

**Optional capabilities are checked where the backend offers them.** `close()` on any kind,
`all_grants()` on a grant store, and on a sink its tail (`tail_hash()` with
`tail_sequence()`). A backend without one is not asked about it, and the report lists the
ones that were found, so a capability you meant to offer and misspelled shows up as missing.
The report also says whether a sink offers `exclusive()`. No check asks for it by name: a
sink that reports its tail and is given a `peer` is checked for one chain between two
writers, which it may keep by being held or by refusing a taken position.

The checks read the clock. A counter store may drop a window once it has ended and a grant
store judges an expiry against the current time, so the windows the kit charges and the
expiries it grants are placed around the moment the check runs.

### What the kit does not check

- **Failure.** A counter store that cannot be read or written has to raise, never answer "no
  room" or a usage of zero, and a sink whose write was not made durable has to raise
  `AuditUnavailable`. Nothing provokes either fault in a backend the kit knows nothing about.
  Break your own storage in your own tests and assert what comes out.
- **Several processes.** The kit runs in one. Its two handles race from threads, which finds
  a store that is not atomic across connections and cannot find one whose guarantee depends
  on the process it is in.
- **What the Protocol leaves open.** Whether a counter store drops a window that has ended,
  which nodes a grant store contributes to the entity graph beyond never contributing a
  principal, and how a store answers the revocation of a grant already revoked are the
  backend's to decide, so no check holds it to one answer.
- **Anything about one backend.** A file layout, a schema, a rotation and a retention rule
  belong in that backend's own tests.

### What a counter store owes

| Check | What the backend must do | Applies |
| --- | --- | --- |
| `satisfies-the-protocol` | The backend has every member of the `CounterStore` protocol, and its `name` is non-empty text. | always |
| `usage-reads-without-spending` | `usage` answers one figure per charge in the order given, zero for a window nothing was spent in, and leaves every count as it was. | always |
| `charge-that-fits-is-counted` | A charge that fits is applied, answers the usage including itself, and reads back through `usage`. | always |
| `limit-is-inclusive` | Usage may reach its limit exactly; only a sum above the limit is refused. | always |
| `charge-that-does-not-fit-changes-nothing` | A charge that would take a window past its limit is refused, answers the usage as it stood, and spends nothing. | always |
| `charge-is-all-or-nothing` | When one charge in a call does not fit, no charge in that call is applied, whichever order they are given in. | always |
| `result-reports-each-window` | `charge` answers `charged` as true or false and one finite, non-negative usage per charge, in the order given, whether or not it applied them. | always |
| `counters-are-kept-apart` | Usage is counted separately for each key and each subject, so a budget spent in full leaves every other where it was. | always |
| `new-window-starts-empty` | Usage is counted separately for each window, so a new window starts at zero however full the one before it was. | always |
| `open-window-outlives-an-ended-one` | A window that is still open keeps its count when another window ends. | always |
| `sums-are-exact` | Usage is summed exactly: three charges of 0.1 reach a limit of 0.3, and then nothing more fits. | always |
| `zero-charge-is-applied` | A charge of zero is applied, even to a window already at its limit, and changes no count. | always |
| `concurrent-charges-respect-the-limit` | Charges made from several threads at once never take a window past its limit and never lose a count: a limit of M admits exactly M. | always |
| `peer-handles-share-one-budget` | Two handles on the same state spend one budget: what one charges, the other reads and is refused for. | with `peer` |
| `concurrent-peers-respect-the-limit` | Charges made at once through two handles on the same state admit exactly the limit between them. | with `peer` |
| `close-is-idempotent` | A backend that offers `close()` can be closed twice. | if it offers `close()` |

### What a grant store owes

| Check | What the backend must do | Applies |
| --- | --- | --- |
| `satisfies-the-protocol` | The backend has every member of the `GrantStore` protocol, and its `name` is non-empty text. | always |
| `unknown-principal-is-none` | A principal the store holds nothing about materializes as `None` and has no grants; neither is an error. | always |
| `grant-returns-its-record` | `grant` returns a record with a non-empty id of its own, the grant as given, and the `now` it was passed as `granted_at`. | always |
| `grant-is-visible-at-once` | A grant is visible through `get_principal` and `grants_for` as soon as `grant` returns. | always |
| `role-reaches-the-principal` | A `role` grant reaches the materialized principal as a parent edge to the `Role` its subject names. | always |
| `parent-reaches-the-principal` | A `parent` grant reaches the materialized principal as a parent edge to the entity its subject names. | always |
| `attribute-reaches-the-principal` | An `attribute` grant reaches the materialized principal as an attribute holding the granted value. | always |
| `constraint-reaches-the-principal` | A `constraint` grant reaches the materialized principal with its rules intact, and one granted without a default does not gain one. | always |
| `constraint-is-scoped-to-its-action` | A constraint applies to the action it was granted for, spelled as a uid or as a bare id, to every action when granted for `*`, and to no other. | always |
| `principals-are-kept-apart` | Grants belong to one principal: a bare id means a `User`, and the same id under another entity type is somebody else. | always |
| `grants-are-listed-oldest-first` | `grants_for` lists a principal's grants in the order they were made. | always |
| `revoked-grant-stops-applying` | A revoked grant is left out of the materialized principal and out of `grants_for`, and no other grant is. | always |
| `revocation-marks-the-record` | `revoke` returns the record marked with when, by whom and why, and the record keeps its place in `grants_for(include_inactive=True)`. | always |
| `expired-grant-stops-applying` | A grant applies until the instant its `expires_at` names and not from then on: `get_principal` judges that against the `now` it is passed, or the clock when passed none, and `grants_for` leaves the grant out unless asked for inactive ones. | always |
| `revoking-an-unknown-grant-fails` | Revoking an id the store does not hold raises `ConfigurationError` and changes nothing. | always |
| `unsatisfiable-constraint-is-refused` | A `constraint` grant that carries no constraint, or one no value could satisfy, is refused with `ConfigurationError` at the write, and nothing is stored. | always |
| `entities-never-include-a-principal` | `entities()` returns `Entity` nodes, and never a principal the store holds grants for. | always |
| `listing-covers-every-principal` | `all_grants` lists every principal's grants in the order they were made. | if it offers `all_grants()` |
| `listing-leaves-out-inactive-unless-asked` | `all_grants` leaves out revoked and expired grants unless `include_inactive` is set, and then lists them where they were. | if it offers `all_grants()` |
| `peer-sees-a-grant` | A grant made through one handle is seen by another handle on the same state the next time it reads. | with `peer` |
| `peer-sees-a-revocation` | A grant made through one handle can be revoked through another, and the first sees the revocation the next time it reads. | with `peer` |
| `close-is-idempotent` | A backend that offers `close()` can be closed twice. | if it offers `close()` |

### What an audit sink owes

Every record in these checks reaches the sink through an `AuditTrail`, masked and chained, as
a record always does.

| Check | What the backend must do | Applies |
| --- | --- | --- |
| `satisfies-the-protocol` | The backend has every member of the `AuditSink` protocol, and its `name` is non-empty text. | always |
| `empty-sink-reads-back-nothing` | A sink nothing has been written to reads back no records. | always |
| `records-read-back-unaltered` | Every record written is read back, once, and the `record_hash` it was written with still verifies against its content. | always |
| `records-read-back-in-write-order` | `query` yields records oldest first, in the order they were written. | always |
| `reading-changes-nothing` | Reading does not consume the log: a second `query`, or one after a read left half-finished, returns the same records. | always |
| `window-selects-what-matches-accepts` | `query(window)` returns exactly the records `AuditWindow.matches` accepts, in write order. | always |
| `window-limit-stops-the-read` | `query` returns no more records than the window's `limit`, and they are the oldest that match. | always |
| `trail-writes-one-chain` | The records an `AuditTrail` writes to the sink read back as one hash chain that `verify_chain` accepts as a whole log. | always |
| `tail-agrees-with-the-log` | A sink that reports its tail reports the genesis hash and no record for an empty log, and the last record's hash and sequence after each write. | if it reports its tail |
| `new-trail-continues-the-chain` | A second `AuditTrail` built over a sink that reports its tail continues the chain where the log ends. | if it reports its tail |
| `peer-reads-what-was-written` | A record written through one handle is read back, unaltered and in order, through another handle on the same log. | with `peer` |
| `peer-trail-continues-the-chain` | A trail over a second handle, opened after the first has written, continues the same chain. | with `peer`, if it reports its tail |
| `peers-interleave-into-one-chain` | Two trails over two handles, writing in turn, interleave their records into one chain that verifies, whether the sink is held with `exclusive()` or refuses a taken position with `AuditConflict`. | with `peer`, if it reports its tail |
| `concurrent-peers-share-one-chain` | Trails writing at once from several threads, through two handles, produce one chain with every record in it, by either of those two means. | with `peer`, if it reports its tail |
| `close-is-idempotent` | A backend that offers `close()` can be closed twice. | if it offers `close()` |
