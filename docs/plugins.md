# Plugins & extensions

Everything sentrykit talks to on the outside is a plugin: where policies come from, where
grants live, where audit records go, and how a framework establishes context. All four use
the same four pieces, so *add a sink* and *add a framework* are the same shape of task.

1. A `Protocol` contract in `sentrykit.stores.base`.
2. A name, which doubles as a DSN scheme.
3. An in-process `register_*` decorator.
4. An `importlib.metadata` entry point, so an installed package self-registers.

The built-in backends use exactly this path. There is no privileged import for them — if
there were, "built-in and third-party are indistinguishable to the core" would be a slogan
rather than a property.

## The four extension points

| Kind | Protocol | Entry-point group | Ships with |
| --- | --- | --- | --- |
| Policy source | `PolicySource` | `sentrykit.policy_sources` | `file`, `pack` |
| Grant store | `GrantStore` | `sentrykit.grant_stores` | `jsonfile`, `memory`, `sqlite` |
| Audit sink | `AuditSink` | `sentrykit.audit_sinks` | `jsonl`, `memory`, `sqlite` |
| Context provider | `ContextProvider` | `sentrykit.context_providers` | `fastapi`, `flask`, `mcp`, `pydantic-ai` |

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
"jsonfile://./var/grants.json"           # durable grant store, shared across processes
"sqlite://./var/sentrykit.db"            # audit sink or grant store, for several workers
"memory://"                              # in-process grant store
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

Pass a list and you get a composite — which satisfies the same `Protocol`, so the decision
path never learns how many were configured:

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

## The SQLite backends

`sqlite://` names two backends, an audit sink and a grant store, built on the standard
library's `sqlite3` and nothing else. They are for **several worker processes on one host**,
which is where the file backends stop: `jsonl://` coordinates its writers with an advisory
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
| `synchronous=full` or `normal` | sink | Whether a commit is forced to disk before the write is acknowledged. `full` is the default. |
| `timeout=10` | both | Seconds a write waits for another writer before it fails. |
| `name=`, `namespace=` | store | As for `jsonfile://`: a name for provenance, a namespace for a routed composite. |

**The database orders the chain.** The sink's `exclusive()` is `BEGIN IMMEDIATE` followed by
a read of the last row, and the write made inside it is the insert and the commit. SQLite
admits one writer at a time, so however many processes append, each chains on the tail the
one before it committed, and the primary key on the sequence refuses a second record at the
same position even from a writer that skips the protocol. A backend over a networked database
has the same shape with its own transaction in place of SQLite's, which is what makes this
sink the one to read before writing that backend.

**Every grant mutation is one transaction** that inserts or marks one row, so grants made at
the same moment all land. The store extends the in-memory store exactly as `jsonfile://`
does, so expiry, revocation and the checks a grant must pass at the write are the same code
in all three. Grants are held in memory in each process and re-read when a change counter in
the database moves, which costs a decision one single-row read when nothing has changed. A
row changed by hand moves the counter too, so a running process sees it.

**Durability.** A record is committed before `write()` returns, and under the default
`synchronous=full` the commit is forced to disk first, so an acknowledged record survives a
power cut; the price is a disk sync per record. `synchronous=normal` leaves the sync to the
operating system, which is much cheaper, still safe against a crash of the process, and can
lose the last few commits — without corrupting the file — if the machine loses power. Grants
are always written with the full sync. The database runs in write-ahead mode where the
filesystem supports it and in SQLite's rollback journal where it does not, which is slower
under contention and exactly as correct. While it is open in write-ahead mode it is three
files, `-wal` and `-shm` beside the one named, so back it up with SQLite's backup command or
after every writer has closed it, never by copying the named file alone.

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

## Writing a third-party backend

A backend needs a `from_dsn` classmethod and the Protocol's methods. It imports nothing from
sentrykit at runtime if you would rather it did not — the Protocols are structural.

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

available("audit_sink")     # ('jsonl', 'memory', 'sqlite')
available("grant_store")    # ('jsonfile', 'memory', 'sqlite')
available("policy_source")  # ('file', 'pack')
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
- **A sink may report its tail, and may be shared.** Three optional members, none part of the
  Protocol: `tail_hash()` and `tail_sequence()` let a trail continue a chain across a
  restart, and `exclusive()` — a context manager — tells it the log can be appended to by
  other processes. When a sink offers `exclusive()`, the trail enters it, re-reads the tail,
  chains the record and writes it before leaving, so several writers produce one chain. A
  sink with one writer by construction offers none of them.
- **Policy sources own their provenance.** `PolicyBundle.from_text` builds the annotation
  index; set each entry's `origin` to something an auditor can resolve — a file path, an S3
  version id, a git commit. It also parses any
  [argument ceiling](policies.md#argument-ceilings) a policy declares and raises
  `ConfigurationError` on a malformed one, so a source that builds its bundle that way fails at
  load rather than serving a bound that silently enforces nothing.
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
