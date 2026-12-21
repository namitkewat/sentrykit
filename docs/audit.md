# Audit & compliance

**In one minute.**

- By default sentrykit emits one hash-chained record per authorization decision — allow *and*
  refusal — and per admin grant mutation, which is a grant made or revoked. Nothing is
  written until an audit sink is configured.
- Sensitive values are masked before a decision record is written, never when it is read. A
  mutation record is the exception: it is not masked.
- *Hash-chained* means each record's hash covers the hash of the record before it. Verifying
  the chain detects a record that was edited or deleted from the middle. It cannot detect
  records removed from the end, or a whole log rewritten by someone who can write the file.
  The chain detects tampering and does not prevent it.
- A host can choose, per action, to record less or more, and the log says so itself when
  decisions were left out.
- `sentrykit audit-report` turns a window of the log into a report.

**Read this when** you are turning the audit trail on, choosing what it records, or working
out what a verified log does and does not prove. **Before it:** [Concepts](concepts.md), and
[Policies & patterns](policies.md) for obligations and grants. **After it:**
[Plugins & extensions](plugins.md) for the sinks themselves, and [Deployment](deployment.md).

The yearly audit report is meant to be a query over that stream of records, not an afternoon
of reading logs.

"By default" is doing work in the first line above. A host can say, per action, that less is
written — and when it does, the log says so itself. It can also ask for more: a second record
saying whether a call that was allowed then [ran to the end](#whether-the-call-ran-to-the-end).
See [Choosing what is recorded](#choosing-what-is-recorded).

The audit log is **not** the operational log. `logging` output is ephemeral, may be verbose,
and never contains sensitive values. The audit stream is a data product: masked before it is
written, hash-chained, and pinned to the exact policy logic that produced it.

It is also a consequence of there having been a gate, the point where each call is allowed or
refused, rather than a property of the database underneath. An application without one leaves
no trail at all, which is not an empty log.
[Attack scenarios](scenarios.md) runs both arms and prints the difference, including a
two-call sequence whose evidence is only legible in the trail.

## Turning it on

An [audit sink](glossary.md#audit-sink) is the backend that stores the records: a JSONL file,
a SQLite database, a bucket. Nothing is written unless a sink is configured — a library must
not start writing files merely because it was imported.

```python
from sentrykit import install

install(policy_source="file://./policies", audit_sink="jsonl://./var/audit.jsonl")
```

or by environment:

```bash
SENTRYKIT_AUDIT_SINK=jsonl://./var/audit.jsonl
SENTRYKIT_HMAC_KEY=...             # required before anything asks for hmac masking
SENTRYKIT_MASK_DEFAULT=hmac        # redact | partial | hmac | tokenize
```

## What a record contains

```python
from sentrykit.stores import InMemoryAuditSink

sink = InMemoryAuditSink()
install(POLICIES, entities=[...], audit_sink=sink)

with establish(Principal(id="alice", roles=("support",)), channel="agent"):
    look_up(account="ACCT-4417-9930")

record = sink.records[-1]
```

| Group | Fields | Why it is there |
| --- | --- | --- |
| Identity | `record_id`, `sequence`, `timestamp`, `invocation_id`, `kind`, `detail` | `invocation_id` is shared with the Cedar result, the `_authz` envelope and the operational logs, so the three cross-reference by id and never by copying payloads. `kind` is `decision`, `mutation`, or `completion` for the [second record](#whether-the-call-ran-to-the-end) of a call that was allowed. `detail` is `full` unless the action was configured to keep a [compact](#how-much-a-record-keeps) record. |
| Principal | `principal` (a `PrincipalSnapshot`: uid, roles, parents, attributes, constraints) | A **snapshot**, not a reference. Roles get revoked and attributes get corrected; a record that merely pointed at a principal would silently start describing a different one. |
| Request | `action`, `resource`, `callable_name`, `channel`, `environment` | |
| Outcome | `decision`, `outcome`, `reason`, `error_type`, `duration_ms` | `outcome` is finer than allow/deny: `denied`, `no-valid-arguments`, `default-unavailable`, `signature-default-rejected`, `validation-failed`, `arguments-rejected`, `budget-exceeded` for a call that was permitted and over a [declared budget](#budgets), `engine-error` for a refusal because a policy could not be evaluated, and `unauthenticated` for a call refused because it had no principal, written only [where you ask for it](#a-call-with-no-principal). All are denials to the caller and completely different events to an auditor. `error_type` and `duration_ms` belong to a [completion record](#whether-the-call-ran-to-the-end), whose outcome is `completed` or `raised`, and are absent from every other record. |
| Arguments | `proposed`, `processed`, `rejected`, `defaults_applied`, `signature_defaults` | What was asked for, what the policy decided and passed, what it refused and why. A narrowed call is recorded as completely as a refused one, because "it ran, with these arguments rather than those" is a different fact from "it ran". `signature_defaults` names the governed parameters the *callable's* own default filled — policy checked that value and accepted it, and `processed` does not carry it, so the two sources stay distinguishable. |
| Policy | `obligations`, `determining_policies`, `provenance`, `policy_set_hash`, `engine_errors` | `policy_set_hash` pins the logic so a decision replays; `provenance` says which source and which artifact each determining policy came from. |
| Budgets | `budgets` | What the call spent from each [declared budget](#budgets) it was counted against, or which budget had no room for it. Absent from a record whose call met no budget. |
| Integrity | `masked`, `prev_hash`, `record_hash`, `dropped_since_last_write`, `skipped_since_last_write`, `limited_since_last_write` | `verify_chain` recomputes `record_hash` over the whole record, then checks `prev_hash` and `sequence` against the record before. `masked` says which fields were masked and how. The last three are what the chain cannot tell you: how many records were built and then refused by the sink before this one landed, how many decisions were [left out on purpose](#a-skipped-decision-is-admitted), and how many records of a call with no principal a [limit](#limiting-records-of-calls-with-no-principal) left unwritten. |

For the call above:

```python
record.determining_policies   # ('support-may-look-up',)
record.obligations            # ('hmac:account', 'notify:secops')
record.masked                 # {'account': 'hmac'}
record.proposed               # {'account': 'hmac:9aceb229b6349cc0807f99047180c19e'}
record.provenance             # ({'cedar_id': 'policy0', 'policy_id': 'support-may-look-up',
                              #   'effect': 'permit', 'source': 'inline', ...},)
```

The callable received `ACCT-4417-9930`. The sink never did.

Masking reaches the [principal](glossary.md#principal)'s own constraints too, and this is
easy to miss. An allow-set, the list of values an argument may take, *enumerates* values. A
record that named one in the clear would be publishing every identifier that principal may
reach — including peers they never asked for — on every decision.

So for each argument the plan covers, the `allow` members, the `deny` members and the `pattern`
inside `record.principal.constraints` are masked with the same strategy and the same key as the
argument itself:

```python
record.principal.constraints['Action::"tool.lookup"']['account']
# {'allow': ['hmac:9aceb229b6349cc0807f99047180c19e'], 'required': False, 'has_default': True}
```

Because the key is the argument name rather than the rule name, the digests still line up, and
*"was what the caller proposed one of the values they were permitted to pass"* is still a
question you can answer from the record alone:

```python
record.proposed["account"] in record.principal.constraints[action]["account"]["allow"]
```

`minimum` and `maximum` are **not** masked. A bound is a rule rather than a value — it
identifies nobody, and it is usually the thing you came to read.

A marker **inside** a structured argument is honoured where it sits. A JSON body reaches a
route as a model, and the secret is usually a field of it rather than the whole thing:

```python
class Card(BaseModel):
    number: Annotated[str, Sensitive("redact")]
    holder: str

@protect(action="payments.charge")
def charge(card: Card, amount: int) -> dict: ...
```

The record holds `{"number": "[redacted]", "holder": "A. Lovelace"}` and names the field in
`masked` as `card.number`. The marker is read off the value's own class, so it is found at any
depth — inside a list of models it is reported as `cards[].number` — and it works for a
dataclass too. A body that failed validation never became a model, so there the parameter's
declared type says which keys to mask.

A sensitive argument's `pattern` is masked where the record describes the constraint, and it
is also withheld from the sentence that explains a rejection, which would otherwise quote it.

One gap worth knowing about: a **mutation** record is not masked. A grant write has no
determining policies (the policies that decided a request) and no protected callable, so
nothing declares which of its fields are sensitive. An `attribute` grant's value and the
constraint it carries reach the sink as written. Keep that in mind when choosing who can read
the audit store, and do not carry a secret in a principal's attributes.

### Budgets

A [budget](policies.md#budgets) is a policy's limit on how much of an action may be spent in
a window, and a counter store keeps its count. A call that a budget applies to carries a
`budgets` field: one small mapping per budget, every value text. For three refunds against a
limit of 500 a day — 300, 200, and a third that does not fit:

```python
record.outcome, record.budgets
# ('allowed', ({'policy': 'refunds-daily', 'status': 'charged', 'limit': '500',
#               'window': '86400', 'window_start': '1797638400', 'scope': 'principal',
#               'of': 'amount', 'charged': '300', 'used': '300'},))
# ('allowed', ({'policy': 'refunds-daily', 'status': 'charged', 'limit': '500',
#               'window': '86400', 'window_start': '1797638400', 'scope': 'principal',
#               'of': 'amount', 'charged': '200', 'used': '500'},))
# ('budget-exceeded', ({'policy': 'refunds-daily', 'status': 'exhausted', 'limit': '500',
#                       'window': '86400', 'window_start': '1797638400',
#                       'scope': 'principal', 'of': 'amount', 'used': '500'},))
```

| Key | Holds |
| --- | --- |
| `policy` | The id of the policy that declares the budget, which is what the count is kept under. |
| `status` | `charged` on a call that was allowed. `exhausted` on a `budget-exceeded` refusal, which lists only the budgets with no room. `not-charged` where the counter store failed and the call went ahead under `fail_mode="open"`; the failure itself is in `engine_errors`. |
| `charged` | What this call spent: `1` for a budget that counts calls, the argument's value for one that sums. Present only when `status` is `charged`. |
| `used` | The window's usage: after this call when it was charged, as it stood when it was refused. Absent when the store could not say. |
| `limit`, `window`, `window_start` | The limit, the window's length in seconds, and the second the window began, since the epoch. |
| `scope`, `of` | Whose budget it is, `principal` or `everyone`, and the argument it sums. `of` is absent from a budget that counts calls. |

Numbers are written as text so that a usage is read back as the digits that were summed and
never re-rounded by a JSON reader.

The only argument value in the field is the amount charged. Where the argument a budget sums
is [sensitive](#masking-runs-before-the-write) — marked `Sensitive`, or named by a masking
obligation — `charged` is masked exactly as the argument is, so the two digests are the same
digest. `used` is masked with it: a usage is a running sum of amounts, and the difference
between two records is one of them. The limit, the window and the policy id stay readable.

The field follows the rule the other optional fields follow. A record whose call met no
budget has no `budgets` key at all, in the line the sink writes and in what `record_hash`
covers. So a log written by a deployment with no budget is the log it always was, and one
written before the field existed still verifies. Where the field is present it is inside the
hash: changing a charge, stripping the field, or adding one to a record that had none breaks
verification.

A refused call spends nothing, so a `budget-exceeded` record says what the window held and
not what was asked for; the amount that was refused is in `proposed`. Under
`audit_scope="exceptions"` an allowed call that was charged cleanly is left out like any
other clean allow — the count is still in the counter store — while a refusal, and a call
whose budget could not be charged, are written.

### What a record holds when an argument is not JSON

A record is built from one rendering of every value, made once, before the record exists. The
record, its hash and the line the sink writes all come from that rendering, so they cannot
disagree with each other — and none of them can fail on what the caller passed.

| Argument | In the record |
| --- | --- |
| a string, a number that JSON can hold, a boolean | itself |
| a model, a dataclass, a `dict` | a record of its fields |
| a `UUID`, a `Path`, a date, an `Enum` member, a `Decimal` | the form it serializes to |
| `NaN`, infinity | `"nan"`, `"inf"` — JSON has neither, and `null` would lose the fact |
| an object with no JSON form | its type's name, such as `<sqlalchemy.orm.session.Session>` — never its `repr` |
| an iterator or a generator | its type's name; it is not read, so your function still receives all of it |
| anything nested more than 32 containers deep | `<nested too deeply>` from that point down |

`rejected` is where a narrowed call becomes reconstructable. A narrowed call is one in which
a proposed value was rejected and the call went on without it. `rejected` carries one entry
per argument that did not survive, whatever refused it:

- a value the caller proposed that violated a rule;
- a value bounded by an [argument ceiling](policies.md#argument-ceilings), the bound on what
  anybody may pass that is declared in reviewed policy text;
- a default that was *withheld* because it did not satisfy the constraint it belongs to.

Each entry names the rule it broke and, where the constraint records one, the id of the policy
or grant that carried it; a ceiling always records one. So "why did this call run with
`limit=25` when the caller asked for 500" is answered out of the record rather than by
reconstructing the policy set as it stood that day.

A withheld default reads differently from the other two. The value policy would have supplied
was itself refused by its own constraint, so the argument was left with no value at all: the
callable's own default applied, or the call was refused for a missing required argument.

## Masking runs before the write

This is the invariant the rest of this page rests on: anything written to an
append-only store is permanent, so a raw sensitive value there cannot be withdrawn, and
masking at read or report time is too late by definition.

`AuditTrail` is the only thing in sentrykit that calls `sink.write()`, and it masks on the
way in. That is a structural property, not a convention — a unit test scans the source tree
and fails if any other module writes to a sink.

The `redaction` setting does **not** disable it. `redaction` governs the
caller-facing `_authz` envelope and the operational logs; the immutable write is the one
place masking must not be configurable away.

### Four strategies

| Strategy | Result | Use it when |
| --- | --- | --- |
| `redact` | `[redacted]` | The value has no analytical use at all. |
| `partial` | `**********9930` | A human needs to recognize a record. A value at or below `keep` characters is masked *completely* — short values are exactly where a partial mask leaks the whole thing. |
| `hmac` | `hmac:9aceb229...` | **The default.** The only strategy that lets an auditor say "the same account appears in these fourteen decisions" without the store ever holding the account number. The field name is bound into the digest, so the same value under two argument names does not collide. |
| `tokenize` | `token:...` | Reversible, via a vault that is *not* the audit store — so a subject-erasure request can drop the mapping and leave the chain intact but no longer resolvable. |

Plain hashing is not offered. A customer id has too little entropy to survive an unkeyed
digest, so `hmac`, a digest keyed with a secret, refuses to run without `SENTRYKIT_HMAC_KEY`
rather than degrade quietly.

### Choosing a strategy per field

Three ways, most specific first.

**A policy obligation** — reviewed logic, so it wins. An
[obligation](policies.md#obligations) is an instruction a policy attaches, with
`@obligations`, to the calls it permits:

```
@id("support-may-look-up")
@obligations("hmac:account, notify:secops")
permit (principal in Role::"support", action == Action::"tool.lookup", resource == Tool::"accounts");
```

**A signature annotation** — the developer's declared default:

```python
from typing import Annotated
from sentrykit import Sensitive, protect


@protect(action='Action::"tool.lookup"', resource='Tool::"accounts"')
def look_up(account: Annotated[str, Sensitive()], note: str = "") -> dict[str, object]:
    return {"account": account, "note": note}
```

`Sensitive()` means "sensitive, use the configured default"; `Sensitive("redact")` names one.

**The configured default**, for anything an obligation named with the bare `mask:` verb.

Masking is applied by field name across `proposed`, `processed`, `defaults_applied`, every
rejected argument's `value`, the principal snapshot's `attributes`, and the environment. The
rejected-argument case matters more than it looks: the argument was refused, but the value
the caller proposed is still attached to explain why.

Obligations whose verb is not a masking verb — `notify:secops`, `justify` — are carried
through on the record and the envelope for your application to discharge.

## The hash chain

Each record's hash covers its content **and** its predecessor's hash, so editing any record
invalidates every record after it.

```python
from sentrykit.audit import verify_chain

verify_chain(sink.records)      # ChainVerdict(ok=True, broken_at=None, reason=None)
```

`verify_chain` checks two things, because they catch different attacks:

- **re-hashing** each record catches one that was *edited*;
- **link and sequence checking** catches one that was *deleted*, which would otherwise leave
  every surviving record individually valid.

In the record itself the chain is three fields. `record_hash` is the hash of the whole
record. `prev_hash` is the `record_hash` of the record before it. `sequence` counts up from
zero, and the record at sequence zero links to the genesis hash, a fixed value that stands
in for "no record before this one". An edit is caught at the record that was edited, and a
deletion from the middle is caught because the link and the sequence no longer line up.
Records deleted from the end are not caught, because nothing left behind says they were
there. [The next section](#what-the-chain-detects-and-the-one-thing-it-cannot) says what
closes that: a copy of the last record's hash kept outside the log, or storage that cannot
be truncated.

```{figure} _static/figures/hash-chain.*
:alt: Four audit records in a row, sequences 0 to 3. Each holds a masked decision, a prev_hash and a record_hash; each record's prev_hash is the record_hash of the one before it, and the first is linked to the genesis hash. Below, three cases: a record edited is detected, at that record; a record deleted from the middle is detected, because the link and the sequence no longer line up; records deleted from the end are not detected, because nothing left behind says they were there, and that takes a hash kept outside the log.
:width: 100%

Each audit record carries the hash of the one before it; verification detects an edit or a gap, and cannot detect records removed from the end.
```

A `JsonlAuditSink` can verify its own file:

```python
from sentrykit.stores import JsonlAuditSink

with JsonlAuditSink("./var/audit.jsonl") as sink:
    verdict = sink.verify()
    if not verdict.ok:
        raise SystemExit(f"audit log broken at record {verdict.broken_at}: {verdict.reason}")
```

### What the chain detects, and the one thing it cannot

Links catch a deletion *between* two records. They cannot catch one at either end of what
they are given, because every record that remains still links to its neighbour.

`verify()` closes the front end: it treats the file as a whole log, so the first record must
be sequence zero, linked to the genesis hash. Delete the first hundred records and it fails
at the first one left. `verify_chain(records)` on its own does not assume that, because a
window is often a slice of a longer log; pass `whole=True` when it is not. A log that
[rotates](plugins.md#rotating-the-log) is still one log — `verify()` walks its segments in
order — and `sink.verify(whole=False)` is for one whose oldest segments
[were deleted](plugins.md#retention-deleting-old-segments).

| Tampering | Detected |
| --- | --- |
| A record edited | yes, at that record |
| A record deleted from the middle, two swapped, one duplicated | yes |
| A suffix replaced with records from another log | yes, where they join |
| Records deleted from the **start** | yes |
| Records deleted from the **end** | **no** |
| The whole log rewritten by someone who can write the file | **no** |

Nothing inside a log can close the back end. A record removed from the tail leaves nothing
behind that says it was there, and someone who can rewrite the file can recompute every hash
in it. Both take something held *outside* the log: a copy of the last record's hash kept
somewhere the writer cannot reach, or storage that cannot be truncated.

A running process narrows that a little. It remembers the last record it wrote, so if the
file loses records underneath it, its next record links to a predecessor the file no longer
has — and verification breaks there rather than a clean chain starting on top of the gap.

### An intact chain is not a complete log

These are different claims, and the chain can only make the first one. The chain advances only
on a write that *landed*. So if the sink refuses a record — a full disk, a network partition —
the records written either side of that gap link to each other perfectly, and `verify_chain`
returns `ok=True` across it.

So a refused record is admitted by the next one that lands:

```python
record.dropped_since_last_write   # 3
```

Three records were built, masked, and never stored. The decisions they described still
happened. The count is inside `record_hash`, so it cannot be stripped without breaking the
record it sits on, and `audit-report` sums it over the window:

```text
## Tamper evidence

- Records whose own hash recomputes: 412 of 412.
- Chain: intact across the records that were written — but this window is **incomplete**, and
  the chain cannot show that.
- Records lost: 3. The sink refused that many records, which were built and masked and never
  stored. The decisions they described still happened, and nothing here says what they were.
```

A record with nothing to admit omits the field from the data it hashes, so logs written before
this existed verify unchanged. The reverse is not true: a record carrying a count cannot be read
by an older install, so upgrade readers before writers. The same goes for everything
[Choosing what is recorded](#choosing-what-is-recorded) adds — a skipped count, a limited
count, a `detail` of `compact`, and a completion record with its `error_type` and
`duration_ms` — which appear only in a log whose host chose the setting that writes them.

A record the sink *refused*, a decision the host chose to *leave out*, and a record a limit
*turned away* are different facts with different counts:

| Count | What it counts | What it tells you |
| --- | --- | --- |
| `dropped_since_last_write` | records the sink refused | Something went wrong. |
| `skipped_since_last_write` | decisions the host chose to leave out | Something was configured. |
| `limited_since_last_write` | records a limit turned away | Somebody without credentials called faster than the host said it would record. |

One limit worth knowing: the count lives in memory until a record lands, so a process that dies
while its sink is down takes its unreported count with it. This narrows the window in which a
loss is invisible rather than closing it.

A refusal that could not be recorded also carries the failure on the exception, so the boundary
answering the caller can say so:

```python
except AuthzDenied as denied:
    if denied.audit_failure is not None:
        ...  # correct refusal, and nothing in the trail will show it happened
```

That reaches the error under `fail_mode="closed"`. Under `fail_mode="open"` the trail absorbs
the failure and the call proceeds, which is what the count on the next record is for.
[`fail_mode`](concepts.md#fail-modes) is the setting that says which of the two happens, and
`closed` is its default; [When the sink is down](#when-the-sink-is-down) has the detail.

This is **detection, not prevention**. Preventing a rewrite is the storage layer's job — S3
Object Lock, write-once (WORM) media — and no sink that ships does it by itself. The `s3://`
sink puts the log in a bucket where you can set it:
[deletion denied on the audit prefix, and Object Lock beneath](deployment.md#credentials-and-permissions).
For other storage, write a sink against the `AuditSink` Protocol and the core will not be
able to tell it from the built-ins; see [plugins](plugins.md). The chain is what tells you
the prevention failed.

### The JSONL sink: several writers, one chain

`record_hash` depends on `prev_hash`, so a writer must know the file's tail before it builds
the next record. A server usually runs several worker processes, and if each remembered its
own tail the chain would fork: every record genuine, and verification reporting tampering.

So the tail is shared through the file. Before each record the sink takes an operating-system
lock on a sidecar file, `audit.jsonl.lock`, re-reads the tail if another process has appended
since it last looked, and holds the lock until the record is written. Point every worker at
the same `jsonl://` path and they produce one chain, with sequence numbers that neither repeat
nor skip.

The lock coordinates sentrykit writers on one machine. It is advisory, which means it holds
back only programs that take the same lock, and it is not a substitute for a database-backed
sink on a network filesystem.

**Threads inside one process** are covered by the same critical section: a decision links its
record, writes it, and advances the chain before the next begins.

The cost is that audit writes are serialized. With `jsonl://path?fsync=true` every decision
queues behind that durability call. If you need both per-record `fsync` and concurrency, give
each writer its own sink.

**A crash mid-write does not stop the next start.** A final line with no newline that will not
parse is an append that was interrupted, not a record. The next time a record is written, that
fragment is moved byte for byte to `audit.jsonl.torn` and the chain carries on from the last
record that landed. Opening a sink only to read or verify a log changes nothing in it. A
*complete* final line that will not parse is a different thing — nothing sentrykit writes
looks like that — and the sink still refuses to open over it.

The sink does three things:

- it holds one handle open — unless it [rotates](plugins.md#rotating-the-log), when it opens
  the file under the lock for each write so that a segment can be renamed;
- it serializes writes behind a lock;
- it opens with `newline="\n"`.

All three are forced by measurement rather than taste. On Windows, `open(path, "a")` per
write is not atomic (8 threads × 200 records produced 1346 of 1600 lines, three of them
malformed), and default text mode writes CRLF, which would make the same record hash
differently per platform.

`fsync` costs about 3.7 ms per record against 0.007 ms for a flush, so it is opt-in
(`jsonl://path?fsync=true`). A flush already survives process death; only a machine crash
loses it.

### The object-storage sink: several writers, no lock

Instances that share no disk have no file to lock. The `s3://` sink keeps one chain between
them another way: each record is its own object, named by its sequence number, and it is
written only if that name is still absent. Two instances that chained on the same tail ask
for the same name, the store accepts one, and the other is told the position is taken. The
trail of that instance then reads where the log now ends, chains its record there and writes
it, so the log is one chain with every record in it and no instance ever waited on a lock.

A record removed from the end of that log is as invisible as it is in any other. There the
storage is what prevents it: deletion denied on the audit prefix, and S3 Object Lock beneath.
[Grants and audit in a bucket](deployment.md#grants-and-audit-in-a-bucket) has the detail and
the cost.

## Choosing what is recorded

A full record of every decision is the right default and the wrong fit for some actions. A
read that runs thousands of times a minute and is allowed every time fills the log with
records nobody will query, each repeating the same principal snapshot. And for some actions
it is not enough: the record says a payment was allowed and not whether it went through. Five
settings let a host say what the trail carries. Each is an ordinary setting — process-wide,
by environment variable, or per action — and each defaults to what this page has described
so far.

| Setting | Values | Default |
| --- | --- | --- |
| `audit_scope` | `all`, `exceptions`, `none` | `all` |
| `audit_detail` | `full`, `compact` | `full` |
| `audit_completion` | `off`, `failures`, `all` | `off` |
| `audit_unauthenticated` | `true`, `false` | `false` |
| `audit_unauthenticated_limit` | a whole number of at least 1, or unset | unset |

```python
from sentrykit import configure, override_action

override_action("orders.search", audit_scope="exceptions", audit_detail="compact")
override_action("payments.charge", audit_completion="all")
configure(audit_unauthenticated=True, audit_unauthenticated_limit=60)
```

```bash
SENTRYKIT_AUDIT_SCOPE=exceptions
SENTRYKIT_AUDIT_DETAIL=compact
SENTRYKIT_AUDIT_COMPLETION=failures
SENTRYKIT_AUDIT_UNAUTHENTICATED=true
SENTRYKIT_AUDIT_UNAUTHENTICATED_LIMIT=60
```

A value that is not one of those, or a misspelled setting name, is refused when it is
registered. A typo cannot quietly turn auditing off for an action.

These are unrelated to `verbosity`, which decides what a *caller* is shown in the `_authz`
envelope. Nothing here changes what a caller sees, and nothing here changes a decision.

### Which decisions are written

`audit_scope="all"` writes every decision.

`audit_scope="exceptions"` leaves a decision out only when **all** of these hold:

- the call was allowed;
- no argument was rejected — nothing the caller proposed was refused or replaced, and no
  default was withheld;
- the engine reported no error;
- the policies that permitted it attached no obligation.

Everything else is written, exactly as under `all`: every refusal of every kind, every allowed
call that was narrowed, every call allowed beside an engine error under `fail_mode="open"`, and
every allowed call whose policy carries an obligation. That last one is deliberate. An
obligation such as `notify:secops`, or a masking instruction, is a reviewed policy saying
somebody cares about this decision, so it is never the one that goes unrecorded.

`audit_scope="none"` writes **no decision record for the action at all, refusals included.**
That is not a quieter log, it is no log: nobody will be able to show from the trail that the
action was called, by whom, or that it was refused. It exists for an action a host has
decided, in writing, not to audit, and setting it is that decision.

Admin mutations are written whatever `audit_scope` says. A grant is never left out. So are
[completion records](#whether-the-call-ran-to-the-end), which answer to `audit_completion`
alone.

### A skipped decision is admitted

A decision that is left out is left out *before* it is given a place in the chain. It is
never dropped by a sink: a sink that discarded a record it had been handed would leave a gap
in the sequence, and verification would report tampering. So a log with decisions left out
still verifies end to end, and its sequence numbers still run without a gap.

Which means the chain alone cannot tell a quiet hour from a thinned one. The trail therefore
counts what it leaves out and puts the count on the next record it writes:

```python
record.skipped_since_last_write   # 1284
```

One thousand two hundred and eighty-four decisions were made since the previous record and
not written, because the scope of their action said so. Like `dropped_since_last_write`, the
count is inside `record_hash` whenever it is not zero, so it cannot be edited or removed
without breaking the record it sits on. A record with nothing to admit omits the field, so a
log written before the setting existed verifies unchanged. Summing it over a window says
how much of that window is not in the log:

```python
sum(record.skipped_since_last_write for record in sink.query(window))
```

The count says how many, not which. It does not name the actions or the principals.

Two limits, stated plainly:

- **The count lives in memory until a record carries it.** A count not yet carried when the
  process exits is lost — and under `none` for every action, no record is ever written to
  carry one.
- **Each process counts its own.** With several workers on one log, each record carries what
  *its* writer skipped since that writer last wrote, so the figures are meaningful summed
  over a window and not record by record.

A decision is only counted if it was about a call somebody made. `Governor.explain` and a
`plan(record=False)` probe — filtering a tool manifest, a test asking what would happen — are
not decisions about a call, are never written under any scope, and are not counted as skipped.

### What leaving a record out costs when the sink is down

A decision that is left out never touches the sink. Under `audit_scope="all"` and
`fail_mode="closed"`, a call whose record cannot be written is refused: an action nobody can
prove happened should not happen. Under `exceptions`, a clean allow has no record to write, so
**it proceeds while the sink is down** — and under `none` every call to that action does. A
call that *would* be written under `exceptions` — a narrowed one, one with an obligation — is
still refused when its record cannot be.

That is the trade the setting makes, and a host choosing it is choosing both halves: fewer
records, and for exactly those calls, no fail-closed auditing. The same holds for anything
else that only goes wrong while a record is being built. A sensitive argument whose masking
strategy has no key refuses a call whose record must be written, and does not refuse one
whose record is left out.

### Recording less in production

Development wants every decision on the record. Production often wants the decisions somebody
will come looking for, and that matters most where each record is a round trip to a remote
sink. A log shared by many instances also admits only
[so many records a second](deployment.md#how-many-records-one-log-admits), whatever the number
of instances. The arrangement for that is one process-wide setting and one line for each action that
must always be recorded:

```python
from sentrykit import configure, override_action

configure(audit_scope="exceptions")
override_action("payments.charge", audit_scope="all")
override_action("users.delete", audit_scope="all")
```

Every action then records what `exceptions` [always records](#which-decisions-are-written):
each refusal, each call that was narrowed, each engine error, each call whose policy attaches
an obligation. A clean allow of `orders.search` writes nothing. A clean allow of
`payments.charge` is written like any other record, because that action says `all`.

Nothing left out goes unadmitted. The next record to land, of any action, says how many
decisions were not written since the one before it:

```python
record.skipped_since_last_write   # 3
```

What is given up is stated [above](#what-leaving-a-record-out-costs-when-the-sink-is-down): a
clean allow that writes no record is also not refused when the sink is down. The actions
named with `all` keep both the record and the refusal.

### How much a record keeps

`audit_detail="compact"` keeps a decision's record and makes it smaller. A compact record
holds:

- the identity fields, `kind` and `detail`;
- the principal's **uid only**;
- `action`, `resource`, `callable_name`, `channel`, `environment`;
- `decision`, `outcome`, `reason`;
- `processed`, `rejected`, `defaults_applied`, `signature_defaults`;
- `obligations`, `determining_policies`, `policy_set_hash`, `engine_errors`;
- `masked` and the chain fields.

It drops the principal's roles, parents, attributes and described constraints, and it drops
`proposed` and `provenance`. The dropped fields are present and empty, so every record has
one shape.

```python
record.detail              # 'compact'
record.principal.uid       # 'User::"alice"'
record.principal.roles     # ()
record.proposed            # {}
record.processed           # {'region': 'eu', 'limit': 100}
```

A compact record says it is compact. `detail` is inside `record_hash` whenever it is not
`full`, so a compact record cannot be passed off as a full one whose principal happened to
have no roles. On a compact record an empty field means "not kept"; on a full one it means
"there was none".

What that costs: **a compact record cannot be replayed from its own snapshot.** It still pins
the policy set and names the determining policies, but the principal's attributes and
constraints as they stood at decision time are not in it, and if the grant store has moved on
they are not anywhere. And since `proposed` is gone, what the caller asked for survives only
where it was refused — each entry in `rejected` still carries the value it refused — or where
it reached `processed` unchanged.

Masking is unchanged. Everything a compact record keeps is masked exactly as in a full one,
with the same plan; what it leaves out is never rendered at all. Mutation records are always
written in full.

### Whether the call ran to the end

A decision record is written *before* the callable runs. It says the call was allowed, and
it says nothing about what happened next: whether the function returned or raised, the log
reads the same.

`audit_completion` adds a second record, written after the callable finishes:

- `off`, the default, writes none.
- `failures` writes one when the callable raised.
- `all` writes one when it returned as well.

```python
decision, completion = sink.records[-2:]

completion.kind             # 'completion'
completion.invocation_id == decision.invocation_id    # True
completion.outcome          # 'raised'
completion.decision         # 'allow'
completion.error_type       # 'billing.errors.CardDeclined'
completion.reason           # 'The callable raised billing.errors.CardDeclined'
completion.duration_ms      # 412
completion.principal.uid    # 'User::"alice"'
```

The two records are joined by `invocation_id`. They are not always next to each other: the
callable ran in between, and on a busy log other calls were recorded while it did.

A completion record always has the same small shape, whatever `audit_detail` says about the
decision:

- the identity fields, with `kind` of `completion`;
- the principal's **uid only**;
- `action`, `resource`, `callable_name`, `channel`, `policy_set_hash`;
- `decision`, which is always `allow`, and `outcome`, which is `completed` or `raised`;
- `duration_ms`, how long the callable ran, in whole milliseconds;
- for `raised`, `error_type` and a `reason` that names it;
- the chain fields.

Every other field is present and empty. `error_type` and `duration_ms` appear on a completion
record only; they are left out of every other record and out of the data it hashes, so a log
written with `audit_completion` off has the keys it always had.

**It never holds the exception's message, the arguments, or the result.** A message is free
to quote the value it failed on — `card 4111 1111 1111 1111 was declined` — and nothing
unmasked may reach a write that cannot be undone, so the record names the exception's *type*
and nothing else about it. The type is your application's own code. What the call was made
with is in the decision record, masked; what it returned is not recorded anywhere.

Three things about what "completed" and "raised" mean:

- **Completed means the callable returned.** A function that returns a generator, an
  awaitable or a stream has returned, and the record is written then. Whatever happens while
  the caller reads that object is not in the trail. For an `async def` callable the record is
  written once the awaited call has resolved.
- **Anything raised counts**, not only errors. A cancelled task and a `KeyboardInterrupt` are
  recorded as `raised` — the call did not run to the end — and then raised on, as the very
  exception they were.
- **A refusal has no completion record.** Nothing ran. Neither does `Governor.explain`, nor a
  `plan(record=False)` probe, even if what it returned is then invoked.

**The setting is independent of the other two.** `audit_scope` thins *decision* records and
`audit_completion` is its own switch, so a completion record is written even where the
decision it completes was left out — under `exceptions`, and under `none`. That makes one
combination worth naming:

```python
configure(audit_scope="exceptions", audit_completion="failures")
```

A log of refusals and failed calls. A call that was allowed cleanly and returned leaves no
record at all — it is counted, and the count rides on the next record as
[`skipped_since_last_write`](#a-skipped-decision-is-admitted). A call that was refused leaves
its refusal. A call that was allowed cleanly and then raised leaves its completion record
alone: the uid, the action, the resource and the exception's type, and not the arguments,
because the decision record that would have held them was left out. Use `audit_scope="all"`
for an action where a failure has to be read beside what it was called with.

**A sink that is down cannot change how the call ends.** The decision record is written
before the side effect, so under `fail_mode="closed"` a sink that refuses it refuses the
call. The completion record is written after, and refusing then would prevent nothing: it
would hand the caller an error for a call that ran, and a caller who is told a call failed
makes it again. So a completion record the sink refuses is never raised. The caller gets the
callable's result, or the callable's own exception, under either fail mode. The loss is
logged at `ERROR` and counted like any other refused write, so the next record to land admits
it in [`dropped_since_last_write`](#an-intact-chain-is-not-a-complete-log).

To read them back, filter on `kind`:

```python
failed = [
    record
    for record in sink.query(window)
    if record.kind == "completion" and record.outcome == "raised"
]
```

### A call with no principal

A protected call with no principal is refused before any decision exists: there is nobody to
decide for, so no policy is consulted and, by default, **nothing is written**. Someone
probing your protected routes without credentials is refused every time and appears nowhere
in the trail.

`audit_unauthenticated=True` writes one record for each such refusal:

```python
record.outcome            # 'unauthenticated'
record.decision           # 'deny'
record.principal.uid      # 'Unauthenticated::"anonymous"'
record.action             # 'Action::"orders.search"'
record.resource           # 'Tool::"orders"'
record.channel            # 'http'
record.proposed           # {}
record.environment        # {}
```

The principal is a sentinel, exported as `sentrykit.audit.UNAUTHENTICATED_PRINCIPAL`. It is
not a user: `Unauthenticated` is an entity type no principal is materialized as, so it cannot
be confused with a real `User::"anonymous"`, and `AuditWindow(principal=...)` on it selects
exactly these records. Keep that type name out of your own entity model.

Everything else in the record is what the **application** declared on `@protect` — the
action, the callable's name, the resource — plus the channel the boundary is configured with.
**Nothing the caller sent is in it**: no arguments, no request environment, not the
correlation id from their `x-request-id` header. The size of the record does not depend on
the request. Three details follow from that rule:

- A resource computed from the call's arguments is recorded as empty. The resolver is your
  code, and it is not run on input nobody has vouched for.
- No policy was evaluated, so `determining_policies` is empty and `policy_set_hash` is blank.
- The record is never marked compact. There is nothing in it for `audit_detail` to leave out.

It is **off by default, and this is why**: an unauthenticated caller decides how many
requests to make. With this on, each one appends a record to a log that cannot be trimmed, so
anybody who can reach a protected route can make the audit log grow at a rate they choose.
The record is small and fixed in size, which bounds the cost of each request and not the
number of them. Turn it on where something limits that number: something upstream, or the
[limit below](#limiting-records-of-calls-with-no-principal). A deployment behind an authenticating
gateway rarely sees these records at all — the gateway turns such requests away before they
arrive — and there a non-zero count is itself the finding.

The rest follows the other settings. `audit_scope="none"` for the action suppresses the
record and counts it as skipped. Under `exceptions` it is written, because it is a refusal.
Per-action overrides apply, so it can be on for the routes worth watching and off for a
health check. And a sink failure while writing it never replaces the refusal: the caller
still gets `NoContext`, with the failure attached as `audit_failure`.

Where it is written is the `@protect` wrapper, because that is the first point at which an
action is known. A boundary that finds no credentials refuses nothing itself — it establishes
no principal and lets the request through to fail closed at the protected call — so a
request that never reaches a protected callable is not a refused call and leaves no record.

Three things that look similar are not recorded either:

- `require_principal()` called by your own code, which is your check and not a protected
  call;
- a tool manifest that shows an anonymous caller nothing, which is a listing and not a call;
- asking `sentrykit.testing.explain` why a call would be refused.

### Limiting records of calls with no principal

`audit_unauthenticated_limit` is the most of these records written for one action in any
sixty seconds:

```python
configure(audit_unauthenticated=True, audit_unauthenticated_limit=60)
override_action("health.check", audit_unauthenticated_limit=5)
```

Unset, the default, there is no limit. With a limit of 60, the sixty-first call inside a
minute is refused exactly as the first was — the caller gets the same `NoContext` — and
leaves no record. It is counted instead, and the next record the sink accepts, of any kind,
carries the count:

```python
record.limited_since_last_write   # 1940
```

One thousand nine hundred and forty calls with no principal were refused and not written
since the previous record. So a limit cannot make a flood look like a trickle: each process
writes at most sixty records a minute for that action and says how many more there were. The
count
is inside `record_hash` whenever it is not zero, so setting it to zero breaks the record it
sits on, and a record with nothing to admit omits the field, so a log written with no limit
has the keys it always had.

What the limit is, exactly:

- **Per action.** Each protected action has its own count, so a flood against one route does
  not use up the records of another. The action is the one `@protect` declares, never
  anything the caller sent.
- **A sliding minute.** What is compared with the limit is how many records were let through
  in the sixty seconds ending now. It is not a quota that refills on the minute.
- **Per process.** Each process counts its own, in memory. Four worker processes writing one
  log allow four times the limit between them, so divide the figure you want by the number of
  workers. The count of what was left unwritten is per process too, and like the other counts
  one that no record has carried when the process exits is lost.
- **It counts attempts.** A record that was let through and then refused by the sink has
  still used one of the minute's sixty. That one is admitted by `dropped_since_last_write`.

A record that `audit_scope="none"` leaves out is not counted against the limit; it is counted
as skipped, as before. Zero and negative numbers are refused as a configuration error: writing
no such record is what `audit_unauthenticated=False` is for, and one spelling of off is
enough. When a limit starts to apply for an action the operational log says so at
`WARNING` — once each time it starts, and not once per call.

## The yearly report is a query

The point of a structured, queryable decision log is that the audit report is not an
afternoon of reading it. `sentrykit audit-report` windows the sink and writes markdown:

```bash
sentrykit audit-report --from 2026-01-01 --to 2026-12-31     --out audit.md --sink jsonl://./var/audit.jsonl
```

With `--sink` omitted it uses `SENTRYKIT_AUDIT_SINK`; with `--out` omitted it writes to
stdout. `--principal`, `--action` and `--top` narrow it further.

Markdown rather than PDF, deliberately: it is diffable, it renders in every forge and doc
site, and it costs no dependency. Run it through whatever converter you already have if a PDF
is what your auditor wants.

### `--to` includes the day you named

`AuditWindow` bounds are **half-open** — `start` inclusive, `end` exclusive — so adjacent
windows tile a log without counting a record twice. But an operator writing `--to 2026-12-31`
means "including that day", so a **bare date** is nudged one day forward. A value carrying a
time is used exactly, because someone who wrote one meant it. The report heading echoes what
you typed; the header line under it states the bound that was actually queried, marked
exclusive.

### It aggregates by outcome, not by allow/deny

```markdown
## Outcomes

| Outcome | Count |
| --- | ---: |
| allowed | 4 |
| denied | 3 |
```

`allow`/`deny` is the wrong axis for a report. It folds nine materially different refusals —
`denied`, `no-valid-arguments`, `default-unavailable`, `signature-default-rejected`,
`validation-failed`, `arguments-rejected`, `budget-exceeded`, `engine-error`, `unauthenticated` —
into one bucket,
and both admin mutations (`granted`, `revoked`) into the other. An auditor asking "how often did a call fail validation" could
never get that back out. Mutations get their own section for the same reason.

The report also counts **determining policies**, which is the column that answers *which rule
is actually doing the work*, and **obligations raised**, which is how you check that
`notify:secops` was discharged as often as it was demanded.

### Tamper evidence in the report

```markdown
## Tamper evidence

- Records whose own hash recomputes: 7 of 7.
- Chain: intact across the window.
```

Two different claims, because a filter changes what is provable. Re-hashing each record
individually is always meaningful. The **chain** is only checked when the window applies no
identity filter: with `--principal` set, the matched records are a non-contiguous slice of the
chain, and a break there would mean "filtered", not "tampered". In that case the report says
the chain was not checked rather than reporting a break it cannot interpret.

### Building a report in-process

`build_report` is pure — no sink, no clock — so a report over a known set of records is
exactly assertable:

```python
from datetime import UTC, datetime

from sentrykit import AuditWindow
from sentrykit.cli import build_report, render_markdown

window = AuditWindow(start=datetime(2026, 1, 1, tzinfo=UTC),
                     end=datetime(2027, 1, 1, tzinfo=UTC))
report = build_report(sink.query(window), window=window, sink=sink.name)

report.by_outcome        # {'allowed': 4, 'denied': 3}
report.by_policy         # {'rbac-required-role': 3, 'break-the-glass': 1, ...}
document = render_markdown(report)
```

## Admin mutations are audited too

A grant is as auditable as the call it later permits, so `AuditTrail.record_mutation` writes
one record per change, with `kind="mutation"` and `outcome` of `granted` or `revoked` —
always, and in full, whatever `audit_scope` and `audit_detail` say about decisions. The
`sentrykit grant` and `sentrykit revoke` commands go through the governed path, so an allowed
mutation leaves **two** records — the decision that permitted it, then the mutation itself —
and a refused one leaves the refusal alone. A command run as an operator the grant store has
never heard of is stopped before any decision is made, and leaves no record. See [policies](policies.md#administering-grants).

## When the sink is down

`fail_mode` arbitrates. Under `closed` — the default — a sink that cannot accept a record
raises `AuditUnavailable` and the governed call is refused: an action nobody can prove
happened is an action that should not have happened. Under `open` the failure is logged at
`ERROR` and the call proceeds.

One asymmetry worth knowing: a sink failure while recording a *refusal* is logged and
swallowed. The call is already being refused, and replacing a precise `AuthzDenied` with an
operational error would take away the answer the caller actually needs.

A second: a sink failure while writing a
[completion record](#whether-the-call-ran-to-the-end) is logged and counted, and never raised,
under either mode. That record is written after the callable has run, when there is no longer
a side effect to refuse.

And one consequence of [choosing what is recorded](#choosing-what-is-recorded): all of this is
about a decision the trail writes. A decision an action's `audit_scope` leaves out never
reaches the sink, so a sink that is down cannot refuse it under either mode.

## Reading records back

```python
from datetime import UTC, datetime
from sentrykit import AuditWindow

window = AuditWindow(
    start=datetime(2026, 1, 1, tzinfo=UTC),
    end=datetime(2027, 1, 1, tzinfo=UTC),
    decision="deny",
    limit=500,
)
for record in sink.query(window):
    ...
```

An empty window matches everything. Filtering lives on the window rather than in each sink,
so a third-party backend can push down what it can and lean on `AuditWindow.matches` for the
rest without the semantics drifting per backend.

A fan-out composite queries its **first** sink only. De-duplicating across sinks would
silently hide a divergence between them, which is exactly what an auditor needs to see.

## Fanning out to several sinks

```python
install(
    policy_source="file://./policies",
    audit_sink=["jsonl://./var/audit.jsonl?on_error=primary-durable", "memory://"],
)
```

- `primary-durable` (default) — the first sink must succeed; failures in the others are
  logged and swallowed, so a replica being down does not refuse production traffic.
- `all-or-nothing` — every sink is attempted and any failure is reported. Note that this is
  not a transaction: sinks that already accepted the record keep it. The guarantee is "you
  will be told", not "nothing was written".

When two writers reach for the same position at the same moment and the first sink refuses
the one that lost, as `s3://` does, no other sink has been written yet: the record is
chained again and then written to every member. The same refusal from a later sink is a
failed write like any other, so a sink that keeps one chain that way belongs first.
